package com.xring.o3.jailbreak.engine

/** 提权链 P1 → P2 → P3 的三个阶段（三个 CVE 方案共用，差异只在漏洞原语与资产）。 */
enum class StagePhase(val title: String, val detail: String) {
    P1("P1 · 测量内核地址", "测 KASLR slide，固定受控页 P"),
    P2("P2 · SELinux 切宽容", "受控写把 selinux_state.enforcing 从 1 减到 0，派生 root cred"),
    P3("P3 · 热加载 KernelSU", "UMH 拉起 root helper，finit_module 加载 kernelsu-*.ko + ksufd-*.ko，随后恢复 Enforcing"),
}

enum class StageState { PENDING, ACTIVE, DONE, FAILED }

/** 日志标记 → 阶段映射。 */
data class StageMarker(val pattern: Regex, val phase: StagePhase)

/** helper 二进制的布局方式。 */
sealed interface HelperLayout {
    /** 每个管理器分支一份：lib<prefix><variant.key>.so（98260 / 99491）。 */
    data class PerVariant(val prefix: String) : HelperLayout

    /** 固定一组二进制（143204：umh 利用链 + UMH helper + 影子表加载器）。 */
    data class Fixed(val libs: List<String>) : HelperLayout
}

/**
 * 三个 CVE 提权方案。共享 P1→P2→P3 利用链，差异只在漏洞原语、模块镜像、
 * 管理器与符号偏移（见 AGENTS.md 的方案表）。
 */
enum class CveScheme(
    val id: String,
    val cveId: String,
    val displayName: String,
    val primitive: String,
    val riskNote: String,
    val managerNote: String,
    val autoRounds: Int,
    val helperLayout: HelperLayout,
    val variants: List<KsuManagerVariant>,
    val successMarkers: List<Regex>,
    val stageMarkers: List<StageMarker>,
) {
    CVE_98260(
        id = "98260",
        cveId = "CVE-2026-98260",
        displayName = "98260 一键 root",
        primitive = "POSIX 定时器竞态 UAF：N 个 CLOCK_THREAD_CPUTIME_ID 定时器 + mprotect 争用 + CLONE_VM 兄弟进程，拿内核任意读写",
        riskNote = "最稳定，panic 概率最低",
        managerNote = "可选加载 KernelSU / SukiSU / KernelSU Next / 7kimisu / SukiSU Nova",
        autoRounds = 1,
        helperLayout = HelperLayout.PerVariant("xr98260-"),
        variants = KsuManagerVariant.entries.toList(),
        successMarkers = listOf(Regex("KSU_STATE READY")),
        stageMarkers = listOf(
            StageMarker(Regex("KASLR_SLIDE_PASS"), StagePhase.P1),
            StageMarker(Regex("STAGE8_(DIRECT_SELINUX|PERMISSIVE)_PASS"), StagePhase.P2),
            StageMarker(Regex("KSU_STATE READY"), StagePhase.P3),
        ),
    ),
    CVE_99491(
        id = "99491",
        cveId = "CVE-2026-99491",
        displayName = "99491 wacom UAF",
        primitive = "wacom HID 驱动 sibling UAF：touch + pad 双 uhid 设备构成兄弟 use-after-free，受控 8 字节内核写",
        riskNote = "五个 Root 方案共用同一利用链",
        managerNote = "KernelSU / SukiSU / KernelSU Next / 7kimisu / SukiSU Nova 共链",
        autoRounds = 1,
        helperLayout = HelperLayout.PerVariant("xr99491-"),
        variants = KsuManagerVariant.entries.toList(),
        successMarkers = listOf(Regex("KSU_STATE READY")),
        stageMarkers = listOf(
            StageMarker(Regex("PHASE (SPRAY|TRIGGER|REBUILD|VERIFY)"), StagePhase.P1),
            StageMarker(Regex("PHASE ENFORCE"), StagePhase.P2),
            StageMarker(Regex("KSU_STATE READY"), StagePhase.P3),
        ),
    ),
    CVE_143204(
        id = "143204",
        cveId = "CVE-2026-143204",
        displayName = "143204 IPv6 UAR",
        primitive = "IPv6 TCP Use-After-Rebirth：listener 经 connect(AF_UNSPEC) 角色切换，同一包把悬垂 sk_buff 再送进 tcp_check_req",
        riskNote = "悬垂 sk_buff → cap_effective 全开 root；panic 概率高于前两者",
        managerNote = "四分支共用纯 app 域链与影子表加载器，只换模块文件",
        autoRounds = 6,
        helperLayout = HelperLayout.Fixed(
            listOf("xr143204-umh", "xr143204-helper", "xr143204-ksuloader"),
        ),
        variants = listOf(
            KsuManagerVariant.KERNELSU,
            KsuManagerVariant.KSUNEXT,
            KsuManagerVariant.SEVENK,
            KsuManagerVariant.NOVA,
        ),
        successMarkers = listOf(Regex("RESULT=KSU_LIVE")),
        stageMarkers = listOf(
            StageMarker(Regex("STAGEA_SUCCESS"), StagePhase.P1),
            StageMarker(Regex("STAGEB_(TRIGGERED|SKIP_ALREADY_PERMISSIVE)"), StagePhase.P2),
            StageMarker(Regex("(RESULT=KSU_LIVE|MODULE_LIVE_)"), StagePhase.P3),
        ),
    ),
    CVE_64560(
        id = "64560",
        cveId = "CVE-2026-64560",
        displayName = "64560 posix-cpu-timers UAF",
        primitive = "posix-cpu-timers UAF：非 leader exec() 竞态（sys_timer_delete vs de_thread），悬空 cpu-timer 节点经 cross-cache 接管派生 root cred",
        riskNote = "纳秒级竞态窗口最窄；收尸编排修复（stage-2 加 REAPER、跨段先收割）后 panic 可控",
        managerNote = "复用 98260 骨架与管理器资产，与 98260 独立竞态并存",
        autoRounds = 1,
        helperLayout = HelperLayout.PerVariant("xr64560-"),
        variants = KsuManagerVariant.entries.toList(),
        successMarkers = listOf(Regex("KSU_STATE READY")),
        stageMarkers = listOf(
            StageMarker(Regex("KASLR_SLIDE_PASS"), StagePhase.P1),
            StageMarker(Regex("STAGE8_(DIRECT_SELINUX|PERMISSIVE)_PASS"), StagePhase.P2),
            StageMarker(Regex("KSU_STATE READY"), StagePhase.P3),
        ),
    ),
    ;

    /**
     * 资产名解析：三套方案的模块 / ksufd / 管理器 / ksud 并不通用
     * （ksufd 三套不可混用；143204 有独版 kernelsu 模块与管理器；
     * 143204 的非 kernelsu 分支与 99491 共用 ksufd）。差异表见 native/SOURCES.md。
     */
    fun moduleAsset(v: KsuManagerVariant): String = when (this) {
        CVE_98260, CVE_99491, CVE_64560 -> v.moduleAsset
        CVE_143204 ->
            if (v == KsuManagerVariant.KERNELSU) "kernelsu-violin-143204.ko" else v.moduleAsset
    }

    fun ksufdAsset(v: KsuManagerVariant): String = when (this) {
        CVE_98260, CVE_64560 -> v.ksufdAsset
        CVE_99491 ->
            if (v == KsuManagerVariant.KERNELSU) "ksufd-99491.ko" else "ksufd-99491-${v.key}.ko"
        CVE_143204 ->
            if (v == KsuManagerVariant.KERNELSU) "ksufd-143204.ko" else "ksufd-99491-${v.key}.ko"
    }

    fun managerAsset(v: KsuManagerVariant): String = when (this) {
        CVE_98260, CVE_99491, CVE_64560 -> v.managerAsset
        CVE_143204 ->
            if (v == KsuManagerVariant.KERNELSU) "kernelsu-manager-143204.apk" else v.managerAsset
    }

    /** ksud 仅 98260 / 99491 的非 KernelSU 分支需要；143204 链无 ksud。 */
    fun ksudAsset(v: KsuManagerVariant): String? = when (this) {
        CVE_98260, CVE_99491, CVE_64560 -> v.ksudAsset
        CVE_143204 -> null
    }

    /** 143204 链的 profile 运行时校验需要 uar_profile.json。 */
    val needsProfileJson: Boolean get() = this == CVE_143204

    /**
     * 是否必须借 Shizuku 的 shell 域执行。
     * 98260 / 99491 / 64560 的 KASLR slide 靠 tracefs kprobe、收尸编排靠
     * /proc/slabinfo，二者在 App 域（untrusted_app）被 SELinux 拒绝（lhasa 实测），
     * 只能走 shell 域。143204 的 slabinfo 有降级路径（SHELL_SLAB_GATE），App 域可跑。
     */
    val needsShellDomain: Boolean get() = this != CVE_143204
}
