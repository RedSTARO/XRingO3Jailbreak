package com.xring.o3.jailbreak.engine

/**
 * 目标设备与内核白名单（结论来自 session-28ca9b33 对 lhasa100 的分析）。
 *
 * 符号地址按 GKI build 分两套：OS4.0.0.14 及更早是 `abogki538445360`，
 * OS4.0.5.0 起换成 `abogki553682993`。两个 build 的符号偏移不同，必须按
 * `uname -r` 里出现的是哪一个选表——带着错地址硬跑必然踩空 panic。
 *
 * 玄戒 O3 机型：O3 内核进入 `6.18.21-android17-5-*` 家族后，把机型代号补进
 * [EXTRA_O3_DEVICES]；符号表与 O1 家族共用（见 native/src 下各方案的 ksu_symbols.inc）。
 */
val TARGET_KERNEL_HINT = "6.18.21-android17-5-*"
val TARGET_KERNEL_SUFFIXES = listOf(
    "-abogki538445360-4k",
    "-abogki553682993-4k",
    // Xring O3 / lhasa 真机 build（OS4.0.100.3）：App 闸门放行，
    // native 符号表尚未覆盖该 build，由原生门禁报告精确诊断。
    "-abogki587179908-4k",
)

/** 与 violin 共用同一份内核源码树的玄戒 O1 家族机型。 */
val SUPPORTED_DEVICES = setOf("violin", "jinghu", "dijun")

/** 玄戒 O3 机型代号：lhasa（2608BPX34C，6.18.21-android17-5-g…-abogki587179908-4k）。 */
val EXTRA_O3_DEVICES = setOf("lhasa")

/** 原生 helper 退出码约定：内核不符 32、机型不符 33（与 AGENTS.md 一致）。 */
const val EXIT_KERNEL_MISMATCH = 32
const val EXIT_DEVICE_MISMATCH = 33
const val EXIT_DEPLOY_FAILED = 11
const val EXIT_CGROUP_LIMITED = 21

/** 方案需 shell 域但 Shizuku 未授权（98260 / 99491 / 64560）。 */
const val EXIT_NEED_SHIZUKU = 12

/** 方案在该内核已修复，竞态窗口关闭（如 98260 在 lhasa gc3cd730ba182）。 */
const val EXIT_KERNEL_FIXED = 34

/**
 * 98260 修复（上游 commit 6f1977ce「exec: Cleanup POSIX timers right after
 * de_thread()」，6.18.54 合入）是否已在该内核。
 *
 * lhasa 的 gc3cd730ba182 已 backport：begin_new_exec 反汇编确认
 * posix_cpu_timers_exit 被提前到 exec_mmap 之前（violin 未 backport 则在之后）。
 * 修复存在的内核上竞态窗口关闭，98260 打不中（lhasa 实测 21 次全 miss、
 * ORDER1_RECLAIM_GATE changed_nodes=0）。上游 6.18.54 起的内核原生带修复。
 */
private val KERNEL_98260_FIXED_BUILDS = setOf("gc3cd730ba182")

fun kernel98260Fixed(kernelVersion: String): Boolean {
    val k = kernelVersion.trim()
    if (KERNEL_98260_FIXED_BUILDS.any { k.contains(it) }) return true
    // 上游 6.18.54 起原生带修复。
    if (!k.startsWith("6.18.")) return false
    val patch = k.removePrefix("6.18.").substringBefore('-').toIntOrNull() ?: return false
    return patch >= 54
}

enum class DeviceCompat {
    /** 机型与内核串都在白名单内。 */
    SUPPORTED,

    /** 内核构建匹配，但机型不在白名单。 */
    WRONG_DEVICE,

    /** 内核构建不符。 */
    WRONG_KERNEL,
}

/** 内核 release 是否命中受支持的 GKI build。 */
fun isTargetKernel(kernelVersion: String): Boolean {
    val k = kernelVersion.trim()
    return k.startsWith("6.18.21-android17-5-") && TARGET_KERNEL_SUFFIXES.any { k.endsWith(it) }
}

fun checkDeviceCompat(device: String, kernelVersion: String): DeviceCompat = when {
    !isTargetKernel(kernelVersion) -> DeviceCompat.WRONG_KERNEL
    device.lowercase() !in SUPPORTED_DEVICES + EXTRA_O3_DEVICES -> DeviceCompat.WRONG_DEVICE
    else -> DeviceCompat.SUPPORTED
}

/** 机型或内核任一不符就禁止提权。 */
val DeviceCompat.blocked: Boolean get() = this != DeviceCompat.SUPPORTED

fun compatExitCode(compat: DeviceCompat): Int = when (compat) {
    DeviceCompat.WRONG_KERNEL -> EXIT_KERNEL_MISMATCH
    DeviceCompat.WRONG_DEVICE -> EXIT_DEVICE_MISMATCH
    DeviceCompat.SUPPORTED -> 0
}
