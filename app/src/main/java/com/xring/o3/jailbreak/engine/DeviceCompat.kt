package com.xring.o3.jailbreak.engine

/**
 * 目标设备与内核白名单。项目当前只关注 lhasa（Xiaomi 18 Fold，玄戒 O3）：
 * 内核 6.18.21-android17-5-gc3cd730ba182-abogki587179908-4k（OS4.0.100.3）。
 *
 * 玄戒 O1 家族机型及其 profile、符号表已移除；O3 内核进入
 * `6.18.21-android17-5-*` 家族后，新机型代号补进 [SUPPORTED_DEVICES]。
 * 各方案符号表见 native/src 下 ksu_symbols.inc（v3 = lhasa build）。
 */
val TARGET_KERNEL_HINT = "6.18.21-android17-5-*"
val TARGET_KERNEL_SUFFIXES = listOf(
    // Xring O3 / lhasa 真机 build（OS4.0.100.3）：App 闸门放行，
    // native 符号表 v3 已覆盖该 build。
    "-abogki587179908-4k",
)

/** 支持机型代号：lhasa（2608BPX34C，6.18.21-android17-5-g…-abogki587179908-4k）。 */
val SUPPORTED_DEVICES = setOf("lhasa")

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
 * posix_cpu_timers_exit 被提前到 exec_mmap 之前（未 backport 的旧内核则在之后）。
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
    device.lowercase() !in SUPPORTED_DEVICES -> DeviceCompat.WRONG_DEVICE
    else -> DeviceCompat.SUPPORTED
}

/** 机型或内核任一不符就禁止提权。 */
val DeviceCompat.blocked: Boolean get() = this != DeviceCompat.SUPPORTED

fun compatExitCode(compat: DeviceCompat): Int = when (compat) {
    DeviceCompat.WRONG_KERNEL -> EXIT_KERNEL_MISMATCH
    DeviceCompat.WRONG_DEVICE -> EXIT_DEVICE_MISMATCH
    DeviceCompat.SUPPORTED -> 0
}
