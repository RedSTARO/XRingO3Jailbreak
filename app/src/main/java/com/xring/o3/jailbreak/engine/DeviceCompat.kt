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
