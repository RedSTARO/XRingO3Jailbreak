package com.xring.o3.jailbreak.engine

import java.io.File

/**
 * 当前开机会话的 root 状态。临时 root 重启即失效：kernelsu/ksufd 模块不在
 * /proc/modules 里就视为未提权（与 KernelSU 管理器"绿钩"的语义一致）。
 */
data class RootStatus(
    val ksuModuleLoaded: Boolean,
    val ksufdModuleLoaded: Boolean,
    val rootReady: Boolean,
    val selinuxEnforcing: Boolean,
    val summary: String,
) {
    companion object {
        val UNKNOWN = RootStatus(
            ksuModuleLoaded = false,
            ksufdModuleLoaded = false,
            rootReady = false,
            selinuxEnforcing = true,
            summary = "未检测",
        )
    }
}

/** 只读探测，全部在 App 自身域内完成，不需要任何特权。 */
object RootProbe {
    fun probe(): RootStatus {
        // SELinux 下 untrusted_app 域读 /proc/modules 会被拒（lhasa 真机实测：
        // proc_modules 拒绝、/sys/module/kernelsu 对 App 域 ENOENT、
        // /sys/module/ksufd 仅 stat 可得）。多源探测并如实披露来源。
        val procModules = runCatching { File("/proc/modules").readLines() }.getOrNull()
        val modules = procModules?.map { it.substringBefore(' ') }?.toSet()
        val modulesReadable = procModules != null
        val ksu = modules?.contains("kernelsu") == true || File("/sys/module/kernelsu").exists()
        val ksufd = modules?.contains("ksufd") == true || File("/sys/module/ksufd").exists()
        val enforcing = runCatching {
            File("/sys/fs/selinux/enforce").readText().trim() == "1"
        }.getOrDefault(true)
        // 临时 root 在位只要任一 LKM 可见即算（lhasa 上 kernelsu 对 App 域不可见，
        // 但 ksufd 可见且 shell 域确认两个模块均 Live）。
        val ready = ksu || ksufd
        val summary = buildString {
            if (!modulesReadable) append("App 域读不到 /proc/modules，按 /sys/module 判定：")
            append("kernelsu: ").append(if (ksu) "已加载" else "未加载")
            append(" · ksufd: ").append(if (ksufd) "已加载" else "未加载")
            append(" · SELinux: ").append(if (enforcing) "Enforcing" else "Permissive")
        }
        return RootStatus(ksu, ksufd, ready, enforcing, summary)
    }
}
