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
        val modules = runCatching { File("/proc/modules").readLines() }
            .getOrDefault(emptyList())
            .map { it.substringBefore(' ') }
            .toSet()
        val ksu = modules.contains("kernelsu") || File("/sys/module/kernelsu").exists()
        val ksufd = modules.contains("ksufd") || File("/sys/module/ksufd").exists()
        val enforcing = runCatching {
            File("/sys/fs/selinux/enforce").readText().trim() == "1"
        }.getOrDefault(true)
        val ready = ksu && ksufd
        val summary = buildString {
            append("kernelsu: ").append(if (ksu) "已加载" else "未加载")
            append(" · ksufd: ").append(if (ksufd) "已加载" else "未加载")
            append(" · SELinux: ").append(if (enforcing) "Enforcing" else "Permissive")
        }
        return RootStatus(ksu, ksufd, ready, enforcing, summary)
    }
}
