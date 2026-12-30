package com.xring.o3.jailbreak.engine

import android.content.pm.PackageManager
import android.os.ParcelFileDescriptor
import android.os.SystemClock
import kotlin.concurrent.thread
import moe.shizuku.server.IShizukuService
import rikka.shizuku.Shizuku

/**
 * Shizuku shell 域执行通道。
 *
 * 98260 / 99491 / 64560 的 KASLR slide 靠 tracefs kprobe、收尸编排靠 /proc/slabinfo；
 * 二者在 App 域（untrusted_app / runas_app）都被 SELinux 拒绝（lhasa 实测
 * Permission denied，尽管 kprobe_events 是 0666 且进程在 log/readtracefs 组）。
 * 因此这三个方案必须在 shell 域（uid 2000）执行。Shizuku 提供 shell 域。
 *
 * 本对象封装两件事，模式来自参考实现 XRING-CVE-2026-99491 的 MainActivity：
 *  - [sh]：在 shell 域跑一段 sh，逐行回调，返回退出码；
 *  - [pushFile]：把字节按流写入设备文件（走 Shizuku 进程 stdin，不依赖共享存储）。
 * 143204 不需要 shell 域（slabinfo 有降级路径），仍走 App 域 ProcessBuilder。
 */
object ShizukuShell {

    /** 授权请求码；Shizuku 弹窗后回调 OnRequestPermissionResultListener，值本身不重要。 */
    const val PERMISSION_REQUEST = 0x58

    /** 输出读取上限：exploit 全程含多轮重试，给足 15 分钟。 */
    private const val READ_TIMEOUT_MS = 15 * 60 * 1000L

    /** Shizuku 服务是否活着。 */
    fun ping(): Boolean = runCatching { Shizuku.pingBinder() }.getOrDefault(false)

    /** 服务活着且已授权。引擎据此决定能否走 shell 域。 */
    fun granted(): Boolean =
        ping() && runCatching {
            Shizuku.checkSelfPermission() == PackageManager.PERMISSION_GRANTED
        }.getOrDefault(false)

    /** 不判断装没装，直接要权限；Shizuku 自己弹窗。失败回调 onError。 */
    fun requestPermission(onError: (String) -> Unit = {}) {
        if (!ping()) {
            onError("Shizuku 服务未运行")
            return
        }
        runCatching { Shizuku.requestPermission(PERMISSION_REQUEST) }
            .onFailure { onError(it.message ?: "请求授权失败") }
    }

    /**
     * 在 Shizuku 的 shell 域里跑一段 sh，逐行回调 [onLine]，返回退出码。
     * 工作目录 /data/local/tmp（shell 域可写可读、exploit 默认路径所在）。
     */
    fun sh(script: String, onLine: (String) -> Unit): Int {
        val service = IShizukuService.Stub.asInterface(Shizuku.getBinder())
        val remote = service.newProcess(
            arrayOf("/system/bin/sh", "-c", script),
            null,
            "/data/local/tmp",
        )
        val reader = ParcelFileDescriptor.AutoCloseInputStream(remote.inputStream).bufferedReader()
        val pump = thread(name = "shizuku-stdout") {
            runCatching {
                var line = reader.readLine()
                while (line != null) {
                    onLine(line)
                    line = reader.readLine()
                }
            }
        }
        val deadline = SystemClock.elapsedRealtime() + READ_TIMEOUT_MS
        while (pump.isAlive && SystemClock.elapsedRealtime() < deadline) {
            pump.join(1000)
        }
        if (pump.isAlive) {
            onLine("[!] 输出读取超时，强制收尾")
            runCatching { reader.close() }
            pump.join(2000)
        }
        return runCatching { remote.waitFor() }.getOrDefault(-1)
    }

    /** 把字节按流写入设备文件；走 Shizuku 进程 stdin，不依赖共享存储。 */
    fun pushFile(path: String, bytes: ByteArray): Boolean = runCatching {
        val service = IShizukuService.Stub.asInterface(Shizuku.getBinder())
        val remote = service.newProcess(
            arrayOf("/system/bin/sh", "-c", "cat > $path"),
            null,
            "/data/local/tmp",
        )
        ParcelFileDescriptor.AutoCloseOutputStream(remote.outputStream).use { it.write(bytes) }
        remote.waitFor() == 0
    }.getOrElse { false }
}