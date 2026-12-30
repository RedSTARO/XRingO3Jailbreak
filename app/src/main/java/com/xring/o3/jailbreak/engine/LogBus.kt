package com.xring.o3.jailbreak.engine

import android.os.Handler
import android.os.Looper
import java.util.concurrent.CopyOnWriteArrayList

private const val LOG_TAIL_LINES = 3000
private const val FLUSH_INTERVAL_MS = 80L

/** 形如 `\033[1;32m` 的 ANSI 序列；终端面板是纯文本渲染，留着只会显示成乱码。 */
private val ANSI_ESCAPE = Regex("""\u001B\[[0-9;]*[A-Za-z]""")

/**
 * 跨 Activity 存活的日志总线：提权子进程可能在 UI 重建或转屏后继续输出，
 * 日志写入共享缓冲并通过 listener 刷新当前 Activity，绝不关闭子进程管道。
 * （模式来自参考实现 143204 App 的 ChainLogBus。）
 */
object LogBus {
    private val lock = Object()
    private val buf = StringBuilder()
    private val main = Handler(Looper.getMainLooper())
    private val listeners = CopyOnWriteArrayList<() -> Unit>()
    private var pending: Runnable? = null

    @Volatile
    private var lastSnapshot: List<String> = emptyList()

    fun addListener(l: () -> Unit) {
        listeners.addIfAbsent(l)
        l()
    }

    fun removeListener(l: () -> Unit) {
        listeners.remove(l)
    }

    fun append(line: String) {
        val clean = ANSI_ESCAPE.replace(line, "").replace("\u0000", "")
        synchronized(lock) {
            buf.append(clean).append('\n')
            var total = 0
            for (ch in buf) if (ch == '\n') total++
            if (total > LOG_TAIL_LINES) {
                val cut = buf.indexOf('\n')
                if (cut > 0) buf.delete(0, cut + 1)
            }
        }
        scheduleFlush()
    }

    fun snapshot(): List<String> = synchronized(lock) { snapshotLocked() }

    /** 当前缓冲快照（供新注册的 Activity 立即渲染）。 */
    fun currentForUi(): List<String> = lastSnapshot.ifEmpty { snapshot() }

    fun clear() {
        synchronized(lock) { buf.setLength(0) }
        lastSnapshot = emptyList()
        listeners.forEach { it() }
    }

    private fun scheduleFlush() {
        synchronized(lock) {
            pending?.let { main.removeCallbacks(it) }
            val r = Runnable {
                val snap = synchronized(lock) { snapshotLocked() }
                lastSnapshot = snap
                listeners.forEach { it() }
            }
            pending = r
            main.postDelayed(r, FLUSH_INTERVAL_MS)
        }
    }

    private fun snapshotLocked(): List<String> =
        buf.toString().split('\n').dropLastWhile { it.isEmpty() }
}
