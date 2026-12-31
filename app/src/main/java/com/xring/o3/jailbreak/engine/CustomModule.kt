package com.xring.o3.jailbreak.engine

import android.content.ContentResolver
import android.content.Context
import android.net.Uri
import android.provider.OpenableColumns
import java.io.ByteArrayOutputStream
import java.io.File

/**
 * 自定义内核模块 .ko。用户经系统文件选择器添加后，内容被原子复制到应用
 * 私有目录（filesDir/custom_module.ko），提权 P3 阶段用它替换内置官方
 * KernelSU 模块（ksufd 影子表与管理器 APK 仍为内置）。清除即回内置。
 *
 * 校验：ELF 魔数（.ko 是 ELF 可重定位目标）+ 大小上限；引擎只读该文件，
 * 不依赖 URI 持久授权（字节已落私有目录）。
 */
object CustomModule {
    private const val STORE_NAME = "custom_module.ko"
    private const val PREFS_NAME = "custom_module"
    private const val KEY_DISPLAY = "display_name"

    /** 上限：内置模块不足 5 MB，给足余量又防误选大文件打爆内存。 */
    private const val MAX_BYTES = 64L * 1024 * 1024

    fun storeFile(context: Context): File = File(context.filesDir, STORE_NAME)

    /** 是否已设置自定义模块。 */
    fun isSet(context: Context): Boolean = storeFile(context).isFile

    /** 用户选择时文件的显示名（未设置为 null）。 */
    fun displayName(context: Context): String? =
        context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            .getString(KEY_DISPLAY, null)

    /**
     * 从 SAF [uri] 读取并校验，原子写入私有目录并记录显示名；返回显示名。
     * 非 ELF / 超限 / 读取失败抛 [IllegalArgumentException] 或 [IllegalStateException]。
     */
    fun save(context: Context, uri: Uri): String {
        val resolver = context.contentResolver
        val display = queryDisplayName(resolver, uri)
        val bytes = readCapped(resolver, uri)
        require(
            bytes.size >= 4 &&
                bytes[0] == 0x7F.toByte() && bytes[1] == 'E'.code.toByte() &&
                bytes[2] == 'L'.code.toByte() && bytes[3] == 'F'.code.toByte(),
        ) { "不是 ELF 内核模块（.ko）：${display ?: uri.lastPathSegment ?: uri.toString()}" }
        val dst = storeFile(context)
        val tmp = File(dst.parentFile, dst.name + ".tmp")
        tmp.writeBytes(bytes)
        if (!tmp.renameTo(dst)) {
            if (dst.exists()) dst.delete()
            tmp.renameTo(dst)
        }
        context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            .edit().putString(KEY_DISPLAY, display).apply()
        return display ?: dst.name
    }

    /** 清除自定义模块（回内置官方 KernelSU）。 */
    fun clear(context: Context) {
        storeFile(context).delete()
        context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            .edit().remove(KEY_DISPLAY).apply()
    }

    private fun queryDisplayName(resolver: ContentResolver, uri: Uri): String? = runCatching {
        resolver.query(uri, null, null, null, null)?.use { c ->
            val idx = c.getColumnIndex(OpenableColumns.DISPLAY_NAME)
            if (idx >= 0 && c.moveToFirst()) c.getString(idx) else null
        }
    }.getOrNull()

    private fun readCapped(resolver: ContentResolver, uri: Uri): ByteArray {
        val input = resolver.openInputStream(uri)
            ?: throw IllegalArgumentException("无法打开所选文件")
        input.use {
            val out = ByteArrayOutputStream()
            val buf = ByteArray(65536)
            var total = 0L
            while (true) {
                val n = it.read(buf)
                if (n <= 0) break
                total += n
                require(total <= MAX_BYTES) { "文件超过 ${MAX_BYTES / 1024 / 1024} MB 上限" }
                out.write(buf, 0, n)
            }
            return out.toByteArray()
        }
    }
}