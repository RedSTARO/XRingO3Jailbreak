package com.xring.o3.jailbreak.ui.theme

import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import top.yukonga.miuix.kmp.theme.ColorSchemeMode
import top.yukonga.miuix.kmp.theme.MiuixTheme
import top.yukonga.miuix.kmp.theme.ThemeController

/**
 * 全局主题：miuix 深色/浅色跟随系统，与 KernelSU 管理器的接入方式一致。
 * KernelSU 风格的状态色（绿钩等）在各组件内按 [XringStatusColors] 应用。
 */
@Composable
fun XringTheme(content: @Composable () -> Unit) {
    val controller = remember { ThemeController(ColorSchemeMode.System) }
    MiuixTheme(controller = controller) {
        content()
    }
}
