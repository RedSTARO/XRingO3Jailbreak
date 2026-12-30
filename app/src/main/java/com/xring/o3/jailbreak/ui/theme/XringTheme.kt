package com.xring.o3.jailbreak.ui.theme

import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import top.yukonga.miuix.kmp.theme.ColorSchemeMode
import top.yukonga.miuix.kmp.theme.MiuixTheme
import top.yukonga.miuix.kmp.theme.ThemeController

/**
 * 全局主题：外观模式由设置页控制（跟随系统/浅色/深色），与 DeviceGallery
 * 模板和 KernelSU 管理器的接入方式一致（ThemeController）。
 * KernelSU 风格的状态色（绿钩等）在各组件内按 [XringStatusColors] 应用。
 */
@Composable
fun XringTheme(
    mode: ColorSchemeMode = ColorSchemeMode.System,
    content: @Composable () -> Unit,
) {
    val controller = remember(mode) { ThemeController(mode) }
    MiuixTheme(controller = controller) {
        content()
    }
}
