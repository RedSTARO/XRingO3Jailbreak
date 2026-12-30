package com.xring.o3.jailbreak.ui.theme

import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.graphics.Color

/** KernelSU 管理器主页绿钩用色（与 HomeMiuix.kt 对齐）。 */
val XringGreenCheck = Color(0xFF36D167)

/** 终端面板配色（与参考实现 Theme.kt 对齐）。 */
object TerminalColors {
    val bg = Color(0xFF0B1220)
    val text = Color(0xFFD1D5DB)
    val title = Color(0xFF9CA3AF)
    val green = Color(0xFF5FD68A)
    val red = Color(0xFFFF6B6B)
    val yellow = Color(0xFFFFC94D)
    val cyan = Color(0xFF5CC8FF)
}

/** 状态色：就绪卡背景与徽章前景/背景（暗/亮两套，取自 KernelSU 管理器）。 */
data class XringStatusColors(
    val readyBg: Color,
    val badgeFg: Color,
    val badgeBg: Color,
)

@Composable
fun xringStatusColors(): XringStatusColors =
    if (isSystemInDarkTheme()) {
        XringStatusColors(Color(0xFF1A3825), Color(0xFFB8E8C5), Color(0xFF315D3E))
    } else {
        XringStatusColors(Color(0xFFDFFAE4), Color(0xFF164A29), Color(0xFFB8E8C5))
    }

/** 终端着色规则：[+]绿、[-]/[!]红、[*]黄、KSU/STAGE/RESULT 关键行青。 */
fun logLineColor(line: String): Color = when {
    line.startsWith("[+]") -> TerminalColors.green
    line.startsWith("[-]") || line.startsWith("[!]") -> TerminalColors.red
    line.startsWith("[*]") -> TerminalColors.yellow
    line.contains("KSU_LOAD_PASS") || line.contains("STAGE") || line.contains("RESULT=") -> TerminalColors.cyan
    line.contains("error", ignoreCase = true) || line.contains("错误") -> TerminalColors.red
    line.contains("warning", ignoreCase = true) || line.contains("警告") -> TerminalColors.yellow
    else -> TerminalColors.text
}
