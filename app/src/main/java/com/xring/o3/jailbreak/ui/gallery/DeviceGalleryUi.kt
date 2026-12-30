package com.xring.o3.jailbreak.ui.gallery

import android.os.Build
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.xring.o3.jailbreak.ui.theme.XringGreenCheck
import top.yukonga.miuix.kmp.basic.BasicComponent
import top.yukonga.miuix.kmp.basic.ButtonDefaults
import top.yukonga.miuix.kmp.basic.Card
import top.yukonga.miuix.kmp.basic.CardDefaults
import top.yukonga.miuix.kmp.basic.Icon
import top.yukonga.miuix.kmp.basic.LinearProgressIndicator
import top.yukonga.miuix.kmp.basic.ProgressIndicatorDefaults
import top.yukonga.miuix.kmp.basic.SmallTitle
import top.yukonga.miuix.kmp.basic.Text
import top.yukonga.miuix.kmp.basic.TextButton
import top.yukonga.miuix.kmp.icon.MiuixIcons
import top.yukonga.miuix.kmp.icon.symbol.Android
import top.yukonga.miuix.kmp.icon.symbol.CheckmarkWithCircleBottom
import top.yukonga.miuix.kmp.icon.symbol.PadMyDevice
import top.yukonga.miuix.kmp.icon.symbol.Processor
import top.yukonga.miuix.kmp.overlay.OverlayDialog
import top.yukonga.miuix.kmp.preference.ArrowPreference
import top.yukonga.miuix.kmp.preference.OverlayDropdownPreference
import top.yukonga.miuix.kmp.preference.SwitchPreference
import top.yukonga.miuix.kmp.symbol.rememberSymbolPainter
import top.yukonga.miuix.kmp.theme.MiuixTheme

/**
 * 展示层组件库——移植自 session-81ae0746 的 MIUIx DeviceGallery 模板
 * （纯 miuix 组件、无手绘控件）：外观切换、概览开关、关于、存储概览卡、
 * 设备信息行与分组标题。主应用各页面复用这些组件。
 */

val GalleryHeading: Modifier = Modifier.semantics { heading() }
val GalleryFirstHeading = PaddingValues(start = 16.dp, bottom = 7.dp)
val GalleryNextHeading = PaddingValues(start = 16.dp, top = 14.dp, bottom = 7.dp)

/** 外观卡：跟随系统/浅色/深色下拉 + 紧凑排列开关（模板 appearance 组）。 */
@Composable
fun AppearanceCard(
    themeMode: Int,
    onThemeMode: (Int) -> Unit,
    compactRows: Boolean,
    onCompactRows: (Boolean) -> Unit,
) {
    Card {
        OverlayDropdownPreference(
            title = "外观",
            items = listOf("跟随系统", "浅色", "深色"),
            selectedIndex = themeMode,
            onSelectedIndexChange = onThemeMode,
        )
        SwitchPreference(
            title = "紧凑排列",
            summary = "缩小设备信息的行间距",
            checked = compactRows,
            onCheckedChange = onCompactRows,
        )
    }
}

/** 概览开关卡：列表图标 + 存储概览（模板 overview 组，仅影响显示）。 */
@Composable
fun OverviewToggleCard(
    showIcons: Boolean,
    onShowIcons: (Boolean) -> Unit,
    showStorage: Boolean,
    onShowStorage: (Boolean) -> Unit,
) {
    Card {
        SwitchPreference(
            title = "列表图标",
            checked = showIcons,
            onCheckedChange = onShowIcons,
        )
        SwitchPreference(
            title = "存储概览",
            summary = "在顶部显示空间用量",
            checked = showStorage,
            onCheckedChange = onShowStorage,
        )
    }
}

/** 关于卡：预览说明弹窗 + 参考链接 + 组件版本。 */
@Composable
fun AboutCard(
    onHelp: () -> Unit,
    onUiLib: () -> Unit,
    onKernelsu: () -> Unit,
    onReference: () -> Unit,
) {
    Card {
        ArrowPreference(title = "说明", onClick = onHelp)
        ArrowPreference(
            title = "UI 库",
            summary = "compose-miuix-ui/miuix",
            onClick = onUiLib,
        )
        ArrowPreference(
            title = "KernelSU",
            summary = "tiann/KernelSU",
            onClick = onKernelsu,
        )
        ArrowPreference(
            title = "参考实现",
            summary = "ChaYeWuu 三 CVE 仓库（98260 / 99491 / 143204）",
            onClick = onReference,
        )
        BasicComponent(title = "界面组件", summary = "MIUIx 0.9.5-rc07")
    }
}

/** 说明弹窗（模板 OverlayDialog 用法）。 */
@Composable
fun GalleryHelpDialog(show: Boolean, onDismiss: () -> Unit) {
    OverlayDialog(
        show = show,
        onDismissRequest = onDismiss,
        title = "说明",
        summary = "设备信息与存储为真机数据；外观与概览开关仅影响显示，不影响提权链。",
    ) {
        TextButton(
            text = "知道了",
            onClick = onDismiss,
            modifier = Modifier.fillMaxWidth(),
            minHeight = 48.dp,
            colors = ButtonDefaults.textButtonColorsPrimary(),
        )
    }
}

/** 存储概览卡：绿底 + 圆环检查图标 + 线性进度（模板存储卡，改接真机数据）。 */
@Composable
fun StorageCard(usedBytes: Long, totalBytes: Long) {
    val dark = isSystemInDarkTheme()
    val green = if (dark) XringGreenCheck else Color(0xFF138341)
    val background = if (dark) Color(0xFF1A3825) else Color(0xFFDFFAE4)
    val small = LocalDensity.current.fontScale > 1.4f
    val gb = 1000.0 * 1000.0 * 1000.0
    val usedGb = usedBytes / gb
    val totalGb = totalBytes / gb
    val fraction = (usedBytes.toFloat() / totalBytes.toFloat().coerceAtLeast(1f)).coerceIn(0f, 1f)
    Card(colors = CardDefaults.defaultColors(color = background)) {
        BasicComponent(
            endActions = if (small) null else {
                {
                    Icon(
                        rememberSymbolPainter(MiuixIcons.Symbol.CheckmarkWithCircleBottom),
                        null,
                        Modifier.size(58.dp),
                        tint = green,
                    )
                }
            },
            bottomAction = {
                LinearProgressIndicator(
                    progress = { fraction },
                    colors = ProgressIndicatorDefaults.progressIndicatorColors(
                        foregroundColor = green,
                        backgroundColor = green.copy(alpha = 0.18f),
                    ),
                )
            },
        ) {
            Text("存储空间充足", style = MiuixTheme.textStyles.title3, fontWeight = FontWeight.SemiBold)
            Text("已用 %.0f GB / %.0f GB".format(usedGb, totalGb), style = MiuixTheme.textStyles.body2)
        }
    }
}

/** 设备信息行卡（模板 device 组，接真机数据；extraRows 无图标）。 */
@Composable
fun DeviceInfoSection(
    showIcons: Boolean,
    compactRows: Boolean,
    extraRows: List<Pair<String, String>> = emptyList(),
) {
    SmallTitle("设备信息", GalleryHeading, insideMargin = GalleryFirstHeading)
    Card {
        val rows = listOf(
            Triple("设备名称", "${Build.MODEL}（${Build.DEVICE}）", MiuixIcons.Symbol.PadMyDevice),
            Triple("系统版本", "Android ${Build.VERSION.RELEASE}", MiuixIcons.Symbol.Android),
            Triple("内核", System.getProperty("os.version") ?: "", MiuixIcons.Symbol.Processor),
        )
        for ((title, summary, symbol) in rows) {
            BasicComponent(
                title = title,
                summary = summary,
                insideMargin = PaddingValues(
                    horizontal = 16.dp,
                    vertical = if (compactRows) 8.dp else 16.dp,
                ),
                startAction = if (!showIcons) null else {
                    {
                        Icon(
                            rememberSymbolPainter(symbol),
                            null,
                            Modifier.padding(end = 6.dp).size(24.dp),
                        )
                    }
                },
            )
        }
        for ((title, summary) in extraRows) {
            BasicComponent(
                title = title,
                summary = summary,
                insideMargin = PaddingValues(
                    horizontal = 16.dp,
                    vertical = if (compactRows) 8.dp else 16.dp,
                ),
            )
        }
    }
}
