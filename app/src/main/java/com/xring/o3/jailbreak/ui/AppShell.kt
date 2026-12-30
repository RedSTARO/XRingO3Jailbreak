package com.xring.o3.jailbreak.ui

import androidx.activity.compose.BackHandler
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.RowScope
import androidx.compose.foundation.layout.consumeWindowInsets
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.ArrowBack
import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.xring.o3.jailbreak.ui.screens.HomeScreen
import com.xring.o3.jailbreak.ui.screens.RunScreen
import com.xring.o3.jailbreak.ui.screens.SchemeScreen
import com.xring.o3.jailbreak.ui.screens.SettingsScreen
import com.xring.o3.jailbreak.ui.theme.XringGreenCheck
import com.xring.o3.jailbreak.ui.theme.xringPageBackground
import top.yukonga.miuix.kmp.basic.FloatingNavigationBar
import top.yukonga.miuix.kmp.basic.FloatingNavigationBarItem
import top.yukonga.miuix.kmp.basic.Icon
import top.yukonga.miuix.kmp.basic.IconButton
import top.yukonga.miuix.kmp.basic.MiuixScrollBehavior
import top.yukonga.miuix.kmp.basic.NavigationBarDefaults
import top.yukonga.miuix.kmp.basic.ScrollBehavior
import top.yukonga.miuix.kmp.basic.SmallTopAppBar
import top.yukonga.miuix.kmp.basic.Text
import top.yukonga.miuix.kmp.basic.TopAppBar
import top.yukonga.miuix.kmp.icon.MiuixIcons
import top.yukonga.miuix.kmp.icon.symbol.Filter
import top.yukonga.miuix.kmp.icon.symbol.MyDevice
import top.yukonga.miuix.kmp.icon.symbol.Settings
import top.yukonga.miuix.kmp.symbol.SymbolWeights
import top.yukonga.miuix.kmp.symbol.toImageVector
import top.yukonga.miuix.kmp.theme.MiuixTheme

/**
 * 应用外壳——移植 DeviceGallery 模板的布局机制并统一 KernelSU 风格：
 * 纯黑/纯白页面背景、窄屏单栏限宽 600dp、宽屏（≥720dp）双栏并排、
 * 大字号/矮窗退化为紧凑顶栏、大标题顶栏随滚动收起、浮动胶囊导航（选中加粗符号图标）。
 */
@Composable
fun AppShell(app: AppState, actions: AppActions) {
    BackHandler(enabled = app.runScreenOpen) { actions.onCloseRun() }
    val pageBg = xringPageBackground()
    // MiuixScrollBehavior 是 @Composable，直接在组合体内创建（内部自记忆），
    // 不能放进 remember 的普通 lambda。
    val scrollHome = MiuixScrollBehavior()
    val scrollOther = MiuixScrollBehavior()
    BoxWithConstraints(modifier = Modifier.fillMaxSize().background(pageBg)) {
        val dual = maxWidth >= 720.dp
        val compactBar = dual || maxHeight < 480.dp || LocalDensity.current.fontScale > 1.5f
        top.yukonga.miuix.kmp.basic.Scaffold(
            bottomBar = {
                if (!dual && !app.runScreenOpen) {
                    FloatingNavigationBar(showDivider = true) {
                        NavigationItems(app, actions)
                    }
                }
            },
        ) { insets ->
            Box(
                modifier = Modifier
                    .fillMaxSize()
                    .padding(insets)
                    .consumeWindowInsets(insets),
                contentAlignment = Alignment.TopCenter,
            ) {
                Row(
                    modifier = Modifier
                        .widthIn(max = if (dual) 1200.dp else 600.dp)
                        .fillMaxSize(),
                ) {
                    if (app.runScreenOpen) {
                        Pane(
                            Modifier.weight(1f),
                            topBar = {
                                PaneTopBar(
                                    title = "提权",
                                    subtitle = app.scheme.cveId,
                                    compactBar = compactBar,
                                    back = actions.onCloseRun,
                                    scroll = scrollOther,
                                    chip = app.runState,
                                )
                            },
                            content = { RunScreen(app, actions) },
                        )
                    } else if (dual) {
                        val right = if (app.navTab == 0) 1 else app.navTab
                        Pane(
                            Modifier.weight(1f),
                            topBar = {
                                PaneTopBar(
                                    title = "XRingO3 提权",
                                    subtitle = null,
                                    compactBar = compactBar,
                                    back = null,
                                    scroll = scrollHome,
                                    chip = app.runState,
                                )
                            },
                            content = { HomeScreen(app, actions) },
                        )
                        Pane(
                            Modifier.weight(1f),
                            topBar = {
                                PaneTopBar(
                                    title = if (right == 1) "方案" else "设置",
                                    subtitle = null,
                                    compactBar = compactBar,
                                    back = null,
                                    scroll = scrollOther,
                                    chip = null,
                                )
                            },
                            content = {
                                if (right == 1) SchemeScreen(app, actions) else SettingsScreen(app, actions)
                            },
                        )
                    } else {
                        Pane(
                            Modifier.weight(1f),
                            topBar = {
                            val title = when (app.navTab) {
                                0 -> "XRingO3 提权"
                                1 -> "方案"
                                else -> "设置"
                            }
                            PaneTopBar(
                                title = title,
                                subtitle = null,
                                compactBar = compactBar,
                                back = null,
                                scroll = if (app.navTab == 0) scrollHome else scrollOther,
                                chip = if (app.navTab == 0) app.runState else null,
                            )
                            },
                            content = {
                            when (app.navTab) {
                                0 -> HomeScreen(app, actions)
                                1 -> SchemeScreen(app, actions)
                                else -> SettingsScreen(app, actions)
                            }
                            },
                        )
                    }
                }
            }
        }
    }
}

@Composable
private fun Pane(
    modifier: Modifier = Modifier,
    topBar: @Composable () -> Unit,
    content: @Composable () -> Unit,
) {
    Column(modifier = modifier.fillMaxSize()) {
        topBar()
        Box(modifier = Modifier.weight(1f).fillMaxWidth()) {
            content()
        }
    }
}

@Composable
private fun PaneTopBar(
    title: String,
    subtitle: String?,
    compactBar: Boolean,
    back: (() -> Unit)?,
    scroll: ScrollBehavior?,
    chip: RunState?,
) {
    val actions: @Composable RowScope.() -> Unit = {
        if (chip != null) StatusChip(chip)
        if (back != null) {
            IconButton(onClick = back, modifier = Modifier.size(48.dp)) {
                Icon(Icons.AutoMirrored.Rounded.ArrowBack, "返回")
            }
        }
    }
    if (compactBar) {
        SmallTopAppBar(
            title = title,
            defaultWindowInsetsPadding = false,
            actions = actions,
        )
    } else {
        TopAppBar(
            title = title,
            subtitle = subtitle.orEmpty(),
            defaultWindowInsetsPadding = false,
            actions = actions,
            scrollBehavior = scroll,
        )
    }
}

@Composable
private fun NavigationItems(app: AppState, actions: AppActions) {
    val itemColors = NavigationBarDefaults.navigationBarItemColors(
        selectedContentColor = MiuixTheme.colorScheme.primary,
    )
    val tabs = listOf(
        Triple(0, "主页", MiuixIcons.Symbol.MyDevice),
        Triple(1, "方案", MiuixIcons.Symbol.Filter),
        Triple(2, "设置", MiuixIcons.Symbol.Settings),
    )
    tabs.forEach { (index, label, symbol) ->
        val selected = app.navTab == index && !app.runScreenOpen
        FloatingNavigationBarItem(
            selected = selected,
            onClick = { actions.onNav(index) },
            icon = remember(symbol, selected) {
                symbol.toImageVector(if (selected) SymbolWeights.Demibold else SymbolWeights.Normal)
            },
            label = label,
            colors = itemColors,
        )
    }
}

private fun statusLine(app: AppState): String = when (app.runState) {
    RunState.IDLE -> if (app.rootReady) "临时 root 工作中" else "未提权"
    RunState.RUNNING -> "提权中…"
    RunState.SUCCESS -> "提权成功"
    RunState.FAILED -> "提权失败"
}

@Composable
private fun StatusChip(state: RunState) {
    val label: String
    val color: Color
    when (state) {
        RunState.IDLE -> {
            label = "待机"
            color = Color(0xFF9CA3AF)
        }
        RunState.RUNNING -> {
            label = "执行中"
            color = Color(0xFFF5A623)
        }
        RunState.SUCCESS -> {
            label = "成功"
            color = XringGreenCheck
        }
        RunState.FAILED -> {
            label = "失败"
            color = Color(0xFFF87171)
        }
    }
    Box(
        modifier = Modifier
            .clip(RoundedCornerShape(8.dp))
            .background(color.copy(alpha = 0.15f))
            .padding(horizontal = 10.dp, vertical = 4.dp),
    ) {
        Text(text = label, fontSize = 12.sp, color = color, fontWeight = FontWeight.Medium)
    }
}
