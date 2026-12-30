package com.xring.o3.jailbreak.ui

import androidx.activity.compose.BackHandler
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.RowScope
import androidx.compose.foundation.layout.consumeWindowInsets
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.widthIn
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import kotlinx.coroutines.delay
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalLayoutDirection
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.unit.dp
import com.xring.o3.jailbreak.ui.screens.HomeScreen
import com.xring.o3.jailbreak.ui.screens.RunScreen
import com.xring.o3.jailbreak.ui.screens.SchemeScreen
import com.xring.o3.jailbreak.ui.screens.SettingsScreen
import com.xring.o3.jailbreak.ui.theme.xringPageBackground
import top.yukonga.miuix.kmp.basic.Icon
import top.yukonga.miuix.kmp.basic.IconButton
import top.yukonga.miuix.kmp.basic.MiuixScrollBehavior
import top.yukonga.miuix.kmp.basic.Scaffold
import top.yukonga.miuix.kmp.basic.ScrollBehavior
import top.yukonga.miuix.kmp.basic.SmallTopAppBar
import top.yukonga.miuix.kmp.basic.TopAppBar
import top.yukonga.miuix.kmp.glass.GlassNavigationBar
import top.yukonga.miuix.kmp.glass.GlassNavigationItem
import top.yukonga.miuix.kmp.icon.MiuixIcons
import top.yukonga.miuix.kmp.icon.symbol.Back
import top.yukonga.miuix.kmp.icon.symbol.Filter
import top.yukonga.miuix.kmp.icon.symbol.HomeScreen
import top.yukonga.miuix.kmp.icon.symbol.Settings
import top.yukonga.miuix.kmp.symbol.rememberSymbolPainter
import top.yukonga.miuix.kmp.symbol.toImageVector
import top.yukonga.miuix.kmp.theme.MiuixTheme

/**
 * 应用外壳——全部使用 MIUIx 原生实现（无自定义绘制控件）：
 * 纯黑/纯白页面背景、窄屏单栏限宽 600dp、宽屏（≥720dp）双栏并排、
 * 大字号/矮窗退化为紧凑顶栏、大标题顶栏随滚动收起、
 * 返回按钮用 MIUIx 符号图标（MiuixIcons.Symbol.Back，miuix 示例 BackNavigationIcon 写法）、
 * 底栏用 KernelSU 管理器 miuix 实现的 GlassNavigationBar。
 */
@Composable
fun AppShell(app: AppState, actions: AppActions) {
    BackHandler(enabled = app.runScreenOpen) { actions.onCloseRun() }
    // 提权进行中每秒刷新已用秒数：标题与开始按钮展示「已用 M:SS」，便于观察长耗时方案。
    LaunchedEffect(app.runState) {
        while (app.runState == RunState.RUNNING) {
            app.runElapsedSec =
                ((android.os.SystemClock.elapsedRealtime() - app.runStartedAt) / 1000).toInt()
            delay(1000)
        }
    }
    val pageBg = xringPageBackground()
    // MiuixScrollBehavior 是 @Composable，直接在组合体内创建（内部自记忆），
    // 不能放进 remember 的普通 lambda。
    val scrollHome = MiuixScrollBehavior()
    val scrollOther = MiuixScrollBehavior()
    BoxWithConstraints(modifier = Modifier.fillMaxSize().background(pageBg)) {
        val dual = maxWidth >= 720.dp
        val compactBar = dual || maxHeight < 480.dp || LocalDensity.current.fontScale > 1.5f
        top.yukonga.miuix.kmp.basic.Scaffold(
            // 底栏不走 Scaffold bottomBar（Scaffold 把它放在 x=0 且占位裁切内容），
            // 改为悬浮 overlay：内容在下、玻璃胶囊居中浮于其上（KernelSU 管理器
            // MainActivity 的 Box + align(BottomCenter) 居中模式）。
        ) { insets ->
            // 内容视口延伸到物理屏底：底边 inset 不留黑边，悬浮玻璃底栏浮于内容之上，
            // 各页面另以 96dp 底部内容预留保证滚到底时卡片停在栏上方。
            val layoutDirection = LocalLayoutDirection.current
            val contentInset = PaddingValues(
                top = insets.calculateTopPadding(),
                bottom = 0.dp,
                start = insets.calculateLeftPadding(layoutDirection),
                end = insets.calculateRightPadding(layoutDirection),
            )
            Box(
                modifier = Modifier
                    .fillMaxSize()
                    .padding(contentInset)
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
                                    title = if (app.runState == RunState.RUNNING)
                                        "提权 · 已用 ${app.elapsedText}"
                                    else "提权",
                                    subtitle = app.scheme.cveId,
                                    compactBar = compactBar,
                                    back = actions.onCloseRun,
                                    scroll = scrollOther,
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
            // 悬浮玻璃底栏（KernelSU 管理器 miuix 底栏同款实现）。
            if (!dual && !app.runScreenOpen) {
                Box(
                    modifier = Modifier
                        .fillMaxWidth()
                        .align(Alignment.BottomCenter),
                    contentAlignment = Alignment.BottomCenter,
                ) {
                    GlassNavigationBar(
                        items = listOf(
                            GlassNavigationItem(
                                icon = MiuixIcons.Symbol.HomeScreen.toImageVector(),
                                label = "主页",
                            ),
                            GlassNavigationItem(
                                icon = MiuixIcons.Symbol.Filter.toImageVector(),
                                label = "方案",
                            ),
                            GlassNavigationItem(
                                icon = MiuixIcons.Symbol.Settings.toImageVector(),
                                label = "设置",
                            ),
                        ),
                        selectedIndex = app.navTab,
                        onSelect = { actions.onNav(it) },
                        backdrop = null,
                        modifier = Modifier.widthIn(max = 400.dp),
                    )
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
) {
    // 返回按钮：MIUIx 原生实现（miuix 示例 component/BackNavigationIcon 的非玻璃分支）。
    val navigationIcon: @Composable () -> Unit = if (back != null) {
        { BackNavigationIcon(onClick = back) }
    } else {
        {}
    }
    if (compactBar) {
        SmallTopAppBar(
            title = title,
            defaultWindowInsetsPadding = false,
            navigationIcon = navigationIcon,
        )
    } else {
        TopAppBar(
            title = title,
            subtitle = subtitle.orEmpty(),
            defaultWindowInsetsPadding = false,
            navigationIcon = navigationIcon,
            scrollBehavior = scroll,
        )
    }
}

@Composable
private fun BackNavigationIcon(onClick: () -> Unit) {
    IconButton(onClick = onClick, modifier = Modifier.size(48.dp)) {
        Icon(
            modifier = Modifier.size(24.dp),
            painter = rememberSymbolPainter(MiuixIcons.Symbol.Back),
            contentDescription = "返回",
            tint = MiuixTheme.colorScheme.onBackground,
        )
    }
}
