package com.xring.o3.jailbreak.ui

import androidx.activity.compose.BackHandler
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.ArrowBack
import androidx.compose.material.icons.rounded.Home
import androidx.compose.material.icons.rounded.ListAlt
import androidx.compose.material.icons.rounded.Settings
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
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
import top.yukonga.miuix.kmp.basic.Text
import top.yukonga.miuix.kmp.basic.TopAppBar
import top.yukonga.miuix.kmp.theme.MiuixTheme

/**
 * 应用外壳——统一 KernelSU 管理器风格（session-4b27527a 的外观结论）：
 * 纯黑/纯白页面背景 + 独立灰卡片、大标题融入页面、单色图标、蓝色控件、
 * 浮动导航栏；明暗两套主题同构。
 */
@Composable
fun AppShell(app: AppState, actions: AppActions) {
    BackHandler(enabled = app.runScreenOpen) { actions.onCloseRun() }
    val pageBg = xringPageBackground()
    Column(
        modifier = Modifier
            .fillMaxSize()
            .background(pageBg),
    ) {
        TopAppBar(
            title = "XRingO3 提权",
            largeTitle = "XRingO3 提权",
            subtitle = if (app.runScreenOpen) app.scheme.cveId else statusLine(app),
            color = pageBg,
            navigationIcon = {
                if (app.runScreenOpen) {
                    Icon(
                        imageVector = Icons.AutoMirrored.Rounded.ArrowBack,
                        contentDescription = "返回",
                        modifier = Modifier
                            .padding(start = 4.dp)
                            .size(24.dp)
                            .clickable(onClick = actions.onCloseRun),
                    )
                }
            },
            actions = { StatusChip(app.runState) },
        )
        Box(modifier = Modifier.weight(1f).fillMaxWidth()) {
            when {
                app.runScreenOpen -> RunScreen(app, actions)
                app.navTab == 0 -> HomeScreen(app, actions)
                app.navTab == 1 -> SchemeScreen(app, actions)
                else -> SettingsScreen(app, actions)
            }
        }
        FloatingNavigationBar {
            NavigationItems(app, actions)
        }
    }
}

@Composable
private fun NavigationItems(app: AppState, actions: AppActions) {
    val onHome = app.navTab == 0 && !app.runScreenOpen
    val onScheme = app.navTab == 1 && !app.runScreenOpen
    val onSettings = app.navTab == 2 && !app.runScreenOpen
    FloatingNavigationBarItem(
        selected = onHome,
        onClick = { actions.onNav(0) },
        icon = Icons.Rounded.Home,
        label = "主页",
    )
    FloatingNavigationBarItem(
        selected = onScheme,
        onClick = { actions.onNav(1) },
        icon = Icons.Rounded.ListAlt,
        label = "方案",
    )
    FloatingNavigationBarItem(
        selected = onSettings,
        onClick = { actions.onNav(2) },
        icon = Icons.Rounded.Settings,
        label = "设置",
    )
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