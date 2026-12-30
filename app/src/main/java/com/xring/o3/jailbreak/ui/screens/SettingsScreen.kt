package com.xring.o3.jailbreak.ui.screens

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalUriHandler
import androidx.compose.ui.unit.dp
import com.xring.o3.jailbreak.ui.AppActions
import com.xring.o3.jailbreak.ui.AppState
import top.yukonga.miuix.kmp.basic.Card
import top.yukonga.miuix.kmp.basic.HorizontalDivider
import top.yukonga.miuix.kmp.basic.Text
import top.yukonga.miuix.kmp.preference.ArrowPreference
import top.yukonga.miuix.kmp.preference.SwitchPreference
import top.yukonga.miuix.kmp.theme.MiuixTheme
import androidx.compose.foundation.layout.Column
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.sp

/** 设置页：UI 预览开关 + 关于与参考链接。 */
@Composable
fun SettingsScreen(app: AppState, actions: AppActions) {
    val uriHandler = LocalUriHandler.current
    LazyColumn(
        modifier = Modifier
            .fillMaxSize()
            .padding(horizontal = 12.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
        contentPadding = PaddingValues(top = 12.dp, bottom = 24.dp),
    ) {
        item {
            Text(
                text = "调试",
                fontSize = 22.sp,
                fontWeight = FontWeight.SemiBold,
                color = MiuixTheme.colorScheme.onSurface,
                modifier = Modifier.padding(top = 8.dp),
            )
        }
        item {
            Card(modifier = Modifier.fillMaxWidth()) {
                SwitchPreference(
                    checked = app.simulateRooted,
                    onCheckedChange = actions.onToggleSimulateRooted,
                    title = "模拟已提权状态",
                    summary = "仅 UI 预览：主页强制显示绿钩，不影响真实提权链",
                )
            }
        }
        item {
            Card(modifier = Modifier.fillMaxWidth()) {
                ArrowPreference(
                    title = "关于本应用",
                    summary = "XRingO3Jailbreak · 运行时内核漏洞利用 + 热加载 KernelSU LKM · 临时 root 重启即失效",
                )
                HorizontalDivider()
                ArrowPreference(
                    title = "UI 库",
                    summary = "compose-miuix-ui/miuix（KernelSU 管理器同款）",
                    onClick = { uriHandler.openUri("https://github.com/compose-miuix-ui/miuix") },
                )
                ArrowPreference(
                    title = "KernelSU",
                    summary = "tiann/KernelSU",
                    onClick = { uriHandler.openUri("https://github.com/tiann/KernelSU") },
                )
                ArrowPreference(
                    title = "参考实现",
                    summary = "ChaYeWuu 三 CVE 仓库（98260 / 99491 / 143204）",
                    onClick = { uriHandler.openUri("https://github.com/ChaYeWuu/xring-CVE-2026-98260-OS4.0") },
                )
            }
        }
    }
}
