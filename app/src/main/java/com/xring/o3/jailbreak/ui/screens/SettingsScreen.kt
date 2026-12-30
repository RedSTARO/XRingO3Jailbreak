package com.xring.o3.jailbreak.ui.screens

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalUriHandler
import androidx.compose.ui.unit.dp
import com.xring.o3.jailbreak.ui.AppActions
import com.xring.o3.jailbreak.ui.AppState
import com.xring.o3.jailbreak.ui.gallery.AboutCard
import com.xring.o3.jailbreak.ui.gallery.AppearanceCard
import com.xring.o3.jailbreak.ui.gallery.GalleryFirstHeading
import com.xring.o3.jailbreak.ui.gallery.GalleryHeading
import com.xring.o3.jailbreak.ui.gallery.GalleryHelpDialog
import com.xring.o3.jailbreak.ui.gallery.GalleryNextHeading
import com.xring.o3.jailbreak.ui.gallery.OverviewToggleCard
import top.yukonga.miuix.kmp.basic.Card
import top.yukonga.miuix.kmp.basic.SmallTitle
import top.yukonga.miuix.kmp.preference.SwitchPreference

/** 设置页——DeviceGallery 模板的展示层设计：外观/概览开关 + 调试 + 关于。 */
@Composable
fun SettingsScreen(app: AppState, actions: AppActions) {
    val uriHandler = LocalUriHandler.current
    var help by rememberSaveable { mutableStateOf(false) }
    LazyColumn(
        modifier = Modifier
            .fillMaxSize()
            .padding(horizontal = 12.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
        contentPadding = PaddingValues(top = 12.dp, bottom = 24.dp),
    ) {
        item {
            AppearanceCard(
                themeMode = app.themeMode,
                onThemeMode = actions.onSelectThemeMode,
                compactRows = app.compactRows,
                onCompactRows = actions.onSelectCompactRows,
            )
        }
        item {
            SmallTitle("概览", GalleryHeading, insideMargin = GalleryNextHeading)
        }
        item {
            OverviewToggleCard(
                showIcons = app.showIcons,
                onShowIcons = actions.onSelectShowIcons,
                showStorage = app.showStorage,
                onShowStorage = actions.onSelectShowStorage,
            )
        }
        item {
            SmallTitle("调试", GalleryHeading, insideMargin = GalleryFirstHeading)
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
            SmallTitle("关于", GalleryHeading, insideMargin = GalleryNextHeading)
        }
        item {
            AboutCard(
                onHelp = { help = true },
                onUiLib = { uriHandler.openUri("https://github.com/compose-miuix-ui/miuix") },
                onKernelsu = { uriHandler.openUri("https://github.com/tiann/KernelSU") },
                onReference = { uriHandler.openUri("https://github.com/ChaYeWuu/xring-CVE-2026-98260-OS4.0") },
            )
        }
    }
    GalleryHelpDialog(show = help, onDismiss = { help = false })
}