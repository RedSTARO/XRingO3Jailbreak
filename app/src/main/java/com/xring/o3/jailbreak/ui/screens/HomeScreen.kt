package com.xring.o3.jailbreak.ui.screens

import android.os.Build
import android.os.Environment
import android.os.StatFs
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Info
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import com.xring.o3.jailbreak.engine.SUPPORTED_DEVICES
import com.xring.o3.jailbreak.engine.TARGET_KERNEL_HINT
import com.xring.o3.jailbreak.engine.blocked
import com.xring.o3.jailbreak.ui.AppActions
import com.xring.o3.jailbreak.ui.AppState
import com.xring.o3.jailbreak.ui.KsuManagerState
import com.xring.o3.jailbreak.ui.components.RootStatusCard
import com.xring.o3.jailbreak.ui.components.WarningCard
import com.xring.o3.jailbreak.ui.gallery.DeviceInfoSection
import com.xring.o3.jailbreak.ui.gallery.StorageCard
import top.yukonga.miuix.kmp.basic.BasicComponent
import top.yukonga.miuix.kmp.basic.Button
import top.yukonga.miuix.kmp.basic.ButtonDefaults
import top.yukonga.miuix.kmp.basic.Card
import top.yukonga.miuix.kmp.basic.Icon
import top.yukonga.miuix.kmp.basic.Text
import top.yukonga.miuix.kmp.basic.TextButton

/** 主页：KernelSU 状态卡（绿钩）+ 存储概览 + 设备信息 + 管理器卡 + 提权入口。 */
@Composable
fun HomeScreen(app: AppState, actions: AppActions) {
    val stat = runCatching { StatFs(Environment.getDataDirectory().absolutePath) }.getOrNull()
    LazyColumn(
        modifier = Modifier
            .fillMaxSize()
            .padding(horizontal = 12.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
        contentPadding = PaddingValues(top = 12.dp, bottom = 24.dp),
    ) {
        item {
            RootStatusCard(
                rootReady = app.rootReady,
                compat = app.compat,
                scheme = app.scheme,
                variant = app.variant,
                rootSummary = app.rootStatus.summary,
                onClick = actions.onOpenRun,
            )
        }
        if (app.compat.blocked) {
            item {
                WarningCard(
                    "当前内核 ${app.kernel} · 机型 ${Build.DEVICE}；需 *$TARGET_KERNEL_HINT 内核 + " +
                        SUPPORTED_DEVICES.joinToString("/") + " 等玄戒机型（含 O3 机型）",
                )
            }
        }
        if (app.showStorage && stat != null) {
            item {
                StorageCard(
                    usedBytes = stat.totalBytes - stat.freeBytes,
                    totalBytes = stat.totalBytes,
                )
            }
        }
        item {
            DeviceInfoSection(
                showIcons = app.showIcons,
                compactRows = app.compactRows,
                extraRows = listOf(
                    "SELinux" to if (app.rootStatus.selinuxEnforcing) "Enforcing" else "Permissive",
                    "Root 状态" to app.rootStatus.summary,
                ),
            )
        }
        item {
            Card(modifier = Modifier.fillMaxWidth()) {
                BasicComponent(
                    title = "${app.variant.displayName} 管理器",
                    summary = managerStateSummary(app.managerState, app.managerVersion, app.variant.managerVersion),
                    startAction = {
                        Icon(Icons.Rounded.Info, "管理器状态", modifier = Modifier.padding(end = 6.dp))
                    },
                    endActions = {
                        if (app.managerState != KsuManagerState.OK) {
                            TextButton(
                                text = "安装",
                                onClick = actions.onInstallManager,
                                colors = ButtonDefaults.textButtonColorsPrimary(),
                            )
                        }
                    },
                )
            }
        }
        item {
            Button(
                onClick = actions.onOpenRun,
                modifier = Modifier.fillMaxWidth(),
                colors = ButtonDefaults.buttonColorsPrimary(),
            ) {
                Text(
                    text = "开始提权 · ${app.scheme.cveId}",
                    modifier = Modifier.fillMaxWidth(),
                    textAlign = TextAlign.Center,
                )
            }
        }
    }
}

private fun managerStateSummary(state: KsuManagerState, version: String?, baseline: String): String =
    when (state) {
        KsuManagerState.OK -> "已安装 v$version"
        KsuManagerState.MISMATCH -> "已安装 v$version，与基准 v$baseline 不符"
        KsuManagerState.NOT_INSTALLED -> "未安装，可经系统安装器安装"
    }