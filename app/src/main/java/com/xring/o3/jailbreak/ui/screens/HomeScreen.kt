package com.xring.o3.jailbreak.ui.screens

import android.os.Build
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Android
import androidx.compose.material.icons.rounded.Fingerprint
import androidx.compose.material.icons.rounded.Info
import androidx.compose.material.icons.rounded.Memory
import androidx.compose.material.icons.rounded.PhoneAndroid
import androidx.compose.material.icons.rounded.Security
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.xring.o3.jailbreak.engine.SUPPORTED_DEVICES
import com.xring.o3.jailbreak.engine.TARGET_KERNEL_HINT
import com.xring.o3.jailbreak.engine.blocked
import com.xring.o3.jailbreak.ui.AppActions
import com.xring.o3.jailbreak.ui.AppState
import com.xring.o3.jailbreak.ui.KsuManagerState
import com.xring.o3.jailbreak.ui.components.InfoRow
import com.xring.o3.jailbreak.ui.components.RootStatusCard
import com.xring.o3.jailbreak.ui.components.SystemInfoCard
import com.xring.o3.jailbreak.ui.components.WarningCard
import com.xring.o3.jailbreak.ui.theme.XringGreenCheck
import top.yukonga.miuix.kmp.basic.BasicComponent
import top.yukonga.miuix.kmp.basic.Button
import top.yukonga.miuix.kmp.basic.ButtonDefaults
import top.yukonga.miuix.kmp.basic.Card
import top.yukonga.miuix.kmp.basic.Icon
import top.yukonga.miuix.kmp.basic.Text
import top.yukonga.miuix.kmp.basic.TextButton

/** 主页：状态卡（绿钩）+ 警告卡 + 系统信息卡 + 管理器卡 + 提权入口。 */
@Composable
fun HomeScreen(app: AppState, actions: AppActions) {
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
                    "当前内核=${app.kernel} 机型=${Build.DEVICE}；需 *$TARGET_KERNEL_HINT 内核 + " +
                        SUPPORTED_DEVICES.joinToString("/") + " 等玄戒机型（含 O3 机型）",
                )
            }
        }
        item {
            SystemInfoCard(
                rows = listOf(
                    InfoRow(Icons.Rounded.Memory, "内核", app.kernel),
                    InfoRow(Icons.Rounded.PhoneAndroid, "机型", "${Build.MODEL}（${Build.DEVICE}）"),
                    InfoRow(Icons.Rounded.Android, "系统", "Android ${Build.VERSION.RELEASE}（SDK ${Build.VERSION.SDK_INT}）"),
                    InfoRow(Icons.Rounded.Security, "SELinux", if (app.rootStatus.selinuxEnforcing) "Enforcing" else "Permissive"),
                    InfoRow(Icons.Rounded.Fingerprint, "Root 状态", app.rootStatus.summary),
                ),
            )
        }
        item {
            Card(modifier = Modifier.fillMaxWidth()) {
                BasicComponent(
                    title = "${app.variant.displayName} 管理器",
                    summary = managerStateSummary(app.managerState, app.managerVersion, app.variant.managerVersion),
                    startAction = {
                        Icon(
                            Icons.Rounded.Info,
                            "管理器状态",
                            modifier = Modifier.padding(end = 6.dp),
                            tint = if (app.managerState == KsuManagerState.OK) XringGreenCheck else androidx.compose.ui.graphics.Color.Unspecified,
                        )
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
