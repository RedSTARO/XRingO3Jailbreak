package com.xring.o3.jailbreak.ui.screens

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import com.xring.o3.jailbreak.ui.AppActions
import com.xring.o3.jailbreak.ui.AppState
import com.xring.o3.jailbreak.ui.RunState
import com.xring.o3.jailbreak.ui.ShizukuState
import com.xring.o3.jailbreak.ui.hint
import com.xring.o3.jailbreak.ui.label
import com.xring.o3.jailbreak.ui.components.StageProgressCard
import com.xring.o3.jailbreak.ui.components.TerminalPanel
import com.xring.o3.jailbreak.ui.components.WarningCard
import com.xring.o3.jailbreak.ui.theme.xringStatusColors
import top.yukonga.miuix.kmp.basic.BasicComponent
import top.yukonga.miuix.kmp.basic.Button
import top.yukonga.miuix.kmp.basic.ButtonDefaults
import top.yukonga.miuix.kmp.basic.Card
import top.yukonga.miuix.kmp.basic.CardDefaults
import top.yukonga.miuix.kmp.basic.Text
import top.yukonga.miuix.kmp.basic.TextButton
import top.yukonga.miuix.kmp.theme.MiuixTheme

/**
 * 提权执行页：整页可滚动 miuix 列表——方案卡 + 阶段卡 + 启动按钮 +
 * 按钮下方的结果横幅 + 固定高度日志卡（头部清空/复制按钮带间距）。
 */
@Composable
fun RunScreen(app: AppState, actions: AppActions) {
    LazyColumn(
        modifier = Modifier
            .fillMaxSize()
            .padding(horizontal = 12.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
        contentPadding = PaddingValues(top = 12.dp, bottom = 24.dp),
    ) {
        // 方案摘要：miuix BasicComponent 卡行。
        item {
            Card(modifier = Modifier.fillMaxWidth()) {
                BasicComponent(
                    title = "${app.scheme.displayName} · ${app.variant.displayName}",
                    summary = "${app.scheme.primitive}\n风险：${app.scheme.riskNote}",
                )
            }
        }
        // 已修复内核提示：该方案在此内核竞态窗口关闭，禁用并提示更换方案。
        if (app.schemeKernelFixed(app.scheme)) {
            item {
                WarningCard(
                    "${app.scheme.cveId} 在该内核已修复（de_thread 后立即清理 POSIX timers），" +
                        "竞态窗口关闭；请更换方案",
                )
            }
        }
        // P1 → P2 → P3 阶段卡（miuix 行 + MIUIx 符号状态图标）。
        item {
            StageProgressCard(app.stageStates, modifier = Modifier.fillMaxWidth())
        }
        // Shizuku 授权：98260 / 99491 / 64560 需 shell 域（tracefs kprobe + slabinfo
        // 在 App 域被 SELinux 拒绝），未授权时给出状态与授权按钮。
        if (app.scheme.needsShellDomain && app.shizukuState != ShizukuState.GRANTED) {
            item {
                Card(modifier = Modifier.fillMaxWidth()) {
                    BasicComponent(
                        title = app.shizukuState.label(),
                        summary = app.shizukuState.hint(),
                        endActions = {
                            TextButton(text = "请求授权", onClick = actions.onRequestShizuku)
                        },
                    )
                }
            }
        }
        item {
            Button(
                onClick = actions.onStart,
                enabled = !app.busy && !app.schemeKernelFixed(app.scheme),
                modifier = Modifier.fillMaxWidth(),
                colors = ButtonDefaults.buttonColorsPrimary(),
            ) {
                Text(
                    text = when (app.runState) {
                        RunState.RUNNING -> "提权中… 已用 ${app.elapsedText}"
                        else -> "开始提权"
                    },
                    modifier = Modifier.fillMaxWidth(),
                    textAlign = TextAlign.Center,
                )
            }
        }
        // 结果横幅置于启动按钮下方：成功绿底卡 / 失败错误容器卡。
        if (app.runState == RunState.SUCCESS) {
            item {
                Card(
                    modifier = Modifier.fillMaxWidth(),
                    colors = CardDefaults.defaultColors(
                        xringStatusColors().readyBg,
                        MiuixTheme.colorScheme.onSurfaceContainer,
                    ),
                ) {
                    BasicComponent(
                        title = "提权成功",
                        summary = "${app.rootStatus.summary} · 重启即失效，需重新提权",
                    )
                }
            }
        }
        if (app.runState == RunState.FAILED) {
            item {
                WarningCard("提权失败：失败原因见终端日志；可更换方案后重试")
            }
        }
        // 日志卡：固定高度终端保证可读可滚动；头部清空/复制按钮带间距。
        item {
            Card(modifier = Modifier.fillMaxWidth()) {
                Column {
                    BasicComponent(
                        title = "提权日志",
                        summary = if (app.logLines.isEmpty()) {
                            "暂无日志，点击「开始提权」后实时输出"
                        } else {
                            "${app.logLines.size} 行 · 终端实时输出"
                        },
                        endActions = {
                            Row(
                                verticalAlignment = Alignment.CenterVertically,
                            ) {
                                TextButton(text = "清空日志", onClick = actions.onClearLog)
                                Spacer(Modifier.width(8.dp))
                                TextButton(text = "复制日志", onClick = actions.onCopyLog)
                            }
                        },
                    )
                    TerminalPanel(
                        app.logLines,
                        Modifier
                            .fillMaxWidth()
                            .height(280.dp)
                            .padding(start = 12.dp, end = 12.dp, bottom = 12.dp),
                    )
                }
            }
        }
    }
}
