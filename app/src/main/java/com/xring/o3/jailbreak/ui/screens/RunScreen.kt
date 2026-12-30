package com.xring.o3.jailbreak.ui.screens

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.xring.o3.jailbreak.ui.AppActions
import com.xring.o3.jailbreak.ui.AppState
import com.xring.o3.jailbreak.ui.RunState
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

/** 提权执行页：方案摘要 + 结果横幅 + P1/P2/P3 进度 + 启动按钮 + 日志终端。 */
@Composable
fun RunScreen(app: AppState, actions: AppActions) {
    Column(
        modifier = Modifier
            .fillMaxSize()
            .padding(horizontal = 12.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        // 结果横幅：MIUIx 原生卡片（成功绿底 / 失败错误容器），替代顶栏自定义状态 chip。
        when (app.runState) {
            RunState.SUCCESS -> {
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

            RunState.FAILED -> {
                WarningCard("提权失败：失败原因见终端日志；可更换方案后重试")
            }

            else -> {}
        }
        Card(modifier = Modifier.fillMaxWidth()) {
            Column(modifier = Modifier.padding(16.dp)) {
                Text(
                    text = "${app.scheme.displayName} · ${app.variant.displayName}",
                    fontSize = 17.sp,
                    fontWeight = FontWeight.SemiBold,
                )
                androidx.compose.foundation.layout.Spacer(Modifier.padding(top = 4.dp))
                Text(
                    text = app.scheme.primitive,
                    fontSize = 12.sp,
                    color = MiuixTheme.colorScheme.onSurfaceVariantSummary,
                )
                androidx.compose.foundation.layout.Spacer(Modifier.padding(top = 2.dp))
                Text(
                    text = "风险：${app.scheme.riskNote}",
                    fontSize = 12.sp,
                    color = MiuixTheme.colorScheme.onSurfaceVariantSummary,
                )
            }
        }
        StageProgressCard(app.stageStates)
        Button(
            onClick = actions.onStart,
            enabled = !app.busy,
            modifier = Modifier.fillMaxWidth(),
            colors = ButtonDefaults.buttonColorsPrimary(),
        ) {
            Text(
                text = when (app.runState) {
                    RunState.RUNNING -> "提权中…"
                    else -> "开始提权"
                },
                modifier = Modifier.fillMaxWidth(),
                textAlign = TextAlign.Center,
            )
        }
        Row(modifier = Modifier.fillMaxWidth()) {
            TextButton(text = "清空日志", onClick = actions.onClearLog)
            androidx.compose.foundation.layout.Spacer(Modifier.padding(end = 8.dp))
            TextButton(text = "复制日志", onClick = actions.onCopyLog)
        }
        TerminalPanel(app.logLines, Modifier.weight(1f).fillMaxWidth())
    }
}