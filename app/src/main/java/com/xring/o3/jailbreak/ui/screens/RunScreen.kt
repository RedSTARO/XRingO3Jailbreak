package com.xring.o3.jailbreak.ui.screens

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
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

/** 提权执行页：全 miuix 组件布局——结果横幅 + 方案卡 + 阶段卡 + 启动按钮 + 日志卡。 */
@Composable
fun RunScreen(app: AppState, actions: AppActions) {
    Column(
        modifier = Modifier
            .fillMaxSize()
            .padding(horizontal = 12.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        // 结果横幅：miuix 原生卡片（成功绿底 / 失败错误容器）。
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
        // 方案摘要：miuix BasicComponent 卡行。
        Card(modifier = Modifier.fillMaxWidth()) {
            BasicComponent(
                title = "${app.scheme.displayName} · ${app.variant.displayName}",
                summary = "${app.scheme.primitive}\n风险：${app.scheme.riskNote}",
            )
        }
        // P1 → P2 → P3 阶段卡（miuix 行 + MIUIx 符号状态图标）。
        StageProgressCard(app.stageStates, modifier = Modifier.fillMaxWidth())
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
        // 日志卡：miuix BasicComponent 头部（行数 + 清空/复制）+ Surface 终端容器。
        Card(modifier = Modifier.fillMaxWidth().weight(1f)) {
            Column {
                BasicComponent(
                    title = "提权日志",
                    summary = if (app.logLines.isEmpty()) {
                        "暂无日志，点击「开始提权」后实时输出"
                    } else {
                        "${app.logLines.size} 行 · 终端实时输出"
                    },
                    endActions = {
                        TextButton(text = "清空日志", onClick = actions.onClearLog)
                        TextButton(text = "复制日志", onClick = actions.onCopyLog)
                    },
                )
                TerminalPanel(
                    app.logLines,
                    Modifier
                        .fillMaxWidth()
                        .weight(1f)
                        .padding(start = 12.dp, end = 12.dp, bottom = 12.dp),
                )
            }
        }
    }
}