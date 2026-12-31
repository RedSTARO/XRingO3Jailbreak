package com.xring.o3.jailbreak.ui.components

import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.xring.o3.jailbreak.engine.CveScheme
import com.xring.o3.jailbreak.ui.theme.xringStatusColors
import top.yukonga.miuix.kmp.basic.BasicComponent
import top.yukonga.miuix.kmp.basic.Card
import top.yukonga.miuix.kmp.basic.CardDefaults
import top.yukonga.miuix.kmp.basic.RadioButton
import top.yukonga.miuix.kmp.basic.Text
import top.yukonga.miuix.kmp.basic.TextButton
import top.yukonga.miuix.kmp.theme.MiuixTheme
import top.yukonga.miuix.kmp.utils.PressFeedbackType

/** CVE 方案选择卡：选中时绿底，选择控件用 MIUIx 原生 RadioButton。disabled 时灰显并提示（如 98260 已修复内核）。 */
@Composable
fun CveSchemeCard(
    scheme: CveScheme,
    selected: Boolean,
    onSelect: () -> Unit,
    disabled: Boolean = false,
    disabledNote: String? = null,
) {
    val statusColors = xringStatusColors()
    val active = selected && !disabled
    Card(
        modifier = Modifier.fillMaxWidth(),
        colors = if (active) {
            CardDefaults.defaultColors(
                statusColors.readyBg,
                MiuixTheme.colorScheme.onSurfaceContainer,
            )
        } else {
            CardDefaults.defaultColors()
        },
        onClick = { if (!disabled) onSelect() },
        showIndication = !disabled,
        pressFeedbackType = PressFeedbackType.Tilt,
    ) {
        Row(
            modifier = Modifier.padding(16.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            RadioButton(
                selected = active,
                onClick = null,
                modifier = Modifier.padding(end = 12.dp),
            )
            Column {
                Text(
                    text = buildString {
                        append("${scheme.displayName}（${scheme.cveId}）")
                        if (disabled) append(" · 已修复")
                    },
                    fontSize = 16.sp,
                    fontWeight = FontWeight.SemiBold,
                    color = if (disabled) MiuixTheme.colorScheme.onSurfaceVariantSummary
                    else MiuixTheme.colorScheme.onSurface,
                )
                Spacer(Modifier.height(4.dp))
                Text(
                    text = scheme.primitive,
                    fontSize = 12.sp,
                    color = MiuixTheme.colorScheme.onSurfaceVariantSummary,
                )
                Spacer(Modifier.height(2.dp))
                Text(
                    text = if (disabled && disabledNote != null) disabledNote
                    else "风险：${scheme.riskNote}",
                    fontSize = 12.sp,
                    color = MiuixTheme.colorScheme.onSurfaceVariantSummary,
                )
            }
        }
    }
}

/**
 * 内核模块选择卡（管理器固定为官方 KernelSU）：内置模块与自定义 .ko 二选一，
 * 控件全部 MIUIx 原生（RadioButton / BasicComponent / TextButton）。
 * 点内置行 = 恢复内置；点自定义行或「选择…」= 打开系统文件选择器。
 */
@Composable
fun ModuleCard(
    customModuleName: String?,
    builtinLabel: String,
    onPick: () -> Unit,
    onClear: () -> Unit,
    modifier: Modifier = Modifier,
) {
    Card(modifier = modifier.fillMaxWidth()) {
        Column(modifier = Modifier.padding(vertical = 4.dp)) {
            BasicComponent(
                title = "内置官方 KernelSU",
                summary = "$builtinLabel · 官方构建",
                startAction = {
                    RadioButton(
                        selected = customModuleName == null,
                        onClick = null,
                        modifier = Modifier.padding(end = 6.dp),
                    )
                },
                onClick = { if (customModuleName != null) onClear() },
            )
            BasicComponent(
                title = "自定义 .ko",
                summary = customModuleName ?: "未选择 · 点按从文件选择器添加",
                startAction = {
                    RadioButton(
                        selected = customModuleName != null,
                        onClick = null,
                        modifier = Modifier.padding(end = 6.dp),
                    )
                },
                endActions = {
                    if (customModuleName != null) {
                        TextButton(text = "清除", onClick = onClear)
                    }
                },
                onClick = onPick,
            )
        }
    }
}
