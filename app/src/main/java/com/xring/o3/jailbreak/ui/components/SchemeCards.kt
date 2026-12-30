package com.xring.o3.jailbreak.ui.components

import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.CheckCircle
import androidx.compose.material.icons.rounded.RadioButtonUnchecked
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.xring.o3.jailbreak.engine.CveScheme
import com.xring.o3.jailbreak.engine.KsuManagerVariant
import com.xring.o3.jailbreak.ui.theme.XringGreenCheck
import com.xring.o3.jailbreak.ui.theme.xringStatusColors
import top.yukonga.miuix.kmp.basic.BasicComponent
import top.yukonga.miuix.kmp.basic.Card
import top.yukonga.miuix.kmp.basic.CardDefaults
import top.yukonga.miuix.kmp.basic.Icon
import top.yukonga.miuix.kmp.basic.Text
import top.yukonga.miuix.kmp.theme.MiuixTheme
import top.yukonga.miuix.kmp.utils.PressFeedbackType

/** CVE 方案选择卡：选中时绿底 + 绿钩，与主页状态卡同一视觉语言。 */
@Composable
fun CveSchemeCard(scheme: CveScheme, selected: Boolean, onSelect: () -> Unit) {
    val statusColors = xringStatusColors()
    Card(
        modifier = Modifier.fillMaxWidth(),
        colors = if (selected) {
            CardDefaults.defaultColors(
                statusColors.readyBg,
                MiuixTheme.colorScheme.onSurfaceContainer,
            )
        } else {
            CardDefaults.defaultColors()
        },
        onClick = onSelect,
        showIndication = true,
        pressFeedbackType = PressFeedbackType.Tilt,
    ) {
        Row(
            modifier = Modifier.padding(16.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Icon(
                imageVector = if (selected) Icons.Rounded.CheckCircle else Icons.Rounded.RadioButtonUnchecked,
                contentDescription = null,
                modifier = Modifier
                    .padding(end = 12.dp)
                    .size(26.dp),
                tint = if (selected) XringGreenCheck else MiuixTheme.colorScheme.onSurfaceVariantSummary,
            )
            Column {
                Text(
                    text = "${scheme.displayName}（${scheme.cveId}）",
                    fontSize = 16.sp,
                    fontWeight = FontWeight.SemiBold,
                )
                Spacer(Modifier.height(4.dp))
                Text(
                    text = scheme.primitive,
                    fontSize = 12.sp,
                    color = MiuixTheme.colorScheme.onSurfaceVariantSummary,
                )
                Spacer(Modifier.height(2.dp))
                Text(
                    text = "风险：${scheme.riskNote}",
                    fontSize = 12.sp,
                    color = MiuixTheme.colorScheme.onSurfaceVariantSummary,
                )
            }
        }
    }
}

/** KernelSU 管理器分支选择列表（按方案可用性过滤）。 */
@Composable
fun VariantListCard(
    scheme: CveScheme,
    selected: KsuManagerVariant,
    onSelect: (KsuManagerVariant) -> Unit,
    modifier: Modifier = Modifier,
) {
    Card(modifier = modifier.fillMaxWidth()) {
        Column(modifier = Modifier.padding(vertical = 4.dp)) {
            scheme.variants.forEach { variant ->
                BasicComponent(
                    title = variant.displayName,
                    summary = variant.note,
                    startAction = {
                        Icon(
                            imageVector = if (variant == selected) {
                                Icons.Rounded.CheckCircle
                            } else {
                                Icons.Rounded.RadioButtonUnchecked
                            },
                            contentDescription = null,
                            modifier = Modifier
                                .padding(end = 6.dp)
                                .size(20.dp),
                            tint = if (variant == selected) {
                                XringGreenCheck
                            } else {
                                MiuixTheme.colorScheme.onSurfaceVariantSummary
                            },
                        )
                    },
                    onClick = { onSelect(variant) },
                )
            }
        }
    }
}
