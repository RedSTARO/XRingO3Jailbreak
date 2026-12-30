package com.xring.o3.jailbreak.ui.components

import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.xring.o3.jailbreak.ui.theme.TerminalColors
import top.yukonga.miuix.kmp.basic.BasicComponent
import top.yukonga.miuix.kmp.basic.BasicComponentDefaults
import top.yukonga.miuix.kmp.basic.Card
import top.yukonga.miuix.kmp.basic.CardDefaults
import top.yukonga.miuix.kmp.basic.Icon
import top.yukonga.miuix.kmp.basic.Text
import top.yukonga.miuix.kmp.theme.MiuixTheme
import top.yukonga.miuix.kmp.utils.PressFeedbackType

data class InfoRow(val icon: ImageVector, val title: String, val content: String)

/** 系统信息卡（图标 + 标题 + 内容，与 KernelSU 管理器 InfoCard 同构）。 */
@Composable
fun SystemInfoCard(rows: List<InfoRow>, modifier: Modifier = Modifier) {
    Card(modifier = modifier.fillMaxWidth()) {
        Column(modifier = Modifier.padding(16.dp)) {
            rows.forEachIndexed { index, row ->
                InfoText(row, bottomPadding = if (index == rows.lastIndex) 0.dp else 20.dp)
            }
        }
    }
}

@Composable
private fun InfoText(row: InfoRow, bottomPadding: Dp) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .padding(bottom = bottomPadding),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Icon(
            imageVector = row.icon,
            contentDescription = row.title,
            modifier = Modifier
                .padding(end = 12.dp)
                .size(24.dp),
        )
        Column {
            Text(
                text = row.title,
                fontSize = 15.sp,
                fontWeight = FontWeight.Medium,
            )
            Text(
                text = row.content,
                fontSize = 13.sp,
                color = MiuixTheme.colorScheme.onSurfaceVariantSummary,
                modifier = Modifier.padding(top = 2.dp),
            )
        }
    }
}

/** 警告卡（错误容器底色，可选点击）。 */
@Composable
fun WarningCard(message: String, onClick: (() -> Unit)? = null) {
    Card(
        modifier = Modifier.fillMaxWidth(),
        colors = CardDefaults.defaultColors(
            MiuixTheme.colorScheme.errorContainer,
            MiuixTheme.colorScheme.onErrorContainer,
        ),
        onClick = onClick,
        showIndication = onClick != null,
        pressFeedbackType = PressFeedbackType.Tilt,
    ) {
        BasicComponent(
            title = message,
            titleColor = BasicComponentDefaults.titleColor(MiuixTheme.colorScheme.onErrorContainer),
        )
    }
}
