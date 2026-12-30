package com.xring.o3.jailbreak.ui.components

import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.xring.o3.jailbreak.engine.StagePhase
import com.xring.o3.jailbreak.engine.StageState
import com.xring.o3.jailbreak.ui.theme.XringGreenCheck
import top.yukonga.miuix.kmp.basic.Card
import top.yukonga.miuix.kmp.basic.Icon
import top.yukonga.miuix.kmp.basic.Text
import top.yukonga.miuix.kmp.theme.MiuixTheme
import top.yukonga.miuix.kmp.icon.MiuixIcons
import top.yukonga.miuix.kmp.icon.symbol.CheckmarkWithCircleBottom
import top.yukonga.miuix.kmp.icon.symbol.Error1
import top.yukonga.miuix.kmp.icon.symbol.MoreCircle
import top.yukonga.miuix.kmp.icon.symbol.Timer
import top.yukonga.miuix.kmp.symbol.VariableSymbol
import top.yukonga.miuix.kmp.symbol.rememberSymbolPainter

/** P1 → P2 → P3 阶段进度卡。 */
@Composable
fun StageProgressCard(states: Map<StagePhase, StageState>, modifier: Modifier = Modifier) {
    Card(modifier = modifier.fillMaxWidth()) {
        Column(modifier = Modifier.padding(vertical = 8.dp)) {
            StagePhase.entries.forEach { phase ->
                StageRow(phase, states[phase] ?: StageState.PENDING)
            }
        }
    }
}

@Composable
private fun StageRow(phase: StagePhase, state: StageState) {
    val icon: VariableSymbol
    val tint: Color
    when (state) {
        StageState.DONE -> {
            icon = MiuixIcons.Symbol.CheckmarkWithCircleBottom
            tint = XringGreenCheck
        }
        StageState.FAILED -> {
            icon = MiuixIcons.Symbol.Error1
            tint = Color(0xFFF87171)
        }
        StageState.ACTIVE -> {
            icon = MiuixIcons.Symbol.Timer
            tint = Color(0xFFF5A623)
        }
        StageState.PENDING -> {
            icon = MiuixIcons.Symbol.MoreCircle
            tint = Color(0xFF9CA3AF)
        }
    }
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .padding(horizontal = 16.dp, vertical = 10.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Icon(
            painter = rememberSymbolPainter(icon),
            contentDescription = null,
            modifier = Modifier
                .padding(end = 12.dp)
                .size(24.dp),
            tint = tint,
        )
        Column {
            Text(text = phase.title, fontSize = 15.sp, fontWeight = FontWeight.Medium)
            Text(
                text = phase.detail,
                fontSize = 12.sp,
                color = MiuixTheme.colorScheme.onSurfaceVariantSummary,
                modifier = Modifier.padding(top = 2.dp),
            )
        }
    }
}
