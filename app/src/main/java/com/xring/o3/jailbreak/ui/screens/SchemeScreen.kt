package com.xring.o3.jailbreak.ui.screens

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.MaterialTheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.xring.o3.jailbreak.engine.CveScheme
import com.xring.o3.jailbreak.ui.AppActions
import com.xring.o3.jailbreak.ui.AppState
import com.xring.o3.jailbreak.ui.components.CveSchemeCard
import com.xring.o3.jailbreak.ui.components.VariantListCard
import top.yukonga.miuix.kmp.basic.Button
import top.yukonga.miuix.kmp.basic.ButtonDefaults
import top.yukonga.miuix.kmp.basic.Text
import top.yukonga.miuix.kmp.theme.MiuixTheme

/** 方案页：三个 CVE 方案选择 + KernelSU 管理器分支选择 + 提权入口。 */
@Composable
fun SchemeScreen(app: AppState, actions: AppActions) {
    LazyColumn(
        modifier = Modifier
            .fillMaxSize()
            .padding(horizontal = 12.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
        contentPadding = PaddingValues(top = 12.dp, bottom = 24.dp),
    ) {
        item {
            Text(
                text = "CVE 提权方案",
                fontSize = 22.sp,
                fontWeight = FontWeight.SemiBold,
                color = MiuixTheme.colorScheme.onSurface,
                modifier = Modifier.padding(top = 8.dp),
            )
        }
        items(CveScheme.entries.toList()) { scheme ->
            CveSchemeCard(
                scheme = scheme,
                selected = app.scheme == scheme,
                onSelect = { actions.onSelectScheme(scheme) },
            )
        }
        item {
            Text(
                text = "KernelSU 管理器分支 · ${app.scheme.managerNote}",
                fontSize = 15.sp,
                fontWeight = FontWeight.SemiBold,
                color = MiuixTheme.colorScheme.onSurface,
                modifier = Modifier.padding(top = 8.dp),
            )
        }
        item {
            VariantListCard(
                scheme = app.scheme,
                selected = app.variant,
                onSelect = actions.onSelectVariant,
            )
        }
        item {
            Button(
                onClick = actions.onOpenRun,
                modifier = Modifier.fillMaxWidth(),
                colors = ButtonDefaults.buttonColorsPrimary(),
            ) {
                Text(
                    text = "用 ${app.scheme.cveId} · ${app.variant.displayName} 提权",
                    modifier = Modifier.fillMaxWidth(),
                    textAlign = TextAlign.Center,
                )
            }
        }
    }
}
