package com.xring.o3.jailbreak.ui.components

import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.IntrinsicSize
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.offset
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.CheckCircleOutline
import androidx.compose.material.icons.rounded.ErrorOutline
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.xring.o3.jailbreak.engine.CveScheme
import com.xring.o3.jailbreak.engine.DeviceCompat
import com.xring.o3.jailbreak.engine.KsuManagerVariant
import com.xring.o3.jailbreak.engine.TARGET_KERNEL_HINT
import com.xring.o3.jailbreak.engine.blocked
import com.xring.o3.jailbreak.ui.theme.XringGreenCheck
import com.xring.o3.jailbreak.ui.theme.xringStatusColors
import top.yukonga.miuix.kmp.basic.BasicComponent
import top.yukonga.miuix.kmp.basic.BasicComponentDefaults
import top.yukonga.miuix.kmp.basic.Card
import top.yukonga.miuix.kmp.basic.CardDefaults
import top.yukonga.miuix.kmp.basic.Icon
import top.yukonga.miuix.kmp.basic.Text
import top.yukonga.miuix.kmp.theme.MiuixTheme
import top.yukonga.miuix.kmp.utils.PressFeedbackType

/**
 * 主页状态卡——统一 KernelSU 管理器风格：就绪时绿底卡片 + 大绿钩
 * （CheckCircleOutline 110dp，#36D167，与 HomeMiuix.kt 的 StatusCard 对齐）。
 */
@Composable
fun RootStatusCard(
    rootReady: Boolean,
    compat: DeviceCompat,
    scheme: CveScheme,
    variant: KsuManagerVariant,
    rootSummary: String,
    onClick: () -> Unit,
) {
    when {
        // 模拟已提权是 UI 预览开关：即便内核闸门不符也强制显示绿钩。
        rootReady -> {
            val statusColors = xringStatusColors()
            Card(
                modifier = Modifier.fillMaxWidth(),
                insideMargin = PaddingValues(0.dp),
                colors = CardDefaults.defaultColors(
                    color = statusColors.readyBg,
                    contentColor = MiuixTheme.colorScheme.onSurfaceContainer,
                ),
                onClick = onClick,
                showIndication = true,
                pressFeedbackType = PressFeedbackType.Tilt,
            ) {
                // 圆环绿钩在卡片右下角裁切（对齐 KernelSU v3.3.2 真机效果）。
                Box(
                    modifier = Modifier
                        .fillMaxWidth()
                        .height(IntrinsicSize.Min)
                        .clip(RoundedCornerShape(CardDefaults.CornerRadius)),
                ) {
                    Box(
                        modifier = Modifier
                            .fillMaxSize()
                            .offset(27.dp, 31.dp),
                        contentAlignment = Alignment.BottomEnd,
                    ) {
                        Icon(
                            modifier = Modifier.size(110.dp),
                            imageVector = Icons.Rounded.CheckCircleOutline,
                            tint = XringGreenCheck,
                            contentDescription = null,
                        )
                    }
                    Column(modifier = Modifier.fillMaxSize().padding(16.dp, 14.dp)) {
                        Text(
                            text = "临时 Root 工作中",
                            fontSize = 22.sp,
                            fontWeight = FontWeight.SemiBold,
                        )
                        Spacer(Modifier.height(2.dp))
                        Text(
                            text = "${scheme.cveId} · ${variant.displayName} · LKM 热加载",
                            fontSize = 15.sp,
                        )
                        Spacer(Modifier.height(2.dp))
                        Text(
                            text = rootSummary,
                            fontSize = 13.sp,
                            color = MiuixTheme.colorScheme.onSurfaceVariantSummary,
                        )
                        Spacer(Modifier.height(2.dp))
                        Text(
                            text = "重启即失效，需重新提权",
                            fontSize = 12.sp,
                            color = MiuixTheme.colorScheme.onSurfaceVariantSummary,
                        )
                    }
                }
            }
        }

        compat.blocked -> {
            Card(
                modifier = Modifier.fillMaxWidth(),
                colors = CardDefaults.defaultColors(
                    MiuixTheme.colorScheme.errorContainer,
                    MiuixTheme.colorScheme.onErrorContainer,
                ),
                onClick = onClick,
                showIndication = true,
                pressFeedbackType = PressFeedbackType.Tilt,
            ) {
                BasicComponent(
                    title = "内核/机型不符",
                    titleColor = BasicComponentDefaults.titleColor(MiuixTheme.colorScheme.onErrorContainer),
                    summary = "需 *$TARGET_KERNEL_HINT 内核 + violin/jinghu/dijun 等玄戒机型",
                    summaryColor = BasicComponentDefaults.summaryColor(MiuixTheme.colorScheme.onErrorContainer),
                    startAction = {
                        Icon(
                            Icons.Rounded.ErrorOutline,
                            "内核/机型不符",
                            modifier = Modifier.padding(end = 16.dp),
                        )
                    },
                )
            }
        }

        else -> {
            Card(
                modifier = Modifier.fillMaxWidth(),
                onClick = onClick,
                showIndication = true,
                pressFeedbackType = PressFeedbackType.Tilt,
            ) {
                BasicComponent(
                    title = "未提权",
                    summary = "点击开始提权（运行时利用，重启即失效）",
                    startAction = {
                        Icon(
                            Icons.Rounded.ErrorOutline,
                            "未提权",
                            modifier = Modifier.padding(end = 6.dp),
                        )
                    },
                )
            }
        }
    }
}
