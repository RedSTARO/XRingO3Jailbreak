package com.xring.o3.jailbreak.ui.components

import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.IntrinsicSize
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.offset
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.CheckCircleOutline
import androidx.compose.material.icons.rounded.ErrorOutline
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.xring.o3.jailbreak.engine.CveScheme
import com.xring.o3.jailbreak.engine.DeviceCompat
import com.xring.o3.jailbreak.engine.KsuManagerVariant
import com.xring.o3.jailbreak.engine.TARGET_KERNEL_HINT
import com.xring.o3.jailbreak.engine.blocked
import top.yukonga.miuix.kmp.basic.BasicComponent
import top.yukonga.miuix.kmp.basic.BasicComponentDefaults
import top.yukonga.miuix.kmp.basic.Card
import top.yukonga.miuix.kmp.basic.CardDefaults
import top.yukonga.miuix.kmp.basic.Icon
import top.yukonga.miuix.kmp.basic.Text
import top.yukonga.miuix.kmp.theme.MiuixTheme
import top.yukonga.miuix.kmp.utils.PressFeedbackType

/**
 * 主页状态卡——逐行移植 KernelSU 管理器 miuix 实现
 * （manager/.../screen/home/HomeMiuix.kt 的 StatusCard）：
 * - 已 root：绿底卡 + 圆环绿钩在卡片右下裁切遮挡（offset 27/31、110dp、#36D167），
 *   左下角 LKM 模式字、顶部标题与版本行，结构与 KernelSU 完全一致；
 * - 未安装：Card + BasicComponent + ErrorOutline 起始图标（tint onBackground）；
 * - 内核/机型不符：errorContainer 卡 + BasicComponent + ErrorOutline。
 */
@Composable
fun RootStatusCard(
    rootReady: Boolean,
    compat: DeviceCompat,
    scheme: CveScheme,
    variant: KsuManagerVariant,
    onClick: () -> Unit,
) {
    Column {
        when {
            // 模拟已提权是 UI 预览开关：即便内核闸门不符也强制显示绿钩。
            rootReady -> {
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .height(IntrinsicSize.Min),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Card(
                        modifier = Modifier.fillMaxWidth(),
                        colors = CardDefaults.defaultColors(
                            color = if (isSystemInDarkTheme()) {
                                Color(0xFF1A3825)
                            } else {
                                Color(0xFFDFFAE4)
                            },
                            contentColor = MiuixTheme.colorScheme.onSurfaceContainer,
                        ),
                        onClick = onClick,
                        showIndication = true,
                        pressFeedbackType = PressFeedbackType.Tilt,
                    ) {
                        Box {
                            // 圆环绿钩在卡片右下角裁切遮挡（KernelSU v3.3.2 真机效果）。
                            Box(
                                modifier = Modifier
                                    .fillMaxSize()
                                    .offset(27.dp, 31.dp),
                                contentAlignment = Alignment.BottomEnd,
                            ) {
                                Icon(
                                    modifier = Modifier.size(110.dp),
                                    imageVector = Icons.Rounded.CheckCircleOutline,
                                    tint = Color(0xFF36D167),
                                    contentDescription = null,
                                )
                            }
                            Box(
                                modifier = Modifier
                                    .fillMaxSize()
                                    .padding(16.dp, 10.dp),
                                contentAlignment = Alignment.BottomStart,
                            ) {
                                Text(
                                    text = "LKM",
                                    fontSize = 16.sp,
                                    fontWeight = FontWeight.Medium,
                                )
                            }
                            Box(
                                modifier = Modifier
                                    .fillMaxSize()
                                    .padding(16.dp, 14.dp),
                                contentAlignment = Alignment.TopStart,
                            ) {
                                Column {
                                    Text(
                                        text = "临时 Root 工作中",
                                        fontSize = 22.sp,
                                        fontWeight = FontWeight.SemiBold,
                                    )
                                    Spacer(Modifier.height(1.dp))
                                    // 易失性披露并入版本行，保持 KernelSU 卡片密度，
                                    // 避免长摘要换行压到左下 LKM 模式字。
                                    Row(verticalAlignment = Alignment.CenterVertically) {
                                        Text(
                                            text = "${scheme.cveId} · ${variant.displayName} · 重启即失效",
                                            modifier = Modifier.weight(1f, fill = false),
                                            fontSize = 15.sp,
                                        )
                                    }
                                }
                            }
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
                                tint = MiuixTheme.colorScheme.onBackground,
                            )
                        },
                    )
                }
            }

            else -> {
                Row(horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                    Card(
                        modifier = Modifier.weight(1f),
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
                                    tint = MiuixTheme.colorScheme.onBackground,
                                )
                            },
                        )
                    }
                }
            }
        }
    }
}
