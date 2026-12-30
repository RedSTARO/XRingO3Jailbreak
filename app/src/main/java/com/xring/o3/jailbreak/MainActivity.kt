package com.xring.o3.jailbreak

import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import com.xring.o3.jailbreak.ui.theme.XringTheme
import top.yukonga.miuix.kmp.basic.Text

/**
 * 玄戒 O3 临时 root 提权应用入口。
 * 纯 app 域执行：不依赖 Shizuku / ADB，ProcessBuilder 直接启动 native helper。
 */
class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        setContent {
            XringTheme {
                Box(modifier = Modifier.fillMaxSize(), contentAlignment = Alignment.Center) {
                    Text("XRingO3Jailbreak 骨架就绪")
                }
            }
        }
    }
}
