package com.xring.o3.jailbreak

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.provider.Settings
import android.widget.Toast
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.core.content.FileProvider
import com.xring.o3.jailbreak.engine.CveScheme
import com.xring.o3.jailbreak.engine.CustomModule
import com.xring.o3.jailbreak.engine.LogBus
import com.xring.o3.jailbreak.engine.PrivilegeEngine
import com.xring.o3.jailbreak.engine.RootProbe
import com.xring.o3.jailbreak.engine.ShizukuShell
import com.xring.o3.jailbreak.engine.checkDeviceCompat
import com.xring.o3.jailbreak.engine.blocked
import com.xring.o3.jailbreak.ui.AppActions
import com.xring.o3.jailbreak.ui.AppShell
import com.xring.o3.jailbreak.ui.AppState
import com.xring.o3.jailbreak.ui.KsuManagerState
import com.xring.o3.jailbreak.ui.RunState
import com.xring.o3.jailbreak.ui.ShizukuState
import com.xring.o3.jailbreak.ui.theme.XringTheme
import java.io.File
import rikka.shizuku.Shizuku

/**
 * 玄戒 O3 临时 root 提权应用入口。
 *
 * 纯 app 域执行：不依赖 Shizuku / ADB，ProcessBuilder 直接从 nativeLibraryDir
 * 启动原生 helper（三个 CVE 方案共用 P1→P2→P3 利用链，见 engine 包）。
 * UI 全部统一 KernelSU 管理器的 miuix 风格。
 */
class MainActivity : ComponentActivity() {
    private val main = Handler(Looper.getMainLooper())
    private val app = AppState()
    private lateinit var engine: PrivilegeEngine

    private val uiLogListener: () -> Unit = {
        main.post { app.logLines = LogBus.currentForUi() }
    }

    // Shizuku binder / 授权状态监听：binder 活着且已授权才能走 shell 域。
    private val binderReceived = Shizuku.OnBinderReceivedListener { refreshShizuku() }
    private val binderDead = Shizuku.OnBinderDeadListener {
        main.post { app.shizukuState = ShizukuState.NOT_RUNNING }
    }
    private val permissionResult =
        Shizuku.OnRequestPermissionResultListener { _, _ -> refreshShizuku() }

    /** 自定义 .ko 选择：系统文件选择器返回 SAF URI 后校验并落私有目录。 */
    private val pickCustomModule = registerForActivityResult(
        ActivityResultContracts.OpenDocument(),
    ) { uri ->
        if (uri == null) return@registerForActivityResult
        runCatching { CustomModule.save(this, uri) }
            .onSuccess { name ->
                val size = CustomModule.storeFile(this).length()
                main.post { app.customModuleName = name }
                LogBus.append("[+] 自定义 .ko 已保存：$name（${size}B）")
                LogBus.append("[*] 下次提权 P3 将加载该模块，替换内置官方 KernelSU")
                Toast.makeText(this, "自定义 .ko 已设置：$name", Toast.LENGTH_SHORT).show()
            }
            .onFailure { e ->
                LogBus.append("[-] 自定义 .ko 保存失败：${e.message}")
                Toast.makeText(this, "自定义 .ko 无效：${e.message}", Toast.LENGTH_LONG).show()
            }
    }

    private val actions = AppActions(
        onNav = { tab -> main.post { app.navTab = tab; app.runScreenOpen = false } },
        onOpenRun = { main.post { app.runScreenOpen = true } },
        onCloseRun = { main.post { app.runScreenOpen = false } },
        onStart = { startExploit() },
        onSelectScheme = { scheme ->
            main.post {
                app.scheme = scheme
                if (app.variant !in scheme.variants) app.variant = scheme.variants.first()
                refreshManagerState()
            }
        },
        onPickCustomModule = { pickCustomModule.launch(arrayOf("*/*")) },
        onClearCustomModule = {
            CustomModule.clear(this)
            main.post { app.customModuleName = null }
            LogBus.append("[*] 已恢复内置官方 KernelSU 模块")
        },
        onClearLog = { LogBus.clear() },
        onCopyLog = { copyLog() },
        onInstallManager = { installManager() },
        onRequestShizuku = { requestShizuku() },
        onToggleSimulateRooted = { on -> main.post { app.simulateRooted = on } },
        onSelectThemeMode = { mode -> main.post { app.themeMode = mode } },
        onSelectCompactRows = { on -> main.post { app.compactRows = on } },
        onSelectShowIcons = { on -> main.post { app.showIcons = on } },
    )

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        engine = PrivilegeEngine(this)
        app.compat = checkDeviceCompat(Build.DEVICE, engine.kernelVersion())
        // 自定义 .ko 状态同步：私有目录文件存在即启用（显示名仅供 UI 展示）。
        app.customModuleName = if (CustomModule.isSet(this)) {
            CustomModule.displayName(this) ?: CustomModule.storeFile(this).name
        } else {
            null
        }
        // 默认方案在当前内核已修复时切到可用方案（如 lhasa 上 98260 已修 → 99491）。
        if (app.schemeKernelFixed(app.scheme)) {
            app.scheme = CveScheme.entries.first { app.schemeAvailable(it) }
            if (app.variant !in app.scheme.variants) app.variant = app.scheme.variants.first()
        }
        refreshRootStatus()
        refreshManagerState()
        LogBus.addListener(uiLogListener)
        Shizuku.addBinderReceivedListenerSticky(binderReceived)
        Shizuku.addBinderDeadListener(binderDead)
        Shizuku.addRequestPermissionResultListener(permissionResult)
        refreshShizuku()
        // 143204 跨重启重试：panic 整机重启会连带杀掉 App；下次启动若 token 仍在
        // 且 root 未就绪，自动重试一次（引擎按 token 轮换参数组续跑）。
        main.postDelayed({
            val token = File(filesDir, "uar_retry_token")
            if (app.scheme == CveScheme.CVE_143204 && token.exists() && !app.rootReady &&
                !app.busy && app.runState == RunState.IDLE
            ) {
                LogBus.append("[*] 143204 上次被重启打断：启动后自动重试（参数轮换）")
                startExploit()
            }
        }, 1500)
        setContent {
            XringTheme(mode = app.colorSchemeMode) {
                AppShell(app, actions)
            }
        }
    }

    override fun onResume() {
        super.onResume()
        // 系统安装器装完会回到这里，重新读一次管理器状态；root 状态也要重算。
        // 从外部启动 Shizuku 或授权后回到这里，状态也要重算。
        refreshRootStatus()
        refreshManagerState()
        refreshShizuku()
    }

    override fun onDestroy() {
        // 仅移除 UI 监听：绝不杀提权子进程、不关其 stdout 管道。
        LogBus.removeListener(uiLogListener)
        Shizuku.removeBinderReceivedListener(binderReceived)
        Shizuku.removeBinderDeadListener(binderDead)
        Shizuku.removeRequestPermissionResultListener(permissionResult)
        super.onDestroy()
    }

    private fun refreshRootStatus() {
        val status = RootProbe.probe()
        main.post { app.rootStatus = status }
    }

    private fun refreshShizuku() {
        main.post {
            app.shizukuState = when {
                !Shizuku.pingBinder() -> ShizukuState.NOT_RUNNING
                Shizuku.checkSelfPermission() == PackageManager.PERMISSION_GRANTED ->
                    ShizukuState.GRANTED
                else -> ShizukuState.NOT_GRANTED
            }
        }
    }

    /** 不判断装没装，直接要权限；Shizuku 自己弹窗。 */
    private fun requestShizuku() {
        ShizukuShell.requestPermission { msg ->
            LogBus.append("[!] Shizuku：$msg")
            Toast.makeText(this, msg, Toast.LENGTH_SHORT).show()
        }
    }

    private fun refreshManagerState() {
        val variant = app.variant
        val info = runCatching { packageManager.getPackageInfo(variant.managerPackage, 0) }.getOrNull()
        main.post {
            // versionName 可能是 "v3.3.2" 或 "3.3.2"，统一去掉前缀 v 再比与展示。
            val raw = info?.versionName?.trim().orEmpty()
            val norm = raw.removePrefix("v").removePrefix("V")
            app.managerVersion = norm.ifEmpty { null }
            app.managerState = when {
                info == null -> KsuManagerState.NOT_INSTALLED
                norm == variant.managerVersion -> KsuManagerState.OK
                else -> KsuManagerState.MISMATCH
            }
        }
    }

    private fun startExploit() {
        if (app.busy) return
        // 双保险的第一道：内核不符时连部署都不做（原生 helper 内还有第二道）。
        app.compat = checkDeviceCompat(Build.DEVICE, engine.kernelVersion())
        if (app.compat.blocked) {
            LogBus.clear()
            LogBus.append("[-] 已拒绝执行：本工具只支持 *6.18.21-android17-5-* 内核 + 玄戒机型")
            LogBus.append("[-] 当前内核=${engine.kernelVersion()} 机型=${Build.DEVICE}")
            app.runState = RunState.FAILED
            return
        }
        app.busy = true
        app.runState = RunState.RUNNING
        app.runStartedAt = android.os.SystemClock.elapsedRealtime()
        app.runElapsedSec = 0
        app.stageStates = emptyMap()
        LogBus.clear()
        engine.run(
            app.scheme,
            app.variant,
            onStageChange = { snapshot -> main.post { app.stageStates = snapshot } },
            onDone = { result ->
                main.post {
                    app.busy = false
                    app.runState = if (result.success) RunState.SUCCESS else RunState.FAILED
                    refreshRootStatus()
                    if (result.success) {
                        Toast.makeText(
                            this,
                            "提权成功 · 打开 ${app.variant.displayName} 管理器",
                            Toast.LENGTH_LONG,
                        ).show()
                        openManager()
                    }
                }
            },
        )
    }

    private fun copyLog() {
        val text = app.logLines.joinToString("\n")
        if (text.isEmpty()) return
        val cm = getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
        cm.setPrimaryClip(ClipData.newPlainText("XRingO3Jailbreak", text))
        Toast.makeText(this, "日志已复制", Toast.LENGTH_SHORT).show()
    }

    /**
     * 管理器 APK 交给系统安装器（纯 Android 路径，无需 Shizuku）：
     * 释放到外部 cache，经 FileProvider 授权给 PackageInstaller 界面由用户确认。
     */
    private fun installManager() {
        val variant = app.variant
        val assetName = app.scheme.managerAsset(variant)
        if (!canRequestPackageInstalls()) {
            Toast.makeText(this, "请允许「安装未知应用」后重试", Toast.LENGTH_LONG).show()
            main.post {
                runCatching {
                    startActivity(
                        Intent(
                            Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES,
                            Uri.parse("package:$packageName"),
                        ).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK),
                    )
                }
            }
            return
        }
        val apk = File(externalCacheDir ?: cacheDir, assetName)
        runCatching {
            assets.open(assetName).use { input ->
                apk.outputStream().use { out -> input.copyTo(out) }
            }
        }.onFailure {
            Toast.makeText(this, "释放管理器 APK 失败：${it.message}", Toast.LENGTH_SHORT).show()
            return
        }
        val uri = FileProvider.getUriForFile(this, "$packageName.fileprovider", apk)
        // clipData 必须带上：部分 ROM 的安装器只认 clip 里的 URI。
        val clip = ClipData.newRawUri(assetName, uri)
        val view = Intent(Intent.ACTION_VIEW).apply {
            data = uri
            setDataAndType(uri, "application/vnd.android.package-archive")
            addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION or Intent.FLAG_ACTIVITY_NEW_TASK)
            clipData = clip
        }
        val fallback = Intent(Intent.ACTION_INSTALL_PACKAGE).apply {
            data = uri
            setDataAndType(uri, "application/vnd.android.package-archive")
            addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION or Intent.FLAG_ACTIVITY_NEW_TASK)
            clipData = clip
        }
        val intent = when {
            view.resolveActivity(packageManager) != null -> view
            fallback.resolveActivity(packageManager) != null -> fallback
            else -> null
        }
        if (intent == null) {
            Toast.makeText(this, "未找到系统安装器，请手动安装：${apk.absolutePath}", Toast.LENGTH_LONG).show()
            return
        }
        runCatching {
            startActivity(intent)
        }.onFailure {
            Toast.makeText(this, "拉起安装器失败：${it.message}；请手动安装 ${apk.absolutePath}", Toast.LENGTH_LONG).show()
        }
    }

    private fun canRequestPackageInstalls(): Boolean =
        Build.VERSION.SDK_INT < Build.VERSION_CODES.O || packageManager.canRequestPackageInstalls()

    /** root 成功后打开对应的管理器（按当前分支的管理器包名拉起）。 */
    private fun openManager() {
        val pkg = app.variant.managerPackage
        val intent = packageManager.getLaunchIntentForPackage(pkg)
        if (intent == null) {
            Toast.makeText(this, "${app.variant.displayName} 管理器未安装", Toast.LENGTH_SHORT).show()
            return
        }
        intent.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        runCatching { startActivity(intent) }
            .onFailure {
                Toast.makeText(this, "打开管理器失败：${it.message}", Toast.LENGTH_SHORT).show()
            }
    }
}
