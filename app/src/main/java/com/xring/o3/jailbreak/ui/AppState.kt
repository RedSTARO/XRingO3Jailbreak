package com.xring.o3.jailbreak.ui

import android.os.Build
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import top.yukonga.miuix.kmp.theme.ColorSchemeMode
import com.xring.o3.jailbreak.engine.CveScheme
import com.xring.o3.jailbreak.engine.KsuManagerVariant
import com.xring.o3.jailbreak.engine.RootStatus
import com.xring.o3.jailbreak.engine.StagePhase
import com.xring.o3.jailbreak.engine.StageState
import com.xring.o3.jailbreak.engine.checkDeviceCompat
import com.xring.o3.jailbreak.engine.kernel98260Fixed

/** 执行状态四态，驱动顶栏状态 chip 与主按钮文案。 */
enum class RunState { IDLE, RUNNING, SUCCESS, FAILED }

/** KSU 管理器状态：未装 / 版本不符 / 就绪。 */
enum class KsuManagerState { NOT_INSTALLED, MISMATCH, OK }

/**
 * Shizuku 可用状态。不检测是否安装——装没装由 binder 是否活着反映，未授权时弹权限请求。
 * 98260 / 99491 / 64560 需 shell 域（tracefs kprobe + slabinfo 在 App 域被拒）。
 */
enum class ShizukuState { NOT_RUNNING, NOT_GRANTED, GRANTED }

fun ShizukuState.label(): String = when (this) {
    ShizukuState.NOT_RUNNING -> "Shizuku 未运行"
    ShizukuState.NOT_GRANTED -> "等待 Shizuku 授权"
    ShizukuState.GRANTED -> "Shizuku 已授权"
}

fun ShizukuState.hint(): String = when (this) {
    ShizukuState.NOT_RUNNING -> "Shizuku 服务未运行。请先启动 Shizuku，再点下方按钮重新检测。"
    ShizukuState.NOT_GRANTED -> "等待 Shizuku 授权。若未弹出授权窗口，点下方「请求授权」重试。"
    ShizukuState.GRANTED -> "已获得 shell 域执行权限，可以开始提权。"
}

/** 全局 UI 状态：由 MainActivity 持有，Compose 读取（参考实现模式）。 */
class AppState {
    var navTab by mutableStateOf(0)
    var runScreenOpen by mutableStateOf(false)
    var runState by mutableStateOf(RunState.IDLE)
    var busy by mutableStateOf(false)
    var logLines by mutableStateOf<List<String>>(emptyList())
    var rootStatus by mutableStateOf(RootStatus.UNKNOWN)

    /** Shizuku 可用状态：98260 / 99491 / 64560 需 shell 域，未授权时 UI 弹授权。 */
    var shizukuState by mutableStateOf(ShizukuState.NOT_RUNNING)

    /** 提权起始时刻（elapsedRealtime）与已用秒数；RUNNING 期间由 AppShell ticker 每秒刷新。 */
    var runStartedAt by mutableStateOf(0L)
    var runElapsedSec by mutableStateOf(0)

    /** 已用时间 M:SS，标题与开始按钮共用。 */
    val elapsedText: String
        get() {
            val s = runElapsedSec
            return "${s / 60}:${(s % 60).toString().padStart(2, '0')}"
        }

    /** UI 预览开关：强制主页显示绿钩，不影响真实提权链。 */
    var simulateRooted by mutableStateOf(false)

    var compat by mutableStateOf(
        checkDeviceCompat(Build.DEVICE, System.getProperty("os.version") ?: ""),
    )
    var scheme by mutableStateOf(CveScheme.CVE_98260)
    /** 管理器只有官方 KernelSU 一种；此处保留引擎需要的变体句柄。 */
    var variant by mutableStateOf(KsuManagerVariant.KERNELSU)
    /** 自定义 .ko 显示名；null = 使用内置官方 KernelSU 模块（见 engine/CustomModule）。 */
    var customModuleName by mutableStateOf<String?>(null)
    var managerState by mutableStateOf(KsuManagerState.NOT_INSTALLED)
    var managerVersion by mutableStateOf<String?>(null)
    var stageStates by mutableStateOf<Map<StagePhase, StageState>>(emptyMap())

    /** 外观：0 跟随系统、1 浅色、2 深色（设置页下拉控制）。 */
    var themeMode by mutableStateOf(0)

    /** 展示开关（DeviceGallery 模板的概览开关，仅影响显示）。 */
    var compactRows by mutableStateOf(false)
    var showIcons by mutableStateOf(true)

    val colorSchemeMode: ColorSchemeMode get() = when (themeMode) {
        1 -> ColorSchemeMode.Light
        2 -> ColorSchemeMode.Dark
        else -> ColorSchemeMode.System
    }

    val rootReady: Boolean get() = rootStatus.rootReady || simulateRooted
    val kernel: String get() = System.getProperty("os.version") ?: ""

    /** 该方案在当前内核是否已修复（目前仅 98260 有确认的内核修复：lhasa gc3cd730ba182）。 */
    fun schemeKernelFixed(scheme: CveScheme): Boolean =
        scheme == CveScheme.CVE_98260 && kernel98260Fixed(kernel)

    /** 方案在当前内核是否可用（未修复）。 */
    fun schemeAvailable(scheme: CveScheme): Boolean = !schemeKernelFixed(scheme)
}

/** UI → Activity 的全部点击回调。 */
class AppActions(
    val onNav: (Int) -> Unit,
    val onOpenRun: () -> Unit,
    val onCloseRun: () -> Unit,
    val onStart: () -> Unit,
    val onSelectScheme: (CveScheme) -> Unit,
    /** 打开系统文件选择器添加自定义 .ko（SAF OpenDocument）。 */
    val onPickCustomModule: () -> Unit,
    /** 清除自定义 .ko，回内置官方 KernelSU 模块。 */
    val onClearCustomModule: () -> Unit,
    val onClearLog: () -> Unit,
    val onCopyLog: () -> Unit,
    val onInstallManager: () -> Unit,
    val onRequestShizuku: () -> Unit,
    val onToggleSimulateRooted: (Boolean) -> Unit,
    val onSelectThemeMode: (Int) -> Unit,
    val onSelectCompactRows: (Boolean) -> Unit,
    val onSelectShowIcons: (Boolean) -> Unit,
)
