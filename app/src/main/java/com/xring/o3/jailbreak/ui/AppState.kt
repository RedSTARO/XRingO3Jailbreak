package com.xring.o3.jailbreak.ui

import android.os.Build
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import com.xring.o3.jailbreak.engine.CveScheme
import com.xring.o3.jailbreak.engine.KsuManagerVariant
import com.xring.o3.jailbreak.engine.RootStatus
import com.xring.o3.jailbreak.engine.StagePhase
import com.xring.o3.jailbreak.engine.StageState
import com.xring.o3.jailbreak.engine.checkDeviceCompat

/** 执行状态四态，驱动顶栏状态 chip 与主按钮文案。 */
enum class RunState { IDLE, RUNNING, SUCCESS, FAILED }

/** KSU 管理器状态：未装 / 版本不符 / 就绪。 */
enum class KsuManagerState { NOT_INSTALLED, MISMATCH, OK }

/** 全局 UI 状态：由 MainActivity 持有，Compose 读取（参考实现模式）。 */
class AppState {
    var navTab by mutableStateOf(0)
    var runScreenOpen by mutableStateOf(false)
    var runState by mutableStateOf(RunState.IDLE)
    var busy by mutableStateOf(false)
    var logLines by mutableStateOf<List<String>>(emptyList())
    var rootStatus by mutableStateOf(RootStatus.UNKNOWN)

    /** UI 预览开关：强制主页显示绿钩，不影响真实提权链。 */
    var simulateRooted by mutableStateOf(false)

    var compat by mutableStateOf(
        checkDeviceCompat(Build.DEVICE, System.getProperty("os.version") ?: ""),
    )
    var scheme by mutableStateOf(CveScheme.CVE_98260)
    var variant by mutableStateOf(KsuManagerVariant.KERNELSU)
    var managerState by mutableStateOf(KsuManagerState.NOT_INSTALLED)
    var managerVersion by mutableStateOf<String?>(null)
    var stageStates by mutableStateOf<Map<StagePhase, StageState>>(emptyMap())

    val rootReady: Boolean get() = rootStatus.rootReady || simulateRooted
    val kernel: String get() = System.getProperty("os.version") ?: ""
}

/** UI → Activity 的全部点击回调。 */
class AppActions(
    val onNav: (Int) -> Unit,
    val onOpenRun: () -> Unit,
    val onCloseRun: () -> Unit,
    val onStart: () -> Unit,
    val onSelectScheme: (CveScheme) -> Unit,
    val onSelectVariant: (KsuManagerVariant) -> Unit,
    val onClearLog: () -> Unit,
    val onCopyLog: () -> Unit,
    val onInstallManager: () -> Unit,
    val onToggleSimulateRooted: (Boolean) -> Unit,
)
