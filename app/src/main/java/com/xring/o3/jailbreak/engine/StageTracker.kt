package com.xring.o3.jailbreak.engine

/** 把方案日志标记映射成 P1→P2→P3 阶段状态机，驱动 UI 的进度显示。 */
class StageTracker(private val scheme: CveScheme) {

    private val states = enumValues<StagePhase>().associateWith { StageState.PENDING }
        .toMutableMap()

    var successLine: String? = null
        private set
    var failureLine: String? = null
        private set

    fun start() {
        states[StagePhase.P1] = StageState.ACTIVE
    }

    /** 喂一行日志；返回命中的阶段（未命中返回 null）。 */
    fun observe(line: String): StagePhase? {
        if (scheme.successMarkers.any { it.containsMatchIn(line) }) {
            successLine = line.trim()
            states.keys.forEach { states[it] = StageState.DONE }
            return StagePhase.P3
        }
        for (m in scheme.stageMarkers) {
            if (m.pattern.containsMatchIn(line)) {
                val cur = states.getValue(m.phase)
                if (cur == StageState.PENDING || cur == StageState.ACTIVE) {
                    states[m.phase] = StageState.DONE
                    val next = m.phase.next()
                    if (next != null && states.getValue(next) == StageState.PENDING) {
                        states[next] = StageState.ACTIVE
                    }
                }
                noteFailure(line)
                return m.phase
            }
        }
        noteFailure(line)
        return null
    }

    /** 进程退出后收尾：无成功标记且 rc!=0 时，把活动阶段标失败。 */
    fun onExit(rc: Int) {
        if (successLine != null) return
        if (rc != 0) {
            val active = states.entries.firstOrNull { it.value == StageState.ACTIVE }?.key
            if (active != null) states[active] = StageState.FAILED
            if (failureLine == null) failureLine = "exit rc=$rc"
        }
    }

    fun stateOf(phase: StagePhase): StageState = states.getValue(phase)

    /** 当前阶段状态快照，供 UI 渲染。 */
    fun snapshot(): Map<StagePhase, StageState> = states.toMap()

    private fun noteFailure(line: String) {
        if (failureLine == null &&
            (line.contains("RESULT_FAIL") || line.startsWith("[-] ABORT"))
        ) {
            failureLine = line.trim()
        }
    }

    private fun StagePhase.next(): StagePhase? = when (this) {
        StagePhase.P1 -> StagePhase.P2
        StagePhase.P2 -> StagePhase.P3
        StagePhase.P3 -> null
    }
}
