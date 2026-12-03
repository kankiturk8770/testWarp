package cafe.kankipro.warp.core

import android.content.Context
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.launch

/**
 * The normal mode's white-list scan: for one transport, the two-stage scan of its own pool
 * (EndpointScan.normal), the list kept per network (EndpointStore), and the best pinned
 * (Options.pins), so the next connect goes there without the core's own short scan.
 */
object PinScan {
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private var job: Job? = null

    data class State(
        val transport: Transport? = null,
        val running: Boolean = false,
        /** 1: first look, 2: the account's handshake ×5, 3: the city through a real tunnel. */
        val stage: Int = 1,
        val done: Int = 0,
        val total: Int = 0,
        val found: Int = 0,
        /** One plain sentence about the last result. */
        val result: String? = null,
    )

    private val _state = MutableStateFlow(State())
    val state: StateFlow<State> = _state

    fun canScan(t: Transport) = Proto.of(t) != null

    /** Scans for [t]; [onPin] gets the best endpoint when one answered. */
    fun start(ctx: Context, t: Transport, fast: Boolean = true, onPin: (String, Int) -> Unit) {
        if (_state.value.running || !canScan(t)) return
        _state.value = State(transport = t, running = true)
        job = scope.launch {
            val r = EndpointScan.normal(ctx, t, fast) { p ->
                _state.value = _state.value.copy(stage = p.stage, done = p.done, total = p.total,
                    found = if (p.stage == 1) p.found else _state.value.found)
            }
            val hits = r.getOrElse {
                _state.value = State(transport = t, result = it.message)
                return@launch
            }
            val best = hits.firstOrNull()
            if (best != null) {
                onPin(best.endpoint, best.pingMs)
                Engine.note("white scan ${t.title}: ${hits.size} verified, pinned ${best.endpoint} (${best.pingMs} ms ${best.colo})")
            }
            _state.value = _state.value.copy(
                running = false,
                result = if (best != null) "${hits.size} آدرس تأیید شد؛ بهترین: ${best.endpoint} (${best.pingMs} ms${
                    best.colo.takeIf { it.isNotBlank() }?.let { " · " + (Colos.NAMES[it] ?: it) } ?: ""})"
                else "هیچ آدرسی از این شبکه تأیید نشد",
            )
        }
    }

    fun cancel() {
        job?.cancel()
        _state.value = _state.value.copy(running = false, result = "اسکن متوقف شد")
    }
}
