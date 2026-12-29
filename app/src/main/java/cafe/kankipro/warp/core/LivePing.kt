package cafe.kankipro.warp.core

import android.content.Context
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.runInterruptible
import kotlinx.coroutines.sync.Semaphore
import kotlinx.coroutines.sync.withPermit
import kotlinx.coroutines.withContext

/**
 * «تست پینگ»: a fresh, real round trip of the servers one list shows, in a few seconds, never a scan.
 *
 * What is probed ([plan]): with a country picked, only the top-list servers of that country; on «همه»
 * the user's own servers and the top list (at most [TOP_MAX]). Never the whole reserve: only when fewer
 * than [MIN_ALIVE] of the top answered on «همه», the first [REPLENISH] of the reserve (fastest first) are
 * tried, and those that answer join the top with their new ping.
 *
 * Every probe is the core's own handshake with the list's account ([Kanki.batch], quiet and stoppable):
 * WireGuard (Amnezia's packets first for a disguised list), QUIC or TLS that must show the pinned gateway
 * key. [CHUNK] servers a call, so the count moves while it runs and «توقف» ([cancel]) ends it at once.
 * While the tunnel is up the app is outside it, so the probes do not cross a game's traffic, but they go
 * slower ([RUNNING_RATE], one call at a time) to leave the phone's uplink alone.
 *
 * The store is updated after each call ([EndpointStore.refreshPings]): answers get their new ping, a
 * server that did not answer keeps its place but shows «—» and sorts last. Never while a full scan runs.
 */
object LivePing {
    const val CHUNK = 10
    const val TOP_MAX = 50
    const val MIN_ALIVE = 10
    const val REPLENISH = 25
    const val IDLE_RATE = 18.0
    const val RUNNING_RATE = 9.0
    const val IDLE_PARALLEL = 2
    const val RUNNING_PARALLEL = 1

    /** What one test asks: [main] first, [reserve] only when too few of [main] answer. */
    data class Plan(val main: List<String>, val reserve: List<String>)

    /**
     * The servers of one test (pure, tested): a country ([country], two letters) narrows it to the top
     * servers there; «همه» (null) is the user's own servers and the top list, the reserve's first
     * [REPLENISH] kept aside for [needsReserve].
     */
    fun plan(top: List<WgScan.Hit>, customs: List<String>, reserve: List<ReserveHit>, country: String?): Plan {
        if (country != null) return Plan(top.filter { it.country == country }.map { it.endpoint }.distinct().take(TOP_MAX), emptyList())
        val main = (customs + top.take(TOP_MAX).map { it.endpoint }).distinct()
        val aside = reserve.sortedBy { it.rttMs }.map { it.endpoint }.filter { it !in main }.distinct().take(REPLENISH)
        return Plan(main, aside)
    }

    /** Whether the reserve is tried after the top answered with [alive] servers (pure, tested). */
    fun needsReserve(plan: Plan, alive: Int): Boolean = plan.reserve.isNotEmpty() && alive < MIN_ALIVE

    /** The pace of one call: slower while the tunnel is up (pure, tested). */
    fun pace(proto: Proto, connected: Boolean, size: Int): Kanki.Pace {
        val parallel = if (connected) RUNNING_PARALLEL else IDLE_PARALLEL
        val rate = (if (connected) RUNNING_RATE else IDLE_RATE) / parallel
        return Kanki.Pace(Failover.liveTimeout(proto), rate = rate, concurrency = minOf(size, if (connected) 4 else CHUNK), stoppable = true)
    }

    data class State(
        val running: Boolean = false,
        val category: Category? = null,
        val done: Int = 0,
        val total: Int = 0,
        val alive: Int = 0,
        /** The last test's round trips by server (the user's own servers are shown from here), null = no answer. */
        val pings: Map<String, Int?> = emptyMap(),
        /** Why it could not run ("" when it ran). */
        val note: String = "",
    )

    private val _state = MutableStateFlow(State())
    val state: StateFlow<State> = _state
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    @Volatile private var job: Job? = null

    /** A probe of one chunk: the round trip of each that answered. The core's, unless a test gives its own. */
    fun interface Prober { suspend fun probe(endpoints: List<String>): Map<String, Int> }

    /** Starts a test of [c] (the [country] on screen, null for «همه»); false when it cannot (a scan runs, one already does). */
    fun start(ctx: Context, c: Category, country: String?, connected: Boolean, prober: Prober? = null): Boolean {
        if (IpTest.state.value.running) {
            _state.update { it.copy(note = "اسکن کامل در جریان است") }
            return false
        }
        var began = false
        _state.update { if (it.running) it else { began = true; State(running = true, category = c) } }
        if (!began) return false
        val app = ctx.applicationContext ?: ctx
        job = scope.launch {
            try {
                run(app, c, country, connected, prober ?: coreProber(app, c, connected))
            } finally {
                _state.update { it.copy(running = false) }
                IpTest.load(app)
            }
        }
        return true
    }

    /** «توقف»: the core's call in flight returns what it has, nothing more is asked. */
    fun cancel() {
        val j = job ?: return
        if (!_state.value.running) return
        j.cancel()
        Kanki.cancelScan()
    }

    /** The whole test, waited for (the screens use [start]; tests call it directly). */
    suspend fun run(ctx: Context, c: Category, country: String?, connected: Boolean, prober: Prober) = withContext(Dispatchers.IO) {
        val store = EndpointStore.of(ctx)
        val n = NetKind.of(ctx)
        val customs = store.custom(c).map { it.endpoint }
        val plan = plan(store.list(c, n), customs, store.reserve(c, n), country)
        _state.update { it.copy(running = true, category = c, total = plan.main.size, done = 0, alive = 0, pings = emptyMap(), note = "") }
        try {
            val alive = probeAll(plan.main, connected, prober) { asked, got -> store.refreshPings(c, n, asked, got); IpTest.load(ctx) }
            if (needsReserve(plan, alive)) {
                _state.update { it.copy(total = it.total + plan.reserve.size) }
                probeAll(plan.reserve, connected, prober) { asked, got -> store.refreshPings(c, n, asked, got); IpTest.load(ctx) }
            }
            Engine.note("ping test ${c.tag}${country?.let { " $it" } ?: ""}: ${_state.value.alive} of ${_state.value.done} answered")
        } finally {
            _state.update { it.copy(running = false) }
        }
    }

    /** [endpoints] in chunks of [CHUNK] (two at once when the tunnel is down); the number that answered. */
    private suspend fun probeAll(endpoints: List<String>, connected: Boolean, prober: Prober, save: (List<String>, Map<String, Int>) -> Unit): Int = coroutineScope {
        val gate = Semaphore(if (connected) RUNNING_PARALLEL else IDLE_PARALLEL)
        var alive = 0
        endpoints.chunked(CHUNK).map { chunk ->
            async {
                gate.withPermit {
                    val got = prober.probe(chunk).filterKeys { it in chunk }
                    synchronized(this@LivePing) {
                        alive += got.size
                        save(chunk, got)
                        _state.update { s ->
                            s.copy(done = s.done + chunk.size, alive = s.alive + got.size,
                                pings = s.pings + chunk.associateWith { got[it] })
                        }
                    }
                }
            }
        }.awaitAll()
        alive
    }

    /** The core's real handshakes with [c]'s account (and Amnezia's packets for a disguised list). */
    private fun coreProber(ctx: Context, c: Category, connected: Boolean): Prober {
        val scan = ScanJob.of(c, fast = true)
        val file = IpTest.accountFile(ctx, scan)
        val awg = IpTest.awgOf(ctx, scan, Prefs.options(ctx))
        return Prober { eps ->
            if (file == null) emptyMap()
            else runInterruptible(Dispatchers.IO) { Kanki.batch(ctx, c.proto.key, file, eps, pace(c.proto, connected, eps.size), awg).hits }
        }
    }

    /**
     * Tapping the ping card while connected: one request through the tunnel (the core's SOCKS port), its
     * time to first byte as the new ping. Null when it did not answer (the old figure stays).
     */
    suspend fun tunnel(): Probe.Egress? = withContext(Dispatchers.IO) {
        val socks = Kanki.status().socks
        val e = (0..1).firstNotNullOfOrNull { Probe.traceOnce(socks, Kanki.socksPass, 3000, it) } ?: return@withContext null
        Engine.update { s -> if (s.phase == Phase.RUNNING) s.copy(egress = e) else s }
        e
    }
}
