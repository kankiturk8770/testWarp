package cafe.kankipro.warp.core

import android.content.Context
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.launch
import org.json.JSONArray
import org.json.JSONObject
import kotlin.random.Random

/**
 * One scan: whose pool ([route]), which tunnel ([proto]), with Amnezia's junk or not, for the gamer
 * or the normal user, quick or full. The engine (IpTest) is the same for all of them; only the pool,
 * the account and the list the results go to differ.
 */
data class ScanJob(val route: Route, val proto: Proto, val disguise: Boolean, val gamer: Boolean, val fast: Boolean) {
    init {
        // our core has a Zero Trust account for WireGuard only (team-<team>.json); no team MASQUE account exists
        require(route == Route.PERSONAL || proto == Proto.WG) { "Zero Trust scans WireGuard/Amnezia only" }
        require(proto == Proto.WG || !disguise) { "the Amnezia junk is WireGuard's" }
    }

    /** The list the verified results go to. */
    val category: Category
        get() = when {
            !gamer -> when (proto) { Proto.WG -> Category.NORMAL_WG; Proto.H3 -> Category.NORMAL_H3; Proto.H2 -> Category.NORMAL_H2 }
            route == Route.ZERO_TRUST -> Category.GAME_Z
            proto == Proto.H3 -> Category.GAME_H3
            else -> Category.GAME_NORMAL
        }

    /** The small tag of each result row: WG, AWG, H3, H2, «Z·» in front for Zero Trust. */
    val tag: String
        get() = (if (route == Route.ZERO_TRUST) "Z·" else "") + when (proto) {
            Proto.H3 -> "H3"; Proto.H2 -> "H2"; Proto.WG -> if (disguise) "AWG" else "WG"
        }

    /** How many of the best get a real tunnel of our core and a request through it. */
    val verifyCount: Int get() = if (fast) 5 else 8

    val label: String get() = listOf(if (gamer) "game" else "normal", tag.lowercase(), if (fast) "quick" else "full").joinToString(" ")

    companion object {
        /** The normal user's «WG / Amnezia», «Masque H3», «Masque H2»; WG with the junk unless plain WireGuard is the one picked. */
        fun normal(proto: Proto, transport: Transport, fast: Boolean) =
            ScanJob(Route.PERSONAL, proto, proto == Proto.WG && transport != Transport.WIREGUARD, gamer = false, fast = fast)

        /** The gamer's engine [t] (WireGuard, Amnezia, MASQUE H3), on the personal pool or Zero Trust's ([z]). */
        fun gamer(t: Transport, z: Boolean, fast: Boolean): ScanJob {
            val proto = if (t == Transport.MASQUE_H3) Proto.H3 else Proto.WG
            return ScanJob(if (z && proto == Proto.WG) Route.ZERO_TRUST else Route.PERSONAL, proto, t == Transport.AMNEZIA, gamer = true, fast = fast)
        }
    }
}

/**
 * The scan engine behind «تست آی‌پی» and the gamer's scan bar, the same four stages for every pool:
 *  0. the ports this network lets through: every port of the pool on a few base addresses at once
 *     (EndpointPools.discoveryTargets), about two seconds; stage 1 then scans only those
 *     (all of them if none answered);
 *  1. a balanced sample of the pool (a full scan covers both official /24s and all of MASQUE's),
 *     one real probe each: the account's WireGuard handshake (Amnezia's junk first when disguised),
 *     a QUIC packet that forces Version Negotiation, or a TLS handshake on TCP 443;
 *  2. the best [Scanner.SHORTLIST] (the fastest of every /24 among them) five more times: ping,
 *     jitter, loss; ranked loss 0 → ping → jitter, at most [Scanner.KEEP] kept;
 *  3. our core opens a short real tunnel to the best few and sends a request through it: those get
 *     «تایید هسته» and their city; the others of the same /24 take that city (anycast routes by range).
 * Nothing is guessed: a row is only what a probe of this network really answered.
 */
object IpTest {
    data class State(
        val running: Boolean = false,
        val job: ScanJob? = null,
        /** 0 ports, 1 wide, 2 exact, 3 our core's check. */
        val stage: Int = 0,
        /** Stage 0: the ports that answered here, and how many were asked. */
        val openPorts: List<Int> = emptyList(),
        val portsAsked: Int = 0,
        val done: Int = 0,
        val total: Int = 0,
        val answered: Int = 0,
        val healthy: Int = 0,
        val verified: Int = 0,
        val network: NetKind = NetKind.WIFI,
        val lists: Map<Category, List<WgScan.Hit>> = emptyMap(),
        val backups: Set<Category> = emptySet(),
        val result: String? = null,
        val failed: Boolean = false,
    ) {
        fun of(c: Category): List<WgScan.Hit> = lists[c].orEmpty()
    }

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private var job: Job? = null
    private val _state = MutableStateFlow(State())
    val state: StateFlow<State> = _state

    /** Stage 1's WireGuard handshakes: one account, one socket, this far apart (WgHello.stamp keeps them rising). */
    private const val WG_GAP_MS = 10L
    private const val STAGE0_WAIT_MS = 800

    // ------------------------------------------------------------ pure parts (tested)

    fun randomTargets(prefixes: List<String>, ports: List<Int>, n: Int, rnd: Random): List<String> {
        val ranges = prefixes.shuffled(rnd)
        val out = LinkedHashSet<String>()
        var guard = 0
        while (out.size < n && guard++ < n * 30) {
            out += "${ranges.random(rnd)}.${rnd.nextInt(1, 255)}:${ports.random(rnd)}"
        }
        return out.toList().shuffled(rnd)
    }

    private val V4 = Regex("""(?<![\d.])(\d{1,3}(?:\.\d{1,3}){3})(?::(\d{1,5}))?(?![\d.])""")

    /**
     * The «ip:port» in text pasted from a channel (one per line, or mixed with other words), for a
     * scan of [proto]. A bare IPv4 is taken only for HTTP/2 (port 443); the others need the port.
     * Invalid octets or ports are dropped, duplicates once, at most [max].
     */
    fun parseList(text: String, proto: Proto, max: Int = 1000): List<String> {
        val out = LinkedHashSet<String>()
        for (m in V4.findAll(text)) {
            val ip = m.groupValues[1]
            if (ip.split('.').any { it.toInt() > 255 }) continue
            val port = m.groupValues[2].toIntOrNull() ?: if (proto == Proto.H2) 443 else continue
            if (port !in 1..65535) continue
            out += "$ip:$port"
        }
        return out.take(max)
    }

    /** The /24 of an «ip:port», as «a.b.c». */
    fun range(endpoint: String): String = endpoint.substringBeforeLast(':').substringBeforeLast('.')

    /** The countries of [list] with at least one row, best row first (Scanner.RANK); unknown last. */
    fun countries(list: List<WgScan.Hit>): List<Pair<String, Int>> =
        Scanner.rank(list).groupBy { it.country.ifBlank { "??" } }.toList()
            .sortedBy { it.first == "??" }.map { it.first to it.second.size }

    /** [list] ranked, only country [cc] ("" for all). */
    fun inCountry(list: List<WgScan.Hit>, cc: String): List<WgScan.Hit> =
        Scanner.rank(list).filter { cc.isEmpty() || it.country.ifBlank { "??" } == cc }

    /**
     * The city of each row: its own when our core checked it, else the one a checked row of its /24
     * showed now, else one this network showed before ([known], /24 → colo).
     */
    fun withCities(hits: List<WgScan.Hit>, checked: Map<String, String>, known: Map<String, String>): List<WgScan.Hit> {
        val byRange = HashMap<String, String>()
        hits.forEach { h -> checked[h.endpoint]?.let { byRange.putIfAbsent(range(h.endpoint), it) } }
        return hits.map { h ->
            val own = checked[h.endpoint]
            h.copy(colo = own ?: byRange[range(h.endpoint)] ?: known[range(h.endpoint)] ?: h.colo, verified = own != null)
        }
    }

    /** The best rows to check with our core: one of every /24 first (more cities known), at most [n]. */
    fun toVerify(ranked: List<WgScan.Hit>, n: Int): List<WgScan.Hit> =
        (ranked.groupBy { range(it.endpoint) }.values.map { it.first() }.sortedWith(Scanner.RANK) + ranked).distinct().take(n)

    // ------------------------------------------------------------ lists

    private fun refresh(ctx: Context, s: State = _state.value): State {
        val store = EndpointStore.of(ctx).also { it.migrateLegacy() }
        val n = NetKind.of(ctx)
        return s.copy(network = n, lists = Category.entries.associateWith { store.list(it, n) },
            backups = Category.entries.filter { store.backup(it, n).isNotEmpty() }.toSet())
    }

    /** The saved lists of this kind of network (the screens call it when they open). */
    fun load(ctx: Context) {
        if (_state.value.running) return
        _state.value = refresh(ctx)
    }

    fun restoreBackup(ctx: Context, c: Category) {
        if (_state.value.running) return
        val ok = EndpointStore.of(ctx).restoreBackup(c, NetKind.of(ctx))
        _state.value = refresh(ctx).copy(result = if (ok) "لیست قبلی برگشت" else "بکاپی نیست", failed = !ok)
    }

    fun clear(ctx: Context, c: Category) {
        if (_state.value.running) return
        EndpointStore.of(ctx).clearCategory(c, NetKind.of(ctx))
        _state.value = refresh(ctx).copy(result = "لیست پاک شد (بکاپ می‌ماند)", failed = false)
    }

    /** Puts [hit] at the top of [c]: the gateway connect tries first. */
    fun pick(ctx: Context, c: Category, hit: WgScan.Hit) {
        EndpointStore.of(ctx).promote(c, NetKind.of(ctx), hit.endpoint)
        _state.value = refresh(ctx)
    }

    // ------------------------------------------------------------ running

    fun cancel() {
        job?.cancel()
        _state.value = _state.value.copy(running = false, job = null, stage = 0, result = "اسکن متوقف شد", failed = false)
    }

    /** Runs [scan]; [given]: addresses pasted from a channel, tested instead of a sample of the pool. */
    fun start(ctx: Context, scan: ScanJob, given: List<String>? = null) {
        if (_state.value.running) return
        _state.value = refresh(ctx).copy(running = true, job = scan, stage = 0, openPorts = emptyList(), portsAsked = 0,
            done = 0, total = 0, answered = 0, healthy = 0, verified = 0, result = null, failed = false)
        job = scope.launch {
            val line = try {
                run(ctx, scan, given)
            } catch (e: kotlinx.coroutines.CancellationException) {
                throw e
            } catch (e: Exception) {
                Engine.note("scan ${scan.label}: ${e.message}")
                _state.value = refresh(ctx).copy(running = false, job = null, stage = 0, result = e.message ?: "خطا", failed = true)
                return@launch
            }
            _state.value = refresh(ctx).copy(running = false, job = null, stage = 0, result = line, failed = false)
        }
    }

    private fun progress(f: (State) -> State) { _state.value = f(_state.value) }

    /** The account's own gateway address (endpoint_v4 / assigned_endpoint), without a port. */
    private fun seed(ctx: Context, scan: ScanJob, wg: WarpWg?): String? {
        val raw = when {
            scan.route == Route.ZERO_TRUST -> wg?.assigned?.ifBlank { null } ?: ZeroTrust.team(ctx)?.let { Kanki.account(ctx, "team-$it.json")?.endpoint }
            scan.proto == Proto.WG -> Kanki.account(ctx, Kanki.WG)?.endpoint
            else -> Kanki.account(ctx, Kanki.MASQUE)?.endpoint
        }?.trim()?.takeIf { it.isNotBlank() } ?: return null
        val ip = if (raw.count { it == ':' } == 1) raw.substringBefore(':') else raw
        return ip.takeIf { runCatching { EndpointPools.ipToLong(it) }.isSuccess }
    }

    /** One probe of [scan]'s kind to each endpoint; the round trip of each that answered. */
    private suspend fun probeAll(
        scan: ScanJob, wg: WarpWg?, junk: GameJunk, endpoints: List<String>, timeoutMs: Int, gapMs: Long,
        onEach: (done: Int, answered: Int) -> Unit,
    ): Map<String, Int> = when (scan.proto) {
        Proto.WG -> {
            var answered = 0
            var done = 0
            WgScan.probe(wg!!, scan.disguise, endpoints, waitMs = timeoutMs.toLong(), gapMs = { gapMs }, junk = junk, onEach = { d, ok ->
                if (ok) answered++ else done = d
                onEach(done, answered)
            })
        }
        Proto.H3 -> Scanner.stage1(endpoints, Scanner.WORKERS, onEach) { Scanner.quicProbe(it, timeoutMs) }
        Proto.H2 -> Scanner.stage1(endpoints, 48, onEach) { H2Scan.handshake(it.substringBeforeLast(':'), timeoutMs) }
    }

    private suspend fun run(ctx: Context, scan: ScanJob, given: List<String>?): String {
        val o = Prefs.options(ctx)
        val n = NetKind.of(ctx)
        val pools = EndpointPools.pools(scan.route, scan.proto)
        val wg: WarpWg? = when {
            scan.proto != Proto.WG -> null
            scan.route == Route.ZERO_TRUST -> ZeroTrust.identity(ctx) ?: error("Zero Trust ثبت نشده؛ از تنظیمات گیمر ثبتش کن")
            else -> {
                val err = Engine.register(ctx, Transport.WIREGUARD)
                WarpWg.load(ctx) ?: error("اکانت WireGuard ساخته نشد: ${err ?: "?"}")
            }
        }
        val seed = seed(ctx, scan, wg)
        val stage1Timeout = if (scan.proto == Proto.H2) 1500 else Scanner.STAGE1_TIMEOUT_MS
        val sampleTimeout = if (scan.proto == Proto.H2) 2000 else 1000

        // ---- stage 0: which of the pool's ports this network lets through
        val asked = EndpointPools.discoveryTargets(pools, seed)
        progress { it.copy(stage = 0, done = 0, total = asked.size, portsAsked = pools.flatMap { p -> p.ports }.distinct().size) }
        val zero = probeAll(scan, wg, o.gameJunk, asked, STAGE0_WAIT_MS, 5) { d, a -> progress { it.copy(done = d, answered = a) } }
        val narrowed = EndpointPools.narrow(pools, zero.keys)
        val open = if (zero.isEmpty()) emptyList() else narrowed.flatMap { it.ports }.distinct()
        progress { it.copy(openPorts = open) }
        Engine.note("scan ${scan.label}: stage 0 open ports ${if (open.isEmpty()) "none (all ports kept)" else open.joinToString(",")}" +
            " of ${pools.flatMap { it.ports }.distinct().size}; ${zero.size} of ${asked.size} probes answered")

        // ---- stage 1: the wide sample (or the pasted list)
        val targets = given?.map { if (':' in it) it else "$it:${if (scan.proto == Proto.WG) 2408 else 443}" }
            ?.filter { EndpointPools.allows(scan.route, scan.proto, it) }?.distinct()?.shuffled()
            ?: EndpointPools.stratified(narrowed, EndpointPools.budget(narrowed, scan.fast), seed)
        if (given != null && targets.isEmpty()) error("هیچ‌کدام از آی‌پی‌ها در بازه‌ی این دسته نبود")
        progress { it.copy(stage = 1, done = 0, total = targets.size, answered = 0) }
        val first = HashMap<String, Int>(zero.filterKeys { given == null })
        first += probeAll(scan, wg, o.gameJunk, targets, stage1Timeout, WG_GAP_MS) { d, a -> progress { it.copy(done = d, answered = a) } }
        progress { it.copy(answered = first.size) }
        if (first.isEmpty()) {
            Engine.note("scan ${scan.label}: tested ${targets.size}; nothing answered")
            error("از ${fa(targets.size)} آدرس هیچ‌کدام جواب نداد")
        }

        // ---- stage 2: five samples of the shortlist
        val cands = Scanner.shortlist(first)
        progress { it.copy(stage = 2, done = 0, total = cands.size) }
        val measured: List<WgScan.Hit> = if (scan.proto == Proto.WG) {
            val rtts = HashMap<String, MutableList<Int>>()
            repeat(Scanner.SAMPLES) { round ->
                WgScan.probe(wg!!, scan.disguise, cands.shuffled(), waitMs = sampleTimeout.toLong(), gapMs = { WG_GAP_MS }, junk = o.gameJunk)
                    .forEach { (ep, ms) -> rtts.getOrPut(ep) { ArrayList() } += ms }
                progress { it.copy(done = (round + 1) * cands.size / Scanner.SAMPLES, healthy = rtts.size) }
                delay(60)
            }
            cands.mapNotNull { ep -> rtts[ep]?.let { Scanner.summarize(ep, it, Scanner.SAMPLES) } }
        } else {
            Scanner.stage2(cands, Scanner.SAMPLES, workers = 16, onEach = { d -> progress { it.copy(done = d) } }) { ep ->
                if (scan.proto == Proto.H3) Scanner.quicProbe(ep, sampleTimeout) else H2Scan.handshake(ep.substringBeforeLast(':'), sampleTimeout)
            }
        }
        val ranked = Scanner.rank(measured.filter { it.lossPct < 100 }).take(Scanner.KEEP).map { it.copy(tag = scan.tag) }
        progress { it.copy(healthy = ranked.size) }
        if (ranked.isEmpty()) error("${fa(first.size)} آدرس یک بار جواب داد ولی در سنجش دوباره همه افت داشتند")

        // ---- stage 3: our core's real tunnel to the best few, and their city
        val file = when {
            scan.route == Route.ZERO_TRUST -> ZeroTrust.team(ctx)?.let { "team-$it.json" }
            scan.proto == Proto.WG -> Kanki.WG
            else -> Kanki.MASQUE
        }
        val checked = HashMap<String, String>()
        val pick = toVerify(ranked, scan.verifyCount)
        if (!Kanki.available()) Engine.note("scan ${scan.label}: our core is not loaded; no core check")
        else if (file == null || Kanki.account(ctx, file) == null) Engine.note("scan ${scan.label}: no ${file ?: "team"} account; no core check")
        else {
            progress { it.copy(stage = 3, done = 0, total = pick.size) }
            val awg = if (!scan.disguise) null else o.gameJunk.let { k ->
                JSONObject().put("jc", k.jc).put("jmin", k.jmin).put("jmax", k.jmax).put("i", JSONArray(Kanki.SIGNATURES))
            }
            val kind = when (scan.proto) { Proto.WG -> "wg"; Proto.H3 -> "h3"; Proto.H2 -> "h2" }
            for ((i, h) in pick.withIndex()) {
                val p = Kanki.probe(ctx, file, kind, h.endpoint, awg, timeoutS = 12)
                if (p != null && p.colo.isNotBlank()) {
                    checked[h.endpoint] = p.colo.uppercase()
                    Engine.note("scan ${scan.label}: ${h.endpoint} → ${p.colo} (core check)")
                } else Engine.note("scan ${scan.label}: ${h.endpoint} did not carry a request (core check)")
                progress { it.copy(done = i + 1, verified = checked.size) }
            }
        }
        val store = EndpointStore.of(ctx)
        val known = Category.entries.flatMap { store.list(it, n) }.filter { it.colo.isNotBlank() }
            .sortedByDescending { it.verified }.groupBy { range(it.endpoint) }.mapValues { it.value.first().colo }
        val final = withCities(ranked, checked, known)
        val other = if (scan.category == Category.NORMAL_WG) store.list(scan.category, n).filter { o2 -> final.none { it.endpoint == o2.endpoint } } else emptyList()
        store.save(scan.category, n, final + other)
        Engine.note("scan ${scan.label}: stage 0 open ports ${open.size}; tested ${targets.size}; stage 1 answered ${first.size};" +
            " stage 2 healthy ${ranked.size}; verified by our core ${checked.size}; cities ${final.count { it.colo.isNotBlank() }}")
        val cc = final.map { it.country }.filter { it.isNotBlank() && it != "??" }.distinct().size
        return "${fa(ranked.size)} سالم از ${fa(first.size)} جواب" + (if (checked.isNotEmpty()) " · ${fa(checked.size)} تایید هسته" else "") +
            (if (cc > 0) " · ${fa(cc)} کشور" else "")
    }

    private const val FA = "۰۱۲۳۴۵۶۷۸۹"
    private fun fa(n: Int): String = n.toString().map { if (it in '0'..'9') FA[it - '0'] else it }.joinToString("")
}
