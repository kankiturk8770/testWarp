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
        require(proto == Proto.WG || !disguise) { "the Amnezia junk is WireGuard's" }
        require(gamer || route == Route.PERSONAL) { "the normal user has no Zero Trust route" }
        require(route == Route.PERSONAL || proto != Proto.H2) { "the Zero Trust route has no MASQUE over HTTP/2 list" }
    }

    /** The list the results go to: one of seven, never another's. */
    val category: Category
        get() = Category.entries.first { it.gamer == gamer && it.route == route && it.proto == proto }

    /** The small tag of each result row: WG, AWG, H3, H2, «Z·» in front for Zero Trust. */
    val tag: String
        get() = (if (route == Route.ZERO_TRUST) "Z·" else "") + when (proto) {
            Proto.H3 -> "H3"; Proto.H2 -> "H2"; Proto.WG -> if (disguise) "AWG" else "WG"
        }

    /** How many of the best must get a real tunnel of our core and a request through it. */
    val verifyCount: Int get() = if (fast) 5 else 8

    val label: String get() = listOf(if (gamer) "game" else "normal", tag.lowercase(), if (fast) "quick" else "full").joinToString(" ")

    companion object {
        /** The normal user's «WG / Amnezia», «Masque H3», «Masque H2»; WG with the junk unless plain WireGuard is the one picked. */
        fun normal(proto: Proto, transport: Transport, fast: Boolean) =
            ScanJob(Route.PERSONAL, proto, proto == Proto.WG && transport != Transport.WIREGUARD, gamer = false, fast = fast)

        /** The gamer's engine [t] (WireGuard, Amnezia, MASQUE H3), on the personal pool or Zero Trust's ([z]). */
        fun gamer(t: Transport, z: Boolean, fast: Boolean): ScanJob {
            val proto = if (t == Transport.MASQUE_H3) Proto.H3 else Proto.WG
            return ScanJob(if (z) Route.ZERO_TRUST else Route.PERSONAL, proto, t == Transport.AMNEZIA, gamer = true, fast = fast)
        }
    }
}

/**
 * The scan engine behind «تست آی‌پی», the same four stages for every one of the seven lists:
 *  0. the ports this network lets through: every port of the pool on a few base addresses
 *     (EndpointPools.discoveryTargets), [Scanner.STAGE0_WORKERS] at a time, [Scanner.STAGE0_TIMEOUT_MS];
 *     stage 1 then scans only those (all of them if none answered);
 *  1. MASQUE's real base gateways first (EndpointPools.priorityTargets), then a balanced sample of
 *     the pool, one real probe each, paced (Scanner): the account's WireGuard handshake (Amnezia's
 *     junk first when disguised), a 1200-byte QUIC packet that forces Version Negotiation, or a
 *     TLS handshake on TCP 443;
 *  2. the best of them five more times each, a few at a time, 300 ms between the samples of one,
 *     each WireGuard sample a new handshake (port, sender index, time): ping, jitter, loss. More
 *     than [EndpointStore.MAX_LOSS] % lost and it is dropped, never saved;
 *  3. our core opens a short real tunnel to the best ones and sends a request through it: those get
 *     «تایید هسته» and their city. A MASQUE gateway it refuses (wrong key, no request through it) is
 *     blacklisted for this scan, out of both layers, and the next one is checked instead.
 * Then the two layers: the top 50 and the reserve pool (every other gateway that answered).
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
        /** Every gateway that answered so far (stages 0 and 1). */
        val answered: Int = 0,
        val healthy: Int = 0,
        val verified: Int = 0,
        val blacklisted: Int = 0,
        /** After the scan: how many went to the top list and how many to the reserve. */
        val top: Int = 0,
        val reserved: Int = 0,
        val network: NetKind = NetKind.WIFI,
        val lists: Map<Category, List<WgScan.Hit>> = emptyMap(),
        val reserves: Map<Category, List<ReserveHit>> = emptyMap(),
        val selected: Map<Category, String> = emptyMap(),
        val backups: Set<Category> = emptySet(),
        val result: String? = null,
        val failed: Boolean = false,
    ) {
        fun of(c: Category): List<WgScan.Hit> = lists[c].orEmpty()
        fun reserveOf(c: Category): List<ReserveHit> = reserves[c].orEmpty()
        /** The chosen server of [c]: the one picked by hand, else the best of the top list. */
        fun chosen(c: Category): String? = selected[c] ?: of(c).firstOrNull()?.endpoint
    }

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private var job: Job? = null
    private val _state = MutableStateFlow(State())
    val state: StateFlow<State> = _state

    /** «the core said no» for a MASQUE gateway: its key, or nothing came through it. */
    private val REFUSED = Regex("gateway key does not match|did not carry a request|unknown certificate", RegexOption.IGNORE_CASE)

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
            reserves = Category.entries.associateWith { store.reserve(it, n) },
            selected = Category.entries.mapNotNull { c -> store.selected(c, n)?.let { c to it } }.toMap(),
            backups = Category.entries.filter { store.hasBackup(it, n) }.toSet())
    }

    /** The saved lists of this kind of network (the screens call it when they open). */
    fun load(ctx: Context) {
        if (_state.value.running) return
        _state.value = refresh(ctx)
    }

    fun restoreBackup(ctx: Context, c: Category) {
        if (_state.value.running) return
        val ok = EndpointStore.of(ctx).restoreBackup(c, NetKind.of(ctx))
        _state.value = refresh(ctx).copy(result = if (ok) "لیست و مخزن قبلی برگشت" else "بکاپی نیست", failed = !ok)
    }

    /** Empties [c]'s top list and reserve (the backup stays). */
    fun clear(ctx: Context, c: Category) {
        if (_state.value.running) return
        EndpointStore.of(ctx).clearCategory(c, NetKind.of(ctx))
        _state.value = refresh(ctx).copy(result = "لیست و مخزن این دسته پاک شد (بکاپ می‌ماند)", failed = false)
    }

    /** Makes [endpoint] the server of [c] connect goes to first, exactly that one. */
    fun pick(ctx: Context, c: Category, endpoint: String) {
        EndpointStore.of(ctx).select(c, NetKind.of(ctx), endpoint)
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
            done = 0, total = 0, answered = 0, healthy = 0, verified = 0, blacklisted = 0, top = 0, reserved = 0, result = null, failed = false)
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

    /** One probe of [scan]'s kind to each endpoint, paced; the round trip of each that answered. */
    private suspend fun probeAll(
        scan: ScanJob, wg: WarpWg?, junk: GameJunk, endpoints: List<String>, timeoutMs: Int, stage0: Boolean,
        onEach: (done: Int, answered: Int) -> Unit,
    ): Map<String, Int> = when (scan.proto) {
        Proto.WG -> Scanner.stage1(endpoints, if (stage0) Scanner.STAGE0_WORKERS else Scanner.WG_WORKERS, onEach) { ep ->
            Scanner.wgHandshake(wg!!.config(ep, scan.disguise, junk = junk), ep, timeoutMs,
                if (stage0) Scanner.WG_STAGE0_GAP_MS else Scanner.WG_STAGE1_GAP_MS)
        }
        Proto.H3 -> Scanner.stage1(endpoints, if (stage0) Scanner.STAGE0_WORKERS else Scanner.H3_WORKERS, onEach) { Scanner.quicProbe(it, timeoutMs) }
        Proto.H2 -> Scanner.stage1(endpoints, if (stage0) Scanner.STAGE0_WORKERS else Scanner.H2_WORKERS, onEach) {
            H2Scan.handshake(it.substringBeforeLast(':'), maxOf(timeoutMs, 1200))
        }
    }

    private suspend fun run(ctx: Context, scan: ScanJob, given: List<String>?): String {
        val o = Prefs.options(ctx)
        val n = NetKind.of(ctx)
        val c = scan.category
        if (scan.route == Route.ZERO_TRUST && scan.proto != Proto.WG && ZeroTrust.masqueFile(ctx) == null) {
            Engine.note("scan ${scan.label}: off: our core has no MASQUE certificate for the Zero Trust team (WireGuard only); the personal 198.x range is never used for Z")
            error(ZeroTrust.Z_H3_OFF)
        }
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

        // ---- stage 0: which of the pool's ports this network lets through
        val asked = EndpointPools.discoveryTargets(pools, seed)
        progress { it.copy(stage = 0, done = 0, total = asked.size, portsAsked = pools.flatMap { p -> p.ports }.distinct().size) }
        val zero = probeAll(scan, wg, o.gameJunk, asked, Scanner.STAGE0_TIMEOUT_MS, stage0 = true) { d, a -> progress { it.copy(done = d, answered = a) } }
        val narrowed = EndpointPools.narrow(pools, zero.keys)
        val open = if (zero.isEmpty()) emptyList() else narrowed.flatMap { it.ports }.distinct()
        progress { it.copy(openPorts = open) }
        Engine.note("scan ${scan.label}: stage 0 open ports ${if (open.isEmpty()) "none (all ports kept)" else open.joinToString(",")}" +
            " of ${pools.flatMap { it.ports }.distinct().size}; ${zero.size} of ${asked.size} probes answered")

        // ---- stage 1: the base gateways, then the wide sample (or the pasted list)
        val targets = given?.map { if (':' in it) it else "$it:${if (scan.proto == Proto.WG) 2408 else 443}" }
            ?.filter { c.allows(it) }?.distinct()?.shuffled()
            ?: (EndpointPools.priorityTargets(narrowed, scan.proto, seed) +
                EndpointPools.stratified(narrowed, EndpointPools.budget(narrowed, scan.fast), seed)).distinct().filter { it !in zero }
        if (given != null && targets.isEmpty()) error("هیچ‌کدام از آی‌پی‌ها در بازه‌ی این دسته نبود")
        progress { it.copy(stage = 1, done = 0, total = targets.size) }
        val first = HashMap<String, Int>(zero.filterKeys { given == null })
        val base = first.size
        first += probeAll(scan, wg, o.gameJunk, targets, Scanner.STAGE1_TIMEOUT_MS, stage0 = false) { d, a -> progress { it.copy(done = d, answered = base + a) } }
        progress { it.copy(answered = first.size) }
        if (first.isEmpty()) {
            Engine.note("scan ${scan.label}: tested ${targets.size}; nothing answered")
            error("از ${fa(targets.size)} آدرس هیچ‌کدام جواب نداد")
        }

        // ---- stage 2: five paced samples of the shortlist, loss > 20 % dropped
        val cands = Scanner.shortlist(first, if (scan.fast) Scanner.SHORTLIST_FAST else Scanner.SHORTLIST)
        progress { it.copy(stage = 2, done = 0, total = cands.size) }
        val measured = Scanner.stage2(cands, Scanner.SAMPLES, Scanner.STAGE2_WORKERS, Scanner.PACING_MS, onEach = { d -> progress { it.copy(done = d) } }) { ep ->
            when (scan.proto) {
                Proto.WG -> Scanner.wgHandshake(wg!!.config(ep, scan.disguise, junk = o.gameJunk), ep, 1000, Scanner.WG_STAGE2_GAP_MS)
                Proto.H3 -> Scanner.quicProbe(ep, 1000)
                Proto.H2 -> H2Scan.handshake(ep.substringBeforeLast(':'), 2000)
            }
        }
        val sick = measured.filter { it.lossPct > EndpointStore.MAX_LOSS }.map { it.endpoint }.toSet()
        var ranked = Scanner.healthy(measured).map { it.copy(tag = scan.tag) }
        progress { it.copy(healthy = ranked.size) }
        Engine.note("scan ${scan.label}: stage 2 measured ${measured.size}; healthy ${ranked.size}; dropped (loss > ${EndpointStore.MAX_LOSS}%) ${sick.size}")

        // ---- stage 3: our core's real tunnel to the best ones; MASQUE's refused ones blacklisted
        val file = when {
            scan.route == Route.ZERO_TRUST -> if (scan.proto == Proto.WG) ZeroTrust.team(ctx)?.let { "team-$it.json" } else ZeroTrust.masqueFile(ctx)?.name
            scan.proto == Proto.WG -> Kanki.WG
            else -> Kanki.MASQUE
        }
        val checked = HashMap<String, String>()
        val black = LinkedHashSet<String>()
        val masque = scan.proto != Proto.WG
        if (!Kanki.available()) Engine.note("scan ${scan.label}: our core is not loaded; no core check")
        else if (file == null || Kanki.account(ctx, file) == null) Engine.note("scan ${scan.label}: no ${file ?: "team"} account; no core check")
        else {
            val awg = if (!scan.disguise) null else o.gameJunk.let { k ->
                JSONObject().put("jc", k.jc).put("jmin", k.jmin).put("jmax", k.jmax).put("i", JSONArray(Kanki.SIGNATURES))
            }
            val kind = when (scan.proto) { Proto.WG -> "wg"; Proto.H3 -> "h3"; Proto.H2 -> "h2" }
            // the best of every /24 first, then the rest; MASQUE goes on past refused ones (up to three times as many)
            val queue = ArrayDeque(toVerify(ranked, ranked.size))
            val limit = if (masque) scan.verifyCount * 3 else scan.verifyCount
            var tried = 0
            progress { it.copy(stage = 3, done = 0, total = minOf(scan.verifyCount, queue.size)) }
            while (queue.isNotEmpty() && checked.size < scan.verifyCount && tried < limit) {
                val h = queue.removeFirst()
                tried++
                val p = Kanki.probe(ctx, file, kind, h.endpoint, awg, timeoutS = 12)
                if (p != null && p.colo.isNotBlank()) {
                    checked[h.endpoint] = p.colo.uppercase()
                    Engine.note("scan ${scan.label}: ${h.endpoint} → ${p.colo} (core check)")
                } else {
                    val why = Kanki.lastProbeError
                    if (masque && blacklistable(why)) {
                        black += h.endpoint
                        Engine.note("scan ${scan.label}: ${h.endpoint} blacklisted ($why); next candidate")
                    } else Engine.note("scan ${scan.label}: ${h.endpoint} did not carry a request (core check: $why)")
                }
                progress { it.copy(done = checked.size, verified = checked.size, blacklisted = black.size) }
            }
            // 162.159.199.x joins MASQUE's pool only once our core carried a request through it with this key
            if (masque && scan.route == Route.PERSONAL && !EndpointPools.masque199Verified && !scan.fast) {
                val probe199 = "${EndpointPools.MASQUE_199}.1:443"
                val p = Kanki.probe(ctx, file, kind, probe199, null, timeoutS = 12)
                if (p != null && p.colo.isNotBlank()) {
                    Prefs.setMasque199(ctx, true)
                    Engine.note("scan ${scan.label}: $probe199 → ${p.colo}: 162.159.199.0/24 verified with the MASQUE key; added to the MASQUE pool")
                } else Engine.note("scan ${scan.label}: $probe199 not verified (${Kanki.lastProbeError}); 199.x stays out of the pool")
            }
        }
        ranked = ranked.filter { it.endpoint !in black }
        val store = EndpointStore.of(ctx)
        val known = Category.entries.flatMap { store.list(it, n) }.filter { it.colo.isNotBlank() }
            .sortedByDescending { it.verified }.groupBy { range(it.endpoint) }.mapValues { it.value.first().colo }
        val final = withCities(ranked, checked, known)
        val cityOf = final.filter { it.colo.isNotBlank() }.groupBy { range(it.endpoint) }.mapValues { it.value.first().colo } + known.filterKeys { true }
        val alive = reserveFrom(first, final.map { it.endpoint }.toSet() + sick + black) { ep -> cityOf[range(ep)].orEmpty() }
        val top = store.save(c, n, final, alive)
        val reserved = store.reserve(c, n).size
        progress { it.copy(top = top.size, reserved = reserved) }
        Engine.note("scan ${scan.label}: stage 0 open ports ${open.size}; tested ${targets.size}; stage 1 answered ${first.size};" +
            " stage 2 healthy ${ranked.size}; dropped ${sick.size}; blacklisted ${black.size}; verified by our core ${checked.size};" +
            " saved top ${top.size} + reserve $reserved; cities ${final.count { it.colo.isNotBlank() }}")
        if (top.isEmpty() && reserved == 0) error("${fa(first.size)} آدرس یک بار جواب داد ولی در سنجش دوباره همه افت بیشتر از ۲۰٪ داشتند")
        val cc = final.map { it.country }.filter { it.isNotBlank() && it != "??" }.distinct().size
        return summary(first.size, top.size, reserved) + (if (checked.isNotEmpty()) " · ${fa(checked.size)} تایید هسته" else "") +
            (if (cc > 0) " · ${fa(cc)} کشور" else "")
    }

    /** «۲۹۵۹ زنده · ۵۰ برتر + ۲۹۰۹ در مخزن ذخیره». */
    fun summary(alive: Int, top: Int, reserve: Int): String = "${fa(alive)} زنده · ${fa(top)} برتر + ${fa(reserve)} در مخزن ذخیره"

    /** Whether the core's [error] for a MASQUE gateway means «never this one»: a wrong key, or nothing came through it. */
    fun blacklistable(error: String): Boolean = REFUSED.containsMatchIn(error)

    /**
     * The reserve of a scan: every gateway that answered ([first]: endpoint → round trip) but is not
     * on the top list, not lossy and not blacklisted ([skip]), fastest first, with its range's city.
     */
    fun reserveFrom(first: Map<String, Int>, skip: Set<String>, city: (String) -> String): List<ReserveHit> =
        first.entries.filter { it.key !in skip }.sortedWith(compareBy({ it.value }, { it.key })).map { ReserveHit(it.key, it.value, city(it.key)) }

    private const val FA = "۰۱۲۳۴۵۶۷۸۹"
    private fun fa(n: Int): String = n.toString().map { if (it in '0'..'9') FA[it - '0'] else it }.joinToString("")
}
