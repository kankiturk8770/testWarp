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
        /** Every probe sent so far in this scan, stage 0 and the seeds included (so answered ≤ tested). */
        val tested: Int = 0,
        /** The list [result] and the numbers above belong to: the banner shows them only on that list. */
        val resultFor: Category? = null,
        /** The short code of a failed scan («NO_OPEN_PORT», …), "" otherwise. */
        val errCode: String = "",
    ) {
        /** Whether the numbers and [result] are about [c] (a scan of it running, or its last result). */
        fun about(c: Category): Boolean = (running && job?.category == c) || (!running && resultFor == c)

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

    private val V4 = Regex("""(?<![\d.])(\d{1,3}(?:\.\d{1,3}){3})(?:\s*:\s*(\d{1,5}))?(?![\d.])""")
    private val V6 = Regex("""\[([0-9A-Fa-f:.]{2,45})]\s*:\s*(\d{1,5})(?!\d)""")
    private const val FA_DIGITS = "۰۱۲۳۴۵۶۷۸۹"
    private const val AR_DIGITS = "٠١٢٣٤٥٦٧٨٩"

    /** Persian and Arabic digits as ASCII, the Persian «٫» and full-width colon as plain ones (Telegram posts mix them). */
    fun asciiDigits(text: String): String = buildString(text.length) {
        for (ch in text) append(
            when (ch) {
                in FA_DIGITS -> '0' + FA_DIGITS.indexOf(ch)
                in AR_DIGITS -> '0' + AR_DIGITS.indexOf(ch)
                '٫' -> '.'
                '：' -> ':'
                else -> ch
            }
        )
    }

    /**
     * Every «IPv4:port» and «[IPv6]:port» in text pasted from a channel, whatever is around it
     * (Persian words, emoji, hashtags, captions): bad octets, bad IPv6 and ports out of 1..65535 are
     * dropped, each endpoint once, at most [max]. A bare IPv4 is taken only when [bareAs] is set
     * (HTTP/2: port 443).
     */
    fun parseEndpoints(text: String, bareAs: Int? = null, max: Int = 1000): List<String> {
        val t = asciiDigits(text)
        val found = ArrayList<Pair<Int, String>>()
        for (m in V6.findAll(t)) {
            val ip = m.groupValues[1]
            val port = m.groupValues[2].toIntOrNull() ?: continue
            if (port !in 1..65535 || !IpCheck.isIpv6(ip)) continue
            found += m.range.first to "[${ip.lowercase()}]:$port"
        }
        for (m in V4.findAll(t)) {
            val ip = m.groupValues[1]
            if (!IpCheck.isIpv4(ip)) continue
            val port = m.groupValues[2].toIntOrNull() ?: bareAs ?: continue
            if (port !in 1..65535) continue
            found += m.range.first to "$ip:$port"
        }
        return found.sortedBy { it.first }.map { it.second }.distinct().take(max)
    }

    /**
     * The scan's two numbers after stage 1 has sent [sent1] probes of which [answered1] answered: every
     * probe so far (stage 0's [asked0] base addresses included) and every gateway that answered (stage
     * 0's [answered0] included). 0.17.1 counted stage 0's answers but not its probes («tested 687;
     * answered 703»); each answer is one of the probes, so answered ≤ tested always.
     */
    fun counts(asked0: Int, answered0: Int, sent1: Int, answered1: Int): Pair<Int, Int> {
        val tested = asked0 + sent1
        return tested to minOf(answered0 + answered1, tested)
    }

    /** The old name of [parseEndpoints] for one tunnel: a bare IPv4 only for HTTP/2 (port 443). */
    fun parseList(text: String, proto: Proto, max: Int = 1000): List<String> =
        parseEndpoints(text, if (proto == Proto.H2) 443 else null, max)

    /** What of a pasted list can go to [c]: (inside its pool, outside it). */
    fun splitForCategory(c: Category, endpoints: List<String>): Pair<List<String>, List<String>> = endpoints.partition { c.allows(it) }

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
            done = 0, total = 0, answered = 0, healthy = 0, verified = 0, blacklisted = 0, top = 0, reserved = 0, result = null, failed = false,
            tested = 0, resultFor = scan.category, errCode = "")
        job = scope.launch {
            val line = try {
                if (given != null) importTest(ctx, scan, given, ::progress) else run(ctx, scan, Profile.of(scan), ::progress)
            } catch (e: kotlinx.coroutines.CancellationException) {
                throw e
            } catch (e: Exception) {
                val err = (e as? ErrException)?.err ?: Err(Err.CORE_ERROR, e.message ?: e.javaClass.simpleName)
                Engine.noteError("scan ${scan.label} [${scan.category.key}@${NetKind.of(ctx).key}]", err)
                _state.value = refresh(ctx).copy(running = false, job = null, stage = 0, result = err.short, failed = true,
                    resultFor = scan.category, errCode = err.code)
                return@launch
            }
            _state.value = refresh(ctx).copy(running = false, job = null, stage = 0, result = line, failed = false, resultFor = scan.category)
        }
    }

    private fun progress(f: (State) -> State) { _state.value = f(_state.value) }

    /**
     * «افزودن مستقیم به لیست»: the pasted [endpoints] of [c]'s pool join its top list unmeasured (no
     * ping or loss claimed); the number added and the number outside the pool.
     */
    fun addDirect(ctx: Context, c: Category, endpoints: List<String>): Pair<Int, Int> {
        val (inside, outside) = splitForCategory(c, endpoints)
        val n = EndpointStore.of(ctx).addUnmeasured(c, NetKind.of(ctx), inside)
        Engine.note("import ${c.key}@${NetKind.of(ctx).key}: ${endpoints.size} pasted; $n added unmeasured; ${outside.size} outside the pool; ${inside.size - n} already there")
        _state.value = refresh(ctx).copy(result = "${fa(n)} آی‌پی به لیست اضافه شد" + (if (outside.isNotEmpty()) " · ${fa(outside.size)} خارج از بازه‌ی این دسته" else ""),
            failed = n == 0, resultFor = c, errCode = if (n == 0) Err.NOT_IN_POOL else "")
        return n to outside.size
    }

    /**
     * How deep one scan goes. The scans of «تست آی‌پی» ([of]); [AUTO] is the gamer's fill when its list is
     * empty and connect was tapped: the same stages, smaller, no core check (the connect right after it is one).
     */
    data class Profile(val budget: Int?, val shortlist: Int, val samples: Int, val verify: Boolean) {
        companion object {
            fun of(scan: ScanJob) = Profile(null, if (scan.fast) Scanner.SHORTLIST_FAST else Scanner.SHORTLIST, Scanner.SAMPLES, true)
            val AUTO = Profile(160, 10, 3, false)
        }
    }

    /**
     * The gamer's list [scan] is empty: a quick real scan of its own pool only (never another list's),
     * the healthy ones saved to its top list and reserve, fastest first. The endpoints, best first.
     */
    suspend fun autoFill(ctx: Context, scan: ScanJob): List<String> {
        val line = run(ctx, scan, Profile.AUTO) { }
        Engine.note("game auto scan ${scan.category.key}: $line")
        val store = EndpointStore.of(ctx)
        val n = NetKind.of(ctx)
        _state.value = refresh(ctx)
        return store.list(scan.category, n).map { it.endpoint } + store.reserve(scan.category, n).map { it.endpoint }
    }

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

    /** The scan's account: the team's for «مسیر Z» (its MASQUE certificate for H3), the personal one otherwise. */
    private suspend fun prepare(ctx: Context, scan: ScanJob): WarpWg? {
        if (scan.route == Route.ZERO_TRUST && ZeroTrust.team(ctx) == null) fail(Err.Z_NOT_ACTIVE, "scan ${scan.label}: «مسیر Z» is not activated (no Zero Trust team on this phone)")
        if (scan.route == Route.ZERO_TRUST && scan.proto != Proto.WG && ZeroTrust.masqueFile(ctx) == null)
            fail(Err.Z_MASQUE_NO_CERT, "scan ${scan.label}: the Zero Trust team has no MASQUE certificate (team-<team>-masque.json); the personal 198.x range is never used for Z")
        return when {
            scan.proto != Proto.WG -> {
                if (scan.route == Route.PERSONAL) Engine.register(ctx, Transport.MASQUE_H3)
                null
            }
            scan.route == Route.ZERO_TRUST -> ZeroTrust.identity(ctx) ?: fail(Err.NO_ACCOUNT, "scan ${scan.label}: the team's WireGuard account could not be read")
            else -> {
                val err = Engine.register(ctx, Transport.WIREGUARD)
                WarpWg.load(ctx) ?: fail(Err.NO_ACCOUNT, "scan ${scan.label}: no WireGuard account (${err ?: "?"})")
            }
        }
    }

    private suspend fun run(ctx: Context, scan: ScanJob, p: Profile, progress: ((State) -> State) -> Unit): String {
        val o = Prefs.options(ctx)
        val n = NetKind.of(ctx)
        val c = scan.category
        val pools = EndpointPools.pools(scan.route, scan.proto)
        val wg = prepare(ctx, scan)
        val seed = seed(ctx, scan, wg)

        // ---- stage 0: which of the pool's ports this network lets through
        val asked = EndpointPools.discoveryTargets(pools, seed)
        progress { it.copy(stage = 0, done = 0, total = asked.size, portsAsked = pools.flatMap { p -> p.ports }.distinct().size) }
        val zero = probeAll(scan, wg, o.gameJunk, asked, Scanner.STAGE0_TIMEOUT_MS, stage0 = true) { d, a -> progress { it.copy(done = d, tested = d, answered = a) } }
        val narrowed = EndpointPools.narrow(pools, zero.keys)
        val open = if (zero.isEmpty()) emptyList() else narrowed.flatMap { it.ports }.distinct()
        progress { it.copy(openPorts = open) }
        Engine.note("scan ${scan.label}: stage 0 open ports ${if (open.isEmpty()) "none (all ports kept)" else open.joinToString(",")}" +
            " of ${pools.flatMap { it.ports }.distinct().size}; ${zero.size} of ${asked.size} probes answered")

        // ---- stage 1: the base gateways, then the wide sample
        val budget = p.budget?.let { minOf(it, EndpointPools.size(narrowed)) } ?: EndpointPools.budget(narrowed, scan.fast)
        val targets = (EndpointPools.priorityTargets(narrowed, scan.proto, seed) + EndpointPools.stratified(narrowed, budget, seed))
            .distinct().filter { it !in zero && c.allows(it) }.let { if (p.budget != null) it.take(p.budget) else it }
        progress { it.copy(stage = 1, done = 0, total = targets.size) }
        val first = HashMap<String, Int>(zero)
        val base = first.size
        first += probeAll(scan, wg, o.gameJunk, targets, Scanner.STAGE1_TIMEOUT_MS, stage0 = false) { d, a ->
            val (t, ans) = counts(asked.size, base, d, a)
            progress { it.copy(done = d, tested = t, answered = ans) }
        }
        val tested = counts(asked.size, base, targets.size, first.size - base).first
        progress { it.copy(answered = first.size, tested = tested) }
        if (first.isEmpty()) {
            fail(if (zero.isEmpty()) Err.NO_OPEN_PORT else Err.HANDSHAKE_TIMEOUT,
                "scan ${scan.label} [${c.key}@${n.key}]: tested $tested (stage 0 ${asked.size}, stage 1 ${targets.size}); nothing answered" +
                    if (zero.isEmpty()) "; no port of ${pools.flatMap { it.ports }.distinct().size} answered on the base addresses" else "")
        }

        // ---- stage 2: five paced samples of the shortlist, loss > 20 % dropped
        val cands = Scanner.shortlist(first, p.shortlist)
        progress { it.copy(stage = 2, done = 0, total = cands.size) }
        val measured = measure(scan, wg, o.gameJunk, cands, p.samples) { d -> progress { it.copy(done = d) } }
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
        if (!p.verify) Unit
        else if (!Kanki.available()) Engine.note("scan ${scan.label}: our core is not loaded; no core check")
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
        val top = if (p.verify) store.save(c, n, final, alive) else store.merge(c, n, final, alive)
        val reserved = store.reserve(c, n).size
        progress { it.copy(top = top.size, reserved = reserved) }
        Engine.note("scan ${scan.label}: stage 0 open ports ${open.size}; tested $tested (stage 0 ${asked.size} + stage 1 ${targets.size}); answered ${first.size};" +
            " stage 2 healthy ${ranked.size}; dropped ${sick.size}; blacklisted ${black.size}; verified by our core ${checked.size};" +
            " saved top ${top.size} + reserve $reserved; cities ${final.count { it.colo.isNotBlank() }}")
        if (top.isEmpty() && reserved == 0) fail(Err.SCAN_LOSSY, "scan ${scan.label}: ${first.size} answered once but every one lost more than ${EndpointStore.MAX_LOSS}% when measured again")
        val cc = final.map { it.country }.filter { it.isNotBlank() && it != "??" }.distinct().size
        return summary(first.size, top.size, reserved) + (if (checked.isNotEmpty()) " · ${fa(checked.size)} تایید هسته" else "") +
            (if (cc > 0) " · ${fa(cc)} کشور" else "")
    }

    /** Stage 2: [samples] paced real probes of each of [cands]. */
    private suspend fun measure(scan: ScanJob, wg: WarpWg?, junk: GameJunk, cands: List<String>, samples: Int, onEach: (Int) -> Unit): List<WgScan.Hit> =
        Scanner.stage2(cands, samples, Scanner.STAGE2_WORKERS, Scanner.PACING_MS, onEach = onEach) { ep ->
            when (scan.proto) {
                Proto.WG -> Scanner.wgHandshake(wg!!.config(ep, scan.disguise, junk = junk), ep, 1000, Scanner.WG_STAGE2_GAP_MS)
                Proto.H3 -> Scanner.quicProbe(ep, 1000)
                Proto.H2 -> H2Scan.handshake(ep.substringBeforeLast(':'), 2000)
            }
        }

    /**
     * «تست سریع و ذخیره» of a pasted list: only the endpoints of [scan]'s own pool, each measured like
     * stage 2 (five paced real probes), the healthy ones ranked into the list's top 50 and reserve
     * ([EndpointStore.merge]: the rest of the list stays).
     */
    private suspend fun importTest(ctx: Context, scan: ScanJob, given: List<String>, progress: ((State) -> State) -> Unit): String {
        val c = scan.category
        val n = NetKind.of(ctx)
        val (inside, outside) = splitForCategory(c, given)
        if (inside.isEmpty()) fail(Err.NOT_IN_POOL, "import ${c.key}: none of ${given.size} pasted endpoints is in this list's pool (${EndpointPools.pools(c.route, c.proto).joinToString { it.cidr }})")
        val wg = prepare(ctx, scan)
        val o = Prefs.options(ctx)
        val list = inside.take(IMPORT_MAX)
        progress { it.copy(stage = 2, done = 0, total = list.size, tested = list.size) }
        val measured = measure(scan, wg, o.gameJunk, list, Scanner.SAMPLES) { d -> progress { it.copy(done = d) } }
        val healthy = Scanner.healthy(measured).map { it.copy(tag = scan.tag) }
        progress { it.copy(answered = measured.size, healthy = healthy.size) }
        if (healthy.isEmpty()) fail(if (measured.isEmpty()) Err.HANDSHAKE_TIMEOUT else Err.SCAN_LOSSY,
            "import ${c.key}@${n.key}: ${list.size} tested; ${measured.size} answered; none healthy (loss ≤ ${EndpointStore.MAX_LOSS}%)")
        val top = EndpointStore.of(ctx).merge(c, n, healthy)
        Engine.note("import ${c.key}@${n.key}: ${given.size} pasted; ${outside.size} outside the pool; tested ${list.size}; answered ${measured.size}; healthy ${healthy.size}; top now ${top.size}")
        return "${fa(healthy.size)} سالم از ${fa(list.size)} ذخیره شد" + (if (outside.isNotEmpty()) " · ${fa(outside.size)} خارج از بازه" else "")
    }

    private const val IMPORT_MAX = 300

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
