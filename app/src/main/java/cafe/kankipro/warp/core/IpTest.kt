package cafe.kankipro.warp.core

import android.content.Context
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.runInterruptible
import kotlinx.coroutines.withContext
import org.json.JSONArray
import org.json.JSONObject
import kotlin.random.Random

/**
 * One scan: whose pool ([route]), which tunnel ([proto]), quick or full. WireGuard pools are always
 * scanned with Amnezia's junk ([disguise]): plain WireGuard is what DPI drops first, and a gateway that
 * answers the disguised handshake serves plain WireGuard too, so AWG and WG share the results.
 */
data class ScanJob(val route: Route, val proto: Proto, val fast: Boolean) {
    val disguise: Boolean get() = proto == Proto.WG

    /** The list the results go to: one of six, never another's. */
    val category: Category get() = Category.of(route, proto)

    /** The small tag of each result row: AWG, H3, H2, «Z·» in front for Zero Trust. */
    val tag: String
        get() = (if (route == Route.ZERO_TRUST) "Z·" else "") + when (proto) {
            Proto.H3 -> "H3"; Proto.H2 -> "H2"; Proto.WG -> "AWG"
        }

    /** How many of the best must get a real tunnel of our core and a request through it. */
    val verifyCount: Int get() = if (fast) Scanner.VERIFY_QUICK else Scanner.VERIFY_FULL

    val label: String get() = "${tag.lowercase()} ${if (fast) "quick" else "full"}"

    companion object {
        fun of(c: Category, fast: Boolean) = ScanJob(c.route, c.proto, fast)
    }
}

/**
 * The scan engine behind «تست آی‌پی», the same three stages for every one of the six lists, every
 * probe sent and judged by our core (Kanki.batch, one call per batch, paced by the core):
 *  1. «کشف آی‌پی‌ها»: port discovery (each port of the pool on a few addresses), then the targets of
 *     EndpointPools.scanTargets on the ports that answered, the budget shared between the /24s: the
 *     account's WireGuard handshake (Amnezia's packets first when disguised), or a QUIC / TLS handshake
 *     that must show the account's pinned MASQUE key; at most [Scanner.SCAN_WORKERS] waiting
 *     [Scanner.PROBE_TIMEOUT_MS] at once;
 *  2. «پایداری»: the [Scanner.SHORTLIST] fastest, [Scanner.ROUNDS] rounds round-robin, a gap between two
 *     probes to one ip:port (MASQUE: [Scanner.MASQUE_STAGE2_TRIES] tries of [Scanner.MASQUE_STAGE2_WAIT_MS]
 *     each); loss over [EndpointStore.MAX_LOSS] % (fewer than 2 of 3) never goes on top;
 *  3. «تایید هسته»: our core opens a real tunnel to the best [Scanner.VERIFY_FULL] and sends a request
 *     through it: those get the check mark, their city, and the top of the list. A MASQUE gateway it
 *     refuses (wrong key, no request through it) is blacklisted, and the next one is checked.
 * Then the two layers: the top 50 (filled up from the fastest live reserve gateways when fewer pass
 * stage 2) and the reserve pool: every other gateway that answered stage 1, the lossy ones last.
 * «توقف» stops where it is and saves what was found so far.
 * Nothing is guessed: a row is only what a probe of this network really answered.
 */
object IpTest {
    data class State(
        val running: Boolean = false,
        val job: ScanJob? = null,
        /** 1 discovery, 2 stability, 3 our core's check (0: none yet). */
        val stage: Int = 0,
        /** The ports that answered in stage 1, and how many official ports were asked. */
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
        /** The user's own servers of each list («افزودن دلخواه»). */
        val customs: Map<Category, List<CustomServer>> = emptyMap(),
        /** The ranges of each list's pool a scan covers (all unless some were turned off). */
        val ranges: Map<Category, List<String>> = emptyMap(),
        val result: String? = null,
        val failed: Boolean = false,
        /** Every probe sent so far in this scan, stage 0 and the seeds included (so answered ≤ tested). */
        val tested: Int = 0,
        /** The list [result] and the numbers above belong to: the banner shows them only on that list. */
        val resultFor: Category? = null,
        /** The short code of a failed scan («NO_GATEWAY», …), "" otherwise. */
        val errCode: String = "",
        /** What the scan plans to do (for the progress bar), when its current stage started, and the result. */
        val plan: ScanEta.Plan? = null,
        val stageStartMs: Long = 0,
        val progress: Float = 0f,
        /** About how many seconds are left (-1: not known yet). */
        val etaS: Int = -1,
        /** «توقف» was tapped: the scan is saving what it found. */
        val stopping: Boolean = false,
        /** The adaptive pacer's probes a second right now (0: not scanning). */
        val rate: Double = 0.0,
    ) {
        /** Whether the numbers and [result] are about [c] (a scan of it running, or its last result). */
        fun about(c: Category): Boolean = (running && job?.category == c) || (!running && resultFor == c)

        fun of(c: Category): List<WgScan.Hit> = lists[c].orEmpty()
        fun reserveOf(c: Category): List<ReserveHit> = reserves[c].orEmpty()
        fun customOf(c: Category): List<CustomServer> = customs[c].orEmpty()
        /** The chosen server of [c]: the one picked by hand, else the best of the top list. */
        fun chosen(c: Category): String? = selected[c] ?: of(c).firstOrNull()?.endpoint

        /** What a list shows: its top 50, or when that is empty, its reserve as rows (fastest first). */
        fun shownOf(c: Category): List<WgScan.Hit> = shown(of(c), reserveOf(c))

        /** Healthy gateways found so far in the running scan: stage 2's healthy, else stage 1's live ones. */
        val foundSoFar: Int get() = if (stage >= 2) healthy else answered
    }

    /** [top], or when it is empty, [reserve] as rows (each one live answer, or unmeasured), fastest first. */
    fun shown(top: List<WgScan.Hit>, reserve: List<ReserveHit>): List<WgScan.Hit> =
        top.ifEmpty { reserve.sortedBy { it.rttMs }.map { it.asHit() } }

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    @Volatile private var job: Job? = null
    private val _state = MutableStateFlow(State())
    val state: StateFlow<State> = _state

    /** «the core said no» for a MASQUE gateway: its key, or nothing came through it. */
    private val REFUSED = Regex("gateway key does not match|did not carry a request|unknown certificate", RegexOption.IGNORE_CASE)

    // ------------------------------------------------------------ pure parts (tested)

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
        val t = asciiDigits(stripComments(text))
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
     * Text without its comments: a line that starts with «# », «##», «//» or is a lone «#» is dropped
     * (a file of [ListShare]: its header), and «  # 88ms | verified» after an endpoint is cut. A
     * hashtag («#WARP 162.159.192.1:2408») is not a comment: the address after it stays.
     */
    fun stripComments(text: String): String = text.lineSequence().mapNotNull { raw ->
        val l = raw.removePrefix("\uFEFF").trim()
        when {
            l == "#" || l.startsWith("# ") || l.startsWith("##") || l.startsWith("//") || l.startsWith(";") -> null
            else -> COMMENT_TAIL.replace(l, "")
        }
    }.joinToString("\n")

    private val COMMENT_TAIL = Regex("""\s+#\s.*$""")

    /**
     * Endpoints that may not go into [c], counted by the pool they belong to (EndpointPools.homeOf),
     * for the message that keeps the pools apart; one of [c]'s own addresses on a port it does not
     * use is counted as «پورت غیررسمی».
     */
    fun foreign(c: Category, outside: List<String>): Map<String, Int> = outside.groupingBy { ep ->
        val ip = ep.substringBeforeLast(':')
        if (EndpointPools.pools(c.route, c.proto).any { it.contains(ip) }) "پورت غیررسمی" else EndpointPools.homeOf(ep)
    }.eachCount()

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

    /** One country chip of the connect screen: its code, the best server there, its round trip. */
    data class Country(val cc: String, val endpoint: String, val pingMs: Int)

    /**
     * The 2–4 best countries of [list] for the chips (fewer when fewer are known): each country's best
     * measured server (Scanner.RANK), the countries ordered by that server's round trip.
     */
    fun topCountries(list: List<WgScan.Hit>, n: Int = 4): List<Country> =
        Scanner.rank(list).filter { it.country.isNotBlank() && it.country != "??" && !it.unmeasured }
            .groupBy { it.country }.map { (cc, hs) -> Country(cc, hs.first().endpoint, hs.first().pingMs) }
            .sortedWith(compareBy({ it.pingMs }, { it.cc })).take(n)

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

    /** What the saved lists hold on this kind of network (read from disk, never on the main thread). */
    private data class Saved(
        val network: NetKind,
        val lists: Map<Category, List<WgScan.Hit>>,
        val reserves: Map<Category, List<ReserveHit>>,
        val selected: Map<Category, String>,
        val backups: Set<Category>,
        val customs: Map<Category, List<CustomServer>>,
        val ranges: Map<Category, List<String>>,
    )

    private fun saved(ctx: Context): Saved {
        val store = EndpointStore.of(ctx).also { it.migrateLegacy() }
        val n = NetKind.of(ctx)
        return Saved(n, Category.entries.associateWith { store.list(it, n) },
            Category.entries.associateWith { store.reserve(it, n) },
            Category.entries.mapNotNull { c -> store.selected(c, n)?.let { c to it } }.toMap(),
            Category.entries.filter { store.hasBackup(it, n) }.toSet(),
            Category.entries.associateWith { store.custom(it) },
            Category.entries.associateWith { store.ranges(it) })
    }

    private fun State.with(v: Saved): State = copy(network = v.network, lists = v.lists, reserves = v.reserves, selected = v.selected,
        backups = v.backups, customs = v.customs, ranges = v.ranges)

    /** Reads the lists again (off the main thread) and then applies [then] to the state, in one atomic step. */
    private fun refresh(ctx: Context, then: (State) -> State = { it }) {
        scope.launch { val v = saved(ctx); _state.update { then(it.with(v)) } }
    }

    /** The saved lists of this kind of network (the screens call it when they open). */
    fun load(ctx: Context) {
        if (_state.value.running) return
        refresh(ctx)
    }

    /** [load], waited for (tests and the screen shots). */
    suspend fun reload(ctx: Context) {
        val v = withContext(Dispatchers.IO) { saved(ctx) }
        _state.update { it.with(v) }
    }

    fun restoreBackup(ctx: Context, c: Category) {
        if (_state.value.running) return
        scope.launch {
            val ok = EndpointStore.of(ctx).restoreBackup(c, NetKind.of(ctx))
            val v = saved(ctx)
            _state.update { it.with(v).copy(result = if (ok) "بکاپ بازگردانی شد" else "بکاپ موجود نیست", failed = !ok) }
        }
    }

    /** Empties [c]'s top list and reserve (the backup stays). */
    fun clear(ctx: Context, c: Category) {
        if (_state.value.running) return
        scope.launch {
            EndpointStore.of(ctx).clearCategory(c, NetKind.of(ctx))
            val v = saved(ctx)
            _state.update { it.with(v).copy(result = "لیست پاک شد", failed = false) }
        }
    }

    /** Makes [endpoint] the server of [c] connect tries first; null: automatic again. Saved at once (a connect may follow). */
    fun pick(ctx: Context, c: Category, endpoint: String?) {
        EndpointStore.of(ctx).select(c, NetKind.of(ctx), endpoint)
        refresh(ctx)
    }

    /** «افزودن دلخواه»: [s] joins [c]'s own servers and becomes the one connect tries first. */
    fun addCustom(ctx: Context, c: Category, s: CustomServer) {
        val store = EndpointStore.of(ctx)
        store.addCustom(c, s)
        store.select(c, NetKind.of(ctx), s.endpoint)
        Engine.note("custom ${c.tag}: ${s.endpoint}${if (s.name.isNotBlank()) " (${s.name})" else ""} picked")
        refresh(ctx)
    }

    fun removeCustom(ctx: Context, c: Category, endpoint: String) {
        EndpointStore.of(ctx).removeCustom(c, NetKind.of(ctx), endpoint)
        refresh(ctx)
    }

    /** The ranges of [c]'s pool a scan covers (the crown sheet). */
    fun setRanges(ctx: Context, c: Category, on: Collection<String>) {
        EndpointStore.of(ctx).setRanges(c, on)
        refresh(ctx)
    }

    // ------------------------------------------------------------ running

    private val stopFlag = java.util.concurrent.atomic.AtomicBoolean(false)
    private fun stopped(): Boolean = stopFlag.get()

    /** Throws the scan away (the screen closing); «توقف» is [stop]. */
    fun cancel() {
        stopFlag.set(true)
        job?.cancel()
        Kanki.cancelScan()
        _state.update { it.copy(running = false, job = null, stage = 0, result = "اسکن متوقف شد", failed = false, stopping = false) }
    }

    /** «توقف»: no new probe starts, the core's running batch ends; what was found so far is ranked and saved. */
    fun stop() {
        if (!_state.value.running) return
        stopFlag.set(true)
        _state.update { it.copy(stopping = true) }
        Kanki.cancelScan()
    }

    /** Runs [scan]; [given]: addresses pasted or read from a .txt file, tested instead of a sample of the pool. */
    fun start(ctx: Context, scan: ScanJob, given: List<String>? = null) {
        // a full scan takes the core's prober: a running «تست پینگ» ends first
        LivePing.cancel()
        var began = false
        _state.update {
            if (it.running) it else {
                began = true
                it.copy(running = true, job = scan, stage = 0, openPorts = emptyList(), portsAsked = 0,
                    done = 0, total = 0, answered = 0, healthy = 0, verified = 0, blacklisted = 0, top = 0, reserved = 0, result = null, failed = false,
                    tested = 0, resultFor = scan.category, errCode = "", plan = null, stageStartMs = 0, progress = 0f, etaS = -1, stopping = false,
                    rate = Scanner.RATE_PER_S)
            }
        }
        if (!began) return
        stopFlag.set(false)
        job = scope.launch {
            _state.update { it.with(saved(ctx)) }
            val line = try {
                if (given != null) importTest(ctx, scan, given, ::progress) else run(ctx, scan, Profile.of(scan), progress = ::progress)
            } catch (e: kotlinx.coroutines.CancellationException) {
                throw e
            } catch (e: Exception) {
                val err = (e as? ErrException)?.err ?: Err(Err.CORE_ERROR, e.message ?: e.javaClass.simpleName)
                Engine.noteError("scan ${scan.label} [${scan.category.tag}@${NetKind.of(ctx).key}]", err)
                val v = saved(ctx)
                _state.update { it.with(v).copy(running = false, job = null, stage = 0, result = err.short, failed = true,
                    resultFor = scan.category, errCode = err.code, stopping = false) }
                return@launch
            }
            val v = saved(ctx)
            _state.update { it.with(v).copy(running = false, job = null, stage = 0, result = line, failed = false, resultFor = scan.category,
                stopping = false, progress = 1f, etaS = 0) }
        }
    }

    private fun progress(f: (State) -> State) {
        _state.update { withEta(f(it), System.currentTimeMillis()) }
    }

    /** [s] with its overall progress and the seconds left, from its plan and the current stage. */
    fun withEta(s: State, nowMs: Long): State {
        val p = s.plan ?: return s
        if (s.stage !in 1..3) return s
        return s.copy(progress = ScanEta.progress(p, s.stage, s.done, s.total),
            etaS = ScanEta.secondsLeft(p, s.stage, s.done, s.total, (nowMs - s.stageStartMs).coerceAtLeast(0)))
    }

    /**
     * «افزودن فوری و اتصال»: the pasted or loaded [endpoints] of [c]'s pool join its top list unmeasured
     * (no ping or loss claimed), at its head with [front]; the number added and the number outside the pool.
     */
    fun addDirect(ctx: Context, c: Category, endpoints: List<String>, front: Boolean = false): Pair<Int, Int> {
        val (inside, outside) = splitForCategory(c, endpoints)
        val n = EndpointStore.of(ctx).addUnmeasured(c, NetKind.of(ctx), inside, front)
        Engine.note("import ${c.tag}@${NetKind.of(ctx).key}: ${endpoints.size} given; $n added unmeasured${if (front) " at the top" else ""}; ${outside.size} outside the pool")
        refresh(ctx) {
            it.copy(result = "${fa(n)} آی‌پی به لیست اضافه شد" + (if (outside.isNotEmpty()) " · ${fa(outside.size)} خارج از استخر" else ""),
                failed = n == 0, resultFor = c, errCode = if (n == 0) Err.NOT_IN_POOL else "")
        }
        return n to outside.size
    }

    /** How deep one scan goes: all of the pool, the [Scanner.SHORTLIST] fastest in [Scanner.ROUNDS] rounds, the job's core checks. */
    data class Profile(val shortlist: Int, val rounds: Int, val verify: Int) {
        companion object {
            fun of(scan: ScanJob) = Profile(Scanner.SHORTLIST, Scanner.ROUNDS, scan.verifyCount)
        }
    }

    /** The account's own gateway address (endpoint_v4 / assigned_endpoint), without a port. */
    private fun seed(ctx: Context, scan: ScanJob, wg: WarpWg?): String? {
        val raw = when {
            scan.route == Route.ZERO_TRUST && scan.proto == Proto.WG ->
                wg?.assigned?.ifBlank { null } ?: ZeroTrust.team(ctx)?.let { Kanki.account(ctx, ZeroTrust.wgName(it))?.endpoint }
            scan.route == Route.ZERO_TRUST -> ZeroTrust.masqueFile(ctx)?.let { Kanki.account(it)?.endpoint }
            scan.proto == Proto.WG -> Kanki.account(ctx, Kanki.WG)?.endpoint
            else -> Kanki.account(ctx, Kanki.MASQUE)?.endpoint
        }?.trim()?.takeIf { it.isNotBlank() } ?: return null
        val ip = if (raw.count { it == ':' } == 1) raw.substringBefore(':') else raw
        return ip.takeIf { runCatching { EndpointPools.ipToLong(it) }.isSuccess }
    }

    /** The scan's account: the team's for «مسیر Z» (its MASQUE certificate for H3 and H2), the personal one otherwise. */
    private suspend fun prepare(ctx: Context, scan: ScanJob): WarpWg? {
        if (!Kanki.available()) fail(Err.CORE_NOT_LOADED, "scan ${scan.label}: our core is not loaded (${Native.kankiError}); every probe is the core's")
        if (scan.route == Route.ZERO_TRUST && ZeroTrust.team(ctx) == null) fail(Err.Z_NOT_ACTIVE, "scan ${scan.label}: Z-Core is not activated (no Zero Trust team on this phone)")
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

    /** The account file of [scan]'s probes and core checks: the team's on the Zero Trust route. */
    internal fun accountFile(ctx: Context, scan: ScanJob): String? = when {
        scan.route == Route.ZERO_TRUST && scan.proto == Proto.WG -> ZeroTrust.team(ctx)?.let { ZeroTrust.wgName(it) }
        scan.route == Route.ZERO_TRUST -> ZeroTrust.masqueFile(ctx)?.name
        scan.proto == Proto.WG -> Kanki.WG
        else -> Kanki.MASQUE
    }

    /** Amnezia's packets of a disguised scan and its core checks, with the level this network passed with last time. */
    internal fun awgOf(ctx: Context, scan: ScanJob, o: Options): JSONObject? {
        if (!scan.disguise) return null
        val k = o.junk
        val awg = JSONObject().put("jc", k.jc).put("jmin", k.jmin).put("jmax", k.jmax).put("i", JSONArray(Kanki.SIGNATURES))
        return AwgMemory.apply(awg, Prefs.awgLevel(ctx, scan.route == Route.ZERO_TRUST))
    }

    /** One visible batch of the core, its progress read while it runs ([onTick]: probes sent, answered, pace). */
    private suspend fun visibleBatch(ctx: Context, kind: String, file: String, targets: List<String>, pace: Kanki.Pace, awg: JSONObject?,
                                     onTick: (Kanki.Progress) -> Unit): Kanki.Batch = coroutineScope {
        val poll = launch {
            while (isActive) {
                delay(POLL_MS)
                Kanki.progress()?.takeIf { it.running }?.let(onTick)
            }
        }
        try {
            runInterruptible(Dispatchers.IO) { Kanki.batch(ctx, kind, file, targets, pace.copy(visible = true), awg) }
        } finally {
            poll.cancel()
        }
    }

    private const val POLL_MS = 400L

    private suspend fun run(ctx: Context, scan: ScanJob, p: Profile, halt: () -> Boolean = ::stopped, progress: ((State) -> State) -> Unit): String {
        val o = Prefs.options(ctx)
        val n = NetKind.of(ctx)
        val c = scan.category
        val ranges = EndpointStore.of(ctx).ranges(c)
        val pools = EndpointPools.pools(scan.route, scan.proto).filter { it.cidr in ranges }
        val wg = prepare(ctx, scan)
        val file = accountFile(ctx, scan) ?: fail(Err.NO_ACCOUNT, "scan ${scan.label}: no account file")
        val awg = awgOf(ctx, scan, o)
        val seed = seed(ctx, scan, wg)
        val kind = scan.proto.key
        val rnd = Random(System.nanoTime())
        val official = pools.flatMap { it.ports }.distinct()
        var pace1 = Kanki.Pace(Scanner.PROBE_TIMEOUT_MS, rate = Scanner.RATE_PER_S, adaptive = true, concurrency = Scanner.SCAN_WORKERS)
        Engine.note("scan ${scan.label}: ranges ${pools.joinToString(",") { it.cidr }}")

        val masque = scan.proto != Proto.WG
        // a quick HTTP/3 scan: its 112 head targets at once and at the top rate (about 5 s)
        val quickH3 = scan.proto == Proto.H3 && scan.fast
        if (quickH3) pace1 = Kanki.Pace(Scanner.PROBE_TIMEOUT_MS, rate = Scanner.MAX_RATE_PER_S, concurrency = Scanner.QUICK_H3_WORKERS)

        // ---- stage 1a: port discovery, every port of the pool on a few addresses (WireGuard only:
        // MASQUE never drops a port, its head asks .1 on every one anyway)
        val disc = if (masque) emptyList() else EndpointPools.discoveryTargets(pools, seed, rnd).filter { c.allows(it) }
        val plan0 = ScanEta.Plan(disc.size, 0, p.rounds, p.verify, masque = scan.proto != Proto.WG)
        progress { it.copy(stage = 1, done = 0, total = disc.size, portsAsked = official.size, plan = plan0, stageStartMs = System.currentTimeMillis()) }
        val found0 = visibleBatch(ctx, kind, file, disc, pace1, awg) { t -> progress { it.copy(done = t.sent, tested = t.sent, answered = t.answered, rate = t.rate) } }
        val open = official.filter { port -> found0.hits.keys.any { it.substringAfterLast(':') == port.toString() } }
        Engine.note("scan ${scan.label}: " + if (masque) "port discovery skipped (MASQUE keeps all ${official.size} ports)" else
            "port discovery sent ${found0.sent} of ${disc.size}; ports that answered ${if (open.isEmpty()) "none (every port is scanned)" else open.joinToString(",")}")

        // ---- stage 1b: the scan's targets on the ports that answered, the budget shared between the /24s;
        // a full HTTP/3 scan asks the head whole, then the rest until H3_GIVE_UP in a row are silent
        val (headAll, restAll) = if (halt()) emptyList<String>() to emptyList() else
            EndpointPools.scanParts(pools, scan.proto, scan.fast, seed, rnd, open)
        val head = headAll.filter { c.allows(it) && it !in found0.hits }
        val rest = restAll.filter { c.allows(it) && it !in found0.hits }
        val giveUp = scan.proto == Proto.H3 && !scan.fast && rest.isNotEmpty()
        val targets = head + rest
        val plan = ScanEta.Plan(disc.size + targets.size, minOf(p.shortlist, disc.size + targets.size), p.rounds, p.verify, masque = masque)
        progress { it.copy(total = disc.size + targets.size, openPorts = open, plan = plan) }
        val found1 = if (!giveUp) visibleBatch(ctx, kind, file, targets, pace1, awg) { t ->
            progress { it.copy(done = found0.sent + t.sent, tested = found0.sent + t.sent, answered = found0.hits.size + t.answered, rate = t.rate) }
        } else {
            val a = visibleBatch(ctx, kind, file, head, pace1, awg) { t ->
                progress { it.copy(done = t.sent, tested = t.sent, answered = t.answered, rate = t.rate) }
            }
            val b = if (halt()) Kanki.Batch(emptyMap(), 0, a.rate, 0) else
                visibleBatch(ctx, kind, file, rest, pace1.copy(giveUp = EndpointPools.H3_GIVE_UP), awg) { t ->
                    progress { it.copy(done = a.sent + t.sent, tested = a.sent + t.sent, answered = a.hits.size + t.answered, rate = t.rate) }
                }
            if (b.sent < rest.size && !halt()) Engine.note("scan ${scan.label}: rest of the range ended after ${b.sent} of ${rest.size} " +
                "(${EndpointPools.H3_GIVE_UP} in a row gave no answer)")
            Kanki.Batch(LinkedHashMap(a.hits).apply { b.hits.forEach { (k, v) -> putIfAbsent(k, v) } }, a.sent + b.sent,
                if (b.sent > 0) b.rate else a.rate, a.slowdowns + b.slowdowns, a.error.ifBlank { b.error })
        }
        if (found0.error.isNotBlank() || found1.error.isNotBlank()) Engine.note("scan ${scan.label}: core: ${found0.error.ifBlank { found1.error }}")
        val first = LinkedHashMap(found0.hits).apply { found1.hits.forEach { (k, v) -> putIfAbsent(k, v) } }
        val tested = (found0.sent + found1.sent).coerceAtLeast(first.size)
        val answeredPorts = official.filter { port -> first.keys.any { it.substringAfterLast(':') == port.toString() } }
        progress { it.copy(answered = first.size, tested = tested, done = tested, openPorts = answeredPorts, rate = found1.rate.takeIf { r -> r > 0 } ?: it.rate) }
        Engine.note("scan ${scan.label}: stage 1 sent $tested of ${disc.size + targets.size} (${official.size} official ports: ${official.joinToString(",")}); " +
            "answered ${first.size}; ports that answered ${if (answeredPorts.isEmpty()) "none" else answeredPorts.joinToString(",")}; " +
            "pacing ${"%.1f".format(found1.rate)}/s, slowed ${found0.slowdowns + found1.slowdowns} time(s)" + if (halt()) " (stopped)" else "")
        if (first.isEmpty()) {
            if (halt()) return "اسکن متوقف شد · بدون نتیجه"
            fail(Err.HANDSHAKE_TIMEOUT, "scan ${scan.label} [${c.tag}@${n.key}]: tested $tested on every official port (${official.joinToString(",")}); nothing answered")
        }

        // ---- stage 2: the shortlist, three rounds round-robin, a gap per ip:port
        val cands = if (halt()) emptyList() else Scanner.shortlist(first, p.shortlist)
        progress { it.copy(stage = 2, done = 0, total = cands.size * p.rounds, plan = plan.copy(candidates = cands.size), stageStartMs = System.currentTimeMillis()) }
        val measured = measure(ctx, scan, file, awg, cands, p.rounds, found1.rate, halt) { d, t, h -> progress { it.copy(done = d, total = t, healthy = h) } }
        val sick = measured.filter { it.lossPct > EndpointStore.MAX_LOSS }.map { it.endpoint }.toSet()
        var ranked = Scanner.healthy(measured).map { it.copy(tag = scan.tag) }
        progress { it.copy(healthy = ranked.size) }
        Engine.note("scan ${scan.label}: stage 2 ${p.rounds} rounds over ${cands.size} (${stage2Text(scan)}); healthy ${ranked.size}; " +
            "dropped (loss > ${EndpointStore.MAX_LOSS}%) ${sick.size}" + if (halt()) " (stopped)" else "")

        // ---- stage 3: our core's real tunnel to the best ones; MASQUE's refused ones blacklisted
        val (checked, black) = if (halt() || p.verify <= 0) emptyMap<String, String>() to emptySet() else {
            progress { it.copy(stage = 3, done = 0, total = minOf(p.verify, ranked.size), stageStartMs = System.currentTimeMillis()) }
            verify(ctx, scan, file, awg, ranked, p.verify, halt, progress)
        }
        ranked = ranked.filter { it.endpoint !in black }
        val store = EndpointStore.of(ctx)
        val known = Category.entries.flatMap { store.list(it, n) }.filter { it.colo.isNotBlank() }
            .sortedByDescending { it.verified }.groupBy { range(it.endpoint) }.mapValues { it.value.first().colo }
        val final = withCities(ranked, checked, known)
        val cityOf = known + final.filter { it.colo.isNotBlank() }.groupBy { range(it.endpoint) }.mapValues { it.value.first().colo }
        // every other gateway that answered stage 1 goes to the reserve, the lossy ones last (EndpointStore.split)
        val alive = reserveFrom(first, final.map { it.endpoint }.toSet() + black) { ep -> cityOf[range(ep)].orEmpty() }
        val top = store.save(c, n, measured.filter { it.endpoint in sick } + final, alive)
        val reserved = store.reserve(c, n).size
        val promoted = top.count { !it.lossMeasured && !it.verified && !it.unmeasured }
        progress { it.copy(top = top.size, reserved = reserved) }
        Engine.note("scan ${scan.label}: tested $tested; answered ${first.size}; stage 2 healthy ${ranked.size}; dropped ${sick.size}; blacklisted ${black.size};" +
            " verified by our core ${checked.size}; saved top ${top.size} (${promoted} filled from the reserve) + reserve $reserved;" +
            " cities ${final.count { it.colo.isNotBlank() }}" + if (halt()) "; stopped by the user, partial results saved" else "")
        if (top.isEmpty() && reserved == 0) fail(Err.SCAN_LOSSY, "scan ${scan.label}: ${first.size} answered once but every one lost more than ${EndpointStore.MAX_LOSS}% in the rounds")
        val cc = final.map { it.country }.filter { it.isNotBlank() && it != "??" }.distinct().size
        return (if (halt()) "توقف · " else "") + summary(first.size, top.size, reserved) +
            (if (checked.isNotEmpty()) " · ${fa(checked.size)} ✓" else "") + (if (cc > 0) " · ${fa(cc)} کشور" else "")
    }

    /** How stage 2 of [scan] probes, for the log. */
    fun stage2Text(scan: ScanJob): String = if (scan.proto == Proto.WG)
        "WireGuard handshake ${Scanner.WG_STAGE2_RATE}/s, ≥ ${Scanner.ROUND_GAP_MS} ms per ip:port"
    else "MASQUE ${scan.proto.key.uppercase()} handshake with the account's key, ${Scanner.MASQUE_STAGE2_TRIES} × ${Scanner.MASQUE_STAGE2_WAIT_MS} ms, " +
        "${Scanner.MASQUE_STAGE2_WORKERS} at once, ≥ ${Scanner.MASQUE_ROUND_GAP_MS} ms per ip:port"

    /** Stage 2: [rounds] round-robin rounds over [cands], one batch of the core a round. [onEach] gets (done, total, healthy). */
    private suspend fun measure(ctx: Context, scan: ScanJob, file: String, awg: JSONObject?, cands: List<String>, rounds: Int, stage1Rate: Double,
                                halt: () -> Boolean, onEach: (Int, Int, Int) -> Unit): List<WgScan.Hit> {
        if (cands.isEmpty()) return emptyList()
        val masque = scan.proto != Proto.WG
        // MASQUE: never faster than stage 1 ended up, at most MASQUE_STAGE2_MAX_RATE
        val pace = if (masque) Kanki.Pace(Scanner.MASQUE_STAGE2_WAIT_MS, Scanner.MASQUE_STAGE2_TRIES, rate = Scanner.masqueStage2Rate(stage1Rate), concurrency = Scanner.MASQUE_STAGE2_WORKERS)
        else Kanki.Pace(Scanner.PROBE_TIMEOUT_MS, rate = Scanner.WG_STAGE2_RATE, concurrency = Scanner.SCAN_WORKERS)
        val total = cands.size * rounds
        var healthy = 0
        return Scanner.rounds(cands, rounds, if (masque) Scanner.MASQUE_ROUND_GAP_MS else Scanner.ROUND_GAP_MS, stop = halt,
            onRound = { r, h -> healthy = h; onEach(r * cands.size, total, h) }) { round, eps ->
            visibleBatch(ctx, scan.proto.key, file, eps, pace, awg) { t -> onEach(round * eps.size + t.sent.coerceAtMost(eps.size), total, healthy) }.hits
        }
    }

    /**
     * Stage 3: our core's real tunnel to the best of [ranked], one after another, until [count] carried
     * a request (MASQUE goes on past refused ones, up to three times as many tries). The colo of each
     * that did, and the MASQUE gateways it refused (blacklisted).
     */
    private suspend fun verify(ctx: Context, scan: ScanJob, file: String, awg: JSONObject?, ranked: List<WgScan.Hit>, count: Int, halt: () -> Boolean,
                               progress: ((State) -> State) -> Unit): Pair<Map<String, String>, Set<String>> {
        val checked = LinkedHashMap<String, String>()
        val black = LinkedHashSet<String>()
        val masque = scan.proto != Proto.WG
        if (Kanki.account(ctx, file) == null) { Engine.note("scan ${scan.label}: no $file account; no core check"); return checked to black }
        val level = if (scan.disguise) Prefs.awgLevel(ctx, scan.route == Route.ZERO_TRUST) else null
        // the best of every /24 first, then the rest; MASQUE goes on past refused ones (up to three times as many)
        val queue = ArrayDeque(toVerify(ranked, ranked.size))
        val limit = if (masque) count * 3 else count
        var tried = 0
        while (queue.isNotEmpty() && checked.size < count && tried < limit && !halt()) {
            val h = queue.removeFirst()
            tried++
            val r = Kanki.probe(ctx, file, scan.proto.key, h.endpoint, awg, timeoutS = 12, level = level)
            if (r != null && r.colo.isNotBlank()) {
                checked[h.endpoint] = r.colo.uppercase()
                Engine.note("scan ${scan.label}: ${h.endpoint} → ${r.colo} (core check)")
            } else {
                val why = Kanki.lastProbeError
                if (masque && blacklistable(why)) {
                    black += h.endpoint
                    Engine.note("scan ${scan.label}: ${h.endpoint} blacklisted ($why); next candidate")
                } else Engine.note("scan ${scan.label}: ${h.endpoint} did not carry a request (core check: $why)")
            }
            progress { it.copy(done = tried.coerceAtMost(it.total), verified = checked.size, blacklisted = black.size) }
        }
        return checked to black
    }

    /**
     * «تست واقعی و ذخیره در لیست» of a pasted or loaded list: only the endpoints of [scan]'s own pool,
     * measured like stage 2 (three round-robin rounds) and the best of them checked by our core like
     * stage 3; the healthy ones ranked into the list's top 50 and reserve ([EndpointStore.merge]: the
     * rest of the list stays).
     */
    private suspend fun importTest(ctx: Context, scan: ScanJob, given: List<String>, progress: ((State) -> State) -> Unit): String {
        val c = scan.category
        val n = NetKind.of(ctx)
        val (inside, outside) = splitForCategory(c, given)
        if (inside.isEmpty()) fail(Err.NOT_IN_POOL, "import ${c.key}: none of ${given.size} endpoints is in this list's pool (${EndpointPools.pools(c.route, c.proto).joinToString { it.cidr }})")
        prepare(ctx, scan)
        val file = accountFile(ctx, scan) ?: fail(Err.NO_ACCOUNT, "import ${c.key}: no account file")
        val awg = awgOf(ctx, scan, Prefs.options(ctx))
        val list = inside.take(IMPORT_MAX)
        val plan = ScanEta.Plan(0, list.size, Scanner.ROUNDS, Scanner.VERIFY_FULL, masque = scan.proto != Proto.WG)
        progress { it.copy(stage = 2, done = 0, total = list.size * Scanner.ROUNDS, tested = list.size, plan = plan, stageStartMs = System.currentTimeMillis()) }
        val measured = measure(ctx, scan, file, awg, list, Scanner.ROUNDS, 0.0, ::stopped) { d, t, h -> progress { it.copy(done = d, total = t, healthy = h) } }
        var healthy = Scanner.healthy(measured).map { it.copy(tag = scan.tag) }
        progress { it.copy(answered = measured.count { m -> m.lossPct < 100 }, healthy = healthy.size) }
        if (healthy.isEmpty()) fail(if (measured.none { it.lossPct < 100 }) Err.HANDSHAKE_TIMEOUT else Err.SCAN_LOSSY,
            "import ${c.key}@${n.key}: ${list.size} tested in ${Scanner.ROUNDS} rounds; none healthy (loss ≤ ${EndpointStore.MAX_LOSS}%)")
        val (checked, black) = if (stopped()) emptyMap<String, String>() to emptySet() else {
            progress { it.copy(stage = 3, done = 0, total = minOf(Scanner.VERIFY_FULL, healthy.size), stageStartMs = System.currentTimeMillis()) }
            verify(ctx, scan, file, awg, healthy, Scanner.VERIFY_FULL, ::stopped, progress)
        }
        healthy = withCities(healthy.filter { it.endpoint !in black }, checked, emptyMap())
        val store = EndpointStore.of(ctx)
        if (black.isNotEmpty()) store.drop(c, n, black)
        val top = store.merge(c, n, healthy)
        Engine.note("import ${c.tag}@${n.key}: ${given.size} given; ${outside.size} outside the pool; tested ${list.size}; healthy ${healthy.size};" +
            " verified by our core ${checked.size}; blacklisted ${black.size}; top now ${top.size}")
        return "${fa(healthy.size)} سالم از ${fa(list.size)}" + (if (checked.isNotEmpty()) " · ${fa(checked.size)} ✓" else "") +
            (if (outside.isNotEmpty()) " · ${fa(outside.size)} خارج از استخر" else "")
    }

    private const val IMPORT_MAX = 300

    /** «۲۹۵۹ زنده · ۵۰ برتر · ۲۹۰۹ مخزن». */
    fun summary(alive: Int, top: Int, reserve: Int): String = "${fa(alive)} زنده · ${fa(top)} برتر · ${fa(reserve)} مخزن"

    /** Whether the core's [error] for a MASQUE gateway means «never this one»: a wrong key, or nothing came through it. */
    fun blacklistable(error: String): Boolean = REFUSED.containsMatchIn(error)

    /**
     * The reserve of a scan: every gateway that answered ([first]: endpoint → round trip) but is not
     * on the top list, not lossy and not blacklisted ([skip]), fastest first, with its range's city.
     */
    fun reserveFrom(first: Map<String, Int>, skip: Set<String>, city: (String) -> String): List<ReserveHit> =
        first.entries.filter { it.key !in skip }.sortedWith(compareBy({ it.value }, { it.key })).map { ReserveHit(it.key, it.value, city(it.key)) }

    private fun fa(n: Int): String = n.toString()
}
