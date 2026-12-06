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
    init {
        require(route == Route.PERSONAL || proto != Proto.H2) { "the Zero Trust route has no MASQUE over HTTP/2 list" }
    }

    val disguise: Boolean get() = proto == Proto.WG

    /** The list the results go to: one of five, never another's. */
    val category: Category get() = Category.of(route, proto)!!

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
 * The scan engine behind «تست آی‌پی», the same three stages for every one of the five lists:
 *  1. «کشف آی‌پی‌ها»: every target of EndpointPools.scanTargets (a full scan: the whole pool on every
 *     official port, none dropped), one real probe each, paced (Scanner.Pacer) with at most
 *     [Scanner.SCAN_WORKERS] waiting [Scanner.PROBE_TIMEOUT_MS] at once: the account's WireGuard
 *     handshake (Amnezia's junk first when disguised), a 1200-byte QUIC packet that forces Version
 *     Negotiation, or a TLS handshake on TCP 443;
 *  2. «پایداری»: the [Scanner.SHORTLIST] fastest, [Scanner.ROUNDS] rounds round-robin, at least
 *     [Scanner.ROUND_GAP_MS] between two probes to one ip:port (MASQUE: a real handshake of our core,
 *     [Scanner.MASQUE_STAGE2_TRIES] tries of [Scanner.MASQUE_STAGE2_WAIT_MS] each); loss over
 *     [EndpointStore.MAX_LOSS] % (fewer than 2 of 3) never goes on top;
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
        /** The short code of a failed scan («NO_OPEN_PORT», …), "" otherwise. */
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
    private var job: Job? = null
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

    private fun refresh(ctx: Context, s: State = _state.value): State {
        val store = EndpointStore.of(ctx).also { it.migrateLegacy() }
        val n = NetKind.of(ctx)
        return s.copy(network = n, lists = Category.entries.associateWith { store.list(it, n) },
            reserves = Category.entries.associateWith { store.reserve(it, n) },
            selected = Category.entries.mapNotNull { c -> store.selected(c, n)?.let { c to it } }.toMap(),
            backups = Category.entries.filter { store.hasBackup(it, n) }.toSet(),
            customs = Category.entries.associateWith { store.custom(it) },
            ranges = Category.entries.associateWith { store.ranges(it) })
    }

    /** The saved lists of this kind of network (the screens call it when they open). */
    fun load(ctx: Context) {
        if (_state.value.running) return
        _state.value = refresh(ctx)
    }

    fun restoreBackup(ctx: Context, c: Category) {
        if (_state.value.running) return
        val ok = EndpointStore.of(ctx).restoreBackup(c, NetKind.of(ctx))
        _state.value = refresh(ctx).copy(result = if (ok) "بکاپ بازگردانی شد" else "بکاپ موجود نیست", failed = !ok)
    }

    /** Empties [c]'s top list and reserve (the backup stays). */
    fun clear(ctx: Context, c: Category) {
        if (_state.value.running) return
        EndpointStore.of(ctx).clearCategory(c, NetKind.of(ctx))
        _state.value = refresh(ctx).copy(result = "لیست پاک شد", failed = false)
    }

    /** Makes [endpoint] the server of [c] connect tries first; null: automatic again. */
    fun pick(ctx: Context, c: Category, endpoint: String?) {
        EndpointStore.of(ctx).select(c, NetKind.of(ctx), endpoint)
        _state.value = refresh(ctx)
    }

    /** «افزودن دلخواه»: [s] joins [c]'s own servers and becomes the one connect tries first. */
    fun addCustom(ctx: Context, c: Category, s: CustomServer) {
        val store = EndpointStore.of(ctx)
        store.addCustom(c, s)
        store.select(c, NetKind.of(ctx), s.endpoint)
        Engine.note("custom ${c.key}: ${s.endpoint}${if (s.name.isNotBlank()) " (${s.name})" else ""} picked")
        _state.value = refresh(ctx)
    }

    fun removeCustom(ctx: Context, c: Category, endpoint: String) {
        EndpointStore.of(ctx).removeCustom(c, NetKind.of(ctx), endpoint)
        _state.value = refresh(ctx)
    }

    /** The ranges of [c]'s pool a scan covers (the crown sheet). */
    fun setRanges(ctx: Context, c: Category, on: Collection<String>) {
        EndpointStore.of(ctx).setRanges(c, on)
        _state.value = refresh(ctx)
    }

    // ------------------------------------------------------------ running

    private val stopFlag = java.util.concurrent.atomic.AtomicBoolean(false)
    private fun stopped(): Boolean = stopFlag.get()

    /** Throws the scan away (the screen closing); «توقف» is [stop]. */
    fun cancel() {
        job?.cancel()
        _state.value = _state.value.copy(running = false, job = null, stage = 0, result = "اسکن متوقف شد", failed = false, stopping = false)
    }

    /** «توقف»: no new probe starts; what was found so far is ranked and saved, then the scan ends. */
    fun stop() {
        if (!_state.value.running) return
        stopFlag.set(true)
        _state.value = _state.value.copy(stopping = true)
    }

    /** Runs [scan]; [given]: addresses pasted or read from a .txt file, tested instead of a sample of the pool. */
    fun start(ctx: Context, scan: ScanJob, given: List<String>? = null) {
        if (_state.value.running) return
        stopFlag.set(false)
        _state.value = refresh(ctx).copy(running = true, job = scan, stage = 0, openPorts = emptyList(), portsAsked = 0,
            done = 0, total = 0, answered = 0, healthy = 0, verified = 0, blacklisted = 0, top = 0, reserved = 0, result = null, failed = false,
            tested = 0, resultFor = scan.category, errCode = "", plan = null, stageStartMs = 0, progress = 0f, etaS = -1, stopping = false,
            rate = Scanner.RATE_PER_S)
        job = scope.launch {
            val line = try {
                if (given != null) importTest(ctx, scan, given, ::progress) else run(ctx, scan, Profile.of(scan), progress = ::progress)
            } catch (e: kotlinx.coroutines.CancellationException) {
                throw e
            } catch (e: Exception) {
                val err = (e as? ErrException)?.err ?: Err(Err.CORE_ERROR, e.message ?: e.javaClass.simpleName)
                Engine.noteError("scan ${scan.label} [${scan.category.key}@${NetKind.of(ctx).key}]", err)
                _state.value = refresh(ctx).copy(running = false, job = null, stage = 0, result = err.short, failed = true,
                    resultFor = scan.category, errCode = err.code, stopping = false)
                return@launch
            }
            _state.value = refresh(ctx).copy(running = false, job = null, stage = 0, result = line, failed = false, resultFor = scan.category,
                stopping = false, progress = 1f, etaS = 0)
        }
    }

    private fun progress(f: (State) -> State) {
        val s = f(_state.value)
        _state.value = withEta(s, System.currentTimeMillis())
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
        Engine.note("import ${c.key}@${NetKind.of(ctx).key}: ${endpoints.size} given; $n added unmeasured${if (front) " at the top" else ""}; ${outside.size} outside the pool")
        _state.value = refresh(ctx).copy(result = "${fa(n)} آی‌پی به لیست اضافه شد" + (if (outside.isNotEmpty()) " · ${fa(outside.size)} خارج از استخر" else ""),
            failed = n == 0, resultFor = c, errCode = if (n == 0) Err.NOT_IN_POOL else "")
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
            scan.route == Route.ZERO_TRUST -> wg?.assigned?.ifBlank { null } ?: ZeroTrust.team(ctx)?.let { Kanki.account(ctx, "team-$it.json")?.endpoint }
            scan.proto == Proto.WG -> Kanki.account(ctx, Kanki.WG)?.endpoint
            else -> Kanki.account(ctx, Kanki.MASQUE)?.endpoint
        }?.trim()?.takeIf { it.isNotBlank() } ?: return null
        val ip = if (raw.count { it == ':' } == 1) raw.substringBefore(':') else raw
        return ip.takeIf { runCatching { EndpointPools.ipToLong(it) }.isSuccess }
    }

    /**
     * The probes of one scan. Stage 1 ([first]): the account's WireGuard handshake (new every time),
     * one QUIC version-negotiation packet, or a TLS handshake. Stage 2 ([sample]): WireGuard the same;
     * MASQUE a real handshake of our core with the account's key ([Kanki.handshake]), because Cloudflare
     * does not answer a second version-negotiation packet to the same address soon after (0.18.5: 75
     * answered stage 1 of «z·h3 full», all 75 lost in stage 2). Without the core, the stage 1 probe up
     * to [Scanner.MASQUE_STAGE2_TRIES] times.
     */
    private class Probes(val ctx: Context, val scan: ScanJob, val wg: WarpWg?, val junk: Junk, val file: String?) {
        suspend fun first(ep: String): Int? = when (scan.proto) {
            Proto.WG -> Scanner.wgHandshake(wg!!.config(ep, scan.disguise, junk = junk), ep, Scanner.PROBE_TIMEOUT_MS, Scanner.WG_STAGE1_GAP_MS)
            Proto.H3 -> Scanner.quicProbe(ep, Scanner.PROBE_TIMEOUT_MS)
            Proto.H2 -> H2Scan.handshake(ep.substringBeforeLast(':'), ep.substringAfterLast(':').toInt(), Scanner.PROBE_TIMEOUT_MS)
        }

        suspend fun sample(ep: String): Int? {
            if (scan.proto == Proto.WG) return first(ep)
            if (file != null && Kanki.available())
                return withContext(Dispatchers.IO) { Kanki.handshake(ctx, scan.proto.key, file, ep, Scanner.MASQUE_STAGE2_WAIT_MS, Scanner.MASQUE_STAGE2_TRIES) }
            repeat(Scanner.MASQUE_STAGE2_TRIES) { first(ep)?.let { return it } }
            return null
        }
    }

    /** The scan's account: the team's for «مسیر Z» (its MASQUE certificate for H3), the personal one otherwise. */
    private suspend fun prepare(ctx: Context, scan: ScanJob): WarpWg? {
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

    /** The account file of [scan]'s MASQUE probes and core checks: the team's certificate on the Zero Trust route. */
    private fun masqueFile(ctx: Context, scan: ScanJob): String? = when {
        scan.proto == Proto.WG -> null
        scan.route == Route.ZERO_TRUST -> ZeroTrust.masqueFile(ctx)?.name
        else -> Kanki.MASQUE
    }

    private suspend fun run(ctx: Context, scan: ScanJob, p: Profile, halt: () -> Boolean = ::stopped, progress: ((State) -> State) -> Unit): String {
        val o = Prefs.options(ctx)
        val n = NetKind.of(ctx)
        val c = scan.category
        val store0 = EndpointStore.of(ctx)
        val ranges = store0.ranges(c)
        val pools = EndpointPools.pools(scan.route, scan.proto).filter { it.cidr in ranges }
        val wg = prepare(ctx, scan)
        val probes = Probes(ctx, scan, wg, o.junk, masqueFile(ctx, scan))
        val seed = seed(ctx, scan, wg)
        val pacer = Scanner.Pacer.adaptive { rate, usual ->
            Engine.note("scan ${scan.label}: pacing now ${"%.1f".format(rate)}/s (usual timeouts ${(usual * 100).toInt()}%)")
            progress { it.copy(rate = rate) }
        }
        val official = pools.flatMap { it.ports }.distinct()

        // ---- stage 1: every target of the pool, every official port, paced
        val targets = EndpointPools.scanTargets(pools, scan.proto, scan.fast, seed, Random(System.nanoTime())).filter { c.allows(it) }
        val plan = ScanEta.Plan(targets.size, minOf(p.shortlist, targets.size), p.rounds, p.verify)
        progress { it.copy(stage = 1, done = 0, total = targets.size, portsAsked = official.size, plan = plan, stageStartMs = System.currentTimeMillis()) }
        val sent = java.util.concurrent.atomic.AtomicInteger()
        Engine.note("scan ${scan.label}: ranges ${pools.joinToString(",") { it.cidr }}")
        val first = Scanner.stage1(targets, Scanner.SCAN_WORKERS, { d, a -> sent.set(d); progress { it.copy(done = d, tested = d, answered = a) } }, pacer, halt) { probes.first(it) }
        val tested = sent.get().coerceAtLeast(first.size)
        val open = official.filter { port -> first.keys.any { it.substringAfterLast(':') == port.toString() } }
        progress { it.copy(answered = first.size, tested = tested, openPorts = open) }
        Engine.note("scan ${scan.label}: stage 1 sent $tested of ${targets.size} (${official.size} official ports: ${official.joinToString(",")}); " +
            "answered ${first.size}; ports that answered ${if (open.isEmpty()) "none" else open.joinToString(",")}" + if (halt()) " (stopped)" else "")
        if (first.isEmpty()) {
            if (halt()) return "اسکن متوقف شد · بدون نتیجه"
            fail(Err.HANDSHAKE_TIMEOUT, "scan ${scan.label} [${c.key}@${n.key}]: tested $tested on every official port (${official.joinToString(",")}); nothing answered")
        }

        // ---- stage 2: the shortlist, three rounds round-robin, ≥ 2 s between probes to one ip:port
        val cands = if (halt()) emptyList() else Scanner.shortlist(first, p.shortlist)
        progress { it.copy(stage = 2, done = 0, total = cands.size * p.rounds, plan = plan.copy(candidates = cands.size), stageStartMs = System.currentTimeMillis()) }
        val measured = measure(probes, cands, p.rounds, pacer, halt) { d, t, h -> progress { it.copy(done = d, total = t, healthy = h) } }
        val sick = measured.filter { it.lossPct > EndpointStore.MAX_LOSS }.map { it.endpoint }.toSet()
        var ranked = Scanner.healthy(measured).map { it.copy(tag = scan.tag) }
        progress { it.copy(healthy = ranked.size) }
        Engine.note("scan ${scan.label}: stage 2 ${p.rounds} rounds over ${cands.size} (≥ ${Scanner.ROUND_GAP_MS} ms per ip:port); healthy ${ranked.size}; " +
            "dropped (loss > ${EndpointStore.MAX_LOSS}%) ${sick.size}" + if (halt()) " (stopped)" else "")

        // ---- stage 3: our core's real tunnel to the best ones; MASQUE's refused ones blacklisted
        val (checked, black) = if (halt() || p.verify <= 0) emptyMap<String, String>() to emptySet() else {
            progress { it.copy(stage = 3, done = 0, total = minOf(p.verify, ranked.size), stageStartMs = System.currentTimeMillis()) }
            verify(ctx, scan, o, ranked, p.verify, halt, progress)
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
            " cities ${final.count { it.colo.isNotBlank() }}; pacing ${"%.1f".format(pacer.rate)}/s, slowed ${pacer.slowdowns} time(s)" +
            if (halt()) "; stopped by the user, partial results saved" else "")
        if (top.isEmpty() && reserved == 0) fail(Err.SCAN_LOSSY, "scan ${scan.label}: ${first.size} answered once but every one lost more than ${EndpointStore.MAX_LOSS}% in the rounds")
        val cc = final.map { it.country }.filter { it.isNotBlank() && it != "??" }.distinct().size
        return (if (halt()) "توقف · " else "") + summary(first.size, top.size, reserved) +
            (if (checked.isNotEmpty()) " · ${fa(checked.size)} ✓" else "") + (if (cc > 0) " · ${fa(cc)} کشور" else "")
    }

    /** Stage 2: [rounds] round-robin rounds of real probes over [cands] (MASQUE: fewer at once, a real handshake each). */
    private suspend fun measure(probes: Probes, cands: List<String>, rounds: Int, pacer: Scanner.Pacer, halt: () -> Boolean, onEach: (Int, Int, Int) -> Unit): List<WgScan.Hit> {
        if (cands.isEmpty()) return emptyList()
        val masque = probes.scan.proto != Proto.WG
        return Scanner.roundRobin(cands, rounds, if (masque) Scanner.MASQUE_ROUND_GAP_MS else Scanner.ROUND_GAP_MS,
            if (masque) Scanner.MASQUE_STAGE2_WORKERS else Scanner.SCAN_WORKERS, pacer, stop = halt, onEach = onEach) { probes.sample(it) }
    }

    /**
     * Stage 3: our core's real tunnel to the best of [ranked], one after another, until [count] carried
     * a request (MASQUE goes on past refused ones, up to three times as many tries). The colo of each
     * that did, and the MASQUE gateways it refused (blacklisted).
     */
    private suspend fun verify(ctx: Context, scan: ScanJob, o: Options, ranked: List<WgScan.Hit>, count: Int, halt: () -> Boolean,
                               progress: ((State) -> State) -> Unit): Pair<Map<String, String>, Set<String>> {
        val checked = LinkedHashMap<String, String>()
        val black = LinkedHashSet<String>()
        val file = when {
            scan.route == Route.ZERO_TRUST && scan.proto == Proto.WG -> ZeroTrust.team(ctx)?.let { ZeroTrust.wgName(it) }
            scan.proto == Proto.WG -> Kanki.WG
            else -> masqueFile(ctx, scan)
        }
        val masque = scan.proto != Proto.WG
        when {
            !Kanki.available() -> { Engine.note("scan ${scan.label}: our core is not loaded; no core check"); return checked to black }
            file == null || Kanki.account(ctx, file) == null -> { Engine.note("scan ${scan.label}: no ${file ?: "team"} account; no core check"); return checked to black }
        }
        val awg = if (!scan.disguise) null else o.junk.let { k ->
            JSONObject().put("jc", k.jc).put("jmin", k.jmin).put("jmax", k.jmax).put("i", JSONArray(Kanki.SIGNATURES))
        }
        val kind = when (scan.proto) { Proto.WG -> "wg"; Proto.H3 -> "h3"; Proto.H2 -> "h2" }
        // the best of every /24 first, then the rest; MASQUE goes on past refused ones (up to three times as many)
        val queue = ArrayDeque(toVerify(ranked, ranked.size))
        val limit = if (masque) count * 3 else count
        var tried = 0
        while (queue.isNotEmpty() && checked.size < count && tried < limit && !halt()) {
            val h = queue.removeFirst()
            tried++
            val r = Kanki.probe(ctx, file!!, kind, h.endpoint, awg, timeoutS = 12)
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
        val wg = prepare(ctx, scan)
        val o = Prefs.options(ctx)
        val probes = Probes(ctx, scan, wg, o.junk, masqueFile(ctx, scan))
        val list = inside.take(IMPORT_MAX)
        val plan = ScanEta.Plan(0, list.size, Scanner.ROUNDS, Scanner.VERIFY_FULL)
        progress { it.copy(stage = 2, done = 0, total = list.size * Scanner.ROUNDS, tested = list.size, plan = plan, stageStartMs = System.currentTimeMillis()) }
        val measured = measure(probes, list, Scanner.ROUNDS, Scanner.Pacer(), ::stopped) { d, t, h -> progress { it.copy(done = d, total = t, healthy = h) } }
        var healthy = Scanner.healthy(measured).map { it.copy(tag = scan.tag) }
        progress { it.copy(answered = measured.count { m -> m.lossPct < 100 }, healthy = healthy.size) }
        if (healthy.isEmpty()) fail(if (measured.none { it.lossPct < 100 }) Err.HANDSHAKE_TIMEOUT else Err.SCAN_LOSSY,
            "import ${c.key}@${n.key}: ${list.size} tested in ${Scanner.ROUNDS} rounds; none healthy (loss ≤ ${EndpointStore.MAX_LOSS}%)")
        val (checked, black) = if (stopped()) emptyMap<String, String>() to emptySet() else {
            progress { it.copy(stage = 3, done = 0, total = minOf(Scanner.VERIFY_FULL, healthy.size), stageStartMs = System.currentTimeMillis()) }
            verify(ctx, scan, o, healthy, Scanner.VERIFY_FULL, ::stopped, progress)
        }
        healthy = withCities(healthy.filter { it.endpoint !in black }, checked, emptyMap())
        val store = EndpointStore.of(ctx)
        if (black.isNotEmpty()) store.drop(c, n, black)
        val top = store.merge(c, n, healthy)
        Engine.note("import ${c.key}@${n.key}: ${given.size} given; ${outside.size} outside the pool; tested ${list.size}; healthy ${healthy.size};" +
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

    private const val FA = "۰۱۲۳۴۵۶۷۸۹"
    private fun fa(n: Int): String = n.toString().map { if (it in '0'..'9') FA[it - '0'] else it }.joinToString("")
}
