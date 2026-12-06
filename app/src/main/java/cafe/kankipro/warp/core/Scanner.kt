package cafe.kankipro.warp.core

import kotlinx.coroutines.delay
import kotlin.math.abs

/**
 * The scan's timing, the same for every list. Every probe is a real packet of its protocol, sent and
 * judged by our core (libkanki.so, Kanki.batch): a WireGuard handshake whose answer (or cookie reply)
 * only the gateway's key can make, Amnezia's packets first when disguised; a QUIC or TLS handshake
 * that must show the account's pinned MASQUE key. The core paces each batch evenly, never in a burst.
 *  1. «کشف آی‌پی‌ها»: port discovery (EndpointPools.discoveryTargets), then the scan's targets on the
 *     ports that answered, one batch: from [RATE_PER_S] a second, adaptive between [MIN_RATE_PER_S] and
 *     [MAX_RATE_PER_S] by the timeouts the core sees, at most [SCAN_WORKERS] waiting [PROBE_TIMEOUT_MS] at
 *     once. A phone's Wi-Fi or SIM buffer that gets 64–128 packets at once drops its own packets and
 *     Cloudflare's flood guard drops a key's handshakes that come too close: both made healthy gateways look dead.
 *  2. «تست پایداری چرخشی»: the [SHORTLIST] fastest answers, [ROUNDS] rounds, one batch a round, at
 *     least [ROUND_GAP_MS] between two probes to the same ip:port ([rounds]); WireGuard at
 *     [WG_STAGE2_RATE] a second (one key's flood guard), MASQUE a real handshake with
 *     [MASQUE_STAGE2_TRIES] tries of [MASQUE_STAGE2_WAIT_MS]. Healthy: loss ≤ [EndpointStore.MAX_LOSS] % (2 of 3).
 *  3. our core opens a real tunnel to the best ones (IpTest).
 */
object Scanner {
    const val PROBE_TIMEOUT_MS = 2500
    const val SCAN_WORKERS = 24
    const val RATE_PER_S = 28.0
    const val MIN_RATE_PER_S = 8.0
    const val MAX_RATE_PER_S = 40.0
    const val ROUNDS = 3
    const val ROUND_GAP_MS = 2000L
    /** How many of stage 1's fastest answers stage 2 measures. */
    const val SHORTLIST = 120
    /** How many of stage 2's best our core checks with a real tunnel (full scan, quick scan). */
    const val VERIFY_FULL = 15
    const val VERIFY_QUICK = 6
    /** One probe per round: the loss figure of a scanned row comes from this many. */
    const val SAMPLES = ROUNDS
    /** Stage 2 of WireGuard: one key's handshakes a second (Cloudflare drops a key's that come faster). */
    const val WG_STAGE2_RATE = 11.0

    /**
     * MASQUE's stage 2: Cloudflare answers a fresh handshake of one address again and again, but slowly
     * under load, so a longer wait, one retry, few at once and a wider gap between rounds.
     */
    const val MASQUE_STAGE2_WAIT_MS = 3500
    const val MASQUE_STAGE2_TRIES = 2
    const val MASQUE_STAGE2_WORKERS = 6
    const val MASQUE_ROUND_GAP_MS = 3000L
    /** About how many MASQUE handshakes stage 2 finishes a second (for the time left). */
    const val MASQUE_STAGE2_RATE = 4.0
    /**
     * The most MASQUE probes stage 2 sends a second (0.20.1): never faster than stage 1 ended up, and
     * at most this (0.20.0 restarted at 40 after stage 1 had slowed to 8, and needed 70 retries).
     */
    const val MASQUE_STAGE2_MAX_RATE = 12.0
    /** A quick HTTP/3 scan's 112 targets at once and at the top rate, so it ends in about 5 s. */
    const val QUICK_H3_WORKERS = 64

    /** Stage 2's rate for MASQUE after stage 1 ended at [stage1Rate] (0: unknown). */
    fun masqueStage2Rate(stage1Rate: Double): Double =
        if (stage1Rate > 0) minOf(stage1Rate, MASQUE_STAGE2_MAX_RATE) else MASQUE_STAGE2_MAX_RATE

    /**
     * Rows added by hand and never measured (samples 0) last; rows our core carried a request through
     * first; then the ones measured in rounds before ones only seen alive once; then packet loss 0,
     * the lowest round trip, the lowest jitter; the endpoint breaks a tie.
     */
    val RANK: Comparator<WgScan.Hit> = compareBy<WgScan.Hit>(
        { it.samples == 0 }, { !it.verified }, { !it.lossMeasured }, { it.lossPct != 0 }, { it.pingMs }, { it.jitterMs }, { it.endpoint },
    )

    fun rank(hits: List<WgScan.Hit>): List<WgScan.Hit> = hits.sortedWith(RANK)

    /**
     * Which of stage 1's answers ([first]: endpoint → round trip) go on to stage 2: the fastest of
     * every /24 first (another range is where another city shows up, so no country is lost to a
     * crowd of fast Frankfurt addresses), then the rest fastest first, at most [n].
     */
    fun shortlist(first: Map<String, Int>, n: Int = SHORTLIST): List<String> {
        val sorted = first.entries.sortedWith(compareBy({ it.value }, { it.key })).map { it.key }
        val perRange = sorted.groupBy { it.substringBeforeLast(':').substringBeforeLast('.') }.values.map { it.first() }
        return (perRange + sorted).distinct().take(n)
    }

    /** One round of stage 2: which round, when its batch left (ms of the scan's clock), to which endpoints. */
    data class Sent(val endpoint: String, val round: Int, val atMs: Long)

    /**
     * Stage 2, strictly round-robin: [rounds] rounds, each one [batch] of every endpoint (the core sends
     * them in the same order at the same pace every round). A round starts when the one before is over
     * and never sooner than [minGapMs] after it started, so two probes to one ip:port are at least that
     * far apart ([now] is the clock). Each endpoint is summarized over the rounds it really got: a round
     * cut by «توقف» ([stop]) counts only its answers. One that never answered comes back with loss 100.
     * [onRound] gets (rounds done, healthy so far); [sent] records every round (tests).
     */
    suspend fun rounds(
        endpoints: List<String>,
        rounds: Int = ROUNDS,
        minGapMs: Long = ROUND_GAP_MS,
        now: () -> Long = { System.currentTimeMillis() },
        stop: () -> Boolean = { false },
        onRound: (Int, Int) -> Unit = { _, _ -> },
        sent: MutableList<Sent>? = null,
        batch: suspend (round: Int, endpoints: List<String>) -> Map<String, Int>,
    ): List<WgScan.Hit> {
        val eps = endpoints.distinct()
        if (eps.isEmpty()) return emptyList()
        val wanted = eps.toSet()
        val got = HashMap<String, MutableList<Int>>()
        val asked = HashMap<String, Int>()
        var lastStart = 0L
        var lastEnd = 0L
        for (round in 0 until rounds) {
            if (stop()) break
            if (round > 0) {
                val wait = maxOf(lastStart + minGapMs, lastEnd) - now()
                if (wait > 0) delay(wait)
                if (stop()) break
            }
            lastStart = now()
            sent?.let { s -> eps.forEach { s += Sent(it, round, lastStart) } }
            val answers = batch(round, eps).filterKeys { it in wanted }
            lastEnd = now()
            val cut = stop()
            for (ep in eps) {
                val ms = answers[ep]
                if (ms != null) got.getOrPut(ep) { ArrayList() } += ms
                if (ms != null || !cut) asked[ep] = (asked[ep] ?: 0) + 1
            }
            onRound(round + 1, got.count { (ep, r) -> lossOf(asked[ep] ?: 0, r.size) <= EndpointStore.MAX_LOSS })
        }
        return rank(eps.mapNotNull { ep ->
            val n = asked[ep] ?: return@mapNotNull null
            val r = got[ep].orEmpty()
            if (r.isEmpty()) WgScan.Hit(ep, 0, 0, 100, samples = n) else summarize(ep, r, n)
        })
    }

    private fun lossOf(sent: Int, answered: Int): Int = ((sent - answered).coerceAtLeast(0) * 100) / sent.coerceAtLeast(1)

    /** Average round trip, mean difference between consecutive samples, share of samples lost. */
    fun summarize(ep: String, rtts: List<Int>, sent: Int): WgScan.Hit {
        val avg = rtts.average().toInt()
        val jitter = if (rtts.size < 2) 0 else rtts.zipWithNext { a, b -> abs(a - b) }.average().toInt()
        val loss = lossOf(sent, rtts.size)
        return WgScan.Hit(ep, avg, jitter, loss, samples = sent)
    }

    /** Only what may be saved as healthy: loss at most [EndpointStore.MAX_LOSS] %. */
    fun healthy(hits: List<WgScan.Hit>): List<WgScan.Hit> = rank(hits.filter { it.lossPct <= EndpointStore.MAX_LOSS })
}
