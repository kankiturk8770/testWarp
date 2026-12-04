package cafe.kankipro.warp.core

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

/**
 * Connecting from the saved lists, with no new scan: the server picked by hand first (alone), then
 * the top 50 (best first), then the reserve pool (fastest first). The lists are walked in batches:
 * each batch gets one real live probe per gateway, all at once (about half a second; the same
 * handshake as the scan's: WireGuard with the account's key, a QUIC packet, a TLS handshake), and only
 * the ones that answered go to our core, fastest first. A batch where nothing answered is moved to
 * the end of the reserve and the walk goes on to the next one, until a gateway carries the connection.
 */
object Failover {
    const val BATCH = 16
    /** How many of a batch's live gateways our core gets at once (it tries them in order). */
    const val TO_CORE = 6
    const val LIVE_TIMEOUT_MS = 700

    /** Where a candidate came from. */
    enum class Source { SELECTED, TOP, RESERVE }

    data class Candidate(val endpoint: String, val source: Source)

    /**
     * Every gateway to try, in order, each once and only those [allowed] (the list's own pool):
     * [selected] first, then [top], then [reserve]; [skip] left out (already tried).
     */
    fun order(selected: String?, top: List<WgScan.Hit>, reserve: List<ReserveHit>, allowed: (String) -> Boolean, skip: Set<String> = emptySet()): List<Candidate> {
        val out = LinkedHashMap<String, Candidate>()
        fun add(ep: String, s: Source) {
            if (ep.isBlank() || ep in skip || ep in out || !allowed(ep)) return
            out[ep] = Candidate(ep, s)
        }
        selected?.let { add(it, Source.SELECTED) }
        Scanner.rank(top).forEach { add(it.endpoint, Source.TOP) }
        reserve.sortedBy { it.rttMs }.forEach { add(it.endpoint, Source.RESERVE) }
        return out.values.toList()
    }

    /** [order] cut into batches of [size]; the server picked by hand is a batch of its own. */
    fun batches(order: List<Candidate>, size: Int = BATCH): List<List<Candidate>> {
        val sel = order.filter { it.source == Source.SELECTED }
        val rest = order.filter { it.source != Source.SELECTED }
        return (if (sel.isEmpty()) emptyList() else listOf(sel)) + rest.chunked(size.coerceAtLeast(1))
    }

    /** The live ones of a batch ([rtt]: endpoint → round trip of its live probe), fastest first, at most [max]. */
    fun live(batch: List<Candidate>, rtt: Map<String, Int>, max: Int = TO_CORE): List<String> =
        batch.filter { it.endpoint in rtt }.sortedBy { rtt[it.endpoint] }.map { it.endpoint }.take(max)

    /**
     * After a connection: [winner] carried it (null: none did). Every gateway handed out before it
     * in this walk ([tried], in order) did not: they go to the end of the reserve.
     */
    fun losers(tried: List<String>, winner: String?): List<String> =
        if (winner == null) tried else tried.takeWhile { it != winner }

    /** One live probe to each of [endpoints], all at once: the round trip of each that answered. */
    suspend fun probeLive(proto: Proto, endpoints: List<String>, wgConfig: ((String) -> String)?, timeoutMs: Int = LIVE_TIMEOUT_MS): Map<String, Int> =
        withContext(Dispatchers.IO) {
            if (endpoints.isEmpty()) return@withContext emptyMap()
            Scanner.stage1(endpoints, minOf(endpoints.size, BATCH)) { ep ->
                when (proto) {
                    Proto.WG -> wgConfig?.let { Scanner.wgHandshake(it(ep), ep, timeoutMs, Scanner.WG_STAGE0_GAP_MS) }
                    Proto.H3 -> Scanner.quicProbe(ep, timeoutMs)
                    Proto.H2 -> H2Scan.handshake(ep.substringBeforeLast(':'), ep.substringAfterLast(':').toInt(), maxOf(timeoutMs, 1200))
                }
            }
        }
}
