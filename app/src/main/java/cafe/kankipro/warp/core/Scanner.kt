package cafe.kankipro.warp.core

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.delay
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetSocketAddress
import java.net.Socket
import java.net.SocketTimeoutException
import java.security.SecureRandom
import java.util.concurrent.atomic.AtomicInteger
import kotlin.coroutines.coroutineContext
import kotlin.math.abs

/**
 * The two-stage scan, the same for every tunnel:
 *  1. a light first look at a balanced sample of the tunnel's own pool (EndpointPools.stratified):
 *     one probe each, [STAGE1_TIMEOUT_MS] to answer, at most [MAX_WORKERS] at a time;
 *  2. the ones that answered, again [SAMPLES] times each with the real handshake of the account, for
 *     round trip, jitter and loss; then ranked by [RANK]. MASQUE's account handshake and city come
 *     after that from our core (Kanki.probe), which holds the certificate.
 * The probes themselves are real packets of each protocol, below; nothing is assumed or made up.
 */
object Scanner {
    // ---- stage 0: which ports this network lets through (a few base addresses, every port)
    const val STAGE0_WORKERS = 24
    const val STAGE0_TIMEOUT_MS = 600
    // ---- stage 1: the wide look, one probe each. Paced, never one burst: a phone's NAT and its UDP
    // buffer drop what arrives at once, and the server's flood guard drops a key's handshakes that
    // come closer than about 20 ms apart (so WireGuard's sends pass one pacer, [WG_STAGE1_GAP_MS]).
    const val STAGE1_TIMEOUT_MS = 550
    const val WG_WORKERS = 30
    /** QUIC probes are 1200 bytes each: fewer at a time. */
    const val H3_WORKERS = 22
    const val H2_WORKERS = 24
    const val WG_STAGE0_GAP_MS = 8L
    const val WG_STAGE1_GAP_MS = 21L
    // ---- stage 2: five real samples per gateway, a few gateways at a time, the samples of one
    // gateway [PACING_MS] apart; for WireGuard each sample from a new source port with a new sender
    // index and a later TAI64N time, so no replay or flood guard can drop samples 2..5.
    const val STAGE2_WORKERS = 8
    const val PACING_MS = 300L
    const val WG_STAGE2_GAP_MS = 25L
    const val MAX_WORKERS = 64
    /** Kept for the old callers: stage 1's QUIC/TLS workers. */
    const val WORKERS = H3_WORKERS
    const val SAMPLES = 5
    /** How many of stage 1's answers stage 2 measures (quick, full), and how many the top list keeps. */
    const val SHORTLIST_FAST = 56
    const val SHORTLIST = 72
    const val KEEP = EndpointStore.TOP

    /** The reserved QUIC version of the probe (RFC 9000 §15: 0x?a?a?a?a never names a real one). */
    const val PROBE_VERSION = 0x0a0a0a0a

    /** Packet loss 0 first, then the lowest round trip, then the lowest jitter; the endpoint breaks a tie. */
    val RANK: Comparator<WgScan.Hit> = compareBy<WgScan.Hit>({ it.lossPct != 0 }, { it.pingMs }, { it.jitterMs }, { it.endpoint })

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

    /**
     * Runs [probe] on every endpoint with at most [workers] at once; the round trip of each one that
     * answered. [onEach] gets (done, answered) after each probe.
     */
    suspend fun stage1(
        endpoints: List<String>,
        workers: Int = WORKERS,
        onEach: (Int, Int) -> Unit = { _, _ -> },
        probe: suspend (String) -> Int?,
    ): Map<String, Int> = withContext(Dispatchers.IO) {
        val queue = Channel<String>(Channel.UNLIMITED)
        endpoints.forEach { queue.trySend(it) }
        queue.close()
        val result = java.util.concurrent.ConcurrentHashMap<String, Int>()
        val done = AtomicInteger()
        coroutineScope {
            repeat(workers.coerceIn(1, MAX_WORKERS).coerceAtMost(endpoints.size.coerceAtLeast(1))) {
                launch {
                    for (ep in queue) {
                        ensureActive()
                        val ms = runCatching { probe(ep) }.getOrNull()
                        if (ms != null) result[ep] = ms
                        onEach(done.incrementAndGet(), result.size)
                    }
                }
            }
        }
        result
    }

    /**
     * Stage 2: [samples] probes of each endpoint (the endpoints in parallel, the samples of one
     * after another), summarized and ranked; an endpoint none of whose samples answered is left out.
     */
    suspend fun stage2(
        endpoints: List<String>,
        samples: Int = SAMPLES,
        workers: Int = STAGE2_WORKERS,
        pacingMs: Long = PACING_MS,
        onEach: (Int) -> Unit = {},
        sample: suspend (String) -> Int?,
    ): List<WgScan.Hit> {
        val rtts = java.util.concurrent.ConcurrentHashMap<String, List<Int>>()
        stage1(endpoints, workers, { d, _ -> onEach(d) }) { ep ->
            val got = ArrayList<Int>()
            repeat(samples) { i ->
                coroutineContext.ensureActive()
                runCatching { sample(ep) }.getOrNull()?.let { got += it }
                if (i < samples - 1) delay(pacingMs)
            }
            rtts[ep] = got
            got.minOrNull()
        }
        return rank(endpoints.mapNotNull { ep -> rtts[ep]?.takeIf { it.isNotEmpty() }?.let { summarize(ep, it, samples) } })
    }

    /** Average round trip, mean difference between consecutive samples, share of samples lost. */
    fun summarize(ep: String, rtts: List<Int>, sent: Int): WgScan.Hit {
        val avg = rtts.average().toInt()
        val jitter = if (rtts.size < 2) 0 else rtts.zipWithNext { a, b -> abs(a - b) }.average().toInt()
        val loss = ((sent - rtts.size).coerceAtLeast(0) * 100) / sent.coerceAtLeast(1)
        return WgScan.Hit(ep, avg, jitter, loss, samples = sent)
    }

    /** Only what may be saved as healthy: loss at most [EndpointStore.MAX_LOSS] %. */
    fun healthy(hits: List<WgScan.Hit>): List<WgScan.Hit> = rank(hits.filter { it.lossPct <= EndpointStore.MAX_LOSS })

    // ------------------------------------------------------------ WireGuard

    private val wgSend = Mutex()
    @Volatile private var wgLast = 0L

    /** What the last handshake used, for the log and the tests: its local port, sender index and time stamp. */
    data class WgSent(val localPort: Int, val sender: Int, val stamp: ByteArray)

    @Volatile var lastWgSent: WgSent? = null
        private set

    /**
     * One real WireGuard handshake of the account in [cfg] to [endpoint]: the round trip of an answer
     * that proves it came from the server holding the account's peer (WgHello.answers), or null.
     * Every call is a new socket (a new source port), a new random sender index and a TAI64N time
     * later than any before (WgHello.stamp); the sends of every worker pass one pacer, [gapMs] apart.
     */
    suspend fun wgHandshake(cfg: String, endpoint: String, timeoutMs: Int, gapMs: Long = WG_STAGE1_GAP_MS): Int? = withContext(Dispatchers.IO) {
        val hello = WgHello.of(cfg) ?: return@withContext null
        val to = address(endpoint) ?: return@withContext null
        DatagramSocket().use { s ->
            val out: Pair<WgHello.Sent, Long> = wgSend.withLock {
                val wait = wgLast + gapMs - System.currentTimeMillis()
                if (wait > 0) delay(wait)
                val stamp = WgHello.stamp()
                val sent = hello.hello(stamp, WgHello.nextSender())
                lastWgSent = WgSent(s.localPort, sent.sender, stamp)
                sent.junk.forEach { s.send(DatagramPacket(it, it.size, to)) }
                val t0 = System.nanoTime()
                s.send(DatagramPacket(sent.packet, sent.packet.size, to))
                wgLast = System.currentTimeMillis()
                Pair(sent, t0)
            }
            receive(s, out.second, timeoutMs) { data -> hello.answers(data, out.first) }
        }
    }

    // ------------------------------------------------------------- QUIC (H3)

    /**
     * A QUIC Initial-shaped packet with a version no server speaks (0x?a?a?a?a, RFC 9000 §15), padded
     * to 1200 bytes. A QUIC server must answer it with a Version Negotiation packet that echoes our
     * connection ids swapped (§17.2.1); only that answer counts. One round trip, nothing encrypted.
     */
    fun quicProbePacket(rnd: SecureRandom = SecureRandom()): Triple<ByteArray, ByteArray, ByteArray> {
        val dcid = ByteArray(8).also { rnd.nextBytes(it) }
        val scid = ByteArray(8).also { rnd.nextBytes(it) }
        val p = ByteArray(1200)
        // Header Form 1, Fixed Bit 1, type Initial (00), the low bits random
        p[0] = (0xC0 or (rnd.nextInt() and 0x0f)).toByte()
        // reserved version 0x0a0a0a0a: forces version negotiation
        p[1] = 0x0a; p[2] = 0x0a; p[3] = 0x0a; p[4] = 0x0a
        p[5] = 8; dcid.copyInto(p, 6)
        p[14] = 8; scid.copyInto(p, 15)
        val pad = ByteArray(1200 - 23).also { rnd.nextBytes(it) }
        pad.copyInto(p, 23)
        return Triple(p, dcid, scid)
    }

    /** Whether [answer] is the Version Negotiation packet for a probe with [dcid]/[scid]. */
    fun isVersionNegotiation(answer: ByteArray, dcid: ByteArray, scid: ByteArray): Boolean {
        if (answer.size < 7 || answer[0].toInt() and 0x80 == 0) return false
        if (answer[1].toInt() or answer[2].toInt() or answer[3].toInt() or answer[4].toInt() != 0) return false
        var o = 5
        val dl = answer[o++].toInt() and 0xff
        if (o + dl > answer.size) return false
        val echoedD = answer.copyOfRange(o, o + dl); o += dl
        if (o >= answer.size) return false
        val sl = answer[o++].toInt() and 0xff
        if (o + sl > answer.size) return false
        val echoedS = answer.copyOfRange(o, o + sl); o += sl
        // at least one supported version follows
        return echoedD.contentEquals(scid) && echoedS.contentEquals(dcid) && answer.size - o >= 4 && (answer.size - o) % 4 == 0
    }

    /** One QUIC version-negotiation round trip to [endpoint], or null. */
    suspend fun quicProbe(endpoint: String, timeoutMs: Int): Int? = withContext(Dispatchers.IO) {
        val to = address(endpoint) ?: return@withContext null
        val (pkt, dcid, scid) = quicProbePacket()
        DatagramSocket().use { s ->
            val t0 = System.nanoTime()
            s.send(DatagramPacket(pkt, pkt.size, to))
            receive(s, t0, timeoutMs) { isVersionNegotiation(it, dcid, scid) }
        }
    }

    // --------------------------------------------------------------- TCP/TLS (H2)

    /** The time a TCP connection to [endpoint] takes to open (one round trip), or null. */
    suspend fun tcpConnect(endpoint: String, timeoutMs: Int): Int? = withContext(Dispatchers.IO) {
        val to = address(endpoint) ?: return@withContext null
        runCatching {
            Socket().use { s ->
                val t0 = System.nanoTime()
                s.connect(to, timeoutMs)
                ms(t0)
            }
        }.getOrNull()
    }

    // --------------------------------------------------------------- shared

    private fun address(endpoint: String): InetSocketAddress? {
        val host = endpoint.substringBeforeLast(':')
        val port = endpoint.substringAfterLast(':').toIntOrNull() ?: return null
        if (runCatching { EndpointPools.ipToLong(host) }.isFailure) return null
        return InetSocketAddress(host, port)
    }

    private fun ms(t0: Long) = ((System.nanoTime() - t0) / 1_000_000).toInt().coerceAtLeast(1)

    /** Waits on [s] until a packet [ok] accepts arrives (its round trip from [t0]) or [timeoutMs] passes. */
    private fun receive(s: DatagramSocket, t0: Long, timeoutMs: Int, ok: (ByteArray) -> Boolean): Int? {
        val until = t0 + timeoutMs * 1_000_000L
        val buf = ByteArray(1500)
        while (true) {
            val left = ((until - System.nanoTime()) / 1_000_000).toInt()
            if (left <= 0) return null
            s.soTimeout = left
            val pkt = DatagramPacket(buf, buf.size)
            try {
                s.receive(pkt)
            } catch (_: SocketTimeoutException) {
                return null
            }
            if (ok(buf.copyOf(pkt.length))) return ms(t0)
        }
    }
}
