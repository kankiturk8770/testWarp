package cafe.kankipro.warp.core

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.delay
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.sync.Semaphore
import kotlinx.coroutines.withContext
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetSocketAddress
import java.net.SocketTimeoutException
import java.security.SecureRandom
import java.util.concurrent.atomic.AtomicInteger
import kotlin.coroutines.CoroutineContext
import kotlin.math.abs
import kotlin.math.roundToLong

/**
 * The scan's timing, the same for every one of the seven lists (0.18.2):
 *  1. «کشف آی‌پی‌ها»: one real probe to each target, never a burst. Every send passes one [Pacer]
 *     (from [RATE_PER_S] a second, no bursts; adaptive between [MIN_RATE_PER_S] and [MAX_RATE_PER_S]
 *     by the timeouts it sees, [Adapt]) and at most [SCAN_WORKERS] wait for an answer at once, each
 *     for [PROBE_TIMEOUT_MS]. A phone's Wi-Fi or SIM buffer that gets 64–128 packets at once drops
 *     its own packets (bufferbloat) and Cloudflare's flood guard drops a key's handshakes that come
 *     too close: both made healthy gateways look dead.
 *  2. «تست پایداری چرخشی»: the [SHORTLIST] fastest answers, [ROUNDS] rounds, one probe to every
 *     candidate per round, at least [ROUND_GAP_MS] between two probes to the same ip:port (0.18.1
 *     sent five handshakes to one gateway 300 ms apart and Cloudflare rate-limited samples 2..5, so
 *     every gateway looked lossy). For WireGuard each probe is a new socket (source port), a new
 *     random sender index and a later TAI64N time. Healthy: loss ≤ [EndpointStore.MAX_LOSS] % (2 of 3).
 *  3. our core (libkanki.so) opens a real tunnel to the best ones (IpTest).
 * The probes are real packets of each protocol, below; nothing is assumed or made up.
 */
object Scanner {
    const val PROBE_TIMEOUT_MS = 2500
    const val SCAN_WORKERS = 24
    const val RATE_PER_S = 28.0
    const val ROUNDS = 3
    const val ROUND_GAP_MS = 2000L
    /** How many of stage 1's fastest answers stage 2 measures. */
    const val SHORTLIST = 120
    /** How many of stage 2's best our core checks with a real tunnel (full scan, quick scan). */
    const val VERIFY_FULL = 15
    const val VERIFY_QUICK = 6
    /** The flood guard of one WireGuard key: two handshakes never closer than this (the pacer is slower anyway). */
    const val WG_STAGE1_GAP_MS = 21L
    /** The live probe of a connect walk (Failover): a small batch, a short gap. */
    const val WG_STAGE0_GAP_MS = 8L
    const val MAX_WORKERS = 64
    /** One probe per round: the loss figure of a scanned row comes from this many. */
    const val SAMPLES = ROUNDS

    /**
     * MASQUE's stage 2 (0.19.0): Cloudflare answers the version-negotiation probe of one address
     * once and then stays quiet for a while, so 0.18.5 saw 75 answers in stage 1 and 0 healthy in
     * stage 2. Stage 2 of M-H3, M-H2 and Z-Core H3 is a real handshake by our core (Kanki.handshake),
     * a longer wait, one retry, few at once and a wider gap between rounds.
     */
    const val MASQUE_STAGE2_WAIT_MS = 3500
    const val MASQUE_STAGE2_TRIES = 2
    const val MASQUE_STAGE2_WORKERS = 6
    const val MASQUE_ROUND_GAP_MS = 3000L

    /** The reserved QUIC version of the probe (RFC 9000 §15: 0x?a?a?a?a never names a real one). */
    const val PROBE_VERSION = 0x0a0a0a0a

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

    const val MIN_RATE_PER_S = 8.0
    const val MAX_RATE_PER_S = 40.0
    /** A pool that drowns in timeouts is scanned no faster than this. */
    const val CRUISE_RATE_PER_S = 14.0

    /**
     * When to slow down and speed up (pure, tested): the outcomes are judged in windows of [window]
     * probes. A window whose timeout share jumps [spike] or more above the scan's usual share (and
     * is at least [floor]) means the phone's buffer or Cloudflare's flood guard is dropping: the rate
     * is cut to [cut] of itself. A window with [heavy] or more timeouts never speeds up (0.18.5 rose
     * from 30 to 40 a second at 94 % timeouts, because 94 % was "usual"); one with [drown] or more
     * cuts the rate to [cut] while it is above [cruise]. Only a window no worse than usual + [calm]
     * and below [heavy] raises it by [step]. The usual share follows each window slowly ([weight]).
     */
    class Adapt(
        start: Double = RATE_PER_S,
        val min: Double = MIN_RATE_PER_S,
        val max: Double = MAX_RATE_PER_S,
        val window: Int = 40,
        val spike: Double = 0.25,
        val floor: Double = 0.4,
        val calm: Double = 0.05,
        val cut: Double = 0.6,
        val step: Double = 2.0,
        val weight: Double = 0.2,
        val heavy: Double = 0.6,
        val drown: Double = 0.9,
        val cruise: Double = CRUISE_RATE_PER_S,
    ) {
        var rate: Double = start.coerceIn(min, max); private set
        /** The usual timeout share so far (-1 before the first window). */
        var usual: Double = -1.0; private set
        var slowdowns = 0; private set
        private var seen = 0
        private var lost = 0

        /** One probe's outcome; the new rate when this one closed a window that changed it, else null. */
        fun report(answered: Boolean): Double? {
            seen++
            if (!answered) lost++
            if (seen < window) return null
            val share = lost.toDouble() / seen
            seen = 0; lost = 0
            val before = rate
            val spiked = usual >= 0 && share - usual >= spike && share >= floor
            when {
                spiked -> { rate = maxOf(min, rate * cut); slowdowns++ }
                share >= drown && rate > cruise -> { rate = maxOf(cruise, rate * cut); slowdowns++ }
                usual >= 0 && share < heavy && share <= usual + calm -> rate = minOf(max, rate + step)
            }
            usual = if (usual < 0) share else usual + (share - usual) * weight
            return if (rate != before) rate else null
        }
    }

    /**
     * A token bucket of one token: sends leave at most [rate] a second, evenly, never in a burst
     * (the slot is taken under the lock, the wait happens outside it, so the workers stay parallel).
     * With [adapt], [report] moves the rate (adaptive pacing, 0.18.5): a sudden rise of timeouts
     * slows the scan, a calm stretch speeds it back up; [onChange] gets (new rate, timeout share usual so far).
     */
    class Pacer(
        perSecond: Double = RATE_PER_S,
        private val adapt: Adapt? = null,
        private val onChange: (Double, Double) -> Unit = { _, _ -> },
        private val now: () -> Long = { System.currentTimeMillis() },
    ) {
        @Volatile var rate: Double = adapt?.rate ?: perSecond
            private set
        val intervalMs: Long get() = (1000.0 / rate).roundToLong().coerceAtLeast(1)
        private val lock = Mutex()
        private val judge = Any()
        private var next = Long.MIN_VALUE

        suspend fun acquire() {
            val wait = lock.withLock {
                val t = now()
                val at = if (next == Long.MIN_VALUE) t else maxOf(next, t)
                next = at + intervalMs
                at - t
            }
            if (wait > 0) delay(wait)
        }

        /** One probe's outcome (an adaptive pacer only). */
        fun report(answered: Boolean) {
            val a = adapt ?: return
            val changed = synchronized(judge) { a.report(answered)?.also { rate = it } } ?: return
            onChange(changed, a.usual)
        }

        val slowdowns: Int get() = adapt?.slowdowns ?: 0

        companion object {
            /** The scan's pacer: adaptive between [MIN_RATE_PER_S] and [MAX_RATE_PER_S], from [RATE_PER_S]. */
            fun adaptive(onChange: (Double, Double) -> Unit = { _, _ -> }) = Pacer(adapt = Adapt(), onChange = onChange)
        }
    }

    /**
     * Runs [probe] on every endpoint with at most [workers] waiting at once, each send through
     * [pacer] when given; the round trip of each one that answered. [onEach] gets (done, answered)
     * after each probe; once [stop] says so, no new probe starts (the answers so far are returned).
     */
    suspend fun stage1(
        endpoints: List<String>,
        workers: Int = SCAN_WORKERS,
        onEach: (Int, Int) -> Unit = { _, _ -> },
        pacer: Pacer? = null,
        stop: () -> Boolean = { false },
        context: CoroutineContext = Dispatchers.IO,
        probe: suspend (String) -> Int?,
    ): Map<String, Int> = withContext(context) {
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
                        if (stop()) break
                        pacer?.acquire()
                        val ms = runCatching { probe(ep) }.getOrNull()
                        pacer?.report(ms != null)
                        if (ms != null) result[ep] = ms
                        onEach(done.incrementAndGet(), result.size)
                    }
                }
            }
        }
        result
    }

    /** One probe of stage 2: which round, to which endpoint, when it left (ms of the scan's clock). */
    data class Sent(val endpoint: String, val round: Int, val atMs: Long)

    /**
     * Stage 2, strictly round-robin: [rounds] rounds, each one probe to every endpoint ([workers] at
     * once, through [pacer]); a round starts when the last one is over, and a probe never leaves
     * sooner than [minGapMs] after the previous probe to the same endpoint ([now] is the clock).
     * Each endpoint is summarized over the probes it really got (a stopped scan: fewer); one that
     * got probes and never answered comes back with loss 100. [sent] records every send (tests).
     * [onEach] gets (done, total, healthy so far).
     */
    suspend fun roundRobin(
        endpoints: List<String>,
        rounds: Int = ROUNDS,
        minGapMs: Long = ROUND_GAP_MS,
        workers: Int = SCAN_WORKERS,
        pacer: Pacer? = null,
        now: () -> Long = { System.currentTimeMillis() },
        stop: () -> Boolean = { false },
        onEach: (Int, Int, Int) -> Unit = { _, _, _ -> },
        sent: MutableList<Sent>? = null,
        context: CoroutineContext = Dispatchers.IO,
        sample: suspend (String) -> Int?,
    ): List<WgScan.Hit> = withContext(context) {
        val eps = endpoints.distinct()
        val got = HashMap<String, MutableList<Int>>()
        val asked = HashMap<String, Int>()
        val last = HashMap<String, Long>()
        val lock = Mutex()
        val gate = Semaphore(workers.coerceIn(1, MAX_WORKERS))
        val done = AtomicInteger()
        val total = eps.size * rounds
        fun healthyNow(): Int = got.count { (ep, r) -> r.isNotEmpty() && lossOf(asked[ep] ?: 0, r.size) <= EndpointStore.MAX_LOSS }
        for (round in 0 until rounds) {
            if (stop()) break
            coroutineScope {
                for (ep in eps) {
                    if (stop()) break
                    gate.acquire()
                    launch {
                        try {
                            val prev = lock.withLock { last[ep] }
                            if (prev != null) {
                                val wait = prev + minGapMs - now()
                                if (wait > 0) delay(wait)
                            }
                            pacer?.acquire()
                            lock.withLock {
                                val t = now()
                                last[ep] = t
                                asked[ep] = (asked[ep] ?: 0) + 1
                                sent?.add(Sent(ep, round, t))
                            }
                            val ms = runCatching { sample(ep) }.getOrNull()
                            pacer?.report(ms != null)
                            val healthy = lock.withLock {
                                if (ms != null) got.getOrPut(ep) { ArrayList() } += ms
                                healthyNow()
                            }
                            onEach(done.incrementAndGet(), total, healthy)
                        } finally {
                            gate.release()
                        }
                    }
                }
            }
        }
        rank(eps.mapNotNull { ep ->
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
