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
import java.security.KeyFactory
import java.security.KeyStore
import java.security.MessageDigest
import java.security.SecureRandom
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.security.spec.PKCS8EncodedKeySpec
import java.util.Base64
import java.util.concurrent.atomic.AtomicInteger
import javax.net.ssl.KeyManagerFactory
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLSocket
import javax.net.ssl.TrustManagerFactory
import javax.net.ssl.X509TrustManager
import kotlin.coroutines.coroutineContext
import kotlin.math.abs

/**
 * The two-stage scan, the same for every tunnel:
 *  1. a light first look at a balanced sample of the tunnel's own pool (EndpointPools.stratified):
 *     one probe each, [STAGE1_TIMEOUT_MS] to answer, at most [MAX_WORKERS] at a time;
 *  2. the ones that answered, again [SAMPLES] times each with the real handshake of the account, for
 *     round trip, jitter and loss; then ranked by [RANK].
 * The probes themselves are real packets of each protocol, below; nothing is assumed or made up.
 */
object Scanner {
    const val STAGE1_TIMEOUT_MS = 400
    const val MAX_WORKERS = 40
    const val SAMPLES = 5

    /** Packet loss 0 first, then the lowest round trip, then the lowest jitter; the endpoint breaks a tie. */
    val RANK: Comparator<WgScan.Hit> = compareBy<WgScan.Hit>({ it.lossPct != 0 }, { it.pingMs }, { it.jitterMs }, { it.endpoint })

    fun rank(hits: List<WgScan.Hit>): List<WgScan.Hit> = hits.sortedWith(RANK)

    /** How many endpoints the first stage looks at and how many go on to the second. */
    data class Budget(val wide: Int, val keep: Int)

    /** Quick: an even quota from each subnet and port; full: a wide spread of the same pool. */
    fun budget(fast: Boolean, route: Route, proto: Proto): Budget {
        val size = EndpointPools.size(route, proto)
        return if (fast) Budget(minOf(size, 600), 24) else Budget(minOf(size, 3000), 60)
    }

    /**
     * Runs [probe] on every endpoint with at most [workers] at once; the round trip of each one that
     * answered. [onEach] gets (done, answered) after each probe.
     */
    suspend fun stage1(
        endpoints: List<String>,
        workers: Int = MAX_WORKERS,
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
        workers: Int = 8,
        onEach: (Int) -> Unit = {},
        sample: suspend (String) -> Int?,
    ): List<WgScan.Hit> {
        val rtts = java.util.concurrent.ConcurrentHashMap<String, List<Int>>()
        stage1(endpoints, workers, { d, _ -> onEach(d) }) { ep ->
            val got = ArrayList<Int>()
            repeat(samples) {
                coroutineContext.ensureActive()
                runCatching { sample(ep) }.getOrNull()?.let { got += it }
                delay(40)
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
        return WgScan.Hit(ep, avg, jitter, loss)
    }

    // ------------------------------------------------------------ WireGuard

    private val wgSend = Mutex()
    @Volatile private var wgLast = 0L

    /** Time between two handshakes of one account: sent at once, the server keeps one and drops the rest as replays. */
    private const val WG_GAP_MS = 12L

    /**
     * One real WireGuard handshake of the account in [cfg] to [endpoint]: the round trip of an answer
     * that proves it came from the server holding the account's peer (WgHello.answers), or null.
     * Handshakes of every worker pass one lock, [WG_GAP_MS] apart, each with a later time stamp.
     */
    suspend fun wgHandshake(cfg: String, endpoint: String, timeoutMs: Int): Int? = withContext(Dispatchers.IO) {
        val hello = WgHello.of(cfg) ?: return@withContext null
        val to = address(endpoint) ?: return@withContext null
        DatagramSocket().use { s ->
            val (sent, t0) = wgSend.withLock {
                val wait = wgLast + WG_GAP_MS - System.currentTimeMillis()
                if (wait > 0) delay(wait)
                val sent = hello.hello(WgHello.stamp())
                sent.junk.forEach { s.send(DatagramPacket(it, it.size, to)) }
                val t0 = System.nanoTime()
                s.send(DatagramPacket(sent.packet, sent.packet.size, to))
                wgLast = System.currentTimeMillis()
                sent to t0
            }
            receive(s, t0, timeoutMs) { data -> hello.answers(data, sent) }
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
        p[0] = (0xC0 or (rnd.nextInt() and 0x0f)).toByte()
        // reserved version 0x1a2a3a4a: forces version negotiation
        p[1] = 0x1a; p[2] = 0x2a; p[3] = 0x3a; p[4] = 0x4a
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

    /** SHA-256 of the MASQUE edges' certificate keys (the core's consts.rs MASQUE_PINS). */
    val MASQUE_PINS = listOf(
        "eb591b36ab26ba617e98371918c10bcdeae3742db6e76543f94be524dce1d555",
        "2a38b69b256696c09a11fbf1474fe3902363633ab00dd9c297b2de649b72d72e",
        "3fbb1d7452d32b3881eb4b5d48421445b6b9d8f5225959f033532d502637b040",
    )
    const val MASQUE_SNI = "consumer-masque.cloudflareclient.com"

    /** The key and certificate of a MASQUE identity file (PEM, as the core writes them), or null. */
    data class ClientCert(val keyPem: String, val certPem: String)

    fun clientCert(toml: String): ClientCert? {
        val key = pem(toml, "PRIVATE KEY") ?: return null
        val cert = pem(toml, "CERTIFICATE") ?: return null
        return ClientCert(key, cert)
    }

    private fun pem(text: String, label: String): String? {
        val m = Regex("-----BEGIN $label-----([A-Za-z0-9+/=\\s\\\\n]+)-----END $label-----").find(text) ?: return null
        val body = m.groupValues[1].replace("\\n", "").filter { !it.isWhitespace() }
        return body.takeIf { it.isNotEmpty() }
    }

    /**
     * A TLS handshake to [endpoint] as the MASQUE client does it: the account's own certificate, and
     * the server's key checked against [MASQUE_PINS] (or a chain the phone trusts for the name).
     * The handshake time, or null when it did not complete or the server was not Cloudflare's.
     */
    suspend fun masqueTls(endpoint: String, cert: ClientCert, timeoutMs: Int): Int? = withContext(Dispatchers.IO) {
        val to = address(endpoint) ?: return@withContext null
        runCatching {
            val ctx = tlsContext(cert)
            Socket().use { raw ->
                val t0 = System.nanoTime()
                raw.connect(to, timeoutMs)
                raw.soTimeout = timeoutMs
                (ctx.socketFactory.createSocket(raw, MASQUE_SNI, to.port, true) as SSLSocket).use { s ->
                    s.startHandshake()
                    ms(t0)
                }
            }
        }.getOrNull()
    }

    private fun tlsContext(cert: ClientCert): SSLContext {
        val key = KeyFactory.getInstance("EC").generatePrivate(PKCS8EncodedKeySpec(Base64.getDecoder().decode(cert.keyPem)))
        val x509 = CertificateFactory.getInstance("X.509")
            .generateCertificate(Base64.getDecoder().decode(cert.certPem).inputStream()) as X509Certificate
        val ks = KeyStore.getInstance(KeyStore.getDefaultType()).apply {
            load(null, null)
            setKeyEntry("warp", key, CharArray(0), arrayOf(x509))
        }
        val kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm()).apply { init(ks, CharArray(0)) }
        val system = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm())
            .apply { init(null as KeyStore?) }.trustManagers.filterIsInstance<X509TrustManager>().first()
        val pinned = object : X509TrustManager {
            override fun checkClientTrusted(chain: Array<out X509Certificate>, authType: String) = system.checkClientTrusted(chain, authType)
            override fun checkServerTrusted(chain: Array<out X509Certificate>, authType: String) {
                if (chain.isNotEmpty() && spki(chain[0]) in MASQUE_PINS) return
                system.checkServerTrusted(chain, authType)
            }
            override fun getAcceptedIssuers(): Array<X509Certificate> = system.acceptedIssuers
        }
        return SSLContext.getInstance("TLS").apply { init(kmf.keyManagers, arrayOf(pinned), SecureRandom()) }
    }

    fun spki(c: X509Certificate): String =
        MessageDigest.getInstance("SHA-256").digest(c.publicKey.encoded).joinToString("") { "%02x".format(it) }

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
