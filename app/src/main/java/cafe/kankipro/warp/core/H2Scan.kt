package cafe.kankipro.warp.core

import java.net.InetSocketAddress
import java.net.Socket
import java.security.cert.CertificateException
import javax.net.ssl.SSLHandshakeException
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory

/**
 * The white-list hunt for MASQUE over HTTP/2: which Cloudflare MASQUE addresses still complete a
 * TLS handshake on TCP from this network (on a cut-off network a few ranges stay open). Only
 * reachability: nothing is sent after the handshake. The MASQUE gateways use their own certificate,
 * which the phone does not trust, so a handshake that ends at the certificate check counts as an
 * answer (the server spoke TLS back); a timeout or a reset does not.
 */
object H2Scan {
    private const val SNI = "consumer-masque.cloudflareclient.com"

    /** TCP connect + TLS handshake time in ms, or null when the address does not answer. */
    fun handshake(host: String, port: Int, timeoutMs: Int): Int? {
        val start = System.nanoTime()
        return try {
            Socket().use { raw ->
                raw.connect(InetSocketAddress(host, port), timeoutMs)
                raw.soTimeout = timeoutMs
                val ssl = (SSLSocketFactory.getDefault() as SSLSocketFactory).createSocket(raw, SNI, port, true) as SSLSocket
                ssl.use { s ->
                    try {
                        s.startHandshake()
                    } catch (e: SSLHandshakeException) {
                        if (!isCertProblem(e)) return null
                    }
                }
                ((System.nanoTime() - start) / 1_000_000).toInt()
            }
        } catch (_: Exception) {
            null
        }
    }

    private fun isCertProblem(e: Throwable): Boolean {
        var c: Throwable? = e
        while (c != null) {
            if (c is CertificateException) return true
            if (c.message?.contains("certificate", ignoreCase = true) == true ||
                c.message?.contains("trust anchor", ignoreCase = true) == true) return true
            c = c.cause
        }
        return false
    }
}
