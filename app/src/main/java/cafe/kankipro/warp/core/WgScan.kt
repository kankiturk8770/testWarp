package cafe.kankipro.warp.core

import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetSocketAddress
import java.net.SocketTimeoutException

/**
 * The scan's result type, and the one-off WireGuard handshake the log uses to see what Cloudflare
 * answers. The scanning itself is Scanner (two stages) over EndpointPools (each tunnel's own ranges).
 */
object WgScan {
    data class Hit(
        val endpoint: String,
        val pingMs: Int,
        val jitterMs: Int,
        val lossPct: Int,
        /** The Cloudflare data centre a short real connection came out of (FRA, IST, …); blank until checked. */
        val colo: String = "",
        /** The tunnel this endpoint was verified for. */
        val proto: Proto = Proto.WG,
        /** Verified with the Zero Trust team's account («مسیر Z»), not the personal one. */
        val zt: Boolean = false,
        /** The country Cloudflare's trace named (loc=), for a data centre missing from Colos. */
        val loc: String = "",
    ) {
        val country: String get() = Colos.country(colo).let { if ((it == "??" || it.isEmpty()) && loc.length == 2) loc.uppercase() else it }

        /** Kanki's gaming score: lower is better. */
        val score: Int get() = pingMs + jitterMs * 3 + lossPct * 20

        /** Good enough to game on: no loss, steady, under 120 ms. */
        val gameReady: Boolean get() = lossPct == 0 && pingMs < 120 && jitterMs <= 15
    }

    /**
     * One handshake to [endpoint] with [cfg]'s headers; says what came back: its size and first four
     * bytes in hex (byte 0 the type, 1..3 the "reserved" bytes Zero Trust uses for the device id), or
     * that nothing came. For the log, to see whether Cloudflare's answers carry the device id.
     */
    fun raw(cfg: String, endpoint: String, waitMs: Int = 2500): String = runCatching {
        val hello = WgHello.of(cfg) ?: return "no config"
        DatagramSocket().use { s ->
            s.soTimeout = waitMs
            val to = InetSocketAddress(endpoint.substringBeforeLast(':'), endpoint.substringAfterLast(':').toInt())
            val sent = hello.hello(WgHello.stamp())
            sent.junk.forEach { s.send(DatagramPacket(it, it.size, to)) }
            s.send(DatagramPacket(sent.packet, sent.packet.size, to))
            val out = "sent ${sent.packet.copyOf(4).joinToString("") { "%02x".format(it) }}"
            val buf = ByteArray(512)
            val pkt = DatagramPacket(buf, buf.size)
            try {
                s.receive(pkt)
            } catch (_: SocketTimeoutException) {
                return "$out, no answer"
            }
            val head = buf.copyOf(minOf(4, pkt.length)).joinToString("") { "%02x".format(it) }
            "$out, answer ${pkt.length} bytes, head $head, valid ${hello.answers(buf.copyOf(pkt.length), sent)}"
        }
    }.getOrElse { "error ${it.message}" }
}
