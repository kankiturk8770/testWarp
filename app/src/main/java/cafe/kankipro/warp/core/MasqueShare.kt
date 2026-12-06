package cafe.kankipro.warp.core

import android.content.Context
import org.json.JSONObject
import java.io.File

/**
 * «کپی کانفیگ» of a MASQUE server (0.18.5), two ways:
 *  1. [v2rayJson]: a full Xray / v2rayNG / Happ config of the account's real MASQUE key
 *     (private_key: the device's P-256 key, SEC1 DER in base64; peer_public: the gateway's key, the
 *     body of its PEM), its addresses, the server's address and port, ALPN h2 or h3, SNI
 *     cloudflare.dev and the app's DNS;
 *  2. [friendText]: no key at all, only «ip:port» tagged with H2/H3 and the route, for a friend's
 *     KankiWarp: pasted into «ورود آی‌پی» it goes into the right list and is used with the
 *     receiver's own account ([parseFriend], [categoryFor]).
 */
object MasqueShare {
    const val SNI = "cloudflare.dev"
    /** The name a Zero Trust team's MASQUE gateway answers to (its certificate is the team's). */
    const val ZT_SNI = "zt-masque.cloudflareclient.com"
    private val CLOUDFLARE_DNS = setOf("1.1.1.1", "1.0.0.1", "2606:4700:4700::1111", "2606:4700:4700::1001")
    val DEFAULT_DNS = listOf("1.1.1.1", "8.8.8.8")

    /** The parts of a MASQUE account a config needs. */
    data class Keys(val privateKey: String, val publicKey: String, val v4: String, val v6: String)

    /** [Keys] of an account file's JSON (masque.json, or the team's MASQUE file), or null when it is not a MASQUE one. */
    fun keysOf(json: String): Keys? = runCatching {
        val j = JSONObject(json)
        val priv = j.optString("private_key").trim()
        val pub = pemBody(j.optString("peer_public"))
        val v4 = j.optString("v4").trim()
        if (priv.isEmpty() || pub.isEmpty() || v4.isEmpty()) null
        else Keys(priv, pub, v4, j.optString("v6").trim())
    }.getOrNull()

    fun keys(f: File): Keys? = f.takeIf { it.isFile }?.let { keysOf(it.readText()) }

    /** The account a server of [c] is used with: the personal MASQUE one, or route Z's team certificate. */
    fun accountFile(ctx: Context, c: Category): File? = when {
        c.proto == Proto.WG -> null
        c.route == Route.ZERO_TRUST -> ZeroTrust.masqueFile(ctx)
        else -> File(Kanki.dir(ctx), Kanki.MASQUE).takeIf { it.isFile }
    }

    /** The base64 inside a PEM block (its header, footer and line breaks dropped); a bare base64 key as it is. */
    fun pemBody(pem: String): String =
        pem.lineSequence().map { it.trim() }.filter { it.isNotEmpty() && !it.startsWith("-----") }.joinToString("")

    fun alpn(proto: Proto): String = if (proto == Proto.H3) "h3" else "h2"

    private fun tag(proto: Proto, z: Boolean) = (if (z) "Z·" else "") + proto.key.uppercase()

    /** «KankiWarp | H2 | 162.159.198.238:4443», «KankiWarp | Z·H3 | 162.159.197.3:443». */
    fun remarks(proto: Proto, endpoint: String, z: Boolean): String = "KankiWarp | ${tag(proto, z)} | $endpoint"

    private fun l(vararg v: Any?): List<Any?> = v.toList()
    private fun m(vararg p: Pair<String, Any?>): Map<String, Any?> = linkedMapOf(*p)

    private val DOH = l("1.1.1.1", "1.0.0.1", "2606:4700:4700::1111", "2606:4700:4700::1001")
    private val GOOGLE = l("8.8.8.8", "8.8.4.4", "2001:4860:4860::8888", "2001:4860:4860::8844")
    private val UMBRELLA = l("208.67.220.220", "208.67.222.222", "2620:119:35::35", "2620:119:53::53")

    /**
     * The whole v2rayNG / Xray config for [endpoint] («ip:port») of [proto] (H2 or H3) with [keys];
     * [dns] the app's DNS (empty: [DEFAULT_DNS]): a DNS that is not Cloudflare's (Shecan, Electro, the
     * user's own) answers every question itself, it is not passed over for Cloudflare's DoH. The layout of the MASQUE configs v2rayNG, PattNG
     * and Happ read: a mixed inbound on 10808, the masque outbound, Iranian sites and private
     * addresses direct, QUIC on 443 blocked so apps fall back to TCP inside the tunnel.
     */
    fun v2rayJson(keys: Keys, endpoint: String, proto: Proto, dns: List<String>, z: Boolean = false): String {
        require(proto != Proto.WG) { "a MASQUE config is for H2 or H3" }
        val host = endpoint.substringBeforeLast(':').removePrefix("[").removeSuffix("]")
        val port = endpoint.substringAfterLast(':').toInt()
        val remote = dns.filter { it.isNotBlank() }.ifEmpty { DEFAULT_DNS }
        val ownDns = remote.any { it !in CLOUDFLARE_DNS && it !in DEFAULT_DNS }
        val servers = if (ownDns) remote else l("https://cloudflare-dns.com/dns-query", "https://dns.google/dns-query", "8.8.8.8")
        val address = listOfNotNull(keys.v4.takeIf { it.isNotBlank() }?.let { if ('/' in it) it else "$it/32" },
            keys.v6.takeIf { it.isNotBlank() }?.let { if ('/' in it) it else "$it/128" })
        val root = m(
            "_v2rayNG | PattNG | Happ" to l("KankiWarp", "MASQUE ${tag(proto, z)} · $endpoint"),
            "log" to m("loglevel" to "warning"),
            "dns" to m(
                "hosts" to m(
                    "one.one.one.one" to DOH,
                    "1dot1dot1dot1.cloudflare-dns.com" to DOH,
                    "dns.google" to GOOGLE,
                    "cloudflare-dns.com" to l("104.16.249.249", "104.16.248.249", "2606:4700::6810:f8f9", "2606:4700::6810:f9f9"),
                    "dns.cloudflare.com" to l("162.159.61.8", "172.64.41.8", "2a06:98c1:52::8", "2803:f800:53::8"),
                    "dns.quad9.net" to l("9.9.9.9", "149.112.112.112", "2620:fe::fe", "2620:fe::9"),
                    "dns.yandex.net" to l("77.88.8.8", "77.88.8.1", "2a02:6b8::feed:0ff", "2a02:6b8:0:1::feed:0ff"),
                    "dns.sb" to l("45.11.45.11", "185.222.222.222", "2a09::", "2a11::"),
                    "dns.umbrella.com" to UMBRELLA,
                    "dns.sse.cisco.com" to UMBRELLA,
                    "engage.cloudflareclient.com" to l("162.159.192.1", "2606:4700:d0::a29f:c001"),
                ),
                "servers" to l(
                    m("address" to "localhost", "domains" to l("geosite:category-ir", "domain:ir"), "skipFallback" to true, "tag" to "direct-dns"),
                    *servers.toTypedArray(),
                ),
                "tag" to "dns-module",
            ),
            "inbounds" to l(m(
                "tag" to "socks", "port" to 10808, "listen" to "0.0.0.0", "protocol" to "mixed",
                "sniffing" to m("enabled" to false, "destOverride" to l("http", "tls"), "routeOnly" to false),
                "settings" to m("auth" to "noauth", "udp" to true, "allowTransparent" to false),
            )),
            "outbounds" to l(
                m(
                    "protocol" to "masque",
                    "settings" to m("address" to host, "port" to port, "remoteDNS" to remote),
                    "streamSettings" to m(
                        "method" to "masque",
                        "masqueSettings" to m("warp" to m("privateKey" to keys.privateKey, "publicKey" to keys.publicKey, "address" to address)),
                        "security" to "tls",
                        "tlsSettings" to m("serverName" to if (z) ZT_SNI else SNI, "alpn" to l(alpn(proto))),
                    ),
                    "tag" to "proxy",
                ),
                m("tag" to "direct", "protocol" to "freedom"),
                m("tag" to "block", "protocol" to "blackhole"),
            ),
            "routing" to m(
                "domainStrategy" to "AsIs",
                "rules" to l(
                    m("type" to "field", "outboundTag" to "proxy", "domain" to l("domain:googleapis.cn", "domain:gstatic.com")),
                    m("type" to "field", "port" to "443", "network" to "udp", "outboundTag" to "block"),
                    m("type" to "field", "outboundTag" to "direct", "ip" to l("geoip:private")),
                    m("type" to "field", "outboundTag" to "direct", "domain" to l("geosite:private")),
                    m("type" to "field", "outboundTag" to "direct", "domain" to l("domain:ir", "geosite:category-ir")),
                    m("type" to "field", "outboundTag" to "direct", "ip" to l("geoip:ir")),
                    m("type" to "field", "inboundTag" to l("direct-dns"), "outboundTag" to "direct"),
                    m("type" to "field", "inboundTag" to l("dns-module"), "outboundTag" to "proxy"),
                ),
            ),
            "metrics" to m("listen" to "127.0.0.1:10812"),
            "policy" to m("system" to m("statsOutboundUplink" to true, "statsOutboundDownlink" to true)),
            "stats" to m(),
            "remarks" to remarks(proto, endpoint, z),
        )
        return Json.pretty(root)
    }

    // ------------------------------------------------------------ for a friend's KankiWarp (no key)

    /** What a friend's share carries: the server, H2 or H3, and whether it is route Z's. */
    data class Shared(val endpoint: String, val proto: Proto, val z: Boolean)

    private val TAG = Regex("""(\d{1,3}(?:\.\d{1,3}){3}:\d{1,5})\s+#kanki-(h2|h3)-(normal|z)\b""")

    /**
     * The text to send a friend: no key of the sender, only «ip:port» with its tag. The lines with
     * «# » are comments every KankiWarp import drops; the tag after the address tells it the list.
     */
    fun friendText(endpoint: String, proto: Proto, z: Boolean): String {
        require(proto != Proto.WG)
        val route = if (z) "z" else "normal"
        return buildString {
            append("# KankiWarp · MASQUE ").append(proto.key.uppercase()).append(" · ").append(if (z) "مسیر Z" else "عادی").append('\n')
            append("# بدون کلید: در KankiWarp «تست آی‌پی» ← «ورود آی‌پی» بچسبان؛ با اکانت خودت وصل می‌شود").append('\n')
            append(endpoint).append(" #kanki-").append(proto.key).append('-').append(route).append('\n')
        }
    }

    /** Every tagged server of a friend's share in [text] (IPv4 only, octets and port checked), each once. */
    fun parseFriend(text: String): List<Shared> = TAG.findAll(IpTest.asciiDigits(text)).mapNotNull { m ->
        val ep = m.groupValues[1]
        val ip = ep.substringBeforeLast(':')
        val port = ep.substringAfterLast(':').toIntOrNull() ?: return@mapNotNull null
        if (!IpCheck.isIpv4(ip) || port !in 1..65535) return@mapNotNull null
        Shared(ep, if (m.groupValues[2] == "h3") Proto.H3 else Proto.H2, m.groupValues[3] == "z")
    }.distinct().toList()

    /** The receiver's list for [s]: M-H2 or M-H3, on the Zero Trust route Z-Core's own. */
    fun categoryFor(s: Shared): Category = Category.of(if (s.z) Route.ZERO_TRUST else Route.PERSONAL, s.proto)
}

/** A small JSON writer: two-space indent, nothing escaped that JSON does not need («/» stays as it is). */
object Json {
    fun pretty(v: Any?): String = StringBuilder().also { write(it, v, 0) }.toString()

    private fun write(sb: StringBuilder, v: Any?, depth: Int) {
        when (v) {
            null -> sb.append("null")
            is String -> quote(sb, v)
            is Boolean, is Int, is Long -> sb.append(v.toString())
            is Number -> sb.append(v.toString())
            is Map<*, *> -> if (v.isEmpty()) sb.append("{}") else {
                sb.append("{\n")
                v.entries.forEachIndexed { i, (k, x) ->
                    indent(sb, depth + 1); quote(sb, k.toString()); sb.append(": "); write(sb, x, depth + 1)
                    sb.append(if (i < v.size - 1) ",\n" else "\n")
                }
                indent(sb, depth); sb.append('}')
            }
            is List<*> -> if (v.isEmpty()) sb.append("[]") else {
                sb.append("[\n")
                v.forEachIndexed { i, x ->
                    indent(sb, depth + 1); write(sb, x, depth + 1)
                    sb.append(if (i < v.size - 1) ",\n" else "\n")
                }
                indent(sb, depth); sb.append(']')
            }
            else -> quote(sb, v.toString())
        }
    }

    private fun indent(sb: StringBuilder, d: Int) { repeat(d) { sb.append("  ") } }

    private fun quote(sb: StringBuilder, s: String) {
        sb.append('"')
        for (c in s) when (c) {
            '"' -> sb.append("\\\"")
            '\\' -> sb.append("\\\\")
            '\n' -> sb.append("\\n")
            '\r' -> sb.append("\\r")
            '\t' -> sb.append("\\t")
            else -> if (c < ' ') sb.append("\\u%04x".format(c.code)) else sb.append(c)
        }
        sb.append('"')
    }
}
