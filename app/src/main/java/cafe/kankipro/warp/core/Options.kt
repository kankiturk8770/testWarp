package cafe.kankipro.warp.core

import org.json.JSONObject

/** How our core reaches Cloudflare. */
enum class Transport(val title: String, val short: String) {
    // WireGuard with AmneziaWG 1.5 style disguise: signature packets (I1–I4) that look like other
    // protocols and junk packets around the handshake. Cloudflare's plain WireGuard server drops
    // them unread, so they need no server of ours.
    AMNEZIA("AmneziaWG", "AWG"),
    WIREGUARD("WireGuard", "WG"),
    MASQUE_H3("MASQUE · HTTP/3", "M-H3"),
    MASQUE_H2("MASQUE · HTTP/2", "M-H2"),
    GOOL("Gool", "Gool"),
    MIM("Masque-in-Masque", "MiM");

    companion object {
        fun of(name: String?) = entries.firstOrNull { it.name == name }
    }
}

/** How the TLS ClientHello is cut (frag_size / frag_delay, both «n» or «a-b»). */
enum class Frag(val title: String, val size: String, val delay: String) {
    STANDARD("استاندارد", "8-16", "2-10"),
    TINY("ریز", "1-5", "5-15"),
    IRAN("ایران", "40", "10"),
    LARGE("درشت", "50-100", "1-5"),
}

/** The core's junk-packet profile («noize»); AUTO leaves the core's own default per transport. */
enum class Noize(val title: String, val value: String?) {
    AUTO("خودکار", null), OFF("خاموش", "off"), LIGHT("سبک", "light"), BALANCED("متعادل", "balanced"),
    FIREWALL("فایروال", "firewall"), AGGRESSIVE("تهاجمی", "aggressive"), GFW("قوی", "gfw"),
    /** our core: every level on every gateway, strongest first; the one that passes is remembered */
    LADDER("همه، قوی به ضعیف", "auto"),
}

/** How the ClientHello is cut: into TCP segments, into TLS records, or both. */
enum class FragMode(val title: String, val value: String) {
    TCP("تکه‌ی TCP", "tcp"), TLS("رکورد TLS", "tls"), BOTH("هر دو", "both"),
}

/** What our TLS handshake looks like on the wire (JA3/JA4). */
enum class TlsPrint(val title: String, val value: String) {
    CHROME("Chrome", "chrome"), FIREFOX("Firefox", "firefox"), SAFARI("Safari", "safari"), RANDOM("تصادفی", "random"), GO("ساده (Go)", "go"),
}

/**
 * The name the MASQUE handshakes show in their ClientHello («sni»). «خودکار»: www.cloudflare.com first, and
 * every fourth try another of Cloudflare's own names; the one that passes is remembered (our core, flow.go).
 */
enum class Sni(val title: String, val value: String?) {
    CLOUDFLARE("خودکار", null),
    WWW("www.cloudflare.com", "www.cloudflare.com"),
    CDNJS("cdnjs.cloudflare.com", "cdnjs.cloudflare.com"),
    IMAGES("imagedelivery.net", "imagedelivery.net"),
    INSIGHTS("static.cloudflareinsights.com", "static.cloudflareinsights.com"),
    WARP("مثل اپ WARP", "consumer-masque.cloudflareclient.com"),
    PROXY("پروکسی WARP", "consumer-masque-proxy.cloudflareclient.com"),
}

/**
 * What opens the UDP flow of HTTP/3: a STUN question, as a voice or video call does (some networks cut a
 * UDP flow they do not know after some 15 packets), or nothing. «خودکار»: STUN, and now and then without it.
 */
enum class Opener(val title: String, val value: String) { AUTO("خودکار", "auto"), STUN("STUN", "stun"), OFF("خاموش", "off") }

/** How many Amnezia junk packets go before each handshake (a scan's probe too), and their size. */
enum class Junk(val title: String, val jc: Int, val jmin: Int, val jmax: Int) {
    LIGHT("سبک", 2, 20, 40), NORMAL("معمول", 4, 40, 70), HEAVY("سنگین", 8, 64, 128),
}

enum class IpFamily(val title: String, val value: String) {
    V4("IPv4", "v4"), V6("IPv6", "v6"), BOTH("هر دو", "both");
}

data class Options(
    val transport: Transport = Transport.AMNEZIA,
    val ip: IpFamily = IpFamily.V4,
    val fragment: Boolean = true,
    val autoFallback: Boolean = true,
    /**
     * The one MTU setting, for every protocol: 0 = «خودکار هوشمند» ([mtuFor]), or by
     * hand one of [MTU_CHOICES]. Never under 1280: Android refuses an IPv6 address on a smaller TUN.
     */
    val mtu: Int = 0,
    /**
     * «Z-Core»: AWG, WG and M-H3 go through the Zero Trust team's account and its own pools
     * (162.159.193.0/24, 162.159.197.0/24). Only when a team is joined; M-H2, Gool and MiM have no Z route.
     */
    val z: Boolean = false,
    /**
     * «حالت ایران»: the setup the core's Android client (RIX) ships for Iran: MASQUE over HTTP/2 on TCP 443
     * first (looks like an ordinary HTTPS site, untouched by UDP blocking), the handshake cut into
     * 40-byte pieces 10 ms apart, a full gateway scan, then Amnezia and Gool if it does not answer.
     */
    val iran: Boolean = false,
    /** The chosen DnsProfile (DnsStore). */
    val dnsId: String = DnsStore.DEFAULT_ID,
    /** «خروج DNS از تونل»: only the chosen DNS's subnets leave outside the tunnel (DnsRouting.plan). */
    val dnsBypass: Boolean = false,
    // ---- against heavy filtering (normal user, the core)
    val frag: Frag = Frag.STANDARD,
    val noize: Noize = Noize.AUTO,
    val sni: Sni = Sni.CLOUDFLARE,
    /** Encrypted Client Hello: the server name goes hidden (--ech auto). */
    val ech: Boolean = false,
    /** The QUIC v2 opener for HTTP/3: off by default (it cost 3–4 s per HTTP/3 hop, 8 s on Masque 2X, and passed nowhere). */
    val quicV2: Boolean = false,
    /** AmneziaWG junk before each handshake. */
    val junk: Junk = Junk.NORMAL,
    // ---- our core
    val fragMode: FragMode = FragMode.TCP,
    val tlsPrint: TlsPrint = TlsPrint.CHROME,
    /** the phone's DNS answered by DoH (Cloudflare) through the tunnel: no DNS in the clear anywhere */
    val doh: Boolean = false,
    /** where the traffic may leave Cloudflare: countries (DE) or data centres (FRA), comma separated; empty = anywhere */
    val exitAllow: String = "",
    /** an upstream proxy for the core itself (socks5://… or http://…), for networks that need one */
    val proxy: String = "",
    /** the API's handshake cut and hidden (ECH) like the tunnel's */
    val apiShield: Boolean = false,
    /** what opens HTTP/3's UDP flow */
    val opener: Opener = Opener.AUTO,
    // ---- «کشور دلخواه»
    /** the config (ExitStore) the first handshake goes through; empty = none */
    val exitId: String = "",
    val exitMode: ExitMode = ExitMode.HANDSHAKE,
    /** Gool's exit country by a public NAT64 gateway */
    val nat64: Nat64 = Nat64.OFF,
    // ---- «مسیر سایت‌ها» (Routes): ready lists and the user's own rules for the own line, and what goes nowhere
    val routeSets: Set<RouteSet> = emptySet(),
    val routeDirect: String = "",
    val routeBlock: String = "",
) {
    /** This connection starts through the user's config of a country: every protocol can (0.22.0). */
    val exitOn: Boolean get() = exitId.isNotBlank()

    /**
     * The MTU our core's tunnel uses for [t]: the user's own when set, else 1280. Inside two layers
     * (Gool, Masque 2X) the inner tunnel is always 1180, so its packets fit whole in the outer
     * MASQUE hop (1280) and nothing is cut or dropped on the way.
     */
    fun mtuFor(t: Transport): Int = when {
        t in DOUBLE_LAYER -> INNER_MTU
        mtu in MTU_CHOICES && mtu != 0 -> mtu
        else -> TUN_MIN
    }

    /**
     * The phone's TUN (VpnService.Builder.setMtu) for [t]: never under [TUN_MIN]. The kernel refuses
     * an IPv6 address on a smaller interface («Cannot set address», Gool and Masque 2X at 1180 did this).
     */
    fun tunMtu(t: Transport): Int = maxOf(TUN_MIN, if (t in DOUBLE_LAYER) TUN_MIN else mtuFor(t))

    /** Whether this connection goes through the Zero Trust route: Z-Core on and a transport that has one. */
    val zRoute: Boolean get() = z && transport in Z_TRANSPORTS

    fun toJson(): String = JSONObject()
        .put("transport", transport.name)
        .put("ip", ip.name)
        .put("fragment", fragment)
        .put("autoFallback", autoFallback)
        .put("z", z)
        .put("iran", iran)
        .put("dnsId", dnsId)
        .put("dnsBypass", dnsBypass)
        .put("mtu", mtu)
        .put("frag", frag.name).put("noize", noize.name).put("sni", sni.name).put("ech", ech).put("quicV2", quicV2)
        .put("junk", junk.name).put("v", VERSION)
        .put("fragMode", fragMode.name).put("tlsPrint", tlsPrint.name).put("doh", doh).put("exitAllow", exitAllow)
        .put("proxy", proxy).put("apiShield", apiShield)
        .put("opener", opener.name).put("exitId", exitId).put("exitMode", exitMode.name).put("nat64", nat64.name)
        .put("routeSets", org.json.JSONArray(routeSets.map { it.name })).put("routeDirect", routeDirect).put("routeBlock", routeBlock)
        .toString()

    companion object {
        fun fromJson(raw: String?): Options {
            if (raw.isNullOrBlank()) return Options()
            return try {
                val j = JSONObject(raw)
                // before 0.19.0 the gamer mode had its own engine and Z switch: a gamer's choice carries over
                val wasGamer = j.optBoolean("gamer", false)
                val transport = (if (wasGamer) Transport.of(j.optString("gameTransport")) else null)
                    ?: Transport.of(j.optString("transport")) ?: Transport.AMNEZIA
                Options(
                    transport = transport,
                    ip = IpFamily.entries.firstOrNull { it.name == j.optString("ip") } ?: IpFamily.V4,
                    fragment = j.optBoolean("fragment", true),
                    autoFallback = j.optBoolean("autoFallback", true),
                    z = if (j.has("z")) j.optBoolean("z") else wasGamer && j.optBoolean("gameZ", false),
                    iran = j.optBoolean("iran", false),
                    // before profiles, «dns» was CLOUDFLARE or ADGUARD
                    dnsId = j.optString("dnsId").ifBlank { j.optString("dns").lowercase() }.ifBlank { DnsStore.DEFAULT_ID },
                    dnsBypass = j.optBoolean("dnsBypass", false),
                    mtu = j.optInt("mtu", 0).takeIf { it in MTU_CHOICES } ?: 0,
                    frag = Frag.entries.firstOrNull { it.name == j.optString("frag") } ?: Frag.STANDARD,
                    noize = Noize.entries.firstOrNull { it.name == j.optString("noize") } ?: Noize.AUTO,
                    sni = Sni.entries.firstOrNull { it.name == j.optString("sni") } ?: Sni.CLOUDFLARE,
                    ech = j.optBoolean("ech", false),
                    // before 0.17.0 the default was on and saved with every setting: off again once
                    quicV2 = if (j.optInt("v", 0) < 17) false else j.optBoolean("quicV2", false),
                    junk = Junk.entries.firstOrNull { it.name == j.optString("junk").ifBlank { j.optString("gameJunk") } } ?: Junk.NORMAL,
                    fragMode = FragMode.entries.firstOrNull { it.name == j.optString("fragMode") } ?: FragMode.TCP,
                    tlsPrint = TlsPrint.entries.firstOrNull { it.name == j.optString("tlsPrint") } ?: TlsPrint.CHROME,
                    doh = j.optBoolean("doh", false),
                    exitAllow = j.optString("exitAllow", ""),
                    proxy = j.optString("proxy", ""),
                    apiShield = j.optBoolean("apiShield", false),
                    opener = Opener.entries.firstOrNull { it.name == j.optString("opener") } ?: Opener.AUTO,
                    exitId = j.optString("exitId", ""),
                    exitMode = ExitMode.of(j.optString("exitMode")),
                    nat64 = Nat64.entries.firstOrNull { it.name == j.optString("nat64") } ?: Nat64.OFF,
                    routeSets = j.optJSONArray("routeSets")?.let { a -> (0 until a.length()).mapNotNull { i -> RouteSet.entries.firstOrNull { it.name == a.optString(i) } }.toSet() }.orEmpty(),
                    routeDirect = j.optString("routeDirect", ""),
                    routeBlock = j.optString("routeBlock", ""),
                )
            } catch (_: Exception) {
                Options()
            }
        }

        /** Choices offered for the one MTU; 0 = «خودکار هوشمند». */
        val MTU_CHOICES = listOf(0, 1280, 1360, 1420)
        const val TUN_MIN = 1280
        const val INNER_MTU = 1180
        /** The settings' format: 17 = 0.17.0 (QUIC v2 off by default, one MTU); 19 = 0.19.0 (one mode, Z-Core). */
        const val VERSION = 19

        /** Tunnels inside a tunnel: each layer costs header room. */
        val DOUBLE_LAYER = setOf(Transport.GOOL, Transport.MIM)

        /** The five keys of the connect screen; Gool and MiM sit in its ⋮ menu. */
        val MAIN = listOf(Transport.AMNEZIA, Transport.WIREGUARD, Transport.MASQUE_H3, Transport.MASQUE_H2)
        val ADVANCED = listOf(Transport.GOOL, Transport.MIM)
        /** What has a Zero Trust route: WireGuard (162.159.193.0/24) and MASQUE over QUIC and over TLS (162.159.197.0/24). */
        val Z_TRANSPORTS = setOf(Transport.AMNEZIA, Transport.WIREGUARD, Transport.MASQUE_H3, Transport.MASQUE_H2)

        /** Order tried after the user's choice: what survives a hostile network first. */
        val RANKING = listOf(
            Transport.AMNEZIA, Transport.MASQUE_H2, Transport.WIREGUARD, Transport.GOOL, Transport.MASQUE_H3, Transport.MIM
        )

        /** Iran mode's fixed order: what survives DPI and UDP blocking first. */
        val IRAN = listOf(Transport.MASQUE_H2, Transport.AMNEZIA, Transport.GOOL)

        /**
         * The transports one connection tries, at most [limit]: the user's choice as it is, then the one
         * that worked last time, then [RANKING]; the fallbacks always fragment the handshake. Iran mode
         * has its own order. The Zero Trust route is never left for the personal account: Z-Core is one try.
         * With a country see [throughCountry].
         */
        fun chain(options: Options, remembered: Transport?, limit: Int = 3, stays: Boolean = false, teamMasque: Boolean = true): List<Options> {
            if (options.exitOn) return throughCountry(options.copy(fragment = options.fragment || options.iran), stays, teamMasque)
            if (options.zRoute) return listOf(options)
            if (options.iran) return IRAN.map { options.copy(transport = it, fragment = true, z = false) }
            if (!options.autoFallback) return listOf(options)
            val out = mutableListOf(options)
            for (t in listOfNotNull(remembered) + RANKING) {
                if (out.size >= limit) break
                if (out.any { it.transport == t }) continue
                out += options.copy(transport = t, fragment = true, z = false)
            }
            return out
        }

        /**
         * With a country: the protocol chosen, by itself, and always that country. The config is for the first
         * connection only, and what cannot leave it afterwards gives its place to M-H3, which can (the screen
         * says so): M-H2 always (it is one TCP connection), AWG and WG when it turns out so, or at once when it
         * did a while ago ([stays], ExitMemory). Not where the config may carry everything, and not on Z-Core without
         * the team's MASQUE device ([teamMasque]).
         */
        private fun throughCountry(o: Options, stays: Boolean, teamMasque: Boolean): List<Options> {
            val h3 = o.copy(transport = Transport.MASQUE_H3)
            return when {
                o.exitMode == ExitMode.ALL || (o.zRoute && !teamMasque) -> listOf(o)
                o.transport == Transport.MASQUE_H2 && o.exitMode == ExitMode.HANDSHAKE -> listOf(h3)
                o.transport == Transport.AMNEZIA || o.transport == Transport.WIREGUARD -> if (stays) listOf(h3, o) else listOf(o, h3)
                else -> listOf(o)
            }
        }
    }
}
