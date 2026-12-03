package cafe.kankipro.warp.core

import org.json.JSONObject

/** How the core reaches Cloudflare. [flags] are the core's own command-line switches. */
enum class Transport(val title: String, val hint: String, val flags: List<String>) {
    // WireGuard with AmneziaWG 1.5 style disguise: signature packets (I1-I5) that look like other
    // protocols and junk packets around the handshake. Cloudflare's plain WireGuard server drops
    // them unread, so they need no server of ours.
    // Strongest profile first; if it does not pass on a gateway, the core tries balanced, light and off
    // there before giving up on that gateway.
    AMNEZIA("Amnezia", "WireGuard با بسته‌های پوششی شدید، مثل AmneziaVPN", listOf("--wg", "--noize", "aggressive")),
    WIREGUARD("WireGuard", "WireGuard با پوشش متعادل؛ اگر نشد سبک‌تر و شدیدتر", listOf("--wg")),
    MASQUE_H2("MASQUE · HTTP/2", "روی TCP 443، مثل یک سایت معمولی؛ وقتی UDP بسته است", listOf("--masque", "--h2")),
    MASQUE_H3("MASQUE · HTTP/3", "روی QUIC (UDP)؛ کم‌پینگ‌ترین اگر باز باشد", listOf("--masque", "--h3")),
    GOOL("Gool", "WireGuard داخل MASQUE؛ دو لایه", listOf("--gool")),
    MIM("MASQUE در MASQUE", "دو تونل تو در تو؛ سخت‌ترین برای فیلتر، کندتر", listOf("--mim")),
    // Psiphon alone, without WARP: for when every Cloudflare address is blocked. Its own network and
    // obfuscation (built for Iran); slower, not for games. The core runs the psiphon-tunnel-core
    // program the app carries (libpsiphon.so), see Engine.startCore.
    PSIPHON("Psiphon", "شبکه‌ی خود Psiphon، بدون کلادفلر؛ برای وقتی همه‌چیز بسته است", listOf("--psiphon-only"));

    companion object {
        fun of(name: String?) = entries.firstOrNull { it.name == name }
    }
}

/** How hard the core looks for a Cloudflare gateway that answers. */
enum class Scan(val title: String, val value: String) {
    TURBO("سریع", "turbo"),
    BALANCED("متعادل", "balanced"),
    THOROUGH("کامل", "thorough"),
    IRONCLAD("با تونل واقعی", "ironclad");
}

enum class IpFamily(val title: String, val value: String) {
    V4("IPv4", "v4"), V6("IPv6", "v6"), BOTH("هر دو", "both");
}

data class Options(
    val transport: Transport = Transport.AMNEZIA,
    val scan: Scan = Scan.TURBO,
    val ip: IpFamily = IpFamily.V4,
    val fragment: Boolean = true,
    val autoFallback: Boolean = true,
    /** The TUN's MTU; 0 = automatic ([mtuFor]): 1280 for one layer, 1180 for two (Gool, MASQUE in MASQUE). */
    val mtu: Int = 0,
    val port: Int = 1819,
    /** Normal mode: a gateway the white-list scan found for a transport, used instead of the core's own scan. */
    val pins: Map<Transport, String> = emptyMap(),
    /** The handshake time the scan measured for each pin, for its badge. */
    val pinPing: Map<Transport, Int> = emptyMap(),
    /** «کاربر گیمر»: Amnezia/WireGuard straight on the TUN (GameEngine) instead of the core. */
    val gamer: Boolean = false,
    /**
     * «حالت ایران»: the setup the core's Android client (RIX) ships for Iran: MASQUE over HTTP/2 on TCP 443
     * first (looks like an ordinary HTTPS site, untouched by UDP blocking), the handshake cut into
     * 40-byte pieces 10 ms apart, a full gateway scan, then Amnezia and Gool if it does not answer.
     */
    val iran: Boolean = false,
    /** The chosen DnsProfile (DnsStore). */
    val dnsId: String = DnsStore.DEFAULT_ID,
    /** Psiphon's exit country (two letters), "" = Psiphon picks. */
    val psiphonRegion: String = "",
    val gameTransport: Transport = Transport.AMNEZIA,
    /** A Zero Trust team the core connects with (--team; its saved enrolment), "" = the personal account. */
    val team: String = "",
) {
    /** The MTU for [t]: the user's own when set, else 1280 for one tunnel layer and 1180 for two. */
    fun mtuFor(t: Transport): Int = if (mtu in MTU_MIN..MTU_MAX) mtu else if (t in DOUBLE_LAYER) 1180 else 1280

    /**
     * The core's arguments: one SOCKS5 listener on the loopback, identity kept in [configPath], its
     * resolver asking [dns] (the chosen DnsProfile) through the tunnel.
     */
    fun toArgs(configPath: String, dns: List<String> = emptyList()): List<String> = buildList {
        add("--bind"); add("127.0.0.1:$port")
        add("--config"); add(configPath)
        add("--log-level"); add("info")
        addAll(transport.flags)
        add("--scan"); add(if (iran) Scan.THOROUGH.value else scan.value)
        add("--ip"); add(ip.value)
        if (fragment || iran) add("--fragment")
        if (iran) { add("--fragment-size"); add("40"); add("--fragment-delay"); add("10") }
        // Reuse the gateway that worked last time without rescanning, when it still answers; with a
        // pinned gateway nothing else is tried: the core goes to that one only and never scans.
        add(if (pins[transport] != null && pinnable) "--no-quick-reconnect" else "--quick-reconnect")
        if (dns.isNotEmpty()) { add("--dns"); add(dns.joinToString(",")) }
        if (team.isNotBlank() && transport != Transport.PSIPHON) { add("--team"); add(team) }
        if (transport == Transport.PSIPHON && psiphonRegion.isNotBlank()) { add("--psiphon-region"); add(psiphonRegion) }
        pins[transport]?.let { pin ->
            when (transport) {
                Transport.AMNEZIA, Transport.WIREGUARD -> { add("--wg-peer"); add(pin) }
                Transport.MASQUE_H2, Transport.MASQUE_H3 -> { add("--peer"); add(pin) }
                else -> Unit
            }
        }
    }

    /** Transports that take a pinned gateway. */
    val pinnable: Boolean get() = transport in PINNABLE

    fun toJson(): String = JSONObject()
        .put("transport", transport.name)
        .put("scan", scan.name)
        .put("ip", ip.name)
        .put("fragment", fragment)
        .put("autoFallback", autoFallback)
        .put("pins", JSONObject().apply { pins.forEach { (t, v) -> put(t.name, v) } })
        .put("pinPing", JSONObject().apply { pinPing.forEach { (t, v) -> put(t.name, v) } })
        .put("gamer", gamer)
        .put("iran", iran)
        .put("dnsId", dnsId)
        .put("mtu", mtu)
        .put("psiphonRegion", psiphonRegion)
        .put("gameTransport", gameTransport.name)
        .toString()

    companion object {
        fun fromJson(raw: String?): Options {
            if (raw.isNullOrBlank()) return Options()
            return try {
                val j = JSONObject(raw)
                Options(
                    transport = Transport.of(j.optString("transport")) ?: Transport.AMNEZIA,
                    scan = Scan.entries.firstOrNull { it.name == j.optString("scan") } ?: Scan.TURBO,
                    ip = IpFamily.entries.firstOrNull { it.name == j.optString("ip") } ?: IpFamily.V4,
                    fragment = j.optBoolean("fragment", true),
                    autoFallback = j.optBoolean("autoFallback", true),
                    pins = j.optJSONObject("pins")?.let { o ->
                        o.keys().asSequence().mapNotNull { k -> Transport.of(k)?.let { it to o.optString(k) } }
                            .filter { it.second.isNotBlank() }.toMap()
                    } ?: emptyMap(),
                    pinPing = j.optJSONObject("pinPing")?.let { o ->
                        o.keys().asSequence().mapNotNull { k -> Transport.of(k)?.let { it to o.optInt(k) } }.toMap()
                    } ?: emptyMap(),
                    gamer = j.optBoolean("gamer", false),
                    iran = j.optBoolean("iran", false),
                    // before profiles, «dns» was CLOUDFLARE or ADGUARD
                    dnsId = j.optString("dnsId").ifBlank { j.optString("dns").lowercase() }.ifBlank { DnsStore.DEFAULT_ID },
                    mtu = j.optInt("mtu", 0).takeIf { it in MTU_MIN..MTU_MAX } ?: 0,
                    psiphonRegion = j.optString("psiphonRegion", ""),
                    gameTransport = Transport.of(j.optString("gameTransport"))
                        ?.takeIf { it in GAME_TRANSPORTS } ?: Transport.AMNEZIA,
                )
            } catch (_: Exception) {
                Options()
            }
        }

        const val MTU_MIN = 1000
        const val MTU_MAX = 1500

        /** Choices offered for the MTU; 0 = automatic. */
        val MTU_CHOICES = listOf(0, 1180, 1280, 1380, 1420)

        /** Tunnels inside a tunnel: each layer costs header room. */
        val DOUBLE_LAYER = setOf(Transport.GOOL, Transport.MIM)

        /** What the gamer mode can connect with: the AmneziaWG engine (Amnezia, WireGuard) or the core (MASQUE over QUIC). */
        val GAME_TRANSPORTS = listOf(Transport.AMNEZIA, Transport.WIREGUARD, Transport.MASQUE_H3)

        /** One MTU for a whole chain: the TUN is opened once, so the smallest any of its tunnels needs. */
        fun chainMtu(chain: List<Options>): Int = chain.minOfOrNull { it.mtuFor(it.transport) } ?: 1280

        val PINNABLE = setOf(Transport.AMNEZIA, Transport.WIREGUARD, Transport.MASQUE_H2, Transport.MASQUE_H3)

        /** Order tried after the user's choice: what survives a hostile network first. */
        val RANKING = listOf(
            Transport.AMNEZIA, Transport.MASQUE_H2, Transport.WIREGUARD, Transport.GOOL, Transport.MASQUE_H3, Transport.MIM
        )

        /**
         * The transports one connection tries, at most [limit]: the user's choice as it is, then the
         * one that worked last time, then [RANKING]. The fallbacks always fragment the handshake.
         */
        /** Iran mode's fixed order: what survives DPI and UDP blocking first. */
        val IRAN = listOf(Transport.MASQUE_H2, Transport.AMNEZIA, Transport.GOOL, Transport.PSIPHON)

        /**
         * Smart fallback: [saved] gives this network's best verified endpoint of a transport (the scans'
         * lists). The user's choice goes first, pinned to that endpoint when there is one and no pin
         * of their own; then the same transport with the core's own scan, in case the saved one died;
         * then the one that worked last time, then [RANKING] with the transports that have a verified
         * endpoint here first. At most [limit]; the fallbacks always fragment the handshake.
         */
        fun chain(options: Options, remembered: Transport?, limit: Int = 3, saved: (Transport) -> String? = { null }): List<Options> {
            if (options.iran) return IRAN.map { options.copy(transport = it, fragment = true) }
            fun withSaved(o: Options): Options {
                if (o.pins[o.transport] != null || o.transport !in PINNABLE) return o
                val ep = saved(o.transport) ?: return o
                return o.copy(pins = o.pins + (o.transport to ep))
            }
            val first = withSaved(options)
            if (!options.autoFallback) return listOf(first)
            val out = mutableListOf(first)
            if (first !== options && first.pins != options.pins) out += options
            val ranked = RANKING.sortedBy { if (saved(it) != null) 0 else 1 }
            for (t in listOfNotNull(remembered) + ranked) {
                if (out.size >= limit) break
                if (out.any { it.transport == t }) continue
                out += withSaved(options.copy(transport = t, fragment = true))
            }
            return out.take(limit)
        }
    }
}
