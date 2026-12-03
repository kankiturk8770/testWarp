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
    WIREGUARD("WireGuard", "WireGuard ساده؛ کم‌پینگ‌ترین اگر باز باشد", listOf("--wg")),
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

/** How the TLS ClientHello is cut (the core's --fragment-size / --fragment-delay, both «n» or «a-b»). */
enum class Frag(val title: String, val size: String, val delay: String) {
    STANDARD("استاندارد", "8-16", "2-10"),
    TINY("ریز", "1-5", "5-15"),
    IRAN("ایران", "40", "10"),
    LARGE("درشت", "50-100", "1-5"),
}

/** The core's junk-packet profile (--noize); AUTO leaves the core's own default per transport. */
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

/** The name the MASQUE handshakes show in their ClientHello (--masque-sni). */
enum class Sni(val title: String, val value: String?) {
    CLOUDFLARE("www.cloudflare.com", null),
    WARP("مثل اپ WARP", "consumer-masque.cloudflareclient.com"),
    PROXY("پروکسی WARP", "consumer-masque-proxy.cloudflareclient.com"),
}

/** How many Amnezia junk packets the gamer engine sends before each handshake, and their size. */
enum class GameJunk(val title: String, val jc: Int, val jmin: Int, val jmax: Int) {
    LIGHT("سبک", 2, 20, 40), NORMAL("معمول", 4, 40, 70), HEAVY("سنگین", 8, 64, 128),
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
    /**
     * The one MTU setting, for every mode (the gamer's too): 0 = «خودکار هوشمند» ([mtuFor]), or by
     * hand one of [MTU_CHOICES]. Never under 1280: Android refuses an IPv6 address on a smaller TUN.
     */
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
    /** «مسیر Z»: the gamer connects with the Zero Trust team's account first (when one is joined). */
    val gameZ: Boolean = true,
    // ---- against heavy filtering (normal user, the core)
    val frag: Frag = Frag.STANDARD,
    val noize: Noize = Noize.AUTO,
    val sni: Sni = Sni.CLOUDFLARE,
    /** Encrypted Client Hello: the server name goes hidden (--ech auto). */
    val ech: Boolean = false,
    /** The QUIC v2 opener for HTTP/3: off by default (it cost 3–4 s per HTTP/3 hop, 8 s on Masque 2X, and passed nowhere). */
    val quicV2: Boolean = false,
    // ---- gamer engine
    val gameJunk: GameJunk = GameJunk.NORMAL,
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
) {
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

    /** The core's arguments: one SOCKS5 listener on the loopback, identity kept in [configPath]. */
    fun toArgs(configPath: String, dns: List<String> = emptyList()): List<String> = buildList {
        add("--bind"); add("127.0.0.1:$port")
        add("--config"); add(configPath)
        add("--log-level"); add("info")
        // a junk profile picked by hand replaces the transport's own (Amnezia's «aggressive» too)
        val flags = transport.flags.toMutableList()
        noize.value?.takeIf { noize != Noize.LADDER }?.let { v ->
            val i = flags.indexOf("--noize")
            if (i >= 0) flags[i + 1] = v else { flags += "--noize"; flags += v }
        }
        addAll(flags)
        add("--scan"); add(if (iran) Scan.THOROUGH.value else scan.value)
        add("--ip"); add(ip.value)
        if (fragment || iran) {
            add("--fragment")
            // Iran mode cuts in 40-byte pieces unless another size was picked by hand
            val f = if (iran && frag == Frag.STANDARD) Frag.IRAN else frag
            if (f != Frag.STANDARD) { add("--fragment-size"); add(f.size); add("--fragment-delay"); add(f.delay) }
        }
        sni.value?.let { add("--masque-sni"); add(it) }
        if (ech) { add("--ech"); add("auto") }
        if (!quicV2) add("--no-quic-v2")
        // Reuse the gateway that worked last time without rescanning, when it still answers; with a
        // pinned gateway nothing else is tried: the core goes to that one only and never scans.
        add(if (pins[transport] != null && pinnable) "--no-quick-reconnect" else "--quick-reconnect")
        if (dns.isNotEmpty()) { add("--dns"); add(dns.joinToString(",")) }
        if (transport == Transport.PSIPHON && psiphonRegion.isNotBlank()) { add("--psiphon-region"); add(psiphonRegion) }
        pins[transport]?.let { pin ->
            when (transport) {
                Transport.AMNEZIA, Transport.WIREGUARD -> { add("--wg-peer"); add(pin) }
                // Gool: the MASQUE hop it rides (the core's --peer, not --wg-peer, which would pick the classic gool)
                Transport.MASQUE_H2, Transport.MASQUE_H3, Transport.GOOL -> { add("--peer"); add(pin) }
                // MASQUE-in-MASQUE: the outer hop, the one this network sees; the inner one the core picks
                Transport.MIM -> { add("--mim-outer"); add(pin) }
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
        .put("gameZ", gameZ)
        .put("frag", frag.name).put("noize", noize.name).put("sni", sni.name).put("ech", ech).put("quicV2", quicV2)
        .put("gameJunk", gameJunk.name).put("v", VERSION)
        .put("fragMode", fragMode.name).put("tlsPrint", tlsPrint.name).put("doh", doh).put("exitAllow", exitAllow)
        .put("proxy", proxy).put("apiShield", apiShield)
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
                    mtu = j.optInt("mtu", 0).takeIf { it in MTU_CHOICES } ?: 0,
                    psiphonRegion = j.optString("psiphonRegion", ""),
                    gameTransport = Transport.of(j.optString("gameTransport"))
                        ?.takeIf { it in GAME_TRANSPORTS } ?: Transport.AMNEZIA,
                    gameZ = j.optBoolean("gameZ", true),
                    frag = Frag.entries.firstOrNull { it.name == j.optString("frag") } ?: Frag.STANDARD,
                    noize = Noize.entries.firstOrNull { it.name == j.optString("noize") } ?: Noize.AUTO,
                    sni = Sni.entries.firstOrNull { it.name == j.optString("sni") } ?: Sni.CLOUDFLARE,
                    ech = j.optBoolean("ech", false),
                    // before 0.17.0 the default was on and saved with every setting: off again once
                    quicV2 = if (j.optInt("v", 0) < VERSION) false else j.optBoolean("quicV2", false),
                    gameJunk = GameJunk.entries.firstOrNull { it.name == j.optString("gameJunk") } ?: GameJunk.NORMAL,
                    fragMode = FragMode.entries.firstOrNull { it.name == j.optString("fragMode") } ?: FragMode.TCP,
                    tlsPrint = TlsPrint.entries.firstOrNull { it.name == j.optString("tlsPrint") } ?: TlsPrint.CHROME,
                    doh = j.optBoolean("doh", false),
                    exitAllow = j.optString("exitAllow", ""),
                    proxy = j.optString("proxy", ""),
                    apiShield = j.optBoolean("apiShield", false),
                )
            } catch (_: Exception) {
                Options()
            }
        }

        const val MTU_MIN = 1000
        const val MTU_MAX = 1500

        /** Choices offered for the one MTU; 0 = «خودکار هوشمند». */
        val MTU_CHOICES = listOf(0, 1280, 1360, 1420)
        const val TUN_MIN = 1280
        const val INNER_MTU = 1180
        /** The settings' format: 17 = 0.17.0 (QUIC v2 off by default, one MTU). */
        const val VERSION = 17

        /** Tunnels inside a tunnel: each layer costs header room. */
        val DOUBLE_LAYER = setOf(Transport.GOOL, Transport.MIM)

        /** What the gamer mode connects with: WireGuard straight (Amnezia, WireGuard) or MASQUE over QUIC. */
        val GAME_TRANSPORTS = listOf(Transport.AMNEZIA, Transport.WIREGUARD, Transport.MASQUE_H3)

        /** One TUN MTU for a whole chain (the TUN is opened once): never under 1280. */
        fun chainMtu(chain: List<Options>): Int = maxOf(TUN_MIN, chain.minOfOrNull { it.tunMtu(it.transport) } ?: TUN_MIN)

        val PINNABLE = setOf(Transport.AMNEZIA, Transport.WIREGUARD, Transport.MASQUE_H2, Transport.MASQUE_H3, Transport.GOOL, Transport.MIM)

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
         * Smart fallback: [saved] gives this network's best verified endpoint of a transport (the IP
         * test's lists). The user's choice goes first, pinned to that endpoint when there is one and no
         * pin of their own; then the same transport with its own gateway search, in case the saved one
         * died; then the one that worked last time, then [RANKING] with the transports that have a
         * verified endpoint here first. At most [limit]; the fallbacks always fragment the handshake.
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
            if (first.pins != options.pins) out += options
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
