package cafe.kankipro.warp.core

import android.content.Context
import android.os.Build
import android.provider.Settings

/** One IPv4 block, [addr] its first address (always aligned to [prefix]). */
data class Cidr(val addr: Long, val prefix: Int) {
    init {
        require(prefix in 0..32) { "prefix $prefix" }
        require(addr in 0..0xFFFF_FFFFL && addr and hostMask(prefix) == 0L) { "not aligned: ${text(addr)}/$prefix" }
    }

    val size: Long get() = 1L shl (32 - prefix)
    val last: Long get() = addr + size - 1
    val host: String get() = text(addr)

    operator fun contains(ip: Long): Boolean = ip in addr..last
    operator fun contains(ip: String): Boolean = toLong(ip)?.let { it in this } ?: false
    fun overlaps(o: Cidr): Boolean = addr <= o.last && o.addr <= last
    fun covers(o: Cidr): Boolean = addr <= o.addr && o.last <= last

    override fun toString() = "$host/$prefix"

    companion object {
        fun hostMask(prefix: Int): Long = (1L shl (32 - prefix)) - 1
        fun text(a: Long) = "${a shr 24 and 255}.${a shr 16 and 255}.${a shr 8 and 255}.${a and 255}"
        fun toLong(ip: String): Long? = if (!IpCheck.isIpv4(ip)) null else ip.split('.').fold(0L) { acc, o -> (acc shl 8) or o.toLong() }

        /** «178.22.122.0/24» → Cidr; the address is aligned down to the prefix. */
        fun parse(s: String): Cidr? {
            val p = s.substringAfter('/', "").toIntOrNull() ?: return null
            if (p !in 0..32) return null
            val a = toLong(s.substringBefore('/')) ?: return null
            return Cidr(a and hostMask(p).inv() and 0xFFFF_FFFFL, p)
        }

        /** The block of [prefix] that [ip] is in. */
        fun around(ip: String, prefix: Int): Cidr? = toLong(ip)?.let { Cidr(it and hostMask(prefix).inv() and 0xFFFF_FFFFL, prefix) }

        val ALL = Cidr(0, 0)
    }
}

/**
 * Split tunnel for the «sanctions» DNS servers (Shecan, Electro, a DNS of the user's): they are
 * also SNI proxies that only serve Iranian addresses, so their subnets must leave by the phone's
 * own network (SIM / Wi-Fi), never through WARP (Cloudflare's 104.28.x egress is refused). The rest,
 * the game's UDP included, stays in the tunnel. IPv6 is off then, so no AAAA answer comes through WARP.
 */
object SplitTunnelRoutes {
    enum class Mode(val key: String) { NONE("none"), SHECAN("shecan"), ELECTRO("electro"), CUSTOM("custom") }

    val SHECAN = listOf(Cidr.parse("178.22.122.0/24")!!, Cidr.parse("185.51.200.0/24")!!)
    val ELECTRO = listOf(Cidr.parse("78.157.42.0/24")!!)
    /** Iranian in-network DNS like Radar Game (10.202.10.10) and 403.online (10.202.10.202). */
    val RANGE_10_202 = Cidr.parse("10.202.0.0/16")!!

    /**
     * What the TUN gets: [routes] into the tunnel (0.0.0.0/0 minus [excluded]), the DNS it hands out,
     * whether IPv6 is routed and whether the core may answer DNS by DoH.
     */
    data class Plan(
        val mode: Mode,
        val dns: List<String>,
        val excluded: List<Cidr>,
        val routes: List<Cidr>,
        val ipv6: Boolean,
        val dohAllowed: Boolean,
    ) {
        val active: Boolean get() = excluded.isNotEmpty()
    }

    /** The subnets that must leave outside the tunnel for [p] (empty for Cloudflare, AdGuard, or [direct] off). */
    fun excludesFor(p: DnsProfile, direct: Boolean): Pair<Mode, List<Cidr>> = when {
        p.id == "shecan" -> Mode.SHECAN to SHECAN
        p.id == "electro" -> Mode.ELECTRO to ELECTRO
        p.isBuiltIn || !direct -> Mode.NONE to emptyList()
        else -> {
            val list = p.servers.filter { IpCheck.isUsableIpv4(it) }.mapNotNull {
                if (it.startsWith("10.202.")) RANGE_10_202 else Cidr.around(it, 24)
            }
            (if (list.isEmpty()) Mode.NONE else Mode.CUSTOM) to normalize(list)
        }
    }

    fun plan(p: DnsProfile, direct: Boolean): Plan {
        val (mode, ex) = excludesFor(p, direct)
        if (ex.isEmpty()) return Plan(Mode.NONE, p.servers, emptyList(), listOf(Cidr.ALL), ipv6 = true, dohAllowed = true)
        // no IPv6 route on the TUN, so an IPv6 DNS address would go nowhere
        val dns = p.servers.filter { IpCheck.isIpv4(it) }
        return Plan(mode, dns, ex, complement(ex), ipv6 = false, dohAllowed = false)
    }

    /** Sorted, with blocks inside others (and repeats) left out. */
    fun normalize(list: List<Cidr>): List<Cidr> {
        val sorted = list.distinct().sortedWith(compareBy<Cidr> { it.addr }.thenBy { it.prefix })
        val out = ArrayList<Cidr>()
        for (c in sorted) if (out.none { it.covers(c) }) out += c
        return out
    }

    /**
     * 0.0.0.0/0 minus [excluded], as the fewest aligned blocks: a block that touches no exclusion is
     * kept, one inside an exclusion is dropped, the rest is split in two halves. (For Android < 13,
     * which has no excludeRoute.)
     */
    fun complement(excluded: List<Cidr>): List<Cidr> {
        val ex = normalize(excluded)
        val out = ArrayList<Cidr>()
        fun walk(c: Cidr) {
            val hit = ex.filter { it.overlaps(c) }
            when {
                hit.isEmpty() -> out += c
                hit.any { it.covers(c) } -> {}
                else -> {
                    val half = c.prefix + 1
                    walk(Cidr(c.addr, half))
                    walk(Cidr(c.addr + (1L shl (32 - half)), half))
                }
            }
        }
        walk(Cidr.ALL)
        return out
    }

    /** The line in «گزارش»: `dns split-tunnel: electro (78.157.42.100, 78.157.42.101) | excluded [78.157.42.0/24] | ipv6: off | private_dns: off`. */
    fun logLine(plan: Plan, privateDns: String): String =
        "dns split-tunnel: ${plan.mode.key} (${plan.dns.joinToString(", ")}) | excluded [${plan.excluded.joinToString(", ")}]" +
            " | ipv6: ${if (plan.ipv6) "on" else "off"} | private_dns: $privateDns"
}

/** Android's own Private DNS (DNS over TLS), which a VPN's DNS cannot override when set to a host. */
object PrivateDns {
    /**
     * The mode as Android uses it: «off», «opportunistic» (Automatic) or «hostname». Unset means
     * the default: Automatic from Android 9 on, nothing before.
     */
    fun normalize(raw: String?, sdk: Int): String = when (raw?.trim()?.lowercase()) {
        "off" -> "off"
        "hostname" -> "hostname"
        "opportunistic" -> "opportunistic"
        null, "" -> if (sdk >= Build.VERSION_CODES.P) "opportunistic" else "off"
        else -> raw.trim().lowercase()
    }

    fun mode(ctx: Context): String = normalize(
        runCatching { Settings.Global.getString(ctx.contentResolver, "private_dns_mode") }.getOrNull(), Build.VERSION.SDK_INT)

    /** Private DNS can take the lookups away from Shecan / Electro / the user's DNS. */
    fun blocks(mode: String): Boolean = mode == "hostname" || mode == "opportunistic"

    const val WARNING = "DNS خصوصی اندروید (Private DNS) روشن است؛ برای رفع تحریم بازی آن را در تنظیمات گوشی خاموش کنید."
}
