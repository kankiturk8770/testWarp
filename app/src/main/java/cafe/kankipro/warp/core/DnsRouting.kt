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

    val last: Long get() = addr + (1L shl (32 - prefix)) - 1
    val host: String get() = text(addr)

    operator fun contains(ip: String): Boolean = toLong(ip)?.let { it in addr..last } ?: false
    fun overlaps(o: Cidr): Boolean = addr <= o.last && o.addr <= last
    fun covers(o: Cidr): Boolean = addr <= o.addr && o.last <= last

    override fun toString() = "$host/$prefix"

    companion object {
        fun hostMask(prefix: Int): Long = (1L shl (32 - prefix)) - 1
        fun text(a: Long) = "${a shr 24 and 255}.${a shr 16 and 255}.${a shr 8 and 255}.${a and 255}"
        fun toLong(ip: String): Long? = if (!IpCheck.isIpv4(ip)) null else ip.split('.').fold(0L) { acc, o -> (acc shl 8) or o.toLong() }

        /** «178.22.122.0/24» → Cidr; the address is aligned down to the prefix. */
        fun parse(s: String): Cidr? {
            val p = s.substringAfter('/', "").toIntOrNull()?.takeIf { it in 0..32 } ?: return null
            return around(s.substringBefore('/'), p)
        }

        /** The block of [prefix] that [ip] is in. */
        fun around(ip: String, prefix: Int): Cidr? = toLong(ip)?.let { Cidr(it and hostMask(prefix).inv() and 0xFFFF_FFFFL, prefix) }

        val ALL = Cidr(0, 0)
    }
}

/**
 * How the TUN carries DNS. By default every lookup goes through the tunnel (0.0.0.0/0, nothing left
 * out): inside WARP the operator cannot touch or drop UDP 53. With the sanctions DNS (Shecan Pro,
 * Electro, a DNS of the user's) the tunnel is IPv4 only and the core's DoH is off, so no AAAA answer
 * or DoH question leaves past the server the user chose.
 *
 * «خروج DNS از تونل» ([bypass]): only the chosen DNS's own subnets leave by the phone's network
 * (Shecan 178.22.122.0/24 and 185.51.200.0/24, Electro 78.157.42.0/24, a DNS of the user's only its own address /32 (its neighbours stay in the tunnel),
 * 10.202.0.0/16 for in-network ones, Cloudflare's and AdGuard's addresses as /32); everything else
 * stays in the tunnel. IPv4 only then, DoH off.
 */
object DnsRouting {
    enum class Mode(val key: String) {
        CLOUDFLARE("cloudflare"), ADGUARD("adguard"), SHECAN("shecan-pro"), ELECTRO("electro"), CUSTOM("custom")
    }

    val SHECAN = listOf(Cidr.parse("178.22.122.0/24")!!, Cidr.parse("185.51.200.0/24")!!)
    val ELECTRO = listOf(Cidr.parse("78.157.42.0/24")!!)
    /** Iranian in-network DNS (10.202.10.10 and the like). */
    val RANGE_10_202 = Cidr.parse("10.202.0.0/16")!!

    /**
     * What the TUN gets: the DNS it hands out, whether IPv6 is routed, whether the core may answer DNS
     * by DoH, and the subnets left outside the tunnel ([excluded], empty unless bypassed).
     */
    data class Plan(val mode: Mode, val dns: List<String>, val ipv6: Boolean, val dohAllowed: Boolean, val excluded: List<Cidr> = emptyList()) {
        val bypass: Boolean get() = excluded.isNotEmpty()
        val tunnel: String get() = when {
            bypass -> "split-v4"
            ipv6 -> "full"
            else -> "full-v4"
        }
        /** The IPv4 routes into the tunnel for Android < 13 (no excludeRoute): 0.0.0.0/0 minus [excluded]. */
        val routes: List<Cidr> get() = complement(excluded)
    }

    fun modeOf(p: DnsProfile): Mode = when (p.id) {
        DnsStore.DEFAULT_ID -> Mode.CLOUDFLARE
        "adguard" -> Mode.ADGUARD
        DnsStore.SHECAN_ID -> Mode.SHECAN
        "electro" -> Mode.ELECTRO
        else -> Mode.CUSTOM
    }

    fun plan(p: DnsProfile, bypass: Boolean = false): Plan {
        val mode = modeOf(p)
        val v4 = p.servers.filter { IpCheck.isIpv4(it) }
        if (bypass) {
            val ex = excludesFor(mode, v4)
            if (ex.isNotEmpty()) return Plan(mode, v4, ipv6 = false, dohAllowed = false, excluded = ex)
        }
        // a DNS of the user's with IPv6 addresses only needs the IPv6 route to be reached at all
        val sanctions = mode == Mode.SHECAN || mode == Mode.ELECTRO || (mode == Mode.CUSTOM && v4.isNotEmpty())
        return if (sanctions) Plan(mode, v4, ipv6 = false, dohAllowed = false)
        else Plan(mode, p.servers, ipv6 = true, dohAllowed = true)
    }

    /** The subnets that leave outside the tunnel when bypassed. */
    fun excludesFor(mode: Mode, v4: List<String>): List<Cidr> = normalize(when (mode) {
        Mode.SHECAN -> SHECAN
        Mode.ELECTRO -> ELECTRO
        Mode.CUSTOM -> v4.filter { IpCheck.isUsableIpv4(it) }.mapNotNull { if (it.startsWith("10.202.")) RANGE_10_202 else Cidr.around(it, 32) }
        Mode.CLOUDFLARE, Mode.ADGUARD -> v4.mapNotNull { Cidr.around(it, 32) }
    })

    /** Sorted, with blocks inside others (and repeats) left out. */
    fun normalize(list: List<Cidr>): List<Cidr> {
        val out = ArrayList<Cidr>()
        for (c in list.distinct().sortedWith(compareBy<Cidr> { it.addr }.thenBy { it.prefix })) if (out.none { it.covers(c) }) out += c
        return out
    }

    /** 0.0.0.0/0 minus [excluded], as the fewest aligned blocks. */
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

    /** The line in «گزارش»: `dns mode: shecan-pro (185.51.200.1, 178.22.122.101) | tunnel: split-v4 | excluded [...] | ipv6: off | private_dns: off`. */
    fun logLine(plan: Plan, privateDns: String): String =
        "dns mode: ${plan.mode.key} (${plan.dns.joinToString(", ")}) | tunnel: ${plan.tunnel}" +
            (if (plan.bypass) " | excluded [${plan.excluded.joinToString(", ")}]" else "") +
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

    const val WARNING = "Private DNS اندروید فعال است؛ آن را خاموش کنید."
}
