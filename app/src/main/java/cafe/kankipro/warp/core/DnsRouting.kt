package cafe.kankipro.warp.core

import android.content.Context
import android.os.Build
import android.provider.Settings

/**
 * How the TUN carries DNS. Every lookup goes through the tunnel (0.0.0.0/0, no subnet left out),
 * like AmneziaVPN: inside WARP the operator cannot touch or drop UDP 53. With the sanctions DNS
 * (Shecan Pro, Electro, a DNS of the user's) the tunnel is IPv4 only and the core's DoH is off, so
 * no AAAA answer or DoH question leaves past the server the user chose.
 */
object DnsRouting {
    enum class Mode(val key: String) {
        CLOUDFLARE("cloudflare"), ADGUARD("adguard"), SHECAN("shecan-pro"), ELECTRO("electro"), CUSTOM("custom")
    }

    /** What the TUN gets: the DNS it hands out, whether IPv6 is routed and whether the core may answer DNS by DoH. */
    data class Plan(val mode: Mode, val dns: List<String>, val ipv6: Boolean, val dohAllowed: Boolean) {
        /** The whole of IPv4 always goes into the tunnel, IPv6 too unless it is off. */
        val tunnel: String get() = if (ipv6) "full" else "full-v4"
    }

    const val TUNNEL_NOTE = "همه‌ی درخواست‌های DNS از داخل تونل می‌روند (مثل AmneziaVPN)؛ IPv6 و DoH خاموش."

    fun modeOf(p: DnsProfile): Mode = when (p.id) {
        DnsStore.DEFAULT_ID -> Mode.CLOUDFLARE
        "adguard" -> Mode.ADGUARD
        DnsStore.SHECAN_ID -> Mode.SHECAN
        "electro" -> Mode.ELECTRO
        else -> Mode.CUSTOM
    }

    fun plan(p: DnsProfile): Plan {
        val mode = modeOf(p)
        val v4 = p.servers.filter { IpCheck.isIpv4(it) }
        // a DNS of the user's with IPv6 addresses only needs the IPv6 route to be reached at all
        val sanctions = mode == Mode.SHECAN || mode == Mode.ELECTRO || (mode == Mode.CUSTOM && v4.isNotEmpty())
        return if (sanctions) Plan(mode, v4, ipv6 = false, dohAllowed = false)
        else Plan(mode, p.servers, ipv6 = true, dohAllowed = true)
    }

    /** The line in «گزارش»: `dns mode: shecan-pro (185.51.200.1, 178.22.122.101) | tunnel: full-v4 | ipv6: off | private_dns: off`. */
    fun logLine(plan: Plan, privateDns: String): String =
        "dns mode: ${plan.mode.key} (${plan.dns.joinToString(", ")}) | tunnel: ${plan.tunnel}" +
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
