package cafe.kankipro.warp.core

import android.content.Context
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import org.json.JSONArray
import org.json.JSONObject

/** Ready lists of what leaves by the phone's own line. The .ir and .tr names cover banks and state sites; the rest are well-known ones that end otherwise. */
enum class RouteSet(val title: String, val rules: List<String>) {
    HOME("شبکه‌ی خانه (چاپگر، مودم)", listOf("private")),
    IRAN("سایت‌ها و بانک‌های ایران", listOf("ir", "digikala.com", "digistyle.com", "aparat.com", "filimo.com", "varzesh3.com", "torob.com",
        "eitaa.com", "bale.ai", "snapp.taxi", "tapsi.cab", "blogfa.com", "arvancloud.com")),
    TURKEY("سایت‌ها و بانک‌های ترکیه", listOf("tr", "trendyol.com", "hepsiburada.com", "sahibinden.com", "n11.com", "getir.com", "yemeksepeti.com", "papara.com")),
}

/**
 * «مسیر سایت‌ها» (0.22.0): what does not go through the tunnel. The rules are read by our core
 * (core/route.go); with any of them the phone's DNS is the core itself ([DNS]), which sees the names.
 */
object Routes {
    /** core.RouteDNS */
    const val DNS = "198.18.0.1"

    /** What the user typed, one rule a piece; an address copied from a browser becomes its name. */
    fun split(text: String): List<String> = text.split(Regex("""[\s,،؛;]+""")).map(::tidy).filter { it.isNotBlank() }.distinct()

    private fun tidy(s: String): String {
        val t = s.trim().lowercase()
        return if ("://" in t) t.substringAfter("://").substringBefore('/').substringAfter('@').replace(Regex(""":\d+$"""), "") else t
    }

    private val LABEL = Regex("[a-z0-9_-]{1,63}")
    private val PORT = Regex("""port:(\d{1,5})(?:-(\d{1,5}))?""")

    /** Whether the core can read [rule] (the same rules as route.go; pure, tested). */
    fun valid(rule: String): Boolean {
        val r = rule.lowercase()
        PORT.matchEntire(r)?.let { m ->
            val a = m.groupValues[1].toInt()
            val b = m.groupValues[2].ifBlank { m.groupValues[1] }.toInt()
            return a in 1..65535 && b in a..65535
        }
        if (r == "private") return true
        if (r.startsWith("keyword:")) return r.length > "keyword:".length
        val host = r.substringBefore('/')
        if (IpCheck.isIpv4(host)) return '/' !in r || r.substringAfter('/').toIntOrNull() in 0..32
        if (host.count { it == ':' } >= 2) return host.all { it.isDigit() || it in 'a'..'f' || it == ':' || it == '.' } && ('/' !in r || r.substringAfter('/').toIntOrNull() in 0..128)
        val name = r.removePrefix("full:").removePrefix("*").removePrefix(".")
        return name.length <= 253 && name.split('.').all { LABEL.matches(it) }
    }

    fun direct(o: Options): List<String> = (o.routeSets.sorted().flatMap { it.rules } + split(o.routeDirect).filter(::valid)).distinct()

    fun block(o: Options): List<String> = split(o.routeBlock).filter(::valid)

    fun on(o: Options): Boolean = direct(o).isNotEmpty() || block(o).isNotEmpty()

    /** The core's «routes»; null when there are no rules (then nothing of it exists). */
    fun config(o: Options, line: List<String>): JSONObject? {
        if (!on(o)) return null
        return JSONObject().put("direct", JSONArray(direct(o))).put("block", JSONArray(block(o)))
            .put("line_dns", JSONArray(line)).put("dns_out", o.dnsBypass)
    }

    /** The resolvers of the phone's own network (this app is outside its own VPN), for the direct names. */
    fun lineDns(ctx: Context): List<String> = runCatching {
        val cm = ctx.getSystemService(ConnectivityManager::class.java)
        val n = cm.activeNetwork?.takeIf { cm.getNetworkCapabilities(it)?.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN) == true }
        cm.getLinkProperties(n)?.dnsServers.orEmpty().filter { !it.isLinkLocalAddress }.mapNotNull { it.hostAddress }
    }.getOrDefault(emptyList())
}
