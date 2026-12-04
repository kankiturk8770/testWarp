package cafe.kankipro.warp.core

import org.json.JSONArray
import org.json.JSONObject
import java.util.UUID

/** One DNS choice: two servers the phone and the core both ask, through the tunnel. */
data class DnsProfile(
    val id: String,
    val name: String,
    val primary: String,
    val secondary: String,
    val isBuiltIn: Boolean,
) {
    /** The servers in order, the blank secondary left out. */
    val servers: List<String> get() = listOf(primary, secondary).filter { it.isNotBlank() }
}

/** Strict IP literal checks: no host names, no leading zeros, nothing a DNS server cannot be. */
object IpCheck {
    fun isIpv4(s: String): Boolean {
        val p = s.split('.')
        if (p.size != 4) return false
        return p.all { o -> o.isNotEmpty() && o.length <= 3 && o.all(Char::isDigit) && (o == "0" || o[0] != '0') && o.toInt() <= 255 }
    }

    /** IPv4 a DNS server can have: not 0.0.0.0/8, loopback, multicast, reserved or broadcast. */
    fun isUsableIpv4(s: String): Boolean {
        if (!isIpv4(s)) return false
        val first = s.substringBefore('.').toInt()
        return first != 0 && first != 127 && first < 224
    }

    /** 16 bytes of an IPv6 literal (RFC 4291 text forms, with an IPv4 tail), or null. No zone ids. */
    fun ipv6Bytes(s: String): ByteArray? {
        if (s.isEmpty() || s.length > 45 || '%' in s) return null
        if (s.count { it == ':' } < 2) return null
        val dbl = s.indexOf("::")
        if (dbl >= 0 && s.indexOf("::", dbl + 1) >= 0) return null
        if (s.contains(":::")) return null
        fun groups(part: String): List<String>? = if (part.isEmpty()) emptyList() else part.split(':').takeIf { g -> g.none { it.isEmpty() } }
        val (head, tail) = if (dbl >= 0) s.substring(0, dbl) to s.substring(dbl + 2) else s to null
        val hg = groups(head) ?: return null
        val tg = tail?.let { groups(it) ?: return null } ?: emptyList()
        val words = ArrayList<Int>()
        fun addAll(g: List<String>, last: Boolean): Boolean {
            for ((i, w) in g.withIndex()) {
                if (last && i == g.lastIndex && '.' in w) {
                    if (!isIpv4(w)) return false
                    val b = w.split('.').map { it.toInt() }
                    words += (b[0] shl 8) or b[1]; words += (b[2] shl 8) or b[3]
                } else {
                    if (w.length !in 1..4 || !w.all { it.isDigit() || it.lowercaseChar() in 'a'..'f' }) return false
                    words += w.toInt(16)
                }
            }
            return true
        }
        val headWords = ArrayList<Int>()
        if (!addAll(hg, tail == null)) return null
        headWords += words; words.clear()
        if (!addAll(tg, true)) return null
        val tailWords = ArrayList(words)
        val all = if (dbl >= 0) {
            val gap = 8 - headWords.size - tailWords.size
            if (gap < 1) return null
            headWords + List(gap) { 0 } + tailWords
        } else headWords
        if (all.size != 8) return null
        return ByteArray(16) { i -> (all[i / 2] shr (if (i % 2 == 0) 8 else 0)).toByte() }
    }

    fun isIpv6(s: String): Boolean = ipv6Bytes(s) != null

    /** IPv6 a DNS server can have: not unspecified, loopback, or multicast. */
    fun isUsableIpv6(s: String): Boolean {
        val b = ipv6Bytes(s) ?: return false
        if (b.all { it.toInt() == 0 }) return false
        if (b.take(15).all { it.toInt() == 0 } && b[15].toInt() == 1) return false
        return b[0].toInt() and 0xff != 0xff
    }

    fun isUsableDns(s: String): Boolean = isUsableIpv4(s) || isUsableIpv6(s)
}

/**
 * The DNS profiles: four that come with the app, and the user's own, kept as JSON in the
 * preferences. The chosen one goes to the phone's TUN (VpnService.Builder.addDnsServer), to the
 * core's resolver (--dns) and to the gamer engine's config, so a game's lookups leave through the
 * tunnel to the same server and nowhere else.
 */
class DnsStore(private val kv: Kv) {
    companion object {
        const val DEFAULT_ID = "cloudflare"
        const val SHECAN_ID = "shecan"
        private const val KEY = "dns_custom"

        /** The servers of the profile [id] the user chose, built-in or their own. */
        fun servers(ctx: android.content.Context, id: String): List<String> = DnsStore(SharedPrefsKv.of(ctx)).byId(id).servers

        val BUILT_IN = listOf(
            DnsProfile("cloudflare", "Cloudflare", "1.1.1.1", "1.0.0.1", true),
            DnsProfile("adguard", "AdGuard", "94.140.14.14", "94.140.15.15", true),
            DnsProfile(SHECAN_ID, "شکن حرفه‌ای", "185.51.200.1", "178.22.122.101", true),
            DnsProfile("electro", "الکترو", "78.157.42.100", "78.157.42.101", true),
        )

        /** Why [primary]/[secondary]/[name] cannot be saved, or null when they can. */
        fun problem(name: String, primary: String, secondary: String): String? = when {
            name.isBlank() -> "اسم خالی است"
            name.trim().length > 32 -> "اسم بیشتر از ۳۲ حرف است"
            !IpCheck.isUsableDns(primary.trim()) -> "آدرس اول آی‌پی درست نیست (IPv4 یا IPv6)"
            secondary.isNotBlank() && !IpCheck.isUsableDns(secondary.trim()) -> "آدرس دوم آی‌پی درست نیست (IPv4 یا IPv6)"
            secondary.isNotBlank() && primary.trim() == secondary.trim() -> "دو آدرس یکی‌اند"
            else -> null
        }
    }

    fun custom(): List<DnsProfile> = runCatching {
        val a = JSONArray(kv.get(KEY) ?: "[]")
        (0 until a.length()).map { a.getJSONObject(it) }.map {
            DnsProfile(it.getString("id"), it.getString("name"), it.getString("primary"), it.optString("secondary"), false)
        }.filter { problem(it.name, it.primary, it.secondary) == null }
    }.getOrDefault(emptyList())

    fun all(): List<DnsProfile> = BUILT_IN + custom()

    /** The profile with [id]; Cloudflare when it is gone. */
    fun byId(id: String?): DnsProfile = all().firstOrNull { it.id == id } ?: BUILT_IN[0]

    private fun write(list: List<DnsProfile>) = kv.put(KEY, JSONArray().apply {
        list.forEach { put(JSONObject().put("id", it.id).put("name", it.name).put("primary", it.primary).put("secondary", it.secondary)) }
    }.toString())

    /** Adds a profile; its id, or the reason it was refused. */
    fun add(name: String, primary: String, secondary: String): Result<DnsProfile> {
        problem(name, primary, secondary)?.let { return Result.failure(IllegalArgumentException(it)) }
        val p = DnsProfile("u-" + UUID.randomUUID().toString().take(8), name.trim(), primary.trim(), secondary.trim(), false)
        write(custom() + p)
        return Result.success(p)
    }

    fun update(id: String, name: String, primary: String, secondary: String): Result<DnsProfile> {
        val list = custom()
        if (list.none { it.id == id }) return Result.failure(IllegalArgumentException(
            if (BUILT_IN.any { it.id == id }) "DNSهای پیش‌فرض عوض نمی‌شوند" else "این DNS پیدا نشد"))
        problem(name, primary, secondary)?.let { return Result.failure(IllegalArgumentException(it)) }
        val p = DnsProfile(id, name.trim(), primary.trim(), secondary.trim(), false)
        write(list.map { if (it.id == id) p else it })
        return Result.success(p)
    }

    /** Removes a profile of the user's; the built-in ones stay. */
    fun delete(id: String): Boolean {
        val list = custom()
        if (list.none { it.id == id }) return false
        write(list.filter { it.id != id })
        return true
    }
}
