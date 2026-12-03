package cafe.kankipro.warp.core

import kotlin.random.Random

/** The tunnel a scan is for: WireGuard (with or without the Amnezia disguise), MASQUE over QUIC, MASQUE over TLS. */
enum class Proto(val udp: Boolean, val key: String) {
    WG(true, "wg"), H3(true, "h3"), H2(false, "h2");

    companion object {
        fun of(t: Transport): Proto? = when (t) {
            Transport.AMNEZIA, Transport.WIREGUARD -> WG
            Transport.MASQUE_H3 -> H3
            Transport.MASQUE_H2 -> H2
            else -> null
        }
    }
}

/** Whose account the tunnel is made with: the personal WARP one, or the Zero Trust team's («مسیر Z»). */
enum class Route { PERSONAL, ZERO_TRUST }

/** One range and the ports it is scanned on. */
data class Pool(val cidr: String, val ports: List<Int>) {
    private val base: Long = EndpointPools.ipToLong(cidr.substringBefore('/'))
    private val bits: Int = cidr.substringAfter('/').toInt()

    init {
        require(bits in 16..24) { "pool $cidr: only /16 to /24 ranges" }
        require(base and ((1L shl (32 - bits)) - 1) == 0L) { "pool $cidr is not aligned to its prefix" }
        require(ports.isNotEmpty())
    }

    /** The /24 blocks of the range, as «a.b.c». */
    val subnets: List<String> = (0 until (1 shl (24 - bits))).map { EndpointPools.longToIp(base + it * 256L).substringBeforeLast('.') }

    fun contains(ip: String): Boolean {
        val v = runCatching { EndpointPools.ipToLong(ip) }.getOrNull() ?: return false
        return v ushr (32 - bits) == base ushr (32 - bits)
    }
}

/**
 * Which addresses and ports each tunnel and each account may be scanned on, and nothing else: a
 * WireGuard scan never wanders into MASQUE's range, the personal account never into the Zero
 * Trust one's. Taken from the core's own lists (wireguard.rs WG_PREFIXES_V4 / WG_PORTS, prober.rs
 * MASQUE_CIDRS_V4) and narrowed to the ranges each account's gateways answer on.
 */
object EndpointPools {
    val WG_PORTS = listOf(2408, 500, 1701, 4500)

    /** The ports Cloudflare's anycast WireGuard range answers on (the core's WG_PORTS). */
    val ANYCAST_PORTS = listOf(
        854, 859, 864, 878, 880, 890, 891, 894, 903, 908, 928, 934, 939, 942, 943, 945, 946, 955, 968, 987,
        995, 1002, 1010, 1014, 1018, 1070, 1074, 1180, 1387, 1701, 1843, 2371, 2408, 2506, 3138, 3476, 3581,
        3854, 4177, 4198, 4233, 4500, 5279, 5956, 7103, 7152, 7156, 7281, 7559, 8319, 8742, 8854, 8886,
    )

    val H3_PORTS = listOf(443, 500, 1701, 4500, 4443, 8443, 8095)
    val H2_PORTS = listOf(443)

    private val PERSONAL_WG = listOf(
        Pool("162.159.192.0/24", WG_PORTS),
        Pool("162.159.195.0/24", WG_PORTS),
        Pool("188.114.96.0/22", ANYCAST_PORTS),
    )
    private val PERSONAL_H3 = listOf(Pool("162.159.198.0/24", H3_PORTS))
    private val PERSONAL_H2 = listOf(Pool("162.159.198.0/24", H2_PORTS))
    private val ZT_WG = listOf(Pool("162.159.193.0/24", WG_PORTS))
    private val ZT_H3 = listOf(Pool("162.159.197.0/24", H3_PORTS))
    private val ZT_H2 = listOf(Pool("162.159.197.0/24", H2_PORTS))

    /** 162.159.199.0/24: MASQUE too, but only once our core has really carried a request through one of its gateways with the account's key. */
    val MASQUE_199 = "162.159.199"
    private val EXTRA_H3 = Pool("162.159.199.0/24", H3_PORTS)
    private val EXTRA_H2 = Pool("162.159.199.0/24", H2_PORTS)

    /** Set (from the saved flag, Prefs) once a 199.x gateway passed our core's check with the MASQUE key. */
    @Volatile var masque199Verified: Boolean = false

    fun pools(route: Route, proto: Proto): List<Pool> = when (route) {
        Route.PERSONAL -> when (proto) {
            Proto.WG -> PERSONAL_WG
            Proto.H3 -> if (masque199Verified) PERSONAL_H3 + EXTRA_H3 else PERSONAL_H3
            Proto.H2 -> if (masque199Verified) PERSONAL_H2 + EXTRA_H2 else PERSONAL_H2
        }
        Route.ZERO_TRUST -> when (proto) { Proto.WG -> ZT_WG; Proto.H3 -> ZT_H3; Proto.H2 -> ZT_H2 }
    }

    /** Whether [endpoint] («ip:port») is one this route and tunnel may use. */
    fun allows(route: Route, proto: Proto, endpoint: String): Boolean {
        val ip = endpoint.substringBeforeLast(':')
        val port = endpoint.substringAfterLast(':').toIntOrNull() ?: return false
        return pools(route, proto).any { it.contains(ip) && port in it.ports }
    }

    /** Every address:port pair of the route and tunnel (for the full scan's budget). */
    fun size(route: Route, proto: Proto): Int = pools(route, proto).sumOf { it.subnets.size * 254 * it.ports.size }

    /**
     * Up to [n] endpoints, the account's own registered gateway ([seedIp], endpoint_v4 in its file)
     * first on each of the tunnel's ports, then a balanced sample: the ranges take turns, inside each
     * range every (/24, port) pair takes its turn, and each turn draws an address not drawn before
     * for that port. So a quick scan touches every subnet and every port evenly, and a full scan
     * widens the same spread instead of piling onto one corner.
     */
    fun stratified(route: Route, proto: Proto, n: Int, seedIp: String? = null, rnd: Random = Random(System.nanoTime())): List<String> =
        stratified(pools(route, proto), n, seedIp, rnd)

    /** The same balanced draw over [pools] (a route's pools, maybe narrowed to the ports that answered). */
    fun stratified(pools: List<Pool>, n: Int, seedIp: String? = null, rnd: Random = Random(System.nanoTime())): List<String> {
        val out = LinkedHashSet<String>()
        if (!seedIp.isNullOrBlank() && runCatching { ipToLong(seedIp) }.isSuccess) {
            val ports = pools.firstOrNull { it.contains(seedIp) }?.ports ?: pools.first().ports
            for (p in ports) if (out.size < n) out += "$seedIp:$p"
        }
        class Stratum(val subnet: String, val port: Int) {
            val left = (1..254).shuffled(rnd).toMutableList()
        }
        val perPool = pools.map { pool ->
            pool.subnets.flatMap { s -> pool.ports.map { Stratum(s, it) } }.shuffled(rnd).toMutableList()
        }
        val cursor = IntArray(perPool.size)
        while (out.size < n && perPool.any { it.isNotEmpty() }) {
            for ((i, strata) in perPool.withIndex()) {
                if (out.size >= n) break
                if (strata.isEmpty()) continue
                val k = cursor[i] % strata.size
                val st = strata[k]
                var added = false
                while (st.left.isNotEmpty() && !added) added = out.add("${st.subnet}.${st.left.removeAt(st.left.lastIndex)}:${st.port}")
                if (st.left.isEmpty()) strata.removeAt(k) else cursor[i] = k + 1
            }
        }
        return out.toList()
    }

    // ------------------------------------------------------------ the targets of a scan (0.18.2)

    /** MASQUE's base gateways a full scan asks first (.1 to .32, after the account's own), a quick scan's (.1 to .36). */
    const val PRIORITY_TAILS = 32
    const val QUICK_MASQUE_TAILS = 36
    /** A quick WireGuard scan of a single /24: this many different addresses (the account's own, .1, .2, .10, the rest spread), each on every port. */
    const val QUICK_WG_IPS = 24

    /**
     * Every target of one scan, every official port of every pool always in it (0.18.1's stage 0
     * dropped ports that did not answer a few base addresses at once, and with them healthy gateways):
     *  - full, a single /24 (162.159.192/193/195/197/198/199): all 254 addresses × every port, the
     *    account's gateway ([seedIp]) first, for MASQUE then .1 to .[PRIORITY_TAILS];
     *  - full, the anycast /22 (188.114.96.0/22): every one of its 1016 addresses once, the official
     *    anycast ports dealt in turn, so every address and every port is covered;
     *  - quick, MASQUE: .1 to .[QUICK_MASQUE_TAILS] (after the account's own) × every port;
     *  - quick, WireGuard /24: [QUICK_WG_IPS] spread addresses × every port;
     *  - quick, the anycast /22: every port on one address of each of its /24s.
     * The account's targets first, then the pools take turns, so a scan stopped early has touched all of them.
     */
    fun scanTargets(route: Route, proto: Proto, fast: Boolean, seedIp: String? = null, rnd: Random = Random(System.nanoTime())): List<String> =
        scanTargets(pools(route, proto), proto, fast, seedIp, rnd)

    fun scanTargets(pools: List<Pool>, proto: Proto, fast: Boolean, seedIp: String?, rnd: Random): List<String> {
        val seed = seedIp?.trim()?.takeIf { it.isNotBlank() && runCatching { ipToLong(it) }.isSuccess }
        val first = ArrayList<String>()
        val rest = ArrayList<List<String>>()
        for (pool in pools) {
            val (head, tail) = if (pool.subnets.size == 1) single(pool, proto, fast, seed, rnd) else wide(pool, fast, rnd)
            first += head
            rest += tail
        }
        return (first + interleave(rest)).distinct()
    }

    /** A single /24: (the targets that go first, the rest). */
    private fun single(pool: Pool, proto: Proto, fast: Boolean, seed: String?, rnd: Random): Pair<List<String>, List<String>> {
        val sub = pool.subnets.first()
        val own = listOfNotNull(seed?.takeIf { pool.contains(it) })
        fun on(ips: List<String>) = ips.flatMap { ip -> pool.ports.map { "$ip:$it" } }
        return if (proto != Proto.WG) {
            val tails = if (fast) QUICK_MASQUE_TAILS else PRIORITY_TAILS
            val head = on((own + (1..tails).map { "$sub.$it" }).distinct())
            if (fast) head to emptyList()
            else head to stratified(listOf(pool), size(listOf(pool)), null, rnd).filter { it !in head.toSet() }
        } else if (fast) {
            val base = (own + listOf(1, 2, 10).map { "$sub.$it" }).distinct()
            val spread = (1..254).map { "$sub.$it" }.filter { it !in base }.shuffled(rnd)
            on((base + spread).take(QUICK_WG_IPS)) to emptyList()
        } else {
            val head = on(own)
            head to stratified(listOf(pool), size(listOf(pool)), null, rnd).filter { it !in head.toSet() }
        }
    }

    /** The anycast /22: nothing goes first; full: every address once with the ports in turn; quick: every port once per /24. */
    private fun wide(pool: Pool, fast: Boolean, rnd: Random): Pair<List<String>, List<String>> {
        val ports = pool.ports.shuffled(rnd)
        if (fast) {
            val out = pool.subnets.flatMap { sub ->
                val ips = (1..254).shuffled(rnd)
                ports.mapIndexed { i, p -> "$sub.${ips[i % ips.size]}:$p" }
            }
            return emptyList<String>() to interleave(out.chunked(ports.size))
        }
        val ips = pool.subnets.flatMap { sub -> (1..254).map { "$sub.$it" } }.shuffled(rnd)
        return emptyList<String>() to ips.mapIndexed { i, ip -> "$ip:${ports[i % ports.size]}" }
    }

    /** One of each list in turn until all are used up. */
    fun <T> interleave(lists: List<List<T>>): List<T> {
        val out = ArrayList<T>(lists.sumOf { it.size })
        var i = 0
        while (true) {
            var any = false
            for (l in lists) if (i < l.size) { out += l[i]; any = true }
            if (!any) return out
            i++
        }
    }

    /** Every address:port pair of [pools]. */
    fun size(pools: List<Pool>): Int = pools.sumOf { it.subnets.size * 254 * it.ports.size }

    /**
     * Which pool a pasted endpoint belongs to, by its address alone, for the message that keeps the
     * pools apart: «WG عادی», «Masque عادی», «WG مسیر Z», «Masque مسیر Z», IPv6, or none.
     */
    fun homeOf(endpoint: String): String {
        val ip = endpoint.substringBeforeLast(':')
        if (ip.startsWith("[")) return "IPv6"
        return when {
            pools(Route.ZERO_TRUST, Proto.WG).any { it.contains(ip) } -> "استخر WG مسیر Z"
            pools(Route.ZERO_TRUST, Proto.H3).any { it.contains(ip) } -> "استخر Masque مسیر Z"
            PERSONAL_WG.any { it.contains(ip) } -> "استخر WG عادی"
            (PERSONAL_H3 + EXTRA_H3).any { it.contains(ip) } -> "استخر Masque عادی"
            else -> "بیرون از استخرهای WARP"
        }
    }

    fun ipToLong(ip: String): Long {
        val p = ip.split('.')
        require(p.size == 4) { "not an IPv4 address: $ip" }
        return p.fold(0L) { acc, s ->
            val v = s.toInt()
            require(v in 0..255 && s == v.toString()) { "not an IPv4 address: $ip" }
            (acc shl 8) or v.toLong()
        }
    }

    fun longToIp(v: Long): String = "${v ushr 24 and 255}.${v ushr 16 and 255}.${v ushr 8 and 255}.${v and 255}"
}
