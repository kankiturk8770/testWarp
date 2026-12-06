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
data class Pool(val cidr: String, val ports: List<Int>, val quickPorts: List<Int> = ports) {
    private val base: Long = EndpointPools.ipToLong(cidr.substringBefore('/'))
    private val bits: Int = cidr.substringAfter('/').toInt()

    init {
        require(bits in 16..24) { "pool $cidr: only /16 to /24 ranges" }
        require(base and ((1L shl (32 - bits)) - 1) == 0L) { "pool $cidr is not aligned to its prefix" }
        require(ports.isNotEmpty())
        require(ports.containsAll(quickPorts))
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
 * Trust one's. The ranges and Cloudflare's 54 WireGuard ports are the ones the project owner gave
 * (0.18.5); the core's own defaults (core/scan.go ScanPrefixesWG / ScanPortsWG) are the same.
 */
object EndpointPools {
    /**
     * WireGuard / Amnezia: Cloudflare's 54 WireGuard ports, the same on every range, the personal
     * account's and the team's. [WG_PRIORITY] first (2408, 500, 1701, 4500 and the three that reach
     * Baku from Iran with no loss: 1387, 3854, 7156), the rest after them in order.
     */
    val WG_PRIORITY = listOf(2408, 500, 1701, 4500, 1387, 3854, 7156)
    val WG_PORTS = WG_PRIORITY + listOf(
        854, 859, 864, 878, 880, 890, 891, 894, 903, 908, 928, 934, 939, 942, 943, 945, 946, 955, 968, 987, 988,
        1002, 1010, 1014, 1018, 1070, 1074, 1180, 1843, 2371, 2506, 3138, 3476, 3581, 4177, 4198, 4233,
        5279, 5956, 7103, 7152, 7281, 7559, 8319, 8742, 8854, 8886,
    )
    /** The ports of a quick scan of route Z's WireGuard pool. */
    val ZT_QUICK_PORTS = listOf(2408, 500, 1701, 4500)
    /** MASQUE (H3 and H2 alike: H2 answers on 4443 too): the same seven ports, the personal account's and the team's. */
    val MASQUE_PORTS = listOf(443, 500, 1701, 4500, 4443, 8443, 8095)

    /** The twelve /24s of the personal WireGuard pool. */
    val PERSONAL_WG_RANGES = listOf(
        "162.159.192.0/24", "162.159.195.0/24", "162.159.204.0/24",
        "188.114.96.0/24", "188.114.97.0/24", "188.114.98.0/24", "188.114.99.0/24",
        "8.6.112.0/24", "8.34.208.0/24", "8.35.211.0/24", "8.39.125.0/24", "8.47.69.0/24",
    )

    /**
     * The four pools, nothing else and never mixed: an address of one is refused by the others in
     * the scanner, the saved lists, a .txt import and an export alike.
     *  - personal WireGuard / Amnezia (AWG and WG share it): the twelve /24s of [PERSONAL_WG_RANGES] on [WG_PORTS];
     *  - personal MASQUE H3 and H2 (each its own list): 162.159.198.0/24 on [MASQUE_PORTS];
     *  - Zero Trust (route Z) WireGuard / Amnezia: 162.159.193.0/24 on [WG_PORTS] (quick scan: [ZT_QUICK_PORTS]);
     *  - Zero Trust (route Z) MASQUE H3: 162.159.197.0/24 on [MASQUE_PORTS].
     */
    val PERSONAL_WG = PERSONAL_WG_RANGES.map { Pool(it, WG_PORTS) }
    val PERSONAL_MASQUE = listOf(Pool("162.159.198.0/24", MASQUE_PORTS))
    val ZT_WG = listOf(Pool("162.159.193.0/24", WG_PORTS, ZT_QUICK_PORTS))
    val ZT_MASQUE = listOf(Pool("162.159.197.0/24", MASQUE_PORTS))

    /** The pool of [route] and [proto]; route Z has no MASQUE H2, so none. */
    fun pools(route: Route, proto: Proto): List<Pool> = when (route) {
        Route.PERSONAL -> if (proto == Proto.WG) PERSONAL_WG else PERSONAL_MASQUE
        Route.ZERO_TRUST -> when (proto) { Proto.WG -> ZT_WG; Proto.H3 -> ZT_MASQUE; Proto.H2 -> emptyList() }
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
        if (pools.isEmpty()) return emptyList()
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
    /** A quick WireGuard scan of a single /24 (route Z): this many different addresses (the account's own, .1, .2, .10, the rest spread), each on the quick ports. */
    const val QUICK_WG_IPS = 24
    /** A quick scan of the twelve personal /24s: each port outside [WG_PRIORITY] on this many different (/24, address) pairs. */
    const val QUICK_WIDE_PER_PORT = 6

    /**
     * Every target of one scan, every port of the pool in it:
     *  - MASQUE (one /24, seven ports): full = all 254 addresses × every port, the account's
     *    gateway ([seedIp]) first, then .1 to .[PRIORITY_TAILS]; quick = .1 to .[QUICK_MASQUE_TAILS] × every port;
     *  - WireGuard, one /24 (route Z): full = all 254 addresses × all 54 ports, every address on
     *    [WG_PRIORITY] before any other port (13 716 targets); quick = [QUICK_WG_IPS] addresses × the
     *    pool's quick ports;
     *  - WireGuard, several /24s (the personal pool, 12 × 254 × 54 ≈ 165 000 pairs, which no phone
     *    probes in minutes): full = every address of every /24 twice, once on a [WG_PRIORITY] port and once
     *    on one of the other 47, both dealt in turn, so every (/24, port) pair is asked several times
     *    (≈ 6 100 targets); quick = every /24 on each [WG_PRIORITY] port plus each other port on
     *    [QUICK_WIDE_PER_PORT] (/24, address) pairs (≈ 370 targets).
     * The account's targets first, then the ranges take turns, so a scan stopped early has touched all of them.
     */
    fun scanTargets(route: Route, proto: Proto, fast: Boolean, seedIp: String? = null, rnd: Random = Random(System.nanoTime())): List<String> =
        scanTargets(pools(route, proto), proto, fast, seedIp, rnd)

    fun scanTargets(pools: List<Pool>, proto: Proto, fast: Boolean, seedIp: String?, rnd: Random): List<String> {
        val seed = seedIp?.trim()?.takeIf { it.isNotBlank() && runCatching { ipToLong(it) }.isSuccess }
        if (pools.isEmpty()) return emptyList()
        if (proto == Proto.WG && pools.size > 1) return wideWg(pools, fast, seed, rnd)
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
        fun on(ips: List<String>, ports: List<Int> = pool.ports) = ips.flatMap { ip -> ports.map { "$ip:$it" } }
        return if (proto != Proto.WG) {
            val tails = if (fast) QUICK_MASQUE_TAILS else PRIORITY_TAILS
            val head = on((own + (1..tails).map { "$sub.$it" }).distinct())
            if (fast) head to emptyList()
            else head to stratified(listOf(pool), size(listOf(pool)), null, rnd).filter { it !in head.toSet() }
        } else if (fast) {
            val base = (own + listOf(1, 2, 10).map { "$sub.$it" }).distinct()
            val spread = (1..254).map { "$sub.$it" }.filter { it !in base }.shuffled(rnd)
            on((base + spread).take(QUICK_WG_IPS), pool.quickPorts) to emptyList()
        } else {
            val head = on(own)
            val first = pool.ports.filter { it in WG_PRIORITY }
            val later = pool.ports - first.toSet()
            val seen = head.toSet()
            fun pass(ports: List<Int>) = if (ports.isEmpty()) emptyList()
            else stratified(listOf(Pool(pool.cidr, ports)), 254 * ports.size, null, rnd).filter { it !in seen }
            head to pass(first) + pass(later)
        }
    }

    /** A pool wider than one /24 given by hand: every address once with the ports in turn; quick: every port once per /24. */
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

    /** The personal WireGuard pool's twelve /24s (see [scanTargets]). */
    private fun wideWg(pools: List<Pool>, fast: Boolean, seed: String?, rnd: Random): List<String> {
        val subs = pools.flatMap { p -> p.subnets.map { it to p } }
        val own = seed?.takeIf { s -> pools.any { it.contains(s) } }
        val head = if (own == null) emptyList() else pools.first { it.contains(own) }.ports.map { "$own:$it" }
        val allPorts = pools.flatMap { it.ports }.distinct()
        val first = allPorts.filter { it in WG_PRIORITY }
        val later = allPorts - first.toSet()
        val perSub = ArrayList<List<String>>()
        if (fast) {
            // every /24 on each priority port, at a different address each
            for ((sub, pool) in subs) {
                val ips = (1..254).shuffled(rnd)
                perSub += first.filter { it in pool.ports }.mapIndexed { i, p -> "$sub.${ips[i]}:$p" }
            }
            // each other port on QUICK_WIDE_PER_PORT different (/24, address) pairs, the /24s dealt in turn
            val order = subs.shuffled(rnd)
            var k = 0
            val extra = ArrayList<String>()
            for (p in later.shuffled(rnd)) repeat(QUICK_WIDE_PER_PORT) {
                val (sub, pool) = order[k++ % order.size]
                if (p in pool.ports) extra += "$sub.${1 + rnd.nextInt(254)}:$p"
            }
            return (head + interleave(perSub) + extra).distinct()
        }
        val offset = rnd.nextInt(maxOf(1, later.size))
        for ((sub, pool) in subs) {
            val a = first.filter { it in pool.ports }.shuffled(rnd)
            val b = later.filter { it in pool.ports }
            val ips = (1..254).shuffled(rnd)
            perSub += ips.flatMapIndexed { i, t ->
                listOfNotNull(a.getOrNull(i % maxOf(1, a.size))?.let { "$sub.$t:$it" }, b.getOrNull((i + offset) % maxOf(1, b.size))?.let { "$sub.$t:$it" })
            }
        }
        return (head + interleave(perSub)).distinct()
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
            ZT_WG.any { it.contains(ip) } -> "استخر WG مسیر Z"
            ZT_MASQUE.any { it.contains(ip) } -> "استخر Masque مسیر Z"
            PERSONAL_WG.any { it.contains(ip) } -> "استخر WG عادی"
            PERSONAL_MASQUE.any { it.contains(ip) } -> "استخر Masque عادی"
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
