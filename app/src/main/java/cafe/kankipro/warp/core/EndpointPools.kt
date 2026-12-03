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

    /**
     * MASQUE's real base gateways, tested before any random address: the account's own
     * (assigned_endpoint, [seedIp]) and .1 to .20 of each /24, on every port of the pool (the
     * ports stage 0 found open). For WireGuard nothing: its sample already starts with the seed.
     */
    fun priorityTargets(pools: List<Pool>, proto: Proto, seedIp: String?): List<String> {
        if (proto == Proto.WG) return emptyList()
        val out = LinkedHashSet<String>()
        for (pool in pools) {
            val ips = LinkedHashSet<String>()
            if (!seedIp.isNullOrBlank() && pool.contains(seedIp)) ips += seedIp
            for (sub in pool.subnets) for (t in 1..20) ips += "$sub.$t"
            for (ip in ips) for (p in pool.ports) out += "$ip:$p"
        }
        return out.toList()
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

    // ------------------------------------------------------------ stage 0: which ports are open here

    /**
     * The few addresses stage 0 asks on every port of their pool: the account's own gateway
     * ([seedIp]) in its pool, then .1, .2 and .10 of each /24 of a single-/24 pool, and .1 of each
     * /24 of a wider one (the anycast /22: four subnets × 53 ports is already 212 probes).
     */
    fun discoveryBases(pool: Pool, seedIp: String?): List<String> {
        val out = LinkedHashSet<String>()
        if (!seedIp.isNullOrBlank() && pool.contains(seedIp)) out += seedIp
        val tails = if (pool.subnets.size == 1) listOf(1, 2, 10) else listOf(1)
        for (s in pool.subnets) for (t in tails) out += "$s.$t"
        return out.toList()
    }

    /** Every (base, port) pair stage 0 probes, each pool on all of its own ports. */
    fun discoveryTargets(pools: List<Pool>, seedIp: String?): List<String> =
        pools.flatMap { pool -> discoveryBases(pool, seedIp).flatMap { ip -> pool.ports.map { "$ip:$it" } } }.distinct()

    /** The ports of [pool] some of [answered] («ip:port») came back on. */
    fun openPorts(pool: Pool, answered: Collection<String>): Set<Int> =
        answered.filter { pool.contains(it.substringBeforeLast(':')) }
            .mapNotNull { it.substringAfterLast(':').toIntOrNull() }.filter { it in pool.ports }.toSet()

    /**
     * The pools stage 1 scans: each on the ports stage 0 found open, a pool with none left out. When
     * nothing answered at all (the bases may just be down), every pool on every port, as before.
     */
    fun narrow(pools: List<Pool>, answered: Collection<String>): List<Pool> {
        val kept = pools.mapNotNull { p -> openPorts(p, answered).takeIf { it.isNotEmpty() }?.let { o -> Pool(p.cidr, p.ports.filter { it in o }) } }
        return kept.ifEmpty { pools }
    }

    /** Every address:port pair of [pools]. */
    fun size(pools: List<Pool>): Int = pools.sumOf { it.subnets.size * 254 * it.ports.size }

    /**
     * Stage 1's budget. Full: every address of a single-/24 pool on every port left (both official
     * WireGuard /24s, all of MASQUE's), a wider pool (the anycast /22) a balanced [WIDE_FULL]; quick:
     * [QUICK] balanced over all of them.
     */
    fun budget(pools: List<Pool>, fast: Boolean): Int =
        if (fast) minOf(size(pools), QUICK)
        else pools.sumOf { p -> if (p.subnets.size == 1) 254 * p.ports.size else minOf(p.subnets.size * 254 * p.ports.size, WIDE_FULL) }

    const val QUICK = 700
    const val WIDE_FULL = 1200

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
