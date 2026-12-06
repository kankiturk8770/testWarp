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
     *  - Zero Trust (route Z) MASQUE H3 and H2 (each its own list): 162.159.197.0/24 on [MASQUE_PORTS].
     */
    val PERSONAL_WG = PERSONAL_WG_RANGES.map { Pool(it, WG_PORTS) }
    val PERSONAL_MASQUE = listOf(Pool("162.159.198.0/24", MASQUE_PORTS))
    val ZT_WG = listOf(Pool("162.159.193.0/24", WG_PORTS, ZT_QUICK_PORTS))
    val ZT_MASQUE = listOf(Pool("162.159.197.0/24", MASQUE_PORTS))

    /** The pool of [route] and [proto]: route Z's MASQUE H3 and H2 share the team's 162.159.197.0/24 (H2 on TCP). */
    fun pools(route: Route, proto: Proto): List<Pool> = when (route) {
        Route.PERSONAL -> if (proto == Proto.WG) PERSONAL_WG else PERSONAL_MASQUE
        Route.ZERO_TRUST -> if (proto == Proto.WG) ZT_WG else ZT_MASQUE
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

    // ------------------------------------------------------------ the targets of a scan

    /** MASQUE's base gateways a full scan asks first (.1 to .32, after the account's own), a quick scan's (.1 to .36). */
    const val PRIORITY_TAILS = 32
    const val QUICK_MASQUE_TAILS = 36

    /**
     * HTTP/3 (0.20.1): only the head of a /24 answers (.1, .2 on the phone), so a quick scan is .1 to
     * .[H3_HEAD_TAILS] × all seven ports (112 targets), and a full one asks the same head first, then
     * the rest of the /24 until [H3_GIVE_UP] targets in a row gave no answer.
     */
    const val H3_HEAD_TAILS = 16
    const val H3_GIVE_UP = 60

    /**
     * How many WireGuard targets one scan sends, whatever number of /24s the user left on: the budget
     * is shared out evenly between them (0.19.0 sent 13 716 for one /24 and 1 016 for two).
     */
    const val FULL_WG_BUDGET = 6100
    const val QUICK_WG_BUDGET = 370

    /** Port discovery: each port of the pool is asked on this many addresses before the scan proper. */
    const val DISCOVERY_PER_PORT = 2

    /**
     * Port discovery, before the scan proper: every port of [pools] on [DISCOVERY_PER_PORT] addresses
     * (the account's own gateway [seedIp] first, then .1 of each /24, then random ones), the /24s dealt in
     * turn. The ports that answer are the ones [scanTargets] then spends its budget on.
     */
    fun discoveryTargets(pools: List<Pool>, seedIp: String?, rnd: Random): List<String> {
        if (pools.isEmpty()) return emptyList()
        val seed = seedIp?.trim()?.takeIf { s -> s.isNotBlank() && runCatching { ipToLong(s) }.isSuccess && pools.any { it.contains(s) } }
        val subs = pools.flatMap { p -> p.subnets.map { it to p } }
        val out = LinkedHashSet<String>()
        val ports = pools.flatMap { it.ports }.distinct()
        for ((k, port) in ports.withIndex()) {
            val homes = subs.filter { port in it.second.ports }
            if (homes.isEmpty()) continue
            val picks = ArrayList<String>()
            if (seed != null && pools.any { it.contains(seed) && port in it.ports }) picks += seed
            picks += "${homes[k % homes.size].first}.1"
            while (picks.distinct().size < DISCOVERY_PER_PORT) picks += "${homes[(k + picks.size) % homes.size].first}.${1 + rnd.nextInt(254)}"
            picks.distinct().take(DISCOVERY_PER_PORT).forEach { out += "$it:$port" }
        }
        return out.toList()
    }

    /**
     * Every target of one scan, on the ports of the pool that answered port discovery ([open]; none
     * known or none answered: every port of the pool):
     *  - MASQUE (one /24, seven ports, never narrowed by [open]): full = all 254 addresses × every port, the account's
     *    gateway ([seedIp]) first, then .1 to .[PRIORITY_TAILS] (H3: .[H3_HEAD_TAILS]); quick = .1 to
     *    .[QUICK_MASQUE_TAILS] × every port (H3: .1 to .[H3_HEAD_TAILS], 112 targets);
     *  - WireGuard (any number of /24s): [FULL_WG_BUDGET] targets (quick: [QUICK_WG_BUDGET]) shared evenly
     *    between the /24s; inside each /24 every address is asked once before any is asked twice, the
     *    ports in turn ([EndpointPools.WG_PRIORITY] first). A quick scan uses the pool's quick ports.
     * The account's targets first, then the /24s take turns, so a scan stopped early has touched all of them.
     */
    fun scanTargets(route: Route, proto: Proto, fast: Boolean, seedIp: String? = null, rnd: Random = Random(System.nanoTime()), open: Collection<Int>? = null): List<String> =
        scanTargets(pools(route, proto), proto, fast, seedIp, rnd, open)

    fun scanTargets(pools: List<Pool>, proto: Proto, fast: Boolean, seedIp: String?, rnd: Random, open: Collection<Int>? = null): List<String> {
        if (pools.isEmpty()) return emptyList()
        val (head, rest) = scanParts(pools, proto, fast, seedIp, rnd, open)
        return (head + rest).distinct()
    }

    /**
     * [scanTargets] in two parts: (the head every scan asks whole, the rest). Only a full HTTP/3 scan
     * has a rest that may end early ([H3_GIVE_UP]); for the others it is just the tail of the list.
     * MASQUE never drops a port by port discovery ([open] narrows WireGuard only): a busy gateway
     * may miss a probe or two, and 0.20.0 lost the healthy 8095 that way.
     */
    fun scanParts(pools: List<Pool>, proto: Proto, fast: Boolean, seedIp: String?, rnd: Random, open: Collection<Int>? = null): Pair<List<String>, List<String>> {
        val seed = seedIp?.trim()?.takeIf { it.isNotBlank() && runCatching { ipToLong(it) }.isSuccess }
        if (pools.isEmpty()) return emptyList<String>() to emptyList()
        val narrowed = pools.map { p ->
            val ports = if (fast) p.quickPorts else p.ports
            val keep = if (proto != Proto.WG) ports else open?.let { o -> ports.filter { it in o } }.orEmpty().ifEmpty { ports }
            Pool(p.cidr, keep)
        }
        if (proto == Proto.WG) return wg(narrowed, fast, seed, rnd) to emptyList()
        val first = ArrayList<String>()
        val rest = ArrayList<List<String>>()
        for (pool in narrowed) {
            val (head, tail) = masque(pool, proto, fast, seed, rnd)
            first += head
            rest += tail
        }
        val h = first.distinct()
        val seen = h.toSet()
        return h to interleave(rest).distinct().filter { it !in seen }
    }

    /** One MASQUE pool: (the targets that go first, the rest). */
    private fun masque(pool: Pool, proto: Proto, fast: Boolean, seed: String?, rnd: Random): Pair<List<String>, List<String>> {
        val own = listOfNotNull(seed?.takeIf { pool.contains(it) })
        val tails = when {
            proto == Proto.H3 -> H3_HEAD_TAILS
            fast -> QUICK_MASQUE_TAILS
            else -> PRIORITY_TAILS
        }
        val head = (own + pool.subnets.flatMap { sub -> (1..tails).map { "$sub.$it" } }).distinct().flatMap { ip -> pool.ports.map { "$ip:$it" } }
        if (fast) return head to emptyList()
        val seen = head.toSet()
        return head to stratified(listOf(pool), size(listOf(pool)), null, rnd).filter { it !in seen }
    }

    /** WireGuard: the budget shared between the /24s, each address once before any twice, the ports in turn. */
    private fun wg(pools: List<Pool>, fast: Boolean, seed: String?, rnd: Random): List<String> {
        val subs = pools.flatMap { p -> p.subnets.map { it to p } }
        val budget = if (fast) QUICK_WG_BUDGET else FULL_WG_BUDGET
        val own = seed?.takeIf { s -> pools.any { it.contains(s) } }
        val head = if (own == null) emptyList() else pools.first { it.contains(own) }.ports.map { "$own:$it" }
        val headSet = head.toSet()
        val share = maxOf(1, (budget - head.size) / subs.size.coerceAtLeast(1))
        val perSub = subs.map { (sub, pool) ->
            val ports = pool.ports.filter { it in WG_PRIORITY } + pool.ports.filter { it !in WG_PRIORITY }.shuffled(rnd)
            val ips = (1..254).shuffled(rnd)
            val all = ips.size * ports.size
            // pass r gives address i the port (i + r) mod ports: after |ports| passes every pair is asked once;
            // the account's own pairs are already in the head, so they do not take a place of the share
            generateSequence(0) { it + 1 }.take(all)
                .map { k -> val r = k / ips.size; val i = k % ips.size; "$sub.${ips[i]}:${ports[(i + r) % ports.size]}" }
                .filter { it !in headSet }.take(share).toList()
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
