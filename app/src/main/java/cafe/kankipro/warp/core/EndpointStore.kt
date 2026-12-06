package cafe.kankipro.warp.core

import android.content.Context
import android.net.ConnectivityManager
import android.net.NetworkCapabilities

/**
 * The five separate lists, one per pool (EndpointPools: its route's account and its tunnel's ranges
 * and ports), and nothing of another list ever goes in it. AWG and WG share one (an Amnezia scan
 * proves the gateway for plain WireGuard too). [legacy]: the keys that fed it before 0.19.0, when the
 * gamer kept lists of its own (merged in once by [EndpointStore.migrateLegacy]).
 */
enum class Category(val key: String, val route: Route, val proto: Proto, val legacy: List<String>) {
    WG("normal_wg", Route.PERSONAL, Proto.WG, listOf("game_normal_wg", "game_normal")),
    H3("normal_h3", Route.PERSONAL, Proto.H3, listOf("game_normal_h3", "game_h3")),
    H2("normal_h2", Route.PERSONAL, Proto.H2, emptyList()),
    Z_WG("game_z_wg", Route.ZERO_TRUST, Proto.WG, listOf("game_z")),
    Z_H3("game_z_h3", Route.ZERO_TRUST, Proto.H3, emptyList()),
    Z_H2("game_z_h2", Route.ZERO_TRUST, Proto.H2, emptyList());

    /** Whether [endpoint] belongs in this list (its pool's ranges and ports). */
    fun allows(endpoint: String): Boolean = EndpointPools.allows(route, proto, endpoint)

    val z: Boolean get() = route == Route.ZERO_TRUST

    /** The list's short name in the log (wg, h3, h2, z_wg, z_h3, z_h2); [key] stays the storage key. */
    val tag: String get() = name.lowercase()

    companion object {
        /** The list of [route] and [proto]. */
        fun of(route: Route, proto: Proto): Category = entries.first { it.route == route && it.proto == proto }

        /** The list a connection with [o] reads: its (outer) tunnel, on the Zero Trust route when Z-Core takes it. */
        fun of(o: Options): Category =
            of(if (o.zRoute) Route.ZERO_TRUST else Route.PERSONAL, Kanki.protoOf(o))
    }
}

/** Which kind of network a list belongs to: Wi-Fi (and anything wired) or mobile data. */
enum class NetKind(val key: String, val title: String) {
    WIFI("wifi", "وای‌فای"), MOBILE("mobile", "اینترنت همراه");

    companion object {
        fun of(ctx: Context): NetKind = runCatching {
            val cm = ctx.getSystemService(ConnectivityManager::class.java)
            // the phone's own networks, not the VPN this app may have up; Wi-Fi wins when both are there
            @Suppress("DEPRECATION")
            val real = cm.allNetworks.mapNotNull { cm.getNetworkCapabilities(it) }
                .filter { it.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN) && it.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET) }
            when {
                real.any { !it.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) } -> WIFI
                real.isNotEmpty() -> MOBILE
                cm.getNetworkCapabilities(cm.activeNetwork)?.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) == true -> MOBILE
                else -> WIFI
            }
        }.getOrDefault(WIFI)
    }
}

/**
 * One gateway of the reserve pool: alive on this network in a scan (it answered a real handshake),
 * with the round trip that scan measured and its city when known. No loss figure: it was not
 * measured five times like the top 50, so none is claimed.
 */
data class ReserveHit(val endpoint: String, val rttMs: Int, val colo: String = "") {
    val country: String get() = Colos.country(colo)

    /** As a row of a list: one live answer (samples 1, so no loss is claimed), or never measured (samples 0). */
    fun asHit(tag: String = ""): WgScan.Hit =
        WgScan.Hit(endpoint, rttMs, 0, 0, colo, verified = false, tag = tag, samples = if (rttMs >= EndpointStore.UNMEASURED_RTT) 0 else 1)
}

/**
 * Two layers per list and per kind of network, a few kilobytes each:
 *  - the top [TOP]: measured in three spaced rounds, loss at most [MAX_LOSS] %, ranked (Scanner.RANK);
 *    when fewer than [TOP] pass, the fastest live gateways of the reserve fill it up ([split]);
 *  - the reserve: every other gateway that answered in the same scan (up to [RESERVE_MAX], no
 *    repeats), fastest first, so connecting can walk it without scanning again.
 * A new scan moves both of the list it replaces to backup_ (one tap brings them back, [restoreBackup]).
 */
class EndpointStore(private val kv: Kv) {
    companion object {
        const val TOP = 50
        const val RESERVE_MAX = 3000
        /** A gateway losing more than this share of its samples is never saved as healthy: 2 answers of 3 rounds pass. */
        const val MAX_LOSS = 34
        /** The round trip a reserve row added by hand carries: none was measured, so it sorts last and shows «—». */
        const val UNMEASURED_RTT = 9999
        const val CUSTOM_MAX = 30
        private const val LEGACY = "game:"
        /** Every read-modify-write of the lists: the scan, connect and the screens all change them, each with its own store. */
        private val LOCK = Any()

        fun of(ctx: Context) = EndpointStore(SharedPrefsKv.of(ctx))

        fun encode(hits: List<WgScan.Hit>): String = hits.joinToString("\n") {
            listOf(it.endpoint, it.pingMs, it.jitterMs, it.lossPct, it.colo, if (it.verified) 1 else 0, it.tag, it.samples).joinToString(",")
        }

        fun decode(text: String?): List<WgScan.Hit> = text.orEmpty().lines().mapNotNull { l ->
            val p = l.split(',')
            if (p.size < 4) null else runCatching {
                WgScan.Hit(p[0], p[1].toInt(), p[2].toInt(), p[3].toInt(), p.getOrNull(4).orEmpty(),
                    p.getOrNull(5) == "1", p.getOrNull(6).orEmpty(), p.getOrNull(7)?.toIntOrNull() ?: Scanner.SAMPLES)
            }.getOrNull()
        }

        fun encodeReserve(r: List<ReserveHit>): String = r.joinToString("\n") { "${it.endpoint},${it.rttMs},${it.colo}" }

        fun decodeReserve(text: String?): List<ReserveHit> = text.orEmpty().lines().mapNotNull { l ->
            val p = l.split(',')
            if (p.size < 2) null else p[1].toIntOrNull()?.let { ReserveHit(p[0], it, p.getOrNull(2).orEmpty()) }
        }

        /** «wifi» or «cell:<operator>» (the network key) → the kind of network it is. */
        fun netOf(networkKey: String): NetKind = if (networkKey.startsWith("cell")) NetKind.MOBILE else NetKind.WIFI

        /**
         * What a scan's results become: the healthy ones (loss ≤ [MAX_LOSS]) ranked, the first [TOP]
         * on top, the rest of them and every other gateway that answered ([alive]) in the reserve,
         * fastest first, each endpoint once and only if [allowed] (the list's own pool). A gateway that
         * answered stage 1 but lost too much in stage 2 is never on top: it goes to the very end of the
         * reserve (alive once on this network; a connect walk tries it last). When fewer than [TOP] are
         * healthy, the fastest of the reserve that really answered and were not lossy (not ones added
         * by hand) move up until the top holds [TOP]. They come as one live answer each (samples 1: no
         * loss claimed), tagged [tag].
         */
        fun split(measured: List<WgScan.Hit>, alive: List<ReserveHit>, allowed: (String) -> Boolean = { true }, tag: String = ""): Pair<List<WgScan.Hit>, List<ReserveHit>> {
            val healthy = Scanner.rank(measured.filter { it.lossPct <= MAX_LOSS && allowed(it.endpoint) }).distinctBy { it.endpoint }
            val measuredTop = healthy.take(TOP)
            val sick = measured.filter { it.lossPct > MAX_LOSS }.map { it.endpoint }.toSet()
            val inTop = measuredTop.map { it.endpoint }.toSet()
            val overflow = healthy.drop(TOP).map { ReserveHit(it.endpoint, it.pingMs, it.colo) }
            val fine = (overflow + alive.sortedBy { it.rttMs })
                .filter { it.endpoint !in inTop && it.endpoint !in sick && allowed(it.endpoint) }
                .distinctBy { it.endpoint }.sortedBy { it.rttMs }
            val lossy = alive.filter { it.endpoint in sick && allowed(it.endpoint) }.distinctBy { it.endpoint }.sortedBy { it.rttMs }
            val fill = fine.filter { it.rttMs < UNMEASURED_RTT }.take((TOP - measuredTop.size).coerceAtLeast(0)).map { it.asHit(tag) }
            val promoted = fill.map { it.endpoint }.toSet()
            return (measuredTop + fill) to (fine.filter { it.endpoint !in promoted } + lossy).take(RESERVE_MAX)
        }
    }

    private fun tagOf(hits: List<WgScan.Hit>): String = hits.firstOrNull { it.tag.isNotBlank() }?.tag.orEmpty()

    private fun key(c: Category, n: NetKind) = "${c.key}@${n.key}"
    private fun reserveKey(c: Category, n: NetKind) = "reserve_${c.key}@${n.key}"
    private fun backupKey(c: Category, n: NetKind) = "backup_${c.key}@${n.key}"
    private fun backupReserveKey(c: Category, n: NetKind) = "backup_reserve_${c.key}@${n.key}"
    private fun selKey(c: Category, n: NetKind) = "sel_${c.key}@${n.key}"

    /** The top list, only what belongs to [c]'s pool (a line of another pool is never handed out). */
    fun list(c: Category, n: NetKind): List<WgScan.Hit> = decode(kv.get(key(c, n))).filter { c.allows(it.endpoint) }
    fun reserve(c: Category, n: NetKind): List<ReserveHit> = decodeReserve(kv.get(reserveKey(c, n))).filter { c.allows(it.endpoint) }
    fun backup(c: Category, n: NetKind): List<WgScan.Hit> = decode(kv.get(backupKey(c, n)))
    fun hasBackup(c: Category, n: NetKind): Boolean =
        !kv.get(backupKey(c, n)).isNullOrBlank() || !kv.get(backupReserveKey(c, n)).isNullOrBlank()

    /** The best of a list, or null. */
    fun best(c: Category, n: NetKind): WgScan.Hit? = list(c, n).firstOrNull()

    /**
     * A new scan of [c]: [measured] (stage 2) and [alive] (everything else that answered) become the
     * top and the reserve ([split]); the lists they replace become the backup. An empty scan changes nothing.
     */
    fun save(c: Category, n: NetKind, measured: List<WgScan.Hit>, alive: List<ReserveHit> = emptyList()): List<WgScan.Hit> { return synchronized(LOCK) {
            val (top, reserve) = split(measured, alive, c::allows, tagOf(measured))
            if (top.isEmpty() && reserve.isEmpty()) return list(c, n)
            val oldTop = kv.get(key(c, n))?.takeIf { it.isNotBlank() }
            val oldReserve = kv.get(reserveKey(c, n))?.takeIf { it.isNotBlank() }
            if (oldTop != null || oldReserve != null) {
                kv.put(backupKey(c, n), oldTop)
                kv.put(backupReserveKey(c, n), oldReserve)
            }
            kv.put(key(c, n), encode(top).ifBlank { null })
            kv.put(reserveKey(c, n), encodeReserve(reserve).ifBlank { null })
            return top
    } }

    /**
     * New gateways joining [c] without replacing it (a pasted list tested):
     * the healthy ones of [measured] are ranked in with the top list (the first [TOP] stay, the rest go
     * to the reserve), [alive] joins the reserve; the backup is not touched. Only [c]'s pool gets in.
     */
    fun merge(c: Category, n: NetKind, measured: List<WgScan.Hit>, alive: List<ReserveHit> = emptyList()): List<WgScan.Hit> { return synchronized(LOCK) {
            val fresh = measured.filter { c.allows(it.endpoint) }
            val freshEps = fresh.map { it.endpoint }.toSet()
            val old = list(c, n).filter { it.endpoint !in freshEps }
            val (top, reserve) = split(fresh + old, alive + reserve(c, n), c::allows, tagOf(fresh + old))
            kv.put(key(c, n), encode(top).ifBlank { null })
            kv.put(reserveKey(c, n), encodeReserve(reserve).ifBlank { null })
            return top
    } }

    /**
     * «افزودن مستقیم به لیست» / «افزودن فوری و اتصال»: [endpoints] join [c]'s top list as they are, never
     * probed (samples 0: no ping and no loss is shown or claimed for them); connect walks them like the
     * others. At the end of the top list, or with [front] at its head (what the top cannot hold then
     * moves to the reserve's front). Those outside [c]'s pool are skipped; with [front] ones already
     * there move up, otherwise they are skipped. The number added or moved.
     */
    fun addUnmeasured(c: Category, n: NetKind, endpoints: List<String>, front: Boolean = false): Int { return synchronized(LOCK) {
            val top = list(c, n)
            val res = reserve(c, n)
            val have = top.map { it.endpoint }.toSet() + res.map { it.endpoint }
            val add = endpoints.filter { c.allows(it) && (front || it !in have) }.distinct()
            if (add.isEmpty()) return 0
            if (front) {
                val known = top.associateBy { it.endpoint }
                val fromRes = res.associateBy { it.endpoint }
                val head = add.map { ep -> known[ep] ?: fromRes[ep]?.asHit() ?: WgScan.Hit(ep, UNMEASURED_RTT, 0, 0, samples = 0) }
                val all = head + top.filter { it.endpoint !in add }
                kv.put(key(c, n), encode(all.take(TOP)))
                val spill = all.drop(TOP).map { ReserveHit(it.endpoint, it.pingMs, it.colo) }
                kv.put(reserveKey(c, n), encodeReserve((spill + res.filter { it.endpoint !in add }).distinctBy { it.endpoint }.take(RESERVE_MAX)).ifBlank { null })
                return add.size
            }
            val room = (TOP - top.size).coerceAtLeast(0)
            val toTop = add.take(room).map { WgScan.Hit(it, UNMEASURED_RTT, 0, 0, samples = 0) }
            val toReserve = add.drop(room).map { ReserveHit(it, UNMEASURED_RTT) }
            kv.put(key(c, n), encode(top + toTop))
            if (toReserve.isNotEmpty()) kv.put(reserveKey(c, n), encodeReserve((res + toReserve).take(RESERVE_MAX)))
            return add.size
    } }

    /**
     * [endpoint] carried a real connection: to the front of the top list. From the reserve it comes
     * with what is known of it: the round trip the connection measured ([pingMs]), one sample, so no
     * loss is claimed for it (WgScan.Hit.samples = 1). The top keeps at most [TOP]; the last one
     * moves to the reserve's front. One already in the top but never measured (added by hand) takes
     * the connection's round trip the same way.
     */
    fun promote(c: Category, n: NetKind, endpoint: String, pingMs: Int? = null, colo: String = ""): List<WgScan.Hit> { return synchronized(LOCK) {
            if (!c.allows(endpoint)) return list(c, n)
            val top = list(c, n)
            val res = reserve(c, n)
            val hit = top.firstOrNull { it.endpoint == endpoint }?.let { t ->
                // one added by hand carries what this connection measured now (the rest stays as it was)
                if (t.samples > 0) t else t.copy(pingMs = pingMs ?: t.pingMs, colo = colo.ifBlank { t.colo }, verified = true, samples = 1)
            }
                ?: res.firstOrNull { it.endpoint == endpoint }?.let { r ->
                    WgScan.Hit(endpoint, pingMs ?: r.rttMs, 0, 0, colo.ifBlank { r.colo }, verified = true, tag = "", samples = 1)
                }
                ?: WgScan.Hit(endpoint, pingMs ?: 0, 0, 0, colo, verified = true, samples = 1)
            val newTop = listOf(hit) + top.filter { it.endpoint != endpoint }
            val keep = newTop.take(TOP)
            val spill = newTop.drop(TOP).map { ReserveHit(it.endpoint, it.pingMs, it.colo) }
            kv.put(key(c, n), encode(keep))
            kv.put(reserveKey(c, n), encodeReserve((spill + res.filter { it.endpoint != endpoint }).distinctBy { it.endpoint }.take(RESERVE_MAX)).ifBlank { null })
            return keep
    } }

    /**
     * «تست پینگ»: a fresh round trip for each of [asked] that answered ([answered]); one of the top that did
     * not answer keeps its place in the list but shows no ping (UNMEASURED_RTT), so it sorts after the live
     * ones (one silent try never removes it). A reserve gateway that answered joins the top with its new
     * ping (one sample: no loss is claimed). The top is then sorted by the fresh ping, at most [TOP]; what
     * it cannot hold goes to the reserve's front. Only [c]'s pool.
     */
    fun refreshPings(c: Category, n: NetKind, asked: Collection<String>, answered: Map<String, Int>): List<WgScan.Hit> { return synchronized(LOCK) {
        val askedSet = asked.toSet()
        val top = list(c, n)
        val res = reserve(c, n)
        val inTop = top.map { it.endpoint }.toSet()
        val updated = top.map { h ->
            when {
                h.endpoint in answered -> h.copy(pingMs = answered.getValue(h.endpoint), samples = maxOf(h.samples, 1))
                h.endpoint in askedSet -> h.copy(pingMs = UNMEASURED_RTT)
                else -> h
            }
        }
        val joined = res.filter { it.endpoint in answered && it.endpoint !in inTop && c.allows(it.endpoint) }
            .map { WgScan.Hit(it.endpoint, answered.getValue(it.endpoint), 0, 0, it.colo, samples = 1) }
        val sorted = (updated + joined).sortedBy { it.pingMs }
        val keep = sorted.take(TOP)
        val spill = sorted.drop(TOP).map { ReserveHit(it.endpoint, it.pingMs, it.colo) }
        val moved = joined.map { it.endpoint }.toSet()
        kv.put(key(c, n), encode(keep).ifBlank { null })
        kv.put(reserveKey(c, n), encodeReserve((spill + res.filter { it.endpoint !in moved }).distinctBy { it.endpoint }.take(RESERVE_MAX)).ifBlank { null })
        return keep
    } }

    /**
     * [endpoints] were tried and did not carry a connection: out of the top, to the very end of the
     * reserve (still alive in the last scan, maybe only blocked now), so the next walk tries them last.
     */
    fun demote(c: Category, n: NetKind, endpoints: Collection<String>) { synchronized(LOCK) {
            if (endpoints.isEmpty()) return
            val bad = endpoints.toSet()
            val top = list(c, n)
            val res = reserve(c, n)
            val moved = top.filter { it.endpoint in bad }.map { ReserveHit(it.endpoint, it.pingMs, it.colo) } +
                res.filter { it.endpoint in bad }
            kv.put(key(c, n), encode(top.filter { it.endpoint !in bad }).ifBlank { null })
            kv.put(reserveKey(c, n), encodeReserve((res.filter { it.endpoint !in bad } + moved).distinctBy { it.endpoint }.take(RESERVE_MAX)).ifBlank { null })
            if (selected(c, n) in bad) select(c, n, null)
    } }

    /** Takes [endpoints] out of both layers for good (a gateway the core refused: wrong key, no request through it). */
    fun drop(c: Category, n: NetKind, endpoints: Collection<String>) { synchronized(LOCK) {
            val bad = endpoints.toSet()
            kv.put(key(c, n), encode(list(c, n).filter { it.endpoint !in bad }).ifBlank { null })
            kv.put(reserveKey(c, n), encodeReserve(reserve(c, n).filter { it.endpoint !in bad }).ifBlank { null })
    } }

    /** The server the user picked for [c] (from its list or its own servers): connect tries that one first. */
    fun selected(c: Category, n: NetKind): String? =
        kv.get(selKey(c, n))?.takeIf { it.isNotBlank() && (c.allows(it) || custom(c).any { s -> s.endpoint == it }) }

    fun select(c: Category, n: NetKind, endpoint: String?) { synchronized(LOCK) {
            kv.put(selKey(c, n), endpoint?.takeIf { c.allows(it) || custom(c).any { s -> s.endpoint == it } })
    } }

    // ---------------------------------------------------------------- the user's own servers

    private fun customKey(c: Category) = "custom_${c.key}"

    /** «افزودن دلخواه»: servers typed by hand for [c], any network, any address (the user's own clean IPs). */
    fun custom(c: Category): List<CustomServer> = kv.get(customKey(c)).orEmpty().lines().mapNotNull { CustomServer.decode(it) }

    /** Adds (or renames) [s] at the head of [c]'s own servers; at most [CUSTOM_MAX]. */
    fun addCustom(c: Category, s: CustomServer) { synchronized(LOCK) {
            val all = listOf(s) + custom(c).filter { it.endpoint != s.endpoint }
            kv.put(customKey(c), all.take(CUSTOM_MAX).joinToString("\n") { it.encode() })
    } }

    fun removeCustom(c: Category, n: NetKind, endpoint: String) { synchronized(LOCK) {
            kv.put(customKey(c), custom(c).filter { it.endpoint != endpoint }.joinToString("\n") { it.encode() }.ifBlank { null })
            if (kv.get(selKey(c, n)) == endpoint) kv.put(selKey(c, n), null)
    } }

    // ---------------------------------------------------------------- the ranges a scan covers

    private fun rangesKey(c: Category) = "ranges_${c.key}"

    /** The ranges of [c]'s pool the user left on for scanning (all of them unless some were turned off). */
    fun ranges(c: Category): List<String> {
        val all = EndpointPools.pools(c.route, c.proto).map { it.cidr }
        val off = kv.get(rangesKey(c)).orEmpty().split(',').filter { it.isNotBlank() }.toSet()
        return all.filter { it !in off }.ifEmpty { all }
    }

    /** Keeps [on] (at least one of [c]'s ranges; none means all). */
    fun setRanges(c: Category, on: Collection<String>) { synchronized(LOCK) {
            val all = EndpointPools.pools(c.route, c.proto).map { it.cidr }
            val off = all.filter { it !in on }
            kv.put(rangesKey(c), if (off.size == all.size) null else off.joinToString(",").ifBlank { null })
    } }

    /** Swaps the lists and their backup, so a restore can itself be undone. False when there is no backup. */
    fun restoreBackup(c: Category, n: NetKind): Boolean { return synchronized(LOCK) {
            if (!hasBackup(c, n)) return false
            val top = kv.get(key(c, n)); val res = kv.get(reserveKey(c, n))
            kv.put(key(c, n), kv.get(backupKey(c, n)))
            kv.put(reserveKey(c, n), kv.get(backupReserveKey(c, n)))
            kv.put(backupKey(c, n), top?.takeIf { it.isNotBlank() })
            kv.put(backupReserveKey(c, n), res?.takeIf { it.isNotBlank() })
            return true
    } }

    /** Empties the top list and the reserve of [c] (the backup stays). */
    fun clearCategory(c: Category, n: NetKind) { synchronized(LOCK) {
            kv.put(key(c, n), null); kv.put(reserveKey(c, n), null); kv.put(selKey(c, n), null)
    } }

    fun clearBackup(c: Category, n: NetKind) { synchronized(LOCK) {
            kv.put(backupKey(c, n), null); kv.put(backupReserveKey(c, n), null)
    } }

    /** Every reserve gateway saved, all lists and both kinds of network. */
    fun reserveCount(): Int = Category.entries.sumOf { c -> NetKind.entries.sumOf { n -> reserve(c, n).size } }

    /** The size of every backup, in bytes as stored. */
    fun backupBytes(): Int = kv.keys().filter { it.startsWith("backup_") }.sumOf { kv.get(it)?.toByteArray()?.size ?: 0 }

    fun clearAllReserves() = synchronized(LOCK) { kv.keys().filter { it.startsWith("reserve_") }.forEach { kv.put(it, null) } }
    fun clearAllBackups() = synchronized(LOCK) { kv.keys().filter { it.startsWith("backup_") }.forEach { kv.put(it, null) } }

    /**
     * Once: the lists that fed one pool in older versions (the gamer's own lists of 0.16–0.18, and the
     * «game:<network>» lists before them) are ranked into the pool's single list; only what belongs to
     * its pool goes in. The old keys, their backups and their picked server are removed.
     */
    fun migrateLegacy() { synchronized(LOCK) {
            for (c in Category.entries) for (old in c.legacy) for (n in NetKind.entries) {
                val top = kv.get("$old@${n.key}")
                val res = kv.get("reserve_$old@${n.key}")
                if (top != null || res != null) {
                    val hits = decode(top).filter { c.allows(it.endpoint) && it.lossPct <= MAX_LOSS }
                    merge(c, n, hits, decodeReserve(res).filter { c.allows(it.endpoint) })
                }
                listOf("$old@${n.key}", "reserve_$old@${n.key}", "backup_$old@${n.key}", "backup_reserve_$old@${n.key}", "sel_$old@${n.key}")
                    .forEach { if (kv.get(it) != null) kv.put(it, null) }
            }
            val old = kv.keys().filter { it.startsWith(LEGACY) }
            if (old.isEmpty()) return
            for (n in NetKind.entries) {
                val mine = old.filter { (it.removePrefix(LEGACY).startsWith("cell")) == (n == NetKind.MOBILE) }
                val hits = mine.flatMap { decode(kv.get(it)) }.filter { Category.WG.allows(it.endpoint) && it.lossPct <= MAX_LOSS }
                if (hits.isNotEmpty()) merge(Category.WG, n, hits)
            }
            old.forEach { kv.put(it, null) }
    } }
}

/** A server the user typed for a list: «ip:port» and an optional name or country code. */
data class CustomServer(val endpoint: String, val name: String = "") {
    /** The two-letter country when [name] is one («DE»), for its flag. */
    val country: String get() = name.trim().uppercase().takeIf { it.length == 2 && it.all { c -> c in 'A'..'Z' } }.orEmpty()

    fun encode(): String = "$endpoint,${name.replace(',', ' ').replace('\n', ' ').trim()}"

    companion object {
        fun decode(line: String): CustomServer? {
            val ep = line.substringBefore(',').trim()
            return if (parse(ep) == null) null else CustomServer(ep, line.substringAfter(',', "").trim())
        }

        /**
         * «ip:port» from what was typed: an IPv4 or IPv6 address and a port 1..65535, else null.
         * IPv6 comes back bracketed («[2606:4700::1]:443»).
         */
        fun parse(ip: String, port: String): String? {
            val p = port.trim().toIntOrNull()?.takeIf { it in 1..65535 } ?: return null
            val a = ip.trim().removePrefix("[").removeSuffix("]")
            return when {
                // a server is never 0.x, loopback, multicast or broadcast
                IpCheck.isUsableIpv4(a) -> "$a:$p"
                IpCheck.isUsableIpv6(a) -> "[${a.lowercase()}]:$p"
                else -> null
            }
        }

        fun parse(endpoint: String): String? {
            val e = endpoint.trim()
            if (e.startsWith("[")) return parse(e.substringBefore(']'), e.substringAfter("]:", ""))
            if (e.count { it == ':' } != 1) return null
            return parse(e.substringBefore(':'), e.substringAfter(':'))
        }
    }
}
