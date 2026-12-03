package cafe.kankipro.warp.core

import android.content.Context
import android.net.ConnectivityManager
import android.net.NetworkCapabilities

/**
 * The seven separate lists of gateways, one per use. Each one is a single pool (EndpointPools: its
 * route's account and its tunnel's ranges and ports) and nothing of another list ever goes in it:
 * the normal user's, the gamer's on personal WARP, and the gamer's on the Zero Trust route («مسیر Z»).
 * [legacy] is the key the same list had in 0.16.0 (moved over once by [EndpointStore.migrateLegacy]).
 */
enum class Category(val key: String, val route: Route, val proto: Proto, val gamer: Boolean, val legacy: String? = null) {
    NORMAL_WG("normal_wg", Route.PERSONAL, Proto.WG, false),
    NORMAL_H3("normal_h3", Route.PERSONAL, Proto.H3, false),
    NORMAL_H2("normal_h2", Route.PERSONAL, Proto.H2, false),
    GAME_NORMAL_WG("game_normal_wg", Route.PERSONAL, Proto.WG, true, "game_normal"),
    GAME_NORMAL_H3("game_normal_h3", Route.PERSONAL, Proto.H3, true, "game_h3"),
    GAME_Z_WG("game_z_wg", Route.ZERO_TRUST, Proto.WG, true, "game_z"),
    GAME_Z_H3("game_z_h3", Route.ZERO_TRUST, Proto.H3, true);

    /** Whether [endpoint] belongs in this list (its pool's ranges and ports). */
    fun allows(endpoint: String): Boolean = EndpointPools.allows(route, proto, endpoint)

    companion object {
        /** The normal user's list for [t] (Gool's outer hop is MASQUE over QUIC, MIM's too). */
        fun normal(t: Transport): Category? = when (Proto.of(t)) {
            Proto.WG -> NORMAL_WG
            Proto.H3 -> NORMAL_H3
            Proto.H2 -> NORMAL_H2
            null -> null
        }

        /** The gamer's list: engine [t] (WireGuard and Amnezia share one), on the Zero Trust route or not. */
        fun gamer(t: Transport, z: Boolean): Category {
            val h3 = t == Transport.MASQUE_H3
            return when {
                z && h3 -> GAME_Z_H3
                z -> GAME_Z_WG
                h3 -> GAME_NORMAL_H3
                else -> GAME_NORMAL_WG
            }
        }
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
        private const val LEGACY = "game:"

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
         * fastest first, each endpoint once and only if [allowed] (the list's own pool). When fewer
         * than [TOP] are healthy, the fastest of the reserve that really answered (not ones added by
         * hand) move up until the top holds [TOP]: the top list is never empty while live gateways
         * are known. They come as one live answer each (samples 1: no loss claimed), tagged [tag].
         */
        fun split(measured: List<WgScan.Hit>, alive: List<ReserveHit>, allowed: (String) -> Boolean = { true }, tag: String = ""): Pair<List<WgScan.Hit>, List<ReserveHit>> {
            val healthy = Scanner.rank(measured.filter { it.lossPct <= MAX_LOSS && allowed(it.endpoint) }).distinctBy { it.endpoint }
            val measuredTop = healthy.take(TOP)
            val sick = measured.filter { it.lossPct > MAX_LOSS }.map { it.endpoint }.toSet()
            val inTop = measuredTop.map { it.endpoint }.toSet()
            val overflow = healthy.drop(TOP).map { ReserveHit(it.endpoint, it.pingMs, it.colo) }
            val pool = (overflow + alive.sortedBy { it.rttMs })
                .filter { it.endpoint !in inTop && it.endpoint !in sick && allowed(it.endpoint) }
                .distinctBy { it.endpoint }.sortedBy { it.rttMs }
            val fill = pool.filter { it.rttMs < UNMEASURED_RTT }.take((TOP - measuredTop.size).coerceAtLeast(0)).map { it.asHit(tag) }
            val promoted = fill.map { it.endpoint }.toSet()
            return (measuredTop + fill) to pool.filter { it.endpoint !in promoted }.take(RESERVE_MAX)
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
    fun save(c: Category, n: NetKind, measured: List<WgScan.Hit>, alive: List<ReserveHit> = emptyList()): List<WgScan.Hit> {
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
    }

    /**
     * New gateways joining [c] without replacing it (a pasted list tested, or the gamer's quick fill):
     * the healthy ones of [measured] are ranked in with the top list (the first [TOP] stay, the rest go
     * to the reserve), [alive] joins the reserve; the backup is not touched. Only [c]'s pool gets in.
     */
    fun merge(c: Category, n: NetKind, measured: List<WgScan.Hit>, alive: List<ReserveHit> = emptyList()): List<WgScan.Hit> {
        val fresh = measured.filter { c.allows(it.endpoint) }
        val freshEps = fresh.map { it.endpoint }.toSet()
        val old = list(c, n).filter { it.endpoint !in freshEps }
        val (top, reserve) = split(fresh + old, alive + reserve(c, n), c::allows, tagOf(fresh + old))
        kv.put(key(c, n), encode(top).ifBlank { null })
        kv.put(reserveKey(c, n), encodeReserve(reserve).ifBlank { null })
        return top
    }

    /**
     * «افزودن مستقیم به لیست» / «افزودن فوری و اتصال»: [endpoints] join [c]'s top list as they are, never
     * probed (samples 0: no ping and no loss is shown or claimed for them); connect walks them like the
     * others. At the end of the top list, or with [front] at its head (what the top cannot hold then
     * moves to the reserve's front). Those outside [c]'s pool are skipped; with [front] ones already
     * there move up, otherwise they are skipped. The number added or moved.
     */
    fun addUnmeasured(c: Category, n: NetKind, endpoints: List<String>, front: Boolean = false): Int {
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
    }

    /**
     * [endpoint] carried a real connection: to the front of the top list. From the reserve it comes
     * with what is known of it: the round trip the connection measured ([pingMs]), one sample, so no
     * loss is claimed for it (WgScan.Hit.samples = 1). The top keeps at most [TOP]; the last one
     * moves to the reserve's front.
     */
    fun promote(c: Category, n: NetKind, endpoint: String, pingMs: Int? = null, colo: String = ""): List<WgScan.Hit> {
        if (!c.allows(endpoint)) return list(c, n)
        val top = list(c, n)
        val res = reserve(c, n)
        val hit = top.firstOrNull { it.endpoint == endpoint }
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
    }

    /**
     * [endpoints] were tried and did not carry a connection: out of the top, to the very end of the
     * reserve (still alive in the last scan, maybe only blocked now), so the next walk tries them last.
     */
    fun demote(c: Category, n: NetKind, endpoints: Collection<String>) {
        if (endpoints.isEmpty()) return
        val bad = endpoints.toSet()
        val top = list(c, n)
        val res = reserve(c, n)
        val moved = top.filter { it.endpoint in bad }.map { ReserveHit(it.endpoint, it.pingMs, it.colo) } +
            res.filter { it.endpoint in bad }
        kv.put(key(c, n), encode(top.filter { it.endpoint !in bad }).ifBlank { null })
        kv.put(reserveKey(c, n), encodeReserve((res.filter { it.endpoint !in bad } + moved).distinctBy { it.endpoint }.take(RESERVE_MAX)).ifBlank { null })
        if (selected(c, n) in bad) select(c, n, null)
    }

    /** Takes [endpoints] out of both layers for good (a gateway the core refused: wrong key, no request through it). */
    fun drop(c: Category, n: NetKind, endpoints: Collection<String>) {
        val bad = endpoints.toSet()
        kv.put(key(c, n), encode(list(c, n).filter { it.endpoint !in bad }).ifBlank { null })
        kv.put(reserveKey(c, n), encodeReserve(reserve(c, n).filter { it.endpoint !in bad }).ifBlank { null })
    }

    /** The server the user picked for [c] (the gamer's card): connect goes to exactly that one first. */
    fun selected(c: Category, n: NetKind): String? = kv.get(selKey(c, n))?.takeIf { it.isNotBlank() && c.allows(it) }

    fun select(c: Category, n: NetKind, endpoint: String?) {
        kv.put(selKey(c, n), endpoint?.takeIf { c.allows(it) })
    }

    /** Swaps the lists and their backup, so a restore can itself be undone. False when there is no backup. */
    fun restoreBackup(c: Category, n: NetKind): Boolean {
        if (!hasBackup(c, n)) return false
        val top = kv.get(key(c, n)); val res = kv.get(reserveKey(c, n))
        kv.put(key(c, n), kv.get(backupKey(c, n)))
        kv.put(reserveKey(c, n), kv.get(backupReserveKey(c, n)))
        kv.put(backupKey(c, n), top?.takeIf { it.isNotBlank() })
        kv.put(backupReserveKey(c, n), res?.takeIf { it.isNotBlank() })
        return true
    }

    /** Empties the top list and the reserve of [c] (the backup stays). */
    fun clearCategory(c: Category, n: NetKind) {
        kv.put(key(c, n), null); kv.put(reserveKey(c, n), null); kv.put(selKey(c, n), null)
    }

    fun clearBackup(c: Category, n: NetKind) {
        kv.put(backupKey(c, n), null); kv.put(backupReserveKey(c, n), null)
    }

    /** Every reserve gateway saved, all lists and both kinds of network. */
    fun reserveCount(): Int = Category.entries.sumOf { c -> NetKind.entries.sumOf { n -> reserve(c, n).size } }

    /** The size of every backup, in bytes as stored. */
    fun backupBytes(): Int = kv.keys().filter { it.startsWith("backup_") }.sumOf { kv.get(it)?.toByteArray()?.size ?: 0 }

    fun clearAllReserves() = kv.keys().filter { it.startsWith("reserve_") }.forEach { kv.put(it, null) }
    fun clearAllBackups() = kv.keys().filter { it.startsWith("backup_") }.forEach { kv.put(it, null) }

    /**
     * Once: the old gamer lists («game:<network>») become the personal gamer list of their kind of
     * network, and 0.16.0's keys (game_normal, game_z, game_h3) move to their new names.
     */
    fun migrateLegacy() {
        for (c in Category.entries) {
            val old = c.legacy ?: continue
            for (n in NetKind.entries) for ((from, to) in listOf("$old@${n.key}" to key(c, n), "backup_$old@${n.key}" to backupKey(c, n))) {
                val v = kv.get(from) ?: continue
                if (kv.get(to).isNullOrBlank()) kv.put(to, encode(decode(v).filter { c.allows(it.endpoint) }).ifBlank { null })
                kv.put(from, null)
            }
        }
        val old = kv.keys().filter { it.startsWith(LEGACY) }
        if (old.isEmpty()) return
        for (n in NetKind.entries) {
            val mine = old.filter { (it.removePrefix(LEGACY).startsWith("cell")) == (n == NetKind.MOBILE) }
            val hits = mine.flatMap { decode(kv.get(it)) }.filter { Category.GAME_NORMAL_WG.allows(it.endpoint) && it.lossPct <= MAX_LOSS }
            if (hits.isNotEmpty() && list(Category.GAME_NORMAL_WG, n).isEmpty()) {
                kv.put(key(Category.GAME_NORMAL_WG, n), encode(Scanner.rank(hits).distinctBy { it.endpoint }.take(TOP)))
            }
        }
        old.forEach { kv.put(it, null) }
    }
}
