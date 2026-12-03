package cafe.kankipro.warp.core

import android.content.Context
import android.net.ConnectivityManager
import android.net.NetworkCapabilities

/** The lists of verified endpoints, one per use. */
enum class Category(val key: String) {
    NORMAL_WG("normal_wg"), NORMAL_H3("normal_h3"), NORMAL_H2("normal_h2"), GAME_NORMAL("game_normal"), GAME_Z("game_z"), GAME_H3("game_h3");

    companion object {
        fun normal(t: Transport): Category? = when (Proto.of(t)) {
            Proto.WG -> NORMAL_WG
            Proto.H3 -> NORMAL_H3
            Proto.H2 -> NORMAL_H2
            null -> null
        }
    }
}

/** Which kind of network a list belongs to: Wi-Fi (and anything wired) or mobile data. */
enum class NetKind(val key: String, val title: String) {
    WIFI("wifi", "وای‌فای"), MOBILE("mobile", "اینترنت همراه");

    companion object {
        fun of(ctx: Context): NetKind = runCatching {
            val cm = ctx.getSystemService(ConnectivityManager::class.java)
            val caps = cm.getNetworkCapabilities(cm.activeNetwork)
            if (caps?.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) == true) MOBILE else WIFI
        }.getOrDefault(WIFI)
    }
}

/**
 * A few kilobytes instead of the old pile: at most [MAX] verified endpoints per category and network
 * kind. Saving a new scan moves the list it replaces to backup_<category>, which [restoreBackup]
 * brings back; [clearCategory] and [clearBackup] empty one or the other.
 */
class EndpointStore(private val kv: Kv) {
    companion object {
        const val MAX = 40
        private const val LEGACY = "game:"

        fun of(ctx: Context) = EndpointStore(SharedPrefsKv.of(ctx))

        fun encode(hits: List<WgScan.Hit>): String = hits.joinToString("\n") {
            listOf(it.endpoint, it.pingMs, it.jitterMs, it.lossPct, it.colo, if (it.verified) 1 else 0, it.tag).joinToString(",")
        }

        fun decode(text: String?): List<WgScan.Hit> = text.orEmpty().lines().mapNotNull { l ->
            val p = l.split(',')
            if (p.size < 4) null else runCatching {
                WgScan.Hit(p[0], p[1].toInt(), p[2].toInt(), p[3].toInt(), p.getOrNull(4).orEmpty(),
                    p.getOrNull(5) == "1", p.getOrNull(6).orEmpty())
            }.getOrNull()
        }

        /** «wifi» or «cell:<operator>» (GameEngine.networkKey) → the kind of network it is. */
        fun netOf(networkKey: String): NetKind = if (networkKey.startsWith("cell")) NetKind.MOBILE else NetKind.WIFI
    }

    private fun key(c: Category, n: NetKind) = "${c.key}@${n.key}"
    private fun backupKey(c: Category, n: NetKind) = "backup_${c.key}@${n.key}"

    fun list(c: Category, n: NetKind): List<WgScan.Hit> = decode(kv.get(key(c, n)))
    fun backup(c: Category, n: NetKind): List<WgScan.Hit> = decode(kv.get(backupKey(c, n)))

    /** The best of a list, or null. */
    fun best(c: Category, n: NetKind): WgScan.Hit? = list(c, n).firstOrNull()

    /**
     * A new scan's verified [hits], ranked (Scanner.RANK), one per endpoint, at most [MAX]; the list
     * they replace becomes the backup. An empty scan changes nothing.
     */
    fun save(c: Category, n: NetKind, hits: List<WgScan.Hit>): List<WgScan.Hit> {
        val keep = Scanner.rank(hits).distinctBy { it.endpoint }.take(MAX)
        if (keep.isEmpty()) return list(c, n)
        kv.get(key(c, n))?.takeIf { it.isNotBlank() }?.let { kv.put(backupKey(c, n), it) }
        kv.put(key(c, n), encode(keep))
        return keep
    }

    /** Puts [endpoint] at the top of its list (the one connect uses first); the backup stays as it is. */
    fun promote(c: Category, n: NetKind, endpoint: String): List<WgScan.Hit> {
        val now = list(c, n)
        val hit = now.firstOrNull { it.endpoint == endpoint } ?: return now
        val out = listOf(hit) + now.filter { it.endpoint != endpoint }
        kv.put(key(c, n), encode(out))
        return out
    }

    /** Swaps the list and its backup, so a restore can itself be undone. False when there is no backup. */
    fun restoreBackup(c: Category, n: NetKind): Boolean {
        val b = kv.get(backupKey(c, n))?.takeIf { it.isNotBlank() } ?: return false
        val cur = kv.get(key(c, n))
        kv.put(key(c, n), b)
        kv.put(backupKey(c, n), cur?.takeIf { it.isNotBlank() })
        return true
    }

    fun clearCategory(c: Category, n: NetKind) = kv.put(key(c, n), null)
    fun clearBackup(c: Category, n: NetKind) = kv.put(backupKey(c, n), null)

    /**
     * The old gamer lists («game:<network>», hundreds of lines each, one per operator) become the
     * personal gamer list of their kind of network, cut to [MAX], and the old keys go.
     */
    fun migrateLegacy() {
        val old = kv.keys().filter { it.startsWith(LEGACY) }
        if (old.isEmpty()) return
        for (n in NetKind.entries) {
            val mine = old.filter { (it.removePrefix(LEGACY).startsWith("cell")) == (n == NetKind.MOBILE) }
            val hits = mine.flatMap { decode(kv.get(it)) }
                .filter { EndpointPools.allows(Route.PERSONAL, Proto.WG, it.endpoint) }
            if (hits.isNotEmpty() && list(Category.GAME_NORMAL, n).isEmpty()) {
                kv.put(key(Category.GAME_NORMAL, n), encode(Scanner.rank(hits).distinctBy { it.endpoint }.take(MAX)))
            }
        }
        old.forEach { kv.put(it, null) }
    }
}
