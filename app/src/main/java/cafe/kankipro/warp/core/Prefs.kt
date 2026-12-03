package cafe.kankipro.warp.core

import android.content.Context

/** Settings and the last transport that produced a verified tunnel. */
object Prefs {
    private fun sp(ctx: Context) = ctx.getSharedPreferences("kwarp", Context.MODE_PRIVATE)

    fun options(ctx: Context): Options = Options.fromJson(sp(ctx).getString("options", null))
    fun save(ctx: Context, o: Options) = sp(ctx).edit().putString("options", o.toJson()).apply()

    fun lastGood(ctx: Context): Transport? = Transport.of(sp(ctx).getString("last_good", null))
    fun rememberGood(ctx: Context, t: Transport) = sp(ctx).edit().putString("last_good", t.name).apply()

    /** The gamer scan's best gateways for one network (WgScan.Hit as «endpoint,ping,jitter,loss» lines). */
    /** This kind of network's verified gamer endpoints (personal WARP), best first: at most 40, the old list kept as a backup. */
    fun gameHits(ctx: Context, network: String): List<WgScan.Hit> =
        EndpointStore.of(ctx).also { it.migrateLegacy() }.list(Category.GAME_NORMAL, EndpointStore.netOf(network))

    fun saveGameHits(ctx: Context, network: String, hits: List<WgScan.Hit>) {
        EndpointStore.of(ctx).save(Category.GAME_NORMAL, EndpointStore.netOf(network),
            hits.filter { EndpointPools.allows(Route.PERSONAL, Proto.WG, it.endpoint) })
    }
}
