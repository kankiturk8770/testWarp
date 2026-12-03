package cafe.kankipro.warp.core

import android.content.Context

/** Settings and what the app remembers between connections, each kept per kind of network where it differs. */
object Prefs {
    private fun sp(ctx: Context) = ctx.getSharedPreferences("kwarp", Context.MODE_PRIVATE)

    fun options(ctx: Context): Options = Options.fromJson(sp(ctx).getString("options", null))
    fun save(ctx: Context, o: Options) = sp(ctx).edit().putString("options", o.toJson()).apply()

    fun lastGood(ctx: Context): Transport? = Transport.of(sp(ctx).getString("last_good", null))
    fun rememberGood(ctx: Context, t: Transport) = sp(ctx).edit().putString("last_good", t.name).apply()

    // ---- the Amnezia disguise that passed last on this kind of network («full» or «junk»)

    fun awgLevel(ctx: Context, gamer: Boolean): String? = AwgMemory(SharedPrefsKv.of(ctx)).get(gamer, NetKind.of(ctx))
    fun rememberAwgLevel(ctx: Context, gamer: Boolean, level: String) = AwgMemory(SharedPrefsKv.of(ctx)).put(gamer, NetKind.of(ctx), level)
    fun forgetAwgLevel(ctx: Context, gamer: Boolean) = AwgMemory(SharedPrefsKv.of(ctx)).forget(gamer, NetKind.of(ctx))

    // ---- 162.159.199.0/24 in MASQUE's pool once our core verified it with the MASQUE key

    fun loadMasque199(ctx: Context) {
        EndpointPools.masque199Verified = sp(ctx).getBoolean("masque199_ok", false)
    }

    fun setMasque199(ctx: Context, ok: Boolean) {
        sp(ctx).edit().putBoolean("masque199_ok", ok).apply()
        EndpointPools.masque199Verified = ok
    }
}

/**
 * The Amnezia disguise level our core reported as the one that passed («full»: I1–I4 signatures and
 * junk; «junk»: junk only), per kind of network and kept apart for the normal user and the gamer, so
 * the next connect starts with it instead of waiting ~6 s on a «full» this network drops.
 */
class AwgMemory(private val kv: Kv) {
    private fun key(gamer: Boolean, n: NetKind) = "awg_level:${if (gamer) "game" else "normal"}@${n.key}"

    fun get(gamer: Boolean, n: NetKind): String? = kv.get(key(gamer, n))?.takeIf { it in LEVELS }

    /** Only «full» and «junk» are kept; «plain» means no disguise passed, so nothing is learnt. */
    fun put(gamer: Boolean, n: NetKind, level: String) {
        if (level in LEVELS) kv.put(key(gamer, n), level)
    }

    fun forget(gamer: Boolean, n: NetKind) = kv.put(key(gamer, n), null)

    companion object {
        val LEVELS = setOf("full", "junk")

        /**
         * The disguise to hand our core: with «junk» remembered, the signature packets (I1–I4) are
         * left out, so the core starts with junk only (then plain) and skips «full»; otherwise as it is.
         */
        fun apply(awg: org.json.JSONObject?, remembered: String?): org.json.JSONObject? {
            if (awg == null || remembered != "junk") return awg
            return org.json.JSONObject(awg.toString()).apply { remove("i") }
        }
    }
}
