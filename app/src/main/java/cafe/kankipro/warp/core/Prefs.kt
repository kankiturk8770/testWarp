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

    fun awgLevel(ctx: Context, z: Boolean): String? = AwgMemory(SharedPrefsKv.of(ctx)).get(z, NetKind.of(ctx))
    fun rememberAwgLevel(ctx: Context, z: Boolean, level: String) = AwgMemory(SharedPrefsKv.of(ctx)).put(z, NetKind.of(ctx), level)
    fun forgetAwgLevel(ctx: Context, z: Boolean) = AwgMemory(SharedPrefsKv.of(ctx)).forget(z, NetKind.of(ctx))
}

/**
 * The Amnezia disguise level our core reported as the one that passed («full»: I1–I4 signatures and
 * junk; «junk»: junk only), per kind of network and kept apart for the personal and the Z-Core route, so
 * the next connect starts with it instead of waiting ~6 s on a «full» this network drops.
 */
class AwgMemory(private val kv: Kv) {
    private fun key(z: Boolean, n: NetKind) = "awg_level:${if (z) "z" else "personal"}@${n.key}"

    fun get(z: Boolean, n: NetKind): String? = kv.get(key(z, n))?.takeIf { it in LEVELS }

    /** Only «full» and «junk» are kept; «plain» means no disguise passed, so nothing is learnt. */
    fun put(z: Boolean, n: NetKind, level: String) {
        if (level in LEVELS) kv.put(key(z, n), level)
    }

    fun forget(z: Boolean, n: NetKind) = kv.put(key(z, n), null)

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
