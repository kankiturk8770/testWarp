package cafe.kankipro.warp.core

import android.content.Context
import android.content.SharedPreferences

/** A small string store: SharedPreferences on the phone, a plain map where there is no Android (unit tests). */
interface Kv {
    fun get(key: String): String?
    fun put(key: String, value: String?)
    fun keys(): Set<String>
}

class SharedPrefsKv(private val sp: SharedPreferences) : Kv {
    override fun get(key: String): String? = sp.getString(key, null)
    override fun put(key: String, value: String?) {
        sp.edit().apply { if (value == null) remove(key) else putString(key, value) }.apply()
    }
    override fun keys(): Set<String> = sp.all.keys

    companion object {
        /** The app's one preferences file. */
        fun of(ctx: Context): Kv = SharedPrefsKv(ctx.getSharedPreferences("kwarp", Context.MODE_PRIVATE))
    }
}

class MapKv : Kv {
    private val m = java.util.concurrent.ConcurrentHashMap<String, String>()
    override fun get(key: String): String? = m[key]
    override fun put(key: String, value: String?) {
        if (value == null) m.remove(key) else m[key] = value
    }
    override fun keys(): Set<String> = m.keys.toSet()
}
