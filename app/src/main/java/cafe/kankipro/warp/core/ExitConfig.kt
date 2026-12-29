package cafe.kankipro.warp.core

import android.content.Context
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.job
import kotlinx.coroutines.joinAll
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.sync.Semaphore
import kotlinx.coroutines.sync.withPermit
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.util.Base64
import java.util.UUID

/** How much of a connection goes through the config the user picked for a country (every protocol by itself, 0.23.3). */
enum class ExitMode(val title: String, val value: String, val about: String) {
    /** the first handshake only; then the config is off */
    HANDSHAKE("فقط دست‌دادن", "handshake", "فقط اتصال اول از کانفیگ رد می‌شود؛ بعد کانفیگ خاموش و همه‌چیز روی خط خودت."),
    /** the same, and when the line lands on another Cloudflare site the config carries it all */
    AUTO("خودکار", "auto", "اول فقط دست‌دادن؛ اگر روی خط خودت نگرفت، کل مسیر از کانفیگ."),
    ALL("کل مسیر", "all", "همه‌ی ترافیک WARP از داخل کانفیگ می‌رود.");

    companion object {
        fun of(name: String?) = entries.firstOrNull { it.name == name } ?: HANDSHAKE
    }
}

/** Gool's exit country through a public NAT64 gateway (no config needed). */
enum class Nat64(val title: String, val value: String, val cc: String) {
    OFF("خاموش", "off", ""), AUTO("خودکار", "auto", ""),
    NL("هلند", "nl", "NL"), GB("انگلیس", "gb", "GB"), FI("فنلاند", "fi", "FI"), US("آمریکا", "us", "US"),
}

/**
 * One config of the user's (vless, vmess, trojan, ss, hysteria2, socks, http, a WireGuard file), kept under
 * the country its server is in. Its text is a secret (it opens the user's server): sealed on disk, never logged.
 */
data class ExitConfig(
    val id: String,
    /** the link's own name (#…), or empty */
    val name: String,
    /** vless+ws+tls, ss, … as our core says it */
    val kind: String,
    /** the country's code; [ccFixed]: picked by hand, a test never changes it */
    val cc: String = "",
    val ccFixed: Boolean = false,
    val test: ExitTest? = null,
)

/** The last «تست کانفیگ». */
data class ExitTest(
    val at: Long,
    /** null when it worked, else the core's code */
    val error: String? = null,
    val rttMs: Int = 0,
    /** where the config's server reaches Cloudflare, and where the phone's own line does */
    val colo: String = "", val loc: String = "", val lineColo: String = "",
    /** WARP's gateways answer through it */
    val gateway: Boolean = false,
    /** both reach the same Cloudflare site: the connection can move from the config to the line */
    val same: Boolean = false,
    /** it carries UDP: AWG and WG can go through it; null: a test of before 0.23.3 did not ask */
    val udp: Boolean? = null,
)

/** The user's configs (kept in [kv], the text of each sealed with [seal]). */
class ExitStore(
    private val kv: Kv,
    private val seal: (String) -> String? = SecretBox::seal,
    private val open: (String) -> String? = SecretBox::open,
) {
    fun all(): List<ExitConfig> = read().mapNotNull(::parse)

    fun byId(id: String?): ExitConfig? = if (id.isNullOrBlank()) null else all().firstOrNull { it.id == id }

    /** The config's own text, opened; null when it is gone or does not open on this phone. */
    fun text(id: String?): String? = read().firstOrNull { it.optString("id") == id }?.optString("cfg")?.let(open)

    /** Saves one checked config; null when its text cannot be sealed (then nothing is written). */
    fun add(text: String, name: String, kind: String, cc: String, ccFixed: Boolean): ExitConfig? = synchronized(LOCK) {
        val old = read()
        old.firstOrNull { open(it.optString("cfg")) == text }?.let { j ->
            // the same config again: kept once, a country picked by hand now counts
            if (ccFixed) return edit(j.optString("id")) { it.copy(cc = cc, ccFixed = true) }
            return parse(j)
        }
        if (old.size >= MAX) return null
        val sealed = seal(text) ?: return null
        val c = ExitConfig("x-" + UUID.randomUUID().toString().take(8), name.take(60), kind, cc, ccFixed)
        write(old + toJson(c).put("cfg", sealed))
        c
    }

    fun edit(id: String, f: (ExitConfig) -> ExitConfig): ExitConfig? = synchronized(LOCK) {
        var made: ExitConfig? = null
        write(read().map { j ->
            val c = parse(j)
            if (c == null || c.id != id) j else toJson(f(c).also { made = it }).put("cfg", j.optString("cfg"))
        })
        made
    }

    fun remove(id: String) = synchronized(LOCK) { write(read().filter { it.optString("id") != id }) }

    private fun read(): List<JSONObject> = runCatching {
        val a = JSONArray(kv.get(KEY) ?: "[]")
        (0 until a.length()).mapNotNull { a.optJSONObject(it) }
    }.getOrDefault(emptyList())

    private fun write(list: List<JSONObject>) = kv.put(KEY, JSONArray().apply { list.forEach { put(it) } }.toString())

    companion object {
        private const val KEY = "exit_configs"
        const val MAX = 60
        private val LOCK = Any()

        private fun toJson(c: ExitConfig): JSONObject = JSONObject().put("id", c.id).put("name", c.name).put("kind", c.kind)
            .put("cc", c.cc).put("ccFixed", c.ccFixed).apply {
                c.test?.let { t ->
                    put("test", JSONObject().put("at", t.at).put("error", t.error ?: "").put("rtt", t.rttMs).put("colo", t.colo).put("loc", t.loc)
                        .put("line", t.lineColo).put("gateway", t.gateway).put("same", t.same).apply { t.udp?.let { put("udp", it) } })
                }
            }

        private fun parse(j: JSONObject): ExitConfig? {
            val id = j.optString("id").ifBlank { return null }
            if (j.optString("cfg").isBlank()) return null
            val t = j.optJSONObject("test")?.let {
                ExitTest(it.optLong("at"), it.optString("error").ifBlank { null }, it.optInt("rtt"), it.optString("colo"), it.optString("loc"),
                    it.optString("line"), it.optBoolean("gateway"), it.optBoolean("same"), if (it.has("udp")) it.optBoolean("udp") else null)
            }
            return ExitConfig(id, j.optString("name"), j.optString("kind"), j.optString("cc"), j.optBoolean("ccFixed"), t)
        }

        /**
         * What was pasted, as single configs: a JSON or a WireGuard file is one; else every line that is a link,
         * and a subscription's base64 body is opened first.
         */
        fun split(pasted: String): List<String> {
            val text = pasted.trim().removePrefix("\uFEFF").trim()
            if (text.isEmpty()) return emptyList()
            if (text.startsWith("{") || text.startsWith("[")) return listOf(text)
            val body = if ("://" in text) text else fromBase64(text) ?: text
            val links = body.lines().map { it.trim() }.filter { "://" in it }
            return links.ifEmpty { listOf(text) }.distinct().take(MAX)
        }

        private fun fromBase64(s: String): String? = runCatching {
            val clean = s.filterNot { it.isWhitespace() }.replace('-', '+').replace('_', '/').trimEnd('=')
            String(Base64.getDecoder().decode(clean + "=".repeat((4 - clean.length % 4) % 4)), Charsets.UTF_8)
        }.getOrNull()?.takeIf { "://" in it }

        /** The country a config's own name says: its flag, a Persian or English name, or a code standing alone («TR-1»). */
        fun countryIn(name: String): String {
            val cp = name.codePoints().toArray()
            for (i in 0 until cp.size - 1) {
                if (cp[i] in 0x1F1E6..0x1F1FF && cp[i + 1] in 0x1F1E6..0x1F1FF) {
                    return "${'A' + (cp[i] - 0x1F1E6)}${'A' + (cp[i + 1] - 0x1F1E6)}"
                }
            }
            Colos.COUNTRY_NAMES.entries.firstOrNull { it.value in name }?.let { return it.key }
            val low = name.lowercase()
            ENGLISH.entries.firstOrNull { it.key in low }?.let { return it.value }
            return name.split(Regex("[^A-Za-z]+")).firstOrNull { it.length == 2 && it == it.uppercase() && it in Colos.COUNTRY_NAMES }.orEmpty()
        }

        private val ENGLISH = mapOf(
            "turkey" to "TR", "türkiye" to "TR", "turkiye" to "TR", "istanbul" to "TR", "germany" to "DE", "frankfurt" to "DE", "netherlands" to "NL",
            "amsterdam" to "NL", "france" to "FR", "paris" to "FR", "finland" to "FI", "helsinki" to "FI", "united kingdom" to "GB", "london" to "GB",
            "united states" to "US", "sweden" to "SE", "emirates" to "AE", "dubai" to "AE", "armenia" to "AM", "poland" to "PL", "austria" to "AT",
        )

        /** What each config is called on its key: its flag and country, numbered when a country has several. */
        fun labels(list: List<ExitConfig>): Map<String, String> {
            val seen = HashMap<String, Int>()
            return list.associate { c ->
                val base = if (c.cc.isBlank()) c.name.ifBlank { c.kind } else Colos.COUNTRY_NAMES[c.cc] ?: c.cc
                val n = (seen[base] ?: 0) + 1
                seen[base] = n
                c.id to if (n == 1) base else "$base $n"
            }
        }
    }
}

/** The configs as the screens draw them, and the work on them (checking and testing by our core, off the main thread). */
object ExitConfigs {
    data class State(
        val list: List<ExitConfig> = emptyList(),
        val testing: Set<String> = emptySet(),
        /** adding (the core reads the text) */
        val busy: Boolean = false,
        /** why the last add did not work, in one line; empty when it did */
        val note: String = "",
    )

    private val _state = MutableStateFlow(State())
    val state: StateFlow<State> = _state
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val gate = Semaphore(4)

    /** The core's kanki_helper (tests give their own). */
    @Volatile internal var core: (String) -> String? = { if (Kanki.available()) Native.kankiHelper(it) else null }

    fun store(ctx: Context) = ExitStore(SharedPrefsKv.of(ctx))

    fun load(ctx: Context) { val s = store(ctx); scope.launch { refresh(s) } }

    private fun refresh(s: ExitStore) = _state.update { it.copy(list = s.all()) }

    /** For the screenshots: [s] is what stays, so a reading that has begun ends first. */
    internal fun show(s: State) {
        runBlocking { scope.coroutineContext.job.children.toList().joinAll() }
        _state.value = s
    }

    fun clearNote() = _state.update { it.copy(note = "") }

    /** Reads what was pasted (one config or a list), saves the good ones and tests each. [cc]: the country picked by hand, or empty. */
    fun add(ctx: Context, pasted: String, cc: String, onSaved: () -> Unit = {}) {
        val app = ctx.applicationContext
        _state.update { it.copy(busy = true, note = "") }
        scope.launch {
            val (made, note) = addAll(store(app), pasted, cc)
            _state.update { it.copy(busy = false, note = note) }
            refresh(store(app))
            if (made.isNotEmpty()) launch(Dispatchers.Main) { onSaved() }
            // a pasted list may be long: a few at a time, each is a real connection
            made.forEach { c -> launch { gate.withPermit { test(app, c.id) } } }
        }
    }

    /** The saved ones and a one-line reason when some (or all) were not (the core's call apart, pure; tested). */
    internal fun addAll(s: ExitStore, pasted: String, cc: String): Pair<List<ExitConfig>, String> {
        val texts = ExitStore.split(pasted)
        if (texts.isEmpty()) return emptyList<ExitConfig>() to "چیزی برای خواندن نیست"
        val made = ArrayList<ExitConfig>()
        var bad = 0
        var why = ""
        for (t in texts) {
            val r = ask(JSONObject().put("config", t).put("probe", false))
            if (!r.optBoolean("ok")) {
                bad++
                if (why.isEmpty()) why = r.optString("error_fa").ifBlank { Err.hint(r.optString("code")) ?: "کانفیگ خوانده نشد" }
                Engine.note("exit config: not read: ${r.optString("error").ifBlank { "no answer from the core" }}")
                continue
            }
            val name = r.optString("name")
            val c = s.add(t, name, r.optString("kind"), cc.ifBlank { ExitStore.countryIn(name) }, cc.isNotBlank())
            if (c == null) { bad++; if (why.isEmpty()) why = "ذخیره نشد" } else made += c
        }
        return made.distinctBy { it.id } to when {
            bad == 0 -> ""
            made.isEmpty() -> why
            else -> "$bad کانفیگ خوانده نشد"
        }
    }

    private fun ask(req: JSONObject): JSONObject = runCatching {
        JSONObject(core(req.toString()) ?: return@runCatching JSONObject().put("code", Err.CORE_NOT_LOADED))
    }.getOrElse { JSONObject().put("code", Err.CORE_ERROR).put("error", it.message.orEmpty()) }

    /** «تست کانفیگ» of one, in the background. */
    fun retest(ctx: Context, id: String) { val app = ctx.applicationContext; scope.launch { test(app, id) } }

    private fun test(ctx: Context, id: String) {
        val s = store(ctx)
        if (id in _state.value.testing) return
        _state.update { it.copy(testing = it.testing + id) }
        try {
            val o = Prefs.options(ctx)
            val req = JSONObject().put("probe", true).put("timeout_s", 25).put("account", File(Kanki.dir(ctx), Kanki.MASQUE).absolutePath)
            if (o.proxy.isNotBlank()) req.put("proxy", o.proxy.trim())
            test(s, id, req, System.currentTimeMillis())
            Kanki.pumpLog()
        } finally {
            _state.update { it.copy(testing = it.testing - id) }
            refresh(s)
        }
    }

    /** One test, its result kept with the config (its country too, unless it was picked by hand). */
    internal fun test(s: ExitStore, id: String, req: JSONObject, now: Long): ExitTest? {
        val text = s.text(id)
        val t = if (text == null) ExitTest(now, Err.EXIT_LOST) else {
            val r = ask(req.put("config", text))
            if (!r.optBoolean("ok")) ExitTest(now, r.optString("code").ifBlank { Err.HELPER_FAILED })
            else ExitTest(now, null, r.optInt("rtt_ms"), r.optString("colo"), r.optString("loc"), r.optString("line_colo"),
                r.optBoolean("gateway"), r.optBoolean("same"), if (r.has("udp")) r.optBoolean("udp") else null)
        }
        s.edit(id) { it.copy(test = t, cc = if (!it.ccFixed && t.loc.length == 2) t.loc.uppercase() else it.cc) } ?: return null
        Engine.note("exit config test: " + if (t.error != null) "ERR ${t.error}" else
            "${t.loc} ${t.colo} ${t.rttMs} ms, own line ${t.lineColo.ifBlank { "?" }}, gateway ${t.gateway}, same site ${t.same}, udp ${t.udp ?: "?"}")
        return t
    }

    fun setCountry(ctx: Context, id: String, cc: String) = edit(ctx) { s -> s.edit(id) { it.copy(cc = cc, ccFixed = cc.isNotBlank()) } }

    fun remove(ctx: Context, id: String) = edit(ctx) { it.remove(id) }

    private fun edit(ctx: Context, f: (ExitStore) -> Unit) { val s = store(ctx); scope.launch { f(s); refresh(s) } }
}

/**
 * What was learnt about WireGuard and a config on one kind of network: «it does not get out of it again»
 * ([Err.HANDOFF_FAILED]) or «it does not even get in» ([Err.HELPER_NO_UDP]). For [KEEP_MS] the next connect
 * then starts with what works; after that WireGuard gets its chance again.
 */
class ExitMemory(private val kv: Kv, private val now: () -> Long = System::currentTimeMillis) {
    private fun key(id: String, n: NetKind) = "exit_wg:$id@${n.key}"

    /** Keeps [code] when it says something about the config and WireGuard, else nothing. */
    fun put(id: String, n: NetKind, code: String) {
        if (code == Err.HANDOFF_FAILED || code == Err.HELPER_NO_UDP) kv.put(key(id, n), "$code ${now()}")
    }

    fun forget(id: String, n: NetKind) { if (kv.get(key(id, n)) != null) kv.put(key(id, n), "") }

    /** M-H3 goes first with this config ([c]) in [mode]. */
    fun stays(c: ExitConfig, n: NetKind, mode: ExitMode): Boolean {
        val (code, at) = kv.get(key(c.id, n))?.split(' ')?.takeIf { it.size == 2 } ?: listOf("", "0")
        val t = at.toLongOrNull() ?: 0
        // a later test of the config knows better
        val test = c.test?.takeIf { it.error == null && it.udp != null && it.at > t }
        if (test?.udp == false) return true
        val fresh = now() - t in 0 until KEEP_MS
        // «خودکار» lets the config carry WireGuard, so only one without UDP is in its way
        return fresh && (code == Err.HELPER_NO_UDP && test == null || code == Err.HANDOFF_FAILED && mode == ExitMode.HANDSHAKE)
    }

    companion object { const val KEEP_MS = 6 * 3600_000L }
}

/** How the running (or starting) connection uses the config of a country, for the connect screen. */
data class ExitLine(
    val cc: String,
    /** helper, handshake, moving while it connects */
    val stage: String = "",
    /**
     * direct: the config is off, packets go on the user's own line; helper: the config carries them;
     * both: they go on the user's own line, and the gateway still answers through the config
     */
    val path: String = "",
    /** The config is still connected: it is let go a few seconds after the move, once that is proven. */
    val configOn: Boolean = false,
    /** The protocol the user chose, where another one took its place (Options.throughCountry); empty: it is the one. */
    val instead: String = "",
) {
    /** What is being done now, in a few words. */
    val doing: String get() = when (stage) {
        "helper" -> "وصل شدن به سرور ${place()}…"
        "handshake" -> "دست دادن از ${place()}…"
        "moving" -> "انتقال به خط خودت…"
        else -> ""
    }

    /**
     * The line after a look at the core. WireGuard's config comes on for a moment every two minutes, for a new
     * key: that is not «still connected», so once off it reads off as long as the packets go directly.
     */
    fun after(st: Kanki.Status): ExitLine {
        val now = if (st.ready) st.path else ""
        return copy(stage = "", path = now, configOn = st.helperOn && (configOn || path != "direct" || now != "direct"))
    }

    /** How the packets go, once connected. [proto] is what they are in (the chip beside it says the same). */
    fun how(proto: String): String {
        val whose = if (instead.isBlank()) "" else "\u2066$proto\u2069 به‌جای \u2066$instead\u2069 · "
        return when (path) {
            "direct" -> whose + "خروج از ${place()}" + (if (whose.isEmpty()) " روی خط خودت" else "") + if (configOn) " · کانفیگ هنوز وصل" else " · کانفیگ خاموش"
            "both" -> whose + (if (whose.isEmpty()) "ارسال از خط خودت · " else "") + "بخشی از جواب‌ها از کانفیگ ${place()}"
            "helper" -> whose + "کل مسیر از کانفیگ ${place()}"
            else -> ""
        }
    }

    fun place(): String = Colos.COUNTRY_NAMES[cc] ?: "کانفیگ"
}
