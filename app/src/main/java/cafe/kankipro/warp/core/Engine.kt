package cafe.kankipro.warp.core

import android.content.Context
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.withContext
import java.io.File

/**
 * The four things that must be proven, in the order they happen, before the app says «وصل».
 * The core opens its SOCKS5 port before it has found a gateway, so an open port only proves
 * the core; the gateway is proven by the core's own log line naming the edge it uses.
 */
enum class Stage(val title: String) {
    CORE("موتور"),
    TUNNEL("تونل امن"),
    GATEWAY("گره لبه"),
    INTERNET("شبکه‌ی آزاد"),
}

enum class Phase { IDLE, CONNECTING, RUNNING, STOPPING, ERROR }

data class ConnState(
    val phase: Phase = Phase.IDLE,
    /** Stages proven so far in this attempt (0..4). */
    val proven: Int = 0,
    /** One plain sentence: what is happening now. */
    val message: String = "",
    val error: String? = null,
    val transport: Transport? = null,
    val attempt: Int = 0,
    val attempts: Int = 0,
    val egress: Probe.Egress? = null,
    val gateway: String = "",
    val startedAt: Long = 0,
    /** This connection runs on the Zero Trust route (Z-Core). */
    val z: Boolean = false,
    /** What really carries the traffic, said plainly («Amnezia · پوشش aggressive» / «WireGuard ساده»). */
    val actual: String = "",
    /** The short code of [error] («HANDSHAKE_TIMEOUT», …); the whole story is in the log. */
    val errCode: String? = null,
    /** Whose screen [error] belongs to: shown only where the mode, protocol and route are the same. */
    val errScope: ErrScope? = null,
    /** «کشور دلخواه»: how the config of a country is used; null without one. */
    val exit: ExitLine? = null,
    /** Why it did not connect: what was measured, and what it comes down to («چرا وصل نشد»). */
    val cause: Cause? = null,
) {
    /** The error line for the screen now showing [scope]: «ERR: <code>», or null when it is another screen's. */
    fun errorFor(scope: ErrScope): String? = if (phase == Phase.ERROR && errScope == scope) error else null
}

/** Traffic counters on their own flow: they tick every second and must not redraw the screen. */
data class Traffic(val up: Long = 0, val down: Long = 0, val upRate: Long = 0, val downRate: Long = 0)

/**
 * Everything between the VPN service and our core (libkanki.so) that the screens draw: the
 * connection state, the traffic numbers, the log, and the WARP accounts.
 */
object Engine {
    private val _state = MutableStateFlow(ConnState())
    val state: StateFlow<ConnState> = _state

    private val _traffic = MutableStateFlow(Traffic())
    val traffic: StateFlow<Traffic> = _traffic

    private val _log = MutableStateFlow<List<String>>(emptyList())
    val log: StateFlow<List<String>> = _log

    fun update(f: (ConnState) -> ConnState) = _state.update(f)

    // ------------------------------------------------------------------ log

    fun note(line: String) = append(listOf("· $line"))

    private var lastErr: String? = null
    private var repeats = 0

    /**
     * A failure in the log, whole: the time, where ([where]: mode, protocol, list, address) and what the
     * core or the API said, under its short code. The same failure again right after is counted, not
     * written again (a reconnect loop would fill the log). Under it stands [cause], in Persian, with what was measured.
     */
    fun noteError(where: String, err: Err, cause: Cause? = null) {
        val body = "$where: ERR ${err.code}: ${err.detail}"
        synchronized(this) {
            if (body == lastErr) { repeats++; return }
            if (repeats > 0) append(listOf("· (the error above came $repeats more time${if (repeats > 1) "s" else ""})"))
            lastErr = body
            repeats = 0
        }
        val t = java.text.SimpleDateFormat("HH:mm:ss", java.util.Locale.US).format(java.util.Date())
        append(listOf("✗ $t $body") + cause?.lines().orEmpty().map { "· $it" })
    }

    /** Clears the error on the screen (the mode, protocol or route changed, or a new connect or scan began). */
    fun clearError() = _state.update { if (it.phase == Phase.ERROR) ConnState() else it }

    /** Whether going from [a] to [b] changes whose screen an error is on: the protocol, the Z-Core route or «ایران». */
    fun scopeChanged(a: Options, b: Options): Boolean = a.transport != b.transport || a.zRoute != b.zRoute || a.iran != b.iran || a.exitId != b.exitId || a.exitMode != b.exitMode

    /** Pulls our core's new lines, and anything the process wrote to stderr (a Go panic, say). */
    fun pumpLog() {
        Kanki.pumpLog()
        val raw = runCatching { if (Native.kankiEnsure()) Native.drainLog() else null }.getOrNull() ?: return
        val lines = raw.split('\n').map { it.trimEnd() }.filter { it.isNotBlank() }
        if (lines.isNotEmpty()) append(lines)
    }

    /** Lines of our own core (already short: no timestamps to cut). */
    fun coreLines(lines: List<String>) {
        if (lines.isNotEmpty()) append(lines)
    }

    private fun append(lines: List<String>) {
        val shown = lines.map(::hideTeam)
        _log.update { (it + shown).takeLast(500) }
        CrashLog.write(shown)
    }

    /** [line] without the name of the user's Zero Trust team, which stands in its accounts' file names (pure, tested). */
    fun hideTeam(line: String): String = TEAM_FILE.replace(line, "team-***$1")

    private val TEAM_FILE = Regex("""team-(?:masque-)?[A-Za-z0-9][A-Za-z0-9_-]*?(-masque)?(?=\.(?:json|toml))""")

    /** Lines read back from disk (the run before ended with a crash): shown, not written again. */
    internal fun replay(lines: List<String>) {
        if (lines.isNotEmpty()) _log.update { (it + lines).takeLast(500) }
    }

    fun clearLog() {
        _log.value = emptyList()
        synchronized(this) { lastErr = null; repeats = 0 }
    }

    // ------------------------------------------------------------- accounts

    fun hasIdentity(ctx: Context, transport: Transport): Boolean = Kanki.has(ctx, transport)

    /** Deletes the saved WARP accounts and gateways (a Zero Trust team's account stays). */
    fun forgetIdentity(ctx: Context) {
        File(ctx.filesDir, "warp").listFiles()?.filterNot { it.name.startsWith("identity-team-") }?.forEach { it.deleteRecursively() }
        File(ctx.filesDir, "kanki").listFiles()?.filterNot { it.name.startsWith("team-") }?.forEach { it.delete() }
    }

    /**
     * Makes the WARP account [transport] needs with our core, and nothing else: done once, apart from
     * connecting, so a slow API is never cut short by the time a connection attempt gets.
     * Null on success, else the reason.
     */
    suspend fun register(ctx: Context, transport: Transport, timeoutMs: Long = 240_000): String? {
        if (hasIdentity(ctx, transport)) return null
        if (!Kanki.available()) return "هسته‌ی کانکی بار نشد: ${Native.kankiError ?: "نامعلوم"}"
        return Kanki.ensure(ctx, transport, (timeoutMs / 1000).toInt().coerceAtLeast(30))
    }

    /** What the settings card shows about the saved WARP accounts. */
    data class AccountInfo(val device: String, val wireguard: Boolean, val masque: Boolean, val ipv4: String)

    fun accountInfo(ctx: Context): AccountInfo {
        val wg = Kanki.account(ctx, Kanki.WG)
        val mq = Kanki.account(ctx, Kanki.MASQUE)
        return AccountInfo(device = wg?.id ?: mq?.id ?: "", wireguard = wg != null, masque = mq != null, ipv4 = wg?.v4 ?: mq?.v4 ?: "")
    }

    @Volatile private var announced = false

    /**
     * Once per app start: whether our core loaded (and why not), in the log, and the accounts of
     * the app's old core (before 0.15.0) taken over by ours.
     */
    suspend fun announceCore(ctx: Context) = withContext(Dispatchers.IO) {
        if (announced) return@withContext
        announced = true
        if (Kanki.available()) {
            note("kanki core loaded ${Kanki.version() ?: ""}".trim())
            Kanki.importOld(ctx)
        } else {
            note("kanki core NOT loaded: ${Native.kankiError ?: "unknown"}")
        }
    }

    /** What the settings screen says about the account: null when nothing is going on. */
    private val _account = MutableStateFlow<String?>(null)
    val account: StateFlow<String?> = _account
    private val _accountBusy = MutableStateFlow(false)
    /** An account is being made: the settings screen greys its buttons meanwhile. */
    val accountBusy: StateFlow<Boolean> = _accountBusy

    /** The protocols whose WARP accounts are made ahead of time. */
    private val PREPARE = listOf(Transport.WIREGUARD, Transport.MASQUE_H2, Transport.GOOL, Transport.MIM)

    /**
     * Makes every protocol's WARP account that is missing, one after another, as soon as the app opens
     * (and again once a connection is up, through it, for those the open network blocked), so
     * connecting never waits for Cloudflare's API. Each one on its own: a failure leaves the rest.
     */
    suspend fun prepareAll(ctx: Context) {
        if (_accountBusy.value) return
        announceCore(ctx)
        if (!Kanki.available()) return
        val missing = PREPARE.filter { !hasIdentity(ctx, it) }
        // the device of the tunnel through a country's config, once there is a config
        val forCountry = Kanki.account(ctx, Kanki.MASQUE3) == null && ExitConfigs.store(ctx).all().isNotEmpty()
        if (missing.isEmpty() && !forCountry) return
        if (!_accountBusy.compareAndSet(false, true)) return
        try {
            val failed = ArrayList<String>()
            for (t in missing) {
                val st = state.value
                if (!(st.phase == Phase.IDLE || st.phase == Phase.ERROR || st.phase == Phase.RUNNING)) {
                    failed += t.title; continue
                }
                _account.value = "ساخت اکانت ${t.title}…"
                val err = register(ctx, t, 120_000)
                note("prepare ${t.title}: ${err ?: "ok"}")
                if (err != null) failed += t.title
            }
            if (forCountry && state.value.phase in listOf(Phase.IDLE, Phase.ERROR, Phase.RUNNING)) {
                _account.value = "ساخت اکانت کشور دلخواه…"
                val err = Kanki.register(ctx, "masque", Kanki.MASQUE3)
                note("prepare own country: ${err ?: "ok"}")
                if (err != null) failed += "کشور دلخواه"
            }
            _account.value = if (failed.isEmpty()) "اکانت‌ها آماده ✓"
            else "ساخته نشد: ${failed.joinToString("، ")}"
        } finally {
            _accountBusy.value = false
        }
    }

    /** «ساختن اکانت تازه»: forget the old accounts and make a new one now, for [transport]. */
    suspend fun remakeAccount(ctx: Context, transport: Transport) {
        if (!_accountBusy.compareAndSet(false, true)) return
        try {
            forgetIdentity(ctx)
            _account.value = "ساخت اکانت…"
            val err = register(ctx, transport)
            _account.value = if (err == null) "اکانت تازه ✓" else "ساخته نشد: $err"
        } finally {
            _accountBusy.value = false
        }
    }

    // ---------------------------------------------------------------- stats

    fun setTraffic(t: Traffic) {
        _traffic.value = t
    }

    fun resetStats() {
        _traffic.value = Traffic()
    }
}
