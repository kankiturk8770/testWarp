package cafe.kankipro.warp.core

import android.content.Context
import android.os.SystemClock
import android.system.Os
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.net.InetSocketAddress
import java.net.Socket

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
    /** This connection is the gamer mode's (GameEngine), not the core's (WarpService). */
    val gamer: Boolean = false,
    /** What really carries the traffic, said plainly («Amnezia · پوشش aggressive» / «WireGuard ساده»). */
    val actual: String = "",
)

/** Traffic counters on their own flow: they tick every second and must not redraw the screen. */
data class Traffic(val up: Long = 0, val down: Long = 0, val upRate: Long = 0, val downRate: Long = 0)

/**
 * Everything between the VPN service and the native libraries: the core job, the
 * tun2socks thread, and the state the screens draw.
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

    /** Pulls new core/hev lines out of the native ring and reads the useful facts in them. */
    fun pumpLog() {
        Kanki.pumpLog()
        val raw = runCatching { if (Native.ensure()) Native.drainLog() else null }.getOrNull() ?: return
        val lines = raw.split('\n').map { it.trimEnd() }.filter { it.isNotBlank() }.map(::shorten)
        if (lines.isEmpty()) return
        lines.forEach(::learn)
        append(lines)
    }

    /** Lines of our own core (already short: no timestamps to cut). */
    fun coreLines(lines: List<String>) {
        if (lines.isNotEmpty()) append(lines)
    }

    private fun append(lines: List<String>) = _log.update { (it + lines).takeLast(500) }

    fun clearLog() {
        _log.value = emptyList()
    }

    /** env_logger prefixes every line with a timestamp and module; keep the time and the text. */
    private fun shorten(line: String): String {
        val m = Regex("""^\[(\S+)T(\d\d:\d\d:\d\d)\S*\s+(\w+)\s+[^\]]*]\s*(.*)$""").find(line) ?: return line
        return "${m.groupValues[2]} ${m.groupValues[4]}"
    }

    private val GATEWAY = Regex("""(?:using cloudflare edge|selected MASQUE gateway|testing forced peer|using forced peer)\s+([0-9a-fA-F.:\[\]]+)""")
    private val CACHED = Regex("""cached (?:gateway|endpoint)\s+([0-9a-fA-F.:\[\]]+)\s+still works""")

    /** Set when the core's log says its tunnel carries data; the probe waits for it. */
    @Volatile var tunnelReady = false

    /** The disguise profile the core's WireGuard passed with (aethernoize: aggressive, balanced, light, off). */
    @Volatile var wgProfile: String = ""
    private val PROFILE = Regex("""profile '([a-zA-Z]+)' passed""")

    /**
     * Amnezia and WireGuard are the same tunnel; only the disguise differs, and the core's log calls
     * both «wireguard». This names what really connected and with which disguise profile; one that
     * passed only with «off» is plain WireGuard, whatever was picked.
     */
    fun actualOf(t: Transport): String = when (t) {
        Transport.AMNEZIA, Transport.WIREGUARD -> when (val p = wgProfile) {
            "" -> t.title
            "off" -> "WireGuard ساده (بی‌پوشش)"
            else -> (if (t == Transport.AMNEZIA) "Amnezia" else "WireGuard") + " · پوشش $p"
        }
        else -> t.title
    }

    private fun learn(line: String) {
        PROFILE.find(line)?.let { wgProfile = it.groupValues[1].lowercase() }
        if ("validated" in line || "serving socks5" in line || "still works" in line ||
            "using cloudflare edge" in line || "masque-in-masque ready" in line ||
            ("psiphon" in line.lowercase() && ("tunnel established" in line.lowercase() || "connected" in line.lowercase()))) tunnelReady = true
        val gw = GATEWAY.find(line)?.groupValues?.get(1) ?: CACHED.find(line)?.groupValues?.get(1)
        if (gw != null) update { it.copy(gateway = gw) }
        // The gateway stage is proven by the core saying its tunnel carries data, not by a name.
        if (tunnelReady) update {
            if (it.phase == Phase.CONNECTING && it.proven == Stage.GATEWAY.ordinal) it.copy(proven = it.proven + 1) else it
        }
        when {
            "provisioning dedicated masque account" in line || "no masque identity found" in line ||
                "provision" in line && "wireguard" in line -> say("ساخت اکانت رایگان WARP در کلادفلر…")
            "enrolling masque key" in line -> say("ثبت کلید MASQUE در کلادفلر…")
            "hunting for a working MASQUE gateway" in line || "scanning" in line.lowercase() && "gateway" in line ->
                say("گشتن دنبال دروازه‌ای که جواب بدهد…")
            gw != null -> say("دروازه پیدا شد: $gw")
        }
    }

    private fun say(text: String) = update { if (it.phase == Phase.CONNECTING) it.copy(message = text) else it }

    // ----------------------------------------------------------------- core

    @Volatile private var jobId = 0L

    fun identityPath(ctx: Context): String {
        val dir = File(ctx.filesDir, "warp").apply { mkdirs() }
        return File(dir, "identity.toml").absolutePath
    }

    /**
     * The identity files [transport] needs, as the core names them next to [identityPath]:
     * identity.toml (WireGuard), identity-masque.toml, -masque-gool.toml, -masque-secondary.toml.
     */
    private fun identityFiles(ctx: Context, transport: Transport): List<File> {
        val dir = File(ctx.filesDir, "warp")
        val masque = File(dir, "identity-masque.toml")
        return when (transport) {
            Transport.MASQUE_H2, Transport.MASQUE_H3 -> listOf(masque)
            Transport.GOOL -> listOf(masque, File(dir, "identity-masque-gool.toml"))
            Transport.MIM -> listOf(masque, File(dir, "identity-masque-secondary.toml"))
            Transport.PSIPHON -> emptyList() // no WARP account
            Transport.WIREGUARD, Transport.AMNEZIA -> listOf(File(dir, "identity.toml"))
        }
    }

    /** Our own core carries [transport] on this build (Psiphon and a build without it: Aether). */
    fun ours(transport: Transport): Boolean = Kanki.handles(transport) && Kanki.available()

    fun hasIdentity(ctx: Context, transport: Transport): Boolean =
        if (ours(transport)) Kanki.has(ctx, transport) else identityFiles(ctx, transport).all { it.length() > 0 }

    /** Deletes the saved WARP accounts and gateways (a Zero Trust team's account stays). */
    fun forgetIdentity(ctx: Context) {
        File(ctx.filesDir, "warp").listFiles()?.filterNot { it.name.startsWith("identity-team-") }?.forEach { it.deleteRecursively() }
        File(ctx.filesDir, "kanki").listFiles()?.filterNot { it.name.startsWith("team-") }?.forEach { it.delete() }
    }

    /**
     * Makes the WARP account [transport] needs, and nothing else: the core's `--register` mode
     * talks to Cloudflare's API and returns without scanning or opening a tunnel. Done once, apart
     * from connecting, so a slow API (from Iran it goes through fronted addresses and retries)
     * is never cut short by the time a connection attempt gets. Null on success, else the reason.
     */
    suspend fun register(ctx: Context, transport: Transport, timeoutMs: Long = 240_000): String? {
        if (hasIdentity(ctx, transport)) return null
        if (ours(transport)) return Kanki.ensure(ctx, transport, (timeoutMs / 1000).toInt().coerceAtLeast(30))
        val set = when (transport) {
            Transport.MASQUE_H2, Transport.MASQUE_H3 -> "masque"
            Transport.GOOL -> "gool"
            Transport.MIM -> "mim"
            Transport.PSIPHON -> return null
            Transport.WIREGUARD, Transport.AMNEZIA -> "wg"
        }
        return registerSet(ctx, set, emptyList(), timeoutMs) { hasIdentity(ctx, transport) }
    }

    /**
     * Runs the core's `--register [set]` with [extra] arguments (a Zero Trust team, say) until
     * [ready] holds or the core ends. Null on success, else the reason.
     */
    suspend fun registerSet(
        ctx: Context,
        set: String,
        extra: List<String>,
        timeoutMs: Long = 240_000,
        ready: () -> Boolean,
    ): String? =
        withContext(Dispatchers.IO) {
            if (!Native.ensure()) return@withContext "هسته بارگذاری نشد: ${Native.loadError}"
            stopCore()
            clearCoreEnv()
            val args = listOf("--config", identityPath(ctx), "--log-level", "info", "--register", set) + extra
            note("register: ${args.joinToString(" ").replace(Regex("(--access-token )\\S+"), "$1…")}")
            val reply = JSONObject(Native.coreStart(JSONArray(args).toString()))
            if (!reply.optBoolean("ok")) return@withContext reply.optString("error", "هسته شروع نشد")
            jobId = reply.optLong("job")
            val deadline = SystemClock.elapsedRealtime() + timeoutMs
            while (SystemClock.elapsedRealtime() < deadline) {
                pumpLog()
                val r = poll()
                if (!r.running) {
                    stopCore()
                    pumpLog()
                    return@withContext when {
                        ready() -> null
                        !r.error.isNullOrBlank() -> r.error
                        else -> "اکانت ساخته نشد"
                    }
                }
                delay(300)
            }
            stopCore()
            "کلادفلر در ${timeoutMs / 1000} ثانیه جواب نداد"
        }

    /** What the settings card shows about the saved WARP accounts. */
    data class AccountInfo(val device: String, val wireguard: Boolean, val masque: Boolean, val ipv4: String)

    fun accountInfo(ctx: Context): AccountInfo {
        if (Kanki.available()) {
            val wg = Kanki.account(ctx, Kanki.WG)
            val mq = Kanki.account(ctx, Kanki.MASQUE)
            return AccountInfo(device = wg?.id ?: mq?.id ?: "", wireguard = wg != null, masque = mq != null,
                ipv4 = wg?.v4 ?: mq?.v4 ?: "")
        }
        val dir = File(ctx.filesDir, "warp")
        fun field(f: File, key: String) = runCatching {
            f.readLines().firstOrNull { it.trim().startsWith("$key ") || it.trim().startsWith("$key=") }
                ?.substringAfter('=')?.trim()?.removeSurrounding("\"")
        }.getOrNull().orEmpty()
        val wg = File(dir, "identity.toml")
        val mq = File(dir, "identity-masque.toml")
        val device = field(wg, "device_id").ifBlank { field(mq, "device_id") }
        return AccountInfo(
            device = device,
            wireguard = field(wg, "wg_private_key").isNotBlank(),
            masque = field(mq, "cert_pem").isNotBlank(),
            ipv4 = field(wg, "ipv4").ifBlank { field(mq, "ipv4") },
        )
    }

    /** The core's version, for the log screen's chip (null until the library loads). */
    val coreVersion: String? by lazy {
        Kanki.version() ?: runCatching {
            if (!Native.ensure()) null else Native.coreVersion()?.let { JSONObject(it).optString("version").ifBlank { null } }
        }.getOrNull()
    }

    @Volatile private var announced = false

    /** The gamer mode runs on our core (WarpService) rather than the amneziawg engine. */
    @Volatile var gameOnCore = false

    /**
     * Once per app start: which core loaded, in the log (and why ours did not, so a silent
     * fall back to Aether can be seen), and the old core's accounts taken over by ours.
     */
    suspend fun announceCore(ctx: Context) = withContext(Dispatchers.IO) {
        if (announced) return@withContext
        announced = true
        if (Kanki.available()) {
            note("kanki core loaded ${Kanki.version() ?: ""}".trim())
            Kanki.importOld(ctx)
        } else {
            note("kanki core NOT loaded: ${Native.kankiError ?: "unknown"} — Aether is used")
        }
    }

    /** Which core this build runs: our own, or Aether when libkanki.so is missing. */
    val coreName: String get() = if (Kanki.available()) "Kanki" else "Aether"

    /** The transports the last connect tried, in order, for the log screen. */
    @Volatile var chainText: String = ""

    /** What the settings screen says about the account: null when nothing is going on. */
    private val _account = MutableStateFlow<String?>(null)
    val account: StateFlow<String?> = _account
    @Volatile var accountBusy = false
        private set

    /** «ساختن اکانت تازه»: forget the old accounts and make a new one now, for [transport]. */
    /** The protocols whose WARP accounts are made ahead of time (Psiphon needs none). */
    private val PREPARE = listOf(Transport.WIREGUARD, Transport.MASQUE_H2, Transport.GOOL, Transport.MIM)

    /**
     * Makes every protocol's WARP account that is missing, one after another, as soon as the app opens
     * (and again once a gamer connection is up, through it, for those the open network blocked), so
     * connecting never waits for Cloudflare's API. Each one on its own: a failure leaves the rest.
     * The core runs one job at a time, so this only goes while it is free: idle, or a gamer
     * connection (which does not use the core).
     */
    suspend fun prepareAll(ctx: Context) {
        if (accountBusy) return
        announceCore(ctx)
        val missing = PREPARE.filter { !hasIdentity(ctx, it) }
        if (missing.isEmpty()) return
        accountBusy = true
        try {
            val failed = ArrayList<String>()
            for (t in missing) {
                val st = state.value
                if (!(st.phase == Phase.IDLE || st.phase == Phase.ERROR || (st.phase == Phase.RUNNING && st.gamer))) {
                    failed += t.title; continue
                }
                _account.value = "در حال ساخت اکانت ${t.title}…"
                val err = register(ctx, t, 120_000)
                note("prepare ${t.title}: ${err ?: "ok"}")
                if (err != null) failed += t.title
            }
            _account.value = if (failed.isEmpty()) "اکانت همه‌ی پروتکل‌ها آماده است ✓"
            else "ساخته نشد: ${failed.joinToString("، ")} (بعد از اتصال دوباره امتحان می‌شود)"
        } finally {
            accountBusy = false
        }
    }

    suspend fun remakeAccount(ctx: Context, transport: Transport) {
        if (accountBusy) return
        accountBusy = true
        try {
            forgetIdentity(ctx)
            _account.value = "در حال ساخت اکانت در کلادفلر… (تا چند دقیقه)"
            val err = register(ctx, transport)
            _account.value = if (err == null) "اکانت تازه ساخته شد ✓" else "ساخته نشد: $err"
        } finally {
            accountBusy = false
        }
    }

    /**
     * The core reads its settings from environment variables its argument parser sets, and never
     * clears them. A second start in the same process would inherit the first one's switches
     * (worst of all --register, which makes the core register and exit instead of serving), so
     * they are dropped first. Java's System.getenv() is a copy taken when the process started and
     * never shows what the core set later, hence the explicit list (the names in the core's cli.rs).
     */
    private fun clearCoreEnv() {
        CORE_ENV.forEach { runCatching { Os.unsetenv("AETHER_$it") } }
    }

    private val CORE_ENV = (
        "ACCESS_CLIENT_ID ACCESS_CLIENT_SECRET ACCESS_EMAIL ACCESS_TOKEN API_ADDRESS API_HOST API_SNI CONFIG " +
        "DISABLE_EXTENSION_PERMUTATION DISABLE_GREASE DISABLE_OCSP_STAPLING DISABLE_SCT DISABLE_SESSION_TICKET DNS " +
        "ECH ECH_DNS ECH_DOMAIN ENABLE_ECH_GREASE ENABLE_GREASE_SIGALGS EXIT_LOC EXIT_LOC_SECS GATEWAY GOOL_INNER " +
        "GOOL_MODE HTTP_PROXY IP LOG_LEVEL MARK MASQUE_CONFIG MASQUE_H2_FRAGMENT MASQUE_H2_FRAGMENT_DELAY " +
        "MASQUE_H2_FRAGMENT_SIZE MASQUE_H2_PEER MASQUE_HTTP2 MASQUE_NO_DATA_CHECK MASQUE_RECONNECT_SECS MASQUE_SNI " +
        "MASQUE_STARTUP_SECS MASQUE_VALIDATE_SECS MIM_INNER_PEER MIM_OUTER_PEER MIM_PEERS NOIZE PEER PERF_PROFILE " +
        "PROTOCOL PSIPHON PSIPHON_BIN PSIPHON_BIND PSIPHON_CDN_IPS PSIPHON_CDN_SETS PSIPHON_CDN_SNI PSIPHON_CONFIG " +
        "PSIPHON_DIR PSIPHON_HTTP PSIPHON_MODE PSIPHON_REGION PSIPHON_SERVER_ENTRIES QUICK_RECONNECT QUIC_V2 REGISTER " +
        "ROUTES_FILE ROUTE_BLOCK ROUTE_DIRECT SCAN SOCKS STATS STATS_SECS TEAM TEAM_ENDPOINT TLS13_CIPHERS TLS_ALPS " +
        "TLS_CERT_COMPRESSION TLS_CIPHERS TLS_GROUPS TLS_KEY_SHARES TLS_SERVER_PADDING TLS_SIGALGS TLS_TRUST_ANCHORS " +
        "TLS_VERIFY TOR TOR_BIND TOR_BRIDGES TOR_BRIDGE_FILE TOR_DIR TOR_HTTP TOR_RELAYS TOR_RELAY_PORTS UPSTREAM " +
        "WG_CONFIG WG_KEEPALIVE WG_NO_DATA_CHECK WG_NO_PROFILE_RETRY WG_PEER WG_RECONNECT_SECS WG_VALIDATE_SECS " +
        "WIW_INNER_PEER WIW_OUTER_PEER WIW_PEERS"
        ).split(' ')

    suspend fun startCore(ctx: Context, options: Options): Long = withContext(Dispatchers.IO) {
        if (!Native.ensure()) error("هسته بارگذاری نشد: ${Native.loadError}")
        stopCore()
        clearCoreEnv()
        tunnelReady = false
        wgProfile = ""
        // Lines the last core left in the log ring belong to it: read them now, so the gateway it
        // named is not taken for this run's.
        pumpLog()
        val pin = options.pins[options.transport]?.takeIf { options.pinnable }
        update { it.copy(gateway = pin.orEmpty()) }
        pin?.let { note("pinned gateway: $it (no scan)") }
        val args = options.toArgs(identityPath(ctx), DnsStore.servers(ctx, options.dnsId)).toMutableList()
        if (options.transport == Transport.PSIPHON) {
            // the psiphon-tunnel-core program, shipped as a native library so Android installs it executable
            val bin = File(ctx.applicationInfo.nativeLibraryDir, "libpsiphon.so")
            if (!bin.exists()) error("برنامه‌ی Psiphon در این نسخه نیست")
            args += listOf("--psiphon-bin", bin.absolutePath, "--psiphon-dir", File(ctx.filesDir, "psiphon").apply { mkdirs() }.absolutePath)
        }
        note("core ${args.joinToString(" ")}")
        val reply = JSONObject(Native.coreStart(JSONArray(args).toString()))
        if (!reply.optBoolean("ok")) error(reply.optString("error", "هسته شروع نشد"))
        val id = reply.optLong("job")
        if (id <= 0) error("هسته شناسهٔ کار نداد")
        jobId = id
        id
    }

    data class Report(val running: Boolean, val error: String?)

    /** One look at the core job: still running, or ended (with its error, if any). */
    fun poll(): Report {
        val id = jobId
        if (id <= 0) return Report(false, null)
        val raw = runCatching { Native.jobPoll(id) }.getOrNull() ?: return Report(true, null)
        return try {
            val j = JSONObject(raw)
            if (!j.optBoolean("ok")) return Report(false, j.optString("error"))
            if (j.optString("state") == "running") return Report(true, null)
            val result = j.optJSONObject("result")
            val err = if (result != null && !result.optBoolean("ok", true)) result.optString("error") else null
            Report(false, err)
        } catch (_: Exception) {
            Report(true, null)
        }
    }

    private val stopLock = kotlinx.coroutines.sync.Mutex()

    /** Cancels the core job and waits for it to let go of its port. */
    suspend fun stopCore() = stopLock.withLock {
        val id = jobId
        if (id <= 0) return@withLock
        jobId = 0
        runCatching { Native.jobCancel(id) }
        val deadline = SystemClock.elapsedRealtime() + 4000
        while (SystemClock.elapsedRealtime() < deadline) {
            val raw = runCatching { Native.jobPoll(id) }.getOrNull() ?: break
            if (!raw.contains("\"running\"")) break
            delay(100)
        }
        runCatching { Native.jobFree(id) }
    }

    /** Waits until the core's SOCKS5 port accepts a connection, or the core ends. */
    suspend fun awaitSocks(port: Int, timeoutMs: Long): Boolean = withContext(Dispatchers.IO) {
        val deadline = SystemClock.elapsedRealtime() + timeoutMs
        while (SystemClock.elapsedRealtime() < deadline) {
            pumpLog()
            val r = poll()
            if (!r.running) error(r.error?.takeIf { it.isNotBlank() } ?: "هسته پیش از آماده شدن بسته شد")
            try {
                Socket().use { it.connect(InetSocketAddress("127.0.0.1", port), 500); return@withContext true }
            } catch (_: Exception) {
                delay(400)
            }
        }
        false
    }

    /** The probe's answer, or why there is none (the core's own error when it ended). */
    data class Check(val egress: Probe.Egress?, val error: String?)

    /**
     * Sends a real request through the tunnel once the core says it is up, and keeps trying until
     * one comes back or [timeoutMs] passes. Probing before that only blocks on a tunnel that does
     * not exist yet, and a blocked probe was what kept a ready tunnel waiting; so before the core's
     * signal it only tries every 5 s (in case the log wording changes), after it every 0.4 s.
     */
    suspend fun awaitInternet(port: Int, timeoutMs: Long, onTry: (Int) -> Unit): Check =
        withContext(Dispatchers.IO) {
            val deadline = SystemClock.elapsedRealtime() + timeoutMs
            var n = 0
            var lastTry = SystemClock.elapsedRealtime()
            while (SystemClock.elapsedRealtime() < deadline) {
                pumpLog()
                val r = poll()
                if (!r.running) return@withContext Check(null, r.error?.takeIf { it.isNotBlank() } ?: "هسته بسته شد")
                val now = SystemClock.elapsedRealtime()
                if (tunnelReady || now - lastTry >= 5000) {
                    n++
                    onTry(n)
                    lastTry = now
                    // 2.5 s a try, alternating 1.1.1.1 and cloudflare.com
                    Probe.traceOnce(port, 2500, n - 1)?.let { return@withContext Check(it, null) }
                    if (tunnelReady) delay(300)
                } else {
                    delay(200)
                }
            }
            Check(null, null)
        }

    // ------------------------------------------------------------ tun2socks

    private val hevLock = Any()
    @Volatile private var hevThread: Thread? = null
    @Volatile private var hevInFlight = false
    @Volatile private var hevStopAsked = false

    private fun hevConfig(ctx: Context, options: Options): String {
        val f = File(File(ctx.filesDir, "hev").apply { mkdirs() }, "tunnel.yml")
        f.writeText(
            """
            tunnel:
              mtu: ${options.mtuFor(options.transport)}
            socks5:
              port: ${options.port}
              address: 127.0.0.1
              udp: 'udp'
            misc:
              connect-timeout: 8000
              read-write-timeout: 120000
              log-file: stderr
              log-level: warn
            """.trimIndent() + "\n"
        )
        return f.absolutePath
    }

    /**
     * Runs hev on [fd] in its own thread. hev keeps a stop flag that a stop() outside a run
     * leaves set, which makes the next run return 0 at once; so stop() is only called while a run
     * is in flight, and a run that returns 0 without being asked to is started once more.
     */
    fun startHev(ctx: Context, options: Options, fd: Int, onExit: (Int) -> Unit) {
        val config = hevConfig(ctx, options)
        synchronized(hevLock) {
            hevStopAsked = false
            val t = Thread({
                var rc = -1
                for (attempt in 0..1) {
                    if (hevStopAsked) break
                    hevInFlight = true
                    rc = runCatching { Native.hevRun(config, fd) }.getOrDefault(-1)
                    hevInFlight = false
                    if (rc != 0 || hevStopAsked) break
                    Thread.sleep(120)
                }
                if (!hevStopAsked) onExit(rc)
            }, "kwarp-hev")
            t.isDaemon = true
            hevThread = t
            t.start()
        }
    }

    suspend fun awaitHev(timeoutMs: Long = 2000): Boolean {
        val deadline = SystemClock.elapsedRealtime() + timeoutMs
        while (SystemClock.elapsedRealtime() < deadline) {
            val t = hevThread ?: return false
            if (t.isAlive && hevInFlight) return true
            if (!t.isAlive) return false
            delay(50)
        }
        return hevInFlight
    }

    /** Stops hev and waits for its thread, so the TUN descriptor can be closed after it. */
    fun stopHev() {
        val t = synchronized(hevLock) {
            hevStopAsked = true
            hevThread.also { hevThread = null }
        } ?: return
        var waited = 0
        while (waited < 400 && t.isAlive && !hevInFlight) {
            Thread.sleep(10); waited += 10
        }
        if (hevInFlight) runCatching { Native.hevStop() }
        runCatching { t.join(2500) }
    }

    // ---------------------------------------------------------------- stats

    private var lastUp = 0L
    private var lastDown = 0L

    fun pushStats() {
        val s = runCatching { Native.hevStats() }.getOrNull() ?: return
        if (s.size < 4) return
        val up = s[1]
        val down = s[3]
        _traffic.value = Traffic(up, down, (up - lastUp).coerceAtLeast(0), (down - lastDown).coerceAtLeast(0))
        lastUp = up
        lastDown = down
    }

    fun setTraffic(t: Traffic) {
        _traffic.value = t
    }

    fun resetStats() {
        lastUp = 0; lastDown = 0
        _traffic.value = Traffic()
    }
}
