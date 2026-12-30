package cafe.kankipro.warp.core

import android.content.Context
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.async
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import org.json.JSONArray
import org.json.JSONObject
import java.io.File

/**
 * Our own core (libkanki.so, the Go module in /core): WARP accounts, MASQUE over HTTP/3 and
 * HTTP/2, WireGuard and Amnezia, Gool and MASQUE-in-MASQUE. It takes the phone's TUN itself
 * and serves a SOCKS5 port for the probe, so no hev and no log text to read: its state is JSON.
 *
 * Accounts are JSON files in files/kanki: wg.json, masque.json, masque2.json (MIM's inner hop, and the M-H3
 * tunnel a country is taken with), masque3.json (the tunnel through a country's config) and team-<team>.json
 * (Zero Trust).
 */
object Kanki {
    const val WG = "wg.json"
    const val MASQUE = "masque.json"
    const val MASQUE2 = "masque2.json"
    const val MASQUE3 = "masque3.json"

    fun available(): Boolean = Native.kankiEnsure()

    fun dir(ctx: Context): File = File(ctx.filesDir, "kanki").apply { mkdirs() }

    /** (kind, file) of every account [t] needs. */
    fun files(t: Transport): List<Pair<String, String>> = when (t) {
        Transport.AMNEZIA, Transport.WIREGUARD -> listOf("wg" to WG)
        Transport.MASQUE_H2, Transport.MASQUE_H3 -> listOf("masque" to MASQUE)
        Transport.GOOL -> listOf("masque" to MASQUE, "wg" to WG)
        Transport.MIM -> listOf("masque" to MASQUE, "masque" to MASQUE2)
    }

    /** What the app needs to know of a saved account. */
    data class Account(val id: String, val v4: String, val v6: String, val endpoint: String, val team: String)

    fun account(f: File): Account? = runCatching {
        if (!f.isFile) return null
        val j = JSONObject(f.readText())
        if (j.optString("id").isBlank() || j.optString("private_key").isBlank() || j.optString("peer_public").isBlank()) return null
        Account(j.optString("id"), j.optString("v4"), j.optString("v6"), j.optString("endpoint_v4"), j.optString("team"))
    }.getOrNull()

    fun account(ctx: Context, name: String): Account? = account(File(dir(ctx), name))

    fun has(ctx: Context, t: Transport): Boolean = files(t).all { account(ctx, it.second) != null }

    private val registering = Mutex()

    /**
     * Makes one WARP account and saves it as [file]. A Zero Trust team's account takes the
     * [token] the team's sign-in page gave. Null on success, else the reason.
     */
    suspend fun register(
        ctx: Context, kind: String, file: String, token: String = "", team: String = "", timeoutS: Int = 120,
    ): String? = withContext(Dispatchers.IO) {
        if (!available()) return@withContext "هسته‌ی کانکی بارگذاری نشد: ${Native.kankiError}"
        registering.withLock {
            if (token.isEmpty() && account(ctx, file) != null) return@withLock null
            val req = JSONObject().put("kind", kind).put("path", File(dir(ctx), file).absolutePath).put("timeout_s", timeoutS)
            if (token.isNotEmpty()) req.put("team_token", token).put("team", team)
            Engine.note("kanki register $kind → $file${if (team.isNotEmpty()) " (team)" else ""}")
            val reply = runCatching { JSONObject(Native.kankiRegister(req.toString()) ?: "{}") }.getOrElse { JSONObject() }
            pumpLog()
            if (reply.optBoolean("ok")) null else reply.optString("error_fa").ifBlank { reply.optString("error") }.ifBlank { "اکانت ساخته نشد" }
        }
    }

    /** How one device of a team registration came out. */
    data class Device(val ok: Boolean, val skipped: Boolean, val v4: String, val endpoint: String, val code: String, val detail: String)

    /** A team registration's reply: each device, and the error that stopped it (if one did). */
    data class TeamReply(val ok: Boolean, val wg: Device?, val masque: Device?, val code: String, val detail: String)

    /** Reads the core's reply of a team registration (pure, tested). */
    fun teamReply(raw: String?): TeamReply {
        val j = runCatching { JSONObject(raw ?: "{}") }.getOrElse { JSONObject() }
        fun dev(o: JSONObject?): Device? = o?.let {
            Device(it.optBoolean("ok"), it.optBoolean("skipped"), it.optString("v4"), it.optString("endpoint"),
                it.optString("code"), it.optString("error"))
        }
        return TeamReply(j.optBoolean("ok"), dev(j.optJSONObject("wg")), dev(j.optJSONObject("masque")),
            j.optString("code").ifBlank { if (j.optBoolean("ok")) "" else Err.CORE_ERROR }, j.optString("error"))
    }

    /**
     * Registers a Zero Trust team's devices with our core: WireGuard (team-<team>.json) when [wg], MASQUE
     * with its own certificate (team-<team>-masque.json) when [masque]. With a service token ([serviceId],
     * [serviceSecret]) the core fetches a fresh enrolment token for each; else [token] (the browser's) is used.
     */
    suspend fun registerTeam(
        ctx: Context, team: String, wg: Boolean, masque: Boolean,
        token: String = "", serviceId: String = "", serviceSecret: String = "", timeoutS: Int = 150,
    ): TeamReply = withContext(Dispatchers.IO) {
        if (!available()) return@withContext TeamReply(false, null, null, Err.CORE_NOT_LOADED, "core not loaded: ${Native.kankiError}")
        registering.withLock {
            val req = JSONObject().put("kind", "team").put("team", team).put("timeout_s", timeoutS)
                .put("path", if (wg) File(dir(ctx), ZeroTrust.wgName(team)).absolutePath else "")
                .put("masque_path", if (masque) File(dir(ctx), ZeroTrust.masqueName(team)).absolutePath else "")
            if (serviceId.isNotEmpty()) req.put("service_id", serviceId).put("service_secret", serviceSecret)
            else req.put("team_token", token)
            Engine.note("kanki register team $team: ${listOfNotNull(if (wg) "WireGuard" else null, if (masque) "MASQUE" else null).joinToString(" + ")}" +
                if (serviceId.isNotEmpty()) " (service token)" else " (browser token)")
            val raw = try {
                Native.kankiRegister(req.toString())
            } catch (t: Throwable) {
                CrashLog.error("kanki register team $team", t) // UnsatisfiedLinkError and the like: an error, not a crash
                null
            }
            if (raw == null) Engine.note("kanki register team $team: the core gave no answer")
            val reply = teamReply(raw)
            runCatching { pumpLog() }
            reply
        }
    }

    /** Every account [t] needs, made if missing. Null on success, else the first reason. */
    suspend fun ensure(ctx: Context, t: Transport, timeoutS: Int = 120): String? {
        for ((kind, file) in files(t)) {
            if (account(ctx, file) != null) continue
            register(ctx, kind, file, timeoutS = timeoutS)?.let { return it }
        }
        return null
    }

    // ----------------------------------------------------------------- session

    /** The core's state, read once a second. */
    data class Status(
        val state: String, val gateway: String, val inner: String, val detail: String, val error: String,
        val up: Long, val down: Long, val connects: Int,
        /** where the core's own check came out, and the junk level that passed */
        val colo: String = "", val loc: String = "", val exitIp: String = "", val level: String = "",
        /** The core's short code of [error] and its whole English message (for the log). */
        val code: String = "", val english: String = "",
        /** The round trip of the core's last real request through the tunnel, and how many it has made. */
        val rttMs: Int = 0, val checks: Int = 0,
        /** The trace's warp= (on, plus) from the core's own check. */
        val warp: String = "",
        /** «کشور دلخواه»: what is being done (helper, handshake, moving), then how the packets go (direct, helper). */
        val stage: String = "", val path: String = "",
        /** Gool's NAT64 gateway in use: its country. */
        val nat64: String = "",
        /** How the country was taken: move (off the config after the handshake), whole (all of it through the config). */
        val way: String = "",
        /** The core's SOCKS port (127.0.0.1:n) for [Probe]. */
        val socks: String = "",
        /** The file of a personal account Cloudflare no longer knows. */
        val badAccount: String = "",
        /** «کشور دلخواه»: the config is still connected (also for a few seconds after the move). */
        val helperOn: Boolean = false,
        /** What was measured about a connection that is not up yet, or did not come up. */
        val why: Why? = null,
    ) {
        val ready: Boolean get() = state == "ready"
        val ended: Boolean get() = state == "failed" || state == "stopped"
    }

    fun status(): Status = runCatching { status(JSONObject(Native.kankiStatus() ?: "{}")) }
        .getOrElse { Status("stopped", "", "", "", it.message.orEmpty(), 0, 0, 0, code = Err.CORE_ERROR, english = it.message.orEmpty()) }

    internal fun status(j: JSONObject): Status =
        Status(j.optString("state", "stopped"), j.optString("gateway"), j.optString("inner"), j.optString("detail"),
            // the short Persian reason when the core has one, the English one in brackets for the log
            j.optString("error_fa").ifBlank { j.optString("error") }, j.optLong("up"), j.optLong("down"), j.optInt("connects"),
            j.optString("colo"), j.optString("loc"), j.optString("exit_ip"), j.optString("level"),
            j.optString("code"), j.optString("error"), j.optInt("rtt_ms"), j.optInt("checks"), j.optString("warp"),
            j.optString("stage"), j.optString("path"), j.optString("nat64"),
            j.optString("way"), j.optString("socks"), j.optString("bad_account"), j.optBoolean("helper_on"), Why.of(j.optJSONObject("why")))

    /** The status's failure as code and English detail, or null when there is none. */
    fun Status.err(fallback: String): Err? = if (error.isBlank() && english.isBlank()) null else Err.fromCore(code, english.ifBlank { error }, fallback).copy(why = why)

    /**
     * Starts a session; null on success, else why not (the core's code and English message). The core owns
     * the config's «tun_fd» once the call reaches it (it closes it even when it fails); when the call
     * never gets there (the core is not loaded, the JNI call itself fails) the descriptor is closed here.
     */
    fun start(cfg: JSONObject): Err? {
        val fd = cfg.optInt("tun_fd", -1)
        if (!available()) {
            closeFd(fd)
            return Err(Err.CORE_NOT_LOADED, "core not loaded: ${Native.kankiError}")
        }
        Engine.note("kanki ${forLog(cfg)}")
        val raw = try {
            Native.kankiStart(cfg.toString())
        } catch (t: Throwable) {
            closeFd(fd)
            CrashLog.error("kanki start", t)
            return Err(Err.CORE_ERROR, "the core could not be called: ${t.message ?: t.javaClass.simpleName}")
        }
        val reply = runCatching { JSONObject(raw ?: "{}") }.getOrElse { JSONObject() }
        return if (reply.optBoolean("ok")) null else Err.fromCore(reply.optString("code"), reply.optString("error").ifBlank { "the core did not start" })
    }

    /**
     * [cfg] as the log shows it (pure, tested): no user or password of a proxy, nothing of a country's config but
     * its mode, no site of the user's rules (their number only).
     */
    fun forLog(cfg: JSONObject): JSONObject = JSONObject(cfg.toString()).apply {
        remove("tun_fd")
        remove("socks_pass")
        optJSONObject("routes")?.let { r ->
            put("routes", JSONObject().put("direct", r.optJSONArray("direct")?.length() ?: 0).put("block", r.optJSONArray("block")?.length() ?: 0))
        }
        optString("proxy").takeIf { it.isNotBlank() }?.let { put("proxy", redact(it)) }
        optJSONObject("helper")?.let { put("helper", JSONObject().put("mode", it.optString("mode")).put("config", "***")) }
    }

    fun stop() {
        if (available()) runCatching { Native.kankiStop() }
    }

    private fun closeFd(fd: Int) {
        if (fd >= 0) runCatching { android.os.ParcelFileDescriptor.adoptFd(fd).close() }
    }

    /** A proxy address for the log: the user and password of «socks5://user:pass@host:port» become «***» (pure, tested). */
    fun redact(proxy: String): String = USERINFO.replace(proxy) { "${it.groupValues[1]}***@" }

    private val USERINFO = Regex("""^([A-Za-z][A-Za-z0-9+.-]*://)[^@/]*@""")

    /** Moves the core's new log lines to the log screen. */
    fun pumpLog() {
        if (!available()) return
        val raw = runCatching { Native.kankiLog() }.getOrNull() ?: return
        val zone = java.util.TimeZone.getDefault().getOffset(System.currentTimeMillis()) / 1000
        Engine.coreLines(raw.lineSequence().map { it.trimEnd() }.filter { it.isNotBlank() }.map { localTime(it, zone) }.toList())
    }

    /** A line of the core's with its clock (Go knows no time zone on Android: UTC) put [offset] seconds on, to agree with the app's own lines. Pure, tested. */
    fun localTime(line: String, offset: Int): String = CLOCK.find(line)?.let {
        val (h, m, s) = it.destructured
        val t = Math.floorMod(h.toInt() * 3600 + m.toInt() * 60 + s.toInt() + offset, 86_400)
        String.format(java.util.Locale.ROOT, "%02d:%02d:%02d", t / 3600, t / 60 % 60, t % 60) + line.substring(it.value.length)
    } ?: line

    private val CLOCK = Regex("""^(\d\d):(\d\d):(\d\d)(?= )""")

    /**
     * The core's «what carries the traffic» line as a short technical tag (0.20.1): a two-layer tunnel
     * is just its name (Gool, MiM), MASQUE is M-H3 / M-H2; WarpService adds « · Z-Core» on route Z.
     */
    fun persian(detail: String): String = when {
        detail.startsWith("Gool") -> "Gool"
        detail.startsWith("MASQUE in MASQUE") -> "MiM"
        else -> detail
            .replace("MASQUE HTTP/3", "M-H3")
            .replace("MASQUE HTTP/2", "M-H2")
            .replace("Amnezia · full disguise", "AWG · Full")
            .replace("Amnezia · junk only", "AWG · Lite")
            .replace("WireGuard + junk", "WG · Lite")
            .replace("WireGuard plain", "WG")
    }

    fun version(): String? = runCatching {
        if (!available()) null else Native.kankiVersion()?.let { JSONObject(it).optString("version").ifBlank { null } }
    }.getOrNull()

    // ------------------------------------------------------------------ config

    /** The core's transport name, and whether its (outer) MASQUE hop runs over HTTP/2. */
    private fun mode(o: Options): Pair<String, Boolean> {
        // through a country's config: QUIC (it moves to the user's own line after the handshake), or HTTP/2 inside the config
        // all the way
        val tcp = if (o.exitOn) o.exitMode == ExitMode.ALL else o.iran
        return when (o.transport) {
            Transport.AMNEZIA, Transport.WIREGUARD -> "wg" to false
            Transport.MASQUE_H2 -> "masque" to true
            Transport.MASQUE_H3 -> "masque" to (o.exitOn && tcp)
            // two layers: in Iran mode the outer hop goes over TCP 443, which UDP blocking leaves alone
            Transport.GOOL -> "gool" to tcp
            Transport.MIM -> "mim" to tcp
        }
    }

    /** The I1..I4 signature packets in the tags our engine reads (b, t, r): CRLF CRLF, «POST», «GET», random. */
    val SIGNATURES = listOf(
        "<b 0x0d0a0d0a><t><r 48>",
        "<b 0x504f5354><t><r 60>",
        "<b 0x474554><r 50>",
        "<r 80>",
    )

    /**
     * The Amnezia disguise for [o]: AmneziaWG always has one ([Options.junk] unless the noise level says
     * otherwise), plain WireGuard only when a noise level is picked by hand.
     */
    fun awg(o: Options): JSONObject? {
        val junk = when (o.noize) {
            Noize.OFF -> return null
            Noize.AUTO -> if (o.transport == Transport.AMNEZIA) o.junk else return null
            Noize.LIGHT, Noize.BALANCED -> Junk.LIGHT
            Noize.FIREWALL, Noize.LADDER -> Junk.NORMAL
            Noize.AGGRESSIVE, Noize.GFW -> Junk.HEAVY
        }
        val j = JSONObject().put("jc", junk.jc).put("jmin", junk.jmin).put("jmax", junk.jmax)
        if (o.transport == Transport.AMNEZIA) j.put("i", JSONArray(SIGNATURES))
        return j
    }

    /**
     * The core's whole config for [o]. On the Zero Trust route [account] is the team's file (WireGuard
     * or its MASQUE certificate) and the core's own «last gateway» memory is off: it keeps one per
     * tunnel kind, shared with the personal account. With [picked] (a server the user chose leads
     * [peers]) the memory is off too, so that one is really tried first.
     */
    fun config(ctx: Context, o: Options, tunFd: Int, peers: List<String>, account: String? = null, picked: Boolean = false): JSONObject {
        val (transport, h2) = mode(o)
        val j = JSONObject()
            .put("transport", transport)
            .put("h2", h2)
            .put("accounts", dir(ctx).absolutePath)
            .put("peers", JSONArray(peers))
            .put("tun_fd", tunFd)
            .put("mtu", o.mtuFor(o.transport))
            // a port of the system's choosing, and a password: no other app on the phone can use it
            .put("socks", "127.0.0.1:0").put("socks_pass", newSocksPass())
            .put("dns", JSONArray(dnsFor(ctx, o)))
            .put("keepalive", 20)
            .put("peer_wait", if (o.iran) 10 else 7)
            .put("quic_v2", o.quicV2)
            .put("ech", o.ech)
        // the name the gateway's TLS shows only when the user chose one; the core's own default otherwise
        o.sni.value?.let { j.put("sni", it) }
        if (o.fragment || o.iran) {
            val f = if (o.iran && o.frag == Frag.STANDARD) Frag.IRAN else o.frag
            j.put("fragment", true).put("frag_size", f.size).put("frag_delay", f.delay)
        }
        if (o.fragment || o.iran) j.put("frag_mode", o.fragMode.value)
        if (o.apiShield) j.put("frag_api", o.fragment || o.iran).put("ech_api", o.ech)
        o.noize.value?.takeIf { it != "off" }?.let { j.put("noize", it) }
        if (o.iran && o.noize == Noize.AUTO) j.put("noize", "auto")
        // through a country's config what the own line let through says nothing: the full disguise first
        val learnt = if (o.transport == Transport.AMNEZIA && !o.exitOn) Prefs.awgLevel(ctx, o.zRoute) else null
        AwgMemory.apply(awg(o), learnt)?.let { j.put("awg", it) }
        if (account != null) j.put(if (transport == "wg") "wg_account" else "masque_account", account)
        innerPeers(ctx, o).takeIf { it.isNotEmpty() }?.let { j.put("inner_peers", JSONArray(it)) }
        // (with a country the core keeps the team's apart by itself)
        if ((account != null && !o.exitOn) || picked) j.put("remember", false)
        j.put("tls", JSONObject().put("profile", o.tlsPrint.value))
        val dns = dnsPlan(ctx, o)
        when {
            // Shecan Pro / Electro / a DNS of the user's: IPv4 only, so nothing AAAA comes through WARP
            !dns.ipv6 -> j.put("ip", "v4")
            o.ip == IpFamily.V4 -> j.put("ip", "v4")
            o.ip == IpFamily.V6 -> j.put("ip", "v6")
            else -> {}
        }
        if (o.proxy.isNotBlank()) j.put("proxy", o.proxy.trim())
        // the core's DoH relay would take every UDP 53 question (the sanctions DNS's too): never with one
        (if (dns.dohAllowed) dohFor(dns.dns, o.doh) else null)?.let { j.put("doh", it) }
            ?: run { if (o.doh) Engine.note("dns: DoH stays off: the DNS chosen is not Cloudflare's, and it must answer the games itself") }
        if (transport != "wg") j.put("opener", o.opener.value)
        if (o.transport == Transport.GOOL && o.nat64 != Nat64.OFF && !o.exitOn) j.put("nat64", o.nat64.value)
        // a country's config, already opened by the caller's check (WarpService); its place is the exit, so no filter beside it
        if (o.exitOn) j.put("helper", JSONObject().put("config", ExitConfigs.store(ctx).text(o.exitId).orEmpty()).put("mode", o.exitMode.value))
        else exitList(o.exitAllow).takeIf { it.isNotEmpty() }?.let { j.put("exit", JSONObject().put("allow", JSONArray(it))) }
        // WireGuard / Amnezia straight to Cloudflare (games): a dead tunnel is noticed in 10 s, two misses and it reconnects
        if (protoOf(o) == Proto.WG && o.transport in Options.Z_TRANSPORTS) j.put("keepalive", 15).put("health", 10)
        j.put("verify_wait", if (o.iran) 15 else 10)
        Routes.config(o, Routes.lineDns(ctx))?.let { j.put("routes", it) }
        return j
    }

    /** The password of the running session's SOCKS port (user «kanki»), new for each. */
    @Volatile var socksPass: String = ""
        private set

    private fun newSocksPass(): String {
        val b = ByteArray(24).also { java.security.SecureRandom().nextBytes(it) }
        return b.joinToString("") { "%02x".format(it) }.also { socksPass = it }
    }

    /**
     * The account a country needs beside the protocol's own, or null: a device that only the QUIC tunnel through the
     * config has (M-H3, and the first tunnel of Gool and MiM). With one device in two of a session's tunnels the
     * answers got lost (0.23.0 on a phone). AWG and WG have one tunnel, and so has all of it through the config.
     */
    fun exitAccount(o: Options): String? =
        MASQUE3.takeIf { o.exitOn && o.exitMode != ExitMode.ALL && o.transport in listOf(Transport.MASQUE_H3, Transport.GOOL, Transport.MIM) }

    /**
     * Makes the personal account [file] anew: Cloudflare no longer knows its device. The old file comes back
     * when no new one could be made. Null on success, else the reason.
     */
    suspend fun renew(ctx: Context, file: String): String? {
        if (file != MASQUE && file != MASQUE2 && file != MASQUE3) return "not a personal MASQUE account: $file"
        val f = File(dir(ctx), file)
        val old = File(dir(ctx), "$file.old")
        if (!f.renameTo(old)) return "$file could not be moved away"
        try {
            return register(ctx, "masque", file)
        } finally {
            if (account(f) == null) old.renameTo(f) else old.delete()
        }
    }

    /** The DNS the phone (VpnService.Builder) and the core (its «dns») both use: the profile the user chose, never another. */
    fun dnsFor(ctx: Context, o: Options): List<String> = dnsPlan(ctx, o).dns

    /** How the DNS chosen rides the tunnel (all of it, or its own subnets outside with «خروج DNS از تونل»). */
    fun dnsPlan(ctx: Context, o: Options): DnsRouting.Plan =
        DnsRouting.plan(DnsStore(SharedPrefsKv.of(ctx)).byId(o.dnsId), o.dnsBypass)

    private val CLOUDFLARE_DNS = setOf("1.1.1.1", "1.0.0.1", "2606:4700:4700::1111", "2606:4700:4700::1001")

    /**
     * The DoH server the core answers the phone's DNS with, or null. Only when the DNS chosen is
     * Cloudflare's own: the core's DoH relay takes every UDP 53 question, so with Shecan, Electro or a
     * DNS of the user's it would answer instead of them and a game's lobby (opened by that DNS) would not.
     */
    fun dohFor(servers: List<String>, doh: Boolean): String? =
        if (doh && servers.isNotEmpty() && servers.all { it in CLOUDFLARE_DNS }) "https://1.1.1.1/dns-query" else null

    /** «DE, fra» → [DE, FRA]: countries and data centres, as the core reads them. */
    fun exitList(s: String): List<String> =
        s.split(',', ' ', '،', '\n').map { it.trim().uppercase() }.filter { it.length in 2..3 && it.all(Char::isLetter) }.distinct()

    // ------------------------------------------------------------------- peers

    private fun sp(ctx: Context) = ctx.getSharedPreferences("kwarp", Context.MODE_PRIVATE)

    /** The gateway that last carried list [c] on this kind of network. */
    fun remembered(ctx: Context, c: Category): String? =
        sp(ctx).getString("kanki_gw:${c.key}@${NetKind.of(ctx).key}", null)?.takeIf { it.isNotBlank() && c.allows(it) }

    fun remember(ctx: Context, c: Category, gateway: String) {
        if (gateway.isNotBlank() && c.allows(gateway)) sp(ctx).edit().putString("kanki_gw:${c.key}@${NetKind.of(ctx).key}", gateway).apply()
    }

    /** The (outer) tunnel [o] connects with, and so the list its gateways come from. */
    fun protoOf(o: Options): Proto = when {
        o.transport == Transport.AMNEZIA || o.transport == Transport.WIREGUARD -> Proto.WG
        mode(o).second -> Proto.H2
        else -> Proto.H3
    }

    /**
     * The account file of [o]'s (outer) tunnel, whose gateways the lists and the probes are about: the
     * team's on the Zero Trust route; MASQUE for Gool and MiM (their outer hop).
     */
    fun outerAccountFile(ctx: Context, o: Options): String? = when {
        o.zRoute && protoOf(o) == Proto.WG -> ZeroTrust.team(ctx)?.let { ZeroTrust.wgName(it) }
        o.zRoute -> ZeroTrust.masqueFile(ctx)?.name
        o.transport == Transport.GOOL || o.transport == Transport.MIM -> MASQUE
        protoOf(o) == Proto.WG -> WG
        else -> MASQUE
    }

    /** The account whose addresses the phone's TUN gets: the inner tunnel's for Gool (WireGuard) and MiM (its second MASQUE). */
    fun tunAccountFile(ctx: Context, o: Options): String? = when (o.transport) {
        Transport.GOOL -> WG
        Transport.MIM -> MASQUE2
        else -> outerAccountFile(ctx, o)
    }

    /**
     * The inner hop's gateways of Gool (WireGuard) and MiM (MASQUE), reached through the outer tunnel: the
     * inner account's own gateway first, then the best of its saved list on this network. Empty otherwise.
     */
    fun innerPeers(ctx: Context, o: Options): List<String> {
        val (file, cat, port) = when (o.transport) {
            Transport.GOOL -> Triple(WG, Category.WG, 2408)
            Transport.MIM -> Triple(MASQUE2, Category.H3, 443)
            else -> return emptyList()
        }
        val own = account(ctx, file)?.endpoint?.trim()?.takeIf { it.isNotBlank() }?.let { if (it.count { c -> c == ':' } == 1) it else "$it:$port" }
        val saved = Scanner.rank(EndpointStore.of(ctx).list(cat, NetKind.of(ctx))).map { it.endpoint }
        return (listOfNotNull(own) + saved).distinct().take(INNER_PEERS)
    }

    private const val INNER_PEERS = 4

    /** What [peers] found, for the log and to promote / demote once the core says which one carried it. */
    data class Walk(val peers: List<String>, val category: Category, val tried: List<String>, val scanned: Boolean, val picked: String?)

    @Volatile var lastWalk: Walk? = null
        private set

    /**
     * The gateways the core tries, in order, all from [o]'s own list (Category.of: its tunnel, on the
     * Zero Trust route or not, this kind of network). The server the user picked comes first, untested
     * (it may be one typed by hand), and then never a scan. Else: the one that worked last time, then the
     * saved lists walked by Failover (top 50, then the reserve pool; [fromReserve]: the reserve only), a
     * batch at a time with one live probe each, until some answer. A list with nothing saved is tried at
     * once on the account's own gateway and .1–.4 of its pool on the main ports ([instantTargets], one
     * call of our core); only when that finds nothing, or every saved one is silent, a quick scan of the
     * list's own pool by our core, cut at its time ([onScan] when it starts). [file] is the account the probes use.
     */
    suspend fun peers(ctx: Context, o: Options, file: String, fromReserve: Boolean = false, onScan: () -> Unit): List<String> {
        val cat = Category.of(o)
        val proto = cat.proto
        val n = NetKind.of(ctx)
        val store = EndpointStore.of(ctx)
        if (o.exitOn) {
            // the handshake goes through the config, so what this line lets through says nothing: no probe, no scan
            lastWalk = null
            return exitPeers(cat, store.selected(cat, n), remembered(ctx, cat), store.list(cat, n), account(ctx, file)?.endpoint)
                .also { Engine.note("kanki peers: ${it.size} for the handshake through the country's config, not probed") }
        }
        val picked = if (fromReserve) null else store.selected(cat, n)
        val out = LinkedHashSet<String>()
        picked?.let { out += it }
        if (!fromReserve) remembered(ctx, cat)?.let { out += it }
        val top = if (fromReserve) emptyList() else store.list(cat, n)
        val order = Failover.order(null, top, store.reserve(cat, n), cat::allows, skip = out)
        val disguise = if (proto == Proto.WG) AwgMemory.apply(awg(o), if (o.transport == Transport.AMNEZIA) Prefs.awgLevel(ctx, o.zRoute) else null) else null
        val tried = ArrayList<String>()
        var live = emptyList<String>()
        for ((i, batch) in Failover.batches(order).withIndex()) {
            if (i >= MAX_BATCHES) break
            val rtt = Failover.probeLive(ctx, proto, file, batch.map { it.endpoint }, disguise)
            live = Failover.live(batch, rtt)
            val dead = batch.map { it.endpoint }.filter { it !in rtt }
            store.demote(cat, n, dead)
            tried += dead
            Engine.note("kanki peers: ${cat.tag} batch ${i + 1}: ${rtt.size} of ${batch.size} live" + (if (batch.any { it.source == Failover.Source.RESERVE }) " (reserve)" else ""))
            if (live.isNotEmpty()) break
        }
        out += live
        var scanned = false
        if (picked == null && out.isEmpty()) {
            if (order.isEmpty()) {
                // nothing saved for this list: the account's own gateway and the pool's first addresses, at once
                val targets = instantTargets(cat, account(ctx, file)?.endpoint)
                val rtt = Failover.probeLive(ctx, proto, file, targets, disguise, enough = FIRST_ENOUGH)
                out += rtt.entries.sortedBy { it.value }.map { it.key }.take(Failover.TO_CORE)
                Engine.note("kanki peers: ${cat.tag} empty list, instant test: ${rtt.size} of ${targets.size} answered")
            }
            if (out.isEmpty()) {
                onScan()
                scanned = true
                out += timedScan(ctx, o, cat, file).filter { cat.allows(it) }.take(6)
                out += defaults(ctx, cat, file)
            }
        }
        val before = out.size
        out.retainAll { it == picked || cat.allows(it) }
        if (out.size < before) Engine.note("kanki peers: ${before - out.size} outside the ${cat.tag} pool dropped")
        Engine.note("kanki peers: ${out.size}${if (picked != null) " (picked $picked first)" else ""}${if (scanned) " (after a quick scan)" else " from the saved lists, no scan"}")
        val peers = out.take(10).toList()
        lastWalk = Walk(peers, cat, tried, scanned, picked)
        return peers
    }

    /** A first connect waits for this many gateways, not for the whole test or scan. */
    const val FIRST_ENOUGH = 3

    /**
     * The gateways of a connection through a country's config (pure, tested): the one picked by hand, the
     * last that worked, the best three saved, then the account's own and the first ones of its pool on the main port.
     */
    fun exitPeers(c: Category, picked: String?, last: String?, top: List<WgScan.Hit>, own: String?): List<String> =
        (listOfNotNull(picked, last) + Scanner.rank(top).take(3).map { it.endpoint } +
            instantTargets(c, own).filter { it.endsWith(if (c.proto == Proto.WG) ":2408" else ":443") })
            .filter { it == picked || c.allows(it) }.distinct().take(6)

    /** The main ports of an instant test: WireGuard's that answer most often, MASQUE's seven. */
    val INSTANT_WG_PORTS = listOf(2408, 500, 1701, 4500, 1387, 3854, 7156)
    val INSTANT_MASQUE_PORTS = listOf(443, 4443, 8443, 8095, 500, 1701, 4500)

    /**
     * The targets of an instant test of [c] (pure, tested): the account's own gateway ([own], endpoint_v4,
     * with or without its port) and .1 to .4 of its /24 (or of the pool's first /24), each on the main
     * ports the pool has; only addresses of [c]'s pool.
     */
    fun instantTargets(c: Category, own: String?): List<String> {
        val pools = EndpointPools.pools(c.route, c.proto)
        if (pools.isEmpty()) return emptyList()
        val ip = own?.trim()?.let { if (it.count { ch -> ch == ':' } == 1) it.substringBefore(':') else it }
            ?.takeIf { a -> runCatching { EndpointPools.ipToLong(a) }.isSuccess && pools.any { it.contains(a) } }
        val sub = ip?.substringBeforeLast('.') ?: pools.first().subnets.first()
        val ips = (listOfNotNull(ip) + (1..4).map { "$sub.$it" }).distinct()
        val ports = if (c.proto == Proto.WG) INSTANT_WG_PORTS else INSTANT_MASQUE_PORTS
        return ips.flatMap { a -> ports.map { "$a:$it" } }.filter { c.allows(it) }
    }

    /**
     * [coreScan] cut at its time: on the timeout, or when the connect is cancelled, the core's scan is
     * ended (it answers with what it found so far), never left running on its own.
     */
    private suspend fun timedScan(ctx: Context, o: Options, c: Category, file: String): List<String> = coroutineScope {
        val scan = async(Dispatchers.IO) { coreScan(ctx, o, c, file) }
        try {
            withTimeoutOrNull(if (o.iran) 20_000L else 12_000L) { scan.await() } ?: run {
                cancelScan()
                withContext(NonCancellable) { scan.await() }
            }
        } catch (e: CancellationException) {
            cancelScan()
            throw e
        }
    }

    /**
     * After a connect from the saved lists: [gateway] carried it (to the front of the top list, from
     * the reserve too), the ones handed out before it did not (to the end of the reserve). A server
     * typed by hand that did not carry it stays picked (only the user takes it away).
     */
    fun settle(ctx: Context, gateway: String?, pingMs: Int? = null, colo: String = "") {
        val w = lastWalk ?: return
        val n = NetKind.of(ctx)
        val store = EndpointStore.of(ctx)
        val losers = Failover.losers(w.peers, gateway).filter { it != w.picked }
        store.demote(w.category, n, losers)
        if (gateway != null && w.category.allows(gateway)) store.promote(w.category, n, gateway, pingMs, colo)
        lastWalk = null
    }

    /** The account's own gateway on each of its pool's main ports, then a few well-known ones (personal pools only). */
    private fun defaults(ctx: Context, c: Category, file: String): List<String> {
        val own = account(ctx, file)?.endpoint?.substringBefore(':')?.takeIf { runCatching { EndpointPools.ipToLong(it) }.isSuccess }
        val ports = if (c.proto == Proto.WG) EndpointPools.ZT_QUICK_PORTS else listOf(443)
        return listOfNotNull(own).flatMap { ip -> ports.map { "$ip:$it" } } + when (c) {
            Category.WG -> listOf("162.159.192.1:2408", "162.159.195.1:2408", "188.114.97.1:2408", "162.159.192.1:500")
            Category.H3, Category.H2 -> listOf("162.159.198.1:443", "162.159.198.2:443", "162.159.198.3:443")
            else -> emptyList()
        }
    }

    private const val MAX_BATCHES = 8

    /**
     * Gateways of [c]'s pool (the ranges the user left on) that answer from this network right now,
     * by our core: a real WireGuard handshake with the account's key, a QUIC handshake with its MASQUE
     * key, or TLS over TCP. Fastest first; empty when the core is not here or nothing answered.
     */
    private fun coreScan(ctx: Context, o: Options, c: Category, file: String): List<String> {
        if (!available()) return emptyList()
        val kind = c.proto.key
        val req = JSONObject().put("kind", kind).put("accounts", dir(ctx).absolutePath).put("account", file)
            .put("mode", if (o.iran) "thorough" else "balanced")
            .put("budget", if (o.iran) 18 else 10).put("keep", 6).put("enough", FIRST_ENOUGH)
        // the core scans only this list's own pool (never MASQUE's range for WireGuard, nor another route's)
        val ranges = EndpointStore.of(ctx).ranges(c)
        val pools = EndpointPools.pools(c.route, c.proto).filter { it.cidr in ranges }
        req.put("prefixes", JSONArray(pools.map { it.cidr })).put("ports", JSONArray(pools.flatMap { it.ports }.distinct()))
        if (o.proxy.isNotBlank() && c.proto != Proto.WG) req.put("proxy", o.proxy.trim())
        if (o.ip == IpFamily.V6) req.put("v6", true)
        val reply = runCatching { JSONObject(Native.kankiScan(req.toString()) ?: "{}") }.getOrElse { JSONObject() }
        pumpLog()
        if (!reply.optBoolean("ok")) {
            Engine.note("kanki scan $kind: ${reply.optString("error").ifBlank { "no answer" }}")
            return emptyList()
        }
        val hits = reply.optJSONArray("hits") ?: JSONArray()
        return (0 until hits.length()).map { hits.getJSONObject(it).optString("endpoint") }.filter { it.isNotBlank() }
    }

    /** What one batch of probes found: endpoint → round trip, and how it was paced. */
    data class Batch(val hits: Map<String, Int>, val sent: Int, val rate: Double, val slowdowns: Int, val error: String = "") {
        companion object {
            /** Reads the core's reply (pure, tested): the hits in the order the core gave them (fastest first). */
            fun of(raw: String?): Batch {
                val j = runCatching { JSONObject(raw ?: "{}") }.getOrElse { JSONObject() }
                if (!j.optBoolean("ok")) return Batch(emptyMap(), 0, 0.0, 0, j.optString("error").ifBlank { "no answer" })
                val hits = LinkedHashMap<String, Int>()
                val arr = j.optJSONArray("hits") ?: JSONArray()
                for (i in 0 until arr.length()) {
                    val h = arr.optJSONObject(i) ?: continue
                    val ep = h.optString("endpoint")
                    val rtt = h.optInt("rtt_ms")
                    if (ep.isNotBlank() && rtt > 0) hits.putIfAbsent(ep, rtt)
                }
                return Batch(hits, j.optInt("sent"), j.optDouble("rate", 0.0), j.optInt("slowdowns"))
            }
        }
    }

    /** How a batch is probed: each wait, tries per target, probes a second, how many wait at once. */
    data class Pace(
        val waitMs: Int, val tries: Int = 1, val rate: Double = 0.0, val adaptive: Boolean = false, val concurrency: Int = 0,
        /** a visible scan (progress, log, «توقف»); else quiet, and [stoppable] lets «توقف» still end it */
        val visible: Boolean = false, val stoppable: Boolean = false,
        /** MASQUE: end the batch once this many targets in a row gave no answer (0: ask every one) */
        val giveUp: Int = 0,
        /** end soon after this many answered (0: ask every one) */
        val enough: Int = 0,
    )

    /**
     * Real probes by our core to exactly [targets] of one [kind] (wg, h3, h2) with the account [file]: a
     * WireGuard handshake whose answer (or cookie reply) only the gateway's key can make, Amnezia's
     * packets ([awg]) first when given; a QUIC or TLS handshake that must show the account's pinned
     * gateway key. One call for the whole batch: the core paces it ([pace]). Empty when the core is not here.
     */
    fun batch(ctx: Context, kind: String, file: String, targets: List<String>, pace: Pace, awg: JSONObject? = null): Batch {
        if (targets.isEmpty()) return Batch(emptyMap(), 0, 0.0, 0)
        if (!available()) return Batch(emptyMap(), 0, 0.0, 0, "core not loaded")
        val req = batchRequest(dir(ctx).absolutePath, kind, file, targets, pace, awg)
        val raw = runCatching { Native.kankiScan(req.toString()) }.getOrNull()
        if (pace.visible) pumpLog()
        return Batch.of(raw)
    }

    /** The core's request for [batch] (pure, tested): its budget covers every target at the slowest pace. */
    fun batchRequest(accounts: String, kind: String, file: String, targets: List<String>, pace: Pace, awg: JSONObject? = null): JSONObject {
        val rate = if (pace.rate > 0) pace.rate else Scanner.RATE_PER_S
        val slowest = if (pace.adaptive) Scanner.MIN_RATE_PER_S else rate
        val probes = targets.size * pace.tries
        // the pace, or every probe waiting its whole time a few at once, whichever is slower
        val paced = probes / slowest
        val waited = if (pace.concurrency > 0) probes * pace.waitMs / 1000.0 / pace.concurrency else 0.0
        val budget = (maxOf(paced, waited) + pace.waitMs * pace.tries / 1000.0 + 3).toInt()
        val req = JSONObject().put("kind", kind).put("accounts", accounts).put("account", file)
            .put("targets", JSONArray(targets)).put("only", true)
            .put("wait_ms", pace.waitMs).put("tries", pace.tries).put("keep", targets.size)
            .put("budget", budget).put("rate", rate).put("adaptive", pace.adaptive)
        if (pace.concurrency > 0) req.put("concurrency", pace.concurrency)
        if (pace.giveUp > 0) req.put("give_up", pace.giveUp)
        if (pace.enough > 0) req.put("enough", pace.enough)
        if (!pace.visible) req.put("quiet", true).put("stoppable", pace.stoppable)
        awg?.let { req.put("awg", it) }
        return req
    }

    /** The running visible scan's numbers, read while [batch] blocks. */
    data class Progress(val running: Boolean, val total: Int, val sent: Int, val answered: Int, val rate: Double)

    fun progress(): Progress? = runCatching {
        if (!available()) return null
        val j = JSONObject(Native.kankiScanProgress() ?: return null)
        Progress(j.optBoolean("running"), j.optInt("total"), j.optInt("sent"), j.optInt("answered"), j.optDouble("rate", 0.0))
    }.getOrNull()

    /** Ends the running scans of the core («توقف», a timeout): each returns what it found so far. */
    fun cancelScan() {
        if (available()) runCatching { Native.kankiScanCancel() }
    }

    /**
     * A short real tunnel to [endpoint] with the account [file] and one request through it:
     * where the traffic came out (colo, country) and how long the request took. Null if it
     * did not pass.
     */
    data class Probed(val ip: String, val colo: String, val loc: String, val rttMs: Int)

    /** Why the last [probe] did not pass, as the core said it (English, for the log and the blacklist). */
    @Volatile var lastProbeError: String = ""
        private set

    suspend fun probe(ctx: Context, file: String, kind: String, endpoint: String, awg: JSONObject? = null, timeoutS: Int = 15, level: String? = null): Probed? =
        withContext(Dispatchers.IO) {
            if (!available()) { lastProbeError = "core not loaded"; return@withContext null }
            val req = JSONObject().put("account", File(dir(ctx), file).absolutePath).put("kind", kind)
                .put("endpoint", endpoint).put("timeout_s", timeoutS)
            awg?.let { req.put("awg", it) }
            // the Amnezia level this network passed with last time is tried first
            level?.let { req.put("level", it) }
            val r = runCatching { JSONObject(Native.kankiProbe(req.toString()) ?: "{}") }.getOrElse { JSONObject() }
            pumpLog()
            if (!r.optBoolean("ok")) {
                lastProbeError = r.optString("error").ifBlank { r.optString("error_fa") }.ifBlank { "did not carry a request" }
                null
            } else Probed(r.optString("ip"), r.optString("colo"), r.optString("loc"), r.optInt("rtt_ms"))
        }

    /**
     * Once per phone: the old core's accounts (identity*.toml) become ours, so the user keeps
     * the same WARP device (and a Zero Trust team's) without registering again.
     */
    fun importOld(ctx: Context) {
        if (!available()) return
        val sp = sp(ctx)
        if (sp.getBoolean("kanki_imported", false)) return
        val req = JSONObject().put("from", File(ctx.filesDir, "warp").absolutePath).put("to", dir(ctx).absolutePath)
        val r = runCatching { JSONObject(Native.kankiImport(req.toString()) ?: "{}") }.getOrElse { JSONObject() }
        if (r.optBoolean("ok")) {
            val made = r.optJSONArray("made")?.length() ?: 0
            Engine.note("kanki import: $made account(s) from the old core")
            sp.edit().putBoolean("kanki_imported", true).apply()
        } else {
            Engine.note("kanki import: ${r.optString("error")}")
        }
    }
}
