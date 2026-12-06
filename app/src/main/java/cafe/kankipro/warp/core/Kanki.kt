package cafe.kankipro.warp.core

import android.content.Context
import kotlinx.coroutines.Dispatchers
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
 * Accounts are JSON files in files/kanki: wg.json, masque.json, masque2.json (MIM's inner hop)
 * and team-<team>.json (Zero Trust).
 */
object Kanki {
    const val WG = "wg.json"
    const val MASQUE = "masque.json"
    const val MASQUE2 = "masque2.json"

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
    ) {
        val ready: Boolean get() = state == "ready"
        val ended: Boolean get() = state == "failed" || state == "stopped"
    }

    fun status(): Status = runCatching {
        val j = JSONObject(Native.kankiStatus() ?: "{}")
        Status(j.optString("state", "stopped"), j.optString("gateway"), j.optString("inner"), j.optString("detail"),
            // the short Persian reason when the core has one, the English one in brackets for the log
            j.optString("error_fa").ifBlank { j.optString("error") }, j.optLong("up"), j.optLong("down"), j.optInt("connects"),
            j.optString("colo"), j.optString("loc"), j.optString("exit_ip"), j.optString("level"),
            j.optString("code"), j.optString("error"))
    }.getOrElse { Status("stopped", "", "", "", it.message.orEmpty(), 0, 0, 0, code = Err.CORE_ERROR, english = it.message.orEmpty()) }

    /** The status's failure as code and English detail, or null when there is none. */
    fun Status.err(fallback: String): Err? = if (error.isBlank() && english.isBlank()) null else Err.fromCore(code, english.ifBlank { error }, fallback)

    /** Starts a session; null on success, else why not (the core's code and English message). */
    fun start(cfg: JSONObject): Err? {
        if (!available()) return Err(Err.CORE_NOT_LOADED, "core not loaded: ${Native.kankiError}")
        val logged = JSONObject(cfg.toString()).apply { remove("tun_fd") }
        Engine.note("kanki ${logged}")
        val reply = runCatching { JSONObject(Native.kankiStart(cfg.toString()) ?: "{}") }.getOrElse { JSONObject() }
        return if (reply.optBoolean("ok")) null else Err.fromCore(reply.optString("code"), reply.optString("error").ifBlank { "the core did not start" })
    }

    fun stop() {
        if (available()) runCatching { Native.kankiStop() }
    }

    /** Moves the core's new log lines to the log screen. */
    fun pumpLog() {
        if (!available()) return
        val raw = runCatching { Native.kankiLog() }.getOrNull() ?: return
        Engine.coreLines(raw.lineSequence().map { it.trimEnd() }.filter { it.isNotBlank() }.toList())
    }

    /** The core's «what carries the traffic» line, said in Persian. */
    fun persian(detail: String): String = detail
        .replace("MASQUE in MASQUE", "MASQUE در MASQUE")
        .replace("Amnezia · full disguise", "Amnezia · پوشش کامل (امضای I1–I4 + آشغال)")
        .replace("Amnezia · junk only", "Amnezia · فقط بسته‌ی آشغال")
        .replace("WireGuard plain", "WireGuard ساده (بی‌پوشش)")

    fun version(): String? = runCatching {
        if (!available()) null else Native.kankiVersion()?.let { JSONObject(it).optString("version").ifBlank { null } }
    }.getOrNull()

    // ------------------------------------------------------------------ config

    /** The core's transport name, and whether its (outer) MASQUE hop runs over HTTP/2. */
    private fun mode(o: Options): Pair<String, Boolean> = when (o.transport) {
        Transport.AMNEZIA, Transport.WIREGUARD -> "wg" to false
        Transport.MASQUE_H2 -> "masque" to true
        Transport.MASQUE_H3 -> "masque" to false
        // two layers: in Iran mode the outer hop goes over TCP 443, which UDP blocking leaves alone
        Transport.GOOL -> "gool" to o.iran
        Transport.MIM -> "mim" to o.iran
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
            .put("socks", "127.0.0.1:${o.port}")
            .put("dns", JSONArray(dnsFor(ctx, o)))
            .put("keepalive", 20)
            .put("peer_wait", if (o.iran) 10 else 7)
            .put("quic_v2", o.quicV2)
            .put("ech", o.ech)
        j.put("sni", o.sni.value ?: "www.cloudflare.com")
        if (o.fragment || o.iran) {
            val f = if (o.iran && o.frag == Frag.STANDARD) Frag.IRAN else o.frag
            j.put("fragment", true).put("frag_size", f.size).put("frag_delay", f.delay)
        }
        if (o.fragment || o.iran) j.put("frag_mode", o.fragMode.value)
        if (o.apiShield) j.put("frag_api", o.fragment || o.iran).put("ech_api", o.ech)
        o.noize.value?.takeIf { it != "off" }?.let { j.put("noize", it) }
        if (o.iran && o.noize == Noize.AUTO) j.put("noize", "auto")
        val learnt = if (o.transport == Transport.AMNEZIA) Prefs.awgLevel(ctx, o.zRoute) else null
        AwgMemory.apply(awg(o), learnt)?.let { j.put("awg", it) }
        if (account != null) j.put(if (transport == "wg") "wg_account" else "masque_account", account)
        if (account != null || picked) j.put("remember", false)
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
        exitList(o.exitAllow).takeIf { it.isNotEmpty() }?.let { j.put("exit", JSONObject().put("allow", JSONArray(it))) }
        // WireGuard / Amnezia straight to Cloudflare (games): a dead tunnel is noticed in 10 s, two misses and it reconnects
        if (protoOf(o) == Proto.WG && o.transport in Options.Z_TRANSPORTS) j.put("keepalive", 15).put("health", 10)
        j.put("verify_wait", if (o.iran) 15 else 10)
        return j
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

    /** The account file a connection with [o] uses for its (outer) tunnel: the team's on the Zero Trust route. */
    fun accountFile(ctx: Context, o: Options): String? = when {
        o.zRoute && protoOf(o) == Proto.WG -> ZeroTrust.team(ctx)?.let { ZeroTrust.wgName(it) }
        o.zRoute -> ZeroTrust.masqueFile(ctx)?.name
        o.transport == Transport.MIM -> MASQUE2
        protoOf(o) == Proto.WG -> WG
        else -> MASQUE
    }

    /** What [peers] found, for the log and to promote / demote once the core says which one carried it. */
    data class Walk(val peers: List<String>, val category: Category, val tried: List<String>, val scanned: Boolean, val picked: String?)

    @Volatile var lastWalk: Walk? = null
        private set

    /**
     * The gateways the core tries, in order, all from [o]'s own list (Category.of: its tunnel, on the
     * Zero Trust route or not, this kind of network). The server the user picked comes first, untested
     * (it may be one typed by hand). Then no scan: the one that worked last time, then the saved lists
     * walked by Failover (top 50, then the reserve pool; [fromReserve]: the reserve only), a batch at a
     * time with one live probe each, until some answer. Only when every saved one is silent (or there are
     * none) a quick scan of the list's own pool by our core. [file] is the account the probes use.
     */
    suspend fun peers(ctx: Context, o: Options, file: String, fromReserve: Boolean = false, onScan: () -> Unit): List<String> {
        val cat = Category.of(o)
        val proto = cat.proto
        val n = NetKind.of(ctx)
        val store = EndpointStore.of(ctx)
        val picked = if (fromReserve) null else store.selected(cat, n)
        val out = LinkedHashSet<String>()
        picked?.let { out += it }
        if (!fromReserve) remembered(ctx, cat)?.let { out += it }
        val top = if (fromReserve) emptyList() else store.list(cat, n)
        val order = Failover.order(null, top, store.reserve(cat, n), cat::allows, skip = out)
        val wg = if (proto == Proto.WG) WarpWg.load(File(dir(ctx), file)) else null
        val cfg: ((String) -> String)? = wg?.let { w -> { ep: String -> w.config(ep, o.transport == Transport.AMNEZIA, junk = o.junk) } }
        val tried = ArrayList<String>()
        var live = emptyList<String>()
        for ((i, batch) in Failover.batches(order).withIndex()) {
            if (i >= MAX_BATCHES) break
            val rtt = Failover.probeLive(proto, batch.map { it.endpoint }, cfg)
            live = Failover.live(batch, rtt)
            val dead = batch.map { it.endpoint }.filter { it !in rtt }
            store.demote(cat, n, dead)
            tried += dead
            Engine.note("kanki peers: ${cat.key} batch ${i + 1}: ${rtt.size} of ${batch.size} live" + (if (batch.any { it.source == Failover.Source.RESERVE }) " (reserve)" else ""))
            if (live.isNotEmpty()) break
        }
        out += live
        var scanned = false
        if (out.size <= (if (picked != null) 1 else 0)) {
            onScan()
            scanned = true
            val found = withTimeoutOrNull(if (o.iran) 20_000L else 12_000L) { coreScan(ctx, o, cat, file) }.orEmpty()
            out += found.filter { cat.allows(it) }.take(6)
            out += defaults(ctx, cat, file)
        }
        val before = out.size
        out.retainAll { it == picked || cat.allows(it) }
        if (out.size < before) Engine.note("kanki peers: ${before - out.size} outside the ${cat.key} pool dropped")
        Engine.note("kanki peers: ${out.size}${if (picked != null) " (picked $picked first)" else ""}${if (scanned) " (after a quick scan)" else " from the saved lists, no scan"}")
        val peers = out.take(10).toList()
        lastWalk = Walk(peers, cat, tried, scanned, picked)
        return peers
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
            .put("budget", if (o.iran) 18 else 10).put("keep", 6)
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

    /**
     * One real MASQUE handshake by our core to [endpoint] with the account [file] (QUIC for «h3», TLS
     * over TCP for «h2»), up to [tries] times, each given [waitMs]: its time in ms, or null (also when
     * the core is not here). Stage 2 of a MASQUE scan measures with this: Cloudflare does not answer
     * the version-negotiation probe of stage 1 again to the same address soon after.
     */
    fun handshake(ctx: Context, kind: String, file: String, endpoint: String, waitMs: Int, tries: Int): Int? {
        if (!available()) return null
        val req = JSONObject().put("kind", kind).put("accounts", dir(ctx).absolutePath).put("account", file)
            .put("targets", JSONArray(listOf(endpoint))).put("only", true).put("quiet", true)
            .put("wait_ms", waitMs).put("tries", tries).put("concurrency", 1).put("keep", 1)
            .put("budget", (waitMs * tries + 999) / 1000 + 2)
        val reply = runCatching { JSONObject(Native.kankiScan(req.toString()) ?: "{}") }.getOrElse { JSONObject() }
        if (!reply.optBoolean("ok")) return null
        return reply.optJSONArray("hits")?.optJSONObject(0)?.optInt("rtt_ms")?.takeIf { it > 0 }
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

    suspend fun probe(ctx: Context, file: String, kind: String, endpoint: String, awg: JSONObject? = null, timeoutS: Int = 15): Probed? =
        withContext(Dispatchers.IO) {
            if (!available()) { lastProbeError = "core not loaded"; return@withContext null }
            val req = JSONObject().put("account", File(dir(ctx), file).absolutePath).put("kind", kind)
                .put("endpoint", endpoint).put("timeout_s", timeoutS)
            awg?.let { req.put("awg", it) }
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
