package cafe.kankipro.warp.core

import android.content.Context
import android.os.SystemClock
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import org.amnezia.awg.backend.Backend
import org.amnezia.awg.backend.GoBackend
import org.amnezia.awg.backend.Tunnel
import org.amnezia.awg.config.Config

/**
 * The gamer mode: WireGuard (or Amnezia) straight on the phone's TUN with the AmneziaWG engine,
 * to a gateway the gamer scan picked. No core, no tun2socks, no SOCKS: a game's UDP packet goes
 * from the TUN into WireGuard and out, the shortest path the phone can give it.
 * The WARP account is the one the core registered (WarpWg); the core only runs to make it once.
 */
object GameEngine {
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private var job: Job? = null

    private class T : Tunnel {
        override fun getName(): String = "kwarp"
        override fun onStateChange(newState: Tunnel.State) {}
        override fun isIpv4ResolutionPreferred(): Boolean = true
        override fun isMetered(): Boolean = false
    }

    private val tunnel = T()
    @Volatile private var backend: Backend? = null

    /** GoBackend's constructor differs between library versions: the one taking a Context first, the rest stubbed. */
    private fun backend(ctx: Context): Backend = backend ?: synchronized(this) {
        backend ?: run {
            val c = GoBackend::class.java.constructors
                .filter { it.parameterTypes.firstOrNull() == Context::class.java }
                .maxBy { it.parameterTypes.size }
            val args = c.parameterTypes.mapIndexed { i, t -> if (i == 0) ctx.applicationContext else stub(t) }.toTypedArray()
            (c.newInstance(*args) as Backend).also { backend = it }
        }
    }

    private fun stub(type: Class<*>): Any? = when {
        type.isInterface -> java.lang.reflect.Proxy.newProxyInstance(type.classLoader, arrayOf(type)) { proxy, m, a ->
            when (m.name) {
                "hashCode" -> System.identityHashCode(proxy)
                "equals" -> proxy === a?.getOrNull(0)
                "toString" -> "KwarpStub"
                else -> when (m.returnType) {
                    java.lang.Boolean.TYPE -> false
                    java.lang.Integer.TYPE -> 0
                    java.lang.Long.TYPE -> 0L
                    else -> null
                }
            }
        }
        type == java.lang.Boolean.TYPE -> false
        type == java.lang.Integer.TYPE -> 0
        type == java.lang.Long.TYPE -> 0L
        else -> null
    }

    fun isUp(ctx: Context): Boolean =
        runCatching { backend(ctx).getState(tunnel) == Tunnel.State.UP }.getOrDefault(false)

    // ------------------------------------------------------------ scanning

    private val _scan = MutableStateFlow<ScanState>(ScanState())
    val scan: StateFlow<ScanState> = _scan

    data class ScanState(
        val running: Boolean = false,
        val done: Int = 0,
        val total: Int = 0,
        val found: Int = 0,
        /** This network's verified endpoints: Zero Trust's (game_z) first, then the personal ones (game_normal). */
        val hits: List<WgScan.Hit> = emptyList(),
        val network: String = "",
        val error: String? = null,
        /** 1: first look, 2: the account's handshake ×5, 3: a real connection to each, for its city. */
        val phase: Int = 1,
        /** The quick scan: an even quota of every subnet and port; the full one a wide spread. */
        val fast: Boolean = false,
        /** «Zero Trust» while its route is scanned, "" for the personal one. */
        val route: String = "",
    )

    private fun store(ctx: Context) = EndpointStore.of(ctx)

    /** This network's saved endpoints of both routes, Zero Trust first. */
    fun saved(ctx: Context): List<WgScan.Hit> {
        val n = NetKind.of(ctx)
        val st = store(ctx)
        return st.list(Category.GAME_Z, n) + st.list(Category.GAME_NORMAL, n)
    }

    /**
     * Saves a route's new scan of one tunnel; the list's endpoints of the other tunnel (WireGuard or
     * MASQUE) stay, the list it replaces goes to the backup.
     */
    private fun keep(ctx: Context, cat: Category, proto: Proto, hits: List<WgScan.Hit>) {
        if (hits.isEmpty()) return
        val n = NetKind.of(ctx)
        val st = store(ctx)
        st.save(cat, n, hits + st.list(cat, n).filter { it.proto != proto })
    }

    /**
     * The gamer scan for [transport] (Amnezia scans with its disguise) on this network: the Zero
     * Trust route with the team's account and only its own ranges first, when a team is joined, then
     * the personal route the same way.
     */
    fun startScan(ctx: Context, transport: Transport, fast: Boolean = false) {
        if (_scan.value.running) return
        val net = NetKind.of(ctx)
        _scan.value = ScanState(running = true, network = net.key, hits = saved(ctx), fast = fast)
        scope.launch {
            val proto = if (transport == Transport.MASQUE_H3) Proto.H3 else Proto.WG
            val reg = if (proto == Proto.H3) Transport.MASQUE_H3 else Transport.WIREGUARD
            val err = Engine.register(ctx, reg)
            val personal = WarpWg.load(ctx)
            if (err != null || (proto == Proto.WG && personal == null)) {
                _scan.value = _scan.value.copy(running = false, error = err ?: "اکانت WireGuard پیدا نشد")
                return@launch
            }
            val disguise = transport == Transport.AMNEZIA
            val team = ZeroTrust.team(ctx)
            val zt = ZeroTrust.identity(ctx)
            val routes = listOfNotNull(if (team != null && zt != null) Triple(Route.ZERO_TRUST, zt, team) else null) +
                listOfNotNull(personal?.let { Triple(Route.PERSONAL, it, "") } ?: if (proto == Proto.H3) Triple(Route.PERSONAL, null, "") else null)
            var total = 0
            for ((route, id, teamName) in routes) {
                val label = if (route == Route.ZERO_TRUST) "Zero Trust" else ""
                val progress = { p: EndpointScan.Progress ->
                    _scan.value = _scan.value.copy(phase = p.stage, done = p.done, total = p.total, route = label,
                        found = if (p.stage == 1) p.found else _scan.value.found)
                }
                val hits = runCatching {
                    if (proto == Proto.H3) {
                        val seed = if (route == Route.ZERO_TRUST) id?.assigned.orEmpty() else EndpointScan.seedOf(EndpointScan.masqueFile(ctx))
                        val found = EndpointScan.quic(route, fast, seed, progress)
                        EndpointScan.throughCore(ctx, Transport.MASQUE_H3, found, teamName, if (fast) 3 else 6, onlyVerified = true, onProgress = progress)
                    } else {
                        val found = EndpointScan.wireguard(id!!, route, disguise, fast, progress)
                        Engine.note("scan${if (label.isNotEmpty()) " $label" else ""}: ${_scan.value.found} answered the first look; ${found.size} passed five handshakes")
                        if (found.isEmpty()) found else locate(ctx, id, disguise, found, if (fast) 4000 else 6000)
                    }
                }.getOrElse { e ->
                    if (e is kotlinx.coroutines.CancellationException) throw e
                    Engine.note("scan: ${e.message}")
                    emptyList()
                }
                keep(ctx, if (route == Route.ZERO_TRUST) Category.GAME_Z else Category.GAME_NORMAL, proto, hits)
                total += hits.size
            }
            val hits = saved(ctx)
            _scan.value = _scan.value.copy(
                running = false, hits = hits, route = "",
                error = if (total == 0) "هیچ دروازه‌ای از این شبکه تأیید نشد" else null,
            )
        }
    }

    /**
     * Brings the engine up on the best gateway of each /24 for a few seconds, asks Cloudflare's trace
     * which data centre answered, and measures the ping a game would see (DNS round trip through the
     * tunnel). Anycast is routed per range, so the others of the range take its city. A range whose
     * gateway carries nothing is dropped: its handshake passed, but no game would get through.
     */
    private suspend fun locate(
        ctx: Context, id: WarpWg, disguise: Boolean, hits: List<WgScan.Hit>, waitMs: Long,
    ): List<WgScan.Hit> {
        val range = { h: WgScan.Hit -> h.endpoint.substringBeforeLast(':').substringBeforeLast('.') }
        val heads = hits.groupBy(range).values.map { it.first() }
        val city = HashMap<String, Triple<String, String, Int>>() // range → (colo, country, dns ping)
        val mtu = Prefs.options(ctx).mtuFor(Transport.AMNEZIA)
        for ((n, h) in heads.withIndex()) {
            _scan.value = _scan.value.copy(phase = 3, done = n, total = heads.size, found = city.size)
            try {
                up(ctx, id.config(h.endpoint, disguise, mtu = mtu, dns = dns(ctx)))
                var e: Probe.Egress? = null
                val until = SystemClock.elapsedRealtime() + waitMs
                while (e == null && SystemClock.elapsedRealtime() < until) {
                    e = Probe.direct(2000)
                    if (e == null) delay(200)
                }
                if (e != null) {
                    val ping = Probe.dnsPing(3, 1200)?.toInt() ?: h.pingMs
                    city[range(h)] = Triple(e.colo.uppercase(), e.loc.uppercase(), ping)
                    Engine.note("scan: ${h.endpoint} → ${e.colo} ${ping}ms")
                }
            } catch (e: Exception) {
                Engine.note("scan: ${h.endpoint} not usable (${reason(e)})")
            } finally {
                runCatching { backend(ctx).setState(tunnel, Tunnel.State.DOWN, null) }
            }
        }
        _scan.value = _scan.value.copy(done = heads.size, found = city.size)
        return hits.mapNotNull { h ->
            val (colo, loc, ping) = city[range(h)] ?: return@mapNotNull null
            // the one connected to has the real in-tunnel ping; the others keep their handshake ping
            if (h in heads) h.copy(colo = colo, loc = loc, pingMs = ping) else h.copy(colo = colo, loc = loc)
        }
    }

    /** Makes [hit] its list's first choice on this network (the one connect uses). */
    fun pick(ctx: Context, hit: WgScan.Hit) {
        store(ctx).promote(if (hit.zt) Category.GAME_Z else Category.GAME_NORMAL, NetKind.of(ctx), hit.endpoint)
        _scan.value = _scan.value.copy(hits = saved(ctx), network = NetKind.of(ctx).key)
    }

    fun loadSaved(ctx: Context) {
        if (_scan.value.running) return
        store(ctx).migrateLegacy()
        _scan.value = ScanState(network = NetKind.of(ctx).key, hits = saved(ctx))
    }

    /** The chosen DNS profile's servers. */
    private fun dns(ctx: Context): List<String> = DnsStore(SharedPrefsKv.of(ctx)).byId(Prefs.options(ctx).dnsId).servers

    // ---------------------------------------------------------- connecting

    /**
     * Connects the gamer mode: the account (once), a gateway (the chosen one, else this network's
     * best saved one, else a quick scan), the engine, and then a real request through the tunnel
     * before it says «وصل». Zero Trust goes only to its own range, the personal account only to its own.
     */
    fun connect(ctx: Context, transport: Transport, endpoint: String?) {
        job?.cancel()
        Engine.resetStats()
        Engine.update { ConnState(phase = Phase.CONNECTING, transport = transport, attempt = 1, attempts = 1,
            message = "آماده کردن اکانت…", gamer = true) }
        job = scope.launch {
            try {
                val err = Engine.register(ctx, Transport.WIREGUARD)
                val id = WarpWg.load(ctx) ?: error(err ?: "اکانت WireGuard ساخته نشد")
                Engine.update { it.copy(proven = 1, message = "انتخاب بهترین دروازه برای بازی…") }
                val n = NetKind.of(ctx)
                val st = store(ctx)
                fun wg(c: Category, r: Route) = st.list(c, n).filter { it.proto == Proto.WG && EndpointPools.allows(r, Proto.WG, it.endpoint) }
                var mine = wg(Category.GAME_NORMAL, Route.PERSONAL)
                if (endpoint == null && mine.isEmpty() && wg(Category.GAME_Z, Route.ZERO_TRUST).isEmpty()) {
                    Engine.update { it.copy(message = "اسکن سریع دروازه‌ها برای بازی…") }
                    val found = EndpointScan.wireguard(id, Route.PERSONAL, transport == Transport.AMNEZIA, true) {}
                    keep(ctx, Category.GAME_NORMAL, Proto.WG, found)
                    mine = wg(Category.GAME_NORMAL, Route.PERSONAL)
                }
                var egress: Probe.Egress? = null
                var used = ""
                // Zero Trust first when the user joined a team; if no gateway passes with it, the
                // personal WARP account goes through its own gateways, as before.
                val team = ZeroTrust.team(ctx)
                val ztId = ZeroTrust.identity(ctx)
                val personalList = (listOfNotNull(endpoint?.takeIf { EndpointPools.allows(Route.PERSONAL, Proto.WG, it) }) +
                    mine.map { it.endpoint }).distinct().take(4)
                val ztList = if (ztId == null) emptyList() else (listOfNotNull(endpoint?.takeIf { EndpointPools.allows(Route.ZERO_TRUST, Proto.WG, it) }) +
                    ztId.ownGateways() + wg(Category.GAME_Z, Route.ZERO_TRUST).map { it.endpoint }).distinct().take(6)
                val accounts = listOfNotNull(ztId?.let { Triple(it, "Zero Trust ($team)", ztList) }) + Triple(id, "", personalList)
                if (accounts.all { it.third.isEmpty() }) error("هیچ دروازه‌ای از این شبکه تأیید نشده؛ «اسکن» را بزن")
                var via = ""
                // Zero Trust with the Amnezia junk only when its gateway answers a disguised handshake
                var ztDisguise = false
                val mtu = Prefs.options(ctx).mtuFor(transport)
                for ((acct, label, list) in accounts) {
                    if (egress != null) break
                    if (list.isEmpty()) continue
                    if (label.isNotEmpty()) Engine.note("game: trying $label first")
                    else if (accounts.size > 1 && (transport != Transport.AMNEZIA || ztDisguise)) Engine.note("game: Zero Trust did not pass; back to personal WARP")
                    if (acct.team) {
                        Engine.note("game: Zero Trust gateways ${list.joinToString(" ")}")
                        list.firstOrNull()?.let { gw ->
                            Engine.note("game: zt check: " + WgScan.raw(acct.config(gw, false), gw))
                            if (transport == Transport.AMNEZIA) {
                                val r = WgScan.raw(acct.config(gw, true), gw)
                                ztDisguise = "valid true" in r
                                Engine.note("game: zt check amnezia: $r")
                            }
                        }
                        // Amnezia picked means Amnezia: when the team gateway will not take the disguise,
                        // Zero Trust is skipped and the personal account goes with the full disguise.
                        if (transport == Transport.AMNEZIA && !ztDisguise) {
                            Engine.note("game: Zero Trust does not take Amnezia; personal WARP with Amnezia instead")
                            continue
                        }
                    }
                    for ((i, ep) in list.withIndex()) {
                        Engine.update { it.copy(gateway = ep, proven = 1, attempt = i + 1, attempts = list.size,
                            message = when {
                                i == 0 && label.isNotEmpty() -> "روشن کردن موتور بازی با Zero Trust…"
                                i == 0 -> "روشن کردن موتور بازی…"
                                else -> "دروازه‌ی قبلی رد شد؛ امتحان $ep…"
                            }) }
                        up(ctx, acct.config(ep, transport == Transport.AMNEZIA && (!acct.team || ztDisguise), mtu = mtu, dns = dns(ctx)))
                        Engine.update { it.copy(proven = 2, message = "دست دادن با کلادفلر…") }
                        // Gateway proven = data came back from it; internet proven = a real request answered.
                        val deadline = SystemClock.elapsedRealtime() + 9_000
                        while (SystemClock.elapsedRealtime() < deadline && egress == null) {
                            if (rx(ctx) > 0) Engine.update { if (it.proven < 3) it.copy(proven = 3) else it }
                            egress = Probe.direct(2500)
                            if (egress == null) delay(300)
                        }
                        if (egress != null) { used = ep; via = label; current = Triple(acct, ep, transport == Transport.AMNEZIA && (!acct.team || ztDisguise)); break }
                        Engine.note("game: $ep did not pass the tunnel test")
                        runCatching { backend(ctx).setState(tunnel, Tunnel.State.DOWN, null) }
                    }
                }
                val out0 = egress ?: error("هیچ‌کدام از دروازه‌ها از داخل تونل جواب نداد؛ دوباره «اسکن» بزن")
                val out = out0.copy(pingMs = Probe.dnsPing() ?: out0.pingMs)
                // The one that worked goes to the top of this network's list.
                saved(ctx).firstOrNull { it.endpoint == used }?.let { pick(ctx, it) }
                val ep = used
                // Say what really connected: Amnezia only when the engine took the config with its junk packets.
                val actual = when {
                    via.isNotEmpty() && !ztDisguise -> "WireGuard ساده"
                    transport != Transport.AMNEZIA -> "WireGuard ساده (بی‌پوشش)"
                    took == "full" -> "Amnezia · پوشش کامل (امضای I1–I4 + آشغال)"
                    took == "without I1..I3" -> "Amnezia · فقط بسته‌ی آشغال (موتور امضاها را نپذیرفت)"
                    else -> "WireGuard ساده: موتور پوشش Amnezia را نپذیرفت"
                } + (if (via.isNotEmpty()) " · $via" else "")
                Engine.note("game: verified $ep: ${out.ip} ${out.colo} (MTU $mtu)")
                Engine.note("✓ وصل با: $actual")
                Engine.update { it.copy(phase = Phase.RUNNING, proven = 4, message = "", egress = out, actual = actual,
                    startedAt = SystemClock.elapsedRealtime()) }
                // accounts the open network could not make, now through this tunnel
                scope.launch { Engine.prepareAll(ctx) }
                watch(ctx, mtu)
            } catch (e: kotlinx.coroutines.CancellationException) {
                throw e
            } catch (e: Exception) {
                runCatching { backend(ctx).setState(tunnel, Tunnel.State.DOWN, null) }
                Engine.note("game: ${e.message}")
                Engine.update { it.copy(phase = Phase.ERROR, proven = 0, error = e.message ?: reason(e), message = "", gamer = true) }
            }
        }
    }

    /** The account, gateway and disguise of the running connection, for a rebind. */
    @Volatile private var current: Triple<WarpWg, String, Boolean>? = null

    /**
     * Starts the engine with [text], and if the engine refuses it, again with less: first without the
     * I1..I3 signature packets (the part an engine build is most likely to refuse), then with no
     * disguise at all. Each refusal is written to the log with the engine's own reason, so a
     * «وصل نشد» never comes without one.
     */
    /** Which of [up]'s configs the engine took: «full» (with the disguise) or a simpler one. */
    @Volatile private var took = ""

    private fun up(ctx: Context, text: String) {
        val noI = text.lines().filterNot { it.trim().matches(Regex("I[1-5]\\s*=.*")) }.joinToString("\n")
        val plain = noI.lines().filterNot { it.trim().matches(Regex("J(c|min|max)\\s*=.*")) }.joinToString("\n")
        val tries = listOf("full" to text, "without I1..I3" to noI, "plain WireGuard" to plain).distinctBy { it.second }
        var last: Exception? = null
        for ((name, cfg) in tries) {
            try {
                val config = Config.parse(cfg.byteInputStream())
                backend(ctx).setState(tunnel, Tunnel.State.UP, config)
                took = name
                if (name != "full") Engine.note("game: the engine took the config $name")
                return
            } catch (e: Exception) {
                last = e
                Engine.note("game: the engine refused the config ($name): ${reason(e)}")
                runCatching { backend(ctx).setState(tunnel, Tunnel.State.DOWN, null) }
            }
        }
        throw IllegalStateException("موتور بازی روشن نشد: ${reason(last)}")
    }

    /** The engine's exceptions often carry no message, only a reason code: say that instead. */
    private fun reason(e: Throwable?): String {
        if (e == null) return "?"
        val code = runCatching { e.javaClass.getMethod("getReason").invoke(e)?.toString() }.getOrNull()
        return listOfNotNull(e.message?.takeIf { it.isNotBlank() }, code, e.javaClass.simpleName).first()
    }

    /**
     * Rebind: when the phone moves to another network (Wi-Fi ↔ mobile), the engine's socket still
     * belongs to the old one. The tunnel is brought down and up again at once on the same gateway, so
     * the handshake goes out of the new network; the game sees a second's pause instead of a dead tunnel.
     */
    private suspend fun rebind(ctx: Context, mtu: Int) {
        val (acct, ep, disguise) = current ?: return
        Engine.note("game: network changed; rebinding to $ep")
        Engine.update { it.copy(message = "شبکه عوض شد؛ وصل دوباره…") }
        runCatching { backend(ctx).setState(tunnel, Tunnel.State.DOWN, null) }
        runCatching { up(ctx, acct.config(ep, disguise, mtu = mtu, dns = dns(ctx))) }
            .onFailure { Engine.note("game: rebind failed: ${reason(it)}") }
        Engine.update { it.copy(message = "") }
    }

    private suspend fun watch(ctx: Context, mtu: Int) {
        var tick = 0
        var lastRx = 0L
        var lastTx = 0L
        val watcher = NetWatch(ctx)
        try {
            while (scope.isActive) {
                if (watcher.changed()) rebind(ctx, mtu)
                val s = stats(ctx)
                if (s != null) {
                    val (rxB, txB) = s
                    Engine.setTraffic(Traffic(up = txB, down = rxB, upRate = (txB - lastTx).coerceAtLeast(0),
                        downRate = (rxB - lastRx).coerceAtLeast(0)))
                    lastRx = rxB; lastTx = txB
                }
                if (!isUp(ctx)) {
                    Engine.update { it.copy(phase = Phase.ERROR, proven = 0, error = "موتور بازی متوقف شد") }
                    return
                }
                // the ping every 5 s (one small DNS packet), where the traffic comes out every 60 s
                if (tick > 0 && tick % 5 == 0) Probe.dnsPing()?.let { ms ->
                    Engine.update { s -> s.copy(egress = s.egress?.copy(pingMs = ms)) }
                }
                if (tick > 0 && tick % 60 == 0) Probe.direct(4000)?.let { e ->
                    Engine.update { it.copy(egress = e.copy(pingMs = it.egress?.pingMs ?: e.pingMs)) }
                }
                tick++
                delay(1000)
            }
        } finally {
            watcher.close()
        }
    }

    fun disconnect(ctx: Context) {
        job?.cancel()
        job = null
        current = null
        runCatching { backend(ctx).setState(tunnel, Tunnel.State.DOWN, null) }
        Engine.resetStats()
        Engine.update { ConnState() }
    }

    private fun rx(ctx: Context): Long = stats(ctx)?.first ?: 0L

    /** Bytes received and sent this session. */
    private fun stats(ctx: Context): Pair<Long, Long>? = runCatching {
        val s: Any = backend(ctx).getStatistics(tunnel)
        val rx = s.javaClass.getMethod("totalRx").invoke(s) as Long
        val tx = s.javaClass.getMethod("totalTx").invoke(s) as Long
        rx to tx
    }.getOrNull()
}
