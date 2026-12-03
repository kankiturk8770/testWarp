package cafe.kankipro.warp.service

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import android.os.SystemClock
import cafe.kankipro.warp.MainActivity
import cafe.kankipro.warp.R
import cafe.kankipro.warp.core.ConnState
import cafe.kankipro.warp.core.CrashLog
import cafe.kankipro.warp.core.Category
import cafe.kankipro.warp.core.EndpointPools
import cafe.kankipro.warp.core.EndpointStore
import cafe.kankipro.warp.core.NetKind
import cafe.kankipro.warp.core.Proto
import cafe.kankipro.warp.core.Route
import cafe.kankipro.warp.core.Engine
import cafe.kankipro.warp.core.ZeroTrust
import cafe.kankipro.warp.core.IpTest
import cafe.kankipro.warp.core.fail
import cafe.kankipro.warp.core.Kanki
import cafe.kankipro.warp.core.PrivateDns
import cafe.kankipro.warp.core.SplitTunnelRoutes
import cafe.kankipro.warp.core.Traffic
import cafe.kankipro.warp.core.Transport
import cafe.kankipro.warp.core.Options
import cafe.kankipro.warp.core.Phase
import cafe.kankipro.warp.core.Prefs
import cafe.kankipro.warp.core.Probe
import cafe.kankipro.warp.core.Failover
import cafe.kankipro.warp.core.NetWatch
import cafe.kankipro.warp.core.WarpWg
import cafe.kankipro.warp.core.Err
import cafe.kankipro.warp.core.ErrException
import cafe.kankipro.warp.core.ErrScope
import cafe.kankipro.warp.core.ScanJob
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import java.util.concurrent.atomic.AtomicInteger

/**
 * The whole connection, 0 to 100:
 *  1. a TUN for every app except this one (the core's own traffic must not loop into it)
 *  2. for each transport of the chain: its WARP account, the saved gateways (top 50, then the
 *     reserve), and our core (libkanki.so) takes the TUN itself and opens WireGuard/MASQUE
 *  3. an HTTPS request through the tunnel must come back; only then «متصل»
 *  4. while running: traffic every second, core health, ping every 30 s
 */
class WarpService : VpnService() {
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val session = AtomicInteger(0)
    @Volatile private var tun: ParcelFileDescriptor? = null
    private var worker: Job? = null
    private var watch: Job? = null
    @Volatile private var netWatch: NetWatch? = null
    /** Whose screen this connect's error belongs to (mode, protocol, route). */
    @Volatile private var errScope: ErrScope? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        CrashLog.install(applicationContext)
        when (intent?.action) {
            ACTION_STOP -> shutdown(null as Err?)
            ACTION_START -> {
                foreground("در حال اتصال…")
                if (worker?.isActive != true) {
                    val options = Prefs.options(this)
                    val reserve = intent.getBooleanExtra(EXTRA_RESERVE, false)
                    worker = scope.launch { bringUp(options, reserve) }
                }
            }
            ACTION_GAME -> {
                foreground("در حال اتصال حالت بازی…")
                if (worker?.isActive != true) {
                    val options = Prefs.options(this)
                    val endpoint = intent.getStringExtra(EXTRA_ENDPOINT)
                    val reserve = intent.getBooleanExtra(EXTRA_RESERVE, false)
                    worker = scope.launch { bringUpGame(options, endpoint, reserve) }
                }
            }
        }
        return START_NOT_STICKY
    }

    private suspend fun bringUp(options: Options, fromReserve: Boolean = false) {
        val mine = session.incrementAndGet()
        fun alive() = session.get() == mine
        Prefs.loadMasque199(this)
        Engine.resetStats()
        errScope = ErrScope.of(options.copy(gamer = false), false)
        Engine.update { it.copy(phase = Phase.CONNECTING, proven = 0, error = null, errCode = null, errScope = null, egress = null,
            gateway = "", message = "آماده کردن تونل گوشی…", gamer = false) }
        try {
            if (!Kanki.available()) fail(Err.CORE_NOT_LOADED, "core not loaded: ${cafe.kankipro.warp.core.Native.kankiError ?: "unknown"}")
            val chain = Options.chain(options, Prefs.lastGood(this))
            Engine.chainText = chain.joinToString(" → ") { it.transport.title }
            Engine.note("chain: " + Engine.chainText)
            var lastError: Err? = null
            for ((i, c) in chain.withIndex()) {
                if (!alive()) return
                Engine.update { it.copy(transport = c.transport, attempt = i + 1, attempts = chain.size,
                    proven = 0, gateway = "", message = "روشن کردن هسته با ${c.transport.title}…") }
                Engine.note("try ${i + 1}/${chain.size}: ${c.transport.title}")
                val err = tryKanki(mine, c, i, fromReserve && i == 0) ?: return
                if (!alive()) return
                lastError = err
                Engine.noteError("normal ${c.transport.title} [${Category.normal(c.transport)?.key ?: "-"}@${NetKind.of(this).key}]", err)
                if (i + 1 < chain.size) {
                    Engine.update { it.copy(message = "رفتن سراغ ${chain[i + 1].transport.title}…") }
                }
            }
            shutdown(lastError ?: Err(Err.NO_GATEWAY, "no protocol of the chain answered"))
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            if (alive()) shutdown((e as? ErrException)?.err ?: Err(Err.CORE_ERROR, e.message ?: e.javaClass.simpleName))
        }
    }

    /**
     * One transport on our own core: its accounts, the gateways to try, a TUN with the account's own
     * addresses (the core hands the phone's packets to Cloudflare as they are), then a real request
     * through the tunnel. Null when connected, else why not.
     */
    private suspend fun tryKanki(mine: Int, c: Options, i: Int, fromReserve: Boolean = false): Err? {
        fun alive() = session.get() == mine
        val t = c.transport
        if (!Kanki.has(this, t)) {
            Engine.update { it.copy(message = "ساخت اکانت رایگان WARP در کلادفلر… (فقط بار اول)") }
            Kanki.ensure(this, t)?.let { return Err(Err.NO_ACCOUNT, "${t.title}: the WARP account was not made: $it") }
            Engine.note("${t.title}: account ready")
        }
        val acc = Kanki.account(this, when (t) {
            Transport.MASQUE_H2, Transport.MASQUE_H3 -> Kanki.MASQUE
            Transport.MIM -> Kanki.MASQUE2
            else -> Kanki.WG
        }) ?: return Err(Err.NO_ACCOUNT, "${t.title}: the account file could not be read")
        if (!alive()) return null
        val pinned = c.pins[t]?.takeIf { c.pinnable && !fromReserve }
        Engine.update { it.copy(message = if (fromReserve) "اتصال از مخزن ذخیره…" else "دروازه‌های ذخیره‌شده‌ی همین شبکه…") }
        val peers = Kanki.peers(this, c, fromReserve) {
            Engine.update { it.copy(message = "لیست ذخیره خالی یا بی‌جواب؛ اسکن سریع…") }
        }
        if (!alive()) return null
        Engine.update { it.copy(gateway = pinned ?: peers.firstOrNull().orEmpty(), message = "روشن کردن هسته…") }
        val pfd = openKankiTun(c, acc, c.tunMtu(c.transport))
        val coreFd = pfd.dup().detachFd()
        // the core owns coreFd from here, and closes it even when it fails to start
        Kanki.start(Kanki.config(this, c, coreFd, peers))?.let { return it }
        Engine.update { it.copy(proven = 1, message = if (pinned != null) "اتصال فقط به آی‌پی انتخابی $pinned…" else "امتحان دروازه‌ها…") }
        val budget = when {
            pinned != null -> PIN_PROBE_MS
            c.iran -> if (i == 0) IRAN_FIRST_MS else IRAN_NEXT_MS
            i == 0 -> FIRST_PROBE_MS
            else -> NEXT_PROBE_MS
        }
        val deadline = SystemClock.elapsedRealtime() + budget
        var tries = 0
        var st = Kanki.status()
        while (SystemClock.elapsedRealtime() < deadline) {
            if (!alive()) return null
            Kanki.pumpLog()
            st = Kanki.status()
            if (st.ended) break
            if (st.gateway.isNotBlank() && st.gateway != Engine.state.value.gateway) {
                Engine.update { it.copy(gateway = st.gateway, proven = maxOf(it.proven, 2),
                    message = if (st.ready) it.message else "امتحان دروازه ${st.gateway}…") }
            }
            if (!st.ready) { delay(150); continue }
            tries++
            Engine.update { it.copy(proven = 3, message = if (tries > 1) "آزمایش تونل، بار $tries…" else "فرستادن یک درخواست واقعی از داخل تونل…") }
            val egress = Probe.traceOnce(c.port, 2500, tries - 1)
            if (egress == null) { delay(300); continue }
            if (!alive()) return null
            Prefs.rememberGood(this, t)
            Kanki.remember(this, t, st.gateway)
            Kanki.settle(this, st.gateway, egress.pingMs.toInt(), egress.colo)
            if (t == Transport.AMNEZIA && st.level.isNotBlank()) Prefs.rememberAwgLevel(this, gamer = false, level = st.level)
            val actual = Kanki.persian(st.detail).ifBlank { t.title } +
                (st.level.takeIf { it.isNotBlank() && it != "off" && it !in WG_LEVELS }?.let { " · آشغال $it" } ?: "")
            Engine.note("verified via ${t.title} (${st.gateway}): ${egress.ip} ${egress.colo} warp=${egress.warp}")
            Engine.note("✓ وصل با: $actual")
            Engine.update { it.copy(phase = Phase.RUNNING, proven = 4, message = "", actual = actual, gateway = st.gateway,
                egress = egress, startedAt = SystemClock.elapsedRealtime()) }
            foreground("وصل · ${t.title} · ${egress.colo}")
            startKankiWatch(mine, c)
            return null
        }
        Kanki.pumpLog()
        Kanki.stop()
        Kanki.pumpLog()
        Kanki.settle(this, null)
        // a remembered «junk» that did not pass: the next connect starts with the full disguise again
        if (t == Transport.AMNEZIA) Prefs.forgetAwgLevel(this, gamer = false)
        val where = "${t.title}, peers ${peers.take(4).joinToString(",")}${if (peers.size > 4) ",…" else ""}"
        return with(Kanki) { st.err(Err.CORE_ERROR) }?.let { it.copy(detail = "$where: ${it.detail}") } ?: when {
            pinned != null -> Err(Err.PIN_NO_ANSWER, "the IP picked in «تست آی‌پی» ($pinned) did not answer")
            st.ready -> Err(Err.TUNNEL_NO_INTERNET, "$where: the tunnel came up but no request came back through it")
            else -> Err(Err.HANDSHAKE_TIMEOUT, "$where: no gateway answered in ${budget / 1000} s")
        }
    }

    /**
     * The gamer mode on our own core, only ever from its own list (Category.gamer: WireGuard /
     * Amnezia or Masque H3, personal WARP or «مسیر Z», this kind of network): the server picked by
     * hand first, exactly that one; then the top 50; then the reserve pool, a batch at a time with
     * one live probe each (Failover), no new scan. The gateway that carried it goes to the front of
     * the top list, the ones that did not to the end of the reserve. The core's own «last gateway»
     * memory is off for the gamer (Kanki.gameConfig), so the normal user's is never used here.
     */
    private suspend fun bringUpGame(o: Options, endpoint: String?, fromReserve: Boolean = false) {
        val mine = session.incrementAndGet()
        fun alive() = session.get() == mine
        val t = o.gameTransport
        Prefs.loadMasque199(this)
        watch?.cancel()
        Kanki.stop()
        Engine.resetStats()
        val team = ZeroTrust.team(this)?.takeIf { Kanki.account(this, ZeroTrust.wgName(it)) != null }
        val z = o.gameZ && team != null
        errScope = ErrScope.of(o.copy(gamer = true), z)
        Engine.update { ConnState(phase = Phase.CONNECTING, transport = t, attempt = 1, attempts = 1,
            message = "آماده کردن اکانت…", gamer = true) }
        try {
            if (!Kanki.available()) fail(Err.CORE_NOT_LOADED, "core not loaded: ${cafe.kankipro.warp.core.Native.kankiError ?: "unknown"}")
            val h3 = t == Transport.MASQUE_H3
            val proto = if (h3) Proto.H3 else Proto.WG
            if (z && h3 && ZeroTrust.masqueFile(this) == null)
                fail(Err.Z_MASQUE_NO_CERT, "«مسیر Z» over Masque H3: team $team has no MASQUE certificate (team-$team-masque.json); «تکمیل گواهی Masque تیم» in the settings makes it")
            val cat = Category.gamer(t, z)
            if (!z) Kanki.ensure(this, if (h3) Transport.MASQUE_H3 else Transport.WIREGUARD)
                ?.let { fail(Err.NO_ACCOUNT, "the ${if (h3) "MASQUE" else "WireGuard"} account was not made: $it") }
            val file = when {
                z && h3 -> ZeroTrust.masqueFile(this)!!.name
                z -> ZeroTrust.wgName(team!!)
                h3 -> Kanki.MASQUE
                else -> Kanki.WG
            }
            val acc = Kanki.account(this, file) ?: fail(Err.NO_ACCOUNT, "the account file $file could not be read")
            val label = if (z) " · مسیر Z" else ""
            val kind = NetKind.of(this)
            val store = EndpointStore.of(this)
            val selected = if (fromReserve) null else (endpoint ?: store.selected(cat, kind))?.takeIf { cat.allows(it) }
            var top = if (fromReserve) emptyList() else store.list(cat, kind)
            var order = Failover.order(selected, top, store.reserve(cat, kind), cat::allows)
            Engine.note("game: ${cat.key}@${kind.key}: selected ${selected ?: "-"}, top ${top.size}, reserve ${store.reserve(cat, kind).size}" +
                (if (fromReserve) " (from the reserve)" else ""))
            if (order.isEmpty()) {
                // nothing saved for this list: a quick real scan of its own pool now (never another list's), then connect
                Engine.update { it.copy(message = "لیست این مسیر خالی است؛ اسکن سریع همین مسیر…") }
                val found = IpTest.autoFill(this, ScanJob.gamer(t, z, fast = true))
                if (!alive()) return
                top = store.list(cat, kind)
                order = Failover.order(null, top, store.reserve(cat, kind), cat::allows)
                Engine.note("game: auto scan of ${cat.key}@${kind.key} saved ${top.size} top + ${store.reserve(cat, kind).size} reserve")
                if (order.isEmpty() && found.isEmpty())
                    fail(Err.NO_GATEWAY, "${cat.key}@${kind.key}: the quick scan of the list's own pool found no gateway")
            }
            val wg = if (proto == Proto.WG) WarpWg.load(java.io.File(Kanki.dir(this), file)) else null
            val cfg: ((String) -> String)? = wg?.let { w -> { ep: String -> w.config(ep, t == Transport.AMNEZIA, junk = o.gameJunk) } }
            var last: Err? = null
            for ((b, batch) in Failover.batches(order).withIndex()) {
                if (!alive()) return
                if (b >= MAX_GAME_BATCHES) break
                val peers = if (batch.first().source == Failover.Source.SELECTED) {
                    Engine.update { it.copy(message = "اتصال به سرور انتخابی ${batch.first().endpoint}…") }
                    batch.map { it.endpoint }
                } else {
                    Engine.update { it.copy(message = if (batch.any { it.source == Failover.Source.RESERVE }) "اتصال هوشمند از مخزن ذخیره…" else "امتحان ۵۰ برتر…") }
                    val rtt = Failover.probeLive(proto, batch.map { it.endpoint }, cfg)
                    val dead = batch.map { it.endpoint }.filter { it !in rtt }
                    store.demote(cat, kind, dead)
                    Engine.note("game: batch ${b + 1}: ${rtt.size} of ${batch.size} live")
                    Failover.live(batch, rtt)
                }
                if (peers.isEmpty()) continue
                val err = gameAttempt(mine, o, t, cat, file, acc, peers, label) ?: return
                last = err
                Engine.noteError("game ${t.title}$label [${cat.key}@${kind.key}] ${peers.first()}", err)
                if (batch.first().source != Failover.Source.SELECTED) store.demote(cat, kind, peers)
                else Engine.note("game: the selected server ${peers.first()} did not connect; on to the list")
            }
            if (!alive()) return
            if (t == Transport.AMNEZIA) Prefs.forgetAwgLevel(this, gamer = true)
            shutdown(last ?: Err(Err.HANDSHAKE_TIMEOUT, "${cat.key}@${kind.key}: no gateway of the list answered a live probe"))
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            if (alive()) shutdown((e as? ErrException)?.err ?: Err(Err.CORE_ERROR, e.message ?: e.javaClass.simpleName))
        }
    }

    /** One start of our core for the gamer with exactly [peers]; null when connected, else why not. */
    private suspend fun gameAttempt(mine: Int, o: Options, t: Transport, cat: Category, file: String, acc: Kanki.Account, peers: List<String>, label: String): Err? {
        Kanki.stop()
        Engine.update { it.copy(gateway = peers.first(), proven = 1) }
        val pfd = openKankiTun(o, acc, o.tunMtu(t))
        val coreFd = pfd.dup().detachFd()
        Kanki.start(Kanki.gameConfig(this, o, coreFd, peers, file))?.let { return it }
        val budget = (peers.size * 7_000L + 6_000L).coerceAtMost(40_000L)
        return awaitKanki(mine, o, t, budget, label, cat)
    }

    /**
     * Waits for our core to be ready and for a real request through the tunnel (the gamer's
     * check: Cloudflare's trace through the core's SOCKS port). Null when connected, else why not.
     */
    private suspend fun awaitKanki(mine: Int, o: Options, t: Transport, budget: Long, label: String, cat: Category): Err? {
        fun alive() = session.get() == mine
        val deadline = SystemClock.elapsedRealtime() + budget
        var st = Kanki.status()
        while (SystemClock.elapsedRealtime() < deadline) {
            if (!alive()) return null
            Kanki.pumpLog()
            st = Kanki.status()
            if (st.ended) break
            if (st.gateway.isNotBlank() && st.gateway != Engine.state.value.gateway) {
                Engine.update { it.copy(gateway = st.gateway, proven = maxOf(it.proven, 2),
                    message = if (st.ready) it.message else "دست دادن با ${st.gateway}…") }
            }
            if (!st.ready) { delay(150); continue }
            Engine.update { it.copy(proven = 3, message = "فرستادن یک درخواست واقعی از داخل تونل…") }
            val egress = Probe.traceOnce(o.port, 2500, 0)
            if (egress == null) { delay(300); continue }
            if (!alive()) return null
            // the app itself is outside the VPN, so the ping is measured through the core's SOCKS port
            val ping = Probe.traceOnce(o.port, 2500, 0)?.pingMs?.let { minOf(it, egress.pingMs) } ?: egress.pingMs
            val actual = Kanki.persian(st.detail).ifBlank { t.title } + label
            Engine.note("game (kanki): verified ${st.gateway}: ${egress.ip} ${egress.colo}")
            Engine.note("✓ وصل با: $actual")
            // the gateway that carried it goes to the front of its own list (from the reserve too)
            EndpointStore.of(this).promote(cat, NetKind.of(this), st.gateway, ping.toInt(), egress.colo)
            if (t == Transport.AMNEZIA && st.level.isNotBlank()) Prefs.rememberAwgLevel(this, gamer = true, level = st.level)
            Engine.update { it.copy(phase = Phase.RUNNING, proven = 4, message = "", actual = actual, gateway = st.gateway,
                egress = egress.copy(pingMs = ping), startedAt = SystemClock.elapsedRealtime(), gamer = true) }
            foreground("حالت بازی · ${egress.colo}")
            startKankiWatch(mine, o.copy(transport = t), game = true)
            return null
        }
        Kanki.pumpLog()
        Kanki.stop()
        Kanki.pumpLog()
        return with(Kanki) { st.err(Err.CORE_ERROR) } ?: if (st.ready) Err(Err.TUNNEL_NO_INTERNET, "the tunnel came up but no request came back through it")
            else Err(Err.HANDSHAKE_TIMEOUT, "no gateway answered in ${budget / 1000} s")
    }

    /** The TUN for our core: the WARP account's own addresses, so packets go to Cloudflare unchanged. */
    private fun openKankiTun(o: Options, acc: Kanki.Account, mtu: Int): ParcelFileDescriptor {
        val old = tun
        val b = Builder()
            .setSession("Kanki Warp")
            // never under 1280 (Options.tunMtu): the kernel refuses the IPv6 address on a smaller TUN
            .setMtu(maxOf(Options.TUN_MIN, mtu))
            .addAddress(acc.v4.substringBefore('/'), 32)
        // Shecan / Electro / a direct DNS of the user's are SNI proxies for Iranian addresses only:
        // their subnets leave by the phone's own network, everything else (the game's UDP too) stays in the tunnel
        val split = Kanki.split(this, o)
        if (split.active && Build.VERSION.SDK_INT >= 33) {
            b.addRoute("0.0.0.0", 0)
            split.excluded.forEach { b.excludeRoute(android.net.IpPrefix(java.net.InetAddress.getByName(it.host), it.prefix)) }
        } else split.routes.forEach { b.addRoute(it.host, it.prefix) }
        // with a split no IPv6 at all: no address, no ::/0, so no AAAA lookup or game lobby goes through WARP
        if (split.ipv6 && acc.v6.isNotBlank()) {
            b.addAddress(acc.v6.substringBefore('/'), 128)
            b.addRoute("::", 0)
        }
        // the DNS the user chose and nothing else (no Cloudflare fallback): the same list goes to the core
        split.dns.forEach { b.addDnsServer(it) }
        Engine.note(SplitTunnelRoutes.logLine(split, PrivateDns.mode(this)) +
            if (split.active) " | routes: ${if (Build.VERSION.SDK_INT >= 33) "excludeRoute" else "${split.routes.size} blocks"}" else "")
        // the core's own sockets go to Cloudflare directly, never back into the TUN
        runCatching { b.addDisallowedApplication(packageName) }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) b.setMetered(false)
        val fd = b.establish() ?: fail(Err.VPN_DENIED, "Android gave no VPN interface (permission not granted or another VPN is always-on)")
        tun = fd
        runCatching { old?.close() }
        return fd
    }

    private fun startKankiWatch(mine: Int, o: Options, game: Boolean = false) {
        watch?.cancel()
        netWatch?.close()
        val nw = NetWatch(this).also { netWatch = it }
        watch = scope.launch {
            var tick = 0
            var lastUp = 0L
            var lastDown = 0L
            var lastState = "ready"
            while (isActive && session.get() == mine) {
                Kanki.pumpLog()
                // Wi-Fi ↔ mobile data: the old network's sockets are dead; up again at once from the new network's lists
                if (nw.changed()) {
                    Engine.note("network changed to ${nw.kind()?.key ?: "?"}: rebinding from its saved lists")
                    Engine.update { it.copy(phase = Phase.CONNECTING, proven = 1, message = "شبکه عوض شد؛ وصل کردن دوباره با دروازه‌های همین شبکه…") }
                    val fresh = Prefs.options(this@WarpService)
                    worker = scope.launch {
                        Kanki.stop()
                        if (game) bringUpGame(fresh, null) else bringUp(fresh)
                    }
                    return@launch
                }
                val st = Kanki.status()
                if (st.ended) {
                    shutdown(with(Kanki) { st.err(Err.CORE_ERROR) } ?: Err(Err.CORE_ERROR, "the core stopped"))
                    return@launch
                }
                Engine.setTraffic(Traffic(st.up, st.down, (st.up - lastUp).coerceAtLeast(0), (st.down - lastDown).coerceAtLeast(0)))
                lastUp = st.up; lastDown = st.down
                if (st.state != lastState) {
                    lastState = st.state
                    Engine.update { it.copy(gateway = st.gateway.ifBlank { it.gateway },
                        message = if (st.state == "reconnecting") "اتصال افتاد؛ وصل کردن دوباره…" else "",
                        actual = Kanki.persian(st.detail).ifBlank { it.actual }) }
                    if (st.ready && !game) Kanki.remember(this@WarpService, o.transport, st.gateway)
                }
                // the gamer sees the ping every 5 s (a small request through the core's SOCKS port:
                // the app itself is outside the VPN)
                if (game && tick > 0 && tick % 5 == 0 && st.ready) Probe.traceOnce(o.port, 2500, 0)?.let { e ->
                    Engine.update { s -> s.copy(egress = s.egress?.copy(pingMs = e.pingMs) ?: e) }
                }
                if (tick > 0 && tick % 30 == 0 && st.ready) {
                    Probe.trace(o.port, 5000)?.let { e -> Engine.update { it.copy(egress = e) } }
                }
                tick++
                delay(1000)
            }
        }
    }

    /**
     * Takes everything down; with [error] the screen keeps the reason. The phone's traffic is
     * released first (tun2socks, then the TUN) and the screen says «وصل نیستی» right then; the
     * core winds down after that in the background (a new connect waits for it in startCore).
     */
    fun shutdown(error: Err?) {
        session.incrementAndGet()
        val owner = errScope
        Engine.update { it.copy(phase = if (error != null) Phase.ERROR else Phase.STOPPING, proven = 0,
            error = error?.short, errCode = error?.code, errScope = if (error != null) owner else null, message = "") }
        error?.let { Engine.noteError("${if (owner?.gamer == true) "game" else "normal"} ${owner?.transport?.title ?: ""}${if (owner?.z == true) " · Z" else ""}", it) }
        watch?.cancel()
        netWatch?.close()
        netWatch = null
        val w = worker
        worker = null
        scope.launch {
            w?.cancel()
            Kanki.stop()
            runCatching { tun?.close() }
            tun = null
            if (error == null) Engine.update { ConnState() }
            stopForeground(STOP_FOREGROUND_REMOVE)
            Engine.pumpLog()
            stopSelf()
        }
    }

    override fun onRevoke() {
        shutdown(null as Err?)
        super.onRevoke()
    }

    override fun onDestroy() {
        scope.cancel()
        super.onDestroy()
    }

    private fun foreground(text: String) {
        val nm = getSystemService(NotificationManager::class.java)
        nm.createNotificationChannel(NotificationChannel(CHANNEL, "اتصال", NotificationManager.IMPORTANCE_LOW))
        val open = PendingIntent.getActivity(this, 0, Intent(this, MainActivity::class.java), PendingIntent.FLAG_IMMUTABLE)
        val stop = PendingIntent.getService(this, 1, Intent(this, WarpService::class.java).setAction(ACTION_STOP),
            PendingIntent.FLAG_IMMUTABLE)
        val n: Notification = Notification.Builder(this, CHANNEL)
            .setSmallIcon(R.drawable.ic_stat)
            .setContentTitle("Kanki Warp")
            .setContentText(text)
            .setOngoing(true)
            .setContentIntent(open)
            .addAction(Notification.Action.Builder(null, "قطع", stop).build())
            .build()
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            startForeground(1, n, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE)
        } else {
            startForeground(1, n)
        }
    }

    companion object {
        private const val CHANNEL = "conn"
        // The account is made before these start; they cover the gateway search and the tunnel.
        private const val FIRST_PROBE_MS = 60_000L
        // A pinned gateway: no scan to wait for, so it either answers soon or not at all.
        private const val PIN_PROBE_MS = 30_000L
        // Iran mode scans thoroughly and fragments the handshake: slower to find a gateway, given more time.
        private const val IRAN_FIRST_MS = 90_000L
        private const val IRAN_NEXT_MS = 50_000L
        private const val NEXT_PROBE_MS = 35_000L
        const val ACTION_START = "cafe.kankipro.warp.START"
        const val ACTION_STOP = "cafe.kankipro.warp.STOP"
        const val ACTION_GAME = "cafe.kankipro.warp.GAME"
        const val EXTRA_ENDPOINT = "endpoint"
        const val EXTRA_RESERVE = "reserve"
        /** The Amnezia/WireGuard profile names our core reports as its «level» (not junk levels of MASQUE). */
        private val WG_LEVELS = setOf("full", "junk", "plain", "noize")
        /** How many batches of a gamer list are walked before giving up (16 each: 128 gateways). */
        private const val MAX_GAME_BATCHES = 8

        /** The gamer mode on our core (when it loaded); [endpoint] is the gateway picked by hand, if any; [reserve]: from the reserve pool. */
        fun startGame(ctx: Context, endpoint: String?, reserve: Boolean = false) {
            ctx.startForegroundService(Intent(ctx, WarpService::class.java).setAction(ACTION_GAME)
                .apply { endpoint?.let { putExtra(EXTRA_ENDPOINT, it) }; putExtra(EXTRA_RESERVE, reserve) })
        }

        /** The normal mode; [reserve]: «اتصال از مخزن ذخیره», straight from the reserve pool of the chosen protocol. */
        fun start(ctx: Context, reserve: Boolean = false) {
            ctx.startForegroundService(Intent(ctx, WarpService::class.java).setAction(ACTION_START).putExtra(EXTRA_RESERVE, reserve))
        }

        fun stop(ctx: Context) {
            ctx.startService(Intent(ctx, WarpService::class.java).setAction(ACTION_STOP))
        }
    }
}
