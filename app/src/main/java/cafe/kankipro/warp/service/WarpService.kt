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
import cafe.kankipro.warp.core.NetKind
import cafe.kankipro.warp.core.Proto
import cafe.kankipro.warp.core.Engine
import cafe.kankipro.warp.core.ZeroTrust
import cafe.kankipro.warp.core.fail
import cafe.kankipro.warp.core.Kanki
import cafe.kankipro.warp.core.PrivateDns
import cafe.kankipro.warp.core.DnsRouting
import cafe.kankipro.warp.core.Traffic
import cafe.kankipro.warp.core.Routes
import cafe.kankipro.warp.core.Transport
import cafe.kankipro.warp.core.Options
import cafe.kankipro.warp.core.Phase
import cafe.kankipro.warp.core.Prefs
import cafe.kankipro.warp.core.Probe
import cafe.kankipro.warp.core.NetWatch
import cafe.kankipro.warp.core.Err
import cafe.kankipro.warp.core.ErrException
import cafe.kankipro.warp.core.ErrScope
import cafe.kankipro.warp.core.ExitConfigs
import cafe.kankipro.warp.core.ExitLine
import cafe.kankipro.warp.core.ExitMemory
import cafe.kankipro.warp.core.SharedPrefsKv
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.cancelAndJoin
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
 *  4. while running: traffic every second, the core's health and its checks' round trip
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
        when (startOf(intent?.action, intent != null)) {
            Start.STOP -> { shutdown(null as Err?); return START_NOT_STICKY }
            Start.IGNORE -> return START_NOT_STICKY
            Start.CONNECT -> Unit
        }
        foreground("در حال اتصال…")
        val restart = intent?.getBooleanExtra(EXTRA_RESTART, false) == true
        if (restart || worker?.isActive != true) {
            val options = Prefs.options(this)
            val reserve = intent?.getBooleanExtra(EXTRA_RESERVE, false) == true
            val old = worker
            val oldWatch = watch
            worker = scope.launch {
                if (restart) {
                    // the old connect and its watch are really over before the new one takes the core
                    old?.cancelAndJoin()
                    oldWatch?.cancelAndJoin()
                    Kanki.stop()
                }
                bringUp(options, reserve)
            }
        }
        return START_STICKY
    }

    /**
     * One path for every protocol (0.19.0): the chain of [options] (one transport on Z-Core: no
     * fallback to the personal account), each on our core with its own list.
     */
    private suspend fun bringUp(options: Options, fromReserve: Boolean = false) {
        val mine = session.incrementAndGet()
        fun alive() = session.get() == mine
        Engine.resetStats()
        errScope = ErrScope.of(options)
        Engine.update { ConnState(phase = Phase.CONNECTING, transport = options.transport, message = "آماده‌سازی تونل…", z = options.zRoute) }
        try {
            if (!Kanki.available()) fail(Err.CORE_NOT_LOADED, "core not loaded: ${cafe.kankipro.warp.core.Native.kankiError ?: "unknown"}")
            if (options.zRoute) {
                ZeroTrust.team(this)?.takeIf { Kanki.account(this, ZeroTrust.wgName(it)) != null }
                    ?: fail(Err.Z_NOT_ACTIVE, "Z-Core is on but no Zero Trust team is active on this phone")
                if (Kanki.protoOf(options) != Proto.WG && ZeroTrust.masqueFile(this) == null)
                    fail(Err.Z_MASQUE_NO_CERT, "Z-Core over M-H3: the team has no MASQUE certificate (team-<team>-masque.json)")
            }
            if (options.exitOn) {
                val c = ExitConfigs.store(this).byId(options.exitId)
                if (c == null || ExitConfigs.store(this).text(c.id) == null) fail(Err.EXIT_LOST, "the config of the country picked is gone or does not open on this phone")
                Engine.update { it.copy(exit = ExitLine(c.cc)) }
                Engine.note("own country: ${c.cc.ifBlank { "?" }} (${c.kind}), mode ${options.exitMode.value}")
            }
            val memory = ExitMemory(SharedPrefsKv.of(this))
            val stays = options.exitOn && ExitConfigs.store(this).byId(options.exitId)?.let { memory.stays(it, NetKind.of(this), options.exitMode) } == true
            val chain = Options.chain(options, Prefs.lastGood(this), stays = stays, teamMasque = ZeroTrust.masqueFile(this) != null)
            if (options.exitOn && chain.first().transport != options.transport) Engine.note("own country: ${options.transport.short} " +
                (if (stays && Kanki.protoOf(options) == Proto.WG) "did not get through this config, or not out of it, a while ago" else "is one TCP connection and cannot leave the config") + ": M-H3 in its place")
            Engine.note("chain: " + chain.joinToString(" → ") { it.transport.short } + if (options.zRoute) " (Z-Core)" else "")
            var lastError: Err? = null
            for ((i, c) in chain.withIndex()) {
                if (!alive()) return
                Engine.update { it.copy(transport = c.transport, attempt = i + 1, attempts = chain.size, proven = 0, gateway = "",
                    message = "${c.transport.short}…", z = c.zRoute,
                    exit = it.exit?.copy(stage = "", instead = if (c.transport == options.transport) "" else options.transport.short)) }
                Engine.note("try ${i + 1}/${chain.size}: ${c.transport.title}${if (c.zRoute) " · Z" else ""}")
                val err = tryKanki(mine, c, i, fromReserve && i == 0) ?: return
                if (!alive()) return
                lastError = err
                Engine.noteError("${c.transport.short}${if (c.zRoute) " · Z" else ""} [${Category.of(c).tag}@${NetKind.of(this).key}]", err)
                if (c.exitOn && Kanki.protoOf(c) == Proto.WG && c.transport != Transport.GOOL) memory.put(c.exitId, NetKind.of(this), err.code)
                if (c.exitOn && err.code in Err.OF_THE_CONFIG) break
                if (i + 1 < chain.size) Engine.update { it.copy(message = "${chain[i + 1].transport.short}…") }
            }
            shutdown(lastError ?: Err(Err.NO_GATEWAY, "no protocol of the chain answered"))
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            if (alive()) shutdown((e as? ErrException)?.err ?: Err(Err.CORE_ERROR, e.message ?: e.javaClass.simpleName))
        }
    }

    /**
     * One transport on our own core: its account (the team's on Z-Core), the gateways of its own list
     * (the server picked by hand first, Kanki.peers), a TUN with the account's own addresses, then a
     * real request through the tunnel. Null when connected, else why not.
     */
    private suspend fun tryKanki(mine: Int, c: Options, i: Int, fromReserve: Boolean = false, renewed: Boolean = false): Err? {
        fun alive() = session.get() == mine
        val t = c.transport
        if (!c.zRoute && !Kanki.has(this, t)) {
            Engine.update { it.copy(message = "ساخت اکانت WARP…") }
            Kanki.ensure(this, t)?.let { return Err(Err.NO_ACCOUNT, "${t.title}: the WARP account was not made: $it") }
            Engine.note("${t.title}: account ready")
        }
        Kanki.exitAccount(c)?.takeIf { Kanki.account(this, it) == null }?.let { extra ->
            Engine.update { it.copy(message = "ساخت اکانت WARP…") }
            // without it the core makes do with the devices it has
            Kanki.register(this, "masque", extra, timeoutS = 25)?.let { Engine.note("own country: no $extra: $it") }
        }
        val file = Kanki.outerAccountFile(this, c) ?: return Err(Err.Z_NOT_ACTIVE, "${t.title}: no Zero Trust account")
        if (Kanki.account(this, file) == null) return Err(Err.NO_ACCOUNT, "${t.title}: the account file $file could not be read")
        // the TUN gets the addresses of the tunnel that carries the phone's packets (Gool, MiM: the inner one)
        val tunFile = Kanki.tunAccountFile(this, c) ?: file
        val acc = Kanki.account(this, tunFile) ?: return Err(Err.NO_ACCOUNT, "${t.title}: the account file $tunFile could not be read")
        if (!alive()) return null
        Engine.update { it.copy(message = if (fromReserve) "مخزن…" else "دروازه‌های ذخیره…") }
        val peers = Kanki.peers(this, c, file, fromReserve) { Engine.update { it.copy(message = "اسکن سریع…") } }
        val picked = Kanki.lastWalk?.picked
        if (!alive()) return null
        if (peers.isEmpty()) return Err(Err.NO_GATEWAY, "${t.title}: no gateway in ${Category.of(c).key}")
        Engine.update { it.copy(gateway = peers.first(), message = "روشن کردن هسته…") }
        val pfd = openKankiTun(c, acc, c.tunMtu(t))
        val coreFd = pfd.dup().detachFd()
        // the core owns coreFd from here, and closes it even when it fails to start
        Kanki.start(Kanki.config(this, c, coreFd, peers, account = file.takeIf { c.zRoute }, picked = picked != null))?.let { return it }
        Engine.update { it.copy(proven = 1, message = if (picked != null) "اتصال به $picked…" else "دست دادن…") }
        val budget = when {
            c.exitOn -> EXIT_MS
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
                    message = if (st.ready) it.message else "دست دادن با ${st.gateway}…") }
            }
            if (c.exitOn && st.stage != Engine.state.value.exit?.stage) Engine.update { s ->
                val line = s.exit?.copy(stage = st.stage)
                s.copy(exit = line, message = line?.doing?.ifBlank { null } ?: s.message)
            }
            if (!st.ready) { delay(150); continue }
            tries++
            Engine.update { it.copy(proven = 3, message = if (tries > 1) "trace · $tries" else "trace…") }
            // «ready» comes only after the core's own real request through the tunnel: its answer is the
            // exit; one trace of ours (through the core's SOCKS port) only when the core could not tell the place
            val egress = Probe.fromStatus(st) ?: Probe.traceOnce(st.socks, Kanki.socksPass, 2500, tries - 1)
            if (egress == null) { delay(300); continue }
            if (!alive()) return null
            val ping = egress.pingMs
            // through a country's config it says nothing about this protocol or gateway on the user's own line
            if (!c.zRoute && !c.exitOn) Prefs.rememberGood(this, t)
            rememberGateway(c, st)
            Kanki.settle(this, st.gateway, ping.toInt(), egress.colo)
            if (t == Transport.AMNEZIA && !c.exitOn && st.level.isNotBlank()) Prefs.rememberAwgLevel(this, c.zRoute, st.level)
            val actual = Kanki.persian(st.detail).ifBlank { t.title } + (if (c.zRoute) " · Z-Core" else "") +
                (st.level.takeIf { it.isNotBlank() && it != "off" && it !in WG_LEVELS }?.let { " · junk $it" } ?: "")
            Engine.note("verified via ${t.title} (${st.gateway}): ${egress.ip} ${egress.colo} warp=${egress.warp}")
            Engine.note("✓ connected: $actual")
            Engine.update { it.copy(phase = Phase.RUNNING, proven = 4, message = "", actual = actual, gateway = st.gateway,
                egress = egress.copy(pingMs = ping), startedAt = SystemClock.elapsedRealtime(), exit = it.exit?.after(st)) }
            if (c.exitOn) {
                if (Kanki.protoOf(c) == Proto.WG && st.path == "direct") ExitMemory(SharedPrefsKv.of(this)).forget(c.exitId, NetKind.of(this))
                val how = when (st.path) {
                    "direct" -> "directly on the own line; the config goes off once nothing comes by it any more"
                    "both" -> "on the own line, and part of the answers come through the config"
                    else -> "through the config"
                }
                Engine.note("own country: packets go $how")
            }
            if (st.nat64.isNotBlank()) Engine.note("nat64: exit in ${st.nat64}")
            foreground("وصل · ${t.short} · ${egress.colo}")
            startKankiWatch(mine, c)
            return null
        }
        Kanki.pumpLog()
        Kanki.stop()
        Kanki.pumpLog()
        Kanki.settle(this, null)
        // a remembered «junk» that did not pass: the next connect starts with the full disguise again
        if (t == Transport.AMNEZIA && !c.exitOn) Prefs.forgetAwgLevel(this, c.zRoute)
        // Cloudflare no longer knows this phone's device (it was removed there): a new one, once, and again
        if (st.badAccount.isNotBlank() && !renewed && picked == null && alive()) {
            Engine.note("${t.title}: Cloudflare no longer knows the device in ${st.badAccount}: making a new one")
            Engine.update { it.copy(message = "ساخت اکانت تازه…") }
            val why = Kanki.renew(this, st.badAccount)
            if (why == null) return tryKanki(mine, c, i, fromReserve, renewed = true)
            Engine.note("${t.title}: no new account: $why")
        }
        val where = "${t.title}, peers ${peers.take(4).joinToString(",")}${if (peers.size > 4) ",…" else ""}"
        return with(Kanki) { st.err(Err.CORE_ERROR) }?.let { it.copy(detail = "$where: ${it.detail}") } ?: when {
            picked != null && peers.size == 1 -> Err(Err.PIN_NO_ANSWER, "the server picked by hand ($picked) did not answer")
            st.ready -> Err(Err.TUNNEL_NO_INTERNET, "$where: the tunnel came up but no request came back through it")
            else -> Err(Err.HANDSHAKE_TIMEOUT, "$where: no gateway answered in ${budget / 1000} s")
        }
    }

    /** Keeps the gateway that carried this connection on the user's own line, in the list it belongs to. */
    private fun rememberGateway(o: Options, st: Kanki.Status) {
        if (st.path != "helper") Kanki.remember(this, Category.of(o), st.gateway) // else the user's server reached it, not this line
    }

    /** The TUN for our core: the WARP account's own addresses, so packets go to Cloudflare unchanged. */
    private fun openKankiTun(o: Options, acc: Kanki.Account, mtu: Int): ParcelFileDescriptor {
        val old = tun
        val b = Builder()
            .setSession("Kanki Warp")
            // never under 1280 (Options.tunMtu): the kernel refuses the IPv6 address on a smaller TUN
            .setMtu(maxOf(Options.TUN_MIN, mtu))
            .addAddress(acc.v4.substringBefore('/'), 32)
        // default: every packet into the tunnel, DNS too. «خروج DNS از تونل»: only the DNS's own subnets stay outside
        val dns = Kanki.dnsPlan(this, o)
        when {
            !dns.bypass -> b.addRoute("0.0.0.0", 0)
            Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU -> {
                b.addRoute("0.0.0.0", 0)
                dns.excluded.forEach { b.excludeRoute(android.net.IpPrefix(java.net.InetAddress.getByName(it.host), it.prefix)) }
            }
            else -> dns.routes.forEach { b.addRoute(it.host, it.prefix) }
        }
        // with a sanctions DNS no IPv6 at all: no address, no ::/0, so no AAAA lookup or game lobby goes around it
        if (dns.ipv6 && acc.v6.isNotBlank()) {
            b.addAddress(acc.v6.substringBefore('/'), 128)
            b.addRoute("::", 0)
        }
        // the DNS the user chose and nothing else (no Cloudflare fallback): the same list goes to the core
        // («مسیر سایت‌ها» on: the core answers, asking that same list for every name without a rule)
        if (Routes.on(o)) b.addDnsServer(Routes.DNS) else dns.dns.forEach { b.addDnsServer(it) }
        Engine.note(DnsRouting.logLine(dns, PrivateDns.mode(this)))
        // the core's own sockets go to Cloudflare directly, never back into the TUN
        runCatching { b.addDisallowedApplication(packageName) }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) b.setMetered(false)
        val fd = b.establish() ?: fail(Err.VPN_DENIED, "Android gave no VPN interface (permission not granted or another VPN is always-on)")
        tun = fd
        runCatching { old?.close() }
        return fd
    }

    private suspend fun startKankiWatch(mine: Int, o: Options) {
        watch?.cancelAndJoin()
        netWatch?.close()
        val nw = NetWatch(this).also { netWatch = it }
        watch = scope.launch {
            var lastChecks = -1
            var lastUp = 0L
            var lastDown = 0L
            var lastState = "ready"
            var lastPath = Engine.state.value.exit?.path.orEmpty()
            // up again from the start, with the settings of now
            fun again(message: String) {
                Engine.update { it.copy(phase = Phase.CONNECTING, proven = 1, message = message) }
                val fresh = Prefs.options(this@WarpService)
                worker = scope.launch {
                    Kanki.stop()
                    bringUp(fresh)
                }
            }
            while (isActive && session.get() == mine) {
                Kanki.pumpLog()
                // Wi-Fi ↔ mobile data: the old network's sockets are dead; up again at once from the new network's lists
                if (nw.changed()) {
                    Engine.note("network changed to ${nw.kind()?.key ?: "?"}: rebinding from its saved lists")
                    again("شبکه عوض شد…")
                    return@launch
                }
                val st = Kanki.status()
                if (st.ended) {
                    val err = with(Kanki) { st.err(Err.CORE_ERROR) } ?: Err(Err.CORE_ERROR, "the core stopped")
                    // WireGuard left the country's config and did not live long on the own line: what takes its place now, once
                    if (o.exitOn && Kanki.protoOf(o) == Proto.WG && err.code == Err.HANDOFF_FAILED) {
                        val memory = ExitMemory(SharedPrefsKv.of(this@WarpService))
                        val c = ExitConfigs.store(this@WarpService).byId(o.exitId)
                        val kind = NetKind.of(this@WarpService)
                        if (c != null && !memory.stays(c, kind, o.exitMode)) {
                            Engine.noteError("${o.transport.short} [${Category.of(o).tag}@${kind.key}]", err)
                            memory.put(c.id, kind, err.code)
                            again("اتصال دوباره…")
                            return@launch
                        }
                    }
                    shutdown(err)
                    return@launch
                }
                Engine.setTraffic(Traffic(st.up, st.down, (st.up - lastUp).coerceAtLeast(0), (st.down - lastDown).coerceAtLeast(0)))
                lastUp = st.up; lastDown = st.down
                if (st.state != lastState || (st.ready && st.path + st.helperOn != lastPath)) {
                    lastState = st.state
                    if (st.ready) lastPath = st.path + st.helperOn
                    Engine.update { it.copy(gateway = st.gateway.ifBlank { it.gateway }, exit = it.exit?.after(st),
                        message = if (st.state == "reconnecting") "اتصال دوباره…" else "",
                        actual = Kanki.persian(st.detail).ifBlank { it.actual }) }
                    if (st.ready) rememberGateway(o, st)
                }
                // the core's own health checks are real requests through the tunnel: their answer is the ping
                if (st.ready && st.checks != lastChecks) {
                    lastChecks = st.checks
                    Probe.fromStatus(st)?.let { e -> Engine.update { s -> s.copy(egress = e) } }
                }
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
        val myGen = session.incrementAndGet()
        val owner = errScope
        Engine.update { it.copy(phase = if (error != null) Phase.ERROR else Phase.STOPPING, proven = 0,
            error = error?.short, errCode = error?.code, errScope = if (error != null) owner else null, message = "") }
        error?.let { Engine.noteError("${owner?.transport?.short ?: ""}${if (owner?.z == true) " · Z" else ""}", it) }
        watch?.cancel()
        netWatch?.close()
        netWatch = null
        val w = worker
        worker = null
        scope.launch {
            w?.cancelAndJoin()
            // a connect that began after this stop owns the core and the TUN now: leave them to it
            if (session.get() != myGen) return@launch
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

    enum class Start { CONNECT, STOP, IGNORE }

    companion object {
        /**
         * What a start of the service asks (pure, tested): ours, Always-on VPN (the system starts the service
         * with VpnService.SERVICE_INTERFACE), or the system bringing a sticky service back (no intent) each
         * connect with the saved options; anything else is ignored.
         */
        fun startOf(action: String?, hasIntent: Boolean): Start = when {
            action == ACTION_STOP -> Start.STOP
            !hasIntent || action == ACTION_START || action == SERVICE_INTERFACE -> Start.CONNECT
            else -> Start.IGNORE
        }

        private const val CHANNEL = "conn"
        // The account is made before these start; they cover the gateway search and the tunnel.
        private const val FIRST_PROBE_MS = 60_000L
        // Iran mode scans thoroughly and fragments the handshake: slower to find a gateway, given more time.
        private const val IRAN_FIRST_MS = 90_000L
        private const val IRAN_NEXT_MS = 50_000L
        private const val NEXT_PROBE_MS = 35_000L
        // to the config's server, through it to Cloudflare, the handshake, the move to the own line (twice), then the
        // protocol inside it; on Z-Core up to three ways one after the other
        private const val EXIT_MS = 120_000L
        const val ACTION_START = "cafe.kankipro.warp.START"
        const val ACTION_STOP = "cafe.kankipro.warp.STOP"
        const val EXTRA_RESERVE = "reserve"
        const val EXTRA_RESTART = "restart"
        /** The Amnezia/WireGuard profile names our core reports as its «level» (not junk levels of MASQUE). */
        private val WG_LEVELS = setOf("full", "junk", "plain", "noize")
        /**
         * Connects with the saved options; [reserve]: straight from the reserve pool of the protocol;
         * [restart]: a running connection is dropped first (a server picked or added by hand).
         */
        fun start(ctx: Context, reserve: Boolean = false, restart: Boolean = false) {
            ctx.startForegroundService(Intent(ctx, WarpService::class.java).setAction(ACTION_START)
                .putExtra(EXTRA_RESERVE, reserve).putExtra(EXTRA_RESTART, restart))
        }

        fun stop(ctx: Context) {
            ctx.startService(Intent(ctx, WarpService::class.java).setAction(ACTION_STOP))
        }
    }
}
