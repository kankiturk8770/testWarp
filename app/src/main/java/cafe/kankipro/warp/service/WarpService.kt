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
import cafe.kankipro.warp.core.Transport
import cafe.kankipro.warp.core.Options
import cafe.kankipro.warp.core.Phase
import cafe.kankipro.warp.core.Prefs
import cafe.kankipro.warp.core.Probe
import cafe.kankipro.warp.core.NetWatch
import cafe.kankipro.warp.core.Err
import cafe.kankipro.warp.core.ErrException
import cafe.kankipro.warp.core.ErrScope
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
                val restart = intent.getBooleanExtra(EXTRA_RESTART, false)
                if (restart || worker?.isActive != true) {
                    val options = Prefs.options(this)
                    val reserve = intent.getBooleanExtra(EXTRA_RESERVE, false)
                    val old = worker
                    worker = scope.launch {
                        if (restart) { old?.cancel(); watch?.cancel(); Kanki.stop() }
                        bringUp(options, reserve)
                    }
                }
            }
        }
        return START_NOT_STICKY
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
                val team = ZeroTrust.team(this)?.takeIf { Kanki.account(this, ZeroTrust.wgName(it)) != null }
                    ?: fail(Err.Z_NOT_ACTIVE, "Z-Core is on but no Zero Trust team is active on this phone")
                if (Kanki.protoOf(options) != Proto.WG && ZeroTrust.masqueFile(this) == null)
                    fail(Err.Z_MASQUE_NO_CERT, "Z-Core over M-H3: team $team has no MASQUE certificate (team-$team-masque.json)")
            }
            val chain = Options.chain(options, Prefs.lastGood(this))
            Engine.chainText = chain.joinToString(" → ") { it.transport.short }
            Engine.note("chain: " + Engine.chainText + if (options.zRoute) " (Z-Core)" else "")
            var lastError: Err? = null
            for ((i, c) in chain.withIndex()) {
                if (!alive()) return
                Engine.update { it.copy(transport = c.transport, attempt = i + 1, attempts = chain.size, proven = 0, gateway = "",
                    message = "${c.transport.short}…", z = c.zRoute) }
                Engine.note("try ${i + 1}/${chain.size}: ${c.transport.title}${if (c.zRoute) " · Z" else ""}")
                val err = tryKanki(mine, c, i, fromReserve && i == 0) ?: return
                if (!alive()) return
                lastError = err
                Engine.noteError("${c.transport.short}${if (c.zRoute) " · Z" else ""} [${Category.of(c).key}@${NetKind.of(this).key}]", err)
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
    private suspend fun tryKanki(mine: Int, c: Options, i: Int, fromReserve: Boolean = false): Err? {
        fun alive() = session.get() == mine
        val t = c.transport
        if (!c.zRoute && !Kanki.has(this, t)) {
            Engine.update { it.copy(message = "ساخت اکانت WARP…") }
            Kanki.ensure(this, t)?.let { return Err(Err.NO_ACCOUNT, "${t.title}: the WARP account was not made: $it") }
            Engine.note("${t.title}: account ready")
        }
        val file = Kanki.accountFile(this, c) ?: return Err(Err.Z_NOT_ACTIVE, "${t.title}: no Zero Trust account")
        val acc = Kanki.account(this, file) ?: return Err(Err.NO_ACCOUNT, "${t.title}: the account file $file could not be read")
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
            if (!st.ready) { delay(150); continue }
            tries++
            Engine.update { it.copy(proven = 3, message = if (tries > 1) "trace · $tries" else "trace…") }
            val egress = Probe.traceOnce(c.port, 2500, tries - 1)
            if (egress == null) { delay(300); continue }
            if (!alive()) return null
            // the app itself is outside the VPN, so the ping is measured through the core's SOCKS port
            val ping = Probe.traceOnce(c.port, 2500, 0)?.pingMs?.let { minOf(it, egress.pingMs) } ?: egress.pingMs
            if (!c.zRoute) Prefs.rememberGood(this, t)
            Kanki.remember(this, Category.of(c), st.gateway)
            Kanki.settle(this, st.gateway, ping.toInt(), egress.colo)
            if (t == Transport.AMNEZIA && st.level.isNotBlank()) Prefs.rememberAwgLevel(this, c.zRoute, st.level)
            val actual = Kanki.persian(st.detail).ifBlank { t.title } + (if (c.zRoute) " · Z-Core" else "") +
                (st.level.takeIf { it.isNotBlank() && it != "off" && it !in WG_LEVELS }?.let { " · junk $it" } ?: "")
            Engine.note("verified via ${t.title} (${st.gateway}): ${egress.ip} ${egress.colo} warp=${egress.warp}")
            Engine.note("✓ وصل با: $actual")
            Engine.update { it.copy(phase = Phase.RUNNING, proven = 4, message = "", actual = actual, gateway = st.gateway,
                egress = egress.copy(pingMs = ping), startedAt = SystemClock.elapsedRealtime()) }
            foreground("وصل · ${t.short} · ${egress.colo}")
            startKankiWatch(mine, c)
            return null
        }
        Kanki.pumpLog()
        Kanki.stop()
        Kanki.pumpLog()
        Kanki.settle(this, null)
        // a remembered «junk» that did not pass: the next connect starts with the full disguise again
        if (t == Transport.AMNEZIA) Prefs.forgetAwgLevel(this, c.zRoute)
        val where = "${t.title}, peers ${peers.take(4).joinToString(",")}${if (peers.size > 4) ",…" else ""}"
        return with(Kanki) { st.err(Err.CORE_ERROR) }?.let { it.copy(detail = "$where: ${it.detail}") } ?: when {
            picked != null && peers.size == 1 -> Err(Err.PIN_NO_ANSWER, "the server picked by hand ($picked) did not answer")
            st.ready -> Err(Err.TUNNEL_NO_INTERNET, "$where: the tunnel came up but no request came back through it")
            else -> Err(Err.HANDSHAKE_TIMEOUT, "$where: no gateway answered in ${budget / 1000} s")
        }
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
        dns.dns.forEach { b.addDnsServer(it) }
        Engine.note(DnsRouting.logLine(dns, PrivateDns.mode(this)))
        // the core's own sockets go to Cloudflare directly, never back into the TUN
        runCatching { b.addDisallowedApplication(packageName) }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) b.setMetered(false)
        val fd = b.establish() ?: fail(Err.VPN_DENIED, "Android gave no VPN interface (permission not granted or another VPN is always-on)")
        tun = fd
        runCatching { old?.close() }
        return fd
    }

    private fun startKankiWatch(mine: Int, o: Options) {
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
                    Engine.update { it.copy(phase = Phase.CONNECTING, proven = 1, message = "شبکه عوض شد…") }
                    val fresh = Prefs.options(this@WarpService)
                    worker = scope.launch {
                        Kanki.stop()
                        bringUp(fresh)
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
                        message = if (st.state == "reconnecting") "اتصال دوباره…" else "",
                        actual = Kanki.persian(st.detail).ifBlank { it.actual }) }
                    if (st.ready) Kanki.remember(this@WarpService, Category.of(o), st.gateway)
                }
                // the ping every 5 s: a small real request through the core's SOCKS port (the app itself is outside the VPN)
                if (tick > 0 && tick % 5 == 0 && st.ready) Probe.traceOnce(o.port, 2500, 0)?.let { e ->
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
        error?.let { Engine.noteError("${owner?.transport?.short ?: ""}${if (owner?.z == true) " · Z" else ""}", it) }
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
        // Iran mode scans thoroughly and fragments the handshake: slower to find a gateway, given more time.
        private const val IRAN_FIRST_MS = 90_000L
        private const val IRAN_NEXT_MS = 50_000L
        private const val NEXT_PROBE_MS = 35_000L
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
