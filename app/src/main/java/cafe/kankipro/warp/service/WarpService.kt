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
import cafe.kankipro.warp.core.Category
import cafe.kankipro.warp.core.DnsStore
import cafe.kankipro.warp.core.EndpointPools
import cafe.kankipro.warp.core.EndpointStore
import cafe.kankipro.warp.core.NetKind
import cafe.kankipro.warp.core.Proto
import cafe.kankipro.warp.core.Route
import cafe.kankipro.warp.core.Engine
import cafe.kankipro.warp.core.GameEngine
import cafe.kankipro.warp.core.ZeroTrust
import cafe.kankipro.warp.core.IpTest
import cafe.kankipro.warp.core.Kanki
import cafe.kankipro.warp.core.Traffic
import cafe.kankipro.warp.core.Transport
import cafe.kankipro.warp.core.Options
import cafe.kankipro.warp.core.Phase
import cafe.kankipro.warp.core.Prefs
import cafe.kankipro.warp.core.Probe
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
 *  2. for each transport of the chain: start the core (it registers a WARP account the first
 *     time, finds a Cloudflare gateway, opens MASQUE/WireGuard) and wait for its SOCKS5 port
 *  3. hev moves the TUN's packets into that SOCKS5 port
 *  4. an HTTPS request through the tunnel must come back; only then «متصل»
 *  5. while running: traffic every second, core health every 2 s, ping every 30 s
 */
class WarpService : VpnService() {
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val session = AtomicInteger(0)
    @Volatile private var tun: ParcelFileDescriptor? = null
    private var worker: Job? = null
    private var watch: Job? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_STOP -> shutdown(null)
            ACTION_START -> {
                foreground("در حال اتصال…")
                if (worker?.isActive != true) {
                    val options = Prefs.options(this)
                    worker = scope.launch { bringUp(options) }
                }
            }
            ACTION_GAME -> {
                foreground("در حال اتصال حالت بازی…")
                if (worker?.isActive != true) {
                    val options = Prefs.options(this)
                    val endpoint = intent.getStringExtra(EXTRA_ENDPOINT)
                    worker = scope.launch { bringUpGame(options, endpoint) }
                }
            }
        }
        return START_NOT_STICKY
    }

    private suspend fun bringUp(options: Options) {
        val mine = session.incrementAndGet()
        fun alive() = session.get() == mine
        Engine.resetStats()
        Engine.update { it.copy(phase = Phase.CONNECTING, proven = 0, error = null, egress = null,
            gateway = "", message = "آماده کردن تونل گوشی…", gamer = false) }
        try {
            var aetherFd: ParcelFileDescriptor? = null
            val chain = Options.chain(options, Prefs.lastGood(this))
            Engine.chainText = chain.joinToString(" → ") { it.transport.title }
            Engine.note("chain: " + Engine.chainText)
            var hevStarted = false
            var lastError: String? = null
            for ((i, c) in chain.withIndex()) {
                if (!alive()) return
                Engine.update { it.copy(transport = c.transport, attempt = i + 1, attempts = chain.size,
                    proven = 0, gateway = "", message = "روشن کردن هسته با ${c.transport.title}…") }
                Engine.note("try ${i + 1}/${chain.size}: ${c.transport.title}")

                if (Engine.ours(c.transport)) {
                    if (hevStarted) {
                        Engine.stopHev(); Engine.stopCore(); hevStarted = false; aetherFd = null
                    }
                    val err = tryKanki(mine, c, i) ?: return
                    if (!alive()) return
                    lastError = err
                    Engine.note("${c.transport.title}: $err")
                    if (i + 1 < chain.size) {
                        Engine.update { it.copy(message = "رفتن سراغ ${chain[i + 1].transport.title}…") }
                    }
                    continue
                }
                Kanki.stop()

                // The account first, on its own and with all the time it needs (once per transport family).
                if (!Engine.hasIdentity(this, c.transport)) {
                    Engine.update { it.copy(message = "ساخت اکانت رایگان WARP در کلادفلر… (فقط بار اول، تا چند دقیقه)") }
                    val err = Engine.register(this, c.transport)
                    if (!alive()) return
                    if (err != null) {
                        Engine.note("${c.transport.title}: account: $err")
                        lastError = "اکانت WARP ساخته نشد: $err"
                        continue
                    }
                    Engine.note("${c.transport.title}: account ready")
                }

                val listening = try {
                    Engine.startCore(this, c)
                    Engine.awaitSocks(c.port, CORE_LISTEN_MS)
                } catch (e: CancellationException) {
                    throw e
                } catch (e: Exception) {
                    Engine.note("${c.transport.title}: ${e.message}")
                    lastError = e.message
                    false
                }
                if (!listening) continue
                if (!alive()) return
                Engine.update { it.copy(proven = 1, message = "وصل کردن برنامه‌ها به تونل…") }

                if (!hevStarted) {
                    val fd = aetherFd ?: openTun(options).also { aetherFd = it }
                    Engine.startHev(this, c, fd.fd) { rc ->
                        Engine.note("tun2socks ended rc=$rc")
                        if (alive() && Engine.state.value.phase == Phase.RUNNING) {
                            shutdown("موتور تونل گوشی متوقف شد")
                        }
                    }
                    if (!Engine.awaitHev()) error("موتور تونل گوشی روشن نشد")
                    hevStarted = true
                }
                val pin = c.pins[c.transport]?.takeIf { c.pinnable }
                // The gateway may already be up (a remembered one answers at once).
                Engine.update { it.copy(proven = if (Engine.tunnelReady) 3 else 2,
                    message = when {
                        Engine.tunnelReady -> "فرستادن یک درخواست واقعی از داخل تونل…"
                        pin != null -> "اتصال فقط به آی‌پی ثابت $pin…"
                        else -> "پیدا کردن دروازه‌ی کلادفلر…"
                    }) }

                val budget = when {
                    c.transport == cafe.kankipro.warp.core.Transport.PSIPHON -> PSIPHON_MS
                    pin != null -> PIN_PROBE_MS
                    c.iran -> if (i == 0) IRAN_FIRST_MS else IRAN_NEXT_MS
                    i == 0 -> FIRST_PROBE_MS
                    else -> NEXT_PROBE_MS
                }
                val check = Engine.awaitInternet(c.port, budget) { n ->
                    if (n > 1) Engine.update { s -> s.copy(message = "آزمایش تونل، بار $n…") }
                }
                if (!alive()) return
                val egress = check.egress
                if (egress != null) {
                    Prefs.rememberGood(this, c.transport)
                    Engine.note("verified via ${c.transport.title}: ${egress.ip} ${egress.colo} warp=${egress.warp}")
                    val actual = Engine.actualOf(c.transport)
                    Engine.note("✓ وصل با: $actual")
                    Engine.update { it.copy(phase = Phase.RUNNING, proven = 4, message = "", actual = actual,
                        egress = egress, startedAt = SystemClock.elapsedRealtime()) }
                    foreground("وصل · ${c.transport.title} · ${egress.colo}")
                    startWatch(mine, c)
                    return
                }
                lastError = when {
                    check.error != null -> check.error
                    pin != null -> "آی‌پی ثابت $pin جواب نداد؛ «آی‌پی سفید» را دوباره بزن یا «حذف» کن"
                    else -> "از داخل تونل جوابی نیامد"
                }
                Engine.note("${c.transport.title}: $lastError")
                if (i + 1 < chain.size) {
                    Engine.update { it.copy(message = (if (pin != null) "آی‌پی ثابت جواب نداد؛ " else "") +
                        "رفتن سراغ ${chain[i + 1].transport.title}…") }
                }
            }
            error(lastError?.let { "وصل نشد: $it" } ?: "هیچ‌کدام از پروتکل‌ها جواب نداد. گزارش را ببین یا پروتکل دیگری امتحان کن.")
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            if (alive()) shutdown(e.message ?: "خطای ناشناخته")
        }
    }

    /**
     * One transport on our own core: its accounts, the gateways to try, a TUN with the account's own
     * addresses (the core hands the phone's packets to Cloudflare as they are), then a real request
     * through the tunnel. Null when connected, else why not.
     */
    private suspend fun tryKanki(mine: Int, c: Options, i: Int): String? {
        fun alive() = session.get() == mine
        val t = c.transport
        if (!Kanki.has(this, t)) {
            Engine.update { it.copy(message = "ساخت اکانت رایگان WARP در کلادفلر… (فقط بار اول)") }
            Kanki.ensure(this, t)?.let { return "اکانت WARP ساخته نشد: $it" }
            Engine.note("${t.title}: account ready")
        }
        val acc = Kanki.account(this, when (t) {
            Transport.MASQUE_H2, Transport.MASQUE_H3 -> Kanki.MASQUE
            Transport.MIM -> Kanki.MASQUE2
            else -> Kanki.WG
        }) ?: return "اکانت خوانده نشد"
        if (!alive()) return null
        val pinned = c.pins[t]?.takeIf { c.pinnable }
        val peers = Kanki.peers(this, c) {
            Engine.update { it.copy(message = "پیدا کردن دروازه‌ای که از این شبکه جواب بدهد…") }
        }
        if (!alive()) return null
        Engine.update { it.copy(gateway = pinned.orEmpty(), message = "روشن کردن هسته…") }
        val pfd = openKankiTun(c, acc, c.mtuFor(c.transport))
        val coreFd = pfd.dup().detachFd()
        // the core owns coreFd from here, and closes it even when it fails to start
        Kanki.start(Kanki.config(this, c, coreFd, peers))?.let { return it }
        Engine.update { it.copy(proven = 1, message = if (pinned != null) "اتصال فقط به آی‌پی ثابت $pinned…" else "امتحان دروازه‌ها…") }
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
            if (!st.ready) { delay(250); continue }
            tries++
            Engine.update { it.copy(proven = 3, message = if (tries > 1) "آزمایش تونل، بار $tries…" else "فرستادن یک درخواست واقعی از داخل تونل…") }
            val egress = Probe.traceOnce(c.port, 2500, tries - 1)
            if (egress == null) { delay(300); continue }
            if (!alive()) return null
            Prefs.rememberGood(this, t)
            Kanki.remember(this, t, st.gateway)
            val actual = Kanki.persian(st.detail).ifBlank { t.title } + (st.level.takeIf { it.isNotBlank() && it != "off" }?.let { " · آشغال $it" } ?: "")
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
        return when {
            st.error.isNotBlank() -> st.error
            pinned != null -> "آی‌پی ثابت $pinned جواب نداد؛ «آی‌پی سفید» را دوباره بزن یا «حذف» کن"
            st.ready -> "تونل باز شد ولی از داخلش جوابی نیامد"
            else -> "هیچ دروازه‌ای جواب نداد"
        }
    }

    /**
     * The gamer mode on our own core: WireGuard or Amnezia straight to a gateway (the chosen one,
     * this network's best saved ones, then a quick scan), the team's account first when there is
     * one. If our core cannot carry it, the old game engine (amneziawg) takes over as before.
     */
    private suspend fun bringUpGame(o: Options, endpoint: String?) {
        val mine = session.incrementAndGet()
        fun alive() = session.get() == mine
        val t = o.gameTransport
        watch?.cancel()
        Kanki.stop()
        Engine.resetStats()
        Engine.gameOnCore = true
        Engine.update { ConnState(phase = Phase.CONNECTING, transport = t, attempt = 1, attempts = 1,
            message = "آماده کردن اکانت…", gamer = true) }
        try {
            val h3 = t == Transport.MASQUE_H3
            val proto = if (h3) Proto.H3 else Proto.WG
            Kanki.ensure(this, if (h3) Transport.MASQUE_H3 else Transport.WIREGUARD)
                ?.let { error("اکانت ${if (h3) "MASQUE" else "WireGuard"} ساخته نشد: $it") }
            val net = GameEngine.networkKey(this)
            val store = EndpointStore.of(this)
            val kind = NetKind.of(this)
            val saved = if (h3) (store.list(Category.GAME_H3, kind) + store.list(Category.NORMAL_H3, kind)).map { it.endpoint }
                else Prefs.gameHits(this, net).map { it.endpoint }
            var tries = (listOfNotNull(endpoint) + saved).distinct().take(4)
            if (tries.isEmpty()) {
                Engine.update { it.copy(message = "اسکن دروازه‌ها برای بازی…") }
                tries = Kanki.peers(this, o.copy(transport = t, pins = emptyMap())) {}.take(6)
            }
            // our core has Zero Trust only over WireGuard: MASQUE in the gamer mode is personal WARP
            // «مسیر Z» on and a team joined: the team's account first, personal WARP if it does not pass
            val team = if (h3 || !o.gameZ) null else ZeroTrust.team(this)?.takeIf { Kanki.account(this, "team-$it.json") != null }
            // the Z scan's verified list, for the team's account only (its pool is its own)
            val zSaved = if (team == null) emptyList() else store.list(Category.GAME_Z, kind).map { it.endpoint }
            val accounts = listOfNotNull(team?.let { "team-$it.json" to " · Zero Trust ($it)" }) +
                ((if (h3) Kanki.MASQUE else Kanki.WG) to "")
            var last: String? = null
            for ((file, label) in accounts) {
                if (!alive()) return
                val acc = Kanki.account(this, file) ?: continue
                // the team's own gateway first (Cloudflare gives each team one)
                // each account only on its own ranges (a team on 162.159.193.x, personal never there),
                // the account's own gateway always first
                val route = if (label.isNotEmpty()) Route.ZERO_TRUST else Route.PERSONAL
                val peers = (listOfNotNull(acc.endpoint.takeIf { it.isNotBlank() }) + (if (label.isNotEmpty()) zSaved.take(4) else emptyList()) + tries)
                    .filter { EndpointPools.allows(route, proto, it) }.distinct()
                if (peers.isEmpty()) { last = "هیچ دروازه‌ای در بازه‌ی این اکانت نیست"; continue }
                if (label.isNotEmpty()) Engine.note("game (kanki): trying$label first")
                Engine.update { it.copy(message = if (label.isNotEmpty()) "روشن کردن موتور بازی با Zero Trust…" else "روشن کردن موتور بازی…",
                    gateway = peers.firstOrNull().orEmpty(), proven = 1) }
                val pfd = openKankiTun(o, acc, if (o.mtu in Options.MTU_MIN..Options.MTU_MAX) o.mtu else o.gameMtu)
                val coreFd = pfd.dup().detachFd()
                val refused = Kanki.start(Kanki.gameConfig(this, o, coreFd, peers, file))
                if (refused != null) { last = refused; continue }
                val err = awaitKanki(mine, o, t, 40_000L, label) ?: return
                last = err
                Engine.note("game (kanki)$label: $err")
            }
            if (!alive()) return
            // No fallback to the old amneziawg engine here: it is a second Go runtime and next to
            // our core it closes the whole app (0.15.0 on the phone).
            Engine.note("game: our core did not connect (${last ?: "?"})")
            shutdown("حالت بازی وصل نشد: ${last ?: "هیچ دروازه‌ای جواب نداد"}")
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            if (alive()) shutdown(e.message ?: "خطای ناشناخته")
        }
    }

    /**
     * Waits for our core to be ready and for a real request through the tunnel (the gamer's
     * check: Cloudflare's trace and a DNS ping). Null when connected, else why not.
     */
    private suspend fun awaitKanki(mine: Int, o: Options, t: Transport, budget: Long, label: String): String? {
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
            if (!st.ready) { delay(250); continue }
            Engine.update { it.copy(proven = 3, message = "فرستادن یک درخواست واقعی از داخل تونل…") }
            val egress = Probe.traceOnce(o.port, 2500, 0)
            if (egress == null) { delay(300); continue }
            if (!alive()) return null
            // the app itself is outside the VPN, so the ping is measured through the core's SOCKS port
            val ping = Probe.traceOnce(o.port, 2500, 0)?.pingMs?.let { minOf(it, egress.pingMs) } ?: egress.pingMs
            val actual = Kanki.persian(st.detail).ifBlank { t.title } + label
            Engine.note("game (kanki): verified ${st.gateway}: ${egress.ip} ${egress.colo}")
            Engine.note("✓ وصل با: $actual")
            // the gateway that carried it goes to the top of its list
            EndpointStore.of(this).list(Category.GAME_NORMAL, NetKind.of(this)).firstOrNull { it.endpoint == st.gateway }
                ?.let { IpTest.pick(this, Category.GAME_NORMAL, it) }
            Engine.update { it.copy(phase = Phase.RUNNING, proven = 4, message = "", actual = actual, gateway = st.gateway,
                egress = egress.copy(pingMs = ping), startedAt = SystemClock.elapsedRealtime(), gamer = true) }
            foreground("حالت بازی · ${egress.colo}")
            startKankiWatch(mine, o.copy(transport = t), game = true)
            return null
        }
        Kanki.pumpLog()
        Kanki.stop()
        Kanki.pumpLog()
        return st.error.ifBlank { if (st.ready) "تونل باز شد ولی از داخلش جوابی نیامد" else "هیچ دروازه‌ای جواب نداد" }
    }

    /** The TUN for our core: the WARP account's own addresses, so packets go to Cloudflare unchanged. */
    private fun openKankiTun(o: Options, acc: Kanki.Account, mtu: Int): ParcelFileDescriptor {
        val old = tun
        val b = Builder()
            .setSession("Kanki Warp")
            .setMtu(mtu)
            .addAddress(acc.v4.substringBefore('/'), 32)
            .addRoute("0.0.0.0", 0)
        if (acc.v6.isNotBlank()) {
            b.addAddress(acc.v6.substringBefore('/'), 128)
            b.addRoute("::", 0)
        }
        DnsStore.servers(this, o.dnsId).forEach { b.addDnsServer(it) }
        // the core's own sockets go to Cloudflare directly, never back into the TUN
        runCatching { b.addDisallowedApplication(packageName) }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) b.setMetered(false)
        val fd = b.establish() ?: error("اجازهٔ VPN داده نشده")
        tun = fd
        runCatching { old?.close() }
        return fd
    }

    private fun startKankiWatch(mine: Int, o: Options, game: Boolean = false) {
        watch?.cancel()
        watch = scope.launch {
            var tick = 0
            var lastUp = 0L
            var lastDown = 0L
            var lastState = "ready"
            while (isActive && session.get() == mine) {
                Kanki.pumpLog()
                val st = Kanki.status()
                if (st.ended) {
                    shutdown(st.error.ifBlank { "هسته متوقف شد" })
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

    private fun openTun(o: Options): ParcelFileDescriptor {
        runCatching { tun?.close() }
        val b = Builder()
            .setSession("Kanki Warp")
            .setMtu(o.mtuFor(o.transport))
            .addAddress("172.19.0.1", 30)
            .addRoute("0.0.0.0", 0)
            .addAddress("fdfe:dcba:9876::1", 126)
            .addRoute("::", 0)

        DnsStore.servers(this, o.dnsId).forEach { b.addDnsServer(it) }
        // The core's own sockets go to Cloudflare directly, never back into the TUN.
        runCatching { b.addDisallowedApplication(packageName) }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) b.setMetered(false)
        val fd = b.establish() ?: error("اجازهٔ VPN داده نشده")
        tun = fd
        return fd
    }

    private fun startWatch(mine: Int, o: Options) {
        watch?.cancel()
        watch = scope.launch {
            var tick = 0
            while (isActive && session.get() == mine) {
                Engine.pushStats()
                Engine.pumpLog()
                if (tick % 2 == 0) {
                    val r = Engine.poll()
                    if (!r.running) {
                        shutdown(r.error?.takeIf { it.isNotBlank() } ?: "هسته متوقف شد")
                        return@launch
                    }
                }
                if (tick > 0 && tick % 30 == 0) {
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
    fun shutdown(error: String?) {
        session.incrementAndGet()
        Engine.update { it.copy(phase = if (error != null) Phase.ERROR else Phase.STOPPING, proven = 0,
            error = error, message = "") }
        error?.let { Engine.note("error: $it") }
        watch?.cancel()
        val w = worker
        worker = null
        scope.launch {
            w?.cancel()
            Engine.stopHev()
            Kanki.stop()
            runCatching { tun?.close() }
            tun = null
            Engine.gameOnCore = false
            if (error == null) Engine.update { ConnState() }
            stopForeground(STOP_FOREGROUND_REMOVE)
            Engine.stopCore()
            Engine.pumpLog()
            stopSelf()
        }
    }

    override fun onRevoke() {
        shutdown(null)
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
        private const val CORE_LISTEN_MS = 15_000L
        // The account is made before these start; they cover the gateway search and the tunnel.
        private const val FIRST_PROBE_MS = 60_000L
        // A pinned gateway: no scan to wait for, so it either answers soon or not at all.
        private const val PIN_PROBE_MS = 30_000L
        // Psiphon finds and tries its own servers the first time: it gets two minutes.
        private const val PSIPHON_MS = 120_000L
        // Iran mode scans thoroughly and fragments the handshake: slower to find a gateway, given more time.
        private const val IRAN_FIRST_MS = 90_000L
        private const val IRAN_NEXT_MS = 50_000L
        private const val NEXT_PROBE_MS = 35_000L
        const val ACTION_START = "cafe.kankipro.warp.START"
        const val ACTION_STOP = "cafe.kankipro.warp.STOP"
        const val ACTION_GAME = "cafe.kankipro.warp.GAME"
        const val EXTRA_ENDPOINT = "endpoint"

        /** The gamer mode on our core (when it loaded); [endpoint] is the gateway picked by hand, if any. */
        fun startGame(ctx: Context, endpoint: String?) {
            ctx.startForegroundService(Intent(ctx, WarpService::class.java).setAction(ACTION_GAME)
                .apply { endpoint?.let { putExtra(EXTRA_ENDPOINT, it) } })
        }

        fun start(ctx: Context) {
            ctx.startForegroundService(Intent(ctx, WarpService::class.java).setAction(ACTION_START))
        }

        fun stop(ctx: Context) {
            ctx.startService(Intent(ctx, WarpService::class.java).setAction(ACTION_STOP))
        }
    }
}
