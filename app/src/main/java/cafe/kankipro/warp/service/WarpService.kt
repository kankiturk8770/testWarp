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
import cafe.kankipro.warp.core.Failover
import cafe.kankipro.warp.core.NetWatch
import cafe.kankipro.warp.core.WarpWg
import cafe.kankipro.warp.core.GameJunk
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
    @Volatile private var netWatch: NetWatch? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_STOP -> shutdown(null)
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
                    val err = tryKanki(mine, c, i, fromReserve && i == 0) ?: return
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
    private suspend fun tryKanki(mine: Int, c: Options, i: Int, fromReserve: Boolean = false): String? {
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
        return when {
            st.error.isNotBlank() -> st.error
            pinned != null -> "آی‌پی انتخابی $pinned جواب نداد؛ در «تست آی‌پی» دیگری بزن یا «خودکار» کن"
            st.ready -> "تونل باز شد ولی از داخلش جوابی نیامد"
            else -> "هیچ دروازه‌ای جواب نداد"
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
        Engine.gameOnCore = true
        Engine.update { ConnState(phase = Phase.CONNECTING, transport = t, attempt = 1, attempts = 1,
            message = "آماده کردن اکانت…", gamer = true) }
        try {
            val h3 = t == Transport.MASQUE_H3
            val proto = if (h3) Proto.H3 else Proto.WG
            val team = ZeroTrust.team(this)?.takeIf { Kanki.account(this, "team-$it.json") != null }
            val z = o.gameZ && team != null
            if (z && h3 && ZeroTrust.masqueFile(this) == null) error(ZeroTrust.Z_H3_OFF)
            val cat = Category.gamer(t, z)
            if (!z) Kanki.ensure(this, if (h3) Transport.MASQUE_H3 else Transport.WIREGUARD)
                ?.let { error("اکانت ${if (h3) "MASQUE" else "WireGuard"} ساخته نشد: $it") }
            val file = when {
                z && h3 -> ZeroTrust.masqueFile(this)!!.name
                z -> "team-$team.json"
                h3 -> Kanki.MASQUE
                else -> Kanki.WG
            }
            val acc = Kanki.account(this, file) ?: error("اکانت این مسیر خوانده نشد")
            val label = if (z) " · مسیر Z" else ""
            val kind = NetKind.of(this)
            val store = EndpointStore.of(this)
            val selected = if (fromReserve) null else (endpoint ?: store.selected(cat, kind))?.takeIf { cat.allows(it) }
            val top = if (fromReserve) emptyList() else store.list(cat, kind)
            val order = Failover.order(selected, top, store.reserve(cat, kind), cat::allows)
            Engine.note("game: ${cat.key}@${kind.key}: selected ${selected ?: "-"}, top ${top.size}, reserve ${store.reserve(cat, kind).size}" +
                (if (fromReserve) " (from the reserve)" else ""))
            val wg = if (proto == Proto.WG) WarpWg.load(java.io.File(Kanki.dir(this), file)) else null
            val cfg: ((String) -> String)? = wg?.let { w -> { ep: String -> w.config(ep, t == Transport.AMNEZIA, junk = o.gameJunk) } }
            var last: String? = null
            if (order.isEmpty()) {
                // nothing saved for this list: the account's own gateway, and for personal WARP a quick scan by our core
                Engine.update { it.copy(message = "لیست این مسیر خالی است؛ اسکن سریع…") }
                val peers = (listOfNotNull(acc.endpoint.takeIf { it.isNotBlank() }) +
                    (if (z) emptyList() else Kanki.peers(this, o.copy(transport = t, pins = emptyMap())) {}))
                    .filter { cat.allows(it) }.distinct().take(Failover.TO_CORE)
                if (peers.isEmpty()) error("لیست سرورهای این مسیر خالی است؛ در «تست آی‌پی» اسکن کن")
                last = gameAttempt(mine, o, t, cat, file, acc, peers, label) ?: return
            } else for ((b, batch) in Failover.batches(order).withIndex()) {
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
                Engine.note("game (kanki)$label: $err")
                if (batch.first().source != Failover.Source.SELECTED) store.demote(cat, kind, peers)
                else Engine.note("game: the selected server ${peers.first()} did not connect; on to the list")
            }
            if (!alive()) return
            if (t == Transport.AMNEZIA) Prefs.forgetAwgLevel(this, gamer = true)
            Engine.note("game: our core did not connect (${last ?: "?"})")
            shutdown("حالت بازی وصل نشد: ${last ?: "هیچ دروازه‌ای جواب نداد"}")
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            if (alive()) shutdown(e.message ?: "خطای ناشناخته")
        }
    }

    /** One start of our core for the gamer with exactly [peers]; null when connected, else why not. */
    private suspend fun gameAttempt(mine: Int, o: Options, t: Transport, cat: Category, file: String, acc: Kanki.Account, peers: List<String>, label: String): String? {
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
    private suspend fun awaitKanki(mine: Int, o: Options, t: Transport, budget: Long, label: String, cat: Category): String? {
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
        return st.error.ifBlank { if (st.ready) "تونل باز شد ولی از داخلش جوابی نیامد" else "هیچ دروازه‌ای جواب نداد" }
    }

    /** The TUN for our core: the WARP account's own addresses, so packets go to Cloudflare unchanged. */
    private fun openKankiTun(o: Options, acc: Kanki.Account, mtu: Int): ParcelFileDescriptor {
        val old = tun
        val b = Builder()
            .setSession("Kanki Warp")
            // never under 1280 (Options.tunMtu): the kernel refuses the IPv6 address on a smaller TUN
            .setMtu(maxOf(Options.TUN_MIN, mtu))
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
            .setMtu(o.tunMtu(o.transport))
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
        netWatch?.close()
        netWatch = null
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
