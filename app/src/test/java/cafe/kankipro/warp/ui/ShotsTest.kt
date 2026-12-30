package cafe.kankipro.warp.ui

import android.graphics.Bitmap
import androidx.activity.ComponentActivity
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.ui.Modifier
import androidx.compose.foundation.layout.padding
import androidx.compose.ui.unit.dp
import androidx.compose.ui.graphics.asAndroidBitmap
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.captureToImage
import androidx.compose.ui.test.junit4.createAndroidComposeRule
import androidx.compose.ui.test.onRoot
import androidx.compose.ui.test.onNodeWithContentDescription
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.assertCountEquals
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performTextInput
import androidx.compose.ui.test.performTouchInput
import androidx.compose.ui.test.swipeUp
import androidx.test.ext.junit.runners.AndroidJUnit4
import cafe.kankipro.warp.core.ConnState
import cafe.kankipro.warp.core.Engine
import cafe.kankipro.warp.core.Options
import cafe.kankipro.warp.core.Phase
import cafe.kankipro.warp.core.Probe
import cafe.kankipro.warp.core.Transport
import org.junit.Rule
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode
import java.io.File

/** Pictures of every screen with sample data, into app/build/shots (looks only, no logic). */
@RunWith(AndroidJUnit4::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
@Config(sdk = [34], qualifiers = "w390dp-h844dp-xxhdpi")
class ShotsTest {
    @get:Rule val rule = createAndroidComposeRule<ComponentActivity>()
    private val out = File(System.getProperty("user.dir") ?: ".", "build/shots").apply { mkdirs() }

    private fun shot(name: String, state: ConnState, tab: Tab = Tab.HOME, options: Options = Options(), act: () -> Unit = {}) {
        Engine.update { state }
        rule.mainClock.autoAdvance = false
        rule.setContent {
            KankiTheme {
                Box(Modifier.fillMaxSize().background(K.canvas)) {
                    App(options, {}, {}, {}, initialTab = tab)
                }
            }
        }
        rule.mainClock.advanceTimeBy(900)
        rule.waitForIdle()
        act()
        rule.mainClock.advanceTimeBy(900)
        rule.waitForIdle()
        val bmp = runCatching { rule.onRoot().captureToImage().asAndroidBitmap() }.getOrElse {
            val v = rule.activity.window.decorView.rootView
            Bitmap.createBitmap(v.width, v.height, Bitmap.Config.ARGB_8888).also { b -> v.draw(android.graphics.Canvas(b)) }
        }
        File(out, "$name.png").outputStream().use { bmp.compress(Bitmap.CompressFormat.PNG, 100, it) }
    }

    /** One part of a screen on its own (a sheet's body, the scan bar), with the given content. */
    private fun part(name: String, body: @androidx.compose.runtime.Composable () -> Unit) {
        rule.mainClock.autoAdvance = false
        rule.setContent {
            KankiTheme {
                androidx.compose.runtime.CompositionLocalProvider(androidx.compose.ui.platform.LocalLayoutDirection provides androidx.compose.ui.unit.LayoutDirection.Rtl) {
                    androidx.compose.foundation.layout.Column(Modifier.fillMaxSize().background(K.elevated).padding(16.dp)) { body() }
                }
            }
        }
        rule.mainClock.advanceTimeBy(900)
        rule.waitForIdle()
        val bmp = runCatching { rule.onRoot().captureToImage().asAndroidBitmap() }.getOrElse {
            val v = rule.activity.window.decorView.rootView
            Bitmap.createBitmap(v.width, v.height, Bitmap.Config.ARGB_8888).also { b -> v.draw(android.graphics.Canvas(b)) }
        }
        File(out, "$name.png").outputStream().use { bmp.compress(Bitmap.CompressFormat.PNG, 100, it) }
    }

    @Test fun scanProgress() {
        val c = cafe.kankipro.warp.core.Category.Z_H3
        val plan = cafe.kankipro.warp.core.ScanEta.Plan(1778, 120, 3, 15)
        val st = cafe.kankipro.warp.core.IpTest.State(running = true, job = cafe.kankipro.warp.core.ScanJob.of(c, false),
            stage = 2, done = 150, total = 360, tested = 1778, answered = 412, healthy = 63, openPorts = listOf(443, 500, 1701, 4500, 4443, 8443, 8095),
            resultFor = c, plan = plan, progress = cafe.kankipro.warp.core.ScanEta.progress(plan, 2, 150, 360), etaS = 100)
        part("9a-scan-progress") { ScanProgress(st, K.zText, c) }
        rule.onNodeWithText("مرحله 2: پایداری").assertExists()
        rule.onNodeWithText("01:40", substring = true).assertExists()
        rule.onNodeWithText("63 سالم پیدا شد").assertExists()
        rule.onNodeWithText("توقف").assertExists()
    }

    @Test fun importSheet() {
        val c = cafe.kankipro.warp.core.Category.Z_H3
        val text = "# Kanki Warp — IP list\n162.159.197.1:1701  # 88ms | verified\n162.159.197.4:443\n162.159.198.2:443\n162.159.198.3:8443"
        val found = cafe.kankipro.warp.core.IpTest.parseList(text, c.proto)
        val (inside, outside) = cafe.kankipro.warp.core.IpTest.splitForCategory(c, found)
        part("9b-import") {
            ImportBody(c, text, {}, "KankiWarp-Z-H3-20261203-1830.txt", found.size, inside.size, cafe.kankipro.warp.core.IpTest.foreign(c, outside), true, {}, {}, {}, {})
        }
        rule.onNodeWithText("فایل " + ltr(".txt")).assertExists()
        rule.onNodeWithText("تست و ذخیره").assertExists()
        rule.onNodeWithText("افزودن و اتصال").assertExists()
        
    }

    @Test fun txtExport() {
        val c = cafe.kankipro.warp.core.Category.Z_H3
        val top = listOf(h("162.159.197.1:1701", 88, 2, 0, "IST", "Z·H3", true), h("162.159.197.4:443", 95, 3, 0, "FRA", "Z·H3"))
        val rows = cafe.kankipro.warp.core.ListShare.rows(top, emptyList(), cafe.kankipro.warp.core.ListShare.Amount.TOP_50)
        part("9c-txt-export") { TxtExportBody(c, cafe.kankipro.warp.core.ListShare.Amount.TOP_50, {}, rows, null, true, {}, {}) }
        rule.onNodeWithText("ذخیره و اشتراک").assertExists()
        rule.onNodeWithText("کپی").assertExists()
        rule.onNodeWithText("50 برتر").assertExists()
    }

    @Test fun idle() = shot("1-idle", ConnState())

    @Test fun connecting() = shot(
        "2-connecting",
        ConnState(phase = Phase.CONNECTING, proven = 2, transport = Transport.MASQUE_H2, attempt = 1, attempts = 3,
            message = "دروازه پیدا شد: 162.159.198.2:443"),
    )

    @Test fun running() = shot(
        "3-running",
        ConnState(phase = Phase.RUNNING, proven = 4, transport = Transport.MASQUE_H2,
            egress = Probe.Egress("104.28.212.71", "FRA", "DE", "on", 86), gateway = "162.159.198.2:443",
            startedAt = 0),
    )

    /** Connected on AWG: one row of «متصل», the timer, «AWG · Full» and the flag; the slim stats bar (0.20.1), no big cards. */
    @Test fun runningAwg() {
        cafe.kankipro.warp.core.Engine.setTraffic(cafe.kankipro.warp.core.Traffic(4_000_000, 9_000_000, 3_200, 12_700))
        shot(
            "3c-running-awg",
            ConnState(phase = Phase.RUNNING, proven = 4, transport = Transport.AMNEZIA, actual = "AWG · Full",
                egress = Probe.Egress("104.28.212.71", "FRA", "DE", "on", 92), gateway = "162.159.192.7:2408", startedAt = 0),
            options = Options(transport = Transport.AMNEZIA),
        )
        rule.onNodeWithText("متصل").assertExists()
        rule.onNodeWithText("AWG · Full").assertExists()
        rule.onNodeWithText("92 ms").assertExists()
        rule.onNodeWithText("12.4 KB/s", substring = true).assertExists()
        rule.onNodeWithText("3.1 KB/s", substring = true).assertExists()
        rule.onNodeWithContentDescription("آمار").assertExists()
        // the exit and gateway card and the home ping button are gone
        rule.onAllNodesWithText("آی‌پی خروجی").assertCountEquals(0)
        rule.onAllNodesWithText("تست پینگ").assertCountEquals(0)
        cafe.kankipro.warp.core.Engine.setTraffic(cafe.kankipro.warp.core.Traffic())
    }

    /** Idle: the same stats bar with «— ms» and «— KB/s», so the screen does not jump when it connects. */
    @Test fun idleStats() {
        shot("3d-idle-stats", ConnState())
        rule.onNodeWithText("— ms").assertExists()
        rule.onAllNodesWithText("— KB/s").assertCountEquals(2)
    }

    /** «تست پینگ» while it runs: the counter, a spinner, a tap stops it. */
    @Test fun pingRunning() {
        val c = cafe.kankipro.warp.core.Category.WG
        part("7f-ping-running") {
            PingButton(cafe.kankipro.warp.core.LivePing.State(running = true, category = c, done = 12, total = 50), c, K.link) {}
            androidx.compose.foundation.layout.Spacer(Modifier.padding(6.dp))
            PingButton(cafe.kankipro.warp.core.LivePing.State(), c, K.link) {}
        }
        rule.onNodeWithText("12/50").assertExists()
        rule.onNodeWithText("تست پینگ").assertExists()
    }

    @Test fun zRunning() = shot(
        "3b-z-running",
        ConnState(phase = Phase.RUNNING, proven = 4, transport = Transport.AMNEZIA, z = true,
            egress = Probe.Egress("104.28.212.71", "IST", "TR", "on", 74), gateway = "162.159.193.10:2408", startedAt = 0,
            actual = "AWG · Z-Core"),
        options = Options(transport = Transport.AMNEZIA, z = true),
    )

    @Test fun failed() = shot(
        "4-error",
        ConnState(phase = Phase.ERROR, proven = 1, error = "ERR: HANDSHAKE_TIMEOUT", errCode = "HANDSHAKE_TIMEOUT",
            errScope = cafe.kankipro.warp.core.ErrScope.of(Options())),
    )

    /** The error belongs to M-H2: with AWG chosen nothing of it shows. */
    @Test fun failedElsewhere() = shot(
        "4b-error-not-here",
        ConnState(phase = Phase.ERROR, proven = 1, error = "ERR: HANDSHAKE_TIMEOUT", errCode = "HANDSHAKE_TIMEOUT",
            errScope = cafe.kankipro.warp.core.ErrScope.of(Options(transport = Transport.MASQUE_H2))),
        options = Options(transport = Transport.AMNEZIA),
    )

    private fun save(c: cafe.kankipro.warp.core.Category, vararg hits: cafe.kankipro.warp.core.WgScan.Hit) {
        val ctx = androidx.test.core.app.ApplicationProvider.getApplicationContext<android.content.Context>()
        val st = cafe.kankipro.warp.core.EndpointStore.of(ctx)
        val n = cafe.kankipro.warp.core.NetKind.of(ctx)
        st.clearCategory(c, n)
        val pool = hits.first().endpoint.substringBeforeLast('.')
        val port = hits.first().endpoint.substringAfterLast(':')
        val alive = (60..250).map { cafe.kankipro.warp.core.ReserveHit("$pool.$it:$port", 90 + it % 37, "") }
        st.save(c, n, hits.toList(), alive)
        kotlinx.coroutines.runBlocking { cafe.kankipro.warp.core.IpTest.reload(ctx) }
    }

    private fun h(ep: String, ping: Int, j: Int, loss: Int, colo: String, tag: String, ok: Boolean = false) =
        cafe.kankipro.warp.core.WgScan.Hit(ep, ping, j, loss, colo, ok, tag)

    private fun wgSample() = save(cafe.kankipro.warp.core.Category.WG,
        h("188.114.97.3:4500", 74, 3, 0, "FRA", "AWG", true), h("162.159.192.7:2408", 61, 6, 0, "IST", "AWG", true),
        h("162.159.195.40:1701", 95, 9, 0, "DUS", "AWG"), h("188.114.96.9:1002", 88, 12, 0, "IST", "AWG"),
        h("188.114.99.4:8854", 78, 4, 0, "MXP", "AWG", true), h("188.114.98.21:2408", 132, 15, 20, "VIE", "AWG"),
        h("162.159.195.9:500", 118, 15, 0, "", "AWG"))

    /** The connect screen: five protocol keys, the top countries as chips. */
    @Test fun homeCountries() {
        wgSample()
        shot("7-home-countries", ConnState(), options = Options(transport = Transport.AMNEZIA)) {
            for (k in listOf("AWG", "WG", "M-H3", "M-H2", "Z-Core")) rule.onNodeWithText(k).assertExists()
            rule.onNodeWithText("انتخاب کشور / سرورها").assertExists()
        }
        assertTrue(rule.onAllNodesWithText("61 ms").fetchSemanticsNodes().isNotEmpty())
    }

    @Test fun serverSheet() {
        wgSample()
        shot("7b-server-sheet", ConnState(), options = Options(transport = Transport.AMNEZIA)) {
            rule.onNodeWithText("انتخاب کشور / سرورها").performClick()
        }
        rule.onNodeWithText("افزودن دلخواه").assertExists()
        rule.onNodeWithText("خودکار").assertExists()
        // «تست پینگ» lives here now, with «تست آی‌پی» and ×
        rule.onNodeWithText("تست پینگ").assertExists()
        rule.onAllNodesWithText("تست آی‌پی").assertCountEquals(2) // the sheet's key and the bottom bar's tab
        rule.onNodeWithContentDescription("بستن").assertExists()
    }

    @Test fun addCustom() {
        part("7c-add-custom") { AddCustom(K.link, true) {} }
        rule.onNodeWithText("IP").assertExists()
        rule.onNodeWithText("Port").assertExists()
    }

    @Test fun rangeSheet() {
        val c = cafe.kankipro.warp.core.Category.WG
        part("7d-ranges") { RangeBody(c, emptyList(), K.link, true) {} }
        rule.onNodeWithText("162.159.192.0/24", substring = true).assertExists()
        rule.onNodeWithText("8.47.69.0/24", substring = true).assertExists()
    }

    @Test fun homeEmpty() {
        val ctx = androidx.test.core.app.ApplicationProvider.getApplicationContext<android.content.Context>()
        val st = cafe.kankipro.warp.core.EndpointStore.of(ctx)
        st.clearCategory(cafe.kankipro.warp.core.Category.WG, cafe.kankipro.warp.core.NetKind.of(ctx))
        kotlinx.coroutines.runBlocking { cafe.kankipro.warp.core.IpTest.reload(ctx) }
        shot("7e-home-empty", ConnState(), options = Options(transport = Transport.WIREGUARD))
    }

    private fun h3Sample() = save(cafe.kankipro.warp.core.Category.H3,
        h("162.159.198.1:8443", 88, 4, 0, "IST", "H3", true), h("162.159.198.14:443", 96, 6, 0, "FRA", "H3", true),
        h("162.159.198.40:4443", 101, 3, 0, "FRA", "H3"), h("162.159.198.77:500", 140, 14, 20, "", "H3"))

    @Test fun ipTest() {
        wgSample()
        shot("8-iptest-awg", ConnState(), Tab.IPTEST, Options(transport = Transport.AMNEZIA))
        for (k in listOf("اسکن سریع", "اسکن کامل", "مدیریت مخزن", "اتصال از مخزن", "50 برتر · 148 مخزن")) rule.onNodeWithText(k).assertExists()
    }

    /** «مدیریت مخزن» (0.23.0): everything that was a key on the screen, in three groups. */
    @Test fun poolSheet() {
        wgSample()
        shot("8d-pool-sheet", ConnState(), Tab.IPTEST, Options(transport = Transport.AMNEZIA)) { rule.onNodeWithText("مدیریت مخزن").performClick() }
        for (k in listOf("ورود و منابع", "پشتیبان", "عملیات حساس")) rule.onNodeWithText(k).assertExists()
        for (k in listOf("ورود", "ZIP", "کانفیگ", "رنج‌ها", "خروجی " + ltr(".txt"), "بازگردانی", "حذف")) rule.onNodeWithText(k).assertExists()
    }

    @Test fun ipTestH3() {
        h3Sample()
        shot("8c-iptest-h3", ConnState(), Tab.IPTEST, Options(transport = Transport.MASQUE_H3))
    }

    /** The server the tunnel is on now: its emerald row on top, with «اتصال واقعی». */
    @Test fun ipTestConnected() {
        wgSample()
        shot("8e-iptest-connected", ConnState(phase = Phase.RUNNING, proven = 4, transport = Transport.AMNEZIA, gateway = "188.114.97.3:4500", startedAt = 0), Tab.IPTEST, Options(transport = Transport.AMNEZIA))
        rule.onNodeWithText("اتصال واقعی").assertExists()
    }

    /** A quick scan under way: its key fills, the panel tells the stage. */
    @Test fun ipTestScanning() {
        wgSample()
        val c = cafe.kankipro.warp.core.Category.WG
        part("8f-iptest-scanning") {
            ServerList(cafe.kankipro.warp.core.IpTest.State(running = true, job = cafe.kankipro.warp.core.ScanJob.of(c, true), stage = 1, tested = 120, answered = 31, resultFor = c, progress = 0.34f, etaS = 42),
                c, emptyList(), emptyList(), null, null, K.link, false) {}
        }
        rule.onNodeWithText("مرحله 1: کشف").assertExists()
        rule.onNodeWithText("34%").assertExists()
    }

    @Test fun masqueConfigSheet() {
        val c = cafe.kankipro.warp.core.Category.H2
        part("9d-masque-config") { MasqueConfigBody(c, "162.159.198.238:4443", listOf("185.51.200.1", "178.22.122.101"), true, {}, {}) }
        rule.onNodeWithText("ALPN h2", substring = true).assertExists()
    }

    @Test fun importFriendShare() {
        val text = cafe.kankipro.warp.core.MasqueShare.friendText("162.159.198.238:4443", cafe.kankipro.warp.core.Proto.H2, false)
        val c = cafe.kankipro.warp.core.MasqueShare.categoryFor(cafe.kankipro.warp.core.MasqueShare.parseFriend(text).single())
        assertTrue(c == cafe.kankipro.warp.core.Category.H2)
        val found = cafe.kankipro.warp.core.IpTest.parseList(text, c.proto)
        part("9e-import-friend") {
            ImportBody(c, text, {}, null, found.size, found.size, emptyMap(), true, {}, {}, {}, {}, friend = true)
        }
    }

    @Test fun ipTestCountry() {
        wgSample()
        shot("8b-iptest-country", ConnState(), Tab.IPTEST, Options(transport = Transport.AMNEZIA)) {
            rule.onNodeWithText("ترکیه", substring = true).performClick()
        }
    }

    @Test fun settings() = shot("5-settings", ConnState(), Tab.SETTINGS)

    @Test fun settingsDns() = shot("5a-settings-dns", ConnState(), Tab.SETTINGS) {
        rule.onNodeWithText("DNS و شبکه").performClick()
        rule.mainClock.advanceTimeBy(600)
        rule.onNodeWithText("خروج DNS از تونل").assertExists()
    }

    @Test fun dnsCustomCard() {
        val ctx = androidx.test.core.app.ApplicationProvider.getApplicationContext<android.content.Context>()
        val custom = cafe.kankipro.warp.core.DnsStore(cafe.kankipro.warp.core.SharedPrefsKv.of(ctx)).add("رادار گیم", "10.202.10.10", "10.202.10.11").getOrThrow()
        part("5e-dns-custom") { DnsCard(custom.id, bypass = true, enabled = true, privateDns = "hostname") {} }
        // the route is the «مسیر DNS» chip's alone (0.20.1): no second «Split · …» line here
        rule.onAllNodesWithText("Split", substring = true).assertCountEquals(0)
        rule.onNodeWithText(rtl("DNS دلخواه")).assertExists()
        rule.onNodeWithText(cafe.kankipro.warp.core.PrivateDns.WARNING).assertExists()
    }

    @Test fun dnsShecanProTunnel() {
        part("5f-dns-shecan-pro") { DnsCard("shecan", bypass = false, enabled = true, privateDns = "off") {} }
        rule.onNodeWithText("شکن حرفه‌ای").assertExists()
        rule.onAllNodesWithText("Tunnel · 0.0.0.0/0", substring = true).assertCountEquals(0)
        rule.onAllNodesWithText(cafe.kankipro.warp.core.PrivateDns.WARNING).assertCountEquals(0)
    }

    @Test fun dnsShecanProSplit() {
        part("5g-dns-shecan-split") { DnsCard("shecan", bypass = true, enabled = true, privateDns = "off") {} }
        rule.onAllNodesWithText("Split", substring = true).assertCountEquals(0)
        rule.onAllNodesWithText("Tunnel · 0.0.0.0/0", substring = true).assertCountEquals(0)
    }

    @Test fun settingsAntiFilter() = shot("5c-settings-filter", ConnState(), Tab.SETTINGS, Options(fragment = true, frag = cafe.kankipro.warp.core.Frag.TINY)) {
        rule.onNodeWithText("ضد فیلترینگ (پیشرفته)").performClick()
        rule.mainClock.advanceTimeBy(600)
        rule.onNodeWithText("AWG Junk").assertExists()
    }

    @Test fun settingsAntiFilterEnd() = shot("5h-settings-filter-end", ConnState(), Tab.SETTINGS) {
        rule.onNodeWithText("ضد فیلترینگ (پیشرفته)").performClick()
        rule.mainClock.advanceTimeBy(600)
        repeat(3) { rule.onRoot().performTouchInput { swipeUp(startY = bottom * 0.9f, endY = bottom * 0.2f, durationMillis = 200) }; rule.mainClock.advanceTimeBy(900) }
        rule.onNodeWithText("بازگشت به پیش‌فرض").assertExists()
    }

    /** The search names what it finds under its page. */
    @Test fun settingsSearch() {
        shot("5i-settings-search", ConnState(), Tab.SETTINGS) { rule.onNode(androidx.compose.ui.test.hasSetTextAction()).performTextInput("mtu") }
        rule.onNodeWithText("اتصال و حافظه").assertExists()
        rule.onAllNodesWithText("DNS و شبکه").assertCountEquals(0)
    }

    /** Joined to a team (an invented one): its address, its two devices, and «حذف». */
    @Test fun settingsTeam() {
        part("5j-settings-team") { ZeroTrustView(cafe.kankipro.warp.core.ZeroTrust.State(cafe.kankipro.warp.core.ZeroTrust.Step.ON, "acme", masque = true)) }
        rule.onNodeWithText("acme.cloudflareaccess.com").assertExists()
        rule.onNodeWithText("حذف").assertExists()
    }

    @Test fun settingsConnect() = shot("5b-settings-connect", ConnState(), Tab.SETTINGS) {
        rule.onNodeWithText("اتصال و حافظه").performClick()
        rule.mainClock.advanceTimeBy(600)
    }

    @Test fun settingsAccount() = shot("5d-settings-account", ConnState(), Tab.SETTINGS) {
        rule.onNodeWithText("اکانت و Z-Core").performClick()
    }

    @Test fun log() {
        Engine.clearLog()
        listOf("try 1/3: MASQUE · HTTP/2", "17:20:01 [+] loaded existing masque identity",
            "17:20:03 [+] using cloudflare edge 162.159.198.2:443", "kanki {\"transport\":\"h2\",\"peers\":[\"162.159.198.2:443\"],\"mtu\":1280,\"ech\":false}",
            "gateway 162.159.198.9:443 is silent; again", "ERR HANDSHAKE_TIMEOUT: no answer", "verified via MASQUE · HTTP/2: 203.0.113.9 FRA warp=on")
            .forEach { Engine.note(it) }
        shot("6-log", ConnState(phase = Phase.RUNNING, proven = 4, transport = Transport.MASQUE_H2, gateway = "162.159.198.2:443", startedAt = 0), Tab.LOG)
        for (k in listOf("کپی", "فایل", "پاک", "همه", "خطا و هشدار")) rule.onNodeWithText(k).assertExists()
        // «خطا و هشدار»: only the lines that say something went wrong
        rule.onNodeWithText("خطا و هشدار").performClick()
        rule.mainClock.advanceTimeBy(300)
        rule.onNodeWithText("HANDSHAKE_TIMEOUT", substring = true).assertExists()
        rule.onAllNodesWithText("loaded existing", substring = true).assertCountEquals(0)
    }

    private fun exits() = cafe.kankipro.warp.core.ExitConfigs.State(listOf(
        cafe.kankipro.warp.core.ExitConfig("x-1", "Istanbul 1", "vless+ws+tls", "TR",
            test = cafe.kankipro.warp.core.ExitTest(1, null, 62, "IST", "TR", "FRA", gateway = true, same = false, udp = false)),
        cafe.kankipro.warp.core.ExitConfig("x-2", "", "hysteria2+tls", "DE",
            test = cafe.kankipro.warp.core.ExitTest(1, null, 91, "FRA", "DE", "FRA", gateway = true, same = true)),
        cafe.kankipro.warp.core.ExitConfig("x-3", "old", "ss", "NL", test = cafe.kankipro.warp.core.ExitTest(1, cafe.kankipro.warp.core.Err.HELPER_FAILED)),
    ))

    /** «کشور دلخواه» (0.21.0): the countries on the connect screen, connected with the config off, the list and the form. */
    @Test fun exitHome() {
        // the screen reads the phone's own (empty) store when it opens; the samples come after it
        shot("9q-exit-connected", ConnState(phase = Phase.RUNNING, proven = 4, transport = Transport.MASQUE_H3, actual = "M-H3",
            egress = cafe.kankipro.warp.core.Probe.Egress("104.28.212.71", "FRA", "DE", "on", 91), gateway = "162.159.198.2:443",
            exit = cafe.kankipro.warp.core.ExitLine("DE", path = "direct")), options = Options(exitId = "x-2")) {
            cafe.kankipro.warp.core.ExitConfigs.show(exits())
        }
        rule.onNodeWithText("کانفیگ خاموش", substring = true).assertExists()
        cafe.kankipro.warp.core.ExitConfigs.show(cafe.kankipro.warp.core.ExitConfigs.State())
    }

    @Test fun exitList() {
        val o = Options(exitId = "x-2")
        part("9r-exit-list") {
            val s = exits()
            val labels = cafe.kankipro.warp.core.ExitStore.labels(s.list)
            ExitRow(o, s, true, {}, {})
            s.list.forEach { ExitConfigRow(it, labels[it.id]!!, it.id == o.exitId, false, true, {}, {}, {}, {}) }
            ExitAdd(false, "کانفیگ خوانده نشد", { "" }, {}, "vless://…@tr.example:443?type=ws&security=tls#TR") { _, _ -> }
        }
        rule.onNodeWithText("ERR: HELPER_FAILED").assertExists()
        rule.onNodeWithText("Handoff ✓").assertExists()
        rule.onNodeWithText("Handoff ~").assertExists()
        rule.onNodeWithText("ذخیره و تست").assertExists()
    }

    @Test fun exitSettings() {
        shot("9s-exit-settings", ConnState(), Tab.SETTINGS) { rule.onNodeWithText("کشور دلخواه و Gool").performClick() }
        rule.onNodeWithText("فقط دست‌دادن").assertExists()
        rule.onNodeWithText("افزودن کانفیگ").assertExists()
    }

    /** «مسیر سایت‌ها» (0.22.0). */
    @Test fun routes() {
        val o = androidx.compose.runtime.mutableStateOf(Options(routeSets = setOf(cafe.kankipro.warp.core.RouteSet.IRAN),
            routeDirect = "https://bank.example/login\n10.0.0.0/8", routeBlock = "ads.example.com port:99999"))
        part("9u-routes") { RoutesPart(o.value, { o.value = it }, true, privateDns = "hostname") }
        rule.onNodeWithText("خوانده نشد", substring = true).assertExists()
        rule.onNodeWithText("Private DNS", substring = true).assertExists()
        rule.onNodeWithText(cafe.kankipro.warp.core.RouteSet.TURKEY.title).assertExists()
    }

    @Test fun routesInSettings() {
        shot("9v-routes-settings", ConnState(), Tab.SETTINGS) { rule.onNodeWithText("مسیر سایت‌ها").performClick() }
        rule.onNodeWithText("مستقیم (خودت بنویس)").assertExists()
        rule.onAllNodesWithText("همه از تونل", substring = true).assertCountEquals(2) // the row, and its page over it
    }

    /** AWG not taken by the own line, as on the phone of 0.23.3 (0.23.4): the main cause on the screen, all of it on the sheet. */
    private fun notTaken(): ConnState {
        val o = Options(transport = Transport.AMNEZIA, exitId = "x-1")
        val why = cafe.kankipro.warp.core.Why("other_site", tried = 2, shook = 2, gateway = "188.114.97.3:4500", shakeMs = 155, configMs = 240, configUdp = true,
            configSite = "ARN", lineSite = "FRA", moves = 4, sent = 135, withId = true, backMs = 113, lineMs = 42,
            sites = listOf("188.114.97" to "ARN/FRA", "162.159.192" to "LHR/FRA", "8.47.69" to "ARN/MXP", "188.114.99" to "CPH/", "8.35.211" to "/VIE").map { (n, s) -> cafe.kankipro.warp.core.Why.Site(n, s.substringBefore("/"), s.substringAfter("/")) })
        val err = cafe.kankipro.warp.core.Err("HANDOFF_FAILED", "AmneziaWG, peers 188.114.97.3:4500,162.159.192.7:2408: handoff: the connection did not move to your own line: WireGuard works only through the config here", why)
        return ConnState(phase = Phase.ERROR, proven = 2, transport = o.transport, error = err.short, errCode = err.code, errScope = cafe.kankipro.warp.core.ErrScope.of(o),
            exit = cafe.kankipro.warp.core.ExitLine("SE"), cause = cafe.kankipro.warp.core.Cause.of(err, o, "SE", "vless+reality"))
    }

    @Test fun exitError() {
        shot("9t-exit-error", notTaken(), options = Options(transport = Transport.AMNEZIA, exitId = "x-1"))
        rule.onNodeWithText("به هم نمی‌رسند", substring = true).assertExists()
    }

    @Test fun causeSheet() {
        shot("9w-cause", notTaken(), options = Options(transport = Transport.AMNEZIA, exitId = "x-1")) { rule.onNodeWithText("به هم نمی‌رسند", substring = true).performClick() }
        for (x in listOf("چرا وصل نشد", "آن‌چه اندازه گرفته شد", "چه کار می‌شود کرد", "کپی علت")) rule.onNodeWithText(x).assertExists()
        rule.onNodeWithText("135 بسته رفت", substring = true).assertExists()
    }

    /** Which Cloudflare site each address range leads to, both ways. */
    @Test fun causeSites() {
        shot("9x-cause-sites", notTaken(), options = Options(transport = Transport.AMNEZIA, exitId = "x-1")) {
            rule.onNodeWithText("به هم نمی‌رسند", substring = true).performClick()
            rule.mainClock.advanceTimeBy(900)
            rule.waitForIdle()
            repeat(2) { rule.onRoot().performTouchInput { swipeUp(startY = bottom * 0.8f, endY = bottom * 0.25f, durationMillis = 200) }; rule.mainClock.advanceTimeBy(900) }
        }
        rule.onNodeWithText(ltr("188.114.99")).assertIsDisplayed()
    }
}
