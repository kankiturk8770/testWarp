package cafe.kankipro.warp.ui

import android.graphics.Bitmap
import androidx.activity.ComponentActivity
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.semantics.SemanticsActions
import androidx.compose.ui.semantics.SemanticsProperties
import androidx.compose.ui.semantics.getOrNull
import androidx.compose.ui.test.SemanticsMatcher
import androidx.compose.ui.test.assertCountEquals
import androidx.compose.ui.test.getUnclippedBoundsInRoot
import androidx.compose.ui.test.hasContentDescription
import androidx.compose.ui.test.hasText
import androidx.compose.ui.test.junit4.createAndroidComposeRule
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.onNodeWithContentDescription
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performSemanticsAction
import androidx.compose.ui.text.TextLayoutResult
import androidx.compose.ui.unit.DpRect
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import cafe.kankipro.warp.core.Category
import cafe.kankipro.warp.core.Cause
import cafe.kankipro.warp.core.ConnState
import cafe.kankipro.warp.core.EndpointStore
import cafe.kankipro.warp.core.Engine
import cafe.kankipro.warp.core.Err
import cafe.kankipro.warp.core.ErrScope
import cafe.kankipro.warp.core.ExitConfig
import cafe.kankipro.warp.core.ExitConfigs
import cafe.kankipro.warp.core.ExitLine
import cafe.kankipro.warp.core.ExitTest
import cafe.kankipro.warp.core.IpTest
import cafe.kankipro.warp.core.NetKind
import cafe.kankipro.warp.core.Options
import cafe.kankipro.warp.core.Phase
import cafe.kankipro.warp.core.Probe
import cafe.kankipro.warp.core.Traffic
import cafe.kankipro.warp.core.Transport
import cafe.kankipro.warp.core.WgScan
import cafe.kankipro.warp.core.Why
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode
import java.io.File

/**
 * The connect screen at every width it is used at: nothing moves between the states, no word is cut,
 * and a sheet lies over the bottom bar.
 */
@RunWith(AndroidJUnit4::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
@Config(sdk = [34], qualifiers = "w360dp-h800dp-xhdpi")
class SteadyTest {
    @get:Rule val rule = createAndroidComposeRule<ComponentActivity>()
    private val out = File(System.getProperty("user.dir") ?: ".", "build/shots").apply { mkdirs() }
    private var options by mutableStateOf(Options(transport = Transport.AMNEZIA))
    private var connects = 0

    private val idle = ConnState()
    private val connecting = ConnState(phase = Phase.CONNECTING, proven = 2, transport = Transport.AMNEZIA, attempt = 1, attempts = 3, message = "دروازه پیدا شد: " + ltr("162.159.192.7:2408") + " · پوشش کامل · بار 2 از 4")
    private val connected = ConnState(phase = Phase.RUNNING, proven = 4, transport = Transport.AMNEZIA, actual = "AWG · Full", gateway = "162.159.192.7:2408", startedAt = 0,
        egress = Probe.Egress("203.0.113.9", "FRA", "DE", "on", 92), exit = ExitLine("SE", path = "direct", configOn = true))
    private val connectedZ = connected.copy(z = true, actual = "AWG · Lite")
    private val stopping = ConnState(phase = Phase.STOPPING, transport = Transport.AMNEZIA)
    private val failed = ConnState(phase = Phase.ERROR, proven = 1, transport = Transport.AMNEZIA, error = "ERR: HANDSHAKE_TIMEOUT", errCode = "HANDSHAKE_TIMEOUT", errScope = ErrScope(Transport.AMNEZIA, false),
        cause = causeOf("silent"))

    private fun causeOf(cause: String, exit: Boolean = false) = Cause.of(Err("HANDSHAKE_TIMEOUT", "no gateway answered", Why(cause, tried = 6, gateway = "188.114.97.3:4500",
        configSite = "ARN", lineSite = "FRA")), Options(transport = Transport.AMNEZIA, exitId = if (exit) "x-1" else ""), "SE", "http")

    private val countries = ExitConfigs.State(listOf(
        ExitConfig("x-1", "", "vless+reality", "SE", test = ExitTest(1, null, 106, "ARN", "SE", "IST", gateway = true, same = false)),
        ExitConfig("x-2", "", "hysteria2+tls", "NL", test = ExitTest(1, null, 91, "AMS", "NL", "IST", gateway = true, same = false)),
        ExitConfig("x-3", "", "wireguard", "TR", test = ExitTest(1, cafe.kankipro.warp.core.Err.HELPER_FAILED))))

    /** The screens read the phone's own (empty) store when they open; the samples come after it. */
    private fun samples() { run(); ExitConfigs.show(countries); run() }

    private fun start(tab: Tab = Tab.HOME) {
        val ctx = ApplicationProvider.getApplicationContext<android.content.Context>()
        val st = EndpointStore.of(ctx)
        val n = NetKind.of(ctx)
        st.clearCategory(Category.WG, n)
        st.save(Category.WG, n, listOf(
            WgScan.Hit("188.114.97.3:4500", 74, 3, 0, "FRA", true, "AWG"), WgScan.Hit("162.159.192.7:2408", 61, 6, 0, "IST", true, "AWG"),
            WgScan.Hit("188.114.99.4:8854", 118, 4, 0, "MXP", true, "AWG"), WgScan.Hit("188.114.98.21:2408", 162, 15, 20, "VIE", false, "AWG")), emptyList())
        kotlinx.coroutines.runBlocking { IpTest.reload(ctx) }
        Engine.update { idle }
        rule.mainClock.autoAdvance = false
        rule.setContent {
            KankiTheme { Box(Modifier.fillMaxSize().background(K.canvas)) { App(options, { options = it }, {}, {}, initialTab = tab, onConnectNow = { connects++ }) } }
        }
        samples()
    }

    private fun run(ms: Long = 1200) { rule.waitForIdle(); rule.mainClock.advanceTimeBy(ms); rule.waitForIdle() }

    @After fun clean() { ExitConfigs.show(ExitConfigs.State()); Engine.update { ConnState() }; Engine.setTraffic(Traffic()) }

    private fun shot(name: String) {
        val v = rule.activity.window.decorView.rootView
        val b = Bitmap.createBitmap(v.width, v.height, Bitmap.Config.ARGB_8888).also { v.draw(android.graphics.Canvas(it)) }
        File(out, "$name.png").outputStream().use { b.compress(Bitmap.CompressFormat.PNG, 100, it) }
    }

    private fun place(m: SemanticsMatcher): DpRect = rule.onAllNodes(m)[0].getUnclippedBoundsInRoot()

    private fun steady(name: String, uncut: Boolean = true) {
        start()
        val marks = listOf(hasText("Kanki"), hasContentDescription("منو"), hasText("AWG"), hasText("Z-Core"), hasContentDescription("آمار"), hasText("کشور دلخواه"), hasText("انتخاب کشور / سرورها"), hasContentDescription("گزارش"))
        val at = marks.map(::place)
        val orb = place(hasContentDescription("اتصال"))
        Engine.setTraffic(Traffic(4_000_000, 9_000_000, 3_200, 12_700))
        for ((state, s, key) in listOf(Triple("connecting", connecting, "لغو"), Triple("connected", connected, "قطع"), Triple("connected-z", connectedZ, "قطع"), Triple("stopping", stopping, "در حال قطع"), Triple("error", failed, "اتصال"), Triple("idle", idle, "اتصال"))) {
            Engine.update { s }
            run()
            marks.forEachIndexed { i, m -> assertEquals("$name $state: mark $i moved", at[i], place(m)) }
            assertEquals("$name $state: the orb moved", orb, place(hasContentDescription(key)))
            shot("10-$name-$state")
            if (uncut) whole("$name $state")
        }
    }

    /** No text of the screen is cut, but for the few that are allowed to end with «…». */
    private fun whole(where: String, allowed: Set<String> = emptySet()) {
        val cut = rule.onAllNodes(SemanticsMatcher.keyIsDefined(SemanticsActions.GetTextLayoutResult), useUnmergedTree = true).fetchSemanticsNodes().mapNotNull { n ->
            val r = mutableListOf<TextLayoutResult>()
            n.config[SemanticsActions.GetTextLayoutResult].action?.invoke(r)
            val text = n.config.getOrNull(SemanticsProperties.Text)?.joinToString { it.text }.orEmpty()
            val l = r.firstOrNull() ?: return@mapNotNull null
            val room = l.size.width + 1f
            // one line: as wide as its words; several: none left out
            val cutOff = l.multiParagraph.didExceedMaxLines || l.layoutInput.maxLines == 1 && l.multiParagraph.intrinsics.maxIntrinsicWidth > room
            text.takeIf { it.isNotBlank() && it !in allowed && cutOff }
        }
        assertTrue("$where: cut: $cut", cut.isEmpty())
    }

    @Test @Config(qualifiers = "w320dp-h640dp-xhdpi") fun steady320() = steady("320")
    @Test fun steady360() = steady("360")
    @Test @Config(qualifiers = "w390dp-h844dp-xhdpi") fun steady390() = steady("390")
    @Test @Config(qualifiers = "w430dp-h932dp-xhdpi") fun steady430() = steady("430")

    /** The main cause of a failure, whichever it is, is read whole under the orb of the smallest phone, and a tap opens the rest. */
    @Test @Config(qualifiers = "w320dp-h640dp-xhdpi") fun everyCauseIsReadWhole() {
        start()
        options = Options(transport = Transport.AMNEZIA, exitId = "x-1")
        val go = File("../core/why.go").readText().substringAfter("// The causes.").substringBefore("\n)")
        for (c in Regex("""cause\w+\s*= "(\w+)"""").findAll(go).map { it.groupValues[1] }) for (exit in listOf(true, false)) {
            Engine.update { failed.copy(cause = causeOf(c, exit)) }
            run(400)
            whole("$c, exit $exit", allowed = setOf(rule.onAllNodesWithText("از سوئد", substring = true).fetchSemanticsNodes().firstOrNull()?.config?.getOrNull(SemanticsProperties.Text)?.joinToString { it.text }.orEmpty()))
        }
        val told = causeOf("conf_reality", true)
        Engine.update { failed.copy(cause = told) }
        run()
        rule.onNodeWithText(told.short).performClick()
        run()
        shot("10-320-cause")
        whole("the cause")
        rule.onNodeWithText(told.story).assertExists()
        // a new connect takes the sheet away
        Engine.update { connecting }
        run()
        rule.onAllNodesWithText(told.story).assertCountEquals(0)
    }

    /** A larger system font: still nothing moves between the states. */
    @Test fun steadyWithLargeFont() {
        org.robolectric.RuntimeEnvironment.setFontScale(1.3f)
        try { steady("360-large", uncut = false) } finally { org.robolectric.RuntimeEnvironment.setFontScale(1f) }
    }

    /** On an ordinary phone the whole connect screen is on the screen: the last button is above the bar. */
    @Test fun everythingFitsAt360() {
        start()
        val last = place(hasText("انتخاب کشور / سرورها"))
        val bar = place(hasContentDescription("گزارش"))
        assertTrue("${last.bottom} is under the bar at ${bar.top}", last.bottom <= bar.top)
    }

    /** A sheet covers the bottom bar: a tap where a tab is never reaches it; back closes the sheet. */
    @Test fun sheetsLieOverTheBar() {
        start()
        rule.onNodeWithText("انتخاب کشور / سرورها").performClick()
        run()
        shot("10-360-servers")
        whole("the servers")
        val bar = place(hasContentDescription("گزارش"))
        val list = rule.onNodeWithText("خودکار").getUnclippedBoundsInRoot()
        assertTrue(list.top < bar.top)
        rule.onNodeWithContentDescription("تنظیمات").performClick() // where the tab is, but the sheet is on top
        run()
        rule.onAllNodesWithText("جستجو در تنظیمات...").assertCountEquals(0)
        rule.runOnUiThread { rule.activity.onBackPressedDispatcher.onBackPressed() }
        run()
        rule.onAllNodesWithText("خودکار").assertCountEquals(0)
        rule.onNodeWithText("انتخاب کشور / سرورها").assertExists()
    }

    /** «کشور دلخواه» is one sheet, from the connect screen and from the settings; it works on both. */
    @Test fun oneCountrySheet() {
        start()
        rule.onNodeWithContentDescription("تنظیم کشور دلخواه").performClick()
        samples()
        shot("10-360-exit")
        whole("the countries", allowed = setOf(*listOf("استکهلم", "آمستردام").map { "خط تو به استانبول می‌رسد، کانفیگ به $it: ${ltr("M-H3")} معمولاً می‌گیرد؛ برای ${ltr("AWG")} و ${ltr("WG")} مرکز یکسان بهتر است." }.toTypedArray()))
        rule.onNodeWithText("خاموش · اتصال معمولی").assertExists()
        rule.onAllNodesWithText("سوئد").assertCountEquals(2) // its pill on the screen, its card on the sheet
        rule.onNodeWithContentDescription("بستن").performClick()
        run()
        rule.onNodeWithContentDescription("تنظیمات").performClick()
        run()
        shot("10-360-settings")
        whole("the settings")
        rule.onNodeWithText("کشور دلخواه و Gool").performClick()
        samples()
        rule.onNodeWithText("خاموش · اتصال معمولی").assertExists()
        Engine.update { connected }
        run()
        rule.onNodeWithText("فقط دست‌دادن").performSemanticsAction(SemanticsActions.OnClick)
        run()
        // no country is on, so another way of using it changes nothing of this connection
        assertEquals(0, connects)
        // (the card, by its data centre: Gool's NAT64 on the same sheet has the country's name too)
        rule.onNode(hasText("AMS", substring = true)).performSemanticsAction(SemanticsActions.OnClick)
        run()
        assertEquals("x-2", options.exitId)
        assertEquals(1, connects)
        rule.onAllNodesWithText("خودکار")[0].performSemanticsAction(SemanticsActions.OnClick)
        run()
        assertEquals(2, connects) // on now, and used another way: over again
    }

    /** Held by a connection the protocols do not answer, and stay readable with a small lock. */
    @Test fun lockedProtocols() {
        start()
        Engine.update { connected }
        run()
        rule.onNodeWithText("WG").performClick()
        run()
        assertEquals(Transport.AMNEZIA, options.transport)
        Engine.update { idle }
        run()
        rule.onNodeWithText("WG").performClick()
        run()
        assertEquals(Transport.WIREGUARD, options.transport)
    }

    @Test fun otherScreensAt360() {
        start(Tab.IPTEST)
        shot("10-360-iptest")
        whole("the IP test")
        rule.onNodeWithText("مدیریت مخزن").performClick()
        run()
        shot("10-360-pool")
        whole("the pool")
    }
}
