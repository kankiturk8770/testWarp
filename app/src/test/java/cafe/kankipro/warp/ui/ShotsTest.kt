package cafe.kankipro.warp.ui

import android.graphics.Bitmap
import androidx.activity.ComponentActivity
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.asAndroidBitmap
import androidx.compose.ui.test.captureToImage
import androidx.compose.ui.test.junit4.createAndroidComposeRule
import androidx.compose.ui.test.onRoot
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.performClick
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
        SettingsFolds.reset()
        rule.mainClock.autoAdvance = false
        rule.setContent {
            KankiTheme {
                Box(Modifier.fillMaxSize().background(K.night)) {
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

    @Test fun gamerRunning() = shot(
        "3b-gamer-running",
        ConnState(phase = Phase.RUNNING, proven = 4, transport = Transport.AMNEZIA, gamer = true,
            egress = Probe.Egress("104.28.212.71", "FRA", "TR", "on", 74), gateway = "188.114.97.3:4500", startedAt = 0,
            actual = "Amnezia · پوشش کامل"),
        options = Options(gamer = true),
    )

    @Test fun pinned() = shot(
        "2b-pinned",
        ConnState(),
        options = Options(transport = Transport.WIREGUARD, pins = mapOf(Transport.WIREGUARD to "188.114.99.172:5956"),
            pinPing = mapOf(Transport.WIREGUARD to 111)),
    )

    @Test fun failed() = shot(
        "4-error",
        ConnState(phase = Phase.ERROR, proven = 1, error = "ERR: HANDSHAKE_TIMEOUT", errCode = "HANDSHAKE_TIMEOUT",
            errScope = cafe.kankipro.warp.core.ErrScope.of(Options(), false)),
    )

    /** The same error is the normal user's: on the gamer's screen nothing of it shows. */
    @Test fun failedElsewhere() = shot(
        "4b-error-not-here",
        ConnState(phase = Phase.ERROR, proven = 1, error = "ERR: HANDSHAKE_TIMEOUT", errCode = "HANDSHAKE_TIMEOUT",
            errScope = cafe.kankipro.warp.core.ErrScope.of(Options(), false)),
        options = Options(gamer = true, gameZ = false),
    )

    private fun save(c: cafe.kankipro.warp.core.Category, vararg hits: cafe.kankipro.warp.core.WgScan.Hit) {
        val ctx = androidx.test.core.app.ApplicationProvider.getApplicationContext<android.content.Context>()
        val st = cafe.kankipro.warp.core.EndpointStore.of(ctx)
        val n = cafe.kankipro.warp.core.NetKind.of(ctx)
        st.clearCategory(c, n)
        // the reserve: live gateways of the same pool beyond the top list (round trip of their first answer)
        val pool = hits.first().endpoint.substringBeforeLast('.')
        val port = hits.first().endpoint.substringAfterLast(':')
        val alive = (100..140).map { cafe.kankipro.warp.core.ReserveHit("$pool.$it:$port", 90 + it % 37, "") }
        st.save(c, n, hits.toList(), alive)
        cafe.kankipro.warp.core.IpTest.load(ctx)
    }

    private fun h(ep: String, ping: Int, j: Int, loss: Int, colo: String, tag: String, ok: Boolean = false) =
        cafe.kankipro.warp.core.WgScan.Hit(ep, ping, j, loss, colo, ok, tag)

    private fun gamerSample() = save(cafe.kankipro.warp.core.Category.GAME_NORMAL_WG,
        h("188.114.97.3:4500", 74, 3, 0, "FRA", "AWG", true), h("162.159.192.7:2408", 61, 6, 0, "IST", "AWG", true),
        h("162.159.195.40:1701", 95, 9, 0, "DUS", "AWG"), h("188.114.96.9:1002", 88, 12, 0, "IST", "AWG"),
        h("188.114.99.4:8854", 78, 4, 0, "MXP", "AWG", true), h("188.114.98.21:2408", 132, 15, 20, "VIE", "AWG"),
        h("162.159.195.9:500", 118, 15, 0, "", "AWG"))

    @Test fun gamer() { gamerSample(); shot("7-gamer", ConnState(), options = Options(gamer = true, gameZ = false)) }

    @Test fun gamerSheet() {
        gamerSample()
        shot("7b-gamer-sheet", ConnState(), options = Options(gamer = true, gameZ = false)) {
            rule.onNodeWithText("سرور انتخابی").performClick()
        }
    }

    @Test fun gamerEmpty() {
        val ctx = androidx.test.core.app.ApplicationProvider.getApplicationContext<android.content.Context>()
        val st = cafe.kankipro.warp.core.EndpointStore.of(ctx)
        st.clearCategory(cafe.kankipro.warp.core.Category.GAME_NORMAL_WG, cafe.kankipro.warp.core.NetKind.of(ctx))
        cafe.kankipro.warp.core.IpTest.load(ctx)
        shot("7c-gamer-empty", ConnState(), options = Options(gamer = true, gameZ = false))
    }

    private fun normalSample() {
        save(cafe.kankipro.warp.core.Category.NORMAL_H3,
            h("162.159.198.1:8443", 88, 4, 0, "IST", "H3", true), h("162.159.198.14:443", 96, 6, 0, "FRA", "H3", true),
            h("162.159.198.40:4443", 101, 3, 0, "FRA", "H3"), h("162.159.198.77:500", 140, 14, 20, "", "H3"))
        save(cafe.kankipro.warp.core.Category.NORMAL_WG,
            h("162.159.192.7:2408", 82, 3, 0, "FRA", "AWG", true), h("188.114.99.4:8854", 92, 5, 0, "MXP", "AWG"))
    }

    @Test fun ipTest() {
        gamerSample()
        shot("8-iptest-gamer", ConnState(), Tab.IPTEST, Options(gamer = true))
    }

    @Test fun ipTestNormal() {
        normalSample()
        shot("8c-iptest-normal", ConnState(), Tab.IPTEST) {
            rule.onNodeWithText("Masque H3").performClick()
        }
    }

    @Test fun ipTestCountry() {
        gamerSample()
        shot("8b-iptest-country", ConnState(), Tab.IPTEST, Options(gamer = true)) {
            rule.onNodeWithText("ترکیه", substring = true).performClick()
        }
    }

    @Test fun settings() = shot("5-settings", ConnState(), Tab.SETTINGS)

    @Test fun settingsDns() = shot("5a-settings-dns", ConnState(), Tab.SETTINGS) {
        rule.onNodeWithText("DNS").performClick()
    }

    @Test fun settingsAntiFilter() = shot("5c-settings-filter", ConnState(), Tab.SETTINGS, Options(fragment = true, frag = cafe.kankipro.warp.core.Frag.TINY)) {
        rule.onNodeWithText("ضد فیلترینگ").performClick()
        rule.mainClock.advanceTimeBy(600)
        rule.onRoot().performTouchInput { swipeUp(startY = bottom * 0.9f, endY = top, durationMillis = 300) }
    }

    @Test fun gamerSettings() = shot("5b-gamer-settings", ConnState(), Tab.SETTINGS, Options(gamer = true)) {
        rule.onNodeWithText("تنظیمات گیمر").performClick()
        rule.mainClock.advanceTimeBy(600)
        rule.onRoot().performTouchInput { swipeUp(startY = bottom * 0.9f, endY = top, durationMillis = 300) }
    }

    @Test fun settingsAccount() = shot("5d-settings-account", ConnState(), Tab.SETTINGS) {
        rule.onNodeWithText("اکانت و پشتیبان").performClick()
    }

    @Test fun log() {
        Engine.clearLog()
        listOf("try 1/3: MASQUE · HTTP/2", "17:20:01 [+] loaded existing masque identity",
            "17:20:03 [+] using cloudflare edge 162.159.198.2:443", "verified via MASQUE · HTTP/2: 104.28.212.71 FRA warp=on")
            .forEach { Engine.note(it) }
        shot("6-log", ConnState(phase = Phase.RUNNING, proven = 4, transport = Transport.MASQUE_H2, gateway = "162.159.198.2:443", startedAt = 0), Tab.LOG)
    }
}
