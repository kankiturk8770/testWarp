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
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.onRoot
import androidx.compose.ui.test.performSemanticsAction
import androidx.test.ext.junit.runners.AndroidJUnit4
import cafe.kankipro.warp.core.ConnState
import cafe.kankipro.warp.core.Engine
import cafe.kankipro.warp.core.Options
import cafe.kankipro.warp.core.Transport
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode
import java.io.File

/** The main screens on a small phone (320dp wide): nothing cut or pushed off the edge. */
@RunWith(AndroidJUnit4::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
@Config(sdk = [34], qualifiers = "w320dp-h640dp-xhdpi")
class NarrowShotsTest {
    @get:Rule val rule = createAndroidComposeRule<ComponentActivity>()
    private val out = File(System.getProperty("user.dir") ?: ".", "build/shots").apply { mkdirs() }

    private fun shot(name: String, tab: Tab, options: Options, state: ConnState = ConnState(), act: () -> Unit = {}) {
        Engine.update { state }
        rule.mainClock.autoAdvance = false
        rule.setContent {
            KankiTheme { Box(Modifier.fillMaxSize().background(K.night)) { App(options, {}, {}, {}, initialTab = tab) } }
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

    @Test fun home() = shot("9a-narrow-home", Tab.HOME, Options())
    @Test fun zCore() = shot("9b-narrow-z", Tab.HOME, Options(transport = Transport.AMNEZIA, z = true))
    @Test fun ipTest() = shot("9c-narrow-iptest", Tab.IPTEST, Options(transport = Transport.AMNEZIA))
    @Test fun settings() = shot("9d-narrow-settings", Tab.SETTINGS, Options())

    /** Connected on 320dp: the status row with the flag and the slim stats bar fit (0.20.1). */
    @Test fun connected() = shot(
        "9e-narrow-connected", Tab.HOME, Options(transport = Transport.MASQUE_H3, z = true),
        ConnState(phase = cafe.kankipro.warp.core.Phase.RUNNING, proven = 4, transport = Transport.MASQUE_H3, z = true,
            egress = cafe.kankipro.warp.core.Probe.Egress("104.28.212.71", "IST", "TR", "on", 74), gateway = "162.159.197.4:443", startedAt = 0),
    )

    /** The server sheet on 320dp at its one height: «تست پینگ», «تست آی‌پی» and × in the top bar. */
    @Test fun serverSheet() = shot("9f-narrow-sheet", Tab.HOME, Options(transport = Transport.AMNEZIA)) {
        // under the bottom bar on 320dp: its click action itself (a scroll would wait for frames that never come)
        rule.onNodeWithText("انتخاب کشور / سرورها").performSemanticsAction(androidx.compose.ui.semantics.SemanticsActions.OnClick)
    }

    /** «کشور دلخواه» on 320dp. */
    @Test fun exitCountry() = shot("9g-narrow-exit", Tab.SETTINGS, Options()) { SettingsFolds.reset(); rule.onNodeWithText("کشور دلخواه").performClick() }
}
