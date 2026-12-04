package cafe.kankipro.warp.ui

import androidx.activity.ComponentActivity
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.junit4.createAndroidComposeRule
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performScrollTo
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performTextInput
import androidx.compose.ui.test.performSemanticsAction
import cafe.kankipro.warp.core.Category
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.annotation.Config

/**
 * The dialogs open and settle (no endless recomposition). No pictures: with Robolectric's native
 * graphics a dialog never goes idle in the test, though it does on a phone.
 */
@RunWith(AndroidJUnit4::class)
@Config(sdk = [34])
class DialogProbeTest {
    @get:Rule val rule = createAndroidComposeRule<ComponentActivity>()

    @Test fun import() {
        rule.setContent { KankiTheme { ImportSheet(Category.NORMAL_WG, true, {}, { _, _ -> }, { _, _ -> }) } }
        rule.onNodeWithText("انتخاب فایل (.txt) از گوشی").performScrollTo().assertIsDisplayed()
        rule.onNodeWithText("تست واقعی و ذخیره در لیست").performScrollTo().assertIsDisplayed()
        rule.onNodeWithText("افزودن فوری و اتصال").performScrollTo().assertIsDisplayed()
        rule.onNodeWithText("چسباندن از کلیپ‌بورد").assertIsDisplayed()
    }

    @Test fun txtExport() {
        val top = listOf(cafe.kankipro.warp.core.WgScan.Hit("162.159.192.7:2408", 70, 2, 0, "FRA", true, "AWG"))
        rule.setContent { KankiTheme { TxtExportSheet(Category.NORMAL_WG, cafe.kankipro.warp.core.NetKind.WIFI, top, emptyList(), {}) } }
        rule.onNodeWithText("خروجی لیست (.txt)").assertIsDisplayed()
        rule.onNodeWithText("ذخیره فایل .txt و اشتراک‌گذاری").performScrollTo().assertIsDisplayed()
        rule.onNodeWithText("کپی متن در کلیپ‌بورد").performScrollTo().assertIsDisplayed()
        rule.onNodeWithText("همه‌ی آی‌پی‌های سالم").assertIsDisplayed()
    }

    @Test fun zActivation() {
        rule.setContent { KankiTheme { ZDialog({}, {}) } }
        rule.onNodeWithText("کد فعال‌سازی").assertIsDisplayed()
        rule.onNodeWithText("چسباندن").assertIsDisplayed()
        rule.onNodeWithText("فعال‌سازی").assertIsDisplayed()
        rule.onNodeWithText("ورود دستی با توکن مرورگر").assertIsDisplayed()
    }

    /** 0.18.1: the gamer's popup, the code pasted and «فعال‌سازی» pressed, the core failing: the popup stays, with the code. */
    @Test fun zActivationFailingKeepsThePopupWithItsCode() {
        val before = cafe.kankipro.warp.core.ZeroTrust.registrar
        cafe.kankipro.warp.core.ZeroTrust.registrar = cafe.kankipro.warp.core.ZeroTrust.Registrar { _, _, _, _, _, _, _ ->
            throw IllegalStateException("the core went away")
        }
        try {
            var closed = 0
            var active = 0
            rule.setContent { KankiTheme { ZDialog(onClose = { closed++ }, onActive = { active++ }) } }
            val code = cafe.kankipro.warp.core.ZeroTrust.encodeInvite("acme", "4f3c2b1a0d9e8f7a.access", "9a8b7c6d5e4f3a2b1c0d9e8f7a6b5c4d3e")
            rule.onNode(androidx.compose.ui.test.hasSetTextAction()).performTextInput(code)
            rule.onNodeWithText("فعال‌سازی").performSemanticsAction(androidx.compose.ui.semantics.SemanticsActions.OnClick)
            rule.waitUntil(10_000) { cafe.kankipro.warp.core.ZeroTrust.state.value.error.isNotEmpty() }
            rule.waitForIdle()
            rule.onNodeWithText("ERR: APP_ERROR").assertExists()
            rule.onNodeWithText("فعال‌سازی").assertExists()
            assertEquals(0, closed)
            assertEquals(0, active)
        } finally {
            cafe.kankipro.warp.core.ZeroTrust.registrar = before
        }
    }

    @Test fun export() {
        val hits = (1..12).map { cafe.kankipro.warp.core.WgScan.Hit("162.159.192.$it:2408", 80 + it, 3, 0, "FRA", true, "AWG") }
        rule.setContent { KankiTheme { ExportSheet(cafe.kankipro.warp.core.Options(), Category.NORMAL_WG, hits) {} } }
        rule.onNodeWithText("۰/۱۰").assertExists()
        // the sheet slides in, so a touch may land outside it in the test: the click action itself
        rule.onNodeWithText("انتخاب ۱۰ تای اول").performSemanticsAction(androidx.compose.ui.semantics.SemanticsActions.OnClick)
        rule.waitForIdle()
        rule.onNodeWithText("۱۰/۱۰").assertExists()
        // the two quick choices: the format (AmneziaVPN / plain WireGuard) and the DNS inside the files
        rule.onNodeWithText("فرمت خروجی").assertExists()
        rule.onNodeWithText("AmneziaVPN").assertExists()
        rule.onNodeWithText("WireGuard ساده").assertExists()
        rule.onNodeWithText("1.1.1.1 (استاندارد)").assertExists()
        rule.onNodeWithText("DNS فعلی برنامه").performSemanticsAction(androidx.compose.ui.semantics.SemanticsActions.OnClick)
        rule.waitForIdle()
        rule.onNodeWithText("1.1.1.1, 1.0.0.1", substring = true).assertExists()
    }

    /** The settings cards start closed, and one opened stays open across tabs (the state lives with the app). */
    @Test fun settingsCardsKeepTheirState() {
        SettingsFolds.reset()
        assertEquals(0, SettingsFolds.open)
        var tab by mutableStateOf(Tab.SETTINGS)
        rule.setContent {
            KankiTheme {
                androidx.compose.runtime.key(tab) {
                    if (tab == Tab.SETTINGS) SettingsScreen(cafe.kankipro.warp.core.Options(), {}, {}) else androidx.compose.material3.Text("log")
                }
            }
        }
        rule.onNodeWithText("نوع آی‌پی").assertDoesNotExist()
        rule.onNodeWithText("DNS").performClick()
        rule.waitForIdle()
        rule.onNodeWithText("نوع آی‌پی").assertExists()
        tab = Tab.LOG
        rule.waitForIdle()
        tab = Tab.SETTINGS
        rule.waitForIdle()
        rule.onNodeWithText("نوع آی‌پی").assertExists()
        assertTrue(SettingsFolds.isOpen(SettingsFolds.CARD_DNS))
        SettingsFolds.reset()
    }
}
