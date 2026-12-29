package cafe.kankipro.warp.ui

import androidx.activity.ComponentActivity
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.junit4.createAndroidComposeRule
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.onNodeWithContentDescription
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performScrollTo
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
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
        rule.setContent { KankiTheme { ImportSheet(Category.WG, true, {}, { _, _ -> }, { _, _ -> }) } }
        rule.onNodeWithText("فایل " + ltr(".txt")).performScrollTo().assertIsDisplayed()
        rule.onNodeWithText("تست و ذخیره").performScrollTo().assertIsDisplayed()
        rule.onNodeWithText("افزودن و اتصال").performScrollTo().assertIsDisplayed()
        rule.onNodeWithText("چسباندن").assertIsDisplayed()
    }

    @Test fun txtExport() {
        val top = listOf(cafe.kankipro.warp.core.WgScan.Hit("162.159.192.7:2408", 70, 2, 0, "FRA", true, "AWG"))
        rule.setContent { KankiTheme { TxtExportSheet(Category.WG, cafe.kankipro.warp.core.NetKind.WIFI, top, emptyList(), {}) } }
        rule.onNodeWithText("خروجی لیست (" + ltr(".txt") + ")").assertIsDisplayed()
        rule.onNodeWithText("ذخیره و اشتراک").performScrollTo().assertIsDisplayed()
        rule.onNodeWithText("کپی").performScrollTo().assertIsDisplayed()
        rule.onNodeWithText("همه‌ی آی‌پی‌های سالم").assertIsDisplayed()
    }

    @Test fun zActivation() {
        rule.setContent { KankiTheme { ZDialog({}, {}) } }
        rule.onNodeWithText("کد فعال‌سازی").assertIsDisplayed()
        rule.onNodeWithText("چسباندن").assertIsDisplayed()
        rule.onNodeWithText("فعال‌سازی").assertIsDisplayed()
        rule.onNodeWithText("ورود با توکن").assertExists()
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
        rule.setContent { KankiTheme { ExportSheet(cafe.kankipro.warp.core.Options(), Category.WG, hits) {} } }
        rule.onNodeWithText("0/10").assertExists()
        // the sheet slides in, so a touch may land outside it in the test: the click action itself
        rule.onNodeWithText("10 تای اول").performSemanticsAction(androidx.compose.ui.semantics.SemanticsActions.OnClick)
        rule.waitForIdle()
        rule.onNodeWithText("10/10").assertExists()
        // the two quick choices: the format (AmneziaVPN / plain WireGuard) and the DNS inside the files
        rule.onNodeWithText("فرمت").assertExists()
        rule.onNodeWithText("AmneziaVPN").assertExists()
        rule.onNodeWithText(rtl("WireGuard ساده")).assertExists()
        rule.onNodeWithText(rtl("1.1.1.1 (استاندارد)")).assertExists()
        rule.onNodeWithText(rtl("DNS برنامه")).performSemanticsAction(androidx.compose.ui.semantics.SemanticsActions.OnClick)
        rule.waitForIdle()
        rule.onNodeWithText("1.1.1.1, 1.0.0.1", substring = true).assertExists()
    }

    private fun tapText(text: String) {
        // a row may be under the edge of the test's small screen: the click action itself
        rule.onNodeWithText(text).performSemanticsAction(androidx.compose.ui.semantics.SemanticsActions.OnClick)
        rule.waitForIdle()
    }

    private fun close() {
        rule.onNodeWithContentDescription("بستن").performSemanticsAction(androidx.compose.ui.semantics.SemanticsActions.OnClick)
        rule.waitForIdle()
    }

    private fun settings(change: (cafe.kankipro.warp.core.Options) -> Unit = {}) = rule.setContent {
        var o by androidx.compose.runtime.remember { mutableStateOf(cafe.kankipro.warp.core.Options()) }
        KankiTheme { SettingsScreen(o, { o = it; change(it) }, {}) }
    }

    /** 0.23.0: every page of the settings opens on its own and closes; nothing of it shows before. */
    @Test fun settingsPagesOpenOneAtATime() {
        settings()
        rule.onNodeWithText("نوع آی‌پی").assertDoesNotExist()
        tapText("DNS و شبکه")
        rule.onNodeWithText("نوع آی‌پی").assertExists()
        close()
        rule.onNodeWithText("نوع آی‌پی").assertDoesNotExist()
        tapText("اتصال و حافظه")
        rule.onNodeWithText("حالت ایران").assertExists()
        rule.onNodeWithText("نوع آی‌پی").assertDoesNotExist()
    }

    /** Every setting there was in 0.22.1 is still there, each under the page that names it. */
    @Test fun noSettingIsLost() {
        settings()
        val pages = mapOf(
            "اکانت و Z-Core" to listOf("اکانت WARP", "ساخت اکانت تازه", "جزئیات فنی", "Z-Core · Zero Trust", "کد فعال‌سازی", "فعال‌سازی", "گزینه‌های مدیر تیم"),
            "کشور دلخواه و Gool" to listOf("روش", "فقط دست‌دادن", "خاموش · اتصال معمولی", "افزودن کانفیگ"),
            "DNS و شبکه" to listOf("Cloudflare", "شکن حرفه‌ای", "مسیر DNS:", "خروج DNS از تونل", "نوع آی‌پی", "IPv4", "IPv6", "DoH", rtl("DNS دلخواه")),
            "مسیر سایت‌ها" to cafe.kankipro.warp.core.RouteSet.entries.map { it.title } + listOf("مستقیم (خودت بنویس)", "بسته (اصلاً باز نشود)"),
            "اتصال و حافظه" to listOf("حالت ایران", "پروتکل جایگزین", "MTU", "خودکار هوشمند", "مخزن", "بکاپ", "پاک کردن مخزن", "پاک کردن بکاپ"),
            "ضد فیلترینگ (پیشرفته)" to listOf("AWG Junk", "Fragment", "اندازه", "روش", "Noise", "SNI", "ECH", rtl("شروع " + ltr("UDP") + " (" + ltr("M-H3") + ")"), "QUIC v2",
                "TLS Fingerprint", "پوشش API", "فیلتر خروج (کشور / colo)", "پروکسی بالادستی", "بازگشت به پیش‌فرض"),
        )
        assertEquals(SettingsPage.entries.map { it.title }, pages.keys.toList())
        for ((page, settings) in pages) {
            tapText(page)
            for (t in settings) assertTrue("$t is not on $page", rule.onAllNodesWithText(t).fetchSemanticsNodes().isNotEmpty())
            close()
        }
    }

    /** The search finds a setting by its name, and what it opens can be used. */
    @Test fun settingsSearchOpensThePage() {
        var last = cafe.kankipro.warp.core.Options()
        settings { last = it }
        rule.onNode(androidx.compose.ui.test.hasSetTextAction()).performTextInput("ECH")
        rule.waitForIdle()
        rule.onNodeWithText("DNS و شبکه").assertDoesNotExist()
        tapText("ضد فیلترینگ (پیشرفته)")
        rule.onNode(androidx.compose.ui.test.isToggleable() and androidx.compose.ui.test.hasText("ECH")).performSemanticsAction(androidx.compose.ui.semantics.SemanticsActions.OnClick)
        rule.waitForIdle()
        assertTrue(last.ech)
    }

    /** «بازگشت به پیش‌فرض» asks first; only the yes does it. */
    @Test fun defaultsAreAskedFirst() {
        var last = cafe.kankipro.warp.core.Options(ech = true)
        rule.setContent { KankiTheme { SettingsScreen(last, { last = it }, {}) } }
        tapText("ضد فیلترینگ (پیشرفته)")
        tapText("بازگشت به پیش‌فرض")
        assertTrue(last.ech)
        tapText("برگردان")
        assertEquals(false, last.ech)
    }

    /** «مدیریت مخزن»: every key does its own thing, and «حذف» only after a yes. */
    @Test fun poolKeys() {
        val done = mutableListOf<String>()
        rule.setContent {
            KankiTheme {
                PoolSheet(Category.WG, 7, 41, enabled = true, hasBackup = true, hasChosen = true, rangesOn = 0, onClose = {}, onImport = { done += "in" }, onZip = { done += "zip" },
                    onConfig = { done += "conf" }, onRanges = { done += "ranges" }, onTxt = { done += "txt" }, onRestore = { done += "back" }, onClear = { done += "clear" })
            }
        }
        for (k in listOf("ورود", "ZIP", "کانفیگ", "رنج‌ها", "خروجی " + ltr(".txt"), "بازگردانی")) tapText(k)
        assertEquals(listOf("in", "zip", "conf", "ranges", "txt", "back"), done)
        tapText("حذف")
        assertEquals(6, done.size)
        rule.onNodeWithText("حذف لیست و مخزن؟").assertExists()
        rule.onAllNodesWithText("حذف")[1].performSemanticsAction(androidx.compose.ui.semantics.SemanticsActions.OnClick)
        rule.waitForIdle()
        assertEquals("clear", done.last())
    }
}
