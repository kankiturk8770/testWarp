package cafe.kankipro.warp.ui

import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.compositeOver
import androidx.compose.ui.graphics.luminance
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/** The rules of the look (0.23.0) that need no screen. */
class UiRulesTest {
    private fun contrast(ink: Color, ground: Color): Float {
        val a = ink.compositeOver(ground).luminance() + 0.05f
        val b = ground.luminance() + 0.05f
        return maxOf(a, b) / minOf(a, b)
    }

    /** Small text is read on every layer (WCAG AA: 4.5), and what is off stays readable (3). */
    @Test fun textIsReadableOnEveryLayer() {
        val grounds = mapOf("canvas" to K.canvas, "surface" to K.surface, "elevated" to K.elevated, "pill" to K.pill, "inset" to K.inset, "row" to K.row.compositeOver(K.elevated))
        val inks = mapOf("text" to K.text, "dim" to K.dim, "link" to K.link, "okText" to K.okText, "warn" to K.warn, "badText" to K.badText, "zText" to K.zText, "cyan" to K.cyan)
        for ((g, ground) in grounds) {
            for ((i, ink) in inks) assertTrue("$i on $g: ${contrast(ink, ground)}", contrast(ink, ground) >= 4.5f)
            assertTrue("off on $g: ${contrast(K.dim.copy(alpha = OFF), ground)}", contrast(K.dim.copy(alpha = OFF), ground) >= 2.9f)
        }
        // a coloured word on its own tint (badges, chosen chips)
        for ((i, ink) in inks) assertTrue(i, contrast(ink, ink.copy(alpha = 0.20f).compositeOver(K.surface)) >= 4.5f)
        assertTrue(contrast(K.stamp, K.terminal) >= 4.5f)
        // the dark word on the blue-to-cyan button, at its darker end
        assertTrue("${contrast(K.canvas, K.accent)}", contrast(K.canvas, K.accent) >= 4.5f)
    }

    @Test fun pingColours() {
        assertEquals(K.okText, pingColor(94))
        assertEquals(K.warn, pingColor(95))
        assertEquals(K.warn, pingColor(150))
        assertEquals(K.badText, pingColor(151))
        assertEquals(K.dim, pingColor(null))
    }

    @Test fun searchFindsPagesAndTheSettingsInThem() {
        assertEquals(emptyList<String>(), searchPage(SettingsPage.DNS, ""))
        assertEquals(emptyList<String>(), searchPage(SettingsPage.DNS, "dns"))
        assertEquals(listOf("MTU"), searchPage(SettingsPage.CONNECT, "mtu"))
        assertNull(searchPage(SettingsPage.DNS, "mtu"))
        // an Arabic keyboard's ي and ك, a half space, and a space are all the same word
        assertEquals(listOf("سایت‌ها و بانک‌های ایران"), searchPage(SettingsPage.ROUTES, "بانكهاي ايران"))
        assertEquals(listOf("پروکسی بالادستی"), searchPage(SettingsPage.ANTI, "پروکسی"))
        assertTrue(SettingsPage.entries.all { searchPage(it, "zzz") == null })
    }

    @Test fun logLinesByWhatTheySay() {
        assertEquals(LineKind.GOOD, lineKind("17:20:01 [+] loaded existing masque identity"))
        assertEquals(LineKind.GOOD, lineKind("verified via M-H3: FRA warp=on"))
        assertEquals(LineKind.BAD, lineKind("ERR HANDOFF_FAILED: moved but silent"))
        assertEquals(LineKind.WARN, lineKind("the gateway is silent after the phone slept; again"))
        assertEquals(LineKind.STEP, lineKind("try 1/3: M-H3"))
        // the names inside a config are not a story: "error" or "again" in it colours nothing
        assertEquals(LineKind.PLAIN, lineKind("kanki {\"transport\":\"h3\",\"error\":false}"))
        assertEquals(LineKind.BAD, lineKind("kanki core NOT loaded: dlopen"))
    }

    @Test fun logFilterAndSearch() {
        val good = "17:20:01 [+] connected"
        val bad = "17:20:05 ERR HANDSHAKE_TIMEOUT"
        val other = "17:20:09 log saved: Download/KankiWarp/x.txt"
        assertTrue(listOf(good, bad, other).all { logShows(it, LogFilter.ALL, "") })
        assertEquals(listOf(bad), listOf(good, bad, other).filter { logShows(it, LogFilter.TROUBLE, "") })
        assertEquals(listOf(good), listOf(good, other).filter { logShows(it, LogFilter.CONNECT, "") })
        assertEquals(listOf(bad), listOf(good, bad, other).filter { logShows(it, LogFilter.ALL, " handshake ") })
    }

    /** What is shown of a line is all of it: no colour rule drops a character (a config may gain spaces). */
    @Test fun highlightKeepsTheWholeLine() {
        for (l in listOf("17:20:03 [+] using 162.159.198.2:443 now", "ERR X", "· 17:20:03 plain"))
            assertEquals(l, highlight(l).text)
        val json = highlight("17:20:03 kanki {\"peers\":[\"162.159.198.2:443\",\"[2606:4700::1]:443\"],\"mtu\":1280,\"ech\":false} end").text
        for (w in listOf("17:20:03 kanki {", "peers", "162.159.198.2:443", "[2606:4700::1]:443", "mtu: 1280", "ech: false", "} end")) assertTrue("$w in $json", w in json)
    }
}
