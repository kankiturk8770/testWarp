package cafe.kankipro.warp.core

import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import java.io.File

/** «چرا وصل نشد» (0.23.4): no protocol gives its place to another one, and what fails says exactly why. */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [34])
class CauseTest {
    /** AWG on the phone of 0.23.3: up through the config, not taken by the own line at another site. */
    private val awg = """{"cause":"other_site","hop":"main","tried":2,"shook":2,"gateway":"188.114.97.3:4500","shake_ms":155,"config_ms":240,"config_udp":"yes",
        "config_site":"ARN","line_site":"FRA","moves":4,"sent":135,"with_id":"yes","back_ms":113,"line_ms":42}"""
    private fun err(code: String, why: String? = null) = Err(code, "the whole story", Why.of(why?.let(::JSONObject)))
    private fun plain(s: String) = s.replace(Regex("[\\u2066-\\u2069]"), "")

    @Test fun whatTheCoreMeasured() {
        val st = Kanki.status(JSONObject("""{"state":"failed","error":"handoff: x","code":"HANDOFF_FAILED","why":$awg}"""))
        val e = with(Kanki) { st.err(Err.CORE_ERROR) }!!
        val c = Cause.of(e, Options(transport = Transport.AMNEZIA, exitId = "x"), "SE")
        assertTrue(c.short, listOf("ARN", "FRA", "قبول نکرد").all { it in c.short })
        val story = plain(c.story)
        for (x in listOf("AWG از کانفیگ دست داد", "روی کانفیگ کار هم می‌کرد", "محتمل‌ترین دلیل", "FRA (${Colos.NAMES["FRA"]})", "ARN (${Colos.NAMES["ARN"]})")) assertTrue("$x: $story", x in story)
        assertEquals(listOf(
            Check(true, "کانفیگ سوئد باز شد: 240 ms"), Check(true, "UDP از داخل کانفیگ رد می‌شود"), Check(true, "دست‌دادن با 188.114.97.3:4500: 155 ms · 2 از 2 دروازه"),
            Check(true, "همین تونل روی کانفیگ: 113 ms"), Check(false, "روی خط خودت: 135 بسته رفت، 0 برگشت · 4 بار"),
            Check(null, "شناسه‌ی دستگاه (client_id) از خود دست‌دادن داخل همه‌ی بسته‌ها بود"), Check(true, "دست‌دادن جدای خط خودت با همان دروازه: 42 ms"),
            Check(null, "مرکز کلادفلر: کانفیگ ARN (${Colos.NAMES["ARN"]}) · خط خودت FRA (${Colos.NAMES["FRA"]})"),
        ), c.checks.map { it.copy(text = plain(it.text)) })
        assertTrue(c.tips.any { "شانس بیشتری" in it } && c.tips.any { "کانفیگ روشن می‌ماند" in it })
        // the log and the clipboard have all of it
        val lines = c.lines()
        assertTrue(lines.first().startsWith("علت: ") && lines.size == 2 + c.checks.size)
        assertTrue(c.text("AWG").let { t -> lines.all { it in t } && "HANDOFF_FAILED" in t && "handoff: x" in t })
        for (l in lines) assertEquals(l, if (l.startsWith("✓")) cafe.kankipro.warp.ui.LineKind.GOOD else if (l.startsWith("✗") || l.startsWith("علت")) cafe.kankipro.warp.ui.LineKind.BAD else cafe.kankipro.warp.ui.lineKind(l), cafe.kankipro.warp.ui.lineKind(l))
        // a config whose country is not known yet
        val nameless = Cause.of(err("HELPER_FAILED", """{"cause":"conf_refused","said":"dial: refused"}"""), Options(exitId = "x")).text("")
        assertTrue(nameless, "کانفیگ باز نشد: " in nameless && "کانفیگ کانفیگ" !in nameless)
        // nothing measured: nothing claimed
        assertNull(Kanki.status(JSONObject("""{"state":"failed"}""")).why)
        assertNull(Why.of(JSONObject("{}"))!!.configUdp)
        assertEquals(false, Why.of(JSONObject("""{"config_udp":"no"}"""))!!.configUdp)
    }

    /** Which Cloudflare site each address range leads to, once the core looked them up (core/sites.go). */
    @Test fun theSitesOfTheRanges() {
        fun told(more: String) = Cause.of(err("HANDOFF_FAILED", awg.dropLast(1) + more + "}"), Options(transport = Transport.WIREGUARD, exitId = "x"), "SE")
        val c = told(""","sites":[{"net":"188.114.97.0/24","config":"ARN","line":"FRA"},{"net":"8.47.69.0/24","config":"LHR","line":"MXP"},{"net":"8.6.112.0/24","line":"FRA"}]""")
        assertEquals("کانفیگ و خط خودت در هیچ مرکز کلادفلر به هم نمی‌رسند", c.short)
        assertTrue(c.story, plain(c.story).let { "3 بازه" in it && "کانفیگ به ARN, LHR می‌رسد و خط خودت به FRA, MXP" in it })
        assertEquals(Why.Site("8.6.112", "", "FRA"), c.sites.last())
        assertEquals("• مرکز هر بازه (کانفیگ / خط خودت): 188.114.97 ARN/FRA، 8.47.69 LHR/MXP، 8.6.112 -/FRA", plain(c.lines().last()))
        assertTrue(c.tips.any { "(FRA, MXP)" in plain(it) })
        // a team's gateways are one range
        assertTrue(told(""","sites":[{"net":"162.159.193.0/24","config":"ARN","line":"FRA"}]""").let { "ARN" in it.short && "یک بازه‌ی آی‌پی" in it.story })
        // they meet, and it is not taken there either
        val met = Cause.of(err("HANDOFF_FAILED", """{"cause":"same_site","moves":2,"with_id":"no","met":"FRA","config_site":"FRA","line_site":"FRA","line_ms":80}"""), Options(transport = Transport.WIREGUARD, exitId = "x"), "DE")
        assertTrue(met.story, "شناسه‌ی دستگاه" in met.story && met.checks.any { it.ok == true && "مرکز مشترک هر دو راه" in it.text } && met.checks.any { it.ok == false && "client_id" in it.text })
    }

    /** Every cause the core can name has words of its own here, for every protocol, and none of them is «take another protocol». */
    @Test fun everyCauseOfTheCoreIsTold() {
        val go = File("../core/why.go").readText().substringAfter("// The causes.").substringBefore("\n)")
        val causes = Regex("""cause\w+\s*= "(\w+)"""").findAll(go).map { it.groupValues[1] }.toList()
        assertTrue("$causes", causes.size > 25 && "other_site" in causes && "conf_reality" in causes)
        val general = Cause.of(err(Err.CORE_ERROR), Options())
        for (cause in causes) for (t in Transport.entries) for (exit in listOf("", "x")) {
            val c = Cause.of(err(Err.CORE_ERROR, """{"cause":"$cause","tried":3,"config_site":"ARN","line_site":"FRA","gateway":"1.2.3.4:5"}"""), Options(transport = t, exitId = exit), "SE", "http")
            assertTrue("$cause: no words", c.short != general.short && c.story != c.short && c.tips.isNotEmpty())
            val all = c.text("")
            for (other in Transport.entries) if (other != t) assertFalse("$cause of ${t.short} speaks of ${other.short}: $all", "\u2066${other.short}\u2069" in all)
            assertFalse("$cause: $all", " به‌جای " in all || "؟" in all)
            // Latin stands in isolates, so the words keep their order
            for (x in c.lines() + c.tips) assertFalse("$cause: bare Latin in «$x»", Regex("[A-Za-z]").containsMatchIn(x.replace(Regex("\u2066[^\u2069]*\u2069"), "")))
        }
    }

    /** The core's lines and the app's own have one clock. */
    @Test fun theCoresClock() {
        assertEquals("08:03:14 session: failed at 05:03:14", Kanki.localTime("05:03:14 session: failed at 05:03:14", 3 * 3600))
        assertEquals("01:30:05 x", Kanki.localTime("22:00:05 x", 12_600))
        assertEquals("21:00:00 x", Kanki.localTime("02:00:00 x", -5 * 3600))
        assertEquals("goroutine 1", Kanki.localTime("goroutine 1", 3600))
    }

    @Test fun aFailureWithoutMeasurementsSaysItsCode() {
        val o = Options(transport = Transport.WIREGUARD)
        for (code in listOf(Err.HANDSHAKE_TIMEOUT, Err.NO_GATEWAY, Err.PIN_NO_ANSWER, Err.GATEWAY_KEY_MISMATCH, Err.TUNNEL_NO_INTERNET, Err.NO_ACCOUNT, Err.Z_NOT_ACTIVE, Err.Z_MASQUE_NO_CERT,
            Err.VPN_DENIED, Err.CORE_NOT_LOADED, Err.CORE_ERROR, Err.CORE_PANIC, Err.EXIT_LOST, Err.HELPER_BAD_CONFIG, Err.HANDOFF_FAILED, Err.HANDOFF_TCP, Err.HELPER_NO_UDP, "DEVICE_UNKNOWN", "CERT_REJECTED", "EXIT_NOT_ALLOWED")) {
            val c = Cause.of(err(code), o)
            assertEquals(Err.hint(code), c.short)
            assertTrue(c.checks.isEmpty() && code in c.raw)
        }
        assertTrue("SOMETHING_NEW" in Cause.of(err("SOMETHING_NEW"), o).short)
        // a team's name stands in its accounts' file names: never on the screen, never in the clipboard
        assertFalse("acme" in Cause.of(Err(Err.NO_ACCOUNT, "the account file team-acme-masque.json could not be read"), o).text(""))
    }
}
