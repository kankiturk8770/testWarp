package cafe.kankipro.warp.core

import android.content.Context
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import org.json.JSONObject
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.annotation.Config
import javax.crypto.spec.SecretKeySpec

/** 0.21.0: «کشور دلخواه» (the user's own config of a country), NAT64 for Gool, STUN opener, SNI names. */
@RunWith(AndroidJUnit4::class)
@Config(sdk = [34])
class ExitCountryTest {
    private val ctx: Context get() = ApplicationProvider.getApplicationContext()
    private val realKey = SecretBox.key
    private val realCore = ExitConfigs.core

    @After fun back() { SecretBox.key = realKey; ExitConfigs.core = realCore }

    private fun store(kv: Kv = MapKv()) = ExitStore(kv, seal = { "ks1:" + it.reversed() }, open = { it.removePrefix("ks1:").reversed() })

    @Test fun configsAreKeptSealedUnderTheirCountry() {
        val kv = MapKv()
        val s = store(kv)
        val link = "vless://11111111-2222-3333-4444-555555555555@tr.example:443?type=ws&security=tls#TR"
        val a = s.add(link, "TR-1", "vless+ws+tls", "TR", false)!!
        val b = s.add("ss://c2VjcmV0@de.example:8388#x", "x", "ss", "DE", true)!!
        assertEquals(listOf("TR", "DE"), s.all().map { it.cc })
        assertEquals(link, s.text(a.id))
        // on disk no part of the config is readable
        val raw = kv.get("exit_configs")!!
        for (secret in listOf("tr.example", "11111111-2222", "c2VjcmV0", "de.example")) assertFalse(secret, secret in raw)
        // the same one again is not doubled; a country picked by hand now counts
        assertEquals(a.id, s.add(link, "TR-1", "vless", "NL", true)!!.id)
        assertEquals("NL", s.byId(a.id)!!.cc)
        assertEquals(2, s.all().size)
        s.remove(b.id)
        assertNull(s.byId(b.id))
        assertNull(s.text(b.id))
        assertNull(s.byId(""))
        // no key on this phone: nothing is written, never the text in the clear
        val none = MapKv()
        assertNull(ExitStore(none, seal = { null }, open = { null }).add(link, "", "vless", "", false))
        assertNull(none.get("exit_configs"))
    }

    @Test fun pastedTextIsCutIntoConfigs() {
        val a = "vless://u@h:1#a"
        val b = "trojan://p@h:2#b"
        assertEquals(listOf(a, b), ExitStore.split("کانال ما\n$a\n\n  $b\n$a\n"))
        assertEquals(listOf(a, b), ExitStore.split(java.util.Base64.getEncoder().encodeToString("$a\n$b\n".toByteArray())))
        val conf = "[Interface]\nPrivateKey = x\n[Peer]\nEndpoint = h:1"
        assertEquals(listOf(conf), ExitStore.split(conf))
        val json = "{\n \"outbounds\": []\n}"
        assertEquals(listOf(json), ExitStore.split(json))
        assertEquals(emptyList<String>(), ExitStore.split("  \n"))
        assertEquals(listOf("1.2.3.4:1080"), ExitStore.split("1.2.3.4:1080"))
    }

    @Test fun theCountryIsReadFromTheName() {
        assertEquals("TR", ExitStore.countryIn("🇹🇷 fast"))
        assertEquals("DE", ExitStore.countryIn("سرور آلمان ۲"))
        assertEquals("NL", ExitStore.countryIn("Amsterdam #4"))
        assertEquals("TR", ExitStore.countryIn("TR-1"))
        assertEquals("", ExitStore.countryIn("my server"))
        assertEquals("", ExitStore.countryIn(""))
        val l = ExitStore.labels(listOf(ExitConfig("1", "a", "ss", "TR"), ExitConfig("2", "b", "ss", "TR"), ExitConfig("3", "my", "ss")))
        assertEquals(mapOf("1" to "ترکیه", "2" to "ترکیه 2", "3" to "my"), l)
    }

    @Test fun addingChecksEachAndTestingFindsTheCountry() {
        val asked = ArrayList<JSONObject>()
        ExitConfigs.core = { raw ->
            val q = JSONObject(raw).also { asked += it }
            when {
                "bad" in q.getString("config") -> """{"ok":false,"code":"HELPER_BAD_CONFIG","error":"helper config: no server port","error_fa":"پورت ندارد"}"""
                !q.getBoolean("probe") -> """{"ok":true,"kind":"vless","name":"my server","gateway":false,"same":false}"""
                "dead" in q.getString("config") -> """{"ok":false,"code":"HELPER_FAILED","error":"helper vless: timeout"}"""
                else -> """{"ok":true,"kind":"vless","loc":"TR","colo":"IST","rtt_ms":88,"gateway":true,"line_colo":"FRA","line_loc":"DE","same":false,"udp":true}"""
            }
        }
        val s = store()
        val (made, note) = ExitConfigs.addAll(s, "vless://a@h:1\nvless://bad\nvless://dead@h:2", "")
        assertEquals(2, made.size)
        assertEquals("1 کانفیگ خوانده نشد", note)
        assertEquals("پورت ندارد", ExitConfigs.addAll(s, "vless://bad", "").second)
        val t = ExitConfigs.test(s, made[0].id, JSONObject().put("probe", true), 5)!!
        assertEquals(88, t.rttMs)
        assertEquals(true, t.udp)
        assertEquals("TR", s.byId(made[0].id)!!.cc)
        assertEquals(t, s.byId(made[0].id)!!.test)
        assertEquals(Err.HELPER_FAILED, ExitConfigs.test(s, made[1].id, JSONObject().put("probe", true), 6)!!.error)
        // a country picked by hand stays
        s.edit(made[0].id) { it.copy(cc = "DE", ccFixed = true) }
        ExitConfigs.test(s, made[0].id, JSONObject().put("probe", true), 7)
        assertEquals("DE", s.byId(made[0].id)!!.cc)
        // deleted while it was being tested
        s.remove(made[0].id)
        assertNull(ExitConfigs.test(s, made[0].id, JSONObject().put("probe", true), 8))
        // the core is not here: said, nothing saved
        ExitConfigs.core = { null }
        assertTrue(ExitConfigs.addAll(store(), "vless://a@h:1", "").first.isEmpty())
    }

    /** 0.23.3: every protocol takes a country by itself, never inside another one; the first tunnel's device only where one moves. */
    @Test fun everyProtocolCanTakeACountry() {
        for (t in Transport.entries) for (z in listOf(false, true)) {
            val x = Options(transport = t, exitId = "x-1", z = z)
            assertTrue(x.exitOn)
            assertEquals("$t", t in listOf(Transport.MASQUE_H3, Transport.GOOL, Transport.MIM), Kanki.exitAccount(x) == Kanki.MASQUE3)
            // all of it through the config: nothing moves, so there is no first tunnel, and nothing takes its place
            assertNull(Kanki.exitAccount(x.copy(exitMode = ExitMode.ALL)))
            assertNull(Kanki.exitAccount(x.copy(exitId = "")))
            assertEquals(listOf(t), Options.chain(x.copy(exitMode = ExitMode.ALL, iran = true), Transport.GOOL).map { it.transport })
        }
    }

    /** The config is for the first connection only: what cannot leave it gives its place to M-H3, on the same route. */
    @Test fun whatTakesThePlace() {
        fun chain(t: Transport, m: ExitMode, z: Boolean = false, stays: Boolean = false, team: Boolean = true) =
            Options.chain(Options(transport = t, exitId = "x-1", exitMode = m, z = z, iran = true), Transport.GOOL, stays = stays, teamMasque = team)
                .also { l -> assertTrue(l.all { it.exitOn && it.z == z }) }.map { it.transport }
        val h3 = Transport.MASQUE_H3
        for (t in listOf(Transport.AMNEZIA, Transport.WIREGUARD)) for (m in listOf(ExitMode.HANDSHAKE, ExitMode.AUTO)) {
            assertEquals(listOf(t, h3), chain(t, m))
            assertEquals(listOf(t, h3), chain(t, m, z = true))
            assertEquals(listOf(h3, t), chain(t, m, stays = true))
            assertEquals(listOf(t), chain(t, m, z = true, stays = true, team = false)) // never the personal account instead
        }
        assertEquals(listOf(h3), chain(Transport.MASQUE_H2, ExitMode.HANDSHAKE))
        assertEquals(listOf(Transport.MASQUE_H2), chain(Transport.MASQUE_H2, ExitMode.AUTO)) // there the config may stay on
        for (t in listOf(h3, Transport.GOOL, Transport.MIM)) for (m in ExitMode.entries) assertEquals(listOf(t), chain(t, m))
        // without a country nothing of this
        assertEquals(Options.IRAN, Options.chain(Options(iran = true), null, stays = true).map { it.transport })
    }

    @Test fun whatIsLearntAboutAConfig() {
        var now = 1_000_000_000L
        val m = ExitMemory(MapKv()) { now }
        val c = ExitConfig("x-1", "", "vless", "DE")
        val n = NetKind.WIFI
        fun stays(mode: ExitMode, x: ExitConfig = c, on: NetKind = n) = m.stays(x, on, mode)
        assertFalse(stays(ExitMode.HANDSHAKE))
        m.put("x-1", n, Err.HANDSHAKE_TIMEOUT) // says nothing
        assertFalse(stays(ExitMode.HANDSHAKE))
        m.put("x-1", n, Err.HANDOFF_FAILED)
        assertTrue(stays(ExitMode.HANDSHAKE))
        assertFalse(stays(ExitMode.AUTO)) // there WireGuard may stay on the config
        assertFalse(stays(ExitMode.HANDSHAKE, on = NetKind.MOBILE))
        assertFalse(stays(ExitMode.HANDSHAKE, c.copy(id = "x-2")))
        now += ExitMemory.KEEP_MS
        assertFalse(stays(ExitMode.HANDSHAKE))
        m.put("x-1", n, Err.HELPER_NO_UDP)
        assertTrue(stays(ExitMode.AUTO))
        // a test since then found UDP; one that did not find it is enough by itself
        assertFalse(stays(ExitMode.AUTO, c.copy(test = ExitTest(now + 1, udp = true))))
        assertTrue(stays(ExitMode.AUTO, c.copy(test = ExitTest(now - 1, udp = true))))
        m.forget("x-1", n)
        assertFalse(stays(ExitMode.AUTO))
        assertTrue(stays(ExitMode.AUTO, c.copy(test = ExitTest(5, udp = false))))
        assertFalse(stays(ExitMode.AUTO, c.copy(test = ExitTest(5, Err.HELPER_FAILED, udp = false))))
    }

    @Test fun settingsOfACountry() {
        val o = Options(transport = Transport.MASQUE_H3, exitId = "x-1")
        assertTrue(Options.chain(o.copy(iran = true, fragment = false), null).single().fragment)
        assertTrue(Options.chain(o.copy(z = true), null).single().zRoute)
        val back = Options.fromJson(o.copy(exitMode = ExitMode.AUTO, nat64 = Nat64.FI, opener = Opener.STUN, sni = Sni.CDNJS).toJson())
        assertEquals(ExitMode.AUTO, back.exitMode)
        assertEquals("x-1", back.exitId)
        assertEquals(Nat64.FI, back.nat64)
        assertEquals(Opener.STUN, back.opener)
        assertEquals(Sni.CDNJS, back.sni)
        // settings of 0.20.1: everything new is off
        val old = Options.fromJson("""{"transport":"MASQUE_H3","sni":"CLOUDFLARE","v":19}""")
        assertFalse(old.exitOn)
        assertEquals(Nat64.OFF, old.nat64)
        assertEquals(Opener.AUTO, old.opener)
        assertNull(old.sni.value)
    }

    @Test fun theCoresConfig() {
        SecretBox.key = { SecretKeySpec(ByteArray(32) { 7 }, "AES") }
        val link = "vless://secret-id@tr.example:443#t"
        val id = ExitConfigs.store(ctx).add(link, "t", "vless", "TR", false)!!.id
        val peers = listOf("162.159.198.1:443")
        val o = Options(transport = Transport.MASQUE_H3, exitAllow = "DE").copy(exitId = id)
        val j = Kanki.config(ctx, o, -1, peers)
        assertEquals(link, j.getJSONObject("helper").getString("config"))
        assertEquals("handshake", j.getJSONObject("helper").getString("mode"))
        assertFalse(j.getBoolean("h2"))
        assertFalse(j.has("exit")) // the config's place is the exit
        assertEquals("auto", j.getString("opener"))
        // nothing of the config reaches the log
        val logged = Kanki.forLog(j.put("proxy", "socks5://u:pass@h:1")).toString()
        for (secret in listOf("secret-id", "tr.example", "pass")) assertFalse(secret, secret in logged)
        assertTrue("handshake" in logged)
        // nor the name of the user's Zero Trust team
        assertEquals("""kanki {"masque_account":"team-***-masque.json","wg_account":"team-***.json"}""",
            Engine.hideTeam("""kanki {"masque_account":"team-some-place-masque.json","wg_account":"team-some-place.json"}"""))
        assertEquals("team-***.json masque.json", Engine.hideTeam("team-masque-place.json masque.json"))
        // all the way inside the config is HTTP/2, and so are its lists
        val all = o.copy(exitMode = ExitMode.ALL)
        assertTrue(Kanki.config(ctx, all, -1, peers).getBoolean("h2"))
        assertEquals(Category.H2, Category.of(all))
        assertEquals(Category.H3, Category.of(o.copy(iran = true)))
        // Amnezia, by itself
        val awg = Kanki.config(ctx, o.copy(transport = Transport.AMNEZIA), -1, peers)
        assertEquals("wg", awg.getString("transport"))
        assertEquals(4, awg.getJSONObject("awg").getJSONArray("i").length()) // the disguise stays
        assertEquals(setOf("config", "mode"), awg.getJSONObject("helper").keys().asSequence().toSet())
        val h2 = Kanki.config(ctx, o.copy(transport = Transport.MASQUE_H2), -1, peers)
        assertTrue(h2.getBoolean("h2"))
        assertEquals("handshake", h2.getJSONObject("helper").getString("mode"))
        assertFalse(h2.has("remember"))
        assertFalse(Kanki.config(ctx, o, -1, peers, picked = true).getBoolean("remember"))
        assertFalse(Kanki.config(ctx, o.copy(z = true), -1, peers, account = "team-x-masque.json").has("remember"))
        assertFalse(Kanki.config(ctx, o.copy(z = true, exitId = ""), -1, peers, account = "team-x-masque.json").getBoolean("remember"))
        // none picked: as before
        val none = Kanki.config(ctx, o.copy(exitId = ""), -1, peers)
        assertFalse(none.has("helper"))
        assertTrue(none.has("exit"))
        // NAT64 only for Gool, and not beside a country's config; WireGuard has no opener
        val gool = Options(transport = Transport.GOOL, nat64 = Nat64.NL)
        assertEquals("nl", Kanki.config(ctx, gool, -1, peers).getString("nat64"))
        assertFalse(Kanki.config(ctx, gool.copy(exitId = id), -1, peers).has("nat64"))
        assertFalse(Kanki.config(ctx, gool.copy(transport = Transport.MASQUE_H3), -1, peers).has("nat64"))
        assertFalse(Kanki.config(ctx, gool.copy(transport = Transport.WIREGUARD), -1, peers).has("opener"))
    }

    @Test fun gatewaysOfAHandshakeThroughAConfig() {
        val top = (1..8).map { WgScan.Hit("162.159.198.${it + 20}:443", 50 + it, 0, 0) }
        val p = Kanki.exitPeers(Category.H3, null, "162.159.198.9:443", top, "162.159.198.2")
        assertEquals("162.159.198.9:443", p.first())
        assertEquals(6, p.size)
        assertTrue(p.contains("162.159.198.2:443"))
        assertTrue(p.all { Category.H3.allows(it) })
        assertTrue(Kanki.exitPeers(Category.Z_H3, null, null, emptyList(), null).all { it.startsWith("162.159.197.") && it.endsWith(":443") })
        // WireGuard's own port, not MASQUE's
        assertTrue(Kanki.exitPeers(Category.WG, null, null, emptyList(), "162.159.192.5").let { l -> l.isNotEmpty() && l.first() == "162.159.192.5:2408" && l.all { it.endsWith(":2408") } })
        // a server picked by hand leads, wherever it is
        assertEquals("1.2.3.4:443", Kanki.exitPeers(Category.H3, "1.2.3.4:443", null, top, null).first())
    }

    @Test fun whatTheScreenSays() {
        val st = Kanki.status(JSONObject("""{"state":"connecting","stage":"moving","path":"","nat64":"NL"}"""))
        assertEquals("moving", st.stage)
        assertEquals("NL", st.nat64)
        assertEquals("انتقال به خط خودت…", ExitLine("TR", stage = st.stage).doing)
        assertTrue("ترکیه" in ExitLine("TR", stage = "helper").doing)
        fun ready(path: String, on: Boolean) = Kanki.status(JSONObject("""{"state":"ready","path":"$path","way":"move","helper_on":$on,"socks":"127.0.0.1:41000","bad_account":"masque.json"}"""))
        assertEquals(listOf("move", "127.0.0.1:41000", "masque.json"), ready("direct", true).let { listOf(it.way, it.socks, it.badAccount) })
        val line = ExitLine("TR", stage = "moving").after(ready("direct", true))
        assertEquals("خروج از ترکیه روی خط خودت · کانفیگ هنوز وصل", line.how("AWG · Full"))
        val off = line.after(ready("direct", false))
        assertEquals("خروج از ترکیه روی خط خودت · کانفیگ خاموش", off.how("AWG · Full"))
        // on for a moment, for WireGuard's new key: the screen does not blink
        assertEquals(off, off.after(ready("direct", true)))
        assertEquals("کل مسیر از کانفیگ ترکیه", off.after(ready("helper", true)).how("WG"))
        // up again: what counts is seen anew
        assertTrue(off.after(st).after(ready("direct", true)).configOn)
        assertTrue(line.after(ready("both", true)).how("M-H3").let { "بخشی" in it && "خاموش" !in it && "کل مسیر" !in it })
        assertEquals("", ExitLine("TR").how("M-H3"))
        // another protocol in the place of the one chosen is said so, wherever it goes
        for (p in listOf("direct", "both", "helper")) assertTrue(p, ExitLine("TR", path = p, instead = "AWG").how("M-H3").startsWith("\u2066M-H3\u2069 به‌جای \u2066AWG\u2069 · "))
        // what the sheet says about the protocol chosen
        fun note(t: Transport, m: ExitMode = ExitMode.HANDSHAKE) = cafe.kankipro.warp.ui.exitNote(Options(transport = t, exitMode = m))
        assertTrue(note(Transport.AMNEZIA)!!.let { "UDP" in it && "M-H3" in it })
        assertFalse("M-H3" in note(Transport.WIREGUARD, ExitMode.ALL)!!)
        assertTrue("جدا نمی‌شود" in note(Transport.MASQUE_H2)!!)
        assertTrue("روشن می‌ماند" in note(Transport.MASQUE_H2, ExitMode.AUTO)!!)
        for (t in listOf(Transport.MASQUE_H3, Transport.GOOL, Transport.MIM)) assertNull(note(t))
        val dry = ExitConfig("x", "", "vless", test = ExitTest(1, colo = "FRA", lineColo = "IST", gateway = true, udp = false))
        assertTrue("UDP" in cafe.kankipro.warp.ui.exitAdvice(dry)!!)
        assertFalse("UDP" in cafe.kankipro.warp.ui.exitAdvice(dry.copy(test = dry.test!!.copy(udp = null)))!!)
        for (c in listOf(Err.HANDOFF_TCP, Err.HELPER_NO_UDP)) assertTrue("M-H3" in Err.hint(c)!!)
    }

    @Test fun aFirstConnectDoesNotWaitForEveryGateway() {
        val req = Kanki.batchRequest("/a", "h3", "masque.json", listOf("162.159.198.1:443"), Kanki.Pace(2000, enough = Kanki.FIRST_ENOUGH))
        assertEquals(3, req.getInt("enough"))
        assertFalse(Kanki.batchRequest("/a", "h3", "masque.json", listOf("162.159.198.1:443"), Kanki.Pace(2000)).has("enough"))
    }
}
