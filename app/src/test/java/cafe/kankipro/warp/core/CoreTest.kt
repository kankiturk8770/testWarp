package cafe.kankipro.warp.core

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class CoreTest {
    @Test fun traceIsRead() {
        val e = Probe.parseTrace("fl=1\nh=cloudflare.com\nip=104.28.1.2\nts=1\ncolo=FRA\nloc=DE\nwarp=on\n")!!
        assertEquals("104.28.1.2", e.ip)
        assertEquals("FRA", e.colo)
        assertEquals("DE", e.loc)
        assertEquals("on", e.warp)
        assertNull(Probe.parseTrace("<html>blocked</html>"))
    }

    @Test fun chainStartsWithChoiceThenRememberedThenRanking() {
        val o = Options(transport = Transport.MASQUE_H3, fragment = false)
        val c = Options.chain(o, Transport.WIREGUARD)
        assertEquals(listOf(Transport.MASQUE_H3, Transport.WIREGUARD, Transport.AMNEZIA), c.map { it.transport })
        assertEquals(false, c[0].fragment)
        assertTrue(c.drop(1).all { it.fragment })
        assertEquals(1, Options.chain(o.copy(autoFallback = false), null).size)
    }

    @Test fun optionsSurviveJson() {
        val o = Options(transport = Transport.GOOL, ip = IpFamily.BOTH, fragment = false)
        assertEquals(o, Options.fromJson(o.toJson()))
    }

    private val toml = """
        device_id = "d1"
        access_token = "t"
        ipv4 = "172.16.0.2"
        ipv6 = "2606:4700:110:8a36::1"
        wg_private_key = "yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk="
        wg_peer_public_key = "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo="
        client_id = "AQID"
    """.trimIndent()

    @Test fun theWarpAccountIsReadForTheExport() {
        val id = WarpWg.parse(toml)!!
        assertEquals("172.16.0.2", id.ipv4)
        val plain = ConfExport.render(id, "162.159.192.1:2408", ConfExport.Format.WIREGUARD, listOf("1.1.1.1"))
        assertTrue("Address = 172.16.0.2/32, 2606:4700:110:8a36::1/128" in plain)
        assertTrue("Endpoint = 162.159.192.1:2408" in plain && "Jc" !in plain && "H1" !in plain)
        val amnezia = ConfExport.render(id, "162.159.192.1:2408", ConfExport.Format.AMNEZIA, listOf("1.1.1.1"))
        // the engine needs all four headers once Jc is set; plain WireGuard's own values
        assertTrue("Jc = " in amnezia && (1..4).all { "H$it = $it" in amnezia })
        assertNull(WarpWg.parse("device_id = \"x\""))
    }

    @Test fun iranModeIsHttp2FirstWithFragmentsAndAFullScan() {
        val o = Options(transport = Transport.WIREGUARD, iran = true, fragment = false, autoFallback = false)
        assertEquals(listOf(Transport.MASQUE_H2, Transport.AMNEZIA, Transport.GOOL), Options.chain(o, Transport.WIREGUARD).map { it.transport })
        assertTrue(Options.chain(o, null).all { it.fragment })
        assertTrue(Options.fromJson(o.toJson()).iran)
    }

    @Test fun zeroTrustTakesTheTeamFromTheLinkOrTheToken() {
        assertEquals("myteam", ZeroTrust.normalize(" https://MyTeam.cloudflareaccess.com/ "))
        val b64 = { t: String -> java.util.Base64.getUrlEncoder().withoutPadding().encodeToString(t.toByteArray()) }
        val jwt = b64("{\"alg\":\"RS256\"}") + "." + b64("{\"iss\":\"https://acme.cloudflareaccess.com\",\"sub\":\"x\"}") + ".c2lnbmF0dXJlLXNpZ25hdHVyZQ"
        assertEquals("acme" to jwt, ZeroTrust.parse("com.cloudflare.warp://acme.cloudflareaccess.com/auth?token=$jwt"))
        assertEquals("acme" to jwt, ZeroTrust.parse("  $jwt  "))
        assertEquals("" to "", ZeroTrust.parse("hello"))
    }

    @Test fun countriesHavePersianNames() {
        assertEquals("ایتالیا", Colos.countryName("IT"))
        assertEquals("نامعلوم", Colos.countryName("ZZ"))
    }

    @Test fun theTeamsAssignedGatewayIsRead() {
        val toml = "wg_private_key = \"a\"\nwg_peer_public_key = \"b\"\nipv4 = \"100.96.0.2\"\n" +
            "client_id = \"AQID\"\nassigned_endpoint = \"162.159.193.10\"\n"
        assertEquals("162.159.193.10", WarpWg.parse(toml)!!.assigned)
    }

    @Test fun channelPasteIsReadPerScanKind() {
        val post = """
            🔥 WARP IPs today 🔥
            162.159.192.7:2408
            188.114.97.3:4500 ✅ 85ms
            ip: 162.159.198.2  port: 443
            999.1.1.1:2408  8.8.8.8:70000
            [2606:4700:d0::a29f:c001]:2408
            162.159.192.7:2408
        """.trimIndent()
        // 0.18.0: [IPv6]:port is read too (the list's own pool decides later whether it is used)
        assertEquals(listOf("162.159.192.7:2408", "188.114.97.3:4500", "[2606:4700:d0::a29f:c001]:2408"), IpTest.parseList(post, Proto.WG))
        assertEquals(listOf("162.159.192.7:2408", "188.114.97.3:4500"), IpTest.splitForCategory(Category.WG, IpTest.parseList(post, Proto.WG)).first)
        // HTTP/2 takes a bare address on 443
        assertTrue("162.159.198.2:443" in IpTest.parseList(post, Proto.H2))
    }

    @Test fun antiFilterSettingsSurviveSaving() {
        val o = Options(frag = Frag.LARGE, noize = Noize.OFF, junk = Junk.HEAVY, mtu = 1420, ech = true)
        assertEquals(o, Options.fromJson(o.toJson()))
    }

    @Test fun kankiSignaturesUseOnlyTheTagsOurEngineReads() {
        val tag = Regex("""<([a-z]+)(?:\s+([^>]*))?>""")
        for (spec in Kanki.SIGNATURES) {
            var rest = spec
            for (m in tag.findAll(spec)) {
                rest = rest.replace(m.value, "")
                val v = m.groupValues[2]
                when (m.groupValues[1]) {
                    "b" -> assertTrue(v.removePrefix("0x").let { it.isNotEmpty() && it.length % 2 == 0 })
                    "t" -> assertTrue(v.isEmpty())
                    "r" -> assertTrue(v.toIntOrNull()?.let { it > 0 } == true)
                    else -> throw AssertionError("tag <${m.groupValues[1]}> is not one amneziawg-go reads")
                }
            }
            assertTrue(rest.isBlank())
        }
    }

    @Test fun kankiDisguiseFollowsTheChoice() {
        val am = Kanki.awg(Options(transport = Transport.AMNEZIA))!!
        assertEquals(Junk.NORMAL.jc, am.getInt("jc"))
        assertEquals(Kanki.SIGNATURES.size, am.getJSONArray("i").length())
        assertNull(Kanki.awg(Options(transport = Transport.AMNEZIA, noize = Noize.OFF)))
        assertNull(Kanki.awg(Options(transport = Transport.WIREGUARD)))
        val wg = Kanki.awg(Options(transport = Transport.WIREGUARD, noize = Noize.GFW))!!
        assertEquals(Junk.HEAVY.jc, wg.getInt("jc"))
        assertTrue(!wg.has("i"))
    }

    /** 0.20.0: short technical tags, no «آشغال» / «بی‌پوشش». */
    @Test fun kankiDetailIsAShortTechnicalTag() {
        assertEquals("Gool", Kanki.persian("Gool · MASQUE HTTP/3 → WireGuard plain"))
        assertEquals("MiM", Kanki.persian("MASQUE in MASQUE · MASQUE HTTP/2 → MASQUE HTTP/3"))
        assertEquals("M-H2", Kanki.persian("MASQUE HTTP/2"))
        assertEquals("M-H3", Kanki.persian("MASQUE HTTP/3"))
        assertEquals("AWG · Full", Kanki.persian("Amnezia · full disguise"))
        assertEquals("AWG · Lite", Kanki.persian("Amnezia · junk only"))
        for (d in listOf("Amnezia · full disguise", "Amnezia · junk only", "WireGuard + junk", "WireGuard plain")) {
            val p = Kanki.persian(d)
            assertTrue(p, listOf("آشغال", "بی‌پوشش", "پوشش کامل", "I1–I4").none { it in p })
        }
    }

    @Test fun kankiAccountsPerTransport() {
        assertEquals(listOf(Kanki.WG), Kanki.files(Transport.AMNEZIA).map { it.second })
        assertEquals(listOf(Kanki.MASQUE, Kanki.WG), Kanki.files(Transport.GOOL).map { it.second })
        assertEquals(listOf(Kanki.MASQUE, Kanki.MASQUE2), Kanki.files(Transport.MIM).map { it.second })
    }

    @Test fun ourWireGuardAccountIsRead() {
        val w = WarpWg.parseJson("""{"kind":"wg","id":"d","token":"t","private_key":"cHJpdg==","peer_public":"cGVlcg==",
            "v4":"172.16.0.2","v6":"2606:4700::1","client_id":"AQID","endpoint_v4":"162.159.193.10"}""")!!
        assertEquals("172.16.0.2", w.ipv4)
        assertEquals("", w.assigned)
        assertNull(WarpWg.parseJson("""{"kind":"masque","id":"d","private_key":"x","peer_public":"y"}"""))
    }

    @Test
    fun exitListReadsCountriesAndCities() {
        assertEquals(listOf("DE", "FRA", "TR"), Kanki.exitList(" de, fra،TR  de x 1234"))
        assertTrue(Kanki.exitList("").isEmpty())
    }

    @Test
    fun newOptionsSurviveSaving() {
        val o = Options(fragMode = FragMode.BOTH, tlsPrint = TlsPrint.FIREFOX, doh = true, exitAllow = "DE", proxy = "socks5://h:1",
            apiShield = true, noize = Noize.LADDER)
        assertEquals(o, Options.fromJson(o.toJson()))
    }
}
