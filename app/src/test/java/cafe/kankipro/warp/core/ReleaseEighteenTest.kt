package cafe.kankipro.warp.core

import android.content.Context
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.annotation.Config
import java.io.ByteArrayInputStream
import java.io.File
import java.time.LocalDateTime
import java.util.zip.ZipInputStream

/**
 * 0.18.0: the KZ1 code and the team's two devices, strict pools, scoped errors, the gamer's own scan
 * when its list is empty, the scan counters, DNS without leaks, the WireGuard ZIP and the channel parser.
 */
@RunWith(AndroidJUnit4::class)
@Config(sdk = [34])
class ReleaseEighteenTest {
    private val ctx: Context get() = ApplicationProvider.getApplicationContext()

    // ------------------------------------------------ KZ1

    private val id = "4f3c2b1a0d9e8f7a.access"
    private val secret = "9a8b7c6d5e4f3a2b1c0d9e8f7a6b5c4d3e2f1a0b9c8d7e6f5a4b3c2d1e0f9a8b"

    @Test fun kz1RoundTrips() {
        val code = ZeroTrust.encodeInvite("My-Team", id, secret)
        assertTrue(code.startsWith("KZ1-"))
        assertFalse("base64url, no padding", code.contains('=') || code.contains('+') || code.contains('/'))
        assertEquals(ZeroTrust.Invite("my-team", id, secret), ZeroTrust.decodeInvite(code))
        // pasted from a chat: spaces, a line break, lower-case prefix, padding put back
        val messy = "  kz1-" + code.removePrefix("KZ1-").chunked(11).joinToString("\n ") + "==  "
        assertEquals(ZeroTrust.Invite("my-team", id, secret), ZeroTrust.decodeInvite(messy))
    }

    @Test fun kz1TakesThePlainTextToo() {
        assertEquals(ZeroTrust.Invite("acme", id, secret), ZeroTrust.decodeInvite("acme|$id|$secret"))
        assertEquals(ZeroTrust.Invite("acme", id, secret), ZeroTrust.decodeInvite("https://acme.cloudflareaccess.com | $id | $secret"))
    }

    @Test fun kz1RefusesWhatIsNotACode() {
        assertNull(ZeroTrust.decodeInvite(""))
        assertNull(ZeroTrust.decodeInvite("KZ1-"))
        assertNull(ZeroTrust.decodeInvite("KZ1-***"))
        assertNull(ZeroTrust.decodeInvite("acme|$id"))                       // two parts
        assertNull(ZeroTrust.decodeInvite("acme|$id|$secret|x"))              // four parts
        assertNull(ZeroTrust.decodeInvite("-acme|$id|$secret"))               // bad team name
        assertNull(ZeroTrust.decodeInvite("acme|short|$secret"))              // client id too short
        assertNull(ZeroTrust.decodeInvite("acme|$id|tooshort"))               // secret too short
        assertNull(ZeroTrust.decodeInvite("KZ1-" + java.util.Base64.getUrlEncoder().withoutPadding().encodeToString("acme|$id".toByteArray())))
        try {
            ZeroTrust.encodeInvite("acme", "x", secret)
            fail("a bad client id must not make a code")
        } catch (_: IllegalArgumentException) {}
    }

    @Test fun teamFilesAreNamedPerDevice() {
        assertEquals("team-acme.json", ZeroTrust.wgName("acme"))
        assertEquals("team-acme-masque.json", ZeroTrust.masqueName("acme"))
    }

    @Test fun theCoresTeamReplyIsReadPerDevice() {
        val both = Kanki.teamReply("""{"ok":true,"team":"acme",
            "wg":{"ok":true,"v4":"100.96.0.2","v6":"2606:4700:110::2","endpoint":"162.159.193.10:2408"},
            "masque":{"ok":true,"v4":"100.96.0.3","endpoint":"162.159.197.3:443"}}""")
        assertTrue(both.ok)
        assertEquals("162.159.193.10:2408", both.wg?.endpoint)
        assertEquals("162.159.197.3:443", both.masque?.endpoint)
        assertTrue(Category.GAME_Z_WG.allows(both.wg!!.endpoint))
        assertTrue(Category.GAME_Z_H3.allows(both.masque!!.endpoint))

        val wgOnly = Kanki.teamReply("""{"ok":true,"wg":{"ok":true,"v4":"100.96.0.2","endpoint":"162.159.193.10:2408"},
            "masque":{"ok":false,"code":"CERT_REJECTED","error":"tls: unknown certificate"}}""")
        assertTrue(wgOnly.ok)
        assertFalse(wgOnly.masque!!.ok)
        assertEquals("CERT_REJECTED", wgOnly.masque!!.code)

        val refused = Kanki.teamReply("""{"ok":false,"code":"TEAM_AUTH_REJECTED","error":"zero trust TEAM_AUTH_REJECTED (http 302): service token not accepted"}""")
        assertFalse(refused.ok)
        assertEquals("TEAM_AUTH_REJECTED", refused.code)
        assertNull(refused.wg)

        assertEquals(Err.CORE_ERROR, Kanki.teamReply("not json").code)
        assertEquals(Err.CORE_ERROR, Kanki.teamReply(null).code)
    }

    // ------------------------------------------------ pools

    @Test fun everyListTakesOnlyItsOwnPool() {
        val samples = mapOf(
            "162.159.192.5:2408" to setOf(Category.NORMAL_WG, Category.GAME_NORMAL_WG),
            "162.159.195.40:4500" to setOf(Category.NORMAL_WG, Category.GAME_NORMAL_WG),
            "188.114.97.3:854" to setOf(Category.NORMAL_WG, Category.GAME_NORMAL_WG),
            "188.114.99.200:8854" to setOf(Category.NORMAL_WG, Category.GAME_NORMAL_WG),
            "162.159.198.1:443" to setOf(Category.NORMAL_H3, Category.GAME_NORMAL_H3, Category.NORMAL_H2),
            "162.159.198.12:8095" to setOf(Category.NORMAL_H3, Category.GAME_NORMAL_H3),
            "162.159.193.10:2408" to setOf(Category.GAME_Z_WG),
            "162.159.197.3:443" to setOf(Category.GAME_Z_H3),
            "162.159.197.3:4443" to setOf(Category.GAME_Z_H3),
        )
        for ((ep, want) in samples) for (c in Category.entries) {
            assertEquals("$ep in ${c.key}", c in want, c.allows(ep))
        }
        // ports outside each list's own ones
        assertFalse(Category.NORMAL_WG.allows("162.159.192.5:443"))
        assertFalse(Category.NORMAL_H2.allows("162.159.198.1:8443"))
        assertFalse(Category.GAME_Z_WG.allows("162.159.193.10:854"))
        assertFalse(Category.GAME_Z_H3.allows("162.159.197.3:2408"))
        // 199.x only once verified with the MASQUE key
        EndpointPools.masque199Verified = false
        assertFalse(Category.NORMAL_H3.allows("162.159.199.2:443"))
    }

    @Test fun listsAreKeptApartPerCategoryAndNetwork() {
        val st = EndpointStore.of(ctx)
        Category.entries.forEach { c -> NetKind.entries.forEach { st.clearCategory(c, it) } }
        val hit = WgScan.Hit("162.159.193.10:2408", 80, 3, 0, "IST", true, "Z WG")
        st.save(Category.GAME_Z_WG, NetKind.WIFI, listOf(hit), listOf(ReserveHit("162.159.193.20:2408", 95, "")))
        st.select(Category.GAME_Z_WG, NetKind.WIFI, hit.endpoint)
        for (c in Category.entries) for (n in NetKind.entries) {
            val mine = c == Category.GAME_Z_WG && n == NetKind.WIFI
            // the live reserve gateway fills the top up (fewer than 50 passed)
            assertEquals("${c.key}@${n.key}", if (mine) 2 else 0, st.list(c, n).size)
            assertEquals("${c.key}@${n.key} reserve", 0, st.reserve(c, n).size)
            assertEquals("${c.key}@${n.key} selected", if (mine) hit.endpoint else null, st.selected(c, n))
        }
        // a Z gateway pasted into the normal list is refused there
        assertEquals(0, st.addUnmeasured(Category.GAME_NORMAL_WG, NetKind.WIFI, IpTest.splitForCategory(Category.GAME_NORMAL_WG, listOf(hit.endpoint)).first))
    }

    @Test fun addedWithoutMeasuringClaimsNoPing() {
        val st = EndpointStore.of(ctx)
        st.clearCategory(Category.NORMAL_WG, NetKind.WIFI)
        st.save(Category.NORMAL_WG, NetKind.WIFI, listOf(WgScan.Hit("162.159.192.7:2408", 70, 2, 0, "FRA", true, "AWG")))
        assertEquals(2, st.addUnmeasured(Category.NORMAL_WG, NetKind.WIFI, listOf("162.159.192.9:2408", "188.114.97.3:854", "162.159.192.7:2408")))
        val list = st.list(Category.NORMAL_WG, NetKind.WIFI)
        assertEquals("162.159.192.7:2408", list.first().endpoint)
        val added = list.drop(1)
        assertTrue(added.all { it.unmeasured && it.pingMs == EndpointStore.UNMEASURED_RTT })
    }

    // ------------------------------------------------ scoped errors

    @Test fun anErrorShowsOnlyOnItsOwnScreen() {
        val zH3 = ErrScope.of(Options(gamer = true, gameTransport = Transport.MASQUE_H3, gameZ = true), z = true)
        val s = ConnState(phase = Phase.ERROR, error = Err(Err.Z_MASQUE_NO_CERT, "no cert").short, errCode = Err.Z_MASQUE_NO_CERT, errScope = zH3)
        assertEquals("ERR: Z_MASQUE_NO_CERT", s.errorFor(zH3))
        // the normal screen never sees Z's error, nor the gamer without Z, nor another engine
        assertNull(s.errorFor(ErrScope.of(Options(gamer = false, transport = Transport.MASQUE_H3), false)))
        assertNull(s.errorFor(ErrScope.of(Options(gamer = true, gameTransport = Transport.MASQUE_H3, gameZ = false), false)))
        assertNull(s.errorFor(ErrScope.of(Options(gamer = true, gameTransport = Transport.WIREGUARD, gameZ = true), true)))
        // the normal user's scope ignores the gamer's Z switch
        assertEquals(ErrScope(false, Transport.AMNEZIA, false), ErrScope.of(Options(gamer = false, transport = Transport.AMNEZIA, gameZ = true), true))
    }

    @Test fun errorsAreOneShortEnglishLine() {
        val e = Err.fromCore("HANDSHAKE_TIMEOUT", "wireguard: handshake did not complete after 7s")
        assertEquals("ERR: HANDSHAKE_TIMEOUT", e.short)
        assertTrue(e.short.matches(Regex("ERR: [A-Z0-9_]+")))
        assertEquals(Err.CORE_ERROR, Err.fromCore("", "").code)
        for (code in listOf(Err.INVALID_Z_CODE, Err.TEAM_AUTH_REJECTED, Err.Z_MASQUE_NO_CERT, Err.HANDSHAKE_TIMEOUT, Err.GATEWAY_KEY_MISMATCH, Err.NO_OPEN_PORT))
            assertTrue(code, Err(code, "").short.matches(Regex("ERR: [A-Z0-9_]+")))
    }

    @Test fun changingModeProtocolOrZClearsTheError() {
        val o = Options()
        assertTrue(Engine.scopeChanged(o, o.copy(gamer = true)))
        assertTrue(Engine.scopeChanged(o, o.copy(transport = Transport.MASQUE_H2)))
        assertTrue(Engine.scopeChanged(o, o.copy(gameTransport = Transport.MASQUE_H3)))
        assertTrue(Engine.scopeChanged(o, o.copy(gameZ = !o.gameZ)))
        assertFalse(Engine.scopeChanged(o, o.copy(dnsId = "shecan")))
        Engine.update { ConnState(phase = Phase.ERROR, error = "ERR: NO_GATEWAY", errCode = Err.NO_GATEWAY) }
        Engine.clearError()
        assertEquals(Phase.IDLE, Engine.state.value.phase)
        assertNull(Engine.state.value.error)
    }

    @Test fun repeatedErrorsAreNotSpammedInTheLog() {
        Engine.clearLog()
        repeat(5) { Engine.noteError("game WireGuard [game_normal_wg@wifi]", Err(Err.HANDSHAKE_TIMEOUT, "no gateway answered in 7 s")) }
        val lines = Engine.log.value.filter { "HANDSHAKE_TIMEOUT" in it }
        assertEquals(1, lines.size)
    }

    // ------------------------------------------------ gamer: empty list → its own quick scan

    @Test fun theGamersEmptyListScansOnlyItsOwnPool() {
        for (t in listOf(Transport.WIREGUARD, Transport.AMNEZIA, Transport.MASQUE_H3)) for (z in listOf(false, true)) {
            val job = ScanJob.gamer(t, z, fast = true)
            assertEquals(Category.gamer(t, z), job.category)
            val pools = EndpointPools.pools(job.route, job.proto)
            val targets = EndpointPools.scanTargets(pools, job.proto, fast = true, seedIp = null, rnd = kotlin.random.Random(4)).take(160)
            assertTrue(targets.isNotEmpty())
            assertTrue("${job.category.key}: ${targets.filterNot { job.category.allows(it) }}", targets.all { job.category.allows(it) })
        }
        val auto = IpTest.Profile.AUTO
        assertTrue(auto.budget!! <= 200 && auto.verify == 0 && auto.rounds >= 3)
    }

    @Test fun theZListWithoutATeamSaysSoInsteadOfScanningAnotherList() = runBlocking {
        ZeroTrust.remove(ctx)
        try {
            IpTest.autoFill(ctx, ScanJob.gamer(Transport.WIREGUARD, true, fast = true))
            fail("Z without a team must not scan")
        } catch (e: ErrException) {
            assertEquals(Err.Z_NOT_ACTIVE, e.err.code)
        }
    }

    // ------------------------------------------------ counters

    @Test fun answeredIsNeverMoreThanTested() {
        // 0.17.1: «tested 687; answered 703» (stage 0's answers counted, its probes not)
        val (tested, answered) = IpTest.counts(asked0 = 28, answered0 = 20, sent1 = 687, answered1 = 683)
        assertEquals(715, tested)
        assertEquals(703, answered)
        for (a0 in 0..30 step 5) for (s1 in 0..100 step 10) for (a1 in 0..s1 step 5) {
            val (t, a) = IpTest.counts(30, a0, s1, a1)
            assertTrue(a <= t)
        }
    }

    // ------------------------------------------------ DNS

    @Test fun theChosenDnsIsTheOnlyOne() {
        for ((id, want) in listOf("shecan" to listOf("178.22.122.100", "185.51.200.2"), "electro" to listOf("78.157.42.100", "78.157.42.101"))) {
            val o = Options(dnsId = id, doh = true)
            assertEquals(want, Kanki.dnsFor(ctx, o))
            val j = Kanki.config(ctx, o, -1, listOf("162.159.198.1:443"))
            val dns = j.getJSONArray("dns").let { a -> (0 until a.length()).map { a.getString(it) } }
            assertEquals(want, dns)
            assertFalse("DoH must not answer for $id", j.has("doh"))
            assertFalse(j.toString().contains("1.1.1.1"))
        }
        val store = DnsStore(SharedPrefsKv.of(ctx))
        val mine = store.add("خانه", "9.9.9.9", "149.112.112.112").getOrThrow()
        val o = Options(dnsId = mine.id, doh = true)
        assertEquals(listOf("9.9.9.9", "149.112.112.112"), Kanki.dnsFor(ctx, o))
        assertFalse(Kanki.config(ctx, o, -1, emptyList()).has("doh"))
        store.delete(mine.id)
        // Cloudflare's own DNS keeps DoH when asked
        assertEquals("https://1.1.1.1/dns-query", Kanki.dohFor(listOf("1.1.1.1", "1.0.0.1"), true))
        assertNull(Kanki.dohFor(listOf("1.1.1.1", "1.0.0.1"), false))
        assertNull(Kanki.dohFor(listOf("1.1.1.1", "178.22.122.100"), true))
    }

    // ------------------------------------------------ WireGuard ZIP

    private val wg = WarpWg("yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=", "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=",
        "172.16.0.2", "2606:4700:110:8a36::2", ByteArray(0))

    @Test fun confsAreRealAndAtMostTen() {
        val spec = ConfExport.Spec(Category.GAME_NORMAL_WG, wg, amnezia = true, dns = listOf("178.22.122.100", "185.51.200.2"), mtu = 1280, junk = GameJunk.NORMAL)
        val eps = (1..12).map { "162.159.192.$it:2408" } + "162.159.192.1:2408"
        val confs = ConfExport.confs(spec, eps)
        assertEquals(10, confs.size)
        val (name, text) = confs.first()
        assertEquals("kw01-awg.conf", name)
        assertTrue(confs.all { it.first.removeSuffix(".conf").length <= 15 })
        for (line in listOf("PrivateKey = ${wg.privateKey}", "Address = 172.16.0.2/32, 2606:4700:110:8a36::2/128",
            "DNS = 178.22.122.100, 185.51.200.2", "MTU = 1280", "PublicKey = ${wg.peerKey}", "AllowedIPs = 0.0.0.0/0, ::/0",
            "Endpoint = 162.159.192.1:2408", "PersistentKeepalive = 25", "Jc = ${GameJunk.NORMAL.jc}", "Jmin = ${GameJunk.NORMAL.jmin}",
            "Jmax = ${GameJunk.NORMAL.jmax}", "H1 = 1", "H4 = 4"))
            assertTrue(line, line in text.lines())
        assertTrue((1..4).all { n -> text.lines().any { it.startsWith("I$n = ") } })
        assertFalse(text.contains("1.1.1.1"))
        // plain WireGuard: no Amnezia keys
        val plain = ConfExport.confs(spec.copy(amnezia = false), eps.take(1)).single()
        assertEquals("kw01-wg.conf", plain.first)
        assertFalse(plain.second.lines().any { it.startsWith("Jc") || it.startsWith("H1") || it.startsWith("I1") })
    }

    @Test fun theZipHoldsTheConfsAndIsNamedByTheList() {
        val spec = ConfExport.Spec(Category.GAME_Z_WG, wg, amnezia = false, dns = listOf("1.1.1.1"), mtu = 1280, junk = GameJunk.NORMAL)
        val confs = ConfExport.confs(spec, (1..15).map { "162.159.193.$it:2408" })
        val zip = ConfExport.zip(confs)
        val names = ArrayList<String>()
        ZipInputStream(ByteArrayInputStream(zip)).use { z ->
            while (true) {
                val e = z.nextEntry ?: break
                names += e.name
                assertEquals(confs.first { it.first == e.name }.second, z.readBytes().toString(Charsets.UTF_8))
            }
        }
        assertEquals(10, names.size)
        val at = LocalDateTime.of(2026, 12, 3, 18, 7)
        assertEquals("KankiWarp-Z-20261203-1807.zip", ConfExport.zipName(Category.GAME_Z_WG, at))
        assertEquals("KankiWarp-WG-20261203-1807.zip", ConfExport.zipName(Category.NORMAL_WG, at))
        assertFalse(ConfExport.exportable(Category.NORMAL_H3))
        assertFalse(ConfExport.exportable(Category.GAME_Z_H3))
    }

    @Test fun theSpecUsesThisPhonesAccountAndTheUsersDns() {
        val f = File(Kanki.dir(ctx), Kanki.WG)
        f.writeText("""{"kind":"wg","private_key":"${wg.privateKey}","peer_public":"${wg.peerKey}","v4":"172.16.0.2","v6":"2606:4700:110:8a36::2"}""")
        try {
            val spec = ConfExport.specFor(ctx, Options(dnsId = "electro", transport = Transport.AMNEZIA), Category.NORMAL_WG)
            assertNotNull(spec)
            spec!!
            assertEquals(listOf("78.157.42.100", "78.157.42.101"), spec.dns)
            assertTrue(spec.amnezia)
            assertTrue(spec.mtu >= 1280)
            assertEquals(wg.privateKey, spec.wg.privateKey)
            ZeroTrust.remove(ctx)
            assertNull("no team: nothing to export for Z", ConfExport.specFor(ctx, Options(), Category.GAME_Z_WG))
        } finally {
            f.delete()
        }
    }

    // ------------------------------------------------ channel parser

    @Test fun theChannelParserFindsEndpointsInAnyPost() {
        val post = """
            🔥 آی‌پی‌های امروز #وارپ
            ✅ 162.159.192.7:2408 پینگ ۸۰
            ✅ ۱۸۸.۱۱۴.۹۷.۳:۸۵۴ (ایرانسل)
            IPv6 👉 [2606:4700:d0::a29f:c001]:2408
            تکراری: 162.159.192.7:2408
            بد: 300.1.1.1:2408 و 162.159.192.8:70000 و [zz::1]:2408
            text162.159.195.40:4500text
        """.trimIndent()
        val found = IpTest.parseEndpoints(post)
        assertEquals(listOf("162.159.192.7:2408", "188.114.97.3:854", "[2606:4700:d0::a29f:c001]:2408", "162.159.195.40:4500"), found)
        // a bare IPv4 only where a port is known (HTTP/2: 443)
        assertEquals(listOf("162.159.198.2:443"), IpTest.parseList("162.159.198.2 فقط", Proto.H2))
        assertTrue(IpTest.parseList("162.159.198.2 فقط", Proto.WG).isEmpty())
        // only the current list's pool is used
        val (inside, outside) = IpTest.splitForCategory(Category.NORMAL_WG, found)
        assertEquals(listOf("162.159.192.7:2408", "188.114.97.3:854", "162.159.195.40:4500"), inside)
        assertEquals(1, outside.size)
    }
}
