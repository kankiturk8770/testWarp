package cafe.kankipro.warp.core

import androidx.test.ext.junit.runners.AndroidJUnit4
import kotlinx.coroutines.test.runTest
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.annotation.Config
import java.time.LocalDateTime
import kotlin.random.Random

/**
 * 0.18.5: the full WireGuard pool (twelve /24s × Cloudflare's 54 ports), the four pools still apart,
 * the adaptive pacer, «کپی کانفیگ» of MASQUE (v2rayNG JSON and the keyless share), the log as a .txt file.
 */
@RunWith(AndroidJUnit4::class)
@Config(sdk = [34])
class ReleaseEighteenFiveTest {
    private val the54 = listOf(500, 854, 859, 864, 878, 880, 890, 891, 894, 903, 908, 928, 934, 939, 942, 943, 945, 946, 955, 968, 987, 988,
        1002, 1010, 1014, 1018, 1070, 1074, 1180, 1387, 1701, 1843, 2371, 2408, 2506, 3138, 3476, 3581, 3854, 4177, 4198, 4233, 4500,
        5279, 5956, 7103, 7152, 7156, 7281, 7559, 8319, 8742, 8854, 8886)
    private val seven = listOf(443, 500, 1701, 4500, 4443, 8443, 8095)

    // ------------------------------------------------ 1. the pools

    @Test fun theWireGuardPoolHasAll54PortsAndTheNewRanges() {
        assertEquals(54, EndpointPools.WG_PORTS.size)
        assertEquals(the54.toSet(), EndpointPools.WG_PORTS.toSet())
        assertEquals(EndpointPools.WG_PORTS.size, EndpointPools.WG_PORTS.toSet().size)
        for (p in listOf(1387, 3854, 7156)) assertTrue("port $p", p in EndpointPools.WG_PORTS)
        assertEquals(listOf(2408, 500, 1701, 4500, 1387, 3854, 7156), EndpointPools.WG_PORTS.take(7))
        val cidrs = EndpointPools.pools(Route.PERSONAL, Proto.WG).map { it.cidr }
        assertEquals(listOf("162.159.192.0/24", "162.159.195.0/24", "162.159.204.0/24", "188.114.96.0/24", "188.114.97.0/24",
            "188.114.98.0/24", "188.114.99.0/24", "8.6.112.0/24", "8.34.208.0/24", "8.35.211.0/24", "8.39.125.0/24", "8.47.69.0/24"), cidrs)
        // the whole of 188.114.96.0/22, 162.159.204.0/24 and the 8.x ranges, on every one of the 54 ports
        for (ip in listOf("188.114.96.1", "188.114.97.200", "188.114.98.3", "188.114.99.254", "162.159.204.9",
            "8.6.112.5", "8.34.208.5", "8.35.211.5", "8.39.125.5", "8.47.69.5")) for (p in the54) {
            assertTrue("$ip:$p", Category.NORMAL_WG.allows("$ip:$p"))
            assertTrue("$ip:$p", Category.GAME_NORMAL_WG.allows("$ip:$p"))
        }
        assertFalse(Category.NORMAL_WG.allows("188.114.100.1:2408"))
        assertFalse(Category.NORMAL_WG.allows("8.6.113.1:2408"))
        assertFalse(Category.NORMAL_WG.allows("162.159.192.1:443"))
    }

    @Test fun theFourPoolsStayApart() {
        val pools = listOf(Route.PERSONAL to Proto.WG, Route.PERSONAL to Proto.H3, Route.ZERO_TRUST to Proto.WG, Route.ZERO_TRUST to Proto.H3)
        val all = pools.flatMap { (r, p) -> EndpointPools.pools(r, p).flatMap { it.subnets } }
        assertEquals(all.size, all.toSet().size) // no /24 in two pools
        // route Z's WireGuard pool: 162.159.193.0/24 on the 54 ports, quick on the four
        assertEquals(listOf("162.159.193.0/24"), EndpointPools.pools(Route.ZERO_TRUST, Proto.WG).map { it.cidr })
        assertEquals(the54.toSet(), EndpointPools.pools(Route.ZERO_TRUST, Proto.WG).single().ports.toSet())
        assertEquals(listOf(2408, 500, 1701, 4500), EndpointPools.pools(Route.ZERO_TRUST, Proto.WG).single().quickPorts)
        assertFalse(Category.GAME_Z_WG.allows("162.159.192.1:2408"))
        assertFalse(Category.NORMAL_WG.allows("162.159.193.1:2408"))
        // MASQUE: every one of the seven ports for H3 and for H2 (H2 is not 443 only), 198.x personal, 197.x route Z
        for (p in seven) {
            assertTrue(Category.NORMAL_H2.allows("162.159.198.238:$p"))
            assertTrue(Category.NORMAL_H3.allows("162.159.198.238:$p"))
            assertTrue(Category.GAME_NORMAL_H3.allows("162.159.198.238:$p"))
            assertTrue(Category.GAME_Z_H3.allows("162.159.197.3:$p"))
            assertFalse(Category.NORMAL_H2.allows("162.159.197.3:$p"))
            assertFalse(Category.GAME_Z_H3.allows("162.159.198.3:$p"))
        }
        assertEquals(seven, EndpointPools.pools(Route.PERSONAL, Proto.H2).single().ports)
        for (c in Category.entries) for (fast in listOf(true, false)) {
            val t = EndpointPools.scanTargets(c.route, c.proto, fast, rnd = Random(21))
            assertTrue(c.key, t.isNotEmpty() && t.all { c.allows(it) })
        }
        val h2 = EndpointPools.scanTargets(Route.PERSONAL, Proto.H2, fast = true, rnd = Random(22))
        assertEquals(seven.toSet(), h2.map { it.substringAfterLast(':').toInt() }.toSet())
    }

    @Test fun quickIsAHundredsSampleAndFullCoversEveryRangeAndPort() {
        val quick = EndpointPools.scanTargets(Route.PERSONAL, Proto.WG, fast = true, rnd = Random(31))
        assertTrue("${quick.size}", quick.size in 300..500)
        assertEquals(the54.toSet(), quick.map { it.substringAfterLast(':').toInt() }.toSet())
        assertEquals(12, quick.map { it.substringBeforeLast('.') }.toSet().size)
        val full = EndpointPools.scanTargets(Route.PERSONAL, Proto.WG, fast = false, seedIp = "162.159.192.1", rnd = Random(32))
        // the account's own gateway first on all 54 ports, then every address of the twelve /24s twice
        assertEquals(EndpointPools.WG_PORTS.map { "162.159.192.1:$it" }, full.take(54))
        for (r in EndpointPools.PERSONAL_WG_RANGES) {
            val sub = r.substringBeforeLast('.')
            val mine = full.filter { it.startsWith("$sub.") }
            assertEquals(r, 254, mine.map { it.substringBeforeLast(':') }.toSet().size)
            assertEquals(r, the54.toSet(), mine.map { it.substringAfterLast(':').toInt() }.toSet())
        }
        val z = EndpointPools.scanTargets(Route.ZERO_TRUST, Proto.WG, fast = false, rnd = Random(33))
        assertEquals(254 * 54, z.toSet().size)
        val zq = EndpointPools.scanTargets(Route.ZERO_TRUST, Proto.WG, fast = true, rnd = Random(34))
        assertEquals(setOf(2408, 500, 1701, 4500), zq.map { it.substringAfterLast(':').toInt() }.toSet())
    }

    // ------------------------------------------------ 2. adaptive pacing

    @Test fun aSuddenRiseOfTimeoutsSlowsTheScanAndACalmStretchSpeedsItUp() {
        val a = Scanner.Adapt(start = 28.0, window = 10)
        // a usual network: 30% of the targets silent
        repeat(10) { assertNull(a.report(it >= 3)) }
        assertEquals(28.0, a.rate, 0.0)
        // a burst of drops: 90% lost → cut to 60%
        var changed: Double? = null
        repeat(10) { changed = a.report(it == 0) ?: changed }
        assertEquals(16.8, a.rate, 0.01)
        assertEquals(16.8, changed!!, 0.01)
        assertEquals(1, a.slowdowns)
        // calm again (as usual): back up two a window, never above the ceiling
        repeat(10) { a.report(it >= 3) }
        assertTrue(a.rate > 16.8)
        repeat(400) { a.report(true) }
        assertEquals(Scanner.MAX_RATE_PER_S, a.rate, 0.0)
        // and never under the floor
        val b = Scanner.Adapt(start = 10.0, window = 10)
        repeat(10) { b.report(true) }
        repeat(50) { b.report(false) }
        assertTrue(b.rate >= Scanner.MIN_RATE_PER_S)
        // a pool that is mostly silent anyway is not mistaken for drops
        val c = Scanner.Adapt(start = 28.0, window = 10)
        repeat(100) { c.report(it % 10 == 0) }
        assertEquals(0, c.slowdowns)
    }

    @Test fun thePacerFollowsTheAdaptedRate() = runTest {
        var seen = 0.0
        val pacer = Scanner.Pacer(adapt = Scanner.Adapt(start = 28.0, window = 5), onChange = { r, _ -> seen = r }) { testScheduler.currentTime }
        assertEquals(36L, pacer.intervalMs)
        repeat(5) { pacer.report(true) }
        repeat(5) { pacer.report(false) }
        assertEquals(16.8, seen, 0.01)
        assertEquals(60L, pacer.intervalMs)
        val times = ArrayList<Long>()
        repeat(4) { pacer.acquire(); times += testScheduler.currentTime }
        assertTrue(times.zipWithNext().all { (x, y) -> y - x >= 60 })
        // stage 1 reports every outcome to the pacer
        val p2 = Scanner.Pacer(adapt = Scanner.Adapt(start = 28.0, window = 4)) { testScheduler.currentTime }
        Scanner.stage1((1..8).map { "162.159.192.$it:2408" }, workers = 1, pacer = p2, context = coroutineContext) { ep ->
            if (ep.substringAfterLast('.').substringBefore(':').toInt() <= 4) 50 else null
        }
        assertEquals(1, p2.slowdowns)
    }

    // ------------------------------------------------ 3. «کپی کانفیگ» of MASQUE

    private val pem = "-----BEGIN PUBLIC KEY-----\nMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEIaU7MToJm9NKp8YfGxR6r+/h4mcG\n7SxI8tsW8OR1A5tv/zCzVbCRRh2t87/kxnP6lAy0lkr7qYwu+ox+k3dr6w==\n-----END PUBLIC KEY-----\n"
    private val account = JSONObject().put("kind", "masque").put("id", "x").put("token", "t")
        .put("private_key", "MHcCAQEEICM1vf0e8bX3GEs8H9v3ge4G6rlml16N0BbUAPOSWr+yoAoGCCqGSM49AwEHoUQDQgAE")
        .put("peer_public", pem).put("v4", "172.16.0.2").put("v6", "2606:4700:110:8487:80b9:4e4b:4556:ddfe").toString()

    @Test fun theV2rayJsonCarriesTheAccountsRealKeyAndTheServer() {
        val k = MasqueShare.keysOf(account)!!
        assertEquals("MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEIaU7MToJm9NKp8YfGxR6r+/h4mcG7SxI8tsW8OR1A5tv/zCzVbCRRh2t87/kxnP6lAy0lkr7qYwu+ox+k3dr6w==", k.publicKey)
        for ((proto, alpn) in listOf(Proto.H2 to "h2", Proto.H3 to "h3")) {
            val text = MasqueShare.v2rayJson(k, "162.159.198.238:4443", proto, listOf("185.51.200.1", "178.22.122.101"))
            assertFalse("no escaped slashes", "\\/" in text)
            val j = JSONObject(text) // valid JSON
            val out = j.getJSONArray("outbounds").getJSONObject(0)
            assertEquals("masque", out.getString("protocol"))
            val set = out.getJSONObject("settings")
            assertEquals("162.159.198.238", set.getString("address"))
            assertEquals(4443, set.getInt("port"))
            assertEquals("185.51.200.1", set.getJSONArray("remoteDNS").getString(0))
            assertEquals("178.22.122.101", set.getJSONArray("remoteDNS").getString(1))
            val stream = out.getJSONObject("streamSettings")
            assertEquals("masque", stream.getString("method"))
            assertEquals("tls", stream.getString("security"))
            assertEquals("cloudflare.dev", stream.getJSONObject("tlsSettings").getString("serverName"))
            val a = stream.getJSONObject("tlsSettings").getJSONArray("alpn")
            assertEquals(1, a.length()); assertEquals(alpn, a.getString(0))
            val warp = stream.getJSONObject("masqueSettings").getJSONObject("warp")
            assertEquals(k.privateKey, warp.getString("privateKey"))
            assertEquals(k.publicKey, warp.getString("publicKey"))
            assertEquals("172.16.0.2/32", warp.getJSONArray("address").getString(0))
            assertEquals("2606:4700:110:8487:80b9:4e4b:4556:ddfe/128", warp.getJSONArray("address").getString(1))
            assertEquals("KankiWarp | ${alpn.uppercase()} | 162.159.198.238:4443", j.getString("remarks"))
            assertEquals(10808, j.getJSONArray("inbounds").getJSONObject(0).getInt("port"))
            assertEquals("mixed", j.getJSONArray("inbounds").getJSONObject(0).getString("protocol"))
            assertEquals(listOf("proxy", "direct", "block"), (0 until 3).map { j.getJSONArray("outbounds").getJSONObject(it).getString("tag") })
            assertEquals(8, j.getJSONObject("routing").getJSONArray("rules").length())
            assertTrue(j.getJSONObject("dns").getJSONObject("hosts").has("engage.cloudflareclient.com"))
        }
        // no DNS of the app: 1.1.1.1 and 8.8.8.8; route Z in the remarks
        val z = JSONObject(MasqueShare.v2rayJson(k, "162.159.197.3:443", Proto.H3, emptyList(), z = true))
        assertEquals("KankiWarp | Z·H3 | 162.159.197.3:443", z.getString("remarks"))
        assertEquals("1.1.1.1", z.getJSONArray("outbounds").getJSONObject(0).getJSONObject("settings").getJSONArray("remoteDNS").getString(0))
        // a WireGuard account is not a MASQUE key
        assertNull(MasqueShare.keysOf(JSONObject().put("private_key", "x").put("peer_public", "").put("v4", "1").toString()))
    }

    @Test fun theKeylessShareGoesToTheRightListOfTheReceiver() {
        val h2 = MasqueShare.friendText("162.159.198.238:4443", Proto.H2, z = false)
        assertFalse("MHcC" in h2)
        assertFalse("private" in h2.lowercase())
        assertTrue("162.159.198.238:4443" in h2)
        assertEquals(listOf(MasqueShare.Shared("162.159.198.238:4443", Proto.H2, false)), MasqueShare.parseFriend(h2))
        // the normal import path still reads the address out of it (comments dropped)
        assertEquals(listOf("162.159.198.238:4443"), IpTest.parseList(h2, Proto.H2))
        assertEquals(Category.NORMAL_H2, MasqueShare.categoryFor(MasqueShare.parseFriend(h2).single(), gamer = true))

        val h3 = MasqueShare.friendText("162.159.198.9:8443", Proto.H3, z = false)
        val s3 = MasqueShare.parseFriend(h3).single()
        assertEquals(Category.NORMAL_H3, MasqueShare.categoryFor(s3, gamer = false))
        assertEquals(Category.GAME_NORMAL_H3, MasqueShare.categoryFor(s3, gamer = true))
        val zs = MasqueShare.parseFriend(MasqueShare.friendText("162.159.197.3:500", Proto.H3, z = true)).single()
        assertEquals(Category.GAME_Z_H3, MasqueShare.categoryFor(zs, gamer = false))
        assertTrue(Category.GAME_Z_H3.allows(zs.endpoint))
        // Persian digits from a chat, bad octets dropped
        assertEquals(listOf("162.159.198.7:443"), MasqueShare.parseFriend("۱۶۲.۱۵۹.۱۹۸.۷:۴۴۳ #kanki-h2-normal\n300.1.1.1:443 #kanki-h2-normal").map { it.endpoint })
    }

    // ------------------------------------------------ 4. the log as a .txt file

    @Test fun theLogFileHasItsNameHeaderAndEveryLine() {
        val at = LocalDateTime.of(2026, 12, 4, 18, 30, 5)
        assertEquals("KankiWarp-Log-20261204-1830.txt", LogFile.fileName(at))
        val lines = listOf("17:20:01 try 1/3: MASQUE · HTTP/2", "verified via MASQUE · HTTP/2: 104.28.212.71 FRA warp=on")
        val text = LogFile.text(LogFile.Header("0.18.5", "normal", "MASQUE_H2", "162.159.198.2:443", "shecan (185.51.200.1, 178.22.122.101)", "wifi"), lines, at)
        val l = text.lines()
        assertEquals("KankiWarp log", l[0])
        assertTrue("version: 0.18.5" in l)
        assertTrue("mode: normal" in l)
        assertTrue("protocol: MASQUE_H2" in l)
        assertTrue("gateway: 162.159.198.2:443" in l)
        assertTrue("dns: shecan (185.51.200.1, 178.22.122.101)" in l)
        assertTrue("time: 2026-12-04 18:30:05" in l)
        assertTrue(text.endsWith(lines.joinToString("\n") + "\n"))
        assertEquals("text/plain", LogFile.MIME)
        assertTrue("gateway: -" in LogFile.text(LogFile.Header("0.18.5", "gamer", "AMNEZIA", "", "cloudflare (1.1.1.1)"), emptyList(), at).lines())
    }
}
