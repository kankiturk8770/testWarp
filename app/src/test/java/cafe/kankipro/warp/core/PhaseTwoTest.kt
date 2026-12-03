package cafe.kankipro.warp.core

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.security.SecureRandom
import kotlin.random.Random

class PhaseTwoTest {
    // ------------------------------------------------------------ stage 0: port discovery

    @Test fun stageZeroAsksEveryPortOnTheBaseAddresses() {
        val pools = EndpointPools.pools(Route.PERSONAL, Proto.WG)
        val t = EndpointPools.discoveryTargets(pools, "162.159.192.33")
        // the account's own gateway, .1 .2 .10 of each official /24, on the four WireGuard ports
        for (ip in listOf("162.159.192.33", "162.159.192.1", "162.159.192.2", "162.159.192.10", "162.159.195.1", "162.159.195.2", "162.159.195.10"))
            for (p in EndpointPools.WG_PORTS) assertTrue("$ip:$p", "$ip:$p" in t)
        // .1 of each anycast /24 on all 53 anycast ports
        for (s in 96..99) for (p in EndpointPools.ANYCAST_PORTS) assertTrue("188.114.$s.1:$p" in t)
        assertEquals(7 * 4 + 4 * 53, t.size)
        // never outside the pool, never a port of another range
        assertTrue(t.all { EndpointPools.allows(Route.PERSONAL, Proto.WG, it) })
        // MASQUE: .1 .2 .10 (and the seed) on every H3 port
        val h3 = EndpointPools.discoveryTargets(EndpointPools.pools(Route.PERSONAL, Proto.H3), null)
        assertEquals(3 * EndpointPools.H3_PORTS.size, h3.size)
    }

    @Test fun stageOneScansOnlyThePortsThatAnswered() {
        val pools = EndpointPools.pools(Route.PERSONAL, Proto.WG)
        val answered = listOf("162.159.192.1:500", "162.159.195.10:500", "162.159.192.2:4500", "188.114.97.1:1002")
        val n = EndpointPools.narrow(pools, answered)
        assertEquals(listOf(500, 4500), n.first { it.cidr == "162.159.192.0/24" }.ports)
        assertEquals(listOf(500), n.first { it.cidr == "162.159.195.0/24" }.ports)
        assertEquals(listOf(1002), n.first { it.cidr == "188.114.96.0/22" }.ports)
        // a pool none of whose ports answered is left out
        val onlyOfficial = EndpointPools.narrow(pools, listOf("162.159.192.1:2408"))
        assertEquals(listOf("162.159.192.0/24"), onlyOfficial.map { it.cidr })
        // nothing answered: everything, as before
        assertEquals(pools, EndpointPools.narrow(pools, emptyList()))
        // the sample then only has open ports
        val s = EndpointPools.stratified(n, 500, rnd = Random(1))
        assertTrue(s.all { it.substringAfterLast(':').toInt() in setOf(500, 4500, 1002) })
    }

    @Test fun aFullScanCoversWholeSlash24s() {
        val h3 = EndpointPools.pools(Route.PERSONAL, Proto.H3)
        assertEquals(254 * 7, EndpointPools.budget(h3, fast = false))
        val all = EndpointPools.stratified(h3, EndpointPools.budget(h3, false), "162.159.198.1", Random(2))
        assertEquals(254 * 7, all.size)
        for (p in EndpointPools.H3_PORTS) assertEquals(254, all.count { it.endsWith(":$p") })
        // the account's gateway first on every port
        assertEquals(EndpointPools.H3_PORTS.map { "162.159.198.1:$it" }, all.take(7))
        // WireGuard: both official /24s whole on the open ports, the anycast /22 a balanced 1200
        val wg = EndpointPools.narrow(EndpointPools.pools(Route.PERSONAL, Proto.WG), listOf("162.159.192.1:2408", "162.159.195.1:2408", "188.114.96.1:854"))
        val b = EndpointPools.budget(wg, fast = false)
        assertEquals(254 + 254 + 4 * 254, b)
        val w = EndpointPools.stratified(wg, b, rnd = Random(3))
        assertEquals(254, w.count { it.startsWith("162.159.192.") })
        assertEquals(254, w.count { it.startsWith("162.159.195.") })
        for (s in 96..99) assertEquals(254, w.count { it.startsWith("188.114.$s.") })
        assertEquals(EndpointPools.QUICK, EndpointPools.budget(EndpointPools.pools(Route.PERSONAL, Proto.WG), fast = true))
    }

    // ------------------------------------------------------------ probes

    @Test fun quicProbeIs1200BytesWithAReservedVersion() {
        repeat(20) {
            val (p, dcid, scid) = Scanner.quicProbePacket(SecureRandom())
            assertEquals(1200, p.size)
            assertEquals(0x80, p[0].toInt() and 0x80) // Header Form: long
            assertEquals(0x40, p[0].toInt() and 0x40) // Fixed Bit
            assertEquals(listOf(0x0a, 0x0a, 0x0a, 0x0a), (1..4).map { i -> p[i].toInt() })
            assertEquals(8, p[5].toInt()); assertEquals(8, p[14].toInt())
            assertTrue(p.copyOfRange(6, 14).contentEquals(dcid) && p.copyOfRange(15, 23).contentEquals(scid))
        }
        assertEquals(0x0a0a0a0a, Scanner.PROBE_VERSION)
        // the quick scan of the connect path sends the same shape
        val q = H3Scan.probe(Random(4)).packet
        assertEquals(1200, q.size)
        assertEquals(listOf(0x0a, 0x0a, 0x0a, 0x0a), (1..4).map { q[it].toInt() })
    }

    private val id = WarpWg.parse("wg_private_key = \"yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=\"\n" +
        "wg_peer_public_key = \"bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=\"\nipv4 = \"172.16.0.2\"\n")!!

    @Test fun anAmneziaProbeSendsJunkBeforeTheHandshake() {
        for (k in GameJunk.entries) {
            val sent = WgHello.of(id.config("162.159.192.1:2408", disguise = true, junk = k))!!.hello(WgHello.stamp())
            val wire = WgScan.datagrams(sent)
            assertEquals(k.jc + 1, wire.size)
            assertTrue(wire.dropLast(1).all { it.size in k.jmin..k.jmax })
            // the handshake goes last, unchanged: plain WireGuard type 1, 148 bytes
            assertEquals(WgHello.INIT_LEN, wire.last().size)
            assertEquals(1, wire.last()[0].toInt())
        }
        val plain = WgHello.of(id.config("162.159.192.1:2408", disguise = false))!!.hello(WgHello.stamp())
        assertEquals(1, WgScan.datagrams(plain).size)
    }

    // ------------------------------------------------------------ stage 2 and the lists

    @Test fun everyCountryIsKept() {
        // 40 fast Frankfurt answers and one slower answer in each of four other ranges
        val first = (1..40).associate { "188.114.97.$it:1002" to 40 + it } +
            mapOf("162.159.192.9:2408" to 120, "162.159.195.4:500" to 150, "188.114.99.2:854" to 170, "188.114.96.7:878" to 190)
        val short = Scanner.shortlist(first, 20)
        assertEquals(20, short.size)
        // every /24 is in, however slow
        for (ep in listOf("162.159.192.9:2408", "162.159.195.4:500", "188.114.99.2:854", "188.114.96.7:878")) assertTrue(ep, ep in short)
        // no country filter anywhere: whatever the scan found stays in the list
        val hits = listOf(
            WgScan.Hit("162.159.192.1:2408", 90, 1, 0, "FRA"), WgScan.Hit("162.159.195.1:2408", 70, 2, 0, "IST"), WgScan.Hit("188.114.96.1:2408", 95, 1, 0, "WAW"),
            WgScan.Hit("188.114.97.1:2408", 60, 2, 0, "DXB"), WgScan.Hit("188.114.98.1:2408", 110, 3, 0, "LHR"), WgScan.Hit("188.114.99.1:2408", 50, 1, 0, ""),
        )
        val stored = EndpointStore(MapKv()).save(Category.GAME_NORMAL_WG, NetKind.WIFI, hits)
        assertEquals(6, stored.size)
        assertEquals(listOf("AE", "TR", "DE", "PL", "GB", "??"), IpTest.countries(stored).map { it.first })
        assertEquals(listOf("162.159.195.1:2408"), IpTest.inCountry(stored, "TR").map { it.endpoint })
        assertEquals(6, IpTest.inCountry(stored, "").size)
    }

    @Test fun citiesComeFromTheCoreCheckAndSpreadOverTheirRange() {
        val ranked = Scanner.rank(listOf(
            WgScan.Hit("162.159.198.1:443", 80, 2, 0), WgScan.Hit("162.159.198.9:8443", 85, 2, 0),
            WgScan.Hit("162.159.192.4:2408", 90, 1, 0), WgScan.Hit("188.114.97.3:1002", 95, 1, 0),
        ))
        // one per /24 first
        assertEquals(listOf("162.159.198.1:443", "162.159.192.4:2408", "188.114.97.3:1002"), IpTest.toVerify(ranked, 3).map { it.endpoint })
        val out = IpTest.withCities(ranked, mapOf("162.159.198.1:443" to "IST"), mapOf("162.159.192" to "FRA"))
        assertEquals(listOf("IST", "IST", "FRA", ""), out.map { it.colo })
        assertEquals(listOf(true, false, false, false), out.map { it.verified })
        // verified and tag survive storage
        val back = EndpointStore.decode(EndpointStore.encode(out.map { it.copy(tag = "Z·AWG") }))
        assertEquals(out.map { it.copy(tag = "Z·AWG") }, back)
        // a 0.15 line (five fields) still reads
        assertEquals(WgScan.Hit("1.2.3.4:5", 1, 2, 0, "FRA"), EndpointStore.decode("1.2.3.4:5,1,2,0,FRA").single())
    }

    @Test fun normalAndZeroTrustPoolsNeverMix() {
        val z = ScanJob.gamer(Transport.AMNEZIA, z = true, fast = false)
        assertEquals(Route.ZERO_TRUST, z.route)
        assertEquals(Category.GAME_Z_WG, z.category)
        assertEquals("Z·AWG", z.tag)
        val zt = EndpointPools.discoveryTargets(EndpointPools.pools(z.route, z.proto), "162.159.193.10") +
            EndpointPools.stratified(z.route, z.proto, 2000, "162.159.193.10", Random(5))
        assertTrue(zt.all { it.startsWith("162.159.193.") && EndpointPools.allows(Route.ZERO_TRUST, Proto.WG, it) })
        assertTrue(zt.none { EndpointPools.allows(Route.PERSONAL, Proto.WG, it) })
        val p = ScanJob.gamer(Transport.WIREGUARD, z = false, fast = true)
        val pt = EndpointPools.stratified(p.route, p.proto, 2000, rnd = Random(6))
        assertTrue(pt.none { it.startsWith("162.159.193.") })
        assertEquals("WG", p.tag)
        assertEquals(Category.GAME_NORMAL_WG, p.category)
        // MASQUE in gamer mode: Z has its own list (162.159.197.x), the normal source its own
        val h3 = ScanJob.gamer(Transport.MASQUE_H3, z = true, fast = true)
        assertEquals(Route.ZERO_TRUST, h3.route)
        assertEquals(Category.GAME_Z_H3, h3.category)
        assertEquals(Category.GAME_NORMAL_H3, ScanJob.gamer(Transport.MASQUE_H3, z = false, fast = true).category)
        assertFalse(runCatching { ScanJob(Route.ZERO_TRUST, Proto.H2, false, true, true) }.isSuccess)
        // the normal user's WG list is scanned with the junk unless plain WireGuard is picked
        assertTrue(ScanJob.normal(Proto.WG, Transport.AMNEZIA, true).disguise)
        assertFalse(ScanJob.normal(Proto.WG, Transport.WIREGUARD, true).disguise)
        assertFalse(ScanJob.normal(Proto.H3, Transport.AMNEZIA, true).disguise)
        // «مسیر Z» is remembered
        assertFalse(Options.fromJson(Options(gameZ = false).toJson()).gameZ)
        assertTrue(Options.fromJson("{}").gameZ)
    }

    @Test fun theScanKeepsTheTopFiftyRankedAndTheRestInReserve() {
        val hits = (1..60).map { WgScan.Hit("162.159.192.$it:2408", 100 - it, it % 5, if (it % 7 == 0) 20 else 0) }
        val st = EndpointStore(MapKv())
        val kept = st.save(Category.GAME_NORMAL_WG, NetKind.WIFI, hits)
        assertEquals(Scanner.KEEP, kept.size)
        assertEquals(50, Scanner.KEEP)
        assertEquals(10, st.reserve(Category.GAME_NORMAL_WG, NetKind.WIFI).size)
        assertTrue(kept.takeWhile { it.lossPct == 0 }.zipWithNext().all { (a, b) -> a.pingMs <= b.pingMs })
        assertTrue(Scanner.WG_WORKERS in 28..32 && Scanner.H3_WORKERS in 20..24 && Scanner.STAGE1_TIMEOUT_MS == 550)
        assertTrue(Scanner.STAGE0_WORKERS <= 24 && Scanner.STAGE0_TIMEOUT_MS == 600)
        assertTrue(Scanner.STAGE2_WORKERS in 8..10 && Scanner.PACING_MS in 250..350)
    }
}
