package cafe.kankipro.warp.core

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import kotlin.random.Random

/** 0.19.0: one connect path, five keys, isolated pools, stage 2 of MASQUE, ranges, own servers, DNS bypass. */
class ReleaseNineteenTest {
    private val main = File(System.getProperty("user.dir") ?: ".", "src/main/java/cafe/kankipro/warp").let { if (it.isDirectory) it else File("app/src/main/java/cafe/kankipro/warp") }
    private fun source(path: String) = File(main, path).readText()

    // ------------------------------------------------------------ one path, five keys

    @Test fun theGamerIsGoneAndTheBarHasFiveKeys() {
        assertEquals(listOf("AWG", "WG", "M-H3", "M-H2"), Options.MAIN.map { it.short })
        assertEquals(listOf(Transport.GOOL, Transport.MIM), Options.ADVANCED)
        assertTrue(source("ui/Home.kt").contains("\"Z-Core\""))
        // no gamer state anywhere in the app
        val all = main.walkTopDown().filter { it.extension == "kt" }.map { it.readText() }.joinToString("\n")
        for (gone in listOf("ACTION_GAME", "bringUpGame", "startGame", "GamerPanel", "GamerControls", "ModeSwitch", "gameTransport =", "val gamer", "val gameZ"))
            assertFalse(gone, all.contains(gone))
        // Z-Core runs AWG, WG and M-H3 only; M-H2 stays personal
        assertTrue(Options(transport = Transport.AMNEZIA, z = true).zRoute)
        assertTrue(Options(transport = Transport.MASQUE_H3, z = true).zRoute)
        assertFalse(Options(transport = Transport.MASQUE_H2, z = true).zRoute)
        assertEquals(5, Category.entries.size)
    }

    @Test fun everyKeyHasItsOwnIsolatedPool() {
        fun cidrs(c: Category) = EndpointPools.pools(c.route, c.proto).map { it.cidr }
        assertEquals(listOf("162.159.192.0/24", "162.159.195.0/24", "162.159.204.0/24", "188.114.96.0/24", "188.114.97.0/24",
            "188.114.98.0/24", "188.114.99.0/24", "8.6.112.0/24", "8.34.208.0/24", "8.35.211.0/24", "8.39.125.0/24", "8.47.69.0/24"), cidrs(Category.WG))
        assertEquals(listOf("162.159.198.0/24"), cidrs(Category.H3))
        assertEquals(listOf("162.159.198.0/24"), cidrs(Category.H2))
        assertEquals(listOf("162.159.193.0/24"), cidrs(Category.Z_WG))
        assertEquals(listOf("162.159.197.0/24"), cidrs(Category.Z_H3))
        assertEquals(54, EndpointPools.pools(Route.PERSONAL, Proto.WG).first().ports.size)
        assertEquals(listOf(443, 500, 1701, 4500, 4443, 8443, 8095), EndpointPools.pools(Route.PERSONAL, Proto.H3).first().ports)
        assertEquals(EndpointPools.pools(Route.ZERO_TRUST, Proto.H3).first().ports, EndpointPools.pools(Route.PERSONAL, Proto.H3).first().ports)
        // AWG and WG share one list; Z-Core's lists never take a personal address and back
        assertEquals(Category.of(Options(transport = Transport.AMNEZIA)), Category.of(Options(transport = Transport.WIREGUARD)))
        assertEquals(Category.Z_WG, Category.of(Options(transport = Transport.WIREGUARD, z = true)))
        assertEquals(Category.Z_H3, Category.of(Options(transport = Transport.MASQUE_H3, z = true)))
        assertFalse(Category.Z_WG.allows("162.159.192.1:2408"))
        assertFalse(Category.WG.allows("162.159.193.10:2408"))
        assertFalse(Category.Z_H3.allows("162.159.198.1:443"))
        assertFalse(Category.H3.allows("162.159.197.1:443"))
        for (c in Category.entries) {
            val t = EndpointPools.scanTargets(c.route, c.proto, fast = true, rnd = Random(1))
            assertTrue(c.name, t.isNotEmpty() && t.all { c.allows(it) })
        }
    }

    // ------------------------------------------------------------ the scan

    @Test fun mostlyTimeoutsSlowThePaceDownNeverUp() {
        // 0.18.5's z·h3: 94% timed out and the pace still rose from 30 to 40 a second
        val a = Scanner.Adapt(start = 30.0)
        repeat(6) { w -> repeat(a.window) { i -> a.report(answered = i % 16 == 0 && w >= 0) } }
        assertTrue("rate ${a.rate}", a.rate <= Scanner.CRUISE_RATE_PER_S)
        assertTrue(a.slowdowns >= 1)
        // a heavy but steady share (70%) never speeds it up either
        val b = Scanner.Adapt(start = 20.0)
        repeat(8) { repeat(b.window) { i -> b.report(answered = i % 10 < 3) } }
        assertTrue("rate ${b.rate}", b.rate <= 20.0)
        // a calm network still speeds up
        val c = Scanner.Adapt(start = 20.0)
        repeat(4) { repeat(c.window) { i -> c.report(answered = i % 20 != 0) } }
        assertTrue(c.rate > 20.0)
    }

    @Test fun masqueStageTwoWaitsLongerAndTheReserveKeepsStageOne() {
        assertTrue(Scanner.MASQUE_STAGE2_WAIT_MS >= 3000 && Scanner.MASQUE_STAGE2_TRIES >= 2)
        assertTrue(Scanner.MASQUE_STAGE2_WORKERS in 1..8 && Scanner.MASQUE_ROUND_GAP_MS >= 2000)
        // stage 2 passed nobody: the 75 that answered stage 1 still make the list and the reserve
        val alive = (1..75).map { ReserveHit("162.159.197.$it:443", 100 + it, "") }
        val (top, reserve) = EndpointStore.split(emptyList(), alive, Category.Z_H3::allows, "Z·H3")
        assertEquals(EndpointStore.TOP, top.size)
        assertEquals(25, reserve.size)
        assertEquals(75, (top.map { it.endpoint } + reserve.map { it.endpoint }).toSet().size)
        // a lossy gateway is kept too, last
        val lossy = listOf(WgScan.Hit("162.159.197.200:443", 90, 30, 67, ""))
        val (_, r2) = EndpointStore.split(lossy, alive + ReserveHit("162.159.197.200:443", 90, ""), Category.Z_H3::allows)
        assertEquals("162.159.197.200:443", r2.last().endpoint)
        // and the store saves a scan that only has stage-1 answers
        val st = EndpointStore(MapKv())
        st.save(Category.Z_H3, NetKind.WIFI, emptyList(), alive)
        assertEquals(75, st.list(Category.Z_H3, NetKind.WIFI).size + st.reserve(Category.Z_H3, NetKind.WIFI).size)
    }

    @Test fun theCrownRangesFilterTheScan() {
        val st = EndpointStore(MapKv())
        val all = EndpointPools.pools(Route.PERSONAL, Proto.WG).map { it.cidr }
        assertEquals(all, st.ranges(Category.WG))
        st.setRanges(Category.WG, listOf("188.114.97.0/24", "8.47.69.0/24"))
        assertEquals(listOf("188.114.97.0/24", "8.47.69.0/24"), st.ranges(Category.WG))
        // another list keeps all its ranges
        assertEquals(listOf("162.159.193.0/24"), st.ranges(Category.Z_WG))
        // none on means all
        st.setRanges(Category.WG, emptyList())
        assertEquals(all, st.ranges(Category.WG))
        // the core gets only the ranges left on
        val k = source("core/Kanki.kt")
        assertTrue(k.contains("filter { it.cidr in ranges }"))
    }

    // ------------------------------------------------------------ the user's own servers

    @Test fun ownServersAreKeptSelectedAndRemoved() {
        assertEquals("1.2.3.4:443", CustomServer.parse("1.2.3.4", "443"))
        assertEquals("[2606:4700::1]:2408", CustomServer.parse("[2606:4700::1]:2408"))
        assertNull(CustomServer.parse("1.2.3.4", "0"))
        assertNull(CustomServer.parse("example.com:443"))
        assertEquals("DE", CustomServer("1.2.3.4:443", "de").country)
        val st = EndpointStore(MapKv())
        // any address, even outside the pool: the user's own clean IP
        st.addCustom(Category.WG, CustomServer("45.12.1.9:2408", "DE"))
        st.select(Category.WG, NetKind.WIFI, "45.12.1.9:2408")
        assertEquals("45.12.1.9:2408", st.selected(Category.WG, NetKind.WIFI))
        // not another list's
        assertTrue(st.custom(Category.H3).isEmpty())
        st.select(Category.H3, NetKind.WIFI, "45.12.1.9:2408")
        assertNull(st.selected(Category.H3, NetKind.WIFI))
        // renamed, not repeated
        st.addCustom(Category.WG, CustomServer("45.12.1.9:2408", "TR"))
        assertEquals(listOf(CustomServer("45.12.1.9:2408", "TR")), st.custom(Category.WG))
        st.removeCustom(Category.WG, NetKind.WIFI, "45.12.1.9:2408")
        assertTrue(st.custom(Category.WG).isEmpty())
        assertNull(st.selected(Category.WG, NetKind.WIFI))
    }

    @Test fun theConnectScreenShowsTheTopCountries() {
        val hits = listOf(
            WgScan.Hit("162.159.192.1:2408", 90, 1, 0, "FRA"), WgScan.Hit("162.159.192.2:2408", 70, 1, 0, "FRA"),
            WgScan.Hit("162.159.195.1:2408", 60, 2, 0, "IST"), WgScan.Hit("188.114.96.1:2408", 95, 1, 0, "WAW"),
            WgScan.Hit("188.114.97.1:2408", 80, 2, 0, "LHR"), WgScan.Hit("188.114.99.1:2408", 50, 1, 0, ""),
        )
        val top = IpTest.topCountries(hits)
        assertEquals(listOf("TR", "DE", "GB", "PL"), top.map { it.cc })
        assertEquals(IpTest.Country("DE", "162.159.192.2:2408", 70), top[1])
        assertEquals(2, IpTest.topCountries(hits, 2).size)
    }

    // ------------------------------------------------------------ DNS

    @Test fun dnsGoesThroughTheTunnelUnlessBypassed() {
        val shecan = DnsStore.BUILT_IN.first { it.id == DnsStore.SHECAN_ID }
        assertEquals(listOf("185.51.200.1", "178.22.122.101"), shecan.servers)
        // off (the default): everything in the tunnel
        assertFalse(Options().dnsBypass)
        val off = DnsRouting.plan(shecan, bypass = false)
        assertFalse(off.bypass)
        assertEquals(listOf("0.0.0.0/0"), off.routes.map { it.toString() })
        // on: only that DNS's subnets leave
        val on = DnsRouting.plan(shecan, bypass = true)
        assertEquals(listOf("178.22.122.0/24", "185.51.200.0/24"), on.excluded.map { it.toString() })
        assertTrue(on.routes.none { r -> on.excluded.any { r.overlaps(it) } })
        assertTrue("185.51.200.1" !in on.routes.first { "8.8.8.8" in it })
        assertTrue(on.routes.any { "1.1.1.1" in it } && on.routes.any { "185.51.201.1" in it })
        // the switch is kept and reaches the service
        assertTrue(Options.fromJson(Options(dnsBypass = true).toJson()).dnsBypass)
        val svc = source("service/WarpService.kt")
        assertTrue(svc.contains("excludeRoute") && svc.contains("addRoute(\"0.0.0.0\", 0)"))
    }
}
