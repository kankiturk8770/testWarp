package cafe.kankipro.warp.core

import kotlinx.coroutines.delay
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.util.concurrent.atomic.AtomicInteger
import kotlin.random.Random

class PhaseOneTest {
    // ------------------------------------------------------------ EndpointPools

    @Test fun eachRouteAndTunnelHasOnlyItsOwnRanges() {
        assertTrue(EndpointPools.allows(Route.PERSONAL, Proto.WG, "162.159.192.5:2408"))
        assertTrue(EndpointPools.allows(Route.PERSONAL, Proto.WG, "162.159.195.200:4500"))
        assertTrue(EndpointPools.allows(Route.PERSONAL, Proto.WG, "188.114.99.4:8854"))
        // the anycast ports belong to the anycast range only
        assertFalse(EndpointPools.allows(Route.PERSONAL, Proto.WG, "162.159.192.5:8854"))
        assertFalse(EndpointPools.allows(Route.PERSONAL, Proto.WG, "188.114.100.1:2408"))
        // no crossing between tunnels or accounts
        assertFalse(EndpointPools.allows(Route.PERSONAL, Proto.WG, "162.159.193.10:2408"))
        assertFalse(EndpointPools.allows(Route.ZERO_TRUST, Proto.WG, "162.159.192.5:2408"))
        assertTrue(EndpointPools.allows(Route.ZERO_TRUST, Proto.WG, "162.159.193.10:2408"))
        assertTrue(EndpointPools.allows(Route.PERSONAL, Proto.H3, "162.159.198.1:8095"))
        assertFalse(EndpointPools.allows(Route.PERSONAL, Proto.H2, "162.159.198.1:8443"))
        assertTrue(EndpointPools.allows(Route.PERSONAL, Proto.H2, "162.159.198.1:443"))
        assertFalse(EndpointPools.allows(Route.PERSONAL, Proto.H3, "162.159.197.1:443"))
        assertTrue(EndpointPools.allows(Route.ZERO_TRUST, Proto.H3, "162.159.197.1:4443"))
        assertTrue(EndpointPools.allows(Route.ZERO_TRUST, Proto.H2, "162.159.197.1:443"))
        assertFalse(EndpointPools.allows(Route.ZERO_TRUST, Proto.H2, "162.159.198.1:443"))
        assertEquals(53, EndpointPools.ANYCAST_PORTS.size)
        assertEquals(4, Pool("188.114.96.0/22", listOf(1)).subnets.size)
    }

    @Test fun theSampleComesOnlyFromThePoolSeedFirst() {
        for (route in Route.entries) for (proto in Proto.entries) {
            val s = EndpointPools.stratified(route, proto, 500, rnd = Random(7))
            assertTrue("$route $proto", s.all { EndpointPools.allows(route, proto, it) })
            assertEquals(s.size, s.toSet().size)
        }
        val seeded = EndpointPools.stratified(Route.ZERO_TRUST, Proto.WG, 50, seedIp = "162.159.193.10", rnd = Random(1))
        assertEquals(listOf("162.159.193.10:2408", "162.159.193.10:500", "162.159.193.10:1701", "162.159.193.10:4500"), seeded.take(4))
        // never more than asked, never more than the pool
        assertEquals(EndpointPools.size(Route.PERSONAL, Proto.H2), EndpointPools.stratified(Route.PERSONAL, Proto.H2, 100_000).size)
    }

    @Test fun theQuickSampleTouchesEverySubnetAndPortEvenly() {
        val s = EndpointPools.stratified(Route.PERSONAL, Proto.WG, 600, rnd = Random(3))
        val subnets = s.map { it.substringBeforeLast('.') }.toSet()
        assertEquals(setOf("162.159.192", "162.159.195", "188.114.96", "188.114.97", "188.114.98", "188.114.99"), subnets)
        // each of the three ranges gets a third
        val perPool = s.groupBy { ep -> listOf("162.159.192", "162.159.195").firstOrNull { ep.startsWith(it) } ?: "anycast" }
        assertTrue(perPool.values.all { it.size in 195..205 })
        // every anycast port is in, and evenly: 4 subnets × 53 ports = 212 strata for 200 picks, at most one each
        val anycast = s.filter { it.startsWith("188.114.") }
        assertTrue(anycast.groupBy { it.substringBeforeLast('.') + ":" + it.substringAfterLast(':') }.values.all { it.size == 1 })
        val wg = s.filter { it.startsWith("162.159.192.") }.groupBy { it.substringAfterLast(':').toInt() }
        assertEquals(EndpointPools.WG_PORTS.toSet(), wg.keys)
        assertTrue(wg.values.map { it.size }.let { it.max() - it.min() <= 1 })
    }

    // -------------------------------------------------------------- Scanner

    @Test fun rankingIsNoLossThenRoundTripThenJitter() {
        val hits = listOf(
            WgScan.Hit("a:1", 40, 2, 20), WgScan.Hit("b:1", 90, 1, 0), WgScan.Hit("c:1", 70, 9, 0),
            WgScan.Hit("d:1", 70, 3, 0), WgScan.Hit("e:1", 30, 0, 40),
        )
        assertEquals(listOf("d:1", "c:1", "b:1", "e:1", "a:1"), Scanner.rank(hits).map { it.endpoint })
        // deterministic: the same whatever the input order
        assertEquals(Scanner.rank(hits), Scanner.rank(hits.reversed()))
    }

    @Test fun stageOneKeepsToFortyWorkersAndCountsEveryProbe() = runBlocking {
        val live = AtomicInteger()
        val peak = AtomicInteger()
        val eps = (1..200).map { "10.0.0.$it:1" }
        var last = 0
        val got = Scanner.stage1(eps, workers = 100, onEach = { d, _ -> last = maxOf(last, d) }) { ep ->
            peak.accumulateAndGet(live.incrementAndGet(), ::maxOf)
            delay(5)
            live.decrementAndGet()
            ep.substringAfterLast('.').substringBefore(':').toInt().takeIf { it % 2 == 0 }
        }
        assertTrue(peak.get() <= Scanner.MAX_WORKERS)
        assertEquals(100, got.size)
        assertEquals(200, last)
    }

    @Test fun stageTwoMeasuresFiveSamples() = runBlocking {
        val n = AtomicInteger()
        val hits = Scanner.stage2(listOf("x:1", "y:1")) { ep -> if (ep == "y:1" && n.incrementAndGet() % 5 == 0) null else 50 }
        assertEquals(listOf("x:1", "y:1"), hits.map { it.endpoint })
        assertEquals(20, hits[1].lossPct)
        assertEquals(0, hits[0].lossPct)
        assertEquals(listOf("162.159.192.3:500", "162.159.195.1:2408", "162.159.192.1:2408"),
            EndpointScan.pickForStage2(mapOf("162.159.192.1:2408" to 60, "162.159.192.3:500" to 40, "162.159.195.1:2408" to 90), 3))
    }

    @Test fun quicVersionNegotiationIsReadAsTheRfcSays() {
        val (pkt, dcid, scid) = Scanner.quicProbePacket()
        assertEquals(1200, pkt.size)
        assertEquals(0xC0, pkt[0].toInt() and 0xC0)
        // a server's answer: long header, version 0, our ids swapped, then its versions
        val vn = byteArrayOf(0x80.toByte(), 0, 0, 0, 0, 8) + scid + byteArrayOf(8) + dcid + byteArrayOf(0, 0, 0, 1, 0x6b, 0x33, 0x43, 0xcf.toByte())
        assertTrue(Scanner.isVersionNegotiation(vn, dcid, scid))
        assertFalse(Scanner.isVersionNegotiation(vn, scid, dcid))
        assertFalse(Scanner.isVersionNegotiation(vn.copyOf(vn.size - 2), dcid, scid))
        val notVn = vn.copyOf().also { it[4] = 1 }
        assertFalse(Scanner.isVersionNegotiation(notVn, dcid, scid))
    }

    @Test fun theMasqueCertificateIsReadFromTheIdentityFile() {
        val toml = "device_id = \"d\"\ncert_pem = \"\"\"\n-----BEGIN CERTIFICATE-----\nQUJD\nREVG\n-----END CERTIFICATE-----\n\"\"\"\n" +
            "key_pem = \"-----BEGIN PRIVATE KEY-----\\nR0hJ\\n-----END PRIVATE KEY-----\\n\"\n"
        val c = Scanner.clientCert(toml)!!
        assertEquals("QUJDREVG", c.certPem)
        assertEquals("R0hJ", c.keyPem)
        assertNull(Scanner.clientCert("device_id = \"d\""))
        assertEquals("162.159.193.10", WarpWg.parse("wg_private_key = \"a\"\nwg_peer_public_key = \"b\"\nassigned_endpoint = \"162.159.193.10\"\n")!!.assigned)
    }

    // ------------------------------------------------------------------ DNS

    @Test fun ipLiteralsAreCheckedStrictly() {
        listOf("1.1.1.1", "94.140.14.14", "178.22.122.100", "255.254.0.1").forEach { assertTrue(it, IpCheck.isIpv4(it)) }
        listOf("1.1.1", "1.1.1.1.1", "01.1.1.1", "256.1.1.1", "1.1.1.-1", "a.b.c.d", "1..1.1", " 1.1.1.1", "").forEach { assertFalse(it, IpCheck.isIpv4(it)) }
        listOf("0.1.2.3", "127.0.0.1", "224.0.0.1", "255.255.255.255").forEach { assertFalse(it, IpCheck.isUsableIpv4(it)) }
        listOf("2606:4700:4700::1111", "2a10:50c0::ad1:ff", "::ffff:1.2.3.4", "fe80::1", "1:2:3:4:5:6:7:8", "1::", "2001:db8::1:0:0:1")
            .forEach { assertTrue(it, IpCheck.isIpv6(it)) }
        listOf("1:2:3:4:5:6:7:8:9", "1::2::3", "12345::1", "g::1", "1:2:3", ":::1", "fe80::1%wlan0", "1.2.3.4", "2001:db8::1.2.3", "1:2:3:4:5:6:7::8")
            .forEach { assertFalse(it, IpCheck.isIpv6(it)) }
        listOf("::", "::1", "ff02::1").forEach { assertFalse(it, IpCheck.isUsableIpv6(it)) }
        assertEquals(16, IpCheck.ipv6Bytes("::ffff:1.2.3.4")!!.size)
        assertEquals(0x01, IpCheck.ipv6Bytes("::ffff:1.2.3.4")!![12].toInt())
    }

    @Test fun dnsProfilesBuiltInAndCustomCrud() {
        val st = DnsStore(MapKv())
        assertEquals(listOf("Cloudflare", "AdGuard", "شکن", "الکترو"), st.all().map { it.name })
        assertEquals(listOf("178.22.122.100", "185.51.200.2"), st.byId("shecan").servers)
        assertEquals(listOf("78.157.42.100", "78.157.42.101"), st.byId("electro").servers)
        assertTrue(st.add("بد", "1.1.1", "").isFailure)
        assertTrue(st.add("بد", "8.8.8.8", "8.8.8.8").isFailure)
        assertTrue(st.add("", "8.8.8.8", "").isFailure)
        val g = st.add("گوگل", "8.8.8.8", "2001:4860:4860::8888").getOrThrow()
        assertEquals(listOf("8.8.8.8", "2001:4860:4860::8888"), st.byId(g.id).servers)
        assertTrue(st.update(g.id, "Google", "8.8.4.4", "").isSuccess)
        assertEquals(listOf("8.8.4.4"), st.byId(g.id).servers)
        assertTrue(st.update("cloudflare", "x", "9.9.9.9", "").isFailure)
        assertFalse(st.delete("adguard"))
        assertTrue(st.delete(g.id))
        assertEquals("cloudflare", st.byId(g.id).id)
    }

    @Test fun theChosenDnsReachesTheCoreAndOldSettingsCarryOver() {
        val a = Options(transport = Transport.WIREGUARD).toArgs("/x/i.toml", listOf("178.22.122.100", "185.51.200.2"))
        assertEquals("178.22.122.100,185.51.200.2", a[a.indexOf("--dns") + 1])
        assertTrue("--dns" !in Options().toArgs("/x/i.toml"))
        assertEquals("adguard", Options.fromJson("{\"dns\":\"ADGUARD\"}").dnsId)
        assertEquals("u-1", Options.fromJson(Options(dnsId = "u-1").toJson()).dnsId)
        val t = Options(transport = Transport.MASQUE_H3, team = "acme").toArgs("/x/i.toml")
        assertEquals("acme", t[t.indexOf("--team") + 1])
    }

    // -------------------------------------------------------------- storage

    private fun hit(n: Int, loss: Int = 0) = WgScan.Hit("162.159.192.$n:2408", 100 - n % 50, n % 7, loss, "FRA")

    @Test fun aNewScanPushesTheOldListToTheBackup() {
        val kv = MapKv()
        val st = EndpointStore(kv)
        val first = st.save(Category.NORMAL_WG, NetKind.WIFI, (1..60).map { hit(it) })
        assertEquals(EndpointStore.MAX, first.size)
        assertEquals(first, st.list(Category.NORMAL_WG, NetKind.WIFI))
        assertTrue(st.backup(Category.NORMAL_WG, NetKind.WIFI).isEmpty())
        val second = st.save(Category.NORMAL_WG, NetKind.WIFI, listOf(hit(200), hit(201, loss = 20)))
        assertEquals(listOf("162.159.192.200:2408", "162.159.192.201:2408"), second.map { it.endpoint })
        assertEquals(first, st.backup(Category.NORMAL_WG, NetKind.WIFI))
        // other categories and networks are their own
        assertTrue(st.list(Category.NORMAL_WG, NetKind.MOBILE).isEmpty())
        assertTrue(st.list(Category.GAME_Z, NetKind.WIFI).isEmpty())
        // an empty scan changes nothing
        st.save(Category.NORMAL_WG, NetKind.WIFI, emptyList())
        assertEquals(second, st.list(Category.NORMAL_WG, NetKind.WIFI))
        // restore swaps, so it can be undone
        assertTrue(st.restoreBackup(Category.NORMAL_WG, NetKind.WIFI))
        assertEquals(first, st.list(Category.NORMAL_WG, NetKind.WIFI))
        assertEquals(second, st.backup(Category.NORMAL_WG, NetKind.WIFI))
        st.clearBackup(Category.NORMAL_WG, NetKind.WIFI)
        assertFalse(st.restoreBackup(Category.NORMAL_WG, NetKind.WIFI))
        st.clearCategory(Category.NORMAL_WG, NetKind.WIFI)
        assertTrue(st.list(Category.NORMAL_WG, NetKind.WIFI).isEmpty())
        // a few kilobytes at most
        assertTrue(kv.keys().sumOf { kv.get(it)!!.length } < 4096)
    }

    @Test fun everyFieldSurvivesAndTheOldPileIsMigrated() {
        val h = WgScan.Hit("162.159.198.1:443", 55, 2, 0, "IST", Proto.H3, zt = true, loc = "TR")
        assertEquals(listOf(h), EndpointStore.decode(EndpointStore.encode(listOf(h))))
        val kv = MapKv()
        kv.put("game:wifi", (1..300).joinToString("\n") { "162.159.192.${it % 250 + 1}:2408,${it},1,0,FRA" } + "\n162.159.198.1:500,10,1,0,VIE")
        kv.put("game:cell:Turkcell", "188.114.97.3:1002,80,2,0,IST")
        val st = EndpointStore(kv)
        st.migrateLegacy()
        assertTrue(kv.keys().none { it.startsWith("game:") })
        val wifi = st.list(Category.GAME_NORMAL, NetKind.WIFI)
        assertEquals(EndpointStore.MAX, wifi.size)
        assertTrue(wifi.none { it.endpoint.startsWith("162.159.198.") }) // not a WireGuard pool address
        assertEquals("188.114.97.3:1002", st.best(Category.GAME_NORMAL, NetKind.MOBILE)!!.endpoint)
    }

    // ------------------------------------------------------------ connection

    @Test fun mtuIsAutomaticPerLayerOrTheUsersOwn() {
        assertEquals(1280, Options().mtuFor(Transport.AMNEZIA))
        assertEquals(1280, Options().mtuFor(Transport.MASQUE_H3))
        assertEquals(1180, Options().mtuFor(Transport.GOOL))
        assertEquals(1180, Options().mtuFor(Transport.MIM))
        assertEquals(1420, Options(mtu = 1420).mtuFor(Transport.GOOL))
        val chain = Options.chain(Options(transport = Transport.WIREGUARD), Transport.GOOL)
        assertEquals(1180, Options.chainMtu(chain))
        assertEquals(1380, Options.fromJson(Options(mtu = 1380).toJson()).mtu)
    }

    @Test fun smartFallbackPinsTheSavedBestAndKeepsTheCoresScanAsBackup() {
        val saved = mapOf(Transport.MASQUE_H2 to "162.159.198.7:443", Transport.WIREGUARD to "162.159.192.9:2408")
        val c = Options.chain(Options(transport = Transport.WIREGUARD), null) { saved[it] }
        assertEquals(listOf(Transport.WIREGUARD, Transport.WIREGUARD, Transport.MASQUE_H2), c.map { it.transport })
        assertEquals("162.159.192.9:2408", c[0].pins[Transport.WIREGUARD])
        assertNull(c[1].pins[Transport.WIREGUARD])
        assertEquals("162.159.198.7:443", c[2].pins[Transport.MASQUE_H2])
        // the user's own pin stays theirs
        val own = Options(transport = Transport.WIREGUARD, pins = mapOf(Transport.WIREGUARD to "188.114.97.3:1002"))
        assertEquals("188.114.97.3:1002", Options.chain(own, null) { saved[it] }[0].pins[Transport.WIREGUARD])
        // the gamer mode takes MASQUE over QUIC
        assertEquals(Transport.MASQUE_H3, Options.fromJson(Options(gameTransport = Transport.MASQUE_H3).toJson()).gameTransport)
        assertEquals(Transport.AMNEZIA, Options.fromJson(Options(gameTransport = Transport.GOOL).toJson()).gameTransport)
    }

    @Test fun amneziaToCloudflareChangesOnlyTheJunkAndSignatures() {
        val id = WarpWg.parse("wg_private_key = \"yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=\"\nwg_peer_public_key = \"bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=\"\nipv4 = \"172.16.0.2\"\n")!!
        val cfg = id.config("162.159.192.1:2408", disguise = true, mtu = 1280, dns = listOf("178.22.122.100", "185.51.200.2"))
        assertTrue("Jc = " in cfg && "Jmin = " in cfg && "Jmax = " in cfg && "I1 = " in cfg)
        // headers stay WireGuard's own types, no size padding
        assertTrue((1..4).all { "H$it = $it\n" in cfg })
        assertTrue("S1" !in cfg && "S2" !in cfg)
        assertTrue("MTU = 1280" in cfg && "DNS = 178.22.122.100, 185.51.200.2" in cfg)
    }

    @Test fun everyDataCentreHasAPersianCityAndCountry() {
        for ((colo, cc) in Colos.COUNTRY) {
            assertTrue("city of $colo", Colos.NAMES.containsKey(colo))
            assertTrue("country $cc", Colos.COUNTRY_NAMES.containsKey(cc))
        }
        // a data centre the list lacks still gets its country from the trace
        assertEquals("NZ", WgScan.Hit("x:1", 1, 1, 0, "AKL", loc = "nz").country)
    }
}
