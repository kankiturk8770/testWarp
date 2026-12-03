package cafe.kankipro.warp.core

import android.content.Context
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import kotlinx.coroutines.runBlocking
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.annotation.Config
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.SocketTimeoutException

/** Phase 3 (0.17.0): strict pools, the scanner's false loss, two-layer storage, reserve walk, MTU, DNS. */
@RunWith(AndroidJUnit4::class)
@Config(sdk = [34])
class PhaseThreeTest {
    private val ctx: Context get() = ApplicationProvider.getApplicationContext()

    // ------------------------------------------------ WG false loss (TAI64N, port, sender)

    private fun cmp(a: ByteArray, b: ByteArray): Int {
        for (i in a.indices) {
            val d = (a[i].toInt() and 0xff) - (b[i].toInt() and 0xff)
            if (d != 0) return d
        }
        return 0
    }

    @Test fun everyStampIsLaterThanTheOneBefore() {
        val stamps = (1..5000).map { WgHello.stamp() }
        assertTrue(stamps.zipWithNext().all { (a, b) -> cmp(a, b) < 0 })
        // and close to the real clock (the engine's own handshake right after must still be later)
        val sec = stamps.last().take(8).fold(0L) { acc, b -> (acc shl 8) or (b.toLong() and 0xff) } - 0x400000000000000aL
        assertTrue(kotlin.math.abs(sec - System.currentTimeMillis() / 1000) <= 2)
    }

    @Test fun senderIndexesDoNotRepeat() {
        val s = (1..4096).map { WgHello.nextSender() }
        assertEquals(s.size, s.toSet().size)
    }

    private val cfgKeys = "[Interface]\nPrivateKey = yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=\n" +
        "[Peer]\nPublicKey = bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=\n"

    /**
     * Five samples of one gateway to a real UDP socket here: each comes from a new source port,
     * with a new sender index (bytes 4..7 of the initiation) and a later TAI64N, paced [gap] apart.
     */
    @Test fun eachSampleIsAFreshHandshake() = runBlocking {
        DatagramSocket(0, InetAddress.getLoopbackAddress()).use { server ->
            server.soTimeout = 2000
            val ep = "127.0.0.1:${server.localPort}"
            val cfg = cfgKeys + "Endpoint = $ep\n"
            val stamps = ArrayList<ByteArray>()
            val ports = ArrayList<Int>()
            val senders = ArrayList<Int>()
            val times = ArrayList<Long>()
            repeat(5) {
                assertNull(Scanner.wgHandshake(cfg, ep, 60, Scanner.WG_STAGE1_GAP_MS)) // nothing answers here
                stamps += Scanner.lastWgSent!!.stamp
                val p = DatagramPacket(ByteArray(2048), 2048)
                server.receive(p)
                times += System.currentTimeMillis()
                assertEquals(148, p.length) // a WireGuard initiation
                assertEquals(1, p.data[0].toInt())
                ports += p.port
                senders += (0 until 4).fold(0) { acc, i -> acc or ((p.data[4 + i].toInt() and 0xff) shl (8 * i)) }
                assertEquals(Scanner.lastWgSent!!.localPort, p.port)
                assertEquals(Scanner.lastWgSent!!.sender, senders.last())
            }
            assertEquals(5, ports.toSet().size)
            assertEquals(5, senders.toSet().size)
            assertTrue(stamps.zipWithNext().all { (a, b) -> cmp(a, b) < 0 })
            assertTrue(times.zipWithNext().all { (a, b) -> b - a >= Scanner.WG_STAGE1_GAP_MS - 5 })
            // no stray packets
            server.soTimeout = 100
            assertTrue(runCatching { server.receive(DatagramPacket(ByteArray(64), 64)) }.exceptionOrNull() is SocketTimeoutException)
        }
    }

    // ------------------------------------------------------------ ≤ 34% loss (2 of 3 rounds)

    @Test fun lossAboveAThirdIsNeverHealthy() {
        assertEquals(0, Scanner.summarize("a:1", listOf(10, 11, 12), 3).lossPct)
        assertEquals(33, Scanner.summarize("a:1", listOf(10, 11), 3).lossPct)
        assertEquals(66, Scanner.summarize("a:1", listOf(10), 3).lossPct)
        assertEquals(34, EndpointStore.MAX_LOSS)
        val hits = listOf(WgScan.Hit("162.159.192.1:2408", 50, 1, 40), WgScan.Hit("162.159.192.2:2408", 90, 1, 20),
            WgScan.Hit("162.159.192.3:2408", 70, 1, 0), WgScan.Hit("162.159.192.4:2408", 30, 1, 80))
        assertEquals(listOf("162.159.192.3:2408", "162.159.192.2:2408"), Scanner.healthy(hits).map { it.endpoint })
        // the sick ones go to neither layer, even when they also answered stage 1; a live one fills the top up
        val alive = listOf(ReserveHit("162.159.192.1:2408", 20, ""), ReserveHit("162.159.192.9:2408", 25, ""))
        val (top, reserve) = EndpointStore.split(hits, alive)
        assertEquals(listOf("162.159.192.3:2408", "162.159.192.2:2408", "162.159.192.9:2408"), top.map { it.endpoint })
        assertTrue(reserve.isEmpty())
    }

    // ------------------------------------------------------------ H3 blacklist

    @Test fun refusedGatewaysAreBlacklisted() {
        assertTrue(IpTest.blacklistable("handshake: gateway key does not match"))
        assertTrue(IpTest.blacklistable("tunnel did not carry a request"))
        assertTrue(IpTest.blacklistable("remote error: tls: unknown certificate"))
        assertFalse(IpTest.blacklistable("context deadline exceeded"))
        assertFalse(IpTest.blacklistable(""))
        val st = EndpointStore(MapKv())
        st.save(Category.NORMAL_H3, NetKind.WIFI, listOf(WgScan.Hit("162.159.198.1:443", 80, 1, 0), WgScan.Hit("162.159.198.2:443", 90, 1, 0)),
            listOf(ReserveHit("162.159.198.3:8443", 100, "")))
        st.drop(Category.NORMAL_H3, NetKind.WIFI, listOf("162.159.198.1:443", "162.159.198.3:8443"))
        assertEquals(listOf("162.159.198.2:443"), st.list(Category.NORMAL_H3, NetKind.WIFI).map { it.endpoint })
        assertTrue(st.reserve(Category.NORMAL_H3, NetKind.WIFI).isEmpty())
        // the base addresses (.1–.32) of the pool come first, on every port
        EndpointPools.masque199Verified = false
        val first = EndpointPools.scanTargets(Route.PERSONAL, Proto.H3, fast = false, seedIp = "162.159.198.2", rnd = kotlin.random.Random(1)).take(32 * 7)
        assertTrue(first.containsAll(EndpointPools.H3_PORTS.map { "162.159.198.1:$it" }))
        assertTrue(first.containsAll(EndpointPools.H3_PORTS.map { "162.159.198.32:$it" }))
        assertTrue(first.none { it.startsWith("162.159.198.33:") })
    }

    // ------------------------------------------------ two layers, backup, reserve walk

    @Test fun twoLayersBackupAndRestore() {
        val st = EndpointStore(MapKv())
        val c = Category.GAME_NORMAL_WG
        val hits = (1..70).map { WgScan.Hit("162.159.192.$it:2408", 40 + it, 2, if (it % 10 == 0) 40 else 0) }
        val alive = (100..250).map { ReserveHit("188.114.97.${it - 99}:1002", 100 + it, "") }
        val top = st.save(c, NetKind.WIFI, hits, alive)
        assertEquals(EndpointStore.TOP, top.size)
        assertTrue(top.all { it.lossPct <= EndpointStore.MAX_LOSS })
        val reserve = st.reserve(c, NetKind.WIFI)
        assertEquals(70 - 7 - 50 + 151, reserve.size) // overflow + alive, no sick
        assertTrue(reserve.zipWithNext().all { (a, b) -> a.rttMs <= b.rttMs })
        assertEquals(reserve.size, st.reserveCount())
        // a new scan: the old two layers to the backup, swap back with one tap
        st.save(c, NetKind.WIFI, listOf(WgScan.Hit("162.159.195.3:500", 60, 1, 0)))
        assertEquals(1, st.list(c, NetKind.WIFI).size)
        assertTrue(st.backupBytes() > 0)
        assertTrue(st.restoreBackup(c, NetKind.WIFI))
        assertEquals(top, st.list(c, NetKind.WIFI))
        assertEquals(reserve, st.reserve(c, NetKind.WIFI))
        st.clearAllBackups(); st.clearAllReserves()
        assertEquals(0, st.backupBytes())
        assertEquals(0, st.reserveCount())
    }

    @Test fun theReserveWalkPromotesTheWinnerAndDemotesTheLosers() {
        val st = EndpointStore(MapKv())
        val c = Category.NORMAL_WG
        st.save(c, NetKind.MOBILE, listOf(WgScan.Hit("162.159.192.1:2408", 60, 1, 0), WgScan.Hit("162.159.192.2:2408", 70, 1, 0)),
            (10..40).map { ReserveHit("162.159.195.$it:500", 80 + it, "") })
        // the live reserve fills the top 50 up; send those 31 back to the reserve for this walk
        assertEquals(33, st.list(c, NetKind.MOBILE).size)
        st.demote(c, NetKind.MOBILE, (10..40).map { "162.159.195.$it:500" })
        val order = Failover.order(st.selected(c, NetKind.MOBILE), st.list(c, NetKind.MOBILE), st.reserve(c, NetKind.MOBILE), c::allows)
        assertEquals(33, order.size)
        assertEquals(Failover.Source.TOP, order[0].source)
        assertEquals(Failover.Source.RESERVE, order.last().source)
        val batches = Failover.batches(order, 16)
        assertEquals(listOf(16, 16, 1), batches.map { it.size })
        // only the ones that answered the live probe go to our core, fastest first
        val rtt = mapOf("162.159.195.12:500" to 40, "162.159.192.2:2408" to 90)
        assertEquals(listOf("162.159.195.12:500", "162.159.192.2:2408"), Failover.live(batches[0], rtt))
        // .12 carried it: promoted with one sample (no loss claimed); everything handed out before it demoted
        val tried = listOf("162.159.192.1:2408", "162.159.195.12:500")
        assertEquals(listOf("162.159.192.1:2408"), Failover.losers(tried, "162.159.195.12:500"))
        st.promote(c, NetKind.MOBILE, "162.159.195.12:500", 48, "IST")
        st.demote(c, NetKind.MOBILE, Failover.losers(tried, "162.159.195.12:500"))
        val newTop = st.list(c, NetKind.MOBILE)
        assertEquals("162.159.195.12:500", newTop[0].endpoint)
        assertEquals(1, newTop[0].samples)
        assertFalse(newTop[0].lossMeasured)
        assertEquals("162.159.192.1:2408", st.reserve(c, NetKind.MOBILE).last().endpoint)
        assertTrue(st.reserve(c, NetKind.MOBILE).none { it.endpoint == "162.159.195.12:500" })
        // the hand-picked server is its own batch, tried first
        st.select(c, NetKind.MOBILE, "162.159.195.30:500")
        val o2 = Failover.order(st.selected(c, NetKind.MOBILE), st.list(c, NetKind.MOBILE), st.reserve(c, NetKind.MOBILE), c::allows)
        assertEquals(listOf("162.159.195.30:500"), Failover.batches(o2)[0].map { it.endpoint })
        // nothing twice, and a skip list is honoured
        assertEquals(o2.size, o2.map { it.endpoint }.toSet().size)
        assertTrue(Failover.order(null, emptyList(), st.reserve(c, NetKind.MOBILE), c::allows, skip = setOf("162.159.195.30:500")).none { it.endpoint == "162.159.195.30:500" })
    }

    // ------------------------------------------------ normal / gamer / Z isolation

    @Test fun sevenCategoriesEachWithItsOwnPool() {
        val wg = "162.159.192.5:2408"; val wg195 = "162.159.195.5:500"; val any = "188.114.97.3:1002"
        val z = "162.159.193.10:2408"; val h3 = "162.159.198.1:8443"; val h2 = "162.159.198.1:443"; val zh3 = "162.159.197.1:443"
        val e199 = "162.159.199.1:443"
        EndpointPools.masque199Verified = false
        for (c in listOf(Category.NORMAL_WG, Category.GAME_NORMAL_WG)) {
            assertTrue(c.allows(wg) && c.allows(wg195) && c.allows(any))
            assertFalse(c.allows(z) || c.allows(h3) || c.allows(zh3))
        }
        for (c in listOf(Category.NORMAL_H3, Category.GAME_NORMAL_H3)) {
            assertTrue(c.allows(h3) && c.allows(h2))
            assertFalse(c.allows(wg) || c.allows(z) || c.allows(zh3) || c.allows(e199) || c.allows("162.159.198.1:2408"))
        }
        assertTrue(Category.NORMAL_H2.allows(h2))
        assertFalse(Category.NORMAL_H2.allows(h3) || Category.NORMAL_H2.allows(zh3))
        assertTrue(Category.GAME_Z_WG.allows(z))
        assertFalse(Category.GAME_Z_WG.allows(wg) || Category.GAME_Z_WG.allows(any))
        assertTrue(Category.GAME_Z_H3.allows(zh3))
        assertFalse(Category.GAME_Z_H3.allows(h3) || Category.GAME_Z_H3.allows(e199))
        // 199.x only after a real MASQUE check, and never for Z
        EndpointPools.masque199Verified = true
        try {
            assertTrue(Category.NORMAL_H3.allows(e199) && Category.NORMAL_H2.allows(e199))
            assertFalse(Category.GAME_Z_H3.allows(e199))
        } finally { EndpointPools.masque199Verified = false }
        // each scan writes to its own list
        assertEquals(Category.NORMAL_WG, ScanJob.normal(Proto.WG, Transport.AMNEZIA, true).category)
        assertEquals(Category.NORMAL_H3, ScanJob.normal(Proto.H3, Transport.AMNEZIA, true).category)
        assertEquals(Category.NORMAL_H2, ScanJob.normal(Proto.H2, Transport.AMNEZIA, true).category)
        assertEquals(Category.GAME_NORMAL_WG, ScanJob.gamer(Transport.AMNEZIA, false, true).category)
        assertEquals(Category.GAME_NORMAL_H3, ScanJob.gamer(Transport.MASQUE_H3, false, true).category)
        assertEquals(Category.GAME_Z_WG, ScanJob.gamer(Transport.WIREGUARD, true, true).category)
        assertEquals(Category.GAME_Z_H3, ScanJob.gamer(Transport.MASQUE_H3, true, true).category)
        assertEquals(7, Category.entries.map { it.key }.toSet().size)
        // a list never hands out another pool's line, even if one got in
        val kv = MapKv()
        kv.put("game_z_wg@wifi", EndpointStore.encode(listOf(WgScan.Hit(wg, 50, 1, 0), WgScan.Hit(z, 60, 1, 0))))
        assertEquals(listOf(z), EndpointStore(kv).list(Category.GAME_Z_WG, NetKind.WIFI).map { it.endpoint })
    }

    @Test fun theGamerNeverReadsTheNormalUsersLastGateway() {
        // the normal user's last gateway
        Kanki.remember(ctx, Transport.AMNEZIA, "188.114.97.3:1002")
        assertEquals("188.114.97.3:1002", Kanki.remembered(ctx, Transport.AMNEZIA))
        // the gamer's config turns the core's own gateway memory off, so the chosen server is the one used
        val g = Kanki.gameConfig(ctx, Options(gamer = true, gameTransport = Transport.AMNEZIA), 9, listOf("162.159.192.7:2408"), Kanki.WG)
        assertFalse(g.getBoolean("remember"))
        assertEquals("162.159.192.7:2408", g.getJSONArray("peers").getString(0))
        assertEquals(1, g.getJSONArray("peers").length())
        assertTrue(Kanki.config(ctx, Options(), 9, listOf("162.159.192.7:2408")).optBoolean("remember", true))
        // selections are per list and per network
        val st = EndpointStore(MapKv())
        st.select(Category.GAME_NORMAL_WG, NetKind.WIFI, "162.159.192.7:2408")
        assertNull(st.selected(Category.NORMAL_WG, NetKind.WIFI))
        assertNull(st.selected(Category.GAME_NORMAL_WG, NetKind.MOBILE))
        assertNull(st.selected(Category.GAME_Z_WG, NetKind.WIFI))
        st.select(Category.GAME_Z_WG, NetKind.WIFI, "162.159.192.7:2408") // not Z's pool: refused
        assertNull(st.selected(Category.GAME_Z_WG, NetKind.WIFI))
    }

    @Test fun theAmneziaLevelIsRememberedPerModeAndNetwork() {
        val kv = MapKv()
        val m = AwgMemory(kv)
        m.put(true, NetKind.WIFI, "junk")
        m.put(false, NetKind.WIFI, "plain") // nothing learnt
        assertEquals("junk", m.get(true, NetKind.WIFI))
        assertNull(m.get(false, NetKind.WIFI))
        assertNull(m.get(true, NetKind.MOBILE))
        val full = JSONObject().put("jc", 4).put("i", org.json.JSONArray(listOf("<b 0x01>")))
        assertFalse(AwgMemory.apply(full, "junk")!!.has("i"))
        assertTrue(AwgMemory.apply(full, "full")!!.has("i"))
        assertTrue(AwgMemory.apply(full, null)!!.has("i"))
        m.forget(true, NetKind.WIFI)
        assertNull(m.get(true, NetKind.WIFI))
    }

    // ------------------------------------------------------------ MTU

    @Test fun theTunIsNeverUnder1280() {
        for (t in Transport.entries) for (m in Options.MTU_CHOICES + listOf(576, 1000, 1180)) {
            val o = Options(mtu = m)
            assertTrue("$t $m", o.tunMtu(t) >= 1280)
        }
        // inside two layers the inner tunnel is 1180, the TUN itself stays 1280
        for (t in listOf(Transport.GOOL, Transport.MIM)) {
            assertEquals(1180, Options(mtu = 1420).mtuFor(t))
            assertEquals(1280, Options(mtu = 1420).tunMtu(t))
        }
        assertEquals(1420, Options(mtu = 1420).tunMtu(Transport.AMNEZIA))
        assertEquals(1280, Options().tunMtu(Transport.MASQUE_H2))
    }

    @Test fun oneMtuForEveryMode() {
        assertEquals(listOf(0, 1280, 1360, 1420), Options.MTU_CHOICES)
        val o = Options(mtu = 1360)
        assertEquals(1360, o.mtuFor(o.gameTransport))
        val g = Kanki.gameConfig(ctx, Options(gamer = true, mtu = 1360, gameTransport = Transport.WIREGUARD), 9, emptyList(), Kanki.WG)
        assertEquals(1360, g.getInt("mtu"))
        // the old separate gamer MTU is gone from storage
        assertFalse(JSONObject(Options().toJson()).has("gameMtu"))
        assertEquals(0, Options.fromJson("{\"mtu\":1100,\"gameMtu\":1420}").mtu)
    }

    @Test fun quicV2IsOffByDefaultAndForAnOlderSave() {
        assertFalse(Options().quicV2)
        assertFalse(Options.fromJson("{\"quicV2\":true}").quicV2)
        assertTrue(Options.fromJson(Options(quicV2 = true).toJson()).quicV2) // a later manual choice stays
        assertFalse(Kanki.config(ctx, Options(), 9, emptyList()).getBoolean("quic_v2"))
    }

    // ------------------------------------------------------- settings reach our core

    @Test fun antiFilterSettingsReachOurCore() {
        val j = Kanki.config(ctx, Options(transport = Transport.MASQUE_H2, frag = Frag.TINY, noize = Noize.GFW, sni = Sni.WARP, ech = true,
            fragMode = FragMode.BOTH, tlsPrint = TlsPrint.FIREFOX), 9, listOf("162.159.198.2:443"))
        assertTrue(j.getBoolean("fragment"))
        assertEquals("1-5", j.getString("frag_size"))
        assertEquals("both", j.getString("frag_mode"))
        assertEquals("gfw", j.getString("noize"))
        assertEquals("consumer-masque.cloudflareclient.com", j.getString("sni"))
        assertTrue(j.getBoolean("ech"))
        assertEquals("firefox", j.getJSONObject("tls").getString("profile"))
        assertEquals("162.159.198.2:443", j.getJSONArray("peers").getString(0))
        // Iran mode cuts in 40-byte pieces 10 ms apart
        val ir = Kanki.config(ctx, Options(iran = true, transport = Transport.MASQUE_H2), 9, emptyList())
        assertEquals("40", ir.getString("frag_size"))
        assertEquals("10", ir.getString("frag_delay"))
        // the gamer: no fragmenting, no MASQUE junk
        val g = Kanki.gameConfig(ctx, Options(gamer = true, frag = Frag.TINY), 9, emptyList(), Kanki.WG)
        assertFalse(g.has("fragment") || g.has("noize"))
    }

    @Test fun onlyOurCoreIsLeft() {
        // Psiphon and the old core are gone: every transport is ours, and old settings still read
        assertEquals(6, Transport.entries.size)
        assertTrue(Transport.entries.all { Kanki.handles(it) && Kanki.files(it).isNotEmpty() })
        assertEquals(Transport.AMNEZIA, Options.fromJson("{\"transport\":\"PSIPHON\",\"psiphonRegion\":\"DE\"}").transport)
        assertTrue(Options.IRAN.none { it.name == "PSIPHON" })
        // the old gamer engine (amneziawg-android, a second Go runtime) is not in the app any more
        for (gone in listOf("cafe.kankipro.warp.core.GameEngine", "org.amnezia.awg.backend.GoBackend", "com.zaneschepke.hevtunnel.TProxyService"))
            assertTrue(gone, runCatching { Class.forName(gone) }.isFailure)
    }

    // ------------------------------------------------------------ network switch

    @Test fun aNetworkSwitchCountsOnceItSettles() {
        val sw = NetSwitch(1500)
        assertFalse(sw.observe("wifi-1", 0, 0))       // the first is the one the tunnel runs on
        assertFalse(sw.observe("wifi-1", 0, 5000))
        assertFalse(sw.observe(null, 6000, 6000))     // nothing in between: not a switch
        assertFalse(sw.observe("cell-1", 6000, 6500)) // too fresh
        assertTrue(sw.observe("cell-1", 6000, 7600))  // settled: rebind
        assertFalse(sw.observe("cell-1", 6000, 9000)) // once
        assertFalse(sw.observe("wifi-1", 9000, 9100))
        assertTrue(sw.observe("wifi-1", 9000, 11000))
    }

    // ------------------------------------------------------------ DNS

    @Test fun dnsIsCheckedAndReachesTheCore() {
        assertNull(DnsStore.problem("خانه", "9.9.9.9", "2620:fe::fe"))
        assertNull(DnsStore.problem("x", "2001:4860:4860::8888", ""))
        assertNotNull(DnsStore.problem("", "9.9.9.9", ""))
        assertNotNull(DnsStore.problem("x", "9.9.9", ""))
        assertNotNull(DnsStore.problem("x", "256.1.1.1", ""))
        assertNotNull(DnsStore.problem("x", "9.9.9.9", "2001:::1"))
        assertNotNull(DnsStore.problem("x", "9.9.9.9", "9.9.9.9"))
        assertEquals(listOf("Cloudflare", "AdGuard", "شکن", "الکترو"), DnsStore.BUILT_IN.map { it.name })
        // the chosen servers go to the core's «dns», the gamer's too
        val shecan = Kanki.config(ctx, Options(dnsId = "shecan"), 9, emptyList()).getJSONArray("dns")
        assertEquals(listOf("178.22.122.100", "185.51.200.2"), (0 until shecan.length()).map { shecan.getString(it) })
        val mine = DnsStore(SharedPrefsKv.of(ctx)).add("خودم", "9.9.9.9", "149.112.112.112").getOrThrow()
        val g = Kanki.gameConfig(ctx, Options(gamer = true, dnsId = mine.id), 9, emptyList(), Kanki.WG).getJSONArray("dns")
        assertEquals(listOf("9.9.9.9", "149.112.112.112"), (0 until g.length()).map { g.getString(it) })
    }
}
