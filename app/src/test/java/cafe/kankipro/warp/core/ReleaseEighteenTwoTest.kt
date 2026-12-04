package cafe.kankipro.warp.core

import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.delay
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.time.LocalDateTime
import java.util.concurrent.atomic.AtomicInteger
import kotlin.coroutines.EmptyCoroutineContext
import kotlin.random.Random

/** 0.18.2: every official port scanned, paced stage 1, round-robin stage 2, the top 50 filled, .txt in and out, progress and ETA. */
@OptIn(ExperimentalCoroutinesApi::class)
class ReleaseEighteenTwoTest {
    private fun ports(t: List<String>) = t.map { it.substringAfterLast(':').toInt() }.toSet()
    private fun ips(t: List<String>) = t.map { it.substringBeforeLast(':') }.toSet()

    // ------------------------------------------------ 1. every official port, full and quick

    @Test fun aFullZWireGuardScanIsEveryAddressOnEveryPort() {
        val t = EndpointPools.scanTargets(Route.ZERO_TRUST, Proto.WG, fast = false, seedIp = "162.159.193.10", rnd = Random(1))
        assertEquals(254 * 54, t.size)
        assertEquals(254 * 54, t.toSet().size)
        for (p in EndpointPools.WG_PORTS) assertEquals("port $p", 254, t.count { it.endsWith(":$p") })
        // the team's own gateway first, on all 54 ports (the priority seven first)
        assertEquals(EndpointPools.WG_PORTS.map { "162.159.193.10:$it" }, t.take(54))
        // then every address on the priority seven before any other port
        val head = t.drop(54).take(253 * 7)
        assertTrue(head.all { it.substringAfterLast(':').toInt() in EndpointPools.WG_PRIORITY })
        assertTrue(t.all { Category.GAME_Z_WG.allows(it) })
    }

    @Test fun aFullZMasqueScanIsEveryAddressOnAllSevenPortsBaseFirst() {
        val t = EndpointPools.scanTargets(Route.ZERO_TRUST, Proto.H3, fast = false, seedIp = "162.159.197.77", rnd = Random(2))
        assertEquals(1778, t.size)
        assertEquals(254 * 7, t.toSet().size)
        for (p in EndpointPools.MASQUE_PORTS) assertEquals(254, t.count { it.endsWith(":$p") })
        // assigned_endpoint first, then .1 to .32, every port of each
        assertEquals(EndpointPools.MASQUE_PORTS.map { "162.159.197.77:$it" }, t.take(7))
        val head = t.take(33 * 7)
        assertEquals((listOf(77) + (1..32)).map { "162.159.197.$it" }.toSet(), ips(head))
        assertTrue(t.all { Category.GAME_Z_H3.allows(it) })
    }

    @Test fun aFullPersonalScanCoversBothSlash24sAndTheWholeAnycastRange() {
        val wg = EndpointPools.scanTargets(Route.PERSONAL, Proto.WG, fast = false, rnd = Random(3))
        assertEquals(12 * 254 * 2, wg.size)
        for (r in EndpointPools.PERSONAL_WG_RANGES) {
            val sub = r.substringBeforeLast('.')
            val mine = wg.filter { it.startsWith("$sub.") }
            // every address of the /24, twice: a priority port and one of the other 47
            assertEquals(254, ips(mine).size)
            assertEquals(EndpointPools.WG_PORTS.toSet(), ports(mine))
        }
        assertTrue(wg.all { Category.NORMAL_WG.allows(it) })
        // the ranges take turns: a scan stopped early has touched all twelve
        val early = wg.take(24)
        assertEquals(12, early.map { it.substringBeforeLast('.') }.toSet().size)

        val h3 = EndpointPools.scanTargets(Route.PERSONAL, Proto.H3, fast = false, rnd = Random(4))
        assertEquals(254 * 7, h3.size)
        assertEquals(EndpointPools.MASQUE_PORTS.toSet(), ports(h3))
        assertTrue(h3.all { it.startsWith("162.159.198.") })
        val h2 = EndpointPools.scanTargets(Route.PERSONAL, Proto.H2, fast = false, rnd = Random(5))
        assertEquals(254 * 7, h2.size)
        assertEquals(EndpointPools.MASQUE_PORTS.toSet(), ports(h2))
        assertTrue(h2.all { it.startsWith("162.159.198.") })
    }

    @Test fun aQuickScanKeepsEveryOfficialPort() {
        val z = EndpointPools.scanTargets(Route.ZERO_TRUST, Proto.WG, fast = true, seedIp = "162.159.193.10", rnd = Random(6))
        assertTrue(z.size >= 40)
        assertTrue(ips(z).size >= 10)
        // each of those addresses on every one of the four quick ports
        assertEquals(EndpointPools.ZT_QUICK_PORTS.toSet(), ports(z))
        for (ip in ips(z)) for (p in EndpointPools.ZT_QUICK_PORTS) assertTrue("$ip:$p", "$ip:$p" in z)
        assertTrue("162.159.193.10" in ips(z))

        val zh3 = EndpointPools.scanTargets(Route.ZERO_TRUST, Proto.H3, fast = true, seedIp = null, rnd = Random(7))
        assertEquals(36 * 7, zh3.size) // 252 probes: .1 to .36 on all seven ports
        assertEquals((1..36).map { "162.159.197.$it" }.toSet(), ips(zh3))
        for (p in EndpointPools.MASQUE_PORTS) assertEquals(36, zh3.count { it.endsWith(":$p") })

        val wg = EndpointPools.scanTargets(Route.PERSONAL, Proto.WG, fast = true, rnd = Random(8))
        assertEquals(EndpointPools.WG_PORTS.toSet(), ports(wg))
        assertTrue(wg.size in 300..500)
        for (s in 96..99) assertEquals(EndpointPools.WG_PRIORITY.toSet(), ports(wg.filter { it.startsWith("188.114.$s.") }).intersect(EndpointPools.WG_PRIORITY.toSet()))
        assertTrue(wg.all { Category.NORMAL_WG.allows(it) })
    }

    @Test fun noPoolEverLendsAnAddressToAnotherList() {
        for (c in Category.entries) for (fast in listOf(true, false)) {
            val t = EndpointPools.scanTargets(c.route, c.proto, fast, rnd = Random(9))
            assertTrue(c.key, t.all { c.allows(it) })
            val prefix = when {
                c.route == Route.ZERO_TRUST && c.proto == Proto.WG -> listOf("162.159.193.")
                c.route == Route.ZERO_TRUST -> listOf("162.159.197.")
                c.proto == Proto.WG -> listOf("162.159.192.", "162.159.195.", "162.159.204.", "188.114.", "8.6.112.", "8.34.208.", "8.35.211.", "8.39.125.", "8.47.69.")
                else -> listOf("162.159.198.")
            }
            assertTrue(c.key, t.all { ep -> prefix.any { ep.startsWith(it) } })
        }
    }

    // ------------------------------------------------ 2. pacing, round-robin, the top 50 filled

    @Test fun thePacerSendsEvenlyAndNeverInABurst() = runTest {
        val pacer = Scanner.Pacer(28.0) { testScheduler.currentTime }
        val times = ArrayList<Long>()
        repeat(57) { pacer.acquire(); times += testScheduler.currentTime }
        assertEquals(36L, pacer.intervalMs)
        assertTrue(times.zipWithNext().all { (a, b) -> b - a >= pacer.intervalMs })
        assertEquals(56 * 36L, times.last() - times.first())
    }

    @Test fun stageOneHoldsAtMostTwentyFourAndThePace() = runTest {
        val live = AtomicInteger()
        val peak = AtomicInteger()
        val sends = ArrayList<Long>()
        val pacer = Scanner.Pacer(Scanner.RATE_PER_S) { testScheduler.currentTime }
        val eps = (1..300).map { "162.159.193.${it % 254 + 1}:${listOf(2408, 500, 1701, 4500)[it % 4]}" }.distinct()
        val got = Scanner.stage1(eps, Scanner.SCAN_WORKERS, pacer = pacer, context = EmptyCoroutineContext) { ep ->
            synchronized(sends) { sends += testScheduler.currentTime }
            peak.accumulateAndGet(live.incrementAndGet(), ::maxOf)
            // silent addresses wait the whole timeout, the others answer after 80 ms
            val silent = ep.hashCode() % 3 == 0
            delay(if (silent) Scanner.PROBE_TIMEOUT_MS.toLong() else 80)
            live.decrementAndGet()
            if (silent) null else 80
        }
        assertTrue("peak ${peak.get()}", peak.get() <= 24)
        assertEquals(eps.count { it.hashCode() % 3 != 0 }, got.size)
        val sorted = sends.sorted()
        assertTrue(sorted.zipWithNext().all { (a, b) -> b - a >= 35 })
    }

    @Test fun stageTwoIsRoundRobinWithTwoSecondsPerEndpoint() = runTest {
        val sent = ArrayList<Scanner.Sent>()
        val eps = (1..40).map { "162.159.197.$it:443" }
        val answers = HashMap<String, Int>()
        val hits = Scanner.roundRobin(eps, pacer = Scanner.Pacer(Scanner.RATE_PER_S) { testScheduler.currentTime },
            now = { testScheduler.currentTime }, sent = sent, context = EmptyCoroutineContext) { ep ->
            delay(60)
            val k = synchronized(answers) { answers.merge(ep, 1, Int::plus)!! }
            val n = ep.substringAfterLast('.').substringBefore(':').toInt()
            when {
                n % 10 == 0 -> null // never answers: loss 100
                n % 5 == 0 && k == 2 -> null // one lost of three: 33 %, still healthy
                n % 7 == 0 && k != 1 -> null // two lost of three: 66 %, dropped
                else -> 60 + n
            }
        }
        // three rounds, one probe per endpoint per round, in order
        assertEquals(eps.size * 3, sent.size)
        for (r in 0..2) assertEquals(eps.toSet(), sent.filter { it.round == r }.map { it.endpoint }.toSet())
        assertTrue(sent.zipWithNext().all { (a, b) -> a.round <= b.round })
        // ≥ 2 s between two probes to the same ip:port
        for ((_, mine) in sent.groupBy { it.endpoint }) {
            assertEquals(3, mine.size)
            assertTrue(mine.zipWithNext().all { (a, b) -> b.atMs - a.atMs >= Scanner.ROUND_GAP_MS })
        }
        val by = hits.associateBy { it.endpoint }
        assertEquals(100, by["162.159.197.10:443"]!!.lossPct)
        assertEquals(33, by["162.159.197.5:443"]!!.lossPct)
        assertEquals(66, by["162.159.197.7:443"]!!.lossPct)
        assertEquals(0, by["162.159.197.1:443"]!!.lossPct)
        val healthy = Scanner.healthy(hits).map { it.endpoint }
        assertTrue("162.159.197.5:443" in healthy)
        assertFalse("162.159.197.7:443" in healthy || "162.159.197.10:443" in healthy)
    }

    @Test fun aStoppedRoundRobinSummarizesOnlyWhatWasSent() = runTest {
        var rounds = 0
        val sent = ArrayList<Scanner.Sent>()
        val hits = Scanner.roundRobin(listOf("a:1", "b:1"), now = { testScheduler.currentTime }, stop = { rounds >= 2 }, sent = sent,
            context = EmptyCoroutineContext, onEach = { d, _, _ -> rounds = d / 2 }) { 50 }
        assertEquals(4, sent.size)
        assertTrue(hits.all { it.samples == 2 && it.lossPct == 0 })
    }

    @Test fun theTopFiftyIsFilledFromTheLiveReserve() {
        val st = EndpointStore(MapKv())
        val c = Category.GAME_Z_WG
        val measured = (1..12).map { WgScan.Hit("162.159.193.$it:2408", 70 + it, 2, if (it == 12) 66 else 0, tag = "Z·AWG") }
        val alive = (20..120).map { ReserveHit("162.159.193.$it:500", 60 + it, "") } +
            ReserveHit("162.159.193.12:2408", 30, "") + // lost two rounds of three: never back in
            ReserveHit("162.159.193.200:1701", EndpointStore.UNMEASURED_RTT) // added by hand, never measured: not promoted
        val top = st.save(c, NetKind.WIFI, measured, alive)
        assertEquals(EndpointStore.TOP, top.size)
        // the 11 healthy measured ones first, then the fastest live reserve gateways
        assertEquals((1..11).map { "162.159.193.$it:2408" }, top.take(11).map { it.endpoint })
        assertEquals((20..58).map { "162.159.193.$it:500" }, top.drop(11).map { it.endpoint })
        assertTrue(top.drop(11).all { it.samples == 1 && !it.lossMeasured && !it.verified && it.tag == "Z·AWG" })
        val reserve = st.reserve(c, NetKind.WIFI)
        assertTrue(reserve.none { it.endpoint == "162.159.193.12:2408" })
        assertTrue(reserve.any { it.endpoint == "162.159.193.200:1701" })
        assertTrue(reserve.none { r -> top.any { it.endpoint == r.endpoint } })
        // nothing measured at all, but alive: the top 50 is still never empty
        val only = EndpointStore(MapKv()).save(c, NetKind.MOBILE, emptyList(), (1..5).map { ReserveHit("162.159.193.$it:4500", 90 + it, "") })
        assertEquals(5, only.size)
    }

    @Test fun ourCoresVerifiedRowsSitOnTop() {
        val hits = listOf(
            WgScan.Hit("162.159.197.1:443", 40, 1, 0),
            WgScan.Hit("162.159.197.2:443", 90, 3, 33, "IST", verified = true),
            WgScan.Hit("162.159.197.3:443", 20, 1, 0, samples = 1),
            WgScan.Hit("162.159.197.4:443", EndpointStore.UNMEASURED_RTT, 0, 0, samples = 0),
        )
        assertEquals(listOf("162.159.197.2:443", "162.159.197.1:443", "162.159.197.3:443", "162.159.197.4:443"), Scanner.rank(hits).map { it.endpoint })
    }

    @Test fun anEmptyTopListShowsTheReserve() {
        val reserve = listOf(ReserveHit("162.159.192.9:500", 120, "FRA"), ReserveHit("162.159.192.3:500", 80, ""))
        val shown = IpTest.shown(emptyList(), reserve)
        assertEquals(listOf("162.159.192.3:500", "162.159.192.9:500"), shown.map { it.endpoint })
        assertTrue(shown.all { it.samples == 1 && !it.verified })
        val top = listOf(WgScan.Hit("162.159.192.1:2408", 50, 1, 0))
        assertEquals(top, IpTest.shown(top, reserve))
        val st = IpTest.State(lists = mapOf(Category.NORMAL_WG to emptyList()), reserves = mapOf(Category.NORMAL_WG to reserve))
        assertEquals(2, st.shownOf(Category.NORMAL_WG).size)
    }

    // ------------------------------------------------ 3. .txt out and in, pools kept apart

    @Test fun theTxtFileIsStandardAndReadsBackExactly() {
        val at = LocalDateTime.of(2026, 12, 3, 18, 30)
        assertEquals("KankiWarp-Z-H3-20261203-1830.txt", ListShare.fileName(Category.GAME_Z_H3, at))
        assertEquals("KankiWarp-Normal-WG-20261203-1830.txt", ListShare.fileName(Category.NORMAL_WG, at))
        assertEquals("KankiWarp-Game-WG-20261203-1830.txt", ListShare.fileName(Category.GAME_NORMAL_WG, at))
        assertEquals("KankiWarp-Normal-H2-20261203-1830.txt", ListShare.fileName(Category.NORMAL_H2, at))
        val top = listOf(
            WgScan.Hit("162.159.197.1:1701", 88, 2, 0, "IST", verified = true),
            WgScan.Hit("162.159.197.4:443", 95, 3, 33),
            WgScan.Hit("162.159.197.9:8443", EndpointStore.UNMEASURED_RTT, 0, 0, samples = 0),
        ) + (10..20).map { WgScan.Hit("162.159.197.$it:4500", 100 + it, 1, 0) }
        val reserve = listOf(ReserveHit("162.159.197.40:500", 130, ""), ReserveHit("162.159.197.41:500", EndpointStore.UNMEASURED_RTT))
        assertEquals(10, ListShare.rows(top, reserve, ListShare.Amount.FIRST_10).size)
        assertEquals(top.size, ListShare.rows(top, reserve, ListShare.Amount.TOP_50).size)
        val all = ListShare.rows(top, reserve, ListShare.Amount.ALL)
        assertEquals(top.size + 2, all.size)
        val text = ListShare.text(Category.GAME_Z_H3, NetKind.WIFI, all, at)
        val lines = text.lines()
        assertTrue(lines[0].startsWith("# Kanki Warp"))
        assertTrue(text.contains("# list: game_z_h3 (Masque H3 · gamer · route Z)"))
        assertTrue(text.contains("# pool: 162.159.197.0/24 on 443,500,1701,4500,4443,8443,8095"))
        assertTrue(text.contains("# exported: 2026-12-03 18:30"))
        assertTrue("162.159.197.1:1701  # 88ms | verified" in lines)
        assertTrue("162.159.197.4:443  # 95ms | loss 33%" in lines)
        assertTrue("162.159.197.9:8443  # — | unmeasured" in lines) // no made-up ping
        assertTrue("162.159.197.40:500  # 130ms | reserve" in lines)
        // read back: exactly the endpoints, in order, nothing from the header or the notes
        assertEquals(all.map { it.endpoint }, IpTest.parseList(text, Proto.H3))
        assertEquals(all.map { it.endpoint }, ListShare.plain(all).lines())
    }

    @Test fun theParserTakesOnlyRealEndpointsOnce() {
        val text = """
            # Kanki Warp — IP list
            ## سرورهای امروز 🔥
            // 162.159.192.250:2408 (old)
            ; 162.159.192.251:2408
            #WARP 162.159.193.5:2408 ✅ پینگ عالی
            ۱۶۲.۱۵۹.۱۹۳.۶:۵۰۰  # 70ms | verified
            162.159.193.5:2408
            [2606:4700:d0::a29f:c001]:2408
            999.1.1.1:2408  162.159.193.7:70000  162.159.193.8
            162.159.193.9:4500
        """.trimIndent()
        val got = IpTest.parseList(text, Proto.WG)
        assertEquals(listOf("162.159.193.5:2408", "162.159.193.6:500", "[2606:4700:d0::a29f:c001]:2408", "162.159.193.9:4500"), got)
        // a UTF-8 BOM, UTF-16 and broken bytes all decode
        assertEquals("162.159.193.5:2408", IpTest.parseList(ListShare.decode(byteArrayOf(0xEF.toByte(), 0xBB.toByte(), 0xBF.toByte()) + "162.159.193.5:2408".toByteArray()), Proto.WG).single())
        assertEquals("162.159.193.5:2408", IpTest.parseList(ListShare.decode(byteArrayOf(0xFF.toByte(), 0xFE.toByte()) + "162.159.193.5:2408".toByteArray(Charsets.UTF_16LE)), Proto.WG).single())
        assertEquals("162.159.193.5:2408", IpTest.parseList(ListShare.decode("162.159.193.5:2408 ".toByteArray() + byteArrayOf(0xC3.toByte())), Proto.WG).single())
        assertEquals(10, ListShare.readCapped("x".repeat(100).byteInputStream(), 10).size)
    }

    @Test fun aFileOfAnotherPoolNeverMixesIn() {
        val file = listOf("162.159.198.1:443", "162.159.198.2:8443", "162.159.197.3:443", "162.159.193.4:2408",
            "162.159.192.5:2408", "188.114.97.3:1002", "162.159.197.6:2408", "[2606:4700::1]:443", "8.8.8.8:53")
        val (inside, outside) = IpTest.splitForCategory(Category.GAME_Z_H3, file)
        assertEquals(listOf("162.159.197.3:443"), inside)
        val why = IpTest.foreign(Category.GAME_Z_H3, outside)
        assertEquals(2, why["استخر Masque عادی"])
        assertEquals(1, why["استخر WG مسیر Z"])
        assertEquals(2, why["استخر WG عادی"])
        assertEquals(1, why["پورت غیررسمی"]) // 162.159.197.6:2408: its pool, not one of its ports
        assertEquals(1, why["IPv6"])
        assertEquals(1, why["بیرون از استخرهای WARP"])
        // and the store refuses them as well
        val st = EndpointStore(MapKv())
        assertEquals(1, st.addUnmeasured(Category.GAME_Z_H3, NetKind.WIFI, file))
        assertEquals(listOf("162.159.197.3:443"), st.list(Category.GAME_Z_H3, NetKind.WIFI).map { it.endpoint })
    }

    @Test fun addedForConnectGoesOnTopWithoutAPing() {
        val st = EndpointStore(MapKv())
        val c = Category.GAME_NORMAL_WG
        st.save(c, NetKind.WIFI, (1..50).map { WgScan.Hit("162.159.192.$it:2408", 60 + it, 1, 0) })
        assertEquals(2, st.addUnmeasured(c, NetKind.WIFI, listOf("162.159.195.9:500", "162.159.192.7:2408"), front = true))
        val top = st.list(c, NetKind.WIFI)
        assertEquals(EndpointStore.TOP, top.size)
        assertEquals("162.159.195.9:500", top[0].endpoint)
        assertTrue(top[0].unmeasured)
        assertEquals(EndpointStore.UNMEASURED_RTT, top[0].pingMs)
        assertEquals("162.159.192.7:2408", top[1].endpoint) // already there: moved up with its measurement
        assertEquals(67, top[1].pingMs)
        assertEquals("162.159.192.50:2408", st.reserve(c, NetKind.WIFI).first().endpoint) // the last one spilled over
    }

    // ------------------------------------------------ 4. progress and ETA

    @Test fun progressAndTimeLeftFollowTheStages() {
        val p = ScanEta.Plan(probes = 1016, candidates = 120, rounds = 3, verify = 15)
        val s = ScanEta.stageSeconds(p)
        assertEquals(1016 / 28.0 + 2.5, s[0], 0.01)
        assertEquals(2 * (120 / 28.0) + 120 / 28.0 + 2.5, s[1], 0.01)
        assertEquals(15 * ScanEta.VERIFY_S, s[2], 0.01)
        assertEquals(0f, ScanEta.progress(p, 1, 0, 1016), 0.0001f)
        assertEquals(1f, ScanEta.progress(p, 3, 15, 15), 0.0001f)
        // monotonic through the whole scan
        val steps = (0..1016 step 100).map { ScanEta.progress(p, 1, it, 1016) } + (0..360 step 40).map { ScanEta.progress(p, 2, it, 360) } +
            (0..15).map { ScanEta.progress(p, 3, it, 15) }
        assertTrue(steps.zipWithNext().all { (a, b) -> b >= a })
        // before anything is measured: the plan; afterwards the stage's own speed (here half the pacer's)
        val planned = ScanEta.secondsLeft(p, 1, 0, 1016, 0)
        assertEquals(kotlin.math.ceil(s.sum()).toInt(), planned)
        val measured = ScanEta.secondsLeft(p, 1, 508, 1016, 508L * 1000 / 14)
        assertEquals(kotlin.math.ceil(508 / 14.0 + s[1] + s[2]).toInt(), measured)
        assertEquals(0, ScanEta.secondsLeft(p, 3, 15, 15, 1000))
        assertEquals("01:40", ScanEta.clock(100))
        assertEquals("00:00", ScanEta.clock(-5))
        // a full Z WireGuard scan at the pacer's speed: about a minute and a half, as planned
        assertTrue(s.sum() in 60.0..180.0)
    }

    @Test fun theStateCarriesTheEta() {
        val p = ScanEta.Plan(500, 60, 3, 6)
        val st = IpTest.State(running = true, stage = 1, done = 100, total = 500, plan = p, stageStartMs = 1_000)
        val s = IpTest.withEta(st, 1_000 + 10_000)
        assertTrue(s.progress > 0f && s.progress < 1f)
        assertEquals(ScanEta.secondsLeft(p, 1, 100, 500, 10_000), s.etaS)
        assertEquals(st.copy(plan = null), IpTest.withEta(st.copy(plan = null), 5))
        assertEquals(7, IpTest.State(stage = 1, answered = 7, healthy = 2).foundSoFar)
        assertEquals(2, IpTest.State(stage = 2, answered = 7, healthy = 2).foundSoFar)
        assertNull(IpTest.State().job)
    }
}
