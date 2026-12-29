package cafe.kankipro.warp.core

import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import kotlin.random.Random

/** 0.20.1: MASQUE keeps its seven ports, H3's head and early end, stage 2's rate, warp=, short tags. */
class ReleaseTwentyOneTest {

    private fun port(ep: String) = ep.substringAfterLast(':').toInt()
    private fun tail(ep: String) = ep.substringBeforeLast(':').substringAfterLast('.').toInt()

    @Test fun masqueNeverDropsAPortByDiscovery() {
        // discovery saw only 443 (8095 missed a probe): MASQUE still scans all seven
        for (proto in listOf(Proto.H3, Proto.H2)) for (fast in listOf(true, false)) {
            val t = EndpointPools.scanTargets(EndpointPools.PERSONAL_MASQUE, proto, fast, null, Random(1), open = listOf(443))
            assertEquals("$proto fast=$fast", EndpointPools.MASQUE_PORTS.toSet(), t.map(::port).toSet())
            assertTrue(t.contains("162.159.198.1:8095"))
        }
        // WireGuard is still narrowed to the ports that answered
        val wg = EndpointPools.scanTargets(EndpointPools.PERSONAL_WG, Proto.WG, false, null, Random(2), open = listOf(2408))
        assertEquals(setOf(2408), wg.map(::port).toSet())
    }

    @Test fun quickH3IsTheHeadOnAllSevenPorts() {
        val t = EndpointPools.scanTargets(Route.PERSONAL, Proto.H3, fast = true, rnd = Random(3))
        assertEquals(112, t.size)
        assertEquals((1..16).toSet(), t.map(::tail).toSet())
        for (p in EndpointPools.MASQUE_PORTS) assertEquals(16, t.count { port(it) == p })
    }

    @Test fun fullH3AsksTheHeadThenTheRestThatMayEndEarly() {
        val (head, rest) = EndpointPools.scanParts(EndpointPools.PERSONAL_MASQUE, Proto.H3, false, "162.159.198.2", Random(4))
        assertEquals(112, head.size)
        assertEquals((1..16).toSet(), head.map(::tail).toSet())
        assertTrue(rest.none { tail(it) <= 16 })
        assertEquals((17..254).toSet(), rest.map(::tail).toSet())
        assertEquals(254 * 7, (head + rest).toSet().size)
        assertEquals(60, EndpointPools.H3_GIVE_UP)
        // the rest's batch tells the core to give up after 60 silent in a row; the head's never does
        val req = Kanki.batchRequest("/a", "h3", "masque.json", rest.take(5), Kanki.Pace(2500, giveUp = EndpointPools.H3_GIVE_UP))
        assertEquals(60, req.getInt("give_up"))
        assertFalse(Kanki.batchRequest("/a", "h3", "masque.json", head.take(5), Kanki.Pace(2500)).has("give_up"))
    }

    @Test fun masqueStageTwoIsNeverFasterThanStageOneNorTwelve() {
        assertEquals(8.0, Scanner.masqueStage2Rate(8.0), 0.0)
        assertEquals(12.0, Scanner.masqueStage2Rate(40.0), 0.0)
        assertEquals(12.0, Scanner.masqueStage2Rate(0.0), 0.0)
        assertTrue(Scanner.MASQUE_STAGE2_MAX_RATE <= 12.0)
    }

    @Test fun theCoresWarpReachesTheVerifiedLine() {
        val j = JSONObject().put("state", "ready").put("exit_ip", "104.28.1.1").put("colo", "IST").put("loc", "TR")
            .put("warp", "on").put("rtt_ms", 84).put("targets", JSONArray())
        val st = Kanki.Status(j.optString("state"), "", "", "", "", 0, 0, 0, j.optString("colo"), j.optString("loc"), j.optString("exit_ip"),
            rttMs = j.optInt("rtt_ms"), warp = j.optString("warp"))
        val e = Probe.fromStatus(st)!!
        assertEquals("on", e.warp)
        assertEquals(84L, e.pingMs)
    }

    @Test fun shortTagsAndLogNames() {
        assertEquals("Gool", Kanki.persian("Gool · MASQUE HTTP/3 → WireGuard plain"))
        assertEquals("MiM", Kanki.persian("MASQUE in MASQUE · MASQUE HTTP/2 → MASQUE HTTP/3"))
        assertEquals("M-H2", Kanki.persian("MASQUE HTTP/2"))
        assertEquals("M-H3", Kanki.persian("MASQUE HTTP/3"))
        assertEquals(listOf("wg", "h3", "h2", "z_wg", "z_h3", "z_h2"), Category.entries.map { it.tag })
        // the chip says what came up, not what was chosen (0.23.2: AWG over a plain WG)
        fun tag(t: Transport, detail: String, z: Boolean = false) =
            cafe.kankipro.warp.ui.shortTag(ConnState(transport = t, z = z, actual = Kanki.persian(detail) + if (z) " · Z-Core" else ""))
        assertEquals("WG", tag(Transport.AMNEZIA, "WireGuard plain"))
        assertEquals("AWG · Full · Z-Core", tag(Transport.AMNEZIA, "Amnezia · full disguise", true))
        assertEquals("M-H2", tag(Transport.MASQUE_H3, "MASQUE HTTP/2"))
        assertEquals("M-H3", tag(Transport.MASQUE_H3, "MASQUE HTTP/3"))
        assertEquals("Gool", tag(Transport.GOOL, "Gool · MASQUE HTTP/3 → WireGuard plain"))
        assertEquals("AWG", cafe.kankipro.warp.ui.shortTag(ConnState(transport = Transport.AMNEZIA)))
        // the storage keys stay, so the saved lists are kept
        assertEquals("game_z_wg", Category.Z_WG.key)
        assertEquals("normal_h3", Category.H3.key)
    }
}
