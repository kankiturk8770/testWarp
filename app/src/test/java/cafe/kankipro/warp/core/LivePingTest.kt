package cafe.kankipro.warp.core

import android.content.Context
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.delay
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.annotation.Config
import java.util.Collections

/** «تست پینگ»: what is probed, how the list changes, and that it never fights a scan. */
@RunWith(AndroidJUnit4::class)
@Config(sdk = [34])
class LivePingTest {
    private val ctx: Context get() = ApplicationProvider.getApplicationContext()
    private val c = Category.WG
    private val n get() = NetKind.of(ctx)
    private val store get() = EndpointStore.of(ctx)

    private fun hit(i: Int, ping: Int, colo: String = "FRA") = WgScan.Hit("162.159.192.$i:2408", ping, 1, 0, colo)

    @Before fun clean() {
        store.clearCategory(c, n)
        store.custom(c).forEach { store.removeCustom(c, n, it.endpoint) }
    }

    /** Exactly [top] in the top and [reserve] in the reserve (a scan's save would fill the top from the reserve). */
    private fun fill(top: Int, reserve: Int) {
        val kv = SharedPrefsKv.of(ctx)
        kv.put("${c.key}@${n.key}", EndpointStore.encode((1..top).map { hit(it, 40 + it) }))
        kv.put("reserve_${c.key}@${n.key}", EndpointStore.encodeReserve((1..reserve).map { ReserveHit("162.159.195.$it:2408", 60 + it) }))
    }

    // ------------------------------------------------ what is probed

    @Test fun neverTheWholeReserveAtOnce() {
        val top = (1..50).map { hit(it, 50) }
        val reserve = (1..3000).map { ReserveHit("162.159.195.${it % 250 + 1}:${2000 + it}", 80 + it % 90) }
        val p = LivePing.plan(top, listOf("1.2.3.4:2408"), reserve, null)
        assertEquals(51, p.main.size) // the user's own server + the top 50
        assertEquals("1.2.3.4:2408", p.main.first())
        assertEquals(LivePing.REPLENISH, p.reserve.size) // only the fastest 25, and only if needed
        assertEquals(reserve.sortedBy { it.rttMs }.take(25).map { it.endpoint }, p.reserve)
        assertFalse(LivePing.needsReserve(p, 10))
        assertTrue(LivePing.needsReserve(p, 9))
    }

    @Test fun aPickedCountryIsOnlyItsServers() {
        val top = listOf(hit(1, 40, "FRA"), hit(2, 50, "IST"), hit(3, 60, "MUC"), hit(4, 70, "AMS"))
        val p = LivePing.plan(top, listOf("1.2.3.4:2408"), listOf(ReserveHit("162.159.195.1:2408", 30)), "DE")
        assertEquals(listOf("162.159.192.1:2408", "162.159.192.3:2408"), p.main)
        assertTrue(p.reserve.isEmpty())
    }

    @Test fun slowerWhileConnected() {
        val idle = LivePing.pace(Proto.WG, connected = false, size = 10)
        val up = LivePing.pace(Proto.WG, connected = true, size = 10)
        assertTrue(up.rate * LivePing.RUNNING_PARALLEL <= 10.0)
        assertTrue(idle.rate * LivePing.IDLE_PARALLEL in 16.0..20.0)
        assertTrue(up.concurrency < idle.concurrency)
        assertTrue(idle.stoppable && !idle.visible)
    }

    // ------------------------------------------------ the list after a test

    @Test fun aSilentServerKeepsItsPlaceButSortsLastAndChunksAreTen() = runBlocking {
        fill(top = 30, reserve = 40)
        val calls = Collections.synchronizedList(ArrayList<Int>())
        LivePing.run(ctx, c, null, connected = false) { eps ->
            calls += eps.size
            // the odd ones answer, the slower the higher the number
            eps.filter { it.substringAfterLast('.').substringBefore(':').toInt() % 2 == 1 }.associateWith { 100 - it.substringAfterLast('.').substringBefore(':').toInt() }
        }
        assertTrue(calls.all { it <= LivePing.CHUNK })
        val top = store.list(c, n)
        assertEquals(30, top.size) // nobody removed for one silent try
        val live = top.takeWhile { it.pingMs < EndpointStore.UNMEASURED_RTT }
        assertEquals(15, live.size)
        assertEquals(live.sortedBy { it.pingMs }, live) // sorted by the fresh ping
        assertTrue(top.drop(15).all { it.pingMs == EndpointStore.UNMEASURED_RTT })
        // 15 answered: the reserve was not touched
        assertEquals(40, store.reserve(c, n).size)
        assertEquals(15, LivePing.state.value.alive)
    }

    @Test fun tooFewAliveTakesTheFastestOfTheReserve() = runBlocking {
        fill(top = 12, reserve = 60)
        val asked = Collections.synchronizedList(ArrayList<String>())
        LivePing.run(ctx, c, null, connected = true) { eps ->
            asked += eps
            eps.filter { it.startsWith("162.159.195.") || it.endsWith(".1:2408") }.associateWith { 33 }
        }
        val fromReserve = asked.filter { it.startsWith("162.159.195.") }
        assertEquals(LivePing.REPLENISH, fromReserve.size) // 1 of 12 answered: the reserve's fastest 25, no more
        val top = store.list(c, n)
        assertEquals(12 + 25, top.size)
        assertTrue(top.take(26).all { it.pingMs == 33 })
        assertEquals(60 - 25, store.reserve(c, n).size)
    }

    // ------------------------------------------------ never with a scan, and «توقف»

    @Test fun stopEndsItAtOnceAndAScanStopsIt() {
        fill(top = 40, reserve = 0)
        val hold = CompletableDeferred<Unit>()
        val started = CompletableDeferred<Unit>()
        assertTrue(LivePing.start(ctx, c, null, connected = false) { eps -> started.complete(Unit); hold.await(); eps.associateWith { 10 } })
        runBlocking {
            withTimeout(5000) { started.await() }
            assertFalse("one at a time", LivePing.start(ctx, c, null, false) { emptyMap() })
            LivePing.cancel()
            withTimeout(5000) { while (LivePing.state.value.running) delay(20) }
        }
        // the list is untouched: the cancelled chunk never wrote
        assertTrue(store.list(c, n).none { it.pingMs == 10 })
        // and a full scan cancels a running test before it begins
        val hold2 = CompletableDeferred<Unit>()
        val started2 = CompletableDeferred<Unit>()
        assertTrue(LivePing.start(ctx, c, null, connected = false) { eps -> started2.complete(Unit); hold2.await(); eps.associateWith { 10 } })
        runBlocking {
            withTimeout(5000) { started2.await() }
            IpTest.start(ctx, ScanJob.of(c, fast = true))
            withTimeout(5000) { while (LivePing.state.value.running) delay(20) }
            withTimeout(10000) { while (IpTest.state.value.running) delay(50) }
        }
    }
}
