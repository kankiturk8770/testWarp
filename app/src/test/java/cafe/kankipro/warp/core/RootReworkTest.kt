package cafe.kankipro.warp.core

import android.net.VpnService
import androidx.test.ext.junit.runners.AndroidJUnit4
import cafe.kankipro.warp.service.WarpService
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.annotation.Config
import kotlin.random.Random

/** The 0-to-100 review: Z·H2, the instant test, discovery, the budget, secrets, Always-on, deep links, DNS /32. */
@RunWith(AndroidJUnit4::class)
@Config(sdk = [34])
class RootReworkTest {

    // ------------------------------------------------ pools and targets

    @Test fun zCoreMasqueOverTlsHasItsOwnList() {
        assertEquals(Category.Z_H2, Category.of(Route.ZERO_TRUST, Proto.H2))
        assertTrue(Category.Z_H2.allows("162.159.197.3:443"))
        assertFalse(Category.Z_H2.allows("162.159.198.3:443"))
        assertFalse(Category.H2.allows("162.159.197.3:443"))
        assertTrue(Transport.MASQUE_H2 in Options.Z_TRANSPORTS)
        assertEquals("zt-masque.cloudflareclient.com", MasqueShare.ZT_SNI)
    }

    @Test fun anEmptyListIsTestedOnTheAccountsOwnGatewayAndItsNeighbours() {
        val wg = Kanki.instantTargets(Category.WG, "162.159.192.77:2408")
        assertEquals(Kanki.INSTANT_WG_PORTS.map { "162.159.192.77:$it" }, wg.take(Kanki.INSTANT_WG_PORTS.size))
        assertEquals(setOf("162.159.192.77", "162.159.192.1", "162.159.192.2", "162.159.192.3", "162.159.192.4"),
            wg.map { it.substringBeforeLast(':') }.toSet())
        // an address of another pool is not the account's: the pool's own first /24
        val z = Kanki.instantTargets(Category.Z_H2, "162.159.198.5")
        assertTrue(z.isNotEmpty() && z.all { Category.Z_H2.allows(it) })
        assertTrue(z.all { it.startsWith("162.159.197.") })
    }

    @Test fun discoveryAsksEveryPortOfThePoolOnAFewAddresses() {
        val pools = EndpointPools.pools(Route.PERSONAL, Proto.WG)
        val t = EndpointPools.discoveryTargets(pools, "162.159.192.9", Random(3))
        val ports = t.map { it.substringAfterLast(':').toInt() }
        assertEquals(EndpointPools.WG_PORTS.toSet(), ports.toSet())
        assertTrue(ports.groupingBy { it }.eachCount().values.all { it == EndpointPools.DISCOVERY_PER_PORT })
        assertTrue("the account's gateway on every port", EndpointPools.WG_PORTS.all { "162.159.192.9:$it" in t })
        assertTrue(t.all { Category.WG.allows(it) })
    }

    @Test fun theBudgetIsTheSameForOneRangeOrTwelve() {
        val one = EndpointPools.scanTargets(listOf(Pool("162.159.193.0/24", EndpointPools.WG_PORTS)), Proto.WG, false, null, Random(1))
        val twelve = EndpointPools.scanTargets(Route.PERSONAL, Proto.WG, fast = false, rnd = Random(1))
        assertEquals(EndpointPools.FULL_WG_BUDGET, one.size)
        assertTrue(kotlin.math.abs(EndpointPools.FULL_WG_BUDGET - twelve.size) < EndpointPools.PERSONAL_WG_RANGES.size)
        // only the ports that answered discovery
        val open = EndpointPools.scanTargets(Route.PERSONAL, Proto.WG, fast = false, rnd = Random(2), open = listOf(2408, 500))
        assertEquals(setOf(2408, 500), open.map { it.substringAfterLast(':').toInt() }.toSet())
    }

    // ------------------------------------------------ store

    @Test fun aConnectionMeasuresAServerAddedByHand() {
        val st = EndpointStore(MapKv())
        val c = Category.WG
        st.addUnmeasured(c, NetKind.WIFI, listOf("162.159.192.7:2408"))
        assertEquals(0, st.list(c, NetKind.WIFI).single().samples)
        st.promote(c, NetKind.WIFI, "162.159.192.7:2408", pingMs = 64, colo = "IST")
        val h = st.list(c, NetKind.WIFI).single()
        assertEquals(64, h.pingMs)
        assertEquals("IST", h.colo)
        assertTrue(h.verified && h.samples == 1)
    }

    @Test fun aServerIsNeverLoopbackOrMulticast() {
        assertNull(CustomServer.parse("127.0.0.1", "2408"))
        assertNull(CustomServer.parse("0.0.0.0", "2408"))
        assertNull(CustomServer.parse("239.1.1.1", "2408"))
        assertNull(CustomServer.parse("[::1]:2408"))
        assertEquals("162.159.192.1:2408", CustomServer.parse("162.159.192.1:2408"))
        assertEquals("[2606:4700:d0::1]:2408", CustomServer.parse("[2606:4700:D0::1]:2408"))
    }

    // ------------------------------------------------ the core's request

    @Test fun aProxyPasswordNeverReachesTheLog() {
        assertEquals("socks5://***@10.0.0.2:1080", Kanki.redact("socks5://me:secret@10.0.0.2:1080"))
        assertEquals("http://10.0.0.2:8080", Kanki.redact("http://10.0.0.2:8080"))
    }

    @Test fun goolAndMimTakeTheInnerAccountForThePhonesAddresses() {
        val ctx = androidx.test.core.app.ApplicationProvider.getApplicationContext<android.content.Context>()
        assertEquals(Kanki.MASQUE, Kanki.outerAccountFile(ctx, Options(transport = Transport.GOOL)))
        assertEquals(Kanki.WG, Kanki.tunAccountFile(ctx, Options(transport = Transport.GOOL)))
        assertEquals(Kanki.MASQUE2, Kanki.tunAccountFile(ctx, Options(transport = Transport.MIM)))
        assertEquals(Kanki.WG, Kanki.tunAccountFile(ctx, Options(transport = Transport.WIREGUARD)))
    }

    // ------------------------------------------------ network, service, links, secrets, DNS

    @Test fun aNetworkCountsFromWhenItChangedNotFromEveryCallback() {
        val n = NetSince()
        n.note("wifi:1", 100)
        n.note("wifi:1", 900) // the same network again (a capabilities update): no new start
        assertEquals(100, n.since)
        n.note("cell:2", 1200)
        assertEquals(1200, n.since)
    }

    @Test fun alwaysOnAndAStickyRestartConnect() {
        assertEquals(WarpService.Start.CONNECT, WarpService.startOf(VpnService.SERVICE_INTERFACE, true))
        assertEquals(WarpService.Start.CONNECT, WarpService.startOf(null, false))
        assertEquals(WarpService.Start.CONNECT, WarpService.startOf(WarpService.ACTION_START, true))
        assertEquals(WarpService.Start.STOP, WarpService.startOf(WarpService.ACTION_STOP, true))
        assertEquals(WarpService.Start.IGNORE, WarpService.startOf("something.else", true))
        assertEquals(WarpService.Start.IGNORE, WarpService.startOf(null, true))
    }

    @Test fun aDeepLinkOnlyAsksFirst() {
        val l = ZeroTrust.link("com.cloudflare.warp://acme.cloudflareaccess.com/auth?token=aaa.bbb.ccc")!!
        assertEquals("acme", l.team)
        assertTrue("acme" in ZeroTrust.joinQuestion(l.team))
        assertNull(ZeroTrust.link("https://acme.cloudflareaccess.com/auth?token=aaa.bbb.ccc"))
        assertNull(ZeroTrust.link("com.cloudflare.warp://nothing-here"))
        assertNull(ZeroTrust.link(null))
    }

    @Test fun aSealedSecretOpensOnlyWithItsKey() {
        val k1 = javax.crypto.KeyGenerator.getInstance("AES").apply { init(256) }.generateKey()
        val k2 = javax.crypto.KeyGenerator.getInstance("AES").apply { init(256) }.generateKey()
        val before = SecretBox.key
        try {
            SecretBox.key = { k1 }
            val sealed = SecretBox.seal("s3cret")!!
            assertTrue(SecretBox.isSealed(sealed) && "s3cret" !in sealed)
            assertEquals("s3cret", SecretBox.open(sealed))
            assertNull(SecretBox.open("s3cret")) // not sealed: not ours
            SecretBox.key = { k2 }
            assertNull(SecretBox.open(sealed))
        } finally {
            SecretBox.key = before
        }
    }

    @Test fun aDnsOfTheUsersOwnLeavesAloneNotItsNeighbours() {
        val ex = DnsRouting.excludesFor(DnsRouting.Mode.CUSTOM, listOf("94.140.14.14", "10.202.10.10"))
        assertEquals(listOf("10.202.0.0/16", "94.140.14.14/32"), ex.map { it.toString() })
    }
}
