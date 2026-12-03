package cafe.kankipro.warp.core

import android.content.Context
import android.provider.Settings
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.annotation.Config

/** 0.18.3: the sanctions DNS (Shecan, Electro, a direct DNS of the user's) leave outside the tunnel, IPv6 and DoH off. */
@RunWith(AndroidJUnit4::class)
@Config(sdk = [34])
class SplitTunnelTest {
    private val ctx: Context get() = ApplicationProvider.getApplicationContext()
    private fun profile(id: String) = DnsStore.BUILT_IN.first { it.id == id }
    private fun mine(a: String, b: String = "") = DnsProfile("u-test", "mine", a, b, false)

    private val outside = listOf("178.22.122.100", "185.51.200.2", "185.51.200.44", "78.157.42.100", "78.157.42.101", "10.202.10.10")
    private val inside = listOf("1.1.1.1", "8.8.8.8", "52.94.236.248", "162.159.193.1")

    /** Every route a real block, sorted, none overlapping, and together all of IPv4 minus the excluded. */
    private fun assertValid(routes: List<Cidr>, excluded: List<Cidr>) {
        routes.forEach { assertEquals("aligned $it", 0L, it.addr and Cidr.hostMask(it.prefix)); assertTrue(it.prefix in 0..32) }
        routes.zipWithNext().forEach { (a, b) -> assertTrue("$a before $b, no overlap", a.last < b.addr) }
        routes.forEach { r -> excluded.forEach { e -> assertFalse("$r overlaps $e", r.overlaps(e)) } }
        assertEquals(1L shl 32, routes.sumOf { it.size } + excluded.sumOf { it.size })
        // Android takes every one of them as text
        routes.forEach { assertEquals(it, Cidr.parse(it.toString())) }
    }

    private fun tunnelled(routes: List<Cidr>, ip: String) = routes.any { ip in it }

    // ------------------------------------------------ 1. CIDR subtraction

    @Test fun allThreeTablesTogetherLeaveExactlyTheirSubnetsOut() {
        val ex = SplitTunnelRoutes.normalize(SplitTunnelRoutes.SHECAN + SplitTunnelRoutes.ELECTRO + SplitTunnelRoutes.RANGE_10_202)
        val routes = SplitTunnelRoutes.complement(ex)
        assertValid(routes, ex)
        outside.forEach { assertFalse("$it must leave outside", tunnelled(routes, it)) }
        inside.forEach { assertTrue("$it must stay in the tunnel", tunnelled(routes, it)) }
        // the neighbours of each excluded block are still tunnelled
        listOf("178.22.121.255", "178.22.123.0", "185.51.199.255", "185.51.201.0", "78.157.41.255", "78.157.43.0", "10.201.255.255", "10.203.0.0")
            .forEach { assertTrue(it, tunnelled(routes, it)) }
        // one block per bit at most for each exclusion
        assertTrue(routes.size <= 24 + 24 + 24 + 16)
    }

    @Test fun shecanPlan() {
        val p = SplitTunnelRoutes.plan(profile("shecan"), direct = false)
        assertEquals(SplitTunnelRoutes.Mode.SHECAN, p.mode)
        assertEquals(listOf("178.22.122.0/24", "185.51.200.0/24"), p.excluded.map { it.toString() })
        assertEquals(listOf("178.22.122.100", "185.51.200.2"), p.dns)
        assertValid(p.routes, p.excluded)
        listOf("178.22.122.100", "185.51.200.2", "185.51.200.44").forEach { assertFalse(tunnelled(p.routes, it)) }
        inside.forEach { assertTrue(tunnelled(p.routes, it)) }
    }

    @Test fun electroPlan() {
        val p = SplitTunnelRoutes.plan(profile("electro"), direct = true)
        assertEquals(listOf("78.157.42.0/24"), p.excluded.map { it.toString() })
        assertEquals(listOf("78.157.42.100", "78.157.42.101"), p.dns)
        assertValid(p.routes, p.excluded)
        assertFalse(tunnelled(p.routes, "78.157.42.100")); assertFalse(tunnelled(p.routes, "78.157.42.101"))
        inside.forEach { assertTrue(tunnelled(p.routes, it)) }
    }

    @Test fun customDnsTakesItsSlash24sOrTheWhole10dot202() {
        val radar = SplitTunnelRoutes.plan(mine("10.202.10.10", "10.202.10.202"), direct = true)
        assertEquals(SplitTunnelRoutes.Mode.CUSTOM, radar.mode)
        assertEquals(listOf("10.202.0.0/16"), radar.excluded.map { it.toString() })
        assertValid(radar.routes, radar.excluded)
        assertFalse(tunnelled(radar.routes, "10.202.10.10"))
        inside.forEach { assertTrue(tunnelled(radar.routes, it)) }

        val two = SplitTunnelRoutes.plan(mine("5.202.100.101", "5.202.100.102"), direct = true)
        assertEquals(listOf("5.202.100.0/24"), two.excluded.map { it.toString() })
        val mixed = SplitTunnelRoutes.plan(mine("5.202.100.101", "2a01:4f8::1"), direct = true)
        // no IPv6 route on the TUN: the IPv6 server is left out of the DNS list
        assertEquals(listOf("5.202.100.101"), mixed.dns)
        assertFalse(mixed.ipv6)
    }

    @Test fun customDnsWithTheSwitchOffIsTheFullTunnel() {
        val p = SplitTunnelRoutes.plan(mine("5.202.100.101"), direct = false)
        assertFalse(p.active)
        assertEquals(listOf(Cidr.ALL), p.routes)
        assertTrue(p.ipv6)
        // and an IPv6-only DNS has nothing to exclude
        assertFalse(SplitTunnelRoutes.plan(mine("2a01:4f8::1"), direct = true).active)
    }

    @Test fun cloudflareAndAdGuardKeepTheFullTunnel() {
        for (id in listOf("cloudflare", "adguard")) {
            val p = SplitTunnelRoutes.plan(profile(id), direct = true)
            assertEquals(SplitTunnelRoutes.Mode.NONE, p.mode)
            assertTrue(p.excluded.isEmpty())
            assertEquals(listOf(Cidr.ALL), p.routes)
            assertTrue(p.ipv6); assertTrue(p.dohAllowed)
        }
    }

    @Test fun cidrParsingIsStrict() {
        assertEquals("178.22.122.0/24", Cidr.parse("178.22.122.100/24").toString())
        assertNull(Cidr.parse("178.22.122.0/33"))
        assertNull(Cidr.parse("178.22.122/24"))
        assertNull(Cidr.parse("010.1.1.1/8"))
        assertEquals(listOf(Cidr.ALL), SplitTunnelRoutes.complement(emptyList()))
        // a block inside another one is dropped
        assertEquals(listOf("10.202.0.0/16"), SplitTunnelRoutes.normalize(listOf(Cidr.parse("10.202.10.0/24")!!, SplitTunnelRoutes.RANGE_10_202)).map { it.toString() })
    }

    // ------------------------------------------------ 2. IPv6 and DoH off with a split, untouched with Cloudflare

    @Test fun theCoreGetsV4AndNoDohWithASplit() {
        for (id in listOf("shecan", "electro")) {
            val j = Kanki.config(ctx, Options(dnsId = id, doh = true, ip = IpFamily.BOTH), 9, emptyList())
            assertEquals("v4", j.getString("ip"))
            assertFalse("no DoH for $id", j.has("doh"))
            val g = Kanki.gameConfig(ctx, Options(gamer = true, dnsId = id, doh = true, ip = IpFamily.BOTH), 9, emptyList(), Kanki.WG)
            assertEquals("v4", g.getString("ip")); assertFalse(g.has("doh"))
        }
        val custom = DnsStore(SharedPrefsKv.of(ctx)).add("رادار", "10.202.10.10", "").getOrThrow()
        val j = Kanki.config(ctx, Options(dnsId = custom.id, doh = true, ip = IpFamily.BOTH), 9, emptyList())
        assertEquals("v4", j.getString("ip")); assertFalse(j.has("doh"))
        assertEquals(listOf("10.202.10.10"), (0 until j.getJSONArray("dns").length()).map { j.getJSONArray("dns").getString(it) })
        // the switch off: the user's own choice of family stays
        val off = Kanki.config(ctx, Options(dnsId = custom.id, dnsDirect = false, ip = IpFamily.BOTH), 9, emptyList())
        assertFalse(off.has("ip"))
    }

    @Test fun cloudflareKeepsIpv6AndDoh() {
        val j = Kanki.config(ctx, Options(dnsId = "cloudflare", doh = true, ip = IpFamily.BOTH), 9, emptyList())
        assertFalse(j.has("ip"))
        assertEquals("https://1.1.1.1/dns-query", j.getString("doh"))
        assertEquals(listOf("1.1.1.1", "1.0.0.1"), Kanki.dnsFor(ctx, Options()))
        assertTrue(Kanki.split(ctx, Options()).ipv6)
    }

    @Test fun theSwitchIsSavedAndOnByDefault() {
        assertTrue(Options().dnsDirect)
        assertTrue(Options.fromJson("{\"dnsId\":\"shecan\"}").dnsDirect)
        assertFalse(Options.fromJson(Options(dnsDirect = false).toJson()).dnsDirect)
    }

    @Test fun theReportLine() {
        val line = SplitTunnelRoutes.logLine(SplitTunnelRoutes.plan(profile("electro"), true), "off")
        assertEquals("dns split-tunnel: electro (78.157.42.100, 78.157.42.101) | excluded [78.157.42.0/24] | ipv6: off | private_dns: off", line)
        val cf = SplitTunnelRoutes.logLine(SplitTunnelRoutes.plan(profile("cloudflare"), true), "hostname")
        assertTrue(cf, cf.contains("none") && cf.contains("ipv6: on") && cf.contains("excluded []"))
    }

    // ------------------------------------------------ 3. Android's Private DNS

    @Test fun privateDnsModes() {
        assertEquals("off", PrivateDns.normalize("off", 34))
        assertEquals("hostname", PrivateDns.normalize("hostname", 34))
        assertEquals("opportunistic", PrivateDns.normalize("opportunistic", 34))
        // unset: Automatic from Android 9, nothing before
        assertEquals("opportunistic", PrivateDns.normalize(null, 28))
        assertEquals("off", PrivateDns.normalize(null, 27))
        assertTrue(PrivateDns.blocks("hostname")); assertTrue(PrivateDns.blocks("opportunistic")); assertFalse(PrivateDns.blocks("off"))
    }

    @Test fun privateDnsIsReadFromTheSystem() {
        Settings.Global.putString(ctx.contentResolver, "private_dns_mode", "hostname")
        assertEquals("hostname", PrivateDns.mode(ctx))
        Settings.Global.putString(ctx.contentResolver, "private_dns_mode", "off")
        assertEquals("off", PrivateDns.mode(ctx))
        assertFalse(PrivateDns.blocks(PrivateDns.mode(ctx)))
    }
}
