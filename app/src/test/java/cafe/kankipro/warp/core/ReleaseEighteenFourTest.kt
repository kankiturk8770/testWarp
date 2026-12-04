package cafe.kankipro.warp.core

import android.content.Context
import android.provider.Settings
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.annotation.Config
import java.io.ByteArrayInputStream
import java.io.File
import java.time.LocalDateTime
import java.util.zip.ZipInputStream
import kotlin.random.Random

/**
 * 0.18.4: Shecan Pro, every DNS lookup through the tunnel (no subnet left outside), IPv6 and DoH off
 * with a sanctions DNS; the four pools kept apart; AmneziaVPN / WireGuard .conf files named by country.
 */
@RunWith(AndroidJUnit4::class)
@Config(sdk = [34])
class ReleaseEighteenFourTest {
    private val ctx: Context get() = ApplicationProvider.getApplicationContext()
    private fun profile(id: String) = DnsStore.BUILT_IN.first { it.id == id }

    // ------------------------------------------------ 1. DNS: Shecan Pro, through the tunnel, IPv6 / DoH off

    @Test fun shecanProInItsConfirmedOrder() {
        val p = profile(DnsStore.SHECAN_ID)
        assertEquals("شکن حرفه‌ای", p.name)
        assertEquals("185.51.200.1", p.primary)
        assertEquals("178.22.122.101", p.secondary)
        assertEquals(listOf("185.51.200.1", "178.22.122.101"), Kanki.dnsFor(ctx, Options(dnsId = DnsStore.SHECAN_ID)))
        val dns = Kanki.config(ctx, Options(dnsId = DnsStore.SHECAN_ID), 9, emptyList()).getJSONArray("dns")
        assertEquals(listOf("185.51.200.1", "178.22.122.101"), (0 until dns.length()).map { dns.getString(it) })
    }

    @Test fun everyDnsGoesThroughTheTunnelNothingIsExcluded() {
        val mine = DnsProfile("u-x", "رادار", "10.202.10.10", "10.202.10.11", false)
        for (p in DnsStore.BUILT_IN + mine) {
            val plan = DnsRouting.plan(p)
            // the plan has no excluded subnet at all: the TUN routes 0.0.0.0/0, and only the user's servers as DNS
            assertTrue(plan.tunnel.startsWith("full"))
            assertEquals(p.servers.filter { plan.ipv6 || IpCheck.isIpv4(it) }, plan.dns)
        }
        // the service code routes the whole of IPv4 and calls no excludeRoute any more
        val service = File("src/main/java/cafe/kankipro/warp/service/WarpService.kt").readText()
        assertFalse(service.contains("excludeRoute"))
        assertTrue(service.contains("b.addRoute(\"0.0.0.0\", 0)"))
        assertFalse(File("src/main/java/cafe/kankipro/warp/core/SplitTunnel.kt").exists())
    }

    @Test fun sanctionsDnsKeepsIpv6AndDohOff() {
        for (id in listOf(DnsStore.SHECAN_ID, "electro")) {
            val plan = DnsRouting.plan(profile(id))
            assertFalse(id, plan.ipv6)
            assertFalse(id, plan.dohAllowed)
            assertEquals("full-v4", plan.tunnel)
            val j = Kanki.config(ctx, Options(dnsId = id, doh = true, ip = IpFamily.BOTH), 9, emptyList())
            assertEquals("v4", j.getString("ip"))
            assertFalse(j.has("doh"))
            val g = Kanki.gameConfig(ctx, Options(gamer = true, dnsId = id, doh = true, ip = IpFamily.BOTH), 9, emptyList(), Kanki.WG)
            assertEquals("v4", g.getString("ip")); assertFalse(g.has("doh"))
        }
        val custom = DnsStore(SharedPrefsKv.of(ctx)).add("دلخواه", "5.202.100.101", "2a01:4f8::1").getOrThrow()
        val plan = Kanki.dnsPlan(ctx, Options(dnsId = custom.id))
        assertEquals(DnsRouting.Mode.CUSTOM, plan.mode)
        assertFalse(plan.ipv6); assertFalse(plan.dohAllowed)
        assertEquals("the IPv6 server has no route, so it is left out", listOf("5.202.100.101"), plan.dns)
        // a DNS of the user's with IPv6 servers only keeps the IPv6 route it needs
        assertTrue(DnsRouting.plan(DnsProfile("u-6", "v6", "2a01:4f8::1", "", false)).ipv6)
        // Cloudflare and AdGuard: the full tunnel with IPv6 and DoH, as before
        for (id in listOf("cloudflare", "adguard")) assertTrue(DnsRouting.plan(profile(id)).let { it.ipv6 && it.dohAllowed })
        val cf = Kanki.config(ctx, Options(dnsId = "cloudflare", doh = true, ip = IpFamily.BOTH), 9, emptyList())
        assertFalse(cf.has("ip")); assertEquals("https://1.1.1.1/dns-query", cf.getString("doh"))
    }

    @Test fun theReportLine() {
        assertEquals("dns mode: shecan-pro (185.51.200.1, 178.22.122.101) | tunnel: full-v4 | ipv6: off | private_dns: off",
            DnsRouting.logLine(DnsRouting.plan(profile(DnsStore.SHECAN_ID)), "off"))
        assertEquals("dns mode: electro (78.157.42.100, 78.157.42.101) | tunnel: full-v4 | ipv6: off | private_dns: hostname",
            DnsRouting.logLine(DnsRouting.plan(profile("electro")), "hostname"))
        assertEquals("dns mode: cloudflare (1.1.1.1, 1.0.0.1) | tunnel: full | ipv6: on | private_dns: opportunistic",
            DnsRouting.logLine(DnsRouting.plan(profile("cloudflare")), "opportunistic"))
    }

    @Test fun privateDnsIsReadAndWarnedAbout() {
        assertEquals("off", PrivateDns.normalize("off", 34))
        assertEquals("opportunistic", PrivateDns.normalize(null, 28))
        assertEquals("off", PrivateDns.normalize(null, 27))
        Settings.Global.putString(ctx.contentResolver, "private_dns_mode", "hostname")
        assertTrue(PrivateDns.blocks(PrivateDns.mode(ctx)))
        Settings.Global.putString(ctx.contentResolver, "private_dns_mode", "off")
        assertFalse(PrivateDns.blocks(PrivateDns.mode(ctx)))
    }

    @Test fun theOldDirectSwitchIsGone() {
        // an options file of 0.18.3 (with «dnsDirect») still reads, and nothing writes it again
        val o = Options.fromJson("{\"dnsId\":\"shecan\",\"dnsDirect\":false}")
        assertEquals("shecan", o.dnsId)
        assertFalse(o.toJson().contains("dnsDirect"))
    }

    // ------------------------------------------------ 2. the four pools, never mixed

    private val wgPorts = EndpointPools.WG_PORTS
    private val masquePorts = listOf(443, 500, 1701, 4500, 4443, 8443, 8095)

    @Test fun theFourPoolsAreExactlyTheseRangesAndPorts() {
        fun of(r: Route, p: Proto) = EndpointPools.pools(r, p).map { it.cidr to it.ports }
        assertEquals(EndpointPools.PERSONAL_WG_RANGES.map { it to wgPorts }, of(Route.PERSONAL, Proto.WG))
        assertEquals(listOf("162.159.198.0/24" to masquePorts), of(Route.PERSONAL, Proto.H3))
        assertEquals(listOf("162.159.198.0/24" to masquePorts), of(Route.PERSONAL, Proto.H2))
        assertEquals(listOf("162.159.193.0/24" to wgPorts), of(Route.ZERO_TRUST, Proto.WG))
        assertEquals(listOf("162.159.197.0/24" to masquePorts), of(Route.ZERO_TRUST, Proto.H3))
        assertTrue(of(Route.ZERO_TRUST, Proto.H2).isEmpty())
    }

    @Test fun noAddressBelongsToTwoPools() {
        val samples = listOf(
            "162.159.192.7", "162.159.195.7", "188.114.96.7", "188.114.99.250", "162.159.198.7",
            "162.159.193.7", "162.159.197.7", "162.159.199.7", "162.159.196.7", "162.159.204.7", "188.114.100.1",
        )
        val pools = listOf(Route.PERSONAL to Proto.WG, Route.PERSONAL to Proto.H3, Route.ZERO_TRUST to Proto.WG, Route.ZERO_TRUST to Proto.H3)
        for (ip in samples) {
            val homes = pools.filter { (r, p) -> EndpointPools.pools(r, p).any { it.contains(ip) } }
            assertTrue("$ip in ${homes.size} pools", homes.size <= 1)
        }
        assertEquals("استخر WG عادی", EndpointPools.homeOf("188.114.98.1:2408"))
        assertEquals("استخر Masque عادی", EndpointPools.homeOf("162.159.198.1:443"))
        assertEquals("استخر WG مسیر Z", EndpointPools.homeOf("162.159.193.1:2408"))
        assertEquals("استخر Masque مسیر Z", EndpointPools.homeOf("162.159.197.1:443"))
        assertEquals("بیرون از استخرهای WARP", EndpointPools.homeOf("162.159.199.1:443"))
    }

    @Test fun scansListsImportsAndExportsStayInTheirPool() {
        for (c in Category.entries) for (fast in listOf(true, false)) {
            val t = EndpointPools.scanTargets(c.route, c.proto, fast, rnd = Random(11))
            assertTrue(c.key, t.isNotEmpty() && t.all { c.allows(it) })
        }
        // the WireGuard pool is scanned on its 54 ports, every one of them
        val wg = EndpointPools.scanTargets(Route.PERSONAL, Proto.WG, fast = false, rnd = Random(12))
        assertEquals(wgPorts.toSet(), wg.map { it.substringAfterLast(':').toInt() }.toSet())
        // the quick fallback scans of the connect path sample the same pools
        assertTrue(WgScan.candidates(80).all { Category.NORMAL_WG.allows(it) })

        val file = listOf("162.159.192.1:2408", "188.114.97.3:1002", "188.114.97.3:4500", "162.159.198.1:8443",
            "162.159.193.4:2408", "162.159.197.3:443", "162.159.199.2:443", "162.159.193.4:443")
        val expect = mapOf(
            Category.NORMAL_WG to listOf("162.159.192.1:2408", "188.114.97.3:1002", "188.114.97.3:4500"),
            Category.GAME_NORMAL_WG to listOf("162.159.192.1:2408", "188.114.97.3:1002", "188.114.97.3:4500"),
            Category.NORMAL_H3 to listOf("162.159.198.1:8443"),
            Category.GAME_NORMAL_H3 to listOf("162.159.198.1:8443"),
            Category.NORMAL_H2 to listOf("162.159.198.1:8443"),
            Category.GAME_Z_WG to listOf("162.159.193.4:2408"),
            Category.GAME_Z_H3 to listOf("162.159.197.3:443"),
        )
        for ((c, inside) in expect) assertEquals(c.key, inside, IpTest.splitForCategory(c, file).first)

        // a saved list keeps only its own pool, and an export takes only its own pool's servers
        val st = EndpointStore(MapKv())
        st.save(Category.GAME_Z_WG, NetKind.WIFI, file.map { WgScan.Hit(it, 80, 1, 0) })
        assertEquals(listOf("162.159.193.4:2408"), st.list(Category.GAME_Z_WG, NetKind.WIFI).map { it.endpoint })
        val spec = ConfExport.Spec(Category.GAME_Z_WG, wg(), ConfExport.Format.WIREGUARD, ConfExport.STANDARD_DNS)
        assertEquals(listOf("Endpoint = 162.159.193.4:2408"),
            ConfExport.confs(spec, file.map { ConfExport.Server(it, "FRA") }).map { it.second.lines().first { l -> l.startsWith("Endpoint") } })
    }

    // ------------------------------------------------ 3. .conf files and the ZIP

    private fun wg() = WarpWg("yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=", "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=",
        "172.16.0.2", "2606:4700:110:8a36::2", ByteArray(0))

    @Test fun amneziaFileHasS1S2AndNoSignatures() {
        val text = ConfExport.render(wg(), "162.159.192.1:2408", ConfExport.Format.AMNEZIA, listOf("185.51.200.1", "178.22.122.101"))
        val expected = """
            [Interface]
            PrivateKey = ${wg().privateKey}
            Address = 172.16.0.2/32, 2606:4700:110:8a36::2/128
            DNS = 185.51.200.1, 178.22.122.101
            MTU = 1280
            Jc = 4
            Jmin = 40
            Jmax = 70
            S1 = 0
            S2 = 0
            H1 = 1
            H2 = 2
            H3 = 3
            H4 = 4

            [Peer]
            PublicKey = ${wg().peerKey}
            AllowedIPs = 0.0.0.0/0, ::/0
            Endpoint = 162.159.192.1:2408
            PersistentKeepalive = 25

        """.trimIndent()
        assertEquals(expected, text)
        assertFalse(text.lines().any { Regex("^I[1-5]\\s*=").containsMatchIn(it) })
    }

    @Test fun wireguardFileIsPlain() {
        val text = ConfExport.render(wg(), "162.159.193.10:500", ConfExport.Format.WIREGUARD, ConfExport.STANDARD_DNS)
        val expected = """
            [Interface]
            PrivateKey = ${wg().privateKey}
            Address = 172.16.0.2/32, 2606:4700:110:8a36::2/128
            DNS = 1.1.1.1, 1.0.0.1
            MTU = 1280

            [Peer]
            PublicKey = ${wg().peerKey}
            AllowedIPs = 0.0.0.0/0, ::/0
            Endpoint = 162.159.193.10:500
            PersistentKeepalive = 25

        """.trimIndent()
        assertEquals(expected, text)
        for (k in listOf("Jc", "Jmin", "Jmax", "S1", "S2", "H1", "H2", "H3", "H4", "I1", "I2", "I3", "I4"))
            assertFalse(k, text.lines().any { it.startsWith("$k ") || it.startsWith("$k=") })
        // an account without IPv6 gets only its /32
        val v4only = ConfExport.render(wg().copy(ipv6 = ""), "162.159.192.1:2408", ConfExport.Format.WIREGUARD, ConfExport.STANDARD_DNS)
        assertTrue("Address = 172.16.0.2/32" in v4only.lines())
    }

    @Test fun iataToCountry() {
        val table = mapOf(
            "FRA" to "DE", "MUC" to "DE", "DUS" to "DE", "BER" to "DE", "AMS" to "NL", "IST" to "TR", "ADB" to "TR", "ESB" to "TR",
            "GYD" to "AZ", "EVN" to "AM", "TBS" to "GE", "CDG" to "FR", "MRS" to "FR", "LHR" to "GB", "MAN" to "GB", "HEL" to "FI",
            "ARN" to "SE", "VIE" to "AT", "ZRH" to "CH", "DXB" to "AE", "BGW" to "IQ", "EBL" to "IQ", "WAW" to "PL", "MIL" to "IT",
            "FCO" to "IT", "MAD" to "ES", "BCN" to "ES", "SOF" to "BG", "OTP" to "RO", "PRG" to "CZ", "BUD" to "HU", "ATH" to "GR",
        )
        for ((iata, cc) in table) assertEquals(iata, cc, ConfExport.countryCode(iata))
        assertEquals("DE", ConfExport.countryCode("fra"))
        assertEquals("CF", ConfExport.countryCode(""))
        assertEquals("CF", ConfExport.countryCode("ZZZ"))
    }

    @Test fun fileNamesByCountryAndProtocolFitTheWireGuardApp() {
        val colos = listOf("FRA", "GYD", "IST", "EVN", "", "AMS", "MUC", "ZZZ", "TBS", "VIE", "DXB")
        val personal = colos.mapIndexed { i, c -> ConfExport.Server("162.159.192.${i + 1}:2408", c) }
        val team = colos.mapIndexed { i, c -> ConfExport.Server("162.159.193.${i + 1}:2408", c) }
        val cases = listOf(
            Triple(Category.NORMAL_WG, ConfExport.Format.WIREGUARD, personal) to listOf("DE-WG-1", "AZ-WG-2", "TR-WG-3", "AM-WG-4", "CF-WG-5"),
            Triple(Category.GAME_NORMAL_WG, ConfExport.Format.AMNEZIA, personal) to listOf("DE-Amnezia-1", "AZ-Amnezia-2"),
            Triple(Category.GAME_Z_WG, ConfExport.Format.WIREGUARD, team) to listOf("DE-Z-WG-1", "AZ-Z-WG-2"),
            Triple(Category.GAME_Z_WG, ConfExport.Format.AMNEZIA, team) to listOf("DE-Z-Amnezia-1", "AZ-Z-Amnezia-2"),
        )
        for ((args, head) in cases) {
            val (c, f, servers) = args
            val names = ConfExport.confs(ConfExport.Spec(c, wg(), f, ConfExport.STANDARD_DNS), servers).map { it.first }
            assertEquals("at most ten", 10, names.size)
            assertEquals(head, names.take(head.size).map { it.removeSuffix(".conf") })
            for (n in names) {
                assertTrue(n, n.endsWith(".conf"))
                assertTrue("$n fits ^[A-Za-z0-9_.-]{1,15}$", ConfExport.NAME_RULE.matches(n.removeSuffix(".conf")))
            }
        }
        // the longest one, row ten of route Z with Amnezia, is exactly 15
        assertEquals("CF-Z-Amnezia-10", ConfExport.confName(9, "CF", z = true, format = ConfExport.Format.AMNEZIA).removeSuffix(".conf"))
    }

    @Test fun theZipIsNamedAndHoldsTheFiles() {
        val servers = (1..12).map { ConfExport.Server("162.159.192.$it:2408", "FRA") }
        val confs = ConfExport.confs(ConfExport.Spec(Category.NORMAL_WG, wg(), ConfExport.Format.AMNEZIA, ConfExport.STANDARD_DNS), servers)
        val names = ArrayList<String>()
        ZipInputStream(ByteArrayInputStream(ConfExport.zip(confs))).use { z ->
            while (true) {
                val e = z.nextEntry ?: break
                names += e.name
                assertEquals(confs.first { it.first == e.name }.second, z.readBytes().toString(Charsets.UTF_8))
            }
        }
        assertEquals((1..10).map { "DE-Amnezia-$it.conf" }, names)
        val at = LocalDateTime.of(2026, 12, 4, 9, 5)
        assertEquals("KankiWarp-DE-Amnezia-20261204-0905.zip", ConfExport.zipName(Category.NORMAL_WG, ConfExport.Format.AMNEZIA, servers, at))
        assertEquals("KankiWarp-MIX-WG-20261204-0905.zip", ConfExport.zipName(Category.NORMAL_WG, ConfExport.Format.WIREGUARD,
            listOf(ConfExport.Server("162.159.192.1:2408", "FRA"), ConfExport.Server("162.159.192.2:2408", "IST")), at))
        assertEquals("KankiWarp-Z-WG-20261204-0905.zip", ConfExport.zipName(Category.GAME_Z_WG, ConfExport.Format.WIREGUARD, servers, at))
        assertFalse(ConfExport.exportable(Category.NORMAL_H3))
        assertFalse(ConfExport.exportable(Category.GAME_Z_H3))
    }

    @Test fun theSheetChoicesFormatAndDns() {
        val f = File(Kanki.dir(ctx), Kanki.WG)
        f.writeText("""{"kind":"wg","private_key":"${wg().privateKey}","peer_public":"${wg().peerKey}","v4":"172.16.0.2","v6":"2606:4700:110:8a36::2"}""")
        try {
            val o = Options(dnsId = DnsStore.SHECAN_ID, transport = Transport.AMNEZIA)
            assertEquals(ConfExport.Format.AMNEZIA, ConfExport.defaultFormat(o, Category.NORMAL_WG))
            assertEquals(ConfExport.Format.WIREGUARD, ConfExport.defaultFormat(o.copy(transport = Transport.WIREGUARD), Category.NORMAL_WG))
            val std = ConfExport.specFor(ctx, o, Category.NORMAL_WG)
            assertNotNull(std)
            assertEquals(listOf("1.1.1.1", "1.0.0.1"), std!!.dns)
            assertEquals(ConfExport.Format.AMNEZIA, std.format)
            val app = ConfExport.specFor(ctx, o, Category.NORMAL_WG, ConfExport.Format.WIREGUARD, ConfExport.DnsChoice.APP)!!
            assertEquals(listOf("185.51.200.1", "178.22.122.101"), app.dns)
            assertEquals(ConfExport.Format.WIREGUARD, app.format)
            assertEquals(wg().privateKey, app.wg.privateKey)
            ZeroTrust.remove(ctx)
            assertNull("no team: nothing to export for Z", ConfExport.specFor(ctx, Options(), Category.GAME_Z_WG))
        } finally {
            f.delete()
        }
    }
}
