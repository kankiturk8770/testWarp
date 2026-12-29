package cafe.kankipro.warp.core

import android.content.Context
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.Config
import java.io.File
import java.net.InetAddress
import java.net.ServerSocket
import java.net.Socket
import kotlin.concurrent.thread

/** 0.22.0: «مسیر سایت‌ها», and the core's SOCKS port that only this app can use. */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [34])
class RoutesTest {
    private val ctx: Context = RuntimeEnvironment.getApplication()

    @Test fun rulesAreReadAsTheCoreReadsThem() {
        for (r in listOf("ir", ".ir", "*.shop.com", "full:one.com", "keyword:ads", "10.0.0.0/8", "1.2.3.4", "fc00::/7", "::1", "port:25", "port:3000-3010", "private", "xn--mgba.ir"))
            assertTrue(r, Routes.valid(r))
        for (r in listOf("", "a..b", "port:0", "port:9-3", "port:70000", "keyword:", "بانک.com", "1.2.3.4/40", "x/y"))
            assertFalse(r, Routes.valid(r))
        assertEquals(listOf("bank.ir", "a.com", "b.com", "10.0.0.0/8"), Routes.split(" https://Bank.ir/login?x=1، a.com;b.com\n10.0.0.0/8, a.com "))
        assertEquals(listOf("h.example"), Routes.split("http://u@h.example:8080/"))
        for (s in RouteSet.entries) assertTrue(s.rules.all(Routes::valid))
    }

    @Test fun whatTheCoreIsGiven() {
        assertNull(Routes.config(Options(), listOf("1.2.3.4")))
        assertNull(Routes.config(Options(routeDirect = "a..b"), emptyList()))
        assertFalse(Kanki.config(ctx, Options(), -1, emptyList()).has("routes"))
        val o = Options(routeSets = setOf(RouteSet.IRAN, RouteSet.HOME), routeDirect = "mybank.example ir", routeBlock = "port:25", dnsBypass = true)
        val j = Kanki.config(ctx, o, -1, emptyList()).getJSONObject("routes")
        val direct = j.getJSONArray("direct").let { a -> (0 until a.length()).map(a::getString) }
        assertEquals("private", direct.first())
        assertEquals("mybank.example", direct.last())
        assertEquals(direct.distinct(), direct)
        assertEquals("port:25", j.getJSONArray("block").getString(0))
        assertTrue(j.getBoolean("dns_out"))
        assertEquals(o.copy(), Options.fromJson(o.toJson()))
        assertEquals(emptySet<RouteSet>(), Options.fromJson("""{"transport":"AMNEZIA","v":19}""").routeSets)
        // the user's sites and the port's password are not for the log
        val cfg = Kanki.config(ctx, o, -1, emptyList())
        val pass = cfg.getString("socks_pass")
        val log = Kanki.forLog(cfg)
        assertFalse("mybank" in log.toString())
        assertFalse(pass in log.toString())
        assertEquals(direct.size, log.getJSONObject("routes").getInt("direct"))
        // a new one each time, and long
        assertEquals("127.0.0.1:0", cfg.getString("socks"))
        assertEquals(48, pass.length)
        assertEquals(pass, Kanki.socksPass)
        assertFalse(pass == Kanki.config(ctx, o, -1, emptyList()).getString("socks_pass"))
    }

    /** What the core's side (socks.go) reads: one method, name and password, then the request. */
    @Test fun theProbeGivesThePassword() {
        for (good in listOf(true, false)) ServerSocket(0, 1, InetAddress.getByName("127.0.0.1")).use { srv ->
            val got = StringBuilder()
            val t = thread {
                srv.accept().use { c ->
                    val i = c.getInputStream()
                    fun read(n: Int) = ByteArray(n) { i.read().toByte() }
                    got.append(read(3).toList()).append(' ')
                    c.getOutputStream().write(byteArrayOf(5, 2))
                    read(1)
                    got.append(String(read(i.read()))).append(':').append(String(read(i.read())))
                    c.getOutputStream().write(byteArrayOf(1, if (good) 0 else 1))
                    if (!good) return@use
                    got.append(' ').append(read(10).toList())
                    c.getOutputStream().write(byteArrayOf(5, 0, 0, 1, 0, 0, 0, 0, 0, 0))
                }
            }
            Socket("127.0.0.1", srv.localPort).use { s ->
                s.soTimeout = 3000
                val r = runCatching { Probe.socks5Connect(s, "s3cret", "1.1.1.1", 443) }
                assertEquals(good, r.isSuccess)
            }
            t.join(3000)
            assertEquals("[5, 1, 2] kanki:s3cret" + if (good) " [5, 1, 0, 1, 1, 1, 1, 1, 1, -69]" else "", got.toString())
        }
    }

    /** No new account could be made (there is no core here): the old one is back. */
    @Test fun aRefusedAccountIsNeverLost() {
        val f = File(Kanki.dir(ctx), Kanki.MASQUE)
        val text = JSONObject().put("id", "d").put("private_key", "k").put("peer_public", "p").toString()
        f.writeText(text)
        kotlinx.coroutines.runBlocking {
            if (Kanki.renew(ctx, Kanki.MASQUE) == null) fail("made an account without a core")
            assertEquals(text, f.readText())
            assertFalse(File(f.path + ".old").exists())
            assertTrue(Kanki.renew(ctx, "team-x.json") != null)
        }
        f.delete()
    }
}
