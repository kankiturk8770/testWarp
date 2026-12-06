package cafe.kankipro.warp.core

import android.content.Context
import android.os.Looper
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config
import java.io.File

/**
 * 0.18.1: «مسیر Z» from the pasted KZ1 code to the core and back, the way the gamer's popup and the
 * settings card run it. The core's side is played back from what our core really answered in its own
 * end-to-end test (core/lib/main_test.go TestWriteAppFixtures, against a stand-in Access and API):
 * both devices made, Access refusing the service token (the phone's 0.18.0 crash), an unknown team,
 * Cloudflare's half reply, a panic caught in the core. Then everything that may throw on our side.
 * Nothing of it may close the app: every failure is a short code on the popup and the whole story in the log.
 */
@RunWith(AndroidJUnit4::class)
@Config(sdk = [34])
class ZActivationTest {
    private val ctx: Context get() = ApplicationProvider.getApplicationContext()
    private val id = "4f3c2b1a0d9e8f7a.access"
    private val secret = "9a8b7c6d5e4f3a2b1c0d9e8f7a6b5c4d3e"
    private val code get() = ZeroTrust.encodeInvite("acme", id, secret)
    private val original = ZeroTrust.registrar

    private data class Call(val team: String, val wg: Boolean, val masque: Boolean, val token: String, val id: String, val secret: String)
    private val calls = mutableListOf<Call>()

    private fun fixture(name: String): String =
        javaClass.classLoader!!.getResource("zcore/$name")!!.readText().trim()

    /** Our core as it answered: writes the account files it wrote, then gives its reply. */
    private fun core(reply: String, vararg files: String) = ZeroTrust.Registrar { c, team, wg, masque, token, sid, sec ->
        calls += Call(team, wg, masque, token, sid, sec)
        for (f in files) File(Kanki.dir(c), f).apply { parentFile?.mkdirs() }.writeText(fixture(f))
        Kanki.teamReply(reply)
    }

    @Before fun clean() {
        // Robolectric has no Android Keystore: an in-memory AES key seals the secret the same way
        SecretBox.key = { testKey }
        ZeroTrust.remove(ctx)
        Engine.clearLog()
        calls.clear()
    }

    private val testKey = javax.crypto.KeyGenerator.getInstance("AES").apply { init(256) }.generateKey()

    @After fun restore() {
        ZeroTrust.registrar = original
        ZeroTrust.remove(ctx)
    }

    /** Waits for the activation to end (the core answered or it failed), running the main thread's queue. */
    private fun settle(): ZeroTrust.State {
        val until = System.currentTimeMillis() + 10_000
        while (System.currentTimeMillis() < until) {
            shadowOf(Looper.getMainLooper()).idle()
            if (ZeroTrust.state.value.step != ZeroTrust.Step.WORKING) {
                Thread.sleep(50)
                shadowOf(Looper.getMainLooper()).idle()
                return ZeroTrust.state.value
            }
            Thread.sleep(10)
        }
        throw AssertionError("the activation never ended: ${ZeroTrust.state.value}")
    }

    private fun log() = Engine.log.value.joinToString("\n")

    private fun activate(): Pair<ZeroTrust.State, Boolean> {
        var done = false
        ZeroTrust.activate(ctx, code) { done = true }
        return settle() to done
    }

    @Test fun theCodeReachesTheCoreAsBothDevicesWithTheServiceToken() {
        ZeroTrust.registrar = core(fixture("both.reply.json"), "team-acme.json", "team-acme-masque.json")
        val (s, done) = activate()
        assertEquals(listOf(Call("acme", wg = true, masque = true, token = "", id = id, secret = secret)), calls)
        assertEquals(ZeroTrust.Step.ON, s.step)
        assertTrue(s.masque)
        assertEquals("", s.error)
        assertTrue("the popup closes and the Z switch turns on", done)
        assertEquals("acme", ZeroTrust.team(ctx))
        assertNotNull(ZeroTrust.identity(ctx))
        assertTrue(ZeroTrust.masqueFile(ctx)!!.name == "team-acme-masque.json")
        assertTrue(ZeroTrust.hasServiceToken(ctx))
        assertTrue(log(), "WireGuard registered (100.96.0.7, gateway 162.159.193.10)" in log())
        assertTrue(log(), "MASQUE registered (100.96.0.8, gateway 162.159.197.3)" in log())
    }

    @Test fun accessRefusingTheTokenIsAnErrorOnThePopupNotACrash() {
        // the phone's 0.18.0 case: the core crashed on exactly this answer
        ZeroTrust.registrar = core(fixture("rejected.reply.json"))
        val (s, done) = activate()
        assertEquals(ZeroTrust.Step.OFF, s.step)
        assertEquals(Err.TEAM_AUTH_REJECTED, s.error)
        assertFalse("the popup stays open with the code", done)
        assertEquals(null, ZeroTrust.team(ctx))
        assertFalse(File(Kanki.dir(ctx), "team-acme.json").exists())
        assertFalse(ZeroTrust.hasServiceToken(ctx))
        assertTrue(log(), "MASQUE device: ERR TEAM_AUTH_REJECTED: not tried, Access refused the team first" in log())
        assertTrue(log(), "did not accept the service token" in log())
    }

    @Test fun anUnknownTeamSaysSo() {
        ZeroTrust.registrar = core(fixture("notfound.reply.json"))
        val (s, done) = activate()
        assertEquals(Err.TEAM_NOT_FOUND, s.error)
        assertFalse(done)
    }

    @Test fun halfAReplyKeepsWireGuardAndSaysMasqueIsMissing() {
        ZeroTrust.registrar = core(fixture("incomplete.reply.json"), "team-acme.json")
        val (s, done) = activate()
        assertEquals(ZeroTrust.Step.ON, s.step)
        assertFalse(s.masque)
        assertEquals(Err.CORE_ERROR, s.error)
        assertTrue(done)
        assertTrue(log(), "MASQUE device: ERR CORE_ERROR: cloudflare answered without a peer" in log())
    }

    @Test fun aPanicTheCoreCaughtIsACode() {
        ZeroTrust.registrar = core(fixture("panic.reply.json"))
        val (s, done) = activate()
        assertEquals("CORE_PANIC", s.error)
        assertFalse(done)
        assertTrue(log(), "internal error in kanki_register" in log())
    }

    @Test fun noAnswerOrNotJsonIsACode() {
        for (raw in listOf(null, "", "not json", "{}", "null", "{\"ok\":true}")) {
            ZeroTrust.registrar = ZeroTrust.Registrar { _, _, _, _, _, _, _ -> Kanki.teamReply(raw) }
            val (s, done) = activate()
            assertEquals("reply $raw", Err.CORE_ERROR, s.error)
            assertNotEquals(ZeroTrust.Step.ON, s.step)
            assertFalse(done)
        }
    }

    @Test fun theCoreSayingWireGuardWasMadeWithoutTheFileIsNotTrusted() {
        ZeroTrust.registrar = core(fixture("both.reply.json")) // no files written
        val (s, done) = activate()
        assertEquals(Err.CORE_ERROR, s.error)
        assertFalse(done)
        assertTrue(log(), "is not a WireGuard account" in log())
    }

    @Test fun anythingThrownIsAnErrorWithItsStackInTheLog() {
        val thrown = listOf<Throwable>(
            IllegalStateException("boom"), UnsatisfiedLinkError("no implementation found for kankiRegister"),
            NullPointerException(), OutOfMemoryError("test"),
        )
        for (t in thrown) {
            Engine.clearLog()
            ZeroTrust.registrar = ZeroTrust.Registrar { _, _, _, _, _, _, _ -> throw t }
            val (s, done) = activate()
            assertEquals(Err.APP_ERROR, s.error)
            assertEquals(ZeroTrust.Step.OFF, s.step)
            assertFalse(done)
            assertTrue(log(), "ERR APP_ERROR: ${t.javaClass.name}" in log())
            assertTrue("the stack is there: ${log()}", log().lines().any { it.trim().startsWith("at ") })
        }
    }

    @Test fun whatRunsAfterTheActivationMayThrowToo() {
        ZeroTrust.registrar = core(fixture("both.reply.json"), "team-acme.json", "team-acme-masque.json")
        ZeroTrust.activate(ctx, code) { throw IllegalStateException("the screen went away") }
        val s = settle()
        assertEquals(ZeroTrust.Step.ON, s.step)
        assertTrue(log(), "after activation: ERR APP_ERROR" in log())
    }

    @Test fun theSettingsCardsCompleteMasqueUsesTheSavedCode() {
        ZeroTrust.registrar = core(fixture("incomplete.reply.json"), "team-acme.json")
        activate()
        calls.clear()
        ZeroTrust.registrar = core(fixture("both.reply.json"), "team-acme-masque.json")
        ZeroTrust.completeMasque(ctx)
        val s = settle()
        assertEquals(listOf(Call("acme", wg = false, masque = true, token = "", id = id, secret = secret)), calls)
        assertEquals(ZeroTrust.Step.ON, s.step)
        assertTrue(s.masque)
        // and a throw there keeps the team on, with the code
        ZeroTrust.registrar = ZeroTrust.Registrar { _, _, _, _, _, _, _ -> error("x") }
        ZeroTrust.completeMasque(ctx)
        val s2 = settle()
        assertEquals(ZeroTrust.Step.ON, s2.step)
        assertEquals(Err.APP_ERROR, s2.error)
    }

    @Test fun aBadCodeNeverReachesTheCore() {
        ZeroTrust.registrar = core(fixture("both.reply.json"))
        for (bad in listOf("", "KZ1-", "KZ1-!!!", "KZ1-" + "A".repeat(5000), "acme|short|x", "\u0000￿")) {
            ZeroTrust.activate(ctx, bad)
            assertEquals(Err.INVALID_Z_CODE, ZeroTrust.state.value.error)
        }
        assertTrue(calls.isEmpty())
    }

    @Test fun withoutOurCoreTheRealPathAnswersInsteadOfCrashing() {
        // the JVM has no libkwarp.so: the real Kanki.registerTeam behind the popup
        ZeroTrust.registrar = original
        val (s, done) = activate()
        assertEquals(Err.CORE_NOT_LOADED, s.error)
        assertFalse(done)
    }

    @Test fun theLogIsOnDiskAndALastCrashComesBack() {
        val dir = CrashLog.dir(ctx).apply { mkdirs() }
        CrashLog.logFile(ctx).writeText("· kanki register team acme: WireGuard + MASQUE (service token)\n")
        CrashLog.crashFile(ctx).writeText("2026-12-03 10:00:00 the app crashed on thread «main»:\njava.lang.IllegalStateException: x\n\tat a.b.C.d(C.kt:1)\n")
        CrashLog.goCrashFile(ctx).writeText("panic: runtime error: invalid memory address or nil pointer dereference\ngoroutine 17 [running]:\nmain.deviceReply(...)\n")
        CrashLog.install(ctx)
        val shown = log()
        assertTrue(shown, "the last run ended with a crash" in shown)
        assertTrue(shown, "kanki register team acme" in shown)
        assertTrue(shown, "IllegalStateException: x" in shown)
        assertTrue(shown, "main.deviceReply" in shown)
        assertFalse("shown once", CrashLog.crashFile(ctx).exists())
        assertEquals(0L, CrashLog.goCrashFile(ctx).length())
        Engine.note("zero trust: a line after the start")
        CrashLog.flush() // the log is written by its own thread: wait for it
        assertTrue(File(dir, "kanki.log").readText().contains("a line after the start"))
    }
}
