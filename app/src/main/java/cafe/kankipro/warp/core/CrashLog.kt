package cafe.kankipro.warp.core

import android.content.Context
import java.io.File
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

/**
 * The log on disk, so a crash can still be read after the app is gone:
 *  - files/log/kanki.log: every line of the «گزارش» screen as it is written (capped; the one before is kanki.log.1);
 *  - files/log/crash.txt: a Kotlin exception nobody caught, whole, written just before the process dies;
 *  - files/log/go-crash.txt: what the Go runtime writes on a crash it cannot recover (debug.SetCrashOutput).
 * At the next start the two crash files and the last lines before them come back on the «گزارش» screen.
 */
object CrashLog {
    private const val CAP = 512 * 1024
    @Volatile private var dir: File? = null
    private val lock = Any()
    private var installed: String? = null

    fun dir(ctx: Context) = File(ctx.filesDir, "log")
    fun logFile(ctx: Context) = File(dir(ctx), "kanki.log")
    fun crashFile(ctx: Context) = File(dir(ctx), "crash.txt")
    fun goCrashFile(ctx: Context) = File(dir(ctx), "go-crash.txt")

    /** Once per process (the activity and the VPN service both call it; again only for another files dir, in tests). */
    fun install(ctx: Context) {
        val app = ctx.applicationContext ?: ctx
        synchronized(lock) {
            val d = dir(app)
            if (installed == d.path) return
            installed = d.path
            dir = d.apply { mkdirs() }
        }
        replayLastCrash(app)
        val before = Thread.getDefaultUncaughtExceptionHandler()
        Thread.setDefaultUncaughtExceptionHandler { thread, t ->
            runCatching {
                crashFile(app).writeText("${stamp()} the app crashed on thread «${thread.name}»:\n${t.stackTraceToString()}")
                write(listOf("✗ ${stamp()} APP CRASH on «${thread.name}»: $t"))
                flush()
            }
            before?.uncaughtException(thread, t)
        }
        // after replayLastCrash: the Go runtime keeps the file open and appends to it
        runCatching {
            if (Native.kankiEnsure()) Native.kankiCrashFile(goCrashFile(app).absolutePath)
                ?.takeIf { "\"ok\":true" !in it }?.let { Engine.note("go crash file: $it") }
        }
    }

    /** A caught throwable, whole: its line, then each line of its stack. */
    fun error(where: String, t: Throwable) {
        Engine.note("$where: ERR ${Err.APP_ERROR}: $t")
        Engine.coreLines(t.stackTraceToString().lines().drop(1).filter { it.isNotBlank() }.take(40).map { "    ${it.trim()}" })
    }

    /** Lines waiting for the writer thread: the log is written off the caller's thread (often the main one). */
    private val pending = java.util.concurrent.ConcurrentLinkedQueue<String>()
    private val wake = java.util.concurrent.Semaphore(0)
    private val writer by lazy {
        Thread({
            while (true) {
                wake.acquireUninterruptibly()
                wake.drainPermits()
                flush()
            }
        }, "kanki-log").apply { isDaemon = true; start() }
    }

    internal fun write(lines: List<String>) {
        if (dir == null || lines.isEmpty()) return
        pending.addAll(lines)
        writer
        wake.release()
    }

    /** Writes every waiting line now (the writer thread, and a crash before the process dies). */
    internal fun flush() {
        val d = dir ?: return
        runCatching {
            synchronized(lock) {
                val out = StringBuilder()
                while (true) out.append(pending.poll() ?: break).append('\n')
                if (out.isEmpty()) return
                val f = File(d, "kanki.log")
                if (f.length() > CAP) f.renameTo(File(d, "kanki.log.1"))
                f.appendText(out.toString())
            }
        }
    }

    private fun replayLastCrash(ctx: Context) {
        runCatching {
            val kotlin = crashFile(ctx).takeIf { it.isFile && it.length() > 0 }?.readText()
            val go = goCrashFile(ctx).takeIf { it.isFile && it.length() > 0 }?.readText()
            if (kotlin == null && go == null) return
            val before = logFile(ctx).takeIf { it.isFile }?.readLines()?.takeLast(40).orEmpty()
            val out = mutableListOf("✗ the last run ended with a crash; its last lines and the crash:")
            out += before.map { "  | $it" }
            kotlin?.let { out += it.lines().filter { l -> l.isNotBlank() }.take(60) }
            go?.let { out += "Go runtime:"; out += it.lines().filter { l -> l.isNotBlank() }.take(80) }
            Engine.replay(out)
            write(out)
            flush()
            // read once: the next start shows only a new crash (truncate, the Go runtime may hold it open)
            crashFile(ctx).delete()
            goCrashFile(ctx).writeText("")
        }
    }

    private fun stamp() = SimpleDateFormat("yyyy-MM-dd HH:mm:ss", Locale.US).format(Date())
}
