package cafe.kankipro.warp.core

import android.content.ContentValues
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.os.Build
import android.os.Environment
import android.provider.MediaStore
import androidx.core.content.FileProvider
import java.io.ByteArrayOutputStream
import java.io.File
import java.time.LocalDateTime
import java.time.format.DateTimeFormatter
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream

/**
 * Up to [MAX] WireGuard / Amnezia configs of one WG list, in one ZIP for another app (WireGuard,
 * AmneziaVPN, v2rayNG…): the real keys and addresses of the account that list connects with
 * (`wg.json`, or the team's `team-<team>.json` for «مسیر Z»), Cloudflare's peer key, the user's own DNS
 * and MTU, and for Amnezia the same junk and signature packets our own engine sends.
 */
object ConfExport {
    const val MAX = 10
    const val FOLDER = "KankiWarp"
    private val STAMP: DateTimeFormatter = DateTimeFormatter.ofPattern("yyyyMMdd-HHmm")

    /** What one export needs; [amnezia] adds the disguise keys (Jc, Jmin, Jmax, H1–H4, I1–I4). */
    data class Spec(val category: Category, val wg: WarpWg, val amnezia: Boolean, val dns: List<String>, val mtu: Int, val junk: GameJunk)

    /** Only the lists whose servers speak WireGuard can be exported. */
    fun exportable(c: Category): Boolean = c.proto == Proto.WG

    /** «KankiWarp-WG-20261203-1830.zip», or «KankiWarp-Z-…» for the team's list. */
    fun zipName(c: Category, at: LocalDateTime): String =
        "KankiWarp-${if (c.route == Route.ZERO_TRUST) "Z" else "WG"}-${STAMP.format(at)}.zip"

    /**
     * The file inside the ZIP: «kw01-awg.conf». WireGuard names a tunnel after its file and takes at
     * most 15 characters of [A-Za-z0-9_=+.-], so the endpoint stays inside the file, not in its name.
     */
    fun confName(i: Int, amnezia: Boolean): String = "kw%02d-%s.conf".format(i + 1, if (amnezia) "awg" else "wg")

    /** The configs, at most [MAX], the endpoints in the order given (doubles dropped). */
    fun confs(spec: Spec, endpoints: List<String>): List<Pair<String, String>> {
        require(exportable(spec.category)) { "${spec.category.key} is not a WireGuard list" }
        return endpoints.distinct().take(MAX).mapIndexed { i, ep ->
            confName(i, spec.amnezia) to spec.wg.config(ep, spec.amnezia, spec.mtu, spec.dns, spec.junk)
        }
    }

    fun zip(files: List<Pair<String, String>>): ByteArray {
        val out = ByteArrayOutputStream()
        ZipOutputStream(out).use { z ->
            for ((name, text) in files) {
                z.putNextEntry(ZipEntry(name))
                z.write(text.toByteArray(Charsets.UTF_8))
                z.closeEntry()
            }
        }
        return out.toByteArray()
    }

    /**
     * The settings [c] connects with: its account (the team's for «مسیر Z»), Amnezia or plain WireGuard
     * as the user has it, the user's DNS and MTU. Null when that account is not on this phone yet.
     */
    fun specFor(ctx: Context, o: Options, c: Category): Spec? {
        if (!exportable(c)) return null
        val file = if (c.route == Route.ZERO_TRUST) ZeroTrust.team(ctx)?.let { ZeroTrust.wgName(it) } ?: return null else Kanki.WG
        val wg = WarpWg.load(File(Kanki.dir(ctx), file)) ?: return null
        val t = if (c.gamer) o.gameTransport else o.transport
        val amnezia = t == Transport.AMNEZIA
        val mtu = maxOf(Options.TUN_MIN, o.mtuFor(if (amnezia) Transport.AMNEZIA else Transport.WIREGUARD))
        return Spec(c, wg, amnezia, Kanki.dnsFor(ctx, o), mtu, if (c.gamer) o.gameJunk else GameJunk.NORMAL)
    }

    /** Where it was saved: the Uri to share and the path the user sees. */
    data class Saved(val uri: Uri, val shown: String)

    /** Saves into Downloads/KankiWarp: MediaStore on Android 10 and later, the folder itself before. */
    fun save(ctx: Context, name: String, bytes: ByteArray, mime: String = "application/zip"): Saved {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            val values = ContentValues().apply {
                put(MediaStore.MediaColumns.DISPLAY_NAME, name)
                put(MediaStore.MediaColumns.MIME_TYPE, mime)
                put(MediaStore.MediaColumns.RELATIVE_PATH, "${Environment.DIRECTORY_DOWNLOADS}/$FOLDER")
                put(MediaStore.MediaColumns.IS_PENDING, 1)
            }
            val r = ctx.contentResolver
            val uri = r.insert(MediaStore.Downloads.EXTERNAL_CONTENT_URI, values) ?: error("Downloads refused the file")
            try {
                r.openOutputStream(uri)?.use { it.write(bytes) } ?: error("Downloads gave no stream")
                r.update(uri, ContentValues().apply { put(MediaStore.MediaColumns.IS_PENDING, 0) }, null, null)
            } catch (e: Exception) {
                r.delete(uri, null, null)
                throw e
            }
            return Saved(uri, "Download/$FOLDER/$name")
        }
        @Suppress("DEPRECATION")
        val dir = File(Environment.getExternalStoragePublicDirectory(Environment.DIRECTORY_DOWNLOADS), FOLDER)
        if (!dir.isDirectory && !dir.mkdirs()) error("could not make ${dir.path}")
        val f = File(dir, name)
        f.writeBytes(bytes)
        return Saved(FileProvider.getUriForFile(ctx, "${ctx.packageName}.files", f), "Download/$FOLDER/$name")
    }

    fun share(ctx: Context, saved: Saved, mime: String = "application/zip") {
        val send = Intent(Intent.ACTION_SEND).apply {
            type = mime
            putExtra(Intent.EXTRA_STREAM, saved.uri)
            addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
        }
        ctx.startActivity(Intent.createChooser(send, "اشتراک‌گذاری").addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))
    }
}
