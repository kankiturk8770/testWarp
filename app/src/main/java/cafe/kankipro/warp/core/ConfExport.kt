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
 * Up to [MAX] configs of one WG list, in one ZIP for AmneziaVPN or the WireGuard app: the real keys
 * and addresses of the account that list connects with (`wg.json`, or the team's `team-<team>.json`
 * for «مسیر Z»), Cloudflare's peer key and the DNS picked in the sheet.
 *  - AmneziaVPN: Jc/Jmin/Jmax, S1 = 0, S2 = 0 and H1–H4 = 1–4 (Cloudflare's plain WireGuard types);
 *    never I1–I4, which AmneziaVPN refuses;
 *  - WireGuard: the plain file, not one Amnezia key.
 * Each file is named «<CC>-[Z-]<WG|Amnezia>-<N>.conf», CC the country of the server's data centre.
 */
object ConfExport {
    const val MAX = 10
    const val FOLDER = "KankiWarp"
    const val MTU = 1280
    private val STAMP: DateTimeFormatter = DateTimeFormatter.ofPattern("yyyyMMdd-HHmm")

    /** The junk AmneziaVPN gets: four packets of 40 to 70 bytes before each handshake. */
    const val JC = 4
    const val JMIN = 40
    const val JMAX = 70

    /** The standard DNS of the «1.1.1.1» choice. */
    val STANDARD_DNS = listOf("1.1.1.1", "1.0.0.1")

    /** The WireGuard app names a tunnel after its file (without .conf): at most 15 of these characters. */
    val NAME_RULE = Regex("^[A-Za-z0-9_.-]{1,15}$")

    /** The country code when the data centre is not known. */
    const val UNKNOWN_CC = "CF"

    enum class Format(val title: String) { AMNEZIA("AmneziaVPN"), WIREGUARD("WireGuard ساده") }
    enum class DnsChoice(val title: String) { STANDARD("1.1.1.1 (استاندارد)"), APP("DNS فعلی برنامه") }

    /** What one export needs: the list, its account, the file format and the DNS inside the files. */
    data class Spec(val category: Category, val wg: WarpWg, val format: Format, val dns: List<String>)

    /** One server of the export: its endpoint and the data centre it reached (blank when not known). */
    data class Server(val endpoint: String, val colo: String = "")

    /** Only the lists whose servers speak WireGuard can be exported. */
    fun exportable(c: Category): Boolean = c.proto == Proto.WG

    /** Amnezia when the protocol picked is AWG, else plain WireGuard. */
    fun defaultFormat(o: Options): Format = if (o.transport == Transport.AMNEZIA) Format.AMNEZIA else Format.WIREGUARD

    /** «FRA» → «DE», «GYD» → «AZ»; [UNKNOWN_CC] when the data centre is blank or not in [Colos]. */
    fun countryCode(colo: String): String =
        Colos.COUNTRY[colo.trim().uppercase()]?.takeIf { it.matches(Regex("[A-Z]{2}")) } ?: UNKNOWN_CC

    private fun protoTag(f: Format) = if (f == Format.AMNEZIA) "Amnezia" else "WG"

    /** «DE-WG-1.conf», «DE-Z-Amnezia-10.conf»: row [i] (from 0), country [cc]. */
    fun confName(i: Int, cc: String, z: Boolean, format: Format): String =
        "$cc-${if (z) "Z-" else ""}${protoTag(format)}-${i + 1}.conf"

    /**
     * «KankiWarp-DE-Amnezia-20261204-1830.zip» (one country), «KankiWarp-MIX-WG-…» (several), or
     * «KankiWarp-Z-WG-…» for the team's list.
     */
    fun zipName(c: Category, format: Format, servers: List<Server>, at: LocalDateTime): String {
        val where = when {
            c.route == Route.ZERO_TRUST -> "Z"
            else -> servers.map { countryCode(it.colo) }.distinct().singleOrNull() ?: "MIX"
        }
        return "KankiWarp-$where-${protoTag(format)}-${STAMP.format(at)}.zip"
    }

    /** One .conf, exactly as AmneziaVPN ([Format.AMNEZIA]) or the WireGuard app reads it. */
    fun render(wg: WarpWg, endpoint: String, format: Format, dns: List<String>): String = buildString {
        appendLine("[Interface]")
        appendLine("PrivateKey = ${wg.privateKey}")
        appendLine("Address = " + listOfNotNull(
            wg.ipv4.takeIf { it.isNotBlank() }?.let { it.substringBefore('/') + "/32" },
            wg.ipv6.takeIf { it.isNotBlank() }?.let { it.substringBefore('/') + "/128" },
        ).joinToString(", "))
        appendLine("DNS = " + dns.joinToString(", "))
        appendLine("MTU = $MTU")
        if (format == Format.AMNEZIA) {
            appendLine("Jc = $JC")
            appendLine("Jmin = $JMIN")
            appendLine("Jmax = $JMAX")
            appendLine("S1 = 0")
            appendLine("S2 = 0")
            for (n in 1..4) appendLine("H$n = $n")
        }
        appendLine()
        appendLine("[Peer]")
        appendLine("PublicKey = ${wg.peerKey}")
        appendLine("AllowedIPs = 0.0.0.0/0, ::/0")
        appendLine("Endpoint = $endpoint")
        appendLine("PersistentKeepalive = 25")
    }

    /** The configs, at most [MAX], the servers in the order given (doubles and other pools' addresses dropped). */
    fun confs(spec: Spec, servers: List<Server>): List<Pair<String, String>> {
        require(exportable(spec.category)) { "${spec.category.key} is not a WireGuard list" }
        val z = spec.category.route == Route.ZERO_TRUST
        return servers.distinctBy { it.endpoint }.filter { spec.category.allows(it.endpoint) }.take(MAX).mapIndexed { i, s ->
            confName(i, countryCode(s.colo), z, spec.format) to render(spec.wg, s.endpoint, spec.format, spec.dns)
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
     * The settings [c] is exported with: its account (the team's for «مسیر Z»), [format], and the DNS
     * of [dns] (1.1.1.1, or the one the app uses now: Shecan Pro, Electro, the user's…). Null when that
     * account is not on this phone yet.
     */
    fun specFor(ctx: Context, o: Options, c: Category, format: Format = defaultFormat(o), dns: DnsChoice = DnsChoice.STANDARD): Spec? {
        if (!exportable(c)) return null
        val file = if (c.route == Route.ZERO_TRUST) ZeroTrust.team(ctx)?.let { ZeroTrust.wgName(it) } ?: return null else Kanki.WG
        val wg = WarpWg.load(File(Kanki.dir(ctx), file)) ?: return null
        val servers = if (dns == DnsChoice.STANDARD) STANDARD_DNS else Kanki.dnsFor(ctx, o).ifEmpty { STANDARD_DNS }
        return Spec(c, wg, format, servers)
    }

    /** Where it was saved: the Uri to share and the path the user sees. */
    data class Saved(val uri: Uri, val shown: String)

    /** Saves into Downloads/KankiWarp with MediaStore on Android 10 and later; before, into the app's own Downloads/KankiWarp. */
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
        // before Android 10 the shared Downloads needs a storage permission the app never asks for:
        // the app's own Downloads folder needs none (and is shared through the FileProvider)
        val base = ctx.getExternalFilesDir(Environment.DIRECTORY_DOWNLOADS) ?: error("no external storage")
        val dir = File(base, FOLDER)
        if (!dir.isDirectory && !dir.mkdirs()) error("could not make ${dir.path}")
        val f = File(dir, name)
        f.writeBytes(bytes)
        return Saved(FileProvider.getUriForFile(ctx, "${ctx.packageName}.files", f), "Android/data/${ctx.packageName}/files/Download/$FOLDER/$name")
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
