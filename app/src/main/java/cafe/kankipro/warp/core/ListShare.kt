package cafe.kankipro.warp.core

import java.nio.charset.CharacterCodingException
import java.nio.charset.CodingErrorAction
import java.nio.ByteBuffer
import java.time.LocalDateTime
import java.time.format.DateTimeFormatter

/**
 * «خروجی لیست (.txt)» and its way back in: the healthy servers of one of the seven lists as a plain
 * text file anyone can open, send on Telegram or WhatsApp and load again in «ورود آی‌پی».
 *
 *     # Kanki Warp — IP list
 *     # list: game_z_h3 (Masque H3 · gamer · route Z)
 *     # pool: 162.159.197.0/24 on 443,500,1701,4500,4443,8443,8095
 *     …
 *     162.159.197.1:1701  # 88ms | verified
 *
 * Every header line starts with «# » and every note follows «  # », so IpTest.parseEndpoints reads
 * back exactly the endpoints and nothing of the comments. Only what this phone measured is written:
 * a row added by hand without a probe says «—», never a made-up ping.
 */
object ListShare {
    const val MIME = "text/plain"
    /** A list file is a few kilobytes; anything far bigger is not one (and is not read whole). */
    const val MAX_READ_BYTES = 2 * 1024 * 1024
    private val STAMP: DateTimeFormatter = DateTimeFormatter.ofPattern("yyyyMMdd-HHmm")
    private val WHEN: DateTimeFormatter = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm")

    /** How much of the list goes in the file. */
    enum class Amount(val title: String) {
        FIRST_10("۱۰ تای اول"), TOP_50("۵۰ برتر"), ALL("همه‌ی آی‌پی‌های سالم");
    }

    /** One line of the file: the endpoint, its round trip when one was measured, and what is known of it. */
    data class Row(val endpoint: String, val pingMs: Int?, val note: String)

    /** «KankiWarp-Z-H3-20261203-1830.txt», «KankiWarp-Normal-WG-…», «KankiWarp-Game-WG-…». */
    fun fileName(c: Category, at: LocalDateTime): String {
        val who = when {
            c.route == Route.ZERO_TRUST -> "Z"
            c.gamer -> "Game"
            else -> "Normal"
        }
        val proto = when (c.proto) { Proto.WG -> "WG"; Proto.H3 -> "H3"; Proto.H2 -> "H2" }
        return "KankiWarp-$who-$proto-${STAMP.format(at)}.txt"
    }

    /** The list's English name for the header: «Masque H3 · gamer · route Z». */
    fun title(c: Category): String = listOfNotNull(
        when (c.proto) { Proto.WG -> "WireGuard / Amnezia"; Proto.H3 -> "Masque H3"; Proto.H2 -> "Masque H2" },
        if (c.gamer) "gamer" else "normal",
        if (c.route == Route.ZERO_TRUST) "route Z" else null,
    ).joinToString(" · ")

    private fun noteOf(h: WgScan.Hit): String = when {
        h.unmeasured -> "unmeasured"
        h.verified -> "verified"
        h.lossMeasured -> "loss ${h.lossPct}%"
        else -> "alive"
    }

    /**
     * What [amount] takes of a list: the top list in its order (Scanner.RANK), then for [Amount.ALL]
     * the reserve (every other gateway that answered), fastest first; each endpoint once.
     */
    fun rows(top: List<WgScan.Hit>, reserve: List<ReserveHit>, amount: Amount): List<Row> {
        val ranked = Scanner.rank(top).map { Row(it.endpoint, it.pingMs.takeIf { _ -> !it.unmeasured }, noteOf(it)) }
        val all = when (amount) {
            Amount.FIRST_10 -> ranked.take(10)
            Amount.TOP_50 -> ranked.take(EndpointStore.TOP)
            Amount.ALL -> ranked + reserve.sortedBy { it.rttMs }.map {
                val known = it.rttMs < EndpointStore.UNMEASURED_RTT
                Row(it.endpoint, it.rttMs.takeIf { known }, if (known) "reserve" else "unmeasured")
            }
        }
        return all.distinctBy { it.endpoint }
    }

    /** «162.159.197.1:1701  # 88ms | verified», or «…  # — | unmeasured». */
    fun line(r: Row): String = "${r.endpoint}  # ${r.pingMs?.let { "${it}ms" } ?: "—"} | ${r.note}"

    /** The whole file: the header of list [c] on network [net], then one endpoint per line. */
    fun text(c: Category, net: NetKind, rows: List<Row>, at: LocalDateTime): String = buildString {
        append("# Kanki Warp — IP list\n")
        append("# list: ${c.key} (${title(c)})\n")
        append("# pool: ").append(EndpointPools.pools(c.route, c.proto).joinToString("; ") { "${it.cidr} on ${it.ports.joinToString(",")}" }).append('\n')
        append("# network: ${net.key}\n")
        append("# exported: ${WHEN.format(at)}\n")
        append("# count: ${rows.size}\n")
        append("# format: IP:Port  # ping | verified / loss % / alive / reserve / unmeasured\n")
        append('\n')
        rows.forEach { append(line(it)).append('\n') }
    }

    /** Only the endpoints, one per line («کپی متن در کلیپ‌بورد»). */
    fun plain(rows: List<Row>): String = rows.joinToString("\n") { it.endpoint }

    /** At most [MAX_READ_BYTES] of [input] (every Android version: no InputStream.readNBytes before API 33). */
    fun readCapped(input: java.io.InputStream, max: Int = MAX_READ_BYTES): ByteArray {
        val out = java.io.ByteArrayOutputStream()
        val buf = ByteArray(8192)
        while (out.size() < max) {
            val k = input.read(buf, 0, minOf(buf.size, max - out.size()))
            if (k < 0) break
            out.write(buf, 0, k)
        }
        return out.toByteArray()
    }

    /**
     * The text of a file picked in «انتخاب فایل (.txt) از گوشی»: UTF-8 (a BOM dropped), or, for a file
     * saved in another encoding, UTF-16 with its BOM, else Latin-1 (endpoints are ASCII either way).
     * At most [MAX_READ_BYTES] are read.
     */
    fun decode(bytes: ByteArray): String {
        val b = if (bytes.size > MAX_READ_BYTES) bytes.copyOf(MAX_READ_BYTES) else bytes
        if (b.size >= 2 && b[0] == 0xFF.toByte() && b[1] == 0xFE.toByte()) return String(b, 2, b.size - 2, Charsets.UTF_16LE)
        if (b.size >= 2 && b[0] == 0xFE.toByte() && b[1] == 0xFF.toByte()) return String(b, 2, b.size - 2, Charsets.UTF_16BE)
        val start = if (b.size >= 3 && b[0] == 0xEF.toByte() && b[1] == 0xBB.toByte() && b[2] == 0xBF.toByte()) 3 else 0
        val utf8 = Charsets.UTF_8.newDecoder().onMalformedInput(CodingErrorAction.REPORT).onUnmappableCharacter(CodingErrorAction.REPORT)
        return try {
            utf8.decode(ByteBuffer.wrap(b, start, b.size - start)).toString()
        } catch (_: CharacterCodingException) {
            String(b, start, b.size - start, Charsets.ISO_8859_1)
        }
    }
}
