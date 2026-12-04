package cafe.kankipro.warp.core

import java.time.LocalDateTime
import java.time.format.DateTimeFormatter

/**
 * «ارسال فایل گزارش (.txt)» of the «گزارش» tab (0.18.5): the whole log under a header of what the
 * app is set to (version, mode, protocol, gateway, DNS, time), saved as
 * Downloads/KankiWarp/KankiWarp-Log-YYYYMMDD-HHMM.txt and handed to Android's share sheet.
 */
object LogFile {
    const val MIME = "text/plain"
    private val STAMP = DateTimeFormatter.ofPattern("yyyyMMdd-HHmm")
    private val WHEN = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss")

    data class Header(val version: String, val mode: String, val protocol: String, val gateway: String, val dns: String, val network: String = "")

    fun fileName(at: LocalDateTime): String = "KankiWarp-Log-${at.format(STAMP)}.txt"

    fun text(h: Header, lines: List<String>, at: LocalDateTime): String = buildString {
        append("KankiWarp log\n")
        append("version: ").append(h.version).append('\n')
        append("mode: ").append(h.mode).append('\n')
        append("protocol: ").append(h.protocol).append('\n')
        append("gateway: ").append(h.gateway.ifBlank { "-" }).append('\n')
        append("dns: ").append(h.dns).append('\n')
        if (h.network.isNotBlank()) append("network: ").append(h.network).append('\n')
        append("time: ").append(at.format(WHEN)).append('\n')
        append("lines: ").append(lines.size).append('\n')
        append("----------------------------------------\n")
        lines.forEach { append(it).append('\n') }
    }
}
