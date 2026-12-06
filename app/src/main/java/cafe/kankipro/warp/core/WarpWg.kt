package cafe.kankipro.warp.core

import android.content.Context
import java.io.File

/**
 * The WireGuard side of a WARP account our core registered (files/kanki/wg.json, a team's
 * team-<team>.json): the keys and addresses the scanner's account and the .conf export (ConfExport) need.
 */
data class WarpWg(
    val privateKey: String,
    val peerKey: String,
    val ipv4: String,
    val ipv6: String,
    /** The gateway the organization assigned (no port), "" when none. */
    val assigned: String = "",
) {
    companion object {
        /** Reads the WireGuard account: our core's (kanki/wg.json) first, else the old core's. */
        fun load(ctx: Context): WarpWg? =
            load(File(File(ctx.filesDir, "kanki"), Kanki.WG)) ?: load(File(File(ctx.filesDir, "warp"), "identity.toml"))

        /** Any account file either core wrote, the Zero Trust team's one included. */
        fun load(f: File): WarpWg? {
            if (!f.isFile) return null
            return runCatching { if (f.name.endsWith(".json")) parseJson(f.readText()) else parse(f.readText()) }.getOrNull()
        }

        /** Our core's account JSON (core/account.go). */
        fun parseJson(raw: String): WarpWg? {
            val j = org.json.JSONObject(raw)
            val priv = j.optString("private_key").takeIf { it.isNotBlank() } ?: return null
            val peer = j.optString("peer_public").takeIf { it.isNotBlank() } ?: return null
            if (j.optString("kind", "wg") != "wg") return null
            return WarpWg(priv, peer, j.optString("v4"), j.optString("v6"),
                assigned = if (j.optString("team").isNotBlank()) j.optString("endpoint_v4").substringBefore(':') else "")
        }

        fun parse(toml: String): WarpWg? {
            val kv = HashMap<String, String>()
            toml.lineSequence().forEach { line ->
                val p = line.split('=', limit = 2)
                if (p.size == 2) kv[p[0].trim()] = p[1].trim().removeSurrounding("\"")
            }
            val priv = kv["wg_private_key"]?.takeIf { it.isNotBlank() } ?: return null
            val peer = kv["wg_peer_public_key"]?.takeIf { it.isNotBlank() } ?: return null
            return WarpWg(priv, peer, kv["ipv4"].orEmpty(), kv["ipv6"].orEmpty(),
                assigned = kv["assigned_endpoint"].orEmpty().substringBefore(':'))
        }
    }
}
