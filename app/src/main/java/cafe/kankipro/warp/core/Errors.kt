package cafe.kankipro.warp.core

/**
 * One failure, said twice: [code] is the short English line the screen shows («ERR: <code>»), [detail]
 * the whole story (time, protocol, list, address, what the core or the API said) for «گزارش».
 */
data class Err(val code: String, val detail: String) {
    val short: String get() = "ERR: $code"

    companion object {
        const val INVALID_Z_CODE = "INVALID_Z_CODE"
        const val TEAM_AUTH_REJECTED = "TEAM_AUTH_REJECTED"
        const val TEAM_NOT_FOUND = "TEAM_NOT_FOUND"
        const val Z_MASQUE_NO_CERT = "Z_MASQUE_NO_CERT"
        const val Z_NOT_ACTIVE = "Z_NOT_ACTIVE"
        const val HANDSHAKE_TIMEOUT = "HANDSHAKE_TIMEOUT"
        const val GATEWAY_KEY_MISMATCH = "GATEWAY_KEY_MISMATCH"
        const val NO_OPEN_PORT = "NO_OPEN_PORT"
        const val NO_GATEWAY = "NO_GATEWAY"
        const val NO_ACCOUNT = "NO_ACCOUNT"
        const val CORE_NOT_LOADED = "CORE_NOT_LOADED"
        const val TUNNEL_NO_INTERNET = "TUNNEL_NO_INTERNET"
        const val PIN_NO_ANSWER = "PIN_NO_ANSWER"
        const val SCAN_LOSSY = "SCAN_LOSSY"
        const val NOT_IN_POOL = "NOT_IN_POOL"
        const val VPN_DENIED = "VPN_DENIED"
        const val CORE_ERROR = "CORE_ERROR"
        /** Our core caught a panic of its own (the whole Go stack is in the log). */
        const val CORE_PANIC = "CORE_PANIC"
        /** The app itself threw (the whole Kotlin stack is in the log); nothing was closed. */
        const val APP_ERROR = "APP_ERROR"

        /** What our core said: its own code when it gave one, else [fallback]. */
        fun fromCore(code: String?, english: String?, fallback: String = CORE_ERROR): Err =
            Err(code?.takeIf { it.isNotBlank() } ?: fallback, english?.takeIf { it.isNotBlank() } ?: "(no detail from the core)")
    }
}

/** A failure carried through code that throws (a scan, a connect). */
class ErrException(val err: Err) : Exception(err.detail)

fun fail(code: String, detail: String): Nothing = throw ErrException(Err(code, detail))

/**
 * Whose screen an error belongs to: the mode (normal or gamer), the protocol, and for the gamer whether
 * «مسیر Z» was on. An error is shown only where its key is the one on the screen now, so nothing of the
 * gamer's Z route ever shows in the normal mode, and switching mode, protocol or route clears it.
 */
data class ErrScope(val gamer: Boolean, val transport: Transport, val z: Boolean) {
    companion object {
        fun of(o: Options, z: Boolean): ErrScope =
            if (o.gamer) ErrScope(true, o.gameTransport, z) else ErrScope(false, o.transport, false)
    }
}
