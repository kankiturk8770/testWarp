package cafe.kankipro.warp.core

/**
 * One failure, said twice: [code] is the short English line the screen shows («ERR: <code>»), [detail]
 * the whole story (time, protocol, list, address, what the core or the API said) for «گزارش».
 */
data class Err(
    val code: String, val detail: String,
    /** What the core measured about it (core/why.go), for [Cause]. */
    val why: Why? = null,
) {
    val short: String get() = "ERR: $code"

    companion object {
        const val INVALID_Z_CODE = "INVALID_Z_CODE"
        const val TEAM_AUTH_REJECTED = "TEAM_AUTH_REJECTED"
        const val TEAM_NOT_FOUND = "TEAM_NOT_FOUND"
        const val Z_MASQUE_NO_CERT = "Z_MASQUE_NO_CERT"
        const val Z_NOT_ACTIVE = "Z_NOT_ACTIVE"
        const val HANDSHAKE_TIMEOUT = "HANDSHAKE_TIMEOUT"
        const val GATEWAY_KEY_MISMATCH = "GATEWAY_KEY_MISMATCH"
        const val NO_GATEWAY = "NO_GATEWAY"
        const val NO_ACCOUNT = "NO_ACCOUNT"
        const val CORE_NOT_LOADED = "CORE_NOT_LOADED"
        const val TUNNEL_NO_INTERNET = "TUNNEL_NO_INTERNET"
        const val PIN_NO_ANSWER = "PIN_NO_ANSWER"
        const val SCAN_LOSSY = "SCAN_LOSSY"
        const val NOT_IN_POOL = "NOT_IN_POOL"
        const val VPN_DENIED = "VPN_DENIED"
        /** «کشور دلخواه»: the config is not readable; its server is behind Cloudflare; it does not answer; the
         *  connection did not move to the user's own line; the config saved here is gone; no NAT64 gateway. */
        const val HELPER_BAD_CONFIG = "HELPER_BAD_CONFIG"
        const val HELPER_NO_CLOUDFLARE = "HELPER_NO_CLOUDFLARE"
        const val HELPER_FAILED = "HELPER_FAILED"
        const val HANDOFF_FAILED = "HANDOFF_FAILED"
        /** The protocol is one TCP connection, which cannot leave the config; the config carries no UDP (AWG, WG). */
        const val HANDOFF_TCP = "HANDOFF_TCP"
        const val HELPER_NO_UDP = "HELPER_NO_UDP"
        const val EXIT_LOST = "EXIT_LOST"
        const val NAT64_FAILED = "NAT64_FAILED"
        const val CORE_ERROR = "CORE_ERROR"
        /** Our core caught a panic of its own (the whole Go stack is in the log). */
        const val CORE_PANIC = "CORE_PANIC"
        /** The app itself threw (the whole Kotlin stack is in the log); nothing was closed. */
        const val APP_ERROR = "APP_ERROR"

        /** What [code] means, in one line under it; null for a code of no story ([Cause] knows more when the core measured it). */
        fun hint(code: String?): String? = when (code) {
            HELPER_BAD_CONFIG -> "کانفیگ خوانده نشد؛ دوباره کامل کپی‌اش کن"
            HELPER_NO_CLOUDFLARE -> "سرور این کانفیگ به WARP راه ندارد (Worker است، یا سرورش آدرس‌های WARP را می‌بندد)"
            HELPER_FAILED -> "سرور کانفیگ جواب نداد"
            HANDOFF_FAILED -> "کلادفلر این اتصال را بیرون از کانفیگ، از خط خودت، قبول نکرد"
            HANDOFF_TCP -> "\u2066M-H2\u2069 یک اتصال \u2066TCP\u2069 است و وسط راه از کانفیگ جدا نمی‌شود"
            HELPER_NO_UDP -> "این کانفیگ \u2066UDP\u2069 رد نمی‌کند و \u2066AWG\u2069 و \u2066WG\u2069 فقط \u2066UDP\u2069 هستند"
            EXIT_LOST -> "کانفیگ این کشور پیدا نشد؛ دوباره اضافه‌اش کن"
            NAT64_FAILED -> "دروازه‌ی \u2066NAT64\u2069 این کشور جواب نداد؛ یکی دیگر را بزن"
            HANDSHAKE_TIMEOUT -> "هیچ دروازه‌ای به دست‌دادن جواب نداد"
            NO_GATEWAY -> "هیچ دروازه‌ای برای امتحان در فهرست نیست"
            PIN_NO_ANSWER -> "سروری که خودت انتخاب کردی جواب نداد"
            GATEWAY_KEY_MISMATCH -> "این آی‌پی دروازه‌ی کلادفلر نیست؛ کلیدش جور نیست"
            TUNNEL_NO_INTERNET -> "تونل وصل شد، ولی اینترنت از آن رد نشد"
            NO_ACCOUNT -> "اکانت \u2066WARP\u2069 این پروتکل ساخته نشد یا خوانده نشد"
            "DEVICE_UNKNOWN" -> "کلادفلر دیگر این دستگاه را نمی‌شناسد"
            "CERT_REJECTED" -> "دروازه گواهی این دستگاه را رد کرد؛ این آی‌پی مال نوع دیگری از اکانت است"
            "EXIT_NOT_ALLOWED" -> "خروج در کشوری که در تنظیمات مجاز کردی نبود"
            "API_UNREACHABLE" -> "به سرور اکانت کلادفلر نرسیدیم"
            "API_RATE_LIMIT" -> "کلادفلر گفت درخواست زیاد بوده؛ کمی بعد دوباره"
            "API_REJECTED" -> "کلادفلر درخواست اکانت را رد کرد"
            "PROXY_FAILED" -> "پروکسی بیرونی (تنظیمات) جواب نداد"
            "NO_ADDRESS_FAMILY" -> "دروازه‌ای از نوع آی‌پی انتخابی (\u2066v4/v6\u2069) نیست"
            "CONN_REFUSED" -> "دروازه اتصال را رد کرد"
            "CONN_RESET" -> "اتصال وسط راه قطع شد؛ احتمالاً فیلتر"
            "NETWORK_UNREACHABLE" -> "گوشی الان به اینترنت راه ندارد"
            Z_NOT_ACTIVE -> "\u2066Zero Trust\u2069 روی این گوشی فعال نیست"
            Z_MASQUE_NO_CERT -> "تیم \u2066Zero Trust\u2069 گواهی \u2066MASQUE\u2069 ندارد"
            VPN_DENIED -> "اندروید اجازه‌ی \u2066VPN\u2069 نداد، یا \u2066VPN\u2069 دیگری همیشه‌روشن است"
            CORE_NOT_LOADED -> "هسته روی این گوشی بار نشد"
            CORE_PANIC, CORE_ERROR, APP_ERROR -> "خطای داخلی برنامه؛ متن کاملش در «گزارش» است"
            else -> null
        }

        /** What our core said: its own code when it gave one, else [fallback]. */
        fun fromCore(code: String?, english: String?, fallback: String = CORE_ERROR): Err =
            Err(code?.takeIf { it.isNotBlank() } ?: fallback, english?.takeIf { it.isNotBlank() } ?: "(no detail from the core)")
    }
}

/** A failure carried through code that throws (a scan, a connect). */
class ErrException(val err: Err) : Exception(err.detail)

fun fail(code: String, detail: String): Nothing = throw ErrException(Err(code, detail))

/**
 * Whose screen an error belongs to: the protocol and whether Z-Core was on. An error is shown only
 * where its key is the one on the screen now, so switching protocol or route clears it.
 */
data class ErrScope(val transport: Transport, val z: Boolean) {
    companion object {
        fun of(o: Options): ErrScope = ErrScope(o.transport, o.zRoute)
    }
}
