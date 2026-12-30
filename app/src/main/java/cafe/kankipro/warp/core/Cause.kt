package cafe.kankipro.warp.core

import org.json.JSONArray
import org.json.JSONObject

/** What our core measured about a connection that did not come up (core/why.go; the same words). */
data class Why(
    /** The one thing it comes down to («other_site», «conf_refused», …); empty: the error's own code says it. */
    val cause: String,
    /** main, or of a two-layer tunnel outer, inner */
    val hop: String = "main",
    /** Gateways that were asked, those that shook hands, the last one, and how long its handshake took. */
    val tried: Int = 0, val shook: Int = 0, val gateway: String = "", val shakeMs: Int = 0,
    /** With a country: how long the way through the config took to open, whether it carries UDP, and the
     *  Cloudflare sites the config and the phone's own line reach. */
    val configMs: Int = 0, val configUdp: Boolean? = null, val configSite: String = "", val lineSite: String = "",
    /** Leaving the config: how often it was tried, packets sent by the own line, what came by it (and how much
     *  of that was large), what still came by the config, and whether the device's id was in every packet
     *  (false: the gateway answers no handshake that has it; null: the account has none). */
    val moves: Int = 0, val sent: Int = 0, val own: Int = 0, val ownLarge: Int = 0, val via: Int = 0, val withId: Boolean? = null,
    /** The same tunnel, back on the config: how long a real request took (0: not known). */
    val backMs: Int = 0,
    /** A WireGuard handshake of the own line's with the same gateway: its time, -1 no answer, 0 not asked. */
    val lineMs: Int = 0,
    /** What the config's server said, without its address. */
    val said: String = "",
    /** The Cloudflare sites by address range, once they were looked up, and where both ways meet, if it was tried there. */
    val sites: List<Site> = emptyList(), val met: String = "",
) {
    /** What one address range ([net], without its last number) leads to, by the config and by the own line; empty: no answer. */
    data class Site(val net: String, val config: String, val line: String)

    companion object {
        fun of(j: JSONObject?): Why? = j?.let {
            Why(it.optString("cause"), it.optString("hop", "main"), it.optInt("tried"), it.optInt("shook"), it.optString("gateway"), it.optInt("shake_ms"),
                it.optInt("config_ms"), when (it.optString("config_udp")) { "yes" -> true; "no" -> false; else -> null },
                it.optString("config_site"), it.optString("line_site"),
                it.optInt("moves"), it.optInt("sent"), it.optInt("own"), it.optInt("own_large"), it.optInt("via"), when (it.optString("with_id")) { "yes" -> true; "no" -> false; else -> null },
                it.optInt("back_ms"), it.optInt("line_ms"), it.optString("said"), sites(it.optJSONArray("sites")), it.optString("met"))
        }

        private fun sites(a: JSONArray?): List<Site> = (0 until (a?.length() ?: 0)).mapNotNull { a!!.optJSONObject(it) }
            .map { Site(it.optString("net").removeSuffix(".0/24"), it.optString("config"), it.optString("line")) }
    }
}

/** One thing that was looked at: fine, not fine, or (null) only good to know. */
data class Check(val ok: Boolean?, val text: String)

/**
 * «چرا وصل نشد» (0.23.4): no protocol gives its place to another one; what does not connect says exactly why.
 * [short] is the line under «وصل نشد», [story] the same in full, [checks] what was measured in the order it
 * happened, [tips] what can be done, [raw] the core's own words, [sites] which Cloudflare site each address range
 * leads to. Pure, tested.
 */
data class Cause(val short: String, val story: String, val checks: List<Check>, val tips: List<String>, val raw: String, val sites: List<Why.Site> = emptyList()) {
    /** For the log. */
    fun lines(): List<String> = listOf("علت: $short") + (listOf(story).filter { it != short }) + checks.map { (when (it.ok) { true -> "✓ "; false -> "✗ "; null -> "• " }) + it.text } +
        (if (sites.isEmpty()) emptyList() else listOf("• مرکز هر بازه (کانفیگ / خط خودت): " + sites.joinToString("، ") { l("${it.net} ${it.config.ifEmpty { "-" }}/${it.line.ifEmpty { "-" }}") }))

    /** For the clipboard. */
    fun text(title: String): String = (listOf(title) + lines() + tips.map { "← $it" } + raw).joinToString("\n")

    companion object {
        /** Why [err] came about with the settings [o]; [cc] is the country of the config in use. */
        fun of(err: Err, o: Options, cc: String = "", kind: String = ""): Cause {
            val w = err.why ?: Why("")
            val told = Teller(w, o, cc, kind)
            val (short, story) = told.main() ?: (Err.hint(err.code) ?: "هسته خطای «${l(err.code)}» داد").let { it to it }
            return Cause(short, story, told.checks(), told.tips(err.code), Engine.hideTeam("${err.short} · ${err.detail}").take(420), w.sites)
        }

        /** A Latin piece inside Persian text, in its own direction. */
        private fun l(s: String) = "\u2066$s\u2069"
    }

    private class Teller(val w: Why, val o: Options, cc: String, val kind: String) {
        val me = l(o.transport.short)
        /** Gool and MiM on their two layers, the rest by itself. */
        val udp = o.transport != Transport.MASQUE_H2
        val wg = Kanki.protoOf(o) == Proto.WG
        val place = ExitLine(cc).place()
        /** «کانفیگ سوئد», or only «کانفیگ» when its country is not known. */
        val named = if (place == "کانفیگ") place else "کانفیگ $place"
        val gate = l(w.gateway)
        val far = city(w.configSite)
        val near = city(w.lineSite)
        val country = o.exitOn

        fun l(s: String) = "\u2066$s\u2069"
        fun ms(n: Int) = l("$n ms")

        /** The sites one way reaches, each once: «ARN, LHR». */
        fun reached(of: (Why.Site) -> String): String = w.sites.map(of).filter { it.isNotEmpty() }.distinct().joinToString(", ").ifEmpty { "-" }.let(::l)

        /** «FRA (فرانکفورت)». */
        fun city(colo: String): String = when {
            colo.isBlank() -> "؟"
            else -> l(colo) + (Colos.NAMES[colo]?.let { " ($it)" } ?: "")
        }

        /** The main cause: in one short line, and in full. Null: the error's own code says it. */
        fun main(): Pair<String, String>? = when (w.cause) {
            "tcp" -> "$me یک اتصال ${l("TCP")} است و وسط راه از کانفیگ جدا نمی‌شود" to
                "$me روی ${l("TCP + TLS")} سوار است و ${l("TCP")} به آی‌پی و پورت دو سرش قفل است: کانفیگ که خاموش شود، خود اتصال هم می‌میرد. " +
                "عوض کردن راه فقط در ${l("QUIC")} و ${l("WireGuard")} تعریف شده. برای همین در روش «${ExitMode.HANDSHAKE.title}» شدنی نیست."
            "udp_kind" -> "کانفیگ ${l(kind.ifBlank { "http" })} فقط ${l("TCP")} رد می‌کند و $me فقط ${l("UDP")} است" to
                "کانفیگ نوع ${l(kind.ifBlank { "http" })} راهی برای ${l("UDP")} ندارد و $me جز ${l("UDP")} راهی ندارد؛ پس دست‌دادن از داخل آن اصلاً ممکن نیست."
            "udp_dropped" -> "سرور کانفیگ ${l("UDP")} رد نمی‌کند و $me فقط ${l("UDP")} است" to
                "کانفیگ باز شد، ولی یک سؤال کوچک ${l("UDP")} که از داخلش فرستادیم هیچ جوابی نگرفت. $me جز ${l("UDP")} راهی ندارد و بسته‌هایش همان‌جا گم می‌شود."
            "other_site" -> if (w.sites.size > 1) "کانفیگ و خط خودت در هیچ مرکز کلادفلر به هم نمی‌رسند" to
                notTaken() + " تا جایی که اندازه گرفته شده، نشست ${l("WireGuard")} فقط در همان مرکزی زنده است که ساخته شده. ${w.sites.size} بازه‌ی آی‌پی از هر دو راه امتحان شد: " +
                "کانفیگ به ${reached { it.config }} می‌رسد و خط خودت به ${reached { it.line }}؛ هیچ بازه‌ای هر دو را به یک مرکز نمی‌برد."
            else "کلادفلر نشستی را که در ${l(w.configSite)} ساخته شد از خط خودت (${l(w.lineSite)}) قبول نکرد" to
                notTaken() + " محتمل‌ترین دلیل: کلید این نشست در مرکز $far ساخته شده و خط تو به $near می‌رسد که آن را نمی‌شناسد." +
                if (w.sites.size == 1) " دروازه‌های این اتصال همه در یک بازه‌ی آی‌پی‌اند، پس مرکز دیگری برای امتحان نبود." else ""
            "same_site" -> "کلادفلر این نشست را از خط خودت قبول نکرد، با این‌که هر دو راه به ${l(w.lineSite)} می‌رسند" to
                notTaken() + " هر دو راه به $near می‌رسند، پس تفاوت مرکز دلیلش نیست." +
                if (w.withId == false) " دروازه به دست‌دادنی که شناسه‌ی دستگاه دارد جواب نمی‌دهد و بی آن شناسه، کلادفلر احتمالاً بسته‌های خط خودت را به سرور دیگری از همان مرکز می‌دهد." else ""
            "not_taken" -> "کلادفلر نشستی را که از کانفیگ ساخته شد از خط خودت قبول نکرد" to notTaken()
            "line_deaf" -> "خط خودت از دروازه‌ی ${l("WireGuard")} هیچ جوابی نمی‌گیرد؛ شبکه‌ات آن را می‌بندد" to
                "$me از کانفیگ دست داد، ولی بسته‌های خط خودت بی‌جواب ماند. بعد خط خودت تنها با همان دروازه دست داد و آن هم جواب نگرفت. " +
                "پس مشکل از کانفیگ یا این نشست نیست: شبکه‌ی خودت بسته‌های ${l("WireGuard")} را به این دروازه نمی‌رساند."
            "line_mute" -> "از خط خودت هیچ جوابی از کلادفلر برنگشت" to
                "اتصال ${l("QUIC")} از کانفیگ دست داد و به خط خودت رفت، ولی هیچ بسته‌ای از این راه برنگشت. یا شبکه‌ات ${l("UDP")} را به این دروازه می‌بندد، یا دروازه این جابه‌جایی را قبول نکرد."
            "small_only" -> "از خط خودت فقط بسته‌های کوچک برگشت، نه داده‌ی واقعی" to
                "اتصال ${l("QUIC")} به خط خودت رفت و جواب هم آمد، ولی فقط بسته‌های کوچک (تأیید و پینگ). بسته‌ی بزرگ هیچ‌وقت نرسید و چنین تونلی هیچ سایتی را باز نمی‌کند."
            "half" -> "کلادفلر جواب‌ها را هنوز از کانفیگ می‌فرستد، نه از خط خودت" to
                "بسته‌ها از خط خودت رفت و کلادفلر آن‌ها را گرفت، ولی جواب‌ها را از راه قبلی (کانفیگ) فرستاد. با خاموش شدن کانفیگ این اتصال می‌مرد."
            "moved_dead" -> "اتصال به خط خودت رفت، ولی هیچ سایتی از آن باز نشد" to
                "انتقال گرفت و دروازه جواب داد، ولی هیچ درخواست واقعی از داخل تونل روی خط خودت جواب نگرفت." + sites()
            "own_died" -> "روی خط خودت وصل شد، ولی زود ساکت شد" to
                "$me از کانفیگ جدا شد و مدتی روی خط خودت کار کرد، بعد دیگر هیچ جوابی از این راه نیامد؛ هر بار که دوباره امتحان شد همین بود." + sites()
            "silent" -> if (country) "هیچ دروازه‌ی ${l("WARP")} از راه کانفیگ به $me جواب نداد" to
                "کانفیگ باز است" + (if (w.configUdp == true) " و ${l("UDP")} هم رد می‌کند" else "") + "، ولی هیچ دروازه‌ای از راه آن به دست‌دادن $me جواب نداد. سرور کانفیگ (یا دیتاسنترش) این آدرس‌ها یا پورت‌ها را می‌بندد."
            else "هیچ دروازه‌ای به دست‌دادن $me جواب نداد" to
                "دست‌دادن $me فرستاده شد و جوابی نیامد: شبکه‌ات " + (if (udp) l("UDP") else l("TCP 443")) + " این آدرس‌ها را می‌بندد، یا دروازه‌های این فهرست از کار افتاده‌اند."
            "no_traffic" -> "$me دست داد، ولی اینترنت از داخل تونل رد نشد" to
                "دروازه دست داد، ولی هیچ درخواست واقعی از داخل تونل جواب نگرفت: یا این دروازه خراب است، یا بسته‌های بزرگ در راه گم می‌شوند."
            "offline" -> "گوشی الان به اینترنت راه ندارد" to "سیستم گوشی گفت هیچ راهی به بیرون نیست؛ هیچ بسته‌ای فرستاده نشد."
            "conf_dns" -> conf("اسم سرور کانفیگ به آی‌پی تبدیل نشد", "${l("DNS")} برای اسم سرور کانفیگ آی‌پی نداد: اسم غلط یا تمام‌شده است، یا شبکه‌ات آن را می‌بندد.")
            "conf_refused" -> conf("سرور کانفیگ اتصال را رد کرد", "آن آی‌پی هست، ولی روی پورت کانفیگ چیزی گوش نمی‌دهد: سرویس سرور خاموش است یا پورت عوض شده.")
            "conf_silent" -> conf("سرور کانفیگ در وقتش جواب نداد", "نه رد کرد و نه جواب داد: سرور خاموش است، یا شبکه‌ات آدرسش را می‌بندد.")
            "conf_reset" -> conf("اتصال به سرور کانفیگ وسط کار قطع شد", "سرور (یا فیلتر سر راه) اتصال را بست.")
            "conf_tls" -> conf("گواهی ${l("TLS")} سرور کانفیگ درست نیست", "سرور جواب داد، ولی گواهی‌اش با ${l("SNI")} کانفیگ جور نیست یا معتبر نیست؛ برای امنیت ادامه ندادیم.")
            "conf_reality" -> conf("سرور ${l("REALITY")} کانفیگ را نشناخت", "کلید یا شناسه‌ی ${l("REALITY")} جور نیست: ${l("pbk")}، ${l("sid")} یا ${l("sni")} کانفیگ با سرور فرق دارد.")
            "conf_auth" -> conf("سرور، شناسه یا رمز کانفیگ را قبول نکرد", "سرور جواب داد، ولی شناسه، رمز یا روش رمزنگاری کانفیگ را رد کرد: کانفیگ عوض شده یا تمام شده.")
            "conf_http" -> conf("سرور کانفیگ جواب دیگری داد", "آن طرف یک وب‌سرور هست، ولی نه آن چیزی که کانفیگ می‌گوید: ${l("path")}، ${l("host")} یا نوع انتقال جور نیست.")
            "conf_worker" -> "سرور کانفیگ به آدرس‌های ${l("WARP")} راه ندارد" to
                "کانفیگ کار می‌کند، ولی از سرورش نمی‌شود به دروازه‌های ${l("WARP")} رسید: کانفیگ پشت خود کلادفلر است (${l("Worker")})، یا سرورش این آدرس‌ها را بسته."
            "conf_far" -> "کانفیگ باز شد، ولی هیچ دروازه‌ی ${l("WARP")} از راه آن جواب نداد" to
                "سرور کانفیگ جواب می‌دهد، ولی اتصال از سرور تا دروازه‌های ${l("WARP")} برقرار نشد: آن سرور یا دیتاسنترش این آدرس‌ها را می‌بندد."
            "conf_other" -> conf("کانفیگ باز نشد", "سرور کانفیگ آن‌طور که باید جواب نداد.")
            else -> null
        }

        fun conf(short: String, more: String) = short to "اتصال به سرور $place هنوز به کلادفلر نرسیده بود. $more"

        /** WireGuard's session, made through the config, on the own line. */
        fun notTaken() = "$me از کانفیگ دست داد" + (if (w.backMs > 0) " و روی کانفیگ کار هم می‌کرد" else "") +
            "، ولی وقتی بسته‌ها از خط خودت رفت حتی یک جواب نیامد. خط خودت سالم است (جدا با همان دروازه دست داد)، پس کلادفلر خود این نشست را از راه تازه قبول نکرده."

        fun sites() = if (w.configSite.isNotBlank() && w.lineSite.isNotBlank() && w.configSite != w.lineSite) " کانفیگ به $far می‌رسد و خط خودت به $near." else ""

        /** What was measured, in the order it happened. */
        fun checks(): List<Check> = buildList {
            val conf = w.cause.startsWith("conf_")
            if (country) when {
                w.cause == "conf_worker" || w.cause == "conf_far" -> { add(Check(true, "سرور $named جواب داد")); add(Check(false, "از سرور کانفیگ تا دروازه‌ی ${l("WARP")}: راه نیست")) }
                conf -> add(Check(false, "$named باز نشد" + if (w.said.isBlank()) "" else ": " + l(w.said)))
                w.configMs > 0 -> add(Check(true, "$named باز شد: ${ms(w.configMs)}"))
            }
            if (country && w.configUdp != null) add(Check(w.configUdp, l("UDP") + if (w.configUdp) " از داخل کانفیگ رد می‌شود" else " از داخل کانفیگ رد نمی‌شود"))
            val hop = when (w.hop) { "outer" -> " (تونل بیرونی)"; "inner" -> " (تونل داخلی)"; else -> "" }
            when {
                conf || w.tried == 0 -> Unit
                w.shook > 0 -> add(Check(true, "دست‌دادن$hop با $gate: ${ms(w.shakeMs)}" + if (w.tried > 1) " · ${w.shook} از ${w.tried} دروازه" else ""))
                w.tried == 1 -> add(Check(false, "دست‌دادن$hop با $gate: بی‌جواب"))
                else -> add(Check(false, "دست‌دادن$hop با ${w.tried} دروازه: همه بی‌جواب"))
            }
            if (w.backMs > 0) add(Check(true, "همین تونل روی کانفیگ: ${ms(w.backMs)}"))
            if (w.moves > 0) {
                add(Check(false, "روی خط خودت: ${w.sent} بسته رفت، ${w.own} برگشت" + (if (w.own > 0) " (${w.ownLarge} بزرگ)" else "") + if (w.moves > 1) " · ${w.moves} بار" else ""))
                if (w.via > 0) add(Check(null, "${w.via} بسته هنوز از راه کانفیگ آمد"))
                if (w.withId == true) add(Check(null, "شناسه‌ی دستگاه (${l("client_id")}) از خود دست‌دادن داخل همه‌ی بسته‌ها بود"))
                if (w.withId == false) add(Check(false, "دروازه به دست‌دادن با شناسه‌ی دستگاه (${l("client_id")}) جواب نداد؛ بی آن امتحان شد"))
            }
            if (w.lineMs > 0) add(Check(true, "دست‌دادن جدای خط خودت با همان دروازه: ${ms(w.lineMs)}"))
            if (w.lineMs < 0) add(Check(false, "دست‌دادن جدای خط خودت با همان دروازه: بی‌جواب"))
            if (w.met.isNotBlank()) add(Check(true, "مرکز مشترک هر دو راه: ${city(w.met)}؛ آن‌جا هم امتحان شد"))
            else if (w.configSite.isNotBlank() || w.lineSite.isNotBlank()) add(Check(null, "مرکز کلادفلر: کانفیگ $far · خط خودت $near"))
        }

        /** What can be done, never «another protocol». */
        fun tips(code: String): List<String> = buildList {
            val keep = "روش «${ExitMode.AUTO.title}» یا «${ExitMode.ALL.title}»: همین $me با همین کشور، ولی کانفیگ روشن می‌ماند."
            val nets = "یک بار با وای‌فای و یک بار با اینترنت همراه امتحان کن."
            when (w.cause) {
                "tcp" -> add(keep)
                "udp_kind" -> add("برای $me کانفیگی بگذار که ${l("UDP")} دارد: ${l("vless, vmess, trojan, ss, hysteria2, wireguard, socks5")}")
                "udp_dropped" -> add("روی سرور کانفیگ ${l("UDP")} را باز کن (فایروال یا گزینه‌ی ${l("udp")} آن)، یا کانفیگ دیگری بگذار.")
                "other_site" -> { add("کانفیگی که سرورش به مرکز خط خودت (${if (w.sites.size > 1) reached { it.line } else l(w.lineSite)}) برسد شانس بیشتری دارد؛ «تست» کنار هر کانفیگ مرکزش را نشان می‌دهد."); add(keep) }
                "same_site", "not_taken" -> { add("کانفیگ دیگری امتحان کن."); add(keep) }
                "line_deaf", "line_mute" -> { add(nets); add(keep) }
                "small_only", "half", "moved_dead", "own_died" -> { add("یک بار دیگر وصل کن؛ دروازه‌ی بعدی امتحان می‌شود."); add(keep) }
                "silent" -> if (country) add("کانفیگ دیگری امتحان کن؛ این سرور راه $me را ندارد.") else { add("در «تست آی‌پی» برای $me دروازه‌ی تازه پیدا کن."); add(nets) }
                "no_traffic" -> add("از فهرست سرورها دروازه‌ی دیگری انتخاب کن.")
                "offline" -> add("اینترنت گوشی را چک کن.")
                "conf_dns", "conf_refused", "conf_silent", "conf_reset" -> { add("در «کشور دلخواه» دکمه‌ی «تست» این کانفیگ را بزن؛ اگر آن هم نشد، سرور از کار افتاده."); add(nets) }
                "conf_tls", "conf_reality", "conf_auth", "conf_http" -> add("لینک کانفیگ را از صاحب سرور تازه بگیر و دوباره اضافه کن.")
                "conf_worker", "conf_far" -> add("کانفیگ یک سرور واقعی (${l("VPS")}) لازم است، نه پشت کلادفلر.")
                "conf_other" -> add("لینک کانفیگ را دوباره کامل کپی کن.")
                else -> tip(code)?.let { add(it) }
            }
        }

        fun tip(code: String): String? = when (code) {
            Err.HANDSHAKE_TIMEOUT, Err.NO_GATEWAY, Err.GATEWAY_KEY_MISMATCH -> "در «تست آی‌پی» برای $me دروازه‌ی تازه پیدا کن."
            Err.PIN_NO_ANSWER -> "در فهرست سرورها «خودکار» یا سرور دیگری را بزن."
            Err.TUNNEL_NO_INTERNET -> "از فهرست سرورها دروازه‌ی دیگری انتخاب کن."
            Err.EXIT_LOST, Err.HELPER_BAD_CONFIG -> "کانفیگ را از «کشور دلخواه» پاک کن و دوباره اضافه کن."
            Err.Z_NOT_ACTIVE, Err.Z_MASQUE_NO_CERT -> "در تنظیمات، ${l("Zero Trust")} را دوباره فعال کن."
            "EXIT_NOT_ALLOWED" -> "در تنظیمات، «فیلتر خروج» را خالی بگذار."
            "PROXY_FAILED" -> "در تنظیمات، پروکسی بیرونی را خاموش کن یا آدرسش را درست کن."
            else -> null
        }
    }
}
