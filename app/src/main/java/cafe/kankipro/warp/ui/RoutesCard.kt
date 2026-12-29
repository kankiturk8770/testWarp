package cafe.kankipro.warp.ui

import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.height
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.unit.dp
import cafe.kankipro.warp.core.Options
import cafe.kankipro.warp.core.PrivateDns
import cafe.kankipro.warp.core.RouteSet
import cafe.kankipro.warp.core.Routes

/** The line under «مسیر سایت‌ها». */
internal fun routeSummary(o: Options): String {
    val direct = Routes.direct(o).size
    val block = Routes.block(o).size
    return if (direct + block == 0) "همه از تونل" else listOfNotNull(
        if (direct > 0) "مستقیم $direct" else null, if (block > 0) "بسته $block" else null).joinToString(" · ")
}

private val RouteSet.icon get() = if (this == RouteSet.HOME) Ic.home else Ic.bank

/** «مسیر سایت‌ها» (0.22.0): what leaves by the phone's own line, and what goes nowhere; all else is the tunnel's. */
@Composable
internal fun RoutesPart(options: Options, onOptions: (Options) -> Unit, enabled: Boolean, privateDns: String? = null) {
    val ctx = LocalContext.current
    val pdns = privateDns ?: remember { PrivateDns.mode(ctx) }
    Note("این‌ها از تونل رد نمی‌شوند و با اینترنت خودت باز می‌شوند (بانک‌ها آی‌پی خارجی را نمی‌پذیرند).")
    Spacer(Modifier.height(12.dp))
    Panel(padding = PaddingValues(horizontal = 16.dp, vertical = 8.dp)) {
        RouteSet.entries.forEach { r ->
            Toggle(r.title, r in options.routeSets, enabled, r.icon) { on -> onOptions(options.copy(routeSets = if (on) options.routeSets + r else options.routeSets - r)) }
        }
    }
    Spacer(Modifier.height(16.dp))
    RuleBox("مستقیم (خودت بنویس)", options.routeDirect, "example.com\n10.0.0.0/8", enabled) { onOptions(options.copy(routeDirect = it)) }
    RuleBox("بسته (اصلاً باز نشود)", options.routeBlock, "ads.example.com\nport:25", enabled) { onOptions(options.copy(routeBlock = it)) }
    if (pdns == "hostname" && Routes.on(options)) Note("Private DNS گوشی روی یک سرور ثابت است؛ تا خاموش یا «خودکار» نشود اسم سایت‌ها دیده نمی‌شود.", K.warn)
}

/** A few lines of rules, left-to-right, saved as they are typed; what cannot be read is named under them. */
@Composable
private fun RuleBox(title: String, value: String, hint: String, enabled: Boolean, onSave: (String) -> Unit) {
    var text by remember(value) { mutableStateOf(value) }
    val bad = remember(text) { Routes.split(text).filterNot(Routes::valid) }
    Section(title) {
        Entry(text, hint, KeyboardType.Uri, label = title, enabled = enabled, lines = 2..6) { text = it.take(20_000); onSave(text) }
        if (bad.isNotEmpty()) {
            Spacer(Modifier.height(8.dp))
            Note(rtl("خوانده نشد: " + ltr(bad.take(3).joinToString("  "))), K.badText)
        }
    }
}
