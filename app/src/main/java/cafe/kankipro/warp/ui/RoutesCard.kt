package cafe.kankipro.warp.ui

import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.text.BasicTextField
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.SolidColor
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.style.TextDirection
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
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

/** «مسیر سایت‌ها» (0.22.0): what leaves by the phone's own line, and what goes nowhere; all else is the tunnel's. */
@Composable
internal fun RoutesPart(options: Options, onOptions: (Options) -> Unit, enabled: Boolean, privateDns: String? = null) {
    val ctx = LocalContext.current
    val pdns = privateDns ?: remember { PrivateDns.mode(ctx) }
    Text("این‌ها از تونل رد نمی‌شوند و با اینترنت خودت باز می‌شوند (بانک‌ها آی‌پی خارجی را نمی‌پذیرند).",
        style = T.small.copy(lineHeight = 19.sp), color = K.rose)
    Spacer(Modifier.height(8.dp))
    RouteSet.entries.forEach { r ->
        Toggle(r.title, r in options.routeSets, enabled) { on -> onOptions(options.copy(routeSets = if (on) options.routeSets + r else options.routeSets - r)) }
    }
    RuleBox("مستقیم (خودت بنویس)", options.routeDirect, "example.com\n10.0.0.0/8", enabled) { onOptions(options.copy(routeDirect = it)) }
    RuleBox("بسته (اصلاً باز نشود)", options.routeBlock, "ads.example.com\nport:25", enabled) { onOptions(options.copy(routeBlock = it)) }
    if (pdns == "hostname" && Routes.on(options)) {
        Text("Private DNS گوشی روی یک سرور ثابت است؛ تا خاموش یا «خودکار» نشود اسم سایت‌ها دیده نمی‌شود.",
            style = T.small.copy(fontSize = 11.sp, lineHeight = 18.sp, textDirection = TextDirection.Rtl), color = K.ember)
    }
}

/** A few lines of rules, left-to-right, saved as they are typed; what cannot be read is named under them. */
@Composable
private fun RuleBox(title: String, value: String, hint: String, enabled: Boolean, onSave: (String) -> Unit) {
    var text by remember(value) { mutableStateOf(value) }
    val bad = remember(text) { Routes.split(text).filterNot(Routes::valid) }
    Section(title) {
        BasicTextField(
            text, { text = it.take(20_000); onSave(text) }, enabled = enabled,
            keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Uri, autoCorrectEnabled = false),
            textStyle = T.mono.copy(color = K.champagne, fontSize = 12.sp, textDirection = TextDirection.Ltr),
            cursorBrush = SolidColor(K.gold),
            modifier = Modifier.fillMaxWidth().heightIn(min = 58.dp, max = 130.dp).glass(RowShape, fill = K.night).padding(10.dp)
                .semantics { contentDescription = title },
            decorationBox = { field ->
                if (text.isEmpty()) Text(hint, style = T.mono.copy(fontSize = 12.sp, textDirection = TextDirection.Ltr), color = K.rose.copy(alpha = 0.6f))
                field()
            },
        )
        if (bad.isNotEmpty()) {
            Spacer(Modifier.height(4.dp))
            Text(rtl("خوانده نشد: " + ltr(bad.take(3).joinToString("  "))), style = T.small.copy(fontSize = 11.sp), color = K.ember)
        }
    }
}
