package cafe.kankipro.warp.ui

import androidx.activity.compose.BackHandler
import androidx.compose.animation.core.Animatable
import androidx.compose.animation.core.tween
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.offset
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyRow
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.BasicTextField
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.alpha
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.SolidColor
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.style.TextDirection
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import cafe.kankipro.warp.core.Colos
import cafe.kankipro.warp.core.Err
import cafe.kankipro.warp.core.ExitConfig
import cafe.kankipro.warp.core.ExitConfigs
import cafe.kankipro.warp.core.ExitMode
import cafe.kankipro.warp.core.ExitStore
import cafe.kankipro.warp.core.Nat64
import cafe.kankipro.warp.core.Options

// «کشور دلخواه» (0.21.0): the user's own configs, each under its country. Picking one makes the first
// handshake go through it, so Cloudflare sees that country; then it is off and the user's own line carries on.

/** The countries offered by hand when a test cannot tell one. */
private val COMMON = listOf("TR", "DE", "NL", "GB", "FR", "FI", "US", "AE", "SE", "AT", "PL", "IT", "ES", "CH", "AM", "GE", "SG", "JP", "CA")

/** On the connect screen: «خاموش», a key for each country, and «+». */
@Composable
internal fun ExitRow(options: Options, state: ExitConfigs.State, enabled: Boolean, onPick: (String) -> Unit, onOpen: () -> Unit) {
    val labels = remember(state.list) { ExitStore.labels(state.list) }
    val on = options.exitOn
    Column(Modifier.fillMaxWidth()) {
        Row(Modifier.fillMaxWidth().clip(RowShape).clickable(onClick = onOpen), verticalAlignment = Alignment.CenterVertically) {
            Text("کشور دلخواه", style = T.strong.copy(fontSize = 14.sp), color = K.champagne, modifier = Modifier.weight(1f))
            if (state.list.isNotEmpty()) {
                Text(options.exitMode.title, style = T.small.copy(fontSize = 11.sp), color = if (on) K.ok else K.rose)
                Spacer(Modifier.width(6.dp))
            }
            Icon(Ic.tune, "تنظیم کشور دلخواه", tint = K.rose, modifier = Modifier.padding(4.dp).size(17.dp))
        }
        Spacer(Modifier.height(8.dp))
        if (state.list.isEmpty()) {
            ActionButton("کانفیگ یک کشور را اضافه کن", Ic.plus, K.gold, filled = false, enabled = true, modifier = Modifier.fillMaxWidth(), height = 40.dp, onClick = onOpen)
        } else {
            LazyRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                item { ExitKey(null, "خاموش", !on, enabled) { onPick("") } }
                items(state.list, key = { it.id }) { c ->
                    ExitKey(flag(c.cc), labels[c.id].orEmpty(), on && options.exitId == c.id, enabled, bad = c.test?.error != null) { onPick(c.id) }
                }
                item { ExitKey(null, "+", false, true, onClick = onOpen) }
            }
        }
    }
}

@Composable
private fun ExitKey(flag: String?, text: String, on: Boolean, enabled: Boolean, bad: Boolean = false, onClick: () -> Unit) {
    Row(
        Modifier.height(38.dp).alpha(if (enabled) 1f else 0.5f)
            .glass(RowShape, fill = if (on) K.ok.copy(alpha = 0.16f) else K.wine,
                edge = if (on) Brush.verticalGradient(listOf(K.ok, K.ok.copy(alpha = 0.5f))) else K.edge)
            .clickable(enabled = enabled, onClick = onClick).padding(horizontal = 14.dp),
        verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.Center,
    ) {
        flag?.let { Text(it, style = T.strong.copy(fontSize = 16.sp)); Spacer(Modifier.width(6.dp)) }
        Text(text, style = T.small.copy(fontSize = 12.sp, textDirection = TextDirection.Content), color = if (on) K.ok else K.champagne, maxLines = 1)
        if (bad) { Spacer(Modifier.width(6.dp)); Box(Modifier.size(6.dp).clip(CircleShape).background(K.ember)) }
    }
}

/** The configs and how they are used, over the connect screen (the server sheet's shape). */
@Composable
internal fun ExitSheet(options: Options, onOptions: (Options) -> Unit, onPick: (String) -> Unit, enabled: Boolean, onClose: () -> Unit) {
    val slide = remember { Animatable(1f) }
    LaunchedEffect(Unit) { slide.animateTo(0f, tween(220)) }
    BackHandler(onBack = onClose)
    BoxWithConstraints(Modifier.fillMaxSize()) {
        val h = maxHeight
        Box(Modifier.fillMaxSize().background(Color(0xB3000000))
            .clickable(interactionSource = remember { MutableInteractionSource() }, indication = null, onClick = onClose))
        Column(
            Modifier.align(Alignment.BottomCenter).fillMaxWidth().height(h * 0.8f).offset(y = h * slide.value)
                .glass(RoundedCornerShape(topStart = 24.dp, topEnd = 24.dp), fill = K.night)
                .clickable(interactionSource = remember { MutableInteractionSource() }, indication = null) {}
                .padding(horizontal = 16.dp),
        ) {
            Box(Modifier.align(Alignment.CenterHorizontally).padding(top = 8.dp).size(width = 36.dp, height = 4.dp).clip(CircleShape).background(K.wineLine))
            Row(Modifier.fillMaxWidth().padding(top = 10.dp, bottom = 8.dp), verticalAlignment = Alignment.CenterVertically) {
                Text("کشور دلخواه", style = T.strong, color = K.champagne, modifier = Modifier.weight(1f))
                Box(Modifier.size(34.dp).glass(CircleShape).clickable(onClick = onClose).semantics { contentDescription = "بستن" }, contentAlignment = Alignment.Center) {
                    Icon(Ic.close, null, tint = K.champagne, modifier = Modifier.size(16.dp))
                }
            }
            Column(Modifier.fillMaxWidth().weight(1f).verticalScroll(rememberScrollState()).padding(bottom = 20.dp)) {
                ExitPart(options, onOptions, onPick, enabled)
            }
        }
    }
}

/** «کشور دلخواه» itself, the same in the settings card and in the sheet: how, the configs, a new one, Gool's NAT64. */
@Composable
internal fun ExitPart(options: Options, onOptions: (Options) -> Unit, onPick: (String) -> Unit, enabled: Boolean) {
    val ctx = LocalContext.current
    val state by ExitConfigs.state.collectAsState()
    LaunchedEffect(Unit) { ExitConfigs.load(ctx) }
    var adding by remember { mutableStateOf(false) }
    val labels = remember(state.list) { ExitStore.labels(state.list) }
    Text("کانفیگ هر کشور را بده. اتصال اول از آن رد می‌شود تا کلادفلر تو را در آن کشور ببیند. روی همه‌ی پروتکل‌ها کار می‌کند.", style = T.small.copy(lineHeight = 19.sp), color = K.rose)
    Spacer(Modifier.height(10.dp))
    Section("روش") { Choice(ExitMode.entries, options.exitMode, { it.title }, enabled) { onOptions(options.copy(exitMode = it)) } }
    Text(options.exitMode.about, style = T.small.copy(fontSize = 11.sp, lineHeight = 18.sp), color = K.rose)
    exitNote(options)?.let {
        Spacer(Modifier.height(4.dp))
        Text(it, style = T.small.copy(fontSize = 11.sp, lineHeight = 18.sp), color = K.gold)
    }
    Spacer(Modifier.height(10.dp))
    if (state.list.isNotEmpty()) {
        ExitOff(options.exitId.isBlank(), enabled) { onPick("") }
        state.list.forEach { c ->
            ExitConfigRow(c, labels[c.id].orEmpty(), options.exitId == c.id, c.id in state.testing, enabled,
                onPick = { onPick(c.id) }, onTest = { ExitConfigs.retest(ctx, c.id) },
                onCountry = { ExitConfigs.setCountry(ctx, c.id, it) },
                onRemove = { ExitConfigs.remove(ctx, c.id); if (options.exitId == c.id) onPick("") })
        }
        Spacer(Modifier.height(6.dp))
    }
    if (adding) {
        ExitAdd(state.busy, state.note, onPaste = {
            val cm = ctx.getSystemService(android.content.Context.CLIPBOARD_SERVICE) as android.content.ClipboardManager
            cm.primaryClip?.getItemAt(0)?.coerceToText(ctx)?.toString().orEmpty()
        }, onCancel = { adding = false; ExitConfigs.clearNote() }) { text, cc -> ExitConfigs.add(ctx, text, cc) { adding = false } }
    } else {
        ActionButton("افزودن کانفیگ", Ic.plus, K.gold, filled = state.list.isEmpty(), enabled = true, modifier = Modifier.fillMaxWidth(), height = 40.dp) { adding = true }
    }
    Spacer(Modifier.height(14.dp))
    Section(rtl("کشور خروج " + ltr("Gool") + " بی کانفیگ (" + ltr("NAT64") + ")")) {
        Choice(Nat64.entries, options.nat64, { n -> listOfNotNull(flag(n.cc), n.title).joinToString(" ") }, enabled) { onOptions(options.copy(nat64 = it)) }
    }
}

@Composable
private fun ExitOff(on: Boolean, enabled: Boolean, onClick: () -> Unit) {
    Row(
        Modifier.fillMaxWidth().padding(vertical = 3.dp).glass(RowShape, fill = if (on) K.ok.copy(alpha = 0.12f) else K.wine)
            .clickable(enabled = enabled, onClick = onClick).padding(horizontal = 12.dp, vertical = 10.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Text("خاموش · اتصال معمولی", style = T.strong.copy(fontSize = 13.sp), color = if (on) K.ok else K.champagne, modifier = Modifier.weight(1f))
        if (on) Icon(Ic.check, null, tint = K.ok, modifier = Modifier.size(16.dp))
    }
}

/** One config: its flag and country, its kind, what the last test said; «تست», the country by hand, delete. */
@OptIn(ExperimentalLayoutApi::class)
@Composable
internal fun ExitConfigRow(
    c: ExitConfig, label: String, on: Boolean, testing: Boolean, enabled: Boolean,
    onPick: () -> Unit, onTest: () -> Unit, onCountry: (String) -> Unit, onRemove: () -> Unit,
) {
    var countries by remember(c.id) { mutableStateOf(false) }
    val t = c.test
    Column(
        Modifier.fillMaxWidth().padding(vertical = 3.dp)
            .glass(RowShape, fill = if (on) K.ok.copy(alpha = 0.12f) else K.wine,
                edge = if (on) Brush.verticalGradient(listOf(K.ok, K.ok.copy(alpha = 0.45f))) else K.edge)
            .clickable(enabled = enabled, onClick = onPick).padding(start = 12.dp, end = 8.dp, top = 9.dp, bottom = 8.dp),
    ) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Text(flag(c.cc) ?: "🌐", style = T.strong.copy(fontSize = 18.sp), modifier = Modifier.clip(CircleShape).clickable { countries = !countries })
            Spacer(Modifier.width(8.dp))
            Column(Modifier.weight(1f)) {
                Text(label, style = T.strong.copy(fontSize = 13.sp, textDirection = TextDirection.Content), color = if (on) K.ok else K.champagne, maxLines = 1, overflow = TextOverflow.Ellipsis)
                Text(ltr(listOf(c.kind, c.name).filter { it.isNotBlank() && it != label }.joinToString(" · ")),
                    style = T.small.copy(fontSize = 10.sp), color = K.rose, maxLines = 1, overflow = TextOverflow.Ellipsis)
            }
            if (testing) CircularProgressIndicator(Modifier.size(16.dp), color = K.gold, strokeWidth = 2.dp, trackColor = K.wineLine)
            else SmallButton("تست", K.gold, true, height = 30.dp, onClick = onTest)
            Box(Modifier.size(34.dp).clip(CircleShape).clickable(enabled = enabled, onClick = onRemove), contentAlignment = Alignment.Center) {
                Icon(Ic.close, "حذف کانفیگ", tint = K.rose, modifier = Modifier.size(14.dp))
            }
        }
        if (t != null && !testing) {
            Spacer(Modifier.height(5.dp))
            FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                when {
                    t.error != null -> Badge("ERR: ${t.error}", K.ember)
                    else -> {
                        if (t.rttMs > 0) Badge("${t.rttMs} ms", pingColor(t.rttMs))
                        if (t.colo.isNotBlank()) Badge(t.colo, K.gold)
                        if (!t.gateway) Badge("WARP ✗", K.ember)
                        else if (t.lineColo.isNotBlank()) Badge(if (t.same) "Handoff ✓" else "Handoff ~", if (t.same) K.ok else K.gold)
                    }
                }
            }
            exitAdvice(c)?.let {
                Spacer(Modifier.height(4.dp))
                Text(it, style = T.small.copy(fontSize = 11.sp, lineHeight = 17.sp), color = if (t.error != null || !t.gateway) K.ember else if (t.same) K.ok else K.rose)
            }
        }
        if (countries || c.cc.isBlank()) {
            Spacer(Modifier.height(6.dp))
            CountryPick(c.cc.takeIf { c.ccFixed }.orEmpty()) { countries = false; onCountry(it) }
        }
    }
}

/** How the chosen protocol takes the country, when it is not by itself (pure, tested). */
internal fun exitNote(o: Options): String? {
    if (!o.copy(exitId = "x").exitUnder) return null
    return rtl(ltr(o.transport.short) + " داخل یک تونل " + ltr("M-H3") + " می‌رود که آن کشور را گرفته (مثل " + ltr("Gool") + ")؛ سریع‌ترین راه خود " + ltr("M-H3") + " است.")
}

/** What the last test means for this config, in one line (pure, tested). */
internal fun exitAdvice(c: ExitConfig): String? {
    val t = c.test ?: return null
    fun city(colo: String) = (Colos.NAMES[colo] ?: colo).ifBlank { "؟" }
    return when {
        t.error != null -> Err.hint(t.error)
        !t.gateway -> Err.hint(Err.HELPER_NO_CLOUDFLARE)
        t.lineColo.isBlank() -> null
        t.same -> "خط تو هم به ${city(t.lineColo)} می‌رسد: «فقط دست‌دادن» کافی است."
        else -> "خط تو به ${city(t.lineColo)} می‌رسد، کانفیگ به ${city(t.colo)}: معمولاً می‌گیرد؛ اگر نگرفت «خودکار» را بزن."
    }
}

/** «خودکار» (the test finds it) and the usual countries, in one row that scrolls. */
@Composable
private fun CountryPick(cc: String, onPick: (String) -> Unit) {
    LazyRow(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
        item { SmallButton("کشور: خودکار", if (cc.isBlank()) K.ok else K.rose, true, height = 30.dp) { onPick("") } }
        items(COMMON) { code ->
            SmallButton("${flag(code)} ${Colos.countryName(code)}", if (cc == code) K.ok else K.champagne, true, height = 30.dp) { onPick(code) }
        }
    }
}

/** Paste a config (or a whole list), its country found by the test or picked here, then «ذخیره و تست». */
@Composable
internal fun ExitAdd(busy: Boolean, note: String, onPaste: () -> String, onCancel: () -> Unit, start: String = "", onSave: (String, String) -> Unit) {
    var text by remember { mutableStateOf(start) }
    var cc by remember { mutableStateOf("") }
    Column(Modifier.fillMaxWidth().glass(RowShape).padding(12.dp)) {
        Text(ltr("vless · vmess · trojan · ss · hysteria2 · socks5 · http · WireGuard"), style = T.small.copy(fontSize = 10.sp), color = K.rose)
        Spacer(Modifier.height(6.dp))
        BasicTextField(
            text, { text = it.take(200_000) },
            keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Uri, autoCorrectEnabled = false),
            textStyle = T.mono.copy(color = K.champagne, fontSize = 12.sp, textDirection = TextDirection.Ltr),
            cursorBrush = SolidColor(K.gold),
            modifier = Modifier.fillMaxWidth().heightIn(min = 76.dp, max = 130.dp).glass(RowShape, fill = K.night).padding(10.dp)
                .semantics { contentDescription = "متن کانفیگ" },
        )
        Spacer(Modifier.height(8.dp))
        CountryPick(cc) { cc = it }
        if (note.isNotBlank()) {
            Spacer(Modifier.height(6.dp))
            Text(note, style = T.small.copy(fontSize = 11.sp), color = K.ember)
        }
        Spacer(Modifier.height(10.dp))
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            SmallButton("چسباندن", K.gold, !busy) { onPaste().let { if (it.isNotBlank()) text = if (text.isBlank()) it else text.trimEnd() + "\n" + it } }
            SmallButton(if (busy) "…" else "ذخیره و تست", K.ok, !busy && text.isNotBlank()) { onSave(text, cc) }
            SmallButton("انصراف", K.rose, true, onClick = onCancel)
        }
    }
}
