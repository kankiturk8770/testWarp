package cafe.kankipro.warp.ui

import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.animateContentSize
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyRow
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.CircleShape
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
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.style.TextDirection
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import cafe.kankipro.warp.core.Colos
import cafe.kankipro.warp.core.Engine
import cafe.kankipro.warp.core.Err
import cafe.kankipro.warp.core.ExitConfig
import cafe.kankipro.warp.core.ExitConfigs
import cafe.kankipro.warp.core.ExitMode
import cafe.kankipro.warp.core.ExitStore
import cafe.kankipro.warp.core.Nat64
import cafe.kankipro.warp.core.Options
import cafe.kankipro.warp.core.Phase
import cafe.kankipro.warp.core.Transport

// «کشور دلخواه» (0.21.0): the user's own configs, each under its country. Picking one makes the first
// handshake go through it, so Cloudflare sees that country; then it is off and the user's own line carries on.

/** The countries offered by hand when a test cannot tell one. */
private val COMMON = listOf("TR", "DE", "NL", "GB", "FR", "FI", "US", "AE", "SE", "AT", "PL", "IT", "ES", "CH", "AM", "GE", "SG", "JP", "CA")

/** On the connect screen: the way it is used (it opens the sheet), then «خاموش», a pill for each country, and «+». */
@Composable
internal fun ExitRow(options: Options, state: ExitConfigs.State, enabled: Boolean, onPick: (String) -> Unit, onOpen: () -> Unit) {
    val labels = remember(state.list) { ExitStore.labels(state.list) }
    val on = options.exitOn
    Column(Modifier.fillMaxWidth()) {
        Row(Modifier.fillMaxWidth().padding(horizontal = 14.dp).heightIn(min = 30.dp), verticalAlignment = Alignment.CenterVertically) {
            Text("کشور دلخواه", style = T.strong.copy(fontSize = 14.sp), color = K.text, modifier = Modifier.weight(1f))
            Row(
                Modifier.tap(shape = PillShape, onClick = onOpen).background(K.pill).padding(start = 12.dp, end = 8.dp, top = 5.dp, bottom = 5.dp)
                    .semantics { contentDescription = "تنظیم کشور دلخواه" },
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Text(if (state.list.isEmpty()) "تنظیم" else options.exitMode.title, style = T.tiny, color = if (on) K.okText else K.dim, maxLines = 1)
                Icon(Ic.next, null, tint = if (on) K.okText else K.dim, modifier = Modifier.size(16.dp))
            }
        }
        Spacer(Modifier.height(8.dp))
        if (state.list.isEmpty()) {
            TonalButton("کانفیگ یک کشور را اضافه کن", Ic.plus, Modifier.fillMaxWidth().padding(horizontal = 14.dp), height = 36.dp, onClick = onOpen)
        } else {
            LazyRow(horizontalArrangement = Arrangement.spacedBy(8.dp), contentPadding = PaddingValues(horizontal = 14.dp)) {
                item { Chip("خاموش", !on, enabled = enabled, color = K.okText) { onPick("") } }
                items(state.list, key = { it.id }) { c ->
                    ExitChip(flag(c.cc), labels[c.id].orEmpty(), on && options.exitId == c.id, enabled, when { c.test?.error != null -> K.bad; c.test != null -> K.ok; else -> null }) { onPick(c.id) }
                }
                item { IconKey(Ic.plus, "افزودن کشور", color = K.link, size = 36.dp, onClick = onOpen) }
            }
        }
    }
}

/** A country of the row above: its flag and name, and a dot for what the last test said. */
@Composable
private fun ExitChip(flag: String?, text: String, on: Boolean, enabled: Boolean, dot: Color?, onClick: () -> Unit) {
    Row(
        Modifier.heightIn(min = 36.dp).tap(enabled, PillShape, onClick = onClick).background(if (on) K.ok.copy(alpha = 0.20f) else K.pill).padding(horizontal = 13.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        flag?.let { Text(it, style = T.strong.copy(fontSize = 14.sp)); Spacer(Modifier.width(6.dp)) }
        Text(text, style = T.small.copy(textDirection = TextDirection.Content), color = when { on -> K.okText; enabled -> K.text; else -> K.dim.copy(alpha = OFF) }, maxLines = 1)
        dot?.let { Spacer(Modifier.width(7.dp)); Dot(it, 6.dp) }
    }
}

/**
 * The one place «کشور دلخواه» is set, opened from the connect screen and from the settings. While
 * connected a change this connection uses takes effect at once ([onConnectNow]).
 */
@Composable
internal fun ExitSheet(options: Options, onOptions: (Options) -> Unit, onConnectNow: () -> Unit, onClose: () -> Unit) {
    val raw by Engine.state.collectAsState()
    val free = raw.phase == Phase.IDLE || raw.phase == Phase.ERROR
    val enabled = raw.phase != Phase.STOPPING
    var adding by remember { mutableStateOf(false) }
    val ctx = LocalContext.current
    KSheet(
        "کشور دلخواه", onClose, subtitle = "اتصال اول از کانفیگ آن کشور رد می‌شود؛ روی همه‌ی پروتکل‌ها.", tall = true,
        footer = { PrimaryButton("افزودن کانفیگ", Ic.plus, Modifier.fillMaxWidth()) { adding = true } },
    ) {
        ExitPart(options, { o ->
            onOptions(o)
            if (!free && (o.exitOn && o.exitMode != options.exitMode || o.transport == Transport.GOOL && o.nat64 != options.nat64)) onConnectNow()
        }, pickExit(options, onOptions, free, onConnectNow), enabled)
    }
    if (adding) {
        val state by ExitConfigs.state.collectAsState()
        val cancel = { adding = false; ExitConfigs.clearNote() }
        KSheet("افزودن کانفیگ", cancel, subtitle = "یک لینک، چند لینک زیر هم، یا فایل WireGuard") {
            ExitAdd(state.busy, state.note, onPaste = {
                val cm = ctx.getSystemService(android.content.Context.CLIPBOARD_SERVICE) as android.content.ClipboardManager
                cm.primaryClip?.getItemAt(0)?.coerceToText(ctx)?.toString().orEmpty()
            }, onCancel = cancel) { text, cc -> ExitConfigs.add(ctx, text, cc) { adding = false } }
        }
    }
}

/** What the sheet holds: how the config is used, the configs, Gool's NAT64. */
@Composable
internal fun ExitPart(options: Options, onOptions: (Options) -> Unit, onPick: (String) -> Unit, enabled: Boolean) {
    val ctx = LocalContext.current
    val state by ExitConfigs.state.collectAsState()
    LaunchedEffect(Unit) { ExitConfigs.load(ctx) }
    val labels = remember(state.list) { ExitStore.labels(state.list) }
    Text("روش", style = T.small, color = K.dim)
    Spacer(Modifier.height(8.dp))
    Segmented(ExitMode.entries, options.exitMode, { it.title }, enabled = enabled) { onOptions(options.copy(exitMode = it)) }
    Spacer(Modifier.height(8.dp))
    Hint(options.exitMode.about, exitNote(options))
    Spacer(Modifier.height(14.dp))
    ExitOff(options.exitId.isBlank(), enabled) { onPick("") }
    state.list.forEach { c ->
        Spacer(Modifier.height(8.dp))
        ExitConfigRow(c, labels[c.id].orEmpty(), options.exitId == c.id, c.id in state.testing, enabled,
            onPick = { onPick(c.id) }, onTest = { ExitConfigs.retest(ctx, c.id) },
            onCountry = { ExitConfigs.setCountry(ctx, c.id, it) },
            onRemove = { ExitConfigs.remove(ctx, c.id); if (options.exitId == c.id) onPick("") })
    }
    Spacer(Modifier.height(18.dp))
    Section(rtl("خروج " + ltr("Gool") + " بی‌کانفیگ (" + ltr("NAT64") + ")")) {
        Choice(Nat64.entries, options.nat64, { n -> listOfNotNull(flag(n.cc), n.title).joinToString(" ") }, enabled) { onOptions(options.copy(nat64 = it)) }
    }
}

/** One line of help in a soft box; [more], when there is any, opens under it with a tap. */
@Composable
private fun Hint(text: String, more: String?) {
    var open by remember(more) { mutableStateOf(false) }
    Row(
        Modifier.fillMaxWidth().clip(InnerShape).background(K.accent.copy(alpha = 0.09f)).clickable(enabled = more != null) { open = !open }
            .animateContentSize().padding(horizontal = 12.dp, vertical = 9.dp),
    ) {
        Icon(Ic.info, null, tint = K.link, modifier = Modifier.padding(top = 1.dp).size(16.dp))
        Spacer(Modifier.width(8.dp))
        Column(Modifier.weight(1f)) {
            Text(text, style = T.tiny.copy(lineHeight = 18.sp), color = K.dim, maxLines = 2, overflow = TextOverflow.Ellipsis)
            if (open && more != null) Text(more, style = T.tiny.copy(lineHeight = 18.sp), color = K.link, modifier = Modifier.padding(top = 4.dp))
        }
        if (more != null) Icon(if (open) Ic.up else Ic.down, "بیشتر", tint = K.dim, modifier = Modifier.padding(start = 6.dp).size(18.dp))
    }
}

/** A row that is chosen has the emerald edge; one that is wrong a crimson tint; the rest only their tone. */
private fun Modifier.choiceCard(on: Boolean, bad: Boolean = false): Modifier {
    val base = clip(InnerShape).background(when { on -> K.ok.copy(alpha = 0.12f); bad -> K.bad.copy(alpha = 0.08f); else -> K.row })
    return if (on) base.border(1.5.dp, Brush.verticalGradient(listOf(K.ok, K.ok.copy(alpha = 0.45f))), InnerShape) else base
}

@Composable
private fun ExitOff(on: Boolean, enabled: Boolean, onClick: () -> Unit) {
    Row(
        Modifier.fillMaxWidth().choiceCard(on).clickable(enabled = enabled, onClick = onClick).heightIn(min = 50.dp).padding(horizontal = 14.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Text("خاموش · اتصال معمولی", style = T.strong.copy(fontSize = 14.sp), color = if (on) K.okText else K.text, modifier = Modifier.weight(1f))
        if (on) Icon(Ic.check, null, tint = K.okText, modifier = Modifier.size(20.dp))
    }
}

/**
 * One config on two lines: its flag and country, «تست» and the bin; under them its kind, the data
 * centre, whether it can hand over to the user's line, and the round trip. The advice is one line; a tap opens it.
 */
@OptIn(ExperimentalLayoutApi::class)
@Composable
internal fun ExitConfigRow(
    c: ExitConfig, label: String, on: Boolean, testing: Boolean, enabled: Boolean,
    onPick: () -> Unit, onTest: () -> Unit, onCountry: (String) -> Unit, onRemove: () -> Unit,
) {
    var countries by remember(c.id) { mutableStateOf(false) }
    var whole by remember(c.id) { mutableStateOf(false) }
    var ask by remember(c.id) { mutableStateOf(false) }
    val t = c.test?.takeIf { !testing }
    val bad = t != null && (t.error != null || !t.gateway)
    Column(
        Modifier.fillMaxWidth().choiceCard(on, bad).clickable(enabled = enabled, onClick = onPick).animateContentSize().padding(start = 12.dp, end = 6.dp, top = 6.dp, bottom = 10.dp),
    ) {
        Row(Modifier.heightIn(min = 44.dp), verticalAlignment = Alignment.CenterVertically) {
            Text(flag(c.cc) ?: "🌐", style = T.strong.copy(fontSize = 20.sp), modifier = Modifier.clip(CircleShape).clickable(onClickLabel = "عوض کردن کشور") { countries = !countries })
            Spacer(Modifier.width(9.dp))
            Text(label, style = T.strong.copy(fontSize = 14.sp, textDirection = TextDirection.Content), color = if (on) K.okText else K.text, maxLines = 1, overflow = TextOverflow.Ellipsis, modifier = Modifier.weight(1f))
            if (on) Icon(Ic.check, null, tint = K.okText, modifier = Modifier.padding(end = 8.dp).size(18.dp))
            if (testing) Box(Modifier.size(width = 54.dp, height = 32.dp), contentAlignment = Alignment.Center) {
                CircularProgressIndicator(Modifier.size(18.dp), color = K.cyan, strokeWidth = 2.dp, trackColor = K.pill)
            } else SmallButton("تست", K.link, height = 32.dp, onClick = onTest)
            IconKey(Ic.trash, "حذف کانفیگ", color = K.dim, enabled = enabled, bare = true) { ask = true }
        }
        FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp), verticalArrangement = Arrangement.spacedBy(6.dp), modifier = Modifier.padding(end = 6.dp)) {
            if (c.kind.isNotBlank() && c.kind != label) Tag(c.kind)
            if (c.name.isNotBlank() && c.name != label) Tag(c.name.take(28))
            when {
                t == null -> Unit
                t.error != null -> Badge("ERR: ${t.error}", K.badText, code = true)
                else -> {
                    if (!t.gateway) Badge("WARP ✗", K.badText, code = true)
                    else if (t.lineColo.isNotBlank()) Tag(if (t.same) "Handoff ✓" else "Handoff ~", if (t.same) K.okText else K.link)
                    if (t.gateway && t.udp == false) Badge("UDP ✗", K.warn, code = true)
                    if (t.rttMs > 0) Badge(listOfNotNull(t.colo.ifBlank { null }, "${t.rttMs} ms").joinToString(" · "), pingColor(t.rttMs), code = true)
                    else if (t.colo.isNotBlank()) Tag(t.colo, K.text)
                }
            }
        }
        if (t != null) exitAdvice(c)?.let {
            Text(it, style = T.tiny.copy(lineHeight = 17.sp), color = if (bad) K.badText else K.dim, maxLines = if (whole) 6 else 1, overflow = TextOverflow.Ellipsis,
                modifier = Modifier.padding(top = 7.dp, end = 6.dp).clip(InnerShape).clickable { whole = !whole })
        }
        AnimatedVisibility(countries || c.cc.isBlank()) {
            Box(Modifier.padding(top = 8.dp)) { CountryPick(c.cc.takeIf { c.ccFixed }.orEmpty()) { countries = false; onCountry(it) } }
        }
    }
    if (ask) ConfirmDialog("حذف کانفیگ؟", listOfNotNull(flag(c.cc), label).joinToString(" "), "حذف", onClose = { ask = false }, onYes = onRemove)
}

/** What the chosen protocol needs of the config, or cannot do with it; never another one in its place (pure, tested). */
internal fun exitNote(o: Options): String? {
    val me = ltr(o.transport.short)
    return when (o.transport) {
        Transport.AMNEZIA, Transport.WIREGUARD -> when (o.exitMode) {
            ExitMode.HANDSHAKE -> "کانفیگ باید ${ltr("UDP")} رد کند. $me بعد از دست‌دادن فقط وقتی روی خط خودت می‌ماند که کلادفلر آن را از مرکز خط تو هم قبول کند؛ اگر نکند وصل نمی‌شود و علتش نوشته می‌شود."
            ExitMode.AUTO -> "کانفیگ باید ${ltr("UDP")} رد کند. اگر کلادفلر $me را از خط خودت قبول نکند، همین $me روی کانفیگ می‌ماند."
            ExitMode.ALL -> "کانفیگ باید ${ltr("UDP")} رد کند."
        }
        Transport.MASQUE_H2 -> when (o.exitMode) {
            ExitMode.HANDSHAKE -> "$me یک اتصال ${ltr("TCP")} است و وسط راه از کانفیگ جدا نمی‌شود؛ در این روش وصل نمی‌شود."
            ExitMode.AUTO -> "$me یک اتصال ${ltr("TCP")} است و وسط راه از کانفیگ جدا نمی‌شود؛ کانفیگ روشن می‌ماند."
            ExitMode.ALL -> null
        }
        else -> null
    }
}

/** What the last test means for this config, in one line (pure, tested). */
internal fun exitAdvice(c: ExitConfig): String? {
    val t = c.test ?: return null
    fun city(colo: String) = (Colos.NAMES[colo] ?: colo).ifBlank { "؟" }
    return when {
        t.error != null -> Err.hint(t.error)
        !t.gateway -> Err.hint(Err.HELPER_NO_CLOUDFLARE)
        t.udp == false -> "این کانفیگ ${ltr("UDP")} رد نمی‌کند: ${ltr("AWG")} و ${ltr("WG")} با آن نمی‌شود، ${ltr("M-H3")} و ${ltr("M-H2")} می‌شود."
        t.lineColo.isBlank() -> null
        t.same -> "خط تو هم به ${city(t.lineColo)} می‌رسد: «فقط دست‌دادن» کافی است."
        else -> "خط تو به ${city(t.lineColo)} می‌رسد، کانفیگ به ${city(t.colo)}: ${ltr("M-H3")} معمولاً می‌گیرد؛ برای ${ltr("AWG")} و ${ltr("WG")} مرکز یکسان بهتر است."
    }
}

/** «خودکار» (the test finds it) and the usual countries, in one row that scrolls. */
@Composable
private fun CountryPick(cc: String, onPick: (String) -> Unit) {
    LazyRow(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
        item { Chip("کشور: خودکار", cc.isBlank(), color = K.okText) { onPick("") } }
        items(COMMON) { code -> Chip("${flag(code)} ${Colos.countryName(code)}", cc == code, color = K.okText) { onPick(code) } }
    }
}

/** Paste a config (or a whole list), its country found by the test or picked here, then «ذخیره و تست». */
@Composable
internal fun ExitAdd(busy: Boolean, note: String, onPaste: () -> String, onCancel: () -> Unit, start: String = "", onSave: (String, String) -> Unit) {
    var text by remember { mutableStateOf(start) }
    var cc by remember { mutableStateOf("") }
    Column(Modifier.fillMaxWidth()) {
        Text("vless · vmess · trojan · ss · hysteria2 · socks5 · http · WireGuard", style = T.code.copy(fontSize = 10.sp), color = K.dim)
        Spacer(Modifier.height(8.dp))
        Entry(text, "vless://…", KeyboardType.Uri, label = "متن کانفیگ", lines = 4..7) { text = it.take(200_000) }
        Spacer(Modifier.height(10.dp))
        CountryPick(cc) { cc = it }
        if (note.isNotBlank()) {
            Spacer(Modifier.height(8.dp))
            Note(note, K.badText)
        }
        Spacer(Modifier.height(14.dp))
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            TonalButton("چسباندن", Ic.copy, Modifier.weight(1f), !busy) { onPaste().let { if (it.isNotBlank()) text = if (text.isBlank()) it else text.trimEnd() + "\n" + it } }
            PrimaryButton(if (busy) "…" else "ذخیره و تست", null, Modifier.weight(1f), !busy && text.isNotBlank()) { onSave(text, cc) }
        }
        SmallButton("انصراف", K.dim, modifier = Modifier.align(Alignment.CenterHorizontally).padding(top = 10.dp), onClick = onCancel)
    }
}
