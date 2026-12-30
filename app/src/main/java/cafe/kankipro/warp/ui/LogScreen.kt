package cafe.kankipro.warp.ui

import android.content.Context
import android.widget.Toast
import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.scaleIn
import androidx.compose.animation.scaleOut
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.LazyRow
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.derivedStateOf
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalLayoutDirection
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.SpanStyle
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.buildAnnotatedString
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.style.LineHeightStyle
import androidx.compose.ui.text.style.TextDirection
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.text.withStyle
import androidx.compose.ui.unit.LayoutDirection
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import cafe.kankipro.warp.BuildConfig
import cafe.kankipro.warp.core.Category
import cafe.kankipro.warp.core.ConfExport
import cafe.kankipro.warp.core.DnsStore
import cafe.kankipro.warp.core.Engine
import cafe.kankipro.warp.core.IpTest
import cafe.kankipro.warp.core.Kanki
import cafe.kankipro.warp.core.LogFile
import cafe.kankipro.warp.core.NetKind
import cafe.kankipro.warp.core.Options
import cafe.kankipro.warp.core.SharedPrefsKv
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/** What of the log is on screen. */
internal enum class LogFilter(val title: String) { ALL("همه"), CONNECT("اتصال"), TROUBLE("خطا و هشدار") }

/**
 * «گزارش»: copy, file and clear on top, the state of the core in one card, then the log itself as a
 * terminal: filtered, searched, wrapped or not, following its end unless the user has scrolled up.
 */
@Composable
internal fun LogScreen(options: Options) {
    val lines by Engine.log.collectAsState()
    val s by Engine.state.collectAsState()
    val ctx = LocalContext.current
    LaunchedEffect(Unit) {
        while (true) { Engine.pumpLog(); delay(700) }
    }
    // asked of the bridge itself: the line that said so may have scrolled out of the last 500
    val loaded = remember { Kanki.available() }
    val dns = remember(options.dnsId) { DnsStore(SharedPrefsKv.of(ctx)).byId(options.dnsId) }
    // the reserve of the list connect uses now (this protocol and route on this network), not all lists together
    val active = Category.of(options)
    val lists by IpTest.state.collectAsState()
    val scope = rememberCoroutineScope()
    var filter by rememberSaveable { mutableStateOf(LogFilter.ALL) }
    var searching by rememberSaveable { mutableStateOf(false) }
    var query by rememberSaveable { mutableStateOf("") }
    var wrap by rememberSaveable { mutableStateOf(true) }
    val shown = remember(lines, filter, query, searching) { lines.filter { logShows(it, filter, if (searching) query else "") } }
    Column(Modifier.fillMaxSize().padding(horizontal = 16.dp)) {
        Row(Modifier.fillMaxWidth().heightIn(min = 56.dp), verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp)) {
            Text("گزارش", style = T.title, color = K.text, modifier = Modifier.weight(1f))
            SmallButton("کپی", K.link, lines.isNotEmpty(), icon = Ic.copy) { copy(ctx, lines.joinToString("\n")) }
            SmallButton("فایل", K.link, lines.isNotEmpty(), icon = Ic.file) {
                val at = java.time.LocalDateTime.now()
                val header = LogFile.Header(
                    version = BuildConfig.VERSION_NAME,
                    mode = if (options.zRoute) "Z-Core" else "personal",
                    protocol = (s.transport ?: options.transport).name,
                    gateway = s.gateway,
                    dns = "${dns.id} (${dns.servers.joinToString(", ")})",
                    network = NetKind.of(ctx).key,
                )
                val text = LogFile.text(header, lines, at)
                scope.launch { saveLog(ctx, LogFile.fileName(at), text) }
            }
            SmallButton("پاک", K.badText, lines.isNotEmpty(), icon = Ic.trash) { Engine.clearLog() }
        }
        Column(Modifier.fillMaxWidth().panel().padding(vertical = 10.dp)) {
            Row(Modifier.fillMaxWidth().padding(horizontal = 12.dp), verticalAlignment = Alignment.CenterVertically) {
                GlowDot(if (loaded) K.ok else K.warn)
                Spacer(Modifier.width(5.dp))
                Text(if (loaded) "Kanki core loaded" else "Kanki core NOT loaded", style = T.small.copy(textDirection = TextDirection.Ltr), color = if (loaded) K.okText else K.warn, maxLines = 1)
                Spacer(Modifier.weight(1f))
                Tag("v" + BuildConfig.VERSION_NAME, K.text)
            }
            Spacer(Modifier.height(8.dp))
            LazyRow(horizontalArrangement = Arrangement.spacedBy(6.dp), contentPadding = PaddingValues(horizontal = 12.dp)) {
                item { Fact(null, (s.transport ?: options.transport).short + if (options.zRoute) " · Z-Core" else "") }
                item { Fact("مخزن", "${lists.reserveOf(active).size}") }
                item { Fact("DNS", dns.servers.firstOrNull().orEmpty()) }
                item { Fact("دروازه", s.gateway.ifBlank { "—" }) }
            }
        }
        Row(Modifier.fillMaxWidth().padding(vertical = 10.dp), verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp)) {
            if (searching) {
                Entry(query, "جستجو در گزارش…", KeyboardType.Text, Modifier.weight(1f), label = "جستجو در گزارش", persian = true) { query = it }
                IconKey(Ic.close, "بستن جستجو", color = K.text) { searching = false; query = "" }
            } else {
                Row(Modifier.weight(1f).horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    LogFilter.entries.forEach { f -> Chip(f.title, f == filter) { filter = f } }
                }
                IconKey(Ic.search, "جستجو", color = K.text) { searching = true }
                IconKey(Ic.wrap, "Wrap", color = if (wrap) K.link else K.dim) { wrap = !wrap }
            }
        }
        Terminal(shown, wrap, Modifier.fillMaxWidth().weight(1f).padding(bottom = 12.dp))
    }
}

/** One fact of the health card: «مخزن: 280», the value monospaced. */
@Composable
private fun Fact(label: String?, value: String) {
    Row(Modifier.clip(PillShape).background(K.pill).padding(horizontal = 11.dp, vertical = 6.dp), verticalAlignment = Alignment.CenterVertically) {
        label?.let { Text("$it:", style = T.tiny, color = K.dim); Spacer(Modifier.width(5.dp)) }
        Text(value, style = T.code, color = K.text, maxLines = 1)
    }
}

/** The lines, left to right on black. At the end it follows; scrolled up it stays, with a way back down. */
@Composable
private fun Terminal(lines: List<String>, wrap: Boolean, modifier: Modifier) {
    val list = rememberLazyListState()
    val scope = rememberCoroutineScope()
    var follow by remember { mutableStateOf(true) }
    val atEnd by remember { derivedStateOf { !list.canScrollForward } }
    // the user's finger decides: away from the end it stops following, back at the end it follows again
    LaunchedEffect(list.isScrollInProgress, atEnd) { if (atEnd) follow = true else if (list.isScrollInProgress) follow = false }
    LaunchedEffect(lines.size, lines.lastOrNull(), wrap) { if (follow && lines.isNotEmpty()) list.scrollToItem(lines.size - 1) }
    val shape = RoundedCornerShape(14.dp)
    CompositionLocalProvider(LocalLayoutDirection provides LayoutDirection.Ltr) {
        BoxWithConstraints(modifier.clip(shape).background(K.terminal).border(1.dp, K.line, shape)) {
            val wide = maxWidth
            Box(if (wrap) Modifier else Modifier.horizontalScroll(rememberScrollState())) {
                LazyColumn(if (wrap) Modifier.fillMaxSize() else Modifier.widthIn(min = wide), list, PaddingValues(12.dp)) {
                    if (lines.isEmpty()) item { Text("—", style = T.code, color = K.dim) }
                    items(lines) { l ->
                        // every line left to right (the time first); a Persian message sits in its own isolate (highlight)
                        Text(remember(l) { highlight(l) }, softWrap = wrap, style = TextStyle(fontFamily = FontFamily.Monospace, fontSize = 11.sp, lineHeight = 17.sp, textDirection = TextDirection.Ltr, lineHeightStyle = EvenLines))
                    }
                }
            }
            androidx.compose.animation.AnimatedVisibility(!atEnd && !follow, Modifier.align(Alignment.BottomCenter).padding(bottom = 12.dp),
                enter = fadeIn() + scaleIn(initialScale = 0.9f), exit = fadeOut() + scaleOut(targetScale = 0.9f)) {
                Box(Modifier.tap(shape = PillShape) { follow = true; scope.launch { list.scrollToItem((lines.size - 1).coerceAtLeast(0)) } }.background(K.elevated).border(1.dp, K.edgeHigh, PillShape)
                    .padding(horizontal = 16.dp, vertical = 9.dp)) { Text("بازگشت به انتها ↓", style = T.small, color = K.link, maxLines = 1, overflow = TextOverflow.Ellipsis) }
            }
        }
    }
}

/** «فایل»: Downloads/KankiWarp/[name], then Android's share sheet. */
private suspend fun saveLog(ctx: Context, name: String, body: String) {
    val r = withContext(Dispatchers.IO) { runCatching { ConfExport.save(ctx, name, body.toByteArray(Charsets.UTF_8), LogFile.MIME) } }
    r.onSuccess {
        Engine.note("log saved: ${it.shown}")
        Toast.makeText(ctx, "ذخیره شد: ${it.shown}", Toast.LENGTH_SHORT).show()
        runCatching { ConfExport.share(ctx, it, LogFile.MIME) }
    }.onFailure { Toast.makeText(ctx, "ذخیره نشد: ${it.message}", Toast.LENGTH_LONG).show() }
}

// ----------------------------------------------------------------- what a line is

private val TIME = Regex("""^·?\s*\d\d:\d\d:\d\d""")
private val ADDR = Regex("""\[?[0-9a-fA-F]*[.:][0-9a-fA-F.:]+]?:\d{2,5}|\b\d{1,3}(?:\.\d{1,3}){3}\b""")
private val JSON = Regex("""\{\s*".*\}""")
private val TOKEN = Regex("""("(?:[^"\\]|\\.)*")(\s*:)?|\b(true|false|null|-?\d+(?:\.\d+)?)\b""")
private val GOOD = Regex("""\[\+]|validated|verified|still works|ready|passed|connected|loaded|✓""", RegexOption.IGNORE_CASE)
private val BAD = Regex("""\[-]|\bERR\b|error|failed|refused|timed out|no usable|did not|not usable|NOT loaded|panic|crash|✗|علت:|\bcause: """, RegexOption.IGNORE_CASE)
private val WARN = Regex("""\bwarn|again|silent|dropped|blocked|not known|no answer|no longer|instead|stays off|cancelled|network changed""", RegexOption.IGNORE_CASE)
private val STEP = Regex("""\btry \d|chain:|handshake|handoff|helper|own country|gateway|tunnel|peers|rebinding|nat64|علت:""", RegexOption.IGNORE_CASE)

/** What a line of the log tells (pure, tested). */
internal enum class LineKind { GOOD, STEP, WARN, BAD, PLAIN }

internal fun lineKind(line: String): LineKind = when {
    JSON.containsMatchIn(line) -> LineKind.PLAIN // a config: its keys are not a story
    BAD.containsMatchIn(line) -> LineKind.BAD
    WARN.containsMatchIn(line) -> LineKind.WARN
    GOOD.containsMatchIn(line) -> LineKind.GOOD
    STEP.containsMatchIn(line) -> LineKind.STEP
    else -> LineKind.PLAIN
}

/** Whether [line] is on screen under [filter] and [query] (pure, tested). */
internal fun logShows(line: String, filter: LogFilter, query: String): Boolean {
    if (query.isNotBlank() && !line.contains(query.trim(), ignoreCase = true)) return false
    val kind = lineKind(line)
    return when (filter) {
        LogFilter.ALL -> true
        LogFilter.TROUBLE -> kind == LineKind.BAD || kind == LineKind.WARN
        LogFilter.CONNECT -> kind == LineKind.GOOD || STEP.containsMatchIn(line)
    }
}

/** Terminal colours: time slate, addresses blue, success emerald, steps cyan, warnings amber, errors crimson; a config by its keys. */
fun highlight(line: String): AnnotatedString = buildAnnotatedString {
    val base = when (lineKind(line)) {
        LineKind.BAD -> K.badText
        LineKind.WARN -> K.warn
        LineKind.GOOD -> K.okText
        LineKind.STEP -> K.cyan
        LineKind.PLAIN -> Color(0xFFCBD5E1)
    }
    val time = TIME.find(line)
    var from = 0
    if (time != null) {
        withStyle(SpanStyle(color = K.stamp)) { append(time.value) }
        from = time.range.last + 1
    }
    JSON.find(line, from)?.let { j ->
        withStyle(SpanStyle(color = K.dim)) { append(line.substring(from, j.range.first)) }
        json(j.value)
        withStyle(SpanStyle(color = base)) { append(line.substring(j.range.last + 1)) }
        return@buildAnnotatedString
    }
    // the rest of the line in one isolate (FSI … PDI): the time stays on the left of a left-to-right line, and
    // a Persian message inside keeps its own right-to-left order instead of being turned around (0.20.1)
    val rtlText = RTL_CHAR.containsMatchIn(line.substring(from))
    if (rtlText) append(FSI)
    var i = from
    for (m in ADDR.findAll(line, from)) {
        withStyle(SpanStyle(color = base)) { append(line.substring(i, m.range.first)) }
        withStyle(SpanStyle(color = K.link)) { append(if (rtlText) ltr(m.value) else m.value) }
        i = m.range.last + 1
    }
    withStyle(SpanStyle(color = base)) { append(line.substring(i)) }
    if (rtlText) append(PDI)
}

/** A config on one line, its keys blue, its values light, numbers amber, the marks between them quiet. */
private fun AnnotatedString.Builder.json(text: String) {
    var i = 0
    for (m in TOKEN.findAll(text)) {
        withStyle(SpanStyle(color = K.stamp)) { append(text.substring(i, m.range.first).replace(",", ", ")) }
        val key = m.groupValues[2].isNotEmpty()
        withStyle(SpanStyle(color = when { key -> K.link; m.groupValues[1].isNotEmpty() -> Color(0xFFCBD5E1); else -> K.warn })) {
            append(if (key) m.groupValues[1].trim('"') else m.value)
        }
        if (key) withStyle(SpanStyle(color = K.stamp)) { append(": ") }
        i = m.range.last + 1
    }
    withStyle(SpanStyle(color = K.stamp)) { append(text.substring(i)) }
}

/** Every line as high as the next, wrapped or not. */
private val EvenLines = LineHeightStyle(LineHeightStyle.Alignment.Center, LineHeightStyle.Trim.None)
private const val FSI = "\u2068"
private const val PDI = "\u2069"
private val RTL_CHAR = Regex("[\\u0600-\\u06FF]")
