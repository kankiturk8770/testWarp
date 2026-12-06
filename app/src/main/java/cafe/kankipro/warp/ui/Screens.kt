package cafe.kankipro.warp.ui

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.os.SystemClock
import android.widget.Toast
import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.animateDpAsState
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.tween
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.offset
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.OutlinedTextFieldDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.Switch
import androidx.compose.material3.SwitchDefaults
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberUpdatedState
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.alpha
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalLayoutDirection
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.SpanStyle
import androidx.compose.ui.text.buildAnnotatedString
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextDirection
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.text.withStyle
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.LayoutDirection
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import cafe.kankipro.warp.core.Colos
import cafe.kankipro.warp.core.ConnState
import cafe.kankipro.warp.core.Frag
import cafe.kankipro.warp.core.FragMode
import cafe.kankipro.warp.core.TlsPrint
import cafe.kankipro.warp.core.Category
import cafe.kankipro.warp.core.Noize
import cafe.kankipro.warp.core.Sni
import cafe.kankipro.warp.core.Engine
import cafe.kankipro.warp.core.IpFamily
import cafe.kankipro.warp.core.IpTest
import cafe.kankipro.warp.core.Options
import cafe.kankipro.warp.core.Phase
import cafe.kankipro.warp.core.Stage
import cafe.kankipro.warp.core.Transport
import cafe.kankipro.warp.core.WgScan
import cafe.kankipro.warp.core.ScanJob
import cafe.kankipro.warp.core.ZeroTrust
import cafe.kankipro.warp.core.DnsStore
import cafe.kankipro.warp.core.SharedPrefsKv
import androidx.compose.foundation.layout.IntrinsicSize
import kotlinx.coroutines.delay

enum class Tab(val title: String) { HOME("اتصال"), IPTEST("تست آی‌پی"), SETTINGS("تنظیمات"), LOG("گزارش") }

@Composable
fun App(
    options: Options,
    onOptions: (Options) -> Unit,
    onToggle: () -> Unit,
    onForget: () -> Unit,
    initialTab: Tab = Tab.HOME,
    onScan: (ScanJob, List<String>?) -> Unit = { _, _ -> },
    /** Connect from the active list's reserve pool, no scan. */
    onReserve: () -> Unit = {},
    /** A server picked or added by hand: connect to it now. */
    onConnectNow: () -> Unit = {},
) {
    var tab by remember { mutableStateOf(initialTab) }
    CompositionLocalProvider(LocalLayoutDirection provides LayoutDirection.Rtl) {
        Column(Modifier.fillMaxSize().background(K.night)) {
            Box(Modifier.weight(1f).fillMaxWidth()) {
                when (tab) {
                    Tab.HOME -> Home(options, onOptions, onToggle, onReserve, onConnectNow) { tab = Tab.IPTEST }
                    Tab.IPTEST -> IpTestScreen(options, onOptions, onScan, onReserve, onConnectNow)
                    Tab.SETTINGS -> SettingsScreen(options, onOptions, onForget)
                    Tab.LOG -> LogScreen(options)
                }
            }
            // an error belongs to the screen it happened on: another tab clears it
            NavBar(tab, if (options.zRoute) K.z else K.gold) { if (it != tab) Engine.clearError(); tab = it }
        }
    }
}

@Composable
private fun NavBar(tab: Tab, accent: Color, onTab: (Tab) -> Unit) {
    Column {
        Box(Modifier.fillMaxWidth().height(1.dp).background(K.wineLine))
        Row(
            Modifier.fillMaxWidth().background(K.night).padding(horizontal = 8.dp, vertical = 6.dp),
            horizontalArrangement = Arrangement.SpaceAround,
        ) {
            Tab.entries.forEach { t ->
                val on = t == tab
                Column(
                    Modifier.clip(RoundedCornerShape(10.dp)).clickable { onTab(t) }
                        .heightIn(min = 40.dp).padding(horizontal = 10.dp, vertical = 4.dp),
                    horizontalAlignment = Alignment.CenterHorizontally,
                ) {
                    Text(t.title, style = T.small.copy(fontSize = 13.sp), color = if (on) accent else K.rose)
                    Spacer(Modifier.height(3.dp))
                    Box(Modifier.size(width = 14.dp, height = 2.dp).clip(CircleShape).background(if (on) accent else Color.Transparent))
                }
            }
        }
    }
}

/** Under the button: the state in one word, then where the connection goes (or is going): city, ping. */
@Composable
internal fun Status(s: ConnState, options: Options, lists: IpTest.State) {
    val title = when (s.phase) {
        Phase.RUNNING -> "وصل"
        Phase.CONNECTING -> "در حال اتصال"
        Phase.STOPPING -> "قطع…"
        Phase.ERROR -> "وصل نشد"
        Phase.IDLE -> "آماده"
    }
    Text(title, style = T.big.copy(fontSize = 24.sp), color = when (s.phase) { Phase.ERROR -> K.ember; Phase.RUNNING -> K.ok; else -> K.champagne })
    when (s.phase) {
        Phase.RUNNING -> {
            var now by remember { mutableLongStateOf(SystemClock.elapsedRealtime()) }
            LaunchedEffect(s.startedAt) { while (true) { now = SystemClock.elapsedRealtime(); delay(1000) } }
            Text(clock(((now - s.startedAt) / 1000).coerceAtLeast(0)), style = T.mono.copy(fontSize = 18.sp), color = K.ok)
            Spacer(Modifier.height(2.dp))
            Text(destination(s.egress?.colo, s.egress?.pingMs?.toInt()) + "  ·  " + s.actual.ifBlank { s.transport?.title.orEmpty() },
                style = T.small, color = K.rose, textAlign = TextAlign.Center, maxLines = 2, overflow = TextOverflow.Ellipsis)
        }
        Phase.CONNECTING -> Text(s.message, style = T.small, color = K.rose, textAlign = TextAlign.Center, maxLines = 2, overflow = TextOverflow.Ellipsis)
        Phase.ERROR -> Text(s.error.orEmpty(), style = T.strong.copy(fontSize = 13.sp, textDirection = TextDirection.Ltr), color = K.ember,
            textAlign = TextAlign.Center, maxLines = 1)
        else -> {
            val cat = Category.of(options)
            val ep = lists.chosen(cat)
            val top = lists.of(cat).firstOrNull { it.endpoint == ep }
            val custom = lists.customOf(cat).firstOrNull { it.endpoint == ep }
            val line = when {
                options.iran && !options.zRoute -> "Iran · M-H2 → AWG → Gool"
                custom != null -> custom.name.ifBlank { ltr(custom.endpoint) } + "  ·  " + ltr(custom.endpoint)
                lists.selected[cat] != null && top != null -> destination(top.colo, top.pingMs.takeIf { !top.unmeasured })
                lists.selected[cat] != null -> ltr(ep.orEmpty())
                else -> options.transport.short + (if (options.zRoute) " · Z-Core" else "") + "  ·  خودکار"
            }
            Text(line, style = T.small, color = K.rose, textAlign = TextAlign.Center, maxLines = 1, overflow = TextOverflow.Ellipsis)
        }
    }
}

/** «🇩🇪 فرانکفورت · 82 ms», or what part of it is known. */
internal fun destination(colo: String?, ping: Int?): String {
    val c = colo?.uppercase().orEmpty()
    val flag = flag(Colos.country(c))
    val city = Colos.NAMES[c] ?: c.ifBlank { null }
    return listOfNotNull(listOfNotNull(flag, city).joinToString(" ").ifBlank { null }, ping?.let { ltr("$it ms") }).joinToString("  ·  ")
}

/** The four stages as one line: lit when proven, the current one blinks, a failed one is red. */
@Composable
internal fun Pipeline(s: ConnState) {
    val blink by rememberInfiniteTransition(label = "blink")
        .animateFloat(0.3f, 1f, infiniteRepeatable(tween(650), RepeatMode.Reverse), label = "a")
    val accent = when { s.phase == Phase.RUNNING -> K.ok; s.z -> K.z; else -> K.gold }
    val stages = Stage.entries
    Column(Modifier.fillMaxWidth()) {
        Row(Modifier.fillMaxWidth().padding(horizontal = 34.dp), verticalAlignment = Alignment.CenterVertically) {
            stages.forEachIndexed { i, _ ->
                val proven = i < s.proven
                val current = s.phase == Phase.CONNECTING && i == s.proven
                val failed = s.phase == Phase.ERROR && i == s.proven
                Box(
                    Modifier.size(8.dp).alpha(if (current) blink else 1f).clip(CircleShape)
                        .background(when { proven -> accent; failed -> K.ember; current -> K.champagne; else -> K.wineLine })
                )
                if (i < stages.size - 1) {
                    Box(Modifier.weight(1f).height(1.5.dp).background(if (i + 1 <= s.proven) accent else K.wineLine))
                }
            }
        }
        Spacer(Modifier.height(5.dp))
        Row(Modifier.fillMaxWidth()) {
            stages.forEachIndexed { i, st ->
                Text(
                    st.title, style = T.small.copy(fontSize = 11.sp),
                    color = when {
                        i < s.proven -> accent
                        s.phase == Phase.ERROR && i == s.proven -> K.ember
                        s.phase == Phase.CONNECTING && i == s.proven -> K.champagne
                        else -> K.rose.copy(alpha = 0.7f)
                    },
                    textAlign = TextAlign.Center, modifier = Modifier.weight(1f), maxLines = 1,
                )
            }
        }
    }
}

/** Connected: ping and city, speed and total, and the two addresses (tap to copy). */
@Composable
internal fun InfoGrid(s: ConnState) {
    val t by Engine.traffic.collectAsState()
    val ctx = LocalContext.current
    val e = s.egress
    Column(Modifier.fillMaxWidth()) {
        Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            Tile(Modifier.weight(1f), "پینگ") {
                val ping = e?.pingMs?.toInt()
                Text(ping?.let { "$it ms" } ?: "—", style = T.title.copy(textDirection = TextDirection.Ltr), color = pingColor(ping))
                Text(destination(e?.colo, null).ifBlank { "—" }, style = T.small, color = K.champagne, maxLines = 1)
            }
            Tile(Modifier.weight(1f), "سرعت") {
                Text("↓ ${bytes(t.downRate)}/s", style = T.strong.copy(textDirection = TextDirection.Ltr, fontSize = 15.sp), color = K.champagne)
                Text("↑ ${bytes(t.upRate)}/s  ·  " + bytes(t.down + t.up), style = T.small.copy(textDirection = TextDirection.Ltr), color = K.rose)
            }
        }
        Spacer(Modifier.height(8.dp))
        Tile(Modifier.fillMaxWidth(), null) {
            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                Copyable(Modifier.weight(1f), "آی‌پی خروجی", e?.ip, ctx)
                Copyable(Modifier.weight(1f), "گره ورود", s.gateway.ifBlank { null }, ctx)
            }
        }
    }
}

@Composable
private fun Tile(modifier: Modifier, label: String?, content: @Composable () -> Unit) {
    Column(
        modifier.clip(RoundedCornerShape(14.dp)).background(K.wine).border(1.dp, K.wineLine, RoundedCornerShape(14.dp))
            .padding(horizontal = 12.dp, vertical = 10.dp),
    ) {
        if (label != null) {
            Text(label, style = T.small.copy(fontSize = 11.sp), color = K.rose)
            Spacer(Modifier.height(2.dp))
        }
        content()
    }
}

@Composable
private fun Copyable(modifier: Modifier, label: String, value: String?, ctx: Context) {
    Column(modifier.clip(RoundedCornerShape(10.dp)).clickable(enabled = value != null) { copy(ctx, value.orEmpty()) }.padding(vertical = 2.dp)) {
        Text(label, style = T.small.copy(fontSize = 11.sp), color = K.rose)
        Text(value ?: "—", style = T.strong.copy(textDirection = TextDirection.Ltr, fontSize = 13.sp), color = K.champagne,
            maxLines = 1, overflow = TextOverflow.Ellipsis)
    }
}

internal fun copy(ctx: Context, text: String) {
    val cm = ctx.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
    cm.setPrimaryClip(ClipData.newPlainText("kanki-warp", text))
    Toast.makeText(ctx, "کپی شد", Toast.LENGTH_SHORT).show()
}

internal fun pingColor(ms: Int?) = when {
    ms == null -> K.champagne
    ms < 100 -> K.ok
    ms <= 180 -> K.warn
    else -> K.ember
}

internal fun percent(done: Int, total: Int) = if (total <= 0) "۰٪" else fa((done * 100 / total).coerceIn(0, 100)) + "٪"

@Composable
internal fun Badge(text: String, color: Color) {
    Box(
        Modifier.clip(RoundedCornerShape(8.dp)).background(color.copy(alpha = 0.14f)).padding(horizontal = 6.dp, vertical = 1.dp)
    ) { Text(text, style = T.small.copy(textDirection = TextDirection.Content, fontSize = 11.sp), color = color, maxLines = 1) }
}

@Composable
internal fun SmallButton(text: String, color: Color, enabled: Boolean, onClick: () -> Unit) {
    Box(
        Modifier.clip(RoundedCornerShape(16.dp)).border(1.dp, if (enabled) color else K.wineLine, RoundedCornerShape(16.dp))
            .clickable(enabled = enabled, onClick = onClick).heightIn(min = 32.dp).padding(horizontal = 12.dp),
        contentAlignment = Alignment.Center,
    ) { Text(text, style = T.small, color = if (enabled) color else K.rose, maxLines = 1) }
}

/** «افت ۰٪ · لرزش ۳» for a measured row; a gateway known only from a real connection says so instead. */
internal fun lossLine(h: WgScan.Hit): String = when {
    h.unmeasured -> "بدون سنجش"
    h.lossMeasured -> "افت ${fa(h.lossPct)}٪ · لرزش ${fa(h.jitterMs)}"
    h.verified -> "اتصال واقعی"
    else -> "مخزن"
}

/** The round trip, coloured; a row added without measuring ([EndpointStore.UNMEASURED_RTT]) shows «—», never a number. */
@Composable
internal fun PingChip(ms: Int) {
    val known = ms < cafe.kankipro.warp.core.EndpointStore.UNMEASURED_RTT
    val c = if (known) pingColor(ms) else K.rose
    Box(Modifier.clip(RoundedCornerShape(8.dp)).background(c.copy(alpha = 0.16f)).padding(horizontal = 8.dp, vertical = 3.dp)) {
        Text(if (known) "$ms ms" else "—", style = T.strong.copy(fontSize = 12.sp, textDirection = TextDirection.Ltr), color = c, maxLines = 1)
    }
}

// ----------------------------------------------------------------- log

/**
 * The log, under one compact engineering strip: whether our core loaded (green), the version, the
 * mode and protocol, the gateway now, the reserve pool's size and the DNS in use; copy and clear.
 */
@Composable
private fun LogScreen(options: Options) {
    val lines by Engine.log.collectAsState()
    val s by Engine.state.collectAsState()
    val ctx = LocalContext.current
    val list = rememberLazyListState()
    LaunchedEffect(Unit) {
        while (true) { Engine.pumpLog(); delay(700) }
    }
    LaunchedEffect(lines.size) { if (lines.isNotEmpty()) list.scrollToItem(lines.size - 1) }
    val loaded = remember(lines.size) { lines.any { "kanki core loaded" in it } }
    val dns = remember(options.dnsId) { DnsStore(SharedPrefsKv.of(ctx)).byId(options.dnsId) }
    // the reserve of the list connect uses now (this protocol and route on this network), not all lists together
    val active = Category.of(options)
    val reserve = remember(lines.size, s.phase, active) {
        cafe.kankipro.warp.core.EndpointStore.of(ctx).reserve(active, cafe.kankipro.warp.core.NetKind.of(ctx)).size
    }
    Column(Modifier.fillMaxSize().padding(16.dp)) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Text("گزارش", style = T.title, color = K.champagne)
            Spacer(Modifier.weight(1f))
            SmallButton("فایل .txt", K.gold, lines.isNotEmpty()) {
                val at = java.time.LocalDateTime.now()
                val header = cafe.kankipro.warp.core.LogFile.Header(
                    version = cafe.kankipro.warp.BuildConfig.VERSION_NAME,
                    mode = if (options.zRoute) "Z-Core" else "personal",
                    protocol = (s.transport ?: options.transport).name,
                    gateway = s.gateway,
                    dns = "${dns.id} (${dns.servers.joinToString(", ")})",
                    network = cafe.kankipro.warp.core.NetKind.of(ctx).key,
                )
                saveLog(ctx, cafe.kankipro.warp.core.LogFile.fileName(at), cafe.kankipro.warp.core.LogFile.text(header, lines, at))
            }
            Spacer(Modifier.width(6.dp))
            SmallButton("کپی", K.gold, lines.isNotEmpty()) { copy(ctx, lines.joinToString("\n")) }
            Spacer(Modifier.width(6.dp))
            SmallButton("پاک", K.rose, lines.isNotEmpty()) { Engine.clearLog() }
        }
        Spacer(Modifier.height(10.dp))
        Column(
            Modifier.fillMaxWidth().clip(RoundedCornerShape(14.dp)).background(K.wine).border(1.dp, K.wineLine, RoundedCornerShape(14.dp))
                .padding(horizontal = 10.dp, vertical = 8.dp),
            verticalArrangement = Arrangement.spacedBy(6.dp),
        ) {
            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(6.dp), verticalAlignment = Alignment.CenterVertically) {
                Badge(if (loaded) "kanki core loaded" else "kanki core NOT loaded", if (loaded) K.ok else K.warn)
                Badge("v" + cafe.kankipro.warp.BuildConfig.VERSION_NAME, K.gold)
                if (options.zRoute) Badge("Z-Core", K.z)
                Spacer(Modifier.weight(1f))
            }
            EngLine("پروتکل", (s.transport ?: options.transport).short + if (options.zRoute) " · Z" else "")
            EngLine("دروازه", s.gateway.ifBlank { "—" }, ltr = true)
            EngLine("مخزن", "${fa(reserve)} · " + listName(active))
            EngLine("DNS", "${dns.name} · ${dns.servers.joinToString(" ")}", ltr = false)
        }
        Spacer(Modifier.height(10.dp))
        CompositionLocalProvider(LocalLayoutDirection provides LayoutDirection.Ltr) {
            LazyColumn(
                Modifier.fillMaxSize().clip(RoundedCornerShape(14.dp)).background(Color(0xFF00030A))
                    .border(1.dp, K.wineLine, RoundedCornerShape(14.dp)).padding(12.dp),
                state = list,
            ) {
                if (lines.isEmpty()) item {
                    Text("—", style = T.body, color = K.rose)
                }
                items(lines) { l ->
                    Text(highlight(l), fontFamily = FontFamily.Monospace, fontSize = 11.sp, lineHeight = 16.sp)
                }
            }
        }
    }
}

/** «ارسال فایل گزارش»: Downloads/KankiWarp/[name], then Android's share sheet. */
private fun saveLog(ctx: Context, name: String, body: String) {
    val r = runCatching { cafe.kankipro.warp.core.ConfExport.save(ctx, name, body.toByteArray(Charsets.UTF_8), cafe.kankipro.warp.core.LogFile.MIME) }
    r.onSuccess {
        Engine.note("log saved: ${it.shown}")
        Toast.makeText(ctx, "ذخیره شد: ${it.shown}", Toast.LENGTH_SHORT).show()
        runCatching { cafe.kankipro.warp.core.ConfExport.share(ctx, it, cafe.kankipro.warp.core.LogFile.MIME) }
    }.onFailure { Toast.makeText(ctx, "ذخیره نشد: ${it.message}", Toast.LENGTH_LONG).show() }
}

@Composable
private fun EngLine(label: String, value: String, ltr: Boolean = false) {
    Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
        Text(label, style = T.small.copy(fontSize = 11.sp), color = K.rose, modifier = Modifier.width(78.dp), maxLines = 1)
        Text(value, style = T.small.copy(fontSize = 11.sp, textDirection = if (ltr) TextDirection.Ltr else TextDirection.Rtl), color = K.champagne,
            maxLines = 1, overflow = TextOverflow.Ellipsis, modifier = Modifier.weight(1f))
    }
}

private val TIME = Regex("""^·?\s*\d\d:\d\d:\d\d""")
private val ADDR = Regex("""\[?[0-9a-fA-F]*[.:][0-9a-fA-F.:]+]?:\d{2,5}|\b\d{1,3}(?:\.\d{1,3}){3}\b""")
private val GOOD = Regex("""\[\+]|validated|verified|still works|ready|passed|✓""", RegexOption.IGNORE_CASE)
private val BAD = Regex("""\[-]|error|failed|refused|timed out|no usable|did not|not usable""", RegexOption.IGNORE_CASE)

/** Terminal colours: time grey, addresses accent, success green, errors red, the rest light. */
fun highlight(line: String): AnnotatedString = buildAnnotatedString {
    val base = when {
        BAD.containsMatchIn(line) -> K.ember
        GOOD.containsMatchIn(line) -> K.ok
        else -> K.champagne.copy(alpha = 0.85f)
    }
    val time = TIME.find(line)
    var from = 0
    if (time != null) {
        withStyle(SpanStyle(color = K.ash)) { append(time.value) }
        from = time.range.last + 1
    }
    var i = from
    for (m in ADDR.findAll(line, from)) {
        withStyle(SpanStyle(color = base)) { append(line.substring(i, m.range.first)) }
        withStyle(SpanStyle(color = K.gold)) { append(m.value) }
        i = m.range.last + 1
    }
    withStyle(SpanStyle(color = base)) { append(line.substring(i)) }
}

// ----------------------------------------------------------------- text

private val FA = "۰۱۲۳۴۵۶۷۸۹"
fun fa(n: Int): String = n.toString().map { if (it in '0'..'9') FA[it - '0'] else it }.joinToString("")

fun bytes(b: Long): String = when {
    b < 1024 -> "$b B"
    b < 1024 * 1024 -> "%.1f KB".format(b / 1024.0)
    b < 1024L * 1024 * 1024 -> "%.1f MB".format(b / 1048576.0)
    else -> "%.2f GB".format(b / 1073741824.0)
}

/** Keeps a Latin run (a size, an address) in one piece inside Persian text. */
fun ltr(s: String): String = "\u2066$s\u2069"

/** Keeps a Persian label with a Latin letter («مسیر Z») right-to-left wherever it sits (never «Z مسیر»). */
fun rtl(s: String): String = "\u2067$s\u2069"

fun clock(sec: Long): String = "%02d:%02d:%02d".format(sec / 3600, sec / 60 % 60, sec % 60)

/** Flag emoji from a two-letter country code. */
fun flag(cc: String): String? {
    if (cc.length != 2 || !cc.all { it.isLetter() }) return null
    val u = cc.uppercase()
    return String(Character.toChars(0x1F1E6 + (u[0] - 'A'))) + String(Character.toChars(0x1F1E6 + (u[1] - 'A')))
}
