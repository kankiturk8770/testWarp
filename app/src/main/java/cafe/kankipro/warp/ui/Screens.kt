package cafe.kankipro.warp.ui

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.os.SystemClock
import android.widget.Toast
import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.tween
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.IntrinsicSize
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.safeDrawingPadding
import androidx.compose.animation.core.LinearEasing
import androidx.compose.material3.Icon
import androidx.compose.ui.draw.rotate
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.Dp
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import kotlinx.coroutines.withContext
import kotlinx.coroutines.launch
import kotlinx.coroutines.Dispatchers
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.alpha
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalLayoutDirection
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.SpanStyle
import androidx.compose.ui.text.buildAnnotatedString
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextDirection
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.text.withStyle
import androidx.compose.ui.unit.LayoutDirection
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import cafe.kankipro.warp.core.Colos
import cafe.kankipro.warp.core.ConnState
import cafe.kankipro.warp.core.Category
import cafe.kankipro.warp.core.Engine
import cafe.kankipro.warp.core.IpTest
import cafe.kankipro.warp.core.Options
import cafe.kankipro.warp.core.Phase
import cafe.kankipro.warp.core.Stage
import cafe.kankipro.warp.core.WgScan
import cafe.kankipro.warp.core.ScanJob
import cafe.kankipro.warp.core.DnsStore
import cafe.kankipro.warp.core.SharedPrefsKv
import kotlinx.coroutines.delay

enum class Tab(val title: String) { HOME("اتصال"), IPTEST("تست آی‌پی"), SETTINGS("تنظیمات"), LOG("گزارش") }

private val Tab.icon get() = when (this) { Tab.HOME -> Ic.power; Tab.IPTEST -> Ic.radar; Tab.SETTINGS -> Ic.tune; Tab.LOG -> Ic.terminal }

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
    /** Grows each time something (a Zero Trust link) asks for the settings tab. */
    settingsAsked: Int = 0,
) {
    var tab by rememberSaveable { mutableStateOf(initialTab) }
    LaunchedEffect(settingsAsked) { if (settingsAsked > 0) tab = Tab.SETTINGS }
    val s by Engine.state.collectAsState()
    val accent = if (options.zRoute) K.z else K.gold
    CompositionLocalProvider(LocalLayoutDirection provides LayoutDirection.Rtl) {
        Box(Modifier.fillMaxSize().background(K.night)) {
            // the halo sits under the status bar too (edge to edge): emerald connected, purple on Z-Core, blue idle
            Ambient(when { s.phase == Phase.RUNNING -> K.ok; options.zRoute -> K.z; else -> K.gold }, Modifier.fillMaxWidth().height(360.dp))
            Column(Modifier.fillMaxSize().safeDrawingPadding()) {
                Box(Modifier.weight(1f).fillMaxWidth()) {
                    when (tab) {
                        Tab.HOME -> Home(options, onOptions, onToggle, onReserve, onConnectNow) { tab = Tab.IPTEST }
                        Tab.IPTEST -> IpTestScreen(options, onOptions, onScan, onReserve, onConnectNow)
                        Tab.SETTINGS -> SettingsScreen(options, onOptions, onForget)
                        Tab.LOG -> LogScreen(options)
                    }
                }
                // an error belongs to the screen it happened on: another tab clears it
                NavBar(tab, accent) { if (it != tab) Engine.clearError(); tab = it }
            }
        }
    }
}

/** Four tabs, an icon and a title each; the open one sits in a capsule of the accent. */
@Composable
private fun NavBar(tab: Tab, accent: Color, onTab: (Tab) -> Unit) {
    Row(
        Modifier.fillMaxWidth().padding(horizontal = 10.dp, vertical = 6.dp)
            .glass(RoundedCornerShape(18.dp), fill = K.wine.copy(alpha = 0.92f)).padding(horizontal = 4.dp, vertical = 4.dp),
        horizontalArrangement = Arrangement.SpaceAround,
    ) {
        Tab.entries.forEach { t ->
            val on = t == tab
            val bg by androidx.compose.animation.animateColorAsState(if (on) accent.copy(alpha = 0.14f) else Color.Transparent, label = "tab")
            Column(
                Modifier.weight(1f).height(58.dp).clip(RoundedCornerShape(14.dp)).background(bg).clickable { onTab(t) }
                    .semantics { contentDescription = t.title },
                horizontalAlignment = Alignment.CenterHorizontally,
                verticalArrangement = Arrangement.Center,
            ) {
                Icon(t.icon, null, tint = if (on) accent else K.rose, modifier = Modifier.size(20.dp))
                Spacer(Modifier.height(3.dp))
                Text(t.title, style = T.small.copy(fontSize = 11.sp, fontWeight = if (on) FontWeight.Bold else FontWeight.Medium),
                    color = if (on) accent else K.rose, maxLines = 1)
            }
        }
    }
}

/**
 * Under the button. Idle: «آماده» and a capsule with where connect goes («AWG · خودکار», «🇩🇪 فرانکفورت ·
 * 92 ms»). Connected: one row, a green «متصل», the timer and a short tag («AWG · Full», «M-H3 · Z-Core»);
 * the city and the ping are in the cards under it, not here again.
 */
@Composable
internal fun Status(s: ConnState, options: Options, lists: IpTest.State) {
    when (s.phase) {
        Phase.RUNNING -> {
            var now by remember { mutableLongStateOf(SystemClock.elapsedRealtime()) }
            LaunchedEffect(s.startedAt) { while (true) { now = SystemClock.elapsedRealtime(); delay(1000) } }
            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.Center) {
                Badge("متصل", K.ok, big = true)
                Spacer(Modifier.width(10.dp))
                Text(clock(((now - s.startedAt) / 1000).coerceAtLeast(0)), style = T.mono.copy(fontSize = 18.sp), color = K.champagne)
                Spacer(Modifier.width(10.dp))
                Capsule(shortTag(s), if (s.z) K.z else K.gold)
            }
        }
        Phase.CONNECTING, Phase.STOPPING -> {
            Text(if (s.phase == Phase.STOPPING) "در حال قطع" else "در حال اتصال", style = T.big.copy(fontSize = 22.sp), color = K.champagne)
            if (s.message.isNotBlank()) {
                Spacer(Modifier.height(2.dp))
                Text(s.message, style = T.small.copy(textDirection = TextDirection.Content), color = K.rose, textAlign = TextAlign.Center,
                    maxLines = 2, overflow = TextOverflow.Ellipsis)
            }
        }
        Phase.ERROR -> {
            Text("وصل نشد", style = T.big.copy(fontSize = 22.sp), color = K.ember)
            Text(s.error.orEmpty(), style = T.strong.copy(fontSize = 13.sp, textDirection = TextDirection.Ltr), color = K.ember,
                textAlign = TextAlign.Center, maxLines = 1)
        }
        Phase.IDLE -> {
            Text("آماده", style = T.big.copy(fontSize = 22.sp), color = K.champagne)
            Spacer(Modifier.height(6.dp))
            val cat = Category.of(options)
            val ep = lists.chosen(cat)
            val top = lists.of(cat).firstOrNull { it.endpoint == ep }
            val custom = lists.customOf(cat).firstOrNull { it.endpoint == ep }
            val line = when {
                options.iran && !options.zRoute -> ltr("Iran · M-H2 → AWG → Gool")
                custom != null -> custom.name.ifBlank { ltr(custom.endpoint) } + "  ·  " + ltr(custom.endpoint)
                lists.selected[cat] != null && top != null -> destination(top.colo, top.pingMs.takeIf { !top.unmeasured })
                lists.selected[cat] != null -> ltr(ep.orEmpty())
                else -> ltr(options.transport.short + if (options.zRoute) " · Z-Core" else "") + " · خودکار"
            }
            Capsule(line, if (options.zRoute) K.z else K.gold)
        }
    }
}

/** What carries the traffic, as a short technical tag: «AWG · Full», «WG», «M-H3 · Z-Core». */
internal fun shortTag(s: ConnState): String {
    val a = s.actual
    val base = when {
        "AWG · Full" in a -> "AWG · Full"
        "AWG · Lite" in a -> "AWG · Lite"
        "Gool" in a || s.transport == cafe.kankipro.warp.core.Transport.GOOL -> "Gool"
        "MASQUE در MASQUE" in a || s.transport == cafe.kankipro.warp.core.Transport.MIM -> "MiM"
        else -> s.transport?.short ?: "—"
    }
    return base + if (s.z) " · Z-Core" else ""
}

/** A glass capsule with one line in it (Persian and Latin each kept in one piece). */
@Composable
internal fun Capsule(text: String, color: Color) {
    Box(
        Modifier.glass(RoundedCornerShape(50), fill = color.copy(alpha = 0.10f)).padding(horizontal = 14.dp, vertical = 5.dp),
        contentAlignment = Alignment.Center,
    ) {
        Text(text, style = T.small.copy(fontSize = 12.sp, textDirection = TextDirection.Content), color = K.champagne,
            maxLines = 1, overflow = TextOverflow.Ellipsis, textAlign = TextAlign.Center)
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

/**
 * Connected: two cards of one height (the ping, which a tap measures again through the tunnel, with
 * the city; the traffic), then one slim card with the exit address and the gateway, each copied on tap.
 */
@Composable
internal fun InfoGrid(s: ConnState, port: Int = Options().port) {
    val t by Engine.traffic.collectAsState()
    val ctx = LocalContext.current
    val e = s.egress
    val scope = rememberCoroutineScope()
    var measuring by remember { mutableStateOf(false) }
    val spin by rememberInfiniteTransition(label = "spin").animateFloat(0f, 360f, infiniteRepeatable(tween(900, easing = LinearEasing)), label = "r")
    val ping = e?.pingMs?.toInt()
    val shown by androidx.compose.animation.core.animateFloatAsState(if (measuring) 0.35f else 1f, tween(300), label = "fade")
    Column(Modifier.fillMaxWidth()) {
        Row(Modifier.fillMaxWidth().height(IntrinsicSize.Min), horizontalArrangement = Arrangement.spacedBy(10.dp)) {
            GlassCard(Modifier.weight(1f).fillMaxHeight().clip(CardShape).clickable(enabled = !measuring) {
                measuring = true
                scope.launch { try { cafe.kankipro.warp.core.LivePing.tunnel(port) } finally { measuring = false } }
            }.semantics { contentDescription = "پینگ" }) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Text("پینگ", style = T.small.copy(fontSize = 11.sp), color = K.rose, modifier = Modifier.weight(1f))
                    Icon(Ic.refresh, "سنجش دوباره", tint = K.rose, modifier = Modifier.size(15.dp).rotate(if (measuring) spin else 0f))
                }
                Spacer(Modifier.height(2.dp))
                Row(verticalAlignment = Alignment.Bottom, modifier = Modifier.alpha(shown)) {
                    CompositionLocalProvider(LocalLayoutDirection provides LayoutDirection.Ltr) {
                        Row(verticalAlignment = Alignment.Bottom) {
                            Text(ping?.toString() ?: "—", style = T.mono.copy(fontSize = 26.sp), color = pingColor(ping))
                            if (ping != null) Text(" ms", style = T.small.copy(textDirection = TextDirection.Ltr), color = K.rose, modifier = Modifier.padding(bottom = 4.dp))
                        }
                    }
                }
                Text(destination(e?.colo, null).ifBlank { "—" }, style = T.small, color = K.champagne, maxLines = 1, overflow = TextOverflow.Ellipsis)
            }
            GlassCard(Modifier.weight(1f).fillMaxHeight()) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Text("ترافیک", style = T.small.copy(fontSize = 11.sp), color = K.rose, modifier = Modifier.weight(1f))
                    Text(bytes(t.down + t.up), style = T.small.copy(fontSize = 11.sp, textDirection = TextDirection.Ltr), color = K.rose)
                }
                Spacer(Modifier.height(4.dp))
                Rate("↓", t.downRate, K.ok)
                Rate("↑", t.upRate, K.gold)
            }
        }
        Spacer(Modifier.height(10.dp))
        GlassCard(Modifier.fillMaxWidth(), padding = PaddingValues(horizontal = 4.dp, vertical = 4.dp)) {
            Row(Modifier.fillMaxWidth().height(IntrinsicSize.Min), verticalAlignment = Alignment.CenterVertically) {
                Copyable(Modifier.weight(1f), "آی‌پی خروجی", e?.ip, ctx)
                Box(Modifier.width(1.dp).fillMaxHeight().padding(vertical = 8.dp).background(K.wineLine))
                Copyable(Modifier.weight(1f), "دروازه", s.gateway.ifBlank { null }, ctx)
            }
        }
    }
}

@Composable
private fun Rate(arrow: String, rate: Long, color: Color) {
    CompositionLocalProvider(LocalLayoutDirection provides LayoutDirection.Ltr) {
        Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
            Text(arrow, style = T.strong.copy(fontSize = 14.sp, textDirection = TextDirection.Ltr), color = color)
            Spacer(Modifier.width(6.dp))
            Text("${bytes(rate)}/s", style = T.mono.copy(fontSize = 14.sp), color = K.champagne, maxLines = 1)
        }
    }
}

@Composable
private fun Copyable(modifier: Modifier, label: String, value: String?, ctx: Context) {
    Row(
        modifier.clip(RowShape).clickable(enabled = value != null) { copy(ctx, value.orEmpty()) }.padding(horizontal = 10.dp, vertical = 6.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Column(Modifier.weight(1f)) {
            Text(label, style = T.small.copy(fontSize = 11.sp), color = K.rose)
            Text(value ?: "—", style = T.mono.copy(fontSize = 13.sp), color = K.champagne, maxLines = 1, overflow = TextOverflow.Ellipsis,
                modifier = Modifier.fillMaxWidth())
        }
        if (value != null) { Spacer(Modifier.width(8.dp)); Icon(Ic.copy, "کپی", tint = K.rose, modifier = Modifier.size(15.dp)) }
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

@Composable
internal fun Badge(text: String, color: Color, big: Boolean = false) {
    Box(
        Modifier.clip(RoundedCornerShape(50)).background(color.copy(alpha = 0.14f)).border(1.dp, color.copy(alpha = 0.35f), RoundedCornerShape(50))
            .padding(horizontal = if (big) 12.dp else 7.dp, vertical = if (big) 3.dp else 1.dp)
    ) { Text(text, style = T.small.copy(textDirection = TextDirection.Content, fontSize = if (big) 13.sp else 11.sp, fontWeight = FontWeight.Bold), color = color, maxLines = 1) }
}

/** A glass key: the colour shows on its edge and text while it can be pressed. */
@Composable
internal fun SmallButton(text: String, color: Color, enabled: Boolean, height: Dp = 34.dp, modifier: Modifier = Modifier, onClick: () -> Unit) {
    Box(
        modifier.glass(RowShape, fill = if (enabled) color.copy(alpha = 0.10f) else K.wine,
            edge = if (enabled) Brush.verticalGradient(listOf(color.copy(alpha = 0.55f), color.copy(alpha = 0.20f))) else K.edge)
            .clickable(enabled = enabled, onClick = onClick).heightIn(min = height).padding(horizontal = 12.dp),
        contentAlignment = Alignment.Center,
    ) { Text(text, style = T.small.copy(textDirection = TextDirection.Content), color = if (enabled) color else K.rose, maxLines = 1) }
}

/** «Loss 0% · 8ms» for a measured row; a gateway known only from a real connection says so instead. */
internal fun lossLine(h: WgScan.Hit): String = when {
    h.unmeasured -> "بدون سنجش"
    h.lossMeasured -> ltr("Loss ${h.lossPct}% · ${h.jitterMs}ms")
    h.verified -> "اتصال واقعی"
    else -> "زنده"
}

/** The round trip, coloured, at least 64dp wide and centred; a row not measured shows «—», never a number. */
@Composable
internal fun PingChip(ms: Int) {
    val known = ms < cafe.kankipro.warp.core.EndpointStore.UNMEASURED_RTT
    val c = if (known) pingColor(ms) else K.rose
    Box(
        Modifier.widthIn(min = 64.dp).clip(RowShape).background(c.copy(alpha = 0.14f)).border(1.dp, c.copy(alpha = 0.30f), RowShape)
            .padding(horizontal = 8.dp, vertical = 4.dp),
        contentAlignment = Alignment.Center,
    ) {
        Text(if (known) "$ms ms" else "—", style = T.mono.copy(fontSize = 12.sp), color = c, maxLines = 1, textAlign = TextAlign.Center)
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
    // asked of the bridge itself: the line that said so may have scrolled out of the last 500
    val loaded = remember { cafe.kankipro.warp.core.Kanki.available() }
    val dns = remember(options.dnsId) { DnsStore(SharedPrefsKv.of(ctx)).byId(options.dnsId) }
    // the reserve of the list connect uses now (this protocol and route on this network), not all lists together
    val active = Category.of(options)
    val lists by cafe.kankipro.warp.core.IpTest.state.collectAsState()
    val reserve = lists.reserveOf(active).size
    val scope = rememberCoroutineScope()
    Column(Modifier.fillMaxSize().padding(16.dp)) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Text("گزارش", style = T.title, color = K.champagne)
            Spacer(Modifier.weight(1f))
            SmallButton("فایل " + ltr(".txt"), K.gold, lines.isNotEmpty(), height = 36.dp) {
                val at = java.time.LocalDateTime.now()
                val header = cafe.kankipro.warp.core.LogFile.Header(
                    version = cafe.kankipro.warp.BuildConfig.VERSION_NAME,
                    mode = if (options.zRoute) "Z-Core" else "personal",
                    protocol = (s.transport ?: options.transport).name,
                    gateway = s.gateway,
                    dns = "${dns.id} (${dns.servers.joinToString(", ")})",
                    network = cafe.kankipro.warp.core.NetKind.of(ctx).key,
                )
                val text = cafe.kankipro.warp.core.LogFile.text(header, lines, at)
                scope.launch { saveLog(ctx, cafe.kankipro.warp.core.LogFile.fileName(at), text) }
            }
            Spacer(Modifier.width(6.dp))
            SmallButton("کپی", K.gold, lines.isNotEmpty(), height = 36.dp) { copy(ctx, lines.joinToString("\n")) }
            Spacer(Modifier.width(6.dp))
            SmallButton("پاک", K.ember, lines.isNotEmpty(), height = 36.dp) { Engine.clearLog() }
        }
        Spacer(Modifier.height(10.dp))
        Column(
            Modifier.fillMaxWidth().glass().padding(horizontal = 12.dp, vertical = 10.dp),
            verticalArrangement = Arrangement.spacedBy(6.dp),
        ) {
            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(6.dp), verticalAlignment = Alignment.CenterVertically) {
                Badge(if (loaded) "kanki core loaded" else "kanki core NOT loaded", if (loaded) K.ok else K.warn)
                Badge("v" + cafe.kankipro.warp.BuildConfig.VERSION_NAME, K.gold)
                if (options.zRoute) Badge("Z-Core", K.z)
                Spacer(Modifier.weight(1f))
            }
            EngLine("پروتکل", (s.transport ?: options.transport).short + if (options.zRoute) " · Z-Core" else "", ltr = true)
            EngLine("دروازه", s.gateway.ifBlank { "—" }, ltr = true)
            EngLine("مخزن", ltr("$reserve") + " · " + listName(active))
            EngLine("DNS", dns.name + " · " + ltr(dns.servers.joinToString(" ")), ltr = false)
        }
        Spacer(Modifier.height(10.dp))
        CompositionLocalProvider(LocalLayoutDirection provides LayoutDirection.Ltr) {
            LazyColumn(
                Modifier.fillMaxSize().glass(fill = Color(0xFF04070D)).padding(12.dp),
                state = list,
            ) {
                if (lines.isEmpty()) item {
                    Text("—", style = T.body, color = K.rose)
                }
                items(lines) { l ->
                    // a Persian line reads right to left, an English one left to right: each by its own first letter
                    Text(highlight(l), style = TextStyle(fontFamily = FontFamily.Monospace, fontSize = 11.sp, lineHeight = 16.sp,
                        textDirection = TextDirection.Content), modifier = Modifier.fillMaxWidth())
                }
            }
        }
    }
}

/** «ارسال فایل گزارش»: Downloads/KankiWarp/[name], then Android's share sheet. */
private suspend fun saveLog(ctx: Context, name: String, body: String) {
    val r = withContext(Dispatchers.IO) {
        runCatching { cafe.kankipro.warp.core.ConfExport.save(ctx, name, body.toByteArray(Charsets.UTF_8), cafe.kankipro.warp.core.LogFile.MIME) }
    }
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
        // an address or version left to right; a Persian value by its own first letter, never reversed
        Text(value, style = T.small.copy(fontSize = 11.sp, textDirection = if (ltr) TextDirection.Ltr else TextDirection.Content), color = K.champagne,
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

/** A number as the UI shows it: English digits everywhere (0.20.0), in Vazirmatn. */
fun fa(n: Int): String = n.toString()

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
