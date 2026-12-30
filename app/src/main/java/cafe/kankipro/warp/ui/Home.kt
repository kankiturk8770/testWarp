package cafe.kankipro.warp.ui

import androidx.compose.animation.AnimatedContent
import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.SizeTransform
import androidx.compose.animation.expandHorizontally
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.scaleIn
import androidx.compose.animation.scaleOut
import androidx.compose.animation.shrinkHorizontally
import androidx.compose.animation.togetherWith
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.Icon
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.produceState
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.drawBehind
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalLayoutDirection
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextDirection
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.LayoutDirection
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import cafe.kankipro.warp.core.Category
import cafe.kankipro.warp.core.Colos
import cafe.kankipro.warp.core.ConnState
import cafe.kankipro.warp.core.EndpointStore
import cafe.kankipro.warp.core.Engine
import cafe.kankipro.warp.core.ErrScope
import cafe.kankipro.warp.core.ExitConfigs
import cafe.kankipro.warp.core.IpTest
import cafe.kankipro.warp.core.LivePing
import cafe.kankipro.warp.core.Options
import cafe.kankipro.warp.core.Phase
import cafe.kankipro.warp.core.Transport
import cafe.kankipro.warp.core.ZeroTrust
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

/**
 * The connect screen (0.23.0): the name and the ⋮ menu (Gool, Masque-in-Masque), the orb and its status
 * in a block of one height, the protocols on one track, the live numbers, then one card with «کشور
 * دلخواه» and the best countries. Nothing under the orb ever moves between the states.
 */
@Composable
internal fun Home(
    options: Options, onOptions: (Options) -> Unit, onToggle: () -> Unit, onReserve: () -> Unit, onConnectNow: () -> Unit,
    onIpTest: () -> Unit,
) {
    val raw by Engine.state.collectAsState()
    val ctx = LocalContext.current
    val lists by IpTest.state.collectAsState()
    LaunchedEffect(Unit) { IpTest.load(ctx) }
    // the error shows only on the protocol and route it happened on
    val s = if (raw.phase == Phase.ERROR && raw.errorFor(ErrScope.of(options)) == null) ConnState() else raw
    val free = s.phase == Phase.IDLE || s.phase == Phase.ERROR
    var sheet by rememberSaveable { mutableStateOf(false) }
    val exits by ExitConfigs.state.collectAsState()
    LaunchedEffect(Unit) { ExitConfigs.load(ctx) }
    var exitSheet by rememberSaveable { mutableStateOf(false) }
    var causeSheet by rememberSaveable { mutableStateOf(false) }
    // another protocol, or a new connect: what the sheet told is over
    LaunchedEffect(s.phase == Phase.ERROR) { if (s.phase != Phase.ERROR) causeSheet = false }
    val cat = Category.of(options)
    BoxWithConstraints(Modifier.fillMaxSize()) {
        val room = maxHeight
        Column(
            // on a tall screen what is left goes around the orb; on a short one the screen scrolls
            Modifier.fillMaxSize().verticalScroll(rememberScrollState()).heightIn(min = room).padding(horizontal = 16.dp),
            horizontalAlignment = Alignment.CenterHorizontally,
        ) {
            TopBar(options, free, onOptions)
            Spacer(Modifier.weight(1f))
            Portal(s.copy(z = if (free) options.zRoute else s.z), if (room < 700.dp) 132.dp else 140.dp, onToggle)
            Status(s, options, lists) { causeSheet = true }
            Spacer(Modifier.height(10.dp))
            Spacer(Modifier.weight(1f))
            ProtoBar(options, free, onOptions)
            Spacer(Modifier.height(10.dp))
            StatsBar(s)
            Spacer(Modifier.height(10.dp))
            Column(Modifier.fillMaxWidth().panel().padding(vertical = 12.dp)) {
                ExitRow(options, exits, s.phase != Phase.STOPPING, pickExit(options, onOptions, free, onConnectNow)) { exitSheet = true }
                Hairline(Modifier.padding(horizontal = 14.dp, vertical = 12.dp))
                // a country can be picked while connected too (it switches at once), only not while stopping
                Countries(cat, lists, options.zRoute, s.phase != Phase.STOPPING, onPick = { ep ->
                    IpTest.pick(ctx, cat, ep)
                    if (!free) onConnectNow()
                }) { sheet = true }
            }
            Spacer(Modifier.height(12.dp))
        }
    }
    if (exitSheet) ExitSheet(options, onOptions, onConnectNow) { exitSheet = false }
    if (causeSheet && s.phase == Phase.ERROR) CauseSheet(s) { causeSheet = false }
    if (sheet) {
        ServerSheet(
            cat = cat, lists = lists, z = options.zRoute, enabled = true, connected = s.phase == Phase.RUNNING,
            onClose = { sheet = false },
            onPick = { ep -> IpTest.pick(ctx, cat, ep); sheet = false; if (ep != null) onConnectNow() },
            onAdd = { c -> IpTest.addCustom(ctx, cat, c); sheet = false; onConnectNow() },
            onRemove = { ep -> IpTest.removeCustom(ctx, cat, ep) },
            onReserve = { sheet = false; onReserve() },
            onIpTest = { sheet = false; onIpTest() },
        )
    }
}

/** Another country while connected: over to it at once, as with the countries under it. */
internal fun pickExit(options: Options, onOptions: (Options) -> Unit, free: Boolean, onConnectNow: () -> Unit): (String) -> Unit = { id ->
    if (id != options.exitId) {
        onOptions(options.copy(exitId = id))
        if (!free) onConnectNow()
    }
}

/** What each two-layer tunnel is, under its name in the ⋮ menu. */
private val Transport.subtitle get() = when (this) { Transport.GOOL -> "WG داخل MASQUE"; Transport.MIM -> "MASQUE دولایه"; else -> "" }

/**
 * The name on the right; on the left ⋮ with the two-layer tunnels (Gool, Masque-in-Masque) and beside it
 * the mode that is on (Gool, MiM, Z-Core, Iran), which grows and fades in its place. Picking a two-layer
 * tunnel leaves Z-Core (they have no Zero Trust route).
 */
@Composable
private fun TopBar(options: Options, enabled: Boolean, onOptions: (Options) -> Unit) {
    var menu by remember { mutableStateOf(false) }
    val mode = when { options.transport in Options.ADVANCED -> options.transport.short; options.zRoute -> "Z-Core"; else -> null }
    Row(Modifier.fillMaxWidth().height(56.dp), verticalAlignment = Alignment.CenterVertically) {
        CompositionLocalProvider(LocalLayoutDirection provides LayoutDirection.Ltr) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                val glow = if (options.zRoute) K.z else K.cyan
                Box(
                    Modifier.size(32.dp).drawBehind { drawCircle(Brush.radialGradient(listOf(glow.copy(alpha = 0.45f), Color.Transparent), radius = size.minDimension), size.minDimension) }
                        .clip(RoundedCornerShape(10.dp)).background(if (options.zRoute) Brush.linearGradient(listOf(K.z, K.zText)) else K.action),
                    contentAlignment = Alignment.Center,
                ) { Icon(Ic.shield, null, tint = K.canvas, modifier = Modifier.size(18.dp)) }
                Spacer(Modifier.width(9.dp))
                Text("Kanki", style = T.title.copy(fontSize = 19.sp, textDirection = TextDirection.Ltr), color = K.text)
                Text("Warp", style = T.title.copy(fontSize = 19.sp, textDirection = TextDirection.Ltr), color = if (options.zRoute) K.zText else K.link)
            }
        }
        Spacer(Modifier.weight(1f))
        AnimatedVisibility(options.iran, enter = fadeIn() + scaleIn(initialScale = 0.8f) + expandHorizontally(), exit = fadeOut() + scaleOut(targetScale = 0.8f) + shrinkHorizontally()) {
            Row { Badge("Iran", K.okText, big = true); Spacer(Modifier.width(6.dp)) }
        }
        AnimatedContent(mode, label = "mode", contentAlignment = Alignment.Center, transitionSpec = {
            (fadeIn(Motion.fade()) + scaleIn(Motion.fade(), 0.8f)) togetherWith (fadeOut(Motion.fade(140)) + scaleOut(Motion.fade(140), 0.8f)) using SizeTransform(clip = false) { _, _ -> Motion.slide() }
        }) { m -> if (m != null) Badge(m, if (m == "Z-Core") K.zText else K.link, big = true) else Spacer(Modifier.height(28.dp)) }
        Spacer(Modifier.width(8.dp))
        Box {
            IconKey(Ic.more, "منو", color = K.text, enabled = enabled) { menu = true }
            DropdownMenu(menu, { menu = false }, containerColor = K.elevated, shape = InnerShape) {
                Options.ADVANCED.forEach { t ->
                    val on = options.transport == t
                    DropdownMenuItem(
                        text = {
                            Column {
                                Text(t.title, style = T.strong.copy(fontSize = 14.sp, textDirection = TextDirection.Ltr), color = if (on) K.link else K.text)
                                Text(rtl(t.subtitle), style = T.tiny, color = K.dim)
                            }
                        },
                        trailingIcon = { if (on) Icon(Ic.check, null, tint = K.link, modifier = Modifier.size(16.dp)) },
                        onClick = { menu = false; onOptions(options.copy(transport = t, z = false)) },
                    )
                }
            }
        }
    }
}

/**
 * The five protocol keys on one track, a pill sliding under the chosen one: AWG, WG, M-H3, M-H2, and
 * Z-Core, which is its own switch (violet while on) over any of the four; a tap on it opens «فعال‌سازی
 * Z-Core» until a team is active. While a connection holds them, they stay readable and the chosen one
 * carries a small lock.
 */
@Composable
internal fun ProtoBar(options: Options, enabled: Boolean, onOptions: (Options) -> Unit) {
    val ctx = LocalContext.current
    val zt by ZeroTrust.state.collectAsState()
    // the team's files are on disk: read off the main thread
    val team by produceState<String?>(null, zt.step) { value = withContext(Dispatchers.IO) { ZeroTrust.team(ctx) } }
    val zOn = options.z && team != null
    var asking by rememberSaveable { mutableStateOf(false) }
    val view = androidx.compose.ui.platform.LocalView.current
    val accent = if (zOn) K.zText else K.link
    val at = Options.MAIN.indexOf(options.transport).takeIf { it >= 0 }
    SegmentTrack(Options.MAIN.size + 1, at, height = 46.dp, weights = listOf(1f, 1f, 1f, 1f, 1.18f), color = if (zOn) K.z else K.accent) { i, cell ->
        val t = Options.MAIN.getOrNull(i)
        if (t != null) {
            val on = options.transport == t
            SegmentCell(cell, t.short, on, if (on) accent else K.text, enabled && !(zOn && t !in Options.Z_TRANSPORTS), latin = true, sign = Ic.lock.takeIf { on && !enabled }) {
                view.tick(); onOptions(options.copy(transport = t))
            }
        } else SegmentCell(cell, "Z-Core", zOn, K.zText, enabled, latin = true, fill = if (zOn) K.z.copy(alpha = 0.30f) else Color.Transparent, sign = Ic.lock.takeIf { zOn && !enabled }) {
            view.tick()
            when {
                team == null -> asking = true
                zOn -> onOptions(options.copy(z = false))
                else -> onOptions(options.copy(z = true, transport = if (options.transport in Options.Z_TRANSPORTS) options.transport else Transport.AMNEZIA))
            }
        }
    }
    if (asking) ZDialog(onClose = { asking = false }) {
        asking = false
        onOptions(options.copy(z = true, transport = if (options.transport in Options.Z_TRANSPORTS) options.transport else Transport.AMNEZIA))
    }
}

/**
 * The live numbers, the same height in every state: the ping (kept up to date by the core's own check
 * through the tunnel), the download and the upload with the last half minute of each as a faint line.
 * Not connected: «— ms» and «— KB/s».
 */
@Composable
internal fun StatsBar(s: ConnState) {
    val t by Engine.traffic.collectAsState()
    val on = s.phase == Phase.RUNNING
    val ping = s.egress?.pingMs?.toInt()?.takeIf { on && it > 0 }
    var past by remember { mutableStateOf(emptyList<Pair<Long, Long>>()) }
    LaunchedEffect(t, on) { past = if (on) (past + (t.downRate to t.upRate)).takeLast(PAST) else emptyList() }
    Row(
        Modifier.fillMaxWidth().heightIn(min = 64.dp).height(androidx.compose.foundation.layout.IntrinsicSize.Min).panel(fill = K.surface).semantics { contentDescription = "آمار" },
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Stat(Modifier.weight(1f), "پینگ", { Dot(if (ping != null) pingColor(ping) else K.muted) }, if (ping != null) "$ping ms" else "— ms", if (ping != null) pingColor(ping) else K.dim)
        Upright()
        Stat(Modifier.weight(1f), "دانلود", { Arrow("↓", K.okText) }, if (on) "${bytes(t.downRate)}/s" else "— KB/s", if (on) K.text else K.dim, past.map { it.first }, K.ok)
        Upright()
        Stat(Modifier.weight(1f), "آپلود", { Arrow("↑", K.link) }, if (on) "${bytes(t.upRate)}/s" else "— KB/s", if (on) K.text else K.dim, past.map { it.second }, K.accent)
    }
}

private const val PAST = 30

@Composable
private fun Upright() = Box(Modifier.width(1.dp).fillMaxHeight().padding(vertical = 14.dp).background(K.line))

@Composable
private fun Arrow(arrow: String, color: Color) = Text(arrow, style = T.num.copy(fontSize = 14.sp), color = color)

/** One column of [StatsBar]: its caption, then the sign and the value on one left-to-right line, over its [line]. */
@Composable
private fun Stat(modifier: Modifier, caption: String, sign: @Composable () -> Unit, value: String, color: Color, line: List<Long> = emptyList(), tint: Color = K.ok) {
    Box(modifier.fillMaxHeight(), contentAlignment = Alignment.Center) {
        if (line.size > 1) Canvas(Modifier.matchParentSize().padding(horizontal = 8.dp, vertical = 5.dp)) {
            val top = (line.max()).coerceAtLeast(16 * 1024L).toFloat()
            val step = size.width / (PAST - 1)
            val path = Path()
            line.forEachIndexed { i, v ->
                val x = size.width - (line.size - 1 - i) * step
                val y = size.height - size.height * 0.55f * (v / top)
                if (i == 0) path.moveTo(x, y) else path.lineTo(x, y)
            }
            drawPath(path, tint.copy(alpha = 0.32f), style = Stroke(1.5.dp.toPx()))
        }
        Column(horizontalAlignment = Alignment.CenterHorizontally) {
            Text(caption, style = T.tiny, color = K.dim, maxLines = 1)
            CompositionLocalProvider(LocalLayoutDirection provides LayoutDirection.Ltr) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    sign()
                    Spacer(Modifier.width(5.dp))
                    Text(value, style = T.num, color = color, maxLines = 1, softWrap = false)
                }
            }
        }
    }
}

/**
 * The 2–4 best countries of the active list (flag, name, ping): a tap makes that country's best server
 * the one connect goes to; under them «انتخاب کشور / سرورها» with how many there are.
 */
@Composable
private fun Countries(cat: Category, lists: IpTest.State, z: Boolean, enabled: Boolean, onPick: (String) -> Unit, onOpen: () -> Unit) {
    val top = remember(lists.lists, cat) { IpTest.topCountries(lists.of(cat)) }
    val chosen = lists.selected[cat]
    Column(Modifier.fillMaxWidth().padding(horizontal = 14.dp)) {
        // the same height with no server yet, so the list that comes while connecting moves nothing
        if (top.isEmpty()) {
            Box(Modifier.fillMaxWidth().height(54.dp).clip(InnerShape).background(K.row), contentAlignment = Alignment.Center) {
                Text("هنوز کشوری در لیست نیست", style = T.small, color = K.dim)
            }
        } else Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            top.forEach { c ->
                val on = chosen == c.endpoint
                Column(
                    Modifier.weight(1f).height(54.dp).tap(enabled) { onPick(c.endpoint) }.background(if (on) K.ok.copy(alpha = 0.16f) else K.pill).padding(horizontal = 4.dp),
                    horizontalAlignment = Alignment.CenterHorizontally, verticalArrangement = Arrangement.Center,
                ) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Text(flag(c.cc) ?: c.cc, style = T.strong.copy(fontSize = 14.sp))
                        Spacer(Modifier.width(4.dp))
                        Text(Colos.countryName(c.cc), style = T.tiny.copy(fontWeight = if (on) FontWeight.Bold else FontWeight.Medium), color = if (on) K.okText else K.text, maxLines = 1, overflow = TextOverflow.Ellipsis)
                    }
                    Text(if (c.pingMs < EndpointStore.UNMEASURED_RTT) "${c.pingMs} ms" else "—", style = T.num.copy(fontSize = 12.sp),
                        color = pingColor(c.pingMs.takeIf { it < EndpointStore.UNMEASURED_RTT }), maxLines = 1)
                }
            }
        }
        Spacer(Modifier.height(8.dp))
        val color = if (z) K.zText else K.link
        Row(
            Modifier.fillMaxWidth().heightIn(min = 46.dp).tap(onClick = onOpen).background(K.pill).padding(horizontal = 14.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Icon(Ic.globe, null, tint = color, modifier = Modifier.size(18.dp))
            Spacer(Modifier.width(9.dp))
            Text("انتخاب کشور / سرورها", style = T.strong.copy(fontSize = 14.sp), color = K.text, modifier = Modifier.weight(1f), maxLines = 1)
            Badge("${lists.of(cat).size + lists.customOf(cat).size}", color)
            Spacer(Modifier.width(6.dp))
            Icon(Ic.next, null, tint = K.dim, modifier = Modifier.size(20.dp))
        }
    }
}

/**
 * «تست پینگ»: while [ping] runs for [cat] the key fills as it goes and shows «12/50», and a tap stops it.
 */
@Composable
internal fun PingButton(ping: LivePing.State, cat: Category, accent: Color, enabled: Boolean = true, modifier: Modifier = Modifier, onClick: () -> Unit) {
    val mine = ping.running && ping.category == cat
    val other = ping.running && !mine
    val label = Modifier.semantics { contentDescription = if (mine) "توقف تست پینگ" else "تست پینگ" }
    if (!mine) PrimaryButton("تست پینگ", Ic.pulse, modifier.then(label), enabled = enabled && !other, height = 46.dp, onClick = onClick)
    else {
        val part = androidx.compose.animation.core.animateFloatAsState(if (ping.total == 0) 0f else ping.done.toFloat() / ping.total, Motion.fade(250), label = "ping")
        Row(
            modifier.then(label).heightIn(min = 46.dp).tap(onClick = onClick).background(K.pill).drawBehind {
                val w = size.width * part.value
                drawRect(accent.copy(alpha = 0.30f), topLeft = androidx.compose.ui.geometry.Offset(size.width - w, 0f), size = androidx.compose.ui.geometry.Size(w, size.height))
            }.padding(PaddingValues(horizontal = 14.dp)),
            verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.Center,
        ) {
            Icon(Ic.stop, null, tint = K.text, modifier = Modifier.size(14.dp))
            Spacer(Modifier.width(8.dp))
            Text("${ping.done}/${ping.total}", style = T.num, color = K.text, textAlign = TextAlign.Center)
        }
    }
}
