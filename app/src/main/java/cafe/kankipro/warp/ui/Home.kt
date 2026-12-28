package cafe.kankipro.warp.ui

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
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.animation.core.animateDpAsState
import androidx.compose.animation.core.tween
import androidx.compose.ui.draw.drawBehind
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import cafe.kankipro.warp.core.EndpointStore
import cafe.kankipro.warp.core.LivePing
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.Icon
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import kotlinx.coroutines.withContext
import kotlinx.coroutines.Dispatchers
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.produceState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.alpha
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalLayoutDirection
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextDirection
import androidx.compose.ui.unit.LayoutDirection
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import cafe.kankipro.warp.core.Category
import cafe.kankipro.warp.core.Colos
import cafe.kankipro.warp.core.ConnState
import cafe.kankipro.warp.core.Engine
import cafe.kankipro.warp.core.ErrScope
import cafe.kankipro.warp.core.ExitConfigs
import cafe.kankipro.warp.core.IpTest
import cafe.kankipro.warp.core.Options
import cafe.kankipro.warp.core.Phase
import cafe.kankipro.warp.core.Transport
import cafe.kankipro.warp.core.ZeroTrust

/**
 * The connect screen (0.20.0, «Kanki Glass»): the logo and a glass ⋮ menu (Gool, Masque-in-Masque) on
 * top, the crystal connect button, the state in one line, the five protocol keys on one rail, then the
 * slim stats bar (ping, download, upload) and the best countries of the active list with «انتخاب کشور / سرورها»
 * («تست پینگ» lives in the server sheet).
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
    var sheet by remember { mutableStateOf(false) }
    val exits by ExitConfigs.state.collectAsState()
    LaunchedEffect(Unit) { ExitConfigs.load(ctx) }
    var exitSheet by rememberSaveable { mutableStateOf(false) }
    // another country while connected: over to it at once, as with the countries under it
    val pickExit: (String) -> Unit = { id ->
        if (id != options.exitId || (id.isNotBlank() && !options.exitOn)) {
            onOptions(options.withExit(id))
            if (!free) onConnectNow()
        }
    }
    val cat = Category.of(options)
    Box(Modifier.fillMaxSize()) {
        Column(
            Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(horizontal = 16.dp),
            horizontalAlignment = Alignment.CenterHorizontally,
        ) {
            TopBar(options, free, onOptions)
            // the crystal key is one size in every state (0.20.1), so nothing under it jumps
            Spacer(Modifier.height(18.dp))
            Portal(s.copy(z = if (free) options.zRoute else s.z), PORTAL, onToggle)
            Spacer(Modifier.height(10.dp))
            // one height for «آماده» + its line and «متصل · time · tag»: the keys and stats under it stay put
            Box(Modifier.fillMaxWidth().heightIn(min = 72.dp), contentAlignment = Alignment.Center) {
                Column(horizontalAlignment = Alignment.CenterHorizontally) { Status(s, options, lists) }
            }
            if (s.phase == Phase.CONNECTING || s.phase == Phase.ERROR) {
                Spacer(Modifier.height(12.dp))
                Pipeline(s)
            }
            Spacer(Modifier.height(16.dp))
            ProtoBar(options, free, onOptions)
            Spacer(Modifier.height(10.dp))
            StatsBar(s)
            Spacer(Modifier.height(18.dp))
            ExitRow(options, exits, s.phase != Phase.STOPPING, pickExit) { exitSheet = true }
            Spacer(Modifier.height(18.dp))
            // a country can be picked while connected too (it switches at once), only not while stopping
            Countries(cat, lists, options.zRoute, s.phase != Phase.STOPPING, onPick = { ep ->
                IpTest.pick(ctx, cat, ep)
                if (!free) onConnectNow()
            }) { sheet = true }
            Spacer(Modifier.height(20.dp))
        }
        if (exitSheet) {
            ExitSheet(options, { o ->
                onOptions(o)
                // while connected a change that this connection uses takes effect at once
                if (!free && (o.exitOn && o.exitMode != options.exitMode || o.transport == Transport.GOOL && o.nat64 != options.nat64)) onConnectNow()
            }, pickExit, s.phase != Phase.STOPPING) { exitSheet = false }
        }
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
}

/** The crystal connect key's size, the same idle and connected. */
internal val PORTAL = 188.dp

/** What each two-layer tunnel is, under its name in the ⋮ menu. */
private val Transport.subtitle get() = when (this) { Transport.GOOL -> "WG داخل MASQUE"; Transport.MIM -> "MASQUE دولایه"; else -> "" }

/**
 * The logo on the right; on the left a glass round ⋮ with the two-layer tunnels (Gool, Masque-in-Masque),
 * a dot on it only while one of them or Iran mode is on. Picking one leaves Z-Core (they have no Zero Trust route).
 */
@Composable
private fun TopBar(options: Options, enabled: Boolean, onOptions: (Options) -> Unit) {
    var menu by remember { mutableStateOf(false) }
    val accent = if (options.zRoute) K.z else K.gold
    val marked = options.transport in Options.ADVANCED || options.iran
    Row(Modifier.fillMaxWidth().padding(top = 10.dp), verticalAlignment = Alignment.CenterVertically) {
        CompositionLocalProvider(LocalLayoutDirection provides LayoutDirection.Ltr) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Box(
                    Modifier.size(30.dp).clip(RoundedCornerShape(9.dp))
                        .background(Brush.linearGradient(listOf(accent, accent.copy(alpha = 0.6f)))),
                    contentAlignment = Alignment.Center,
                ) { Icon(Ic.shield, null, tint = K.night, modifier = Modifier.size(18.dp)) }
                Spacer(Modifier.width(8.dp))
                Text("Kanki", style = T.title.copy(fontSize = 19.sp, textDirection = TextDirection.Ltr), color = K.champagne)
                Text("Warp", style = T.title.copy(fontSize = 19.sp, textDirection = TextDirection.Ltr), color = accent)
            }
        }
        Spacer(Modifier.weight(1f))
        if (options.transport in Options.ADVANCED) Badge(options.transport.short, K.gold)
        if (options.iran) { Spacer(Modifier.width(6.dp)); Badge("Iran", K.ok) }
        Spacer(Modifier.width(8.dp))
        Box {
            Box(
                Modifier.size(42.dp).glass(CircleShape).clickable(enabled = enabled) { menu = true }.semantics { contentDescription = "منو" },
                contentAlignment = Alignment.Center,
            ) {
                Icon(Ic.more, null, tint = K.champagne, modifier = Modifier.size(22.dp))
                if (marked) Box(Modifier.align(Alignment.TopEnd).padding(7.dp).size(8.dp).clip(CircleShape).background(K.ok))
            }
            MaterialTheme(shapes = MaterialTheme.shapes.copy(extraSmall = RoundedCornerShape(14.dp))) {
                DropdownMenu(
                    menu, { menu = false }, containerColor = K.wine,
                    modifier = Modifier.border(1.dp, K.edge, RoundedCornerShape(14.dp)),
                ) {
                    Options.ADVANCED.forEach { t ->
                        val on = options.transport == t
                        DropdownMenuItem(
                            text = {
                                Column {
                                    Text(t.title, style = T.strong.copy(fontSize = 14.sp, textDirection = TextDirection.Ltr), color = if (on) K.gold else K.champagne)
                                    Text(rtl(t.subtitle), style = T.small.copy(fontSize = 11.sp, textDirection = TextDirection.Rtl), color = K.rose)
                                }
                            },
                            trailingIcon = { if (on) Icon(Ic.check, null, tint = K.gold, modifier = Modifier.size(16.dp)) },
                            onClick = { menu = false; onOptions(options.withTransport(t).copy(z = false)) },
                        )
                    }
                }
            }
        }
    }
}

/**
 * The five protocol keys, equal, on one glass rail: AWG, WG, M-H3, M-H2 and Z-Core. Z-Core is
 * translucent purple while off and neon purple while on; a tap opens «فعال‌سازی Z-Core» until a team is
 * active. All four protocols run on the Zero Trust route too.
 */
@Composable
internal fun ProtoBar(options: Options, enabled: Boolean, onOptions: (Options) -> Unit) {
    val ctx = LocalContext.current
    val zt by ZeroTrust.state.collectAsState()
    // the team's files are on disk: read off the main thread
    val team by produceState<String?>(null, zt.step) { value = withContext(Dispatchers.IO) { ZeroTrust.team(ctx) } }
    val zOn = options.z && team != null
    var asking by rememberSaveable { mutableStateOf(false) }
    Row(
        Modifier.fillMaxWidth().glass(RoundedCornerShape(16.dp)).padding(5.dp),
        horizontalArrangement = Arrangement.spacedBy(5.dp),
    ) {
        Options.MAIN.forEach { t ->
            val on = options.transport == t
            val blocked = zOn && t !in Options.Z_TRANSPORTS
            val accent = if (zOn) K.z else K.gold
            ProtoKey(Modifier.weight(1f), t.short, on, if (on) accent else K.champagne, if (on) accent.copy(alpha = 0.7f) else Color.Transparent,
                if (on) accent.copy(alpha = 0.16f) else Color.Transparent, enabled && !blocked) {
                onOptions(options.withTransport(t))
            }
        }
        ProtoKey(
            Modifier.weight(1f), "Z-Core", zOn, if (zOn) Color.White else K.zLight,
            if (zOn) K.zLight else K.z.copy(alpha = 0.35f),
            if (zOn) K.z.copy(alpha = 0.85f) else K.z.copy(alpha = 0.10f), enabled,
            glow = zOn,
        ) {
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

@Composable
private fun ProtoKey(
    modifier: Modifier, name: String, on: Boolean, text: Color, edge: Color, fill: Color, enabled: Boolean,
    glow: Boolean = false, onClick: () -> Unit,
) {
    Box(
        modifier.height(42.dp).alpha(if (enabled) 1f else 0.4f)
            .then(if (glow) Modifier.drawBehind {
                drawRoundRect(Brush.radialGradient(listOf(K.z.copy(alpha = 0.55f), Color.Transparent), center, size.maxDimension * 0.8f),
                    cornerRadius = androidx.compose.ui.geometry.CornerRadius(12.dp.toPx()))
            } else Modifier)
            .clip(RowShape).background(fill)
            .border(if (on) 1.5.dp else 1.dp, edge, RowShape).clickable(enabled = enabled, onClick = onClick),
        contentAlignment = Alignment.Center,
    ) {
        Text(name, style = T.strong.copy(fontSize = 12.sp, textDirection = TextDirection.Ltr), color = text, maxLines = 1, textAlign = TextAlign.Center)
    }
}

/**
 * The 2–4 best countries of the active list as compact glass chips (flag, name, ping): a tap makes that
 * country's best server the one connect goes to; under them «انتخاب کشور / سرورها».
 */
@Composable
private fun Countries(
    cat: Category, lists: IpTest.State, z: Boolean, enabled: Boolean,
    onPick: (String) -> Unit, onOpen: () -> Unit,
) {
    val accent = if (z) K.z else K.gold
    val top = remember(lists.lists, cat) { IpTest.topCountries(lists.of(cat)) }
    val chosen = lists.selected[cat]
    Column(Modifier.fillMaxWidth()) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Text("کشورها", style = T.strong.copy(fontSize = 14.sp), color = K.champagne, modifier = Modifier.weight(1f))
        }
        Spacer(Modifier.height(10.dp))
        if (top.isEmpty()) {
            Text("—", style = T.small, color = K.rose, textAlign = TextAlign.Center, modifier = Modifier.fillMaxWidth().padding(vertical = 6.dp))
        } else {
            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                top.forEach { c ->
                    val on = chosen == c.endpoint
                    Row(
                        Modifier.weight(1f).height(44.dp)
                            .glass(RowShape, fill = if (on) accent.copy(alpha = 0.16f) else K.wine,
                                edge = if (on) Brush.verticalGradient(listOf(accent, accent.copy(alpha = 0.5f))) else K.edge)
                            .clickable(enabled = enabled) { onPick(c.endpoint) }.padding(horizontal = 8.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.Center,
                    ) {
                        Text(flag(c.cc) ?: c.cc, style = T.strong.copy(fontSize = 16.sp))
                        Spacer(Modifier.width(5.dp))
                        Column(horizontalAlignment = Alignment.CenterHorizontally) {
                            Text(Colos.countryName(c.cc), style = T.small.copy(fontSize = 11.sp), color = K.champagne, maxLines = 1, overflow = TextOverflow.Ellipsis)
                            Text(if (c.pingMs < EndpointStore.UNMEASURED_RTT) "${c.pingMs} ms" else "—",
                                style = T.mono.copy(fontSize = 11.sp), color = pingColor(c.pingMs.takeIf { it < EndpointStore.UNMEASURED_RTT }))
                        }
                    }
                }
            }
        }
        Spacer(Modifier.height(10.dp))
        Row(
            Modifier.fillMaxWidth().heightIn(min = 48.dp)
                .glass(CardShape, edge = Brush.verticalGradient(listOf(accent.copy(alpha = 0.55f), accent.copy(alpha = 0.12f))))
                .clickable(onClick = onOpen).padding(horizontal = 14.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Icon(Ic.globe, null, tint = accent, modifier = Modifier.size(18.dp))
            Spacer(Modifier.width(8.dp))
            Text("انتخاب کشور / سرورها", style = T.strong.copy(fontSize = 14.sp), color = K.champagne, modifier = Modifier.weight(1f))
            Badge("${lists.of(cat).size + lists.customOf(cat).size}", accent)
            Spacer(Modifier.width(6.dp))
            Icon(Ic.chevronDown, null, tint = K.rose, modifier = Modifier.size(18.dp))
        }
    }
}

/**
 * «تست پینگ»: a glass capsule with a pulse; while [ping] runs for [cat] it shows «12/50» and a spinner,
 * and a tap stops it.
 */
@Composable
internal fun PingButton(ping: LivePing.State, cat: Category, accent: Color, enabled: Boolean = true, modifier: Modifier = Modifier, onClick: () -> Unit) {
    val mine = ping.running && ping.category == cat
    val other = ping.running && !mine
    Row(
        modifier.height(34.dp).alpha(if (enabled && !other) 1f else 0.45f)
            .glass(RoundedCornerShape(50), fill = accent.copy(alpha = if (mine) 0.18f else 0.10f),
                edge = Brush.verticalGradient(listOf(accent.copy(alpha = 0.6f), accent.copy(alpha = 0.2f))))
            .clickable(enabled = (enabled && !other) || mine, onClick = onClick)
            .semantics { contentDescription = if (mine) "توقف تست پینگ" else "تست پینگ" }
            .padding(horizontal = 12.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.Center,
    ) {
        if (mine) {
            CircularProgressIndicator(Modifier.size(14.dp), color = accent, strokeWidth = 2.dp, trackColor = accent.copy(alpha = 0.2f))
            Spacer(Modifier.width(7.dp))
            Text("${ping.done}/${ping.total}", style = T.mono.copy(fontSize = 12.sp), color = K.champagne)
            Spacer(Modifier.width(6.dp))
            Icon(Ic.stop, null, tint = accent, modifier = Modifier.size(12.dp))
        } else {
            Icon(Ic.pulse, null, tint = accent, modifier = Modifier.size(16.dp))
            Spacer(Modifier.width(5.dp))
            Text("تست پینگ", style = T.small.copy(fontSize = 12.sp, fontWeight = FontWeight.Bold), color = accent)
        }
    }
}
