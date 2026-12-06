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
import cafe.kankipro.warp.core.IpTest
import cafe.kankipro.warp.core.Options
import cafe.kankipro.warp.core.Phase
import cafe.kankipro.warp.core.Transport
import cafe.kankipro.warp.core.ZeroTrust

/**
 * The connect screen (0.19.0): the logo and a ⋮ menu (Gool, Masque-in-Masque) on top, the connect
 * button in the middle, the five protocol keys (AWG, WG, M-H3, M-H2, Z-Core) under it, then the best
 * countries of the active list and «انتخاب کشور / سرورها».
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
    val cat = Category.of(options)
    Box(Modifier.fillMaxSize()) {
        Column(
            Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(horizontal = 16.dp),
            horizontalAlignment = Alignment.CenterHorizontally,
        ) {
            TopBar(options, free, onOptions)
            Spacer(Modifier.height(10.dp))
            Portal(s.copy(z = if (free) options.zRoute else s.z), 200.dp, onToggle)
            Spacer(Modifier.height(10.dp))
            Status(s, options, lists)
            if (s.phase == Phase.CONNECTING || s.phase == Phase.ERROR) {
                Spacer(Modifier.height(12.dp))
                Pipeline(s)
            }
            Spacer(Modifier.height(16.dp))
            if (s.phase == Phase.RUNNING) {
                InfoGrid(s)
                Spacer(Modifier.height(14.dp))
            }
            ProtoBar(options, free, onOptions)
            Spacer(Modifier.height(16.dp))
            // a country can be picked while connected too (it switches at once), only not while stopping
            Countries(cat, lists, options.zRoute, s.phase != Phase.STOPPING, onPick = { ep ->
                IpTest.pick(ctx, cat, ep)
                if (!free) onConnectNow()
            }) { sheet = true }
            Spacer(Modifier.height(20.dp))
        }
        if (sheet) {
            ServerSheet(
                cat = cat, lists = lists, z = options.zRoute, enabled = true,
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

/** «KankiWarp» and the ⋮ menu with the two-layer tunnels (Gool, Masque-in-Masque). */
@Composable
private fun TopBar(options: Options, enabled: Boolean, onOptions: (Options) -> Unit) {
    var menu by remember { mutableStateOf(false) }
    Row(Modifier.fillMaxWidth().padding(top = 12.dp), verticalAlignment = Alignment.CenterVertically) {
        CompositionLocalProvider(LocalLayoutDirection provides LayoutDirection.Ltr) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Box(Modifier.size(26.dp).clip(RoundedCornerShape(8.dp)).background(if (options.zRoute) K.z else K.gold), contentAlignment = Alignment.Center) {
                    Icon(Ic.shield, null, tint = K.night, modifier = Modifier.size(16.dp))
                }
                Spacer(Modifier.width(8.dp))
                Text("Kanki", style = T.title.copy(fontSize = 18.sp, textDirection = TextDirection.Ltr), color = K.champagne)
                Text("Warp", style = T.title.copy(fontSize = 18.sp, textDirection = TextDirection.Ltr), color = if (options.zRoute) K.z else K.gold)
            }
        }
        Spacer(Modifier.weight(1f))
        if (options.transport in Options.ADVANCED) Badge(options.transport.short, K.gold)
        if (options.iran) { Spacer(Modifier.width(6.dp)); Badge("Iran", K.ok) }
        Box {
            Box(Modifier.size(40.dp).clip(CircleShape).clickable(enabled = enabled) { menu = true }, contentAlignment = Alignment.Center) {
                Icon(Ic.more, "منو", tint = K.champagne, modifier = Modifier.size(22.dp))
            }
            DropdownMenu(menu, { menu = false }, containerColor = K.wine) {
                Options.ADVANCED.forEach { t ->
                    DropdownMenuItem(
                        text = { Text(t.title, style = T.strong.copy(fontSize = 14.sp, textDirection = TextDirection.Ltr), color = if (options.transport == t) K.gold else K.champagne) },
                        trailingIcon = { if (options.transport == t) Icon(Ic.check, null, tint = K.gold, modifier = Modifier.size(16.dp)) },
                        onClick = { menu = false; onOptions(options.copy(transport = t)) },
                    )
                }
            }
        }
    }
}

/**
 * The five protocol keys, equal, no check marks: AWG, WG, M-H3, M-H2 and Z-Core. Z-Core is light
 * purple while off; a tap opens «فعال‌سازی Z-Core» until a team is active, then turns it solid purple
 * and every list and country switches to the Zero Trust route (M-H2 has none there).
 */
@Composable
internal fun ProtoBar(options: Options, enabled: Boolean, onOptions: (Options) -> Unit) {
    val ctx = LocalContext.current
    val zt by ZeroTrust.state.collectAsState()
    // the team's files are on disk: read off the main thread
    val team by produceState<String?>(null, zt.step) { value = withContext(Dispatchers.IO) { ZeroTrust.team(ctx) } }
    val zOn = options.z && team != null
    var asking by rememberSaveable { mutableStateOf(false) }
    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
        Options.MAIN.forEach { t ->
            val on = options.transport == t
            val blocked = zOn && t !in Options.Z_TRANSPORTS
            val accent = if (zOn) K.z else K.gold
            ProtoKey(Modifier.weight(1f), t.short, on, if (on) accent else K.champagne, if (on) accent else K.wineLine,
                if (on) accent.copy(alpha = 0.16f) else K.wine, enabled && !blocked) {
                onOptions(options.copy(transport = t))
            }
        }
        ProtoKey(Modifier.weight(1f), "Z-Core", zOn, if (zOn) K.night else K.zLight, if (zOn) K.z else K.zLight.copy(alpha = 0.5f),
            if (zOn) K.z else K.zLight.copy(alpha = 0.10f), enabled) {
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
private fun ProtoKey(modifier: Modifier, name: String, on: Boolean, text: Color, edge: Color, fill: Color, enabled: Boolean, onClick: () -> Unit) {
    Box(
        modifier.height(44.dp).alpha(if (enabled) 1f else 0.4f).clip(RoundedCornerShape(12.dp)).background(fill)
            .border(if (on) 1.5.dp else 1.dp, edge, RoundedCornerShape(12.dp)).clickable(enabled = enabled, onClick = onClick),
        contentAlignment = Alignment.Center,
    ) {
        Text(name, style = T.strong.copy(fontSize = 12.sp, textDirection = TextDirection.Ltr), color = text, maxLines = 1, textAlign = TextAlign.Center)
    }
}

/**
 * The 2–4 best countries of the active list as round chips (flag, ping under it): a tap makes that
 * country's best server the one connect goes to. Under them «انتخاب کشور / سرورها» opens the list.
 */
@Composable
private fun Countries(cat: Category, lists: IpTest.State, z: Boolean, enabled: Boolean, onPick: (String) -> Unit, onOpen: () -> Unit) {
    val accent = if (z) K.z else K.gold
    val top = remember(lists.lists, cat) { IpTest.topCountries(lists.of(cat)) }
    val chosen = lists.selected[cat]
    Column(Modifier.fillMaxWidth()) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Text("کشورها", style = T.small.copy(fontSize = 12.sp), color = K.rose, modifier = Modifier.weight(1f))
            Text(listName(cat), style = T.small.copy(fontSize = 11.sp), color = accent)
        }
        Spacer(Modifier.height(8.dp))
        if (top.isEmpty()) {
            Text("—", style = T.small, color = K.rose, textAlign = TextAlign.Center, modifier = Modifier.fillMaxWidth().padding(vertical = 6.dp))
        } else {
            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceEvenly) {
                top.forEach { c ->
                    val on = chosen == c.endpoint
                    Column(
                        Modifier.clip(RoundedCornerShape(12.dp)).clickable(enabled = enabled) { onPick(c.endpoint) }.padding(4.dp),
                        horizontalAlignment = Alignment.CenterHorizontally,
                    ) {
                        Box(
                            Modifier.size(54.dp).clip(CircleShape).background(if (on) accent.copy(alpha = 0.18f) else K.wine)
                                .border(if (on) 2.dp else 1.dp, if (on) accent else K.wineLine, CircleShape),
                            contentAlignment = Alignment.Center,
                        ) { Text(flag(c.cc) ?: c.cc, style = T.title.copy(fontSize = 24.sp)) }
                        Spacer(Modifier.height(4.dp))
                        Text(Colos.countryName(c.cc), style = T.small.copy(fontSize = 11.sp), color = K.champagne, maxLines = 1)
                        Text("${c.pingMs} ms", style = T.small.copy(fontSize = 11.sp, textDirection = TextDirection.Ltr), color = pingColor(c.pingMs))
                    }
                }
            }
        }
        Spacer(Modifier.height(10.dp))
        Row(
            Modifier.fillMaxWidth().heightIn(min = 46.dp).clip(RoundedCornerShape(14.dp)).background(K.wine)
                .border(1.dp, accent.copy(alpha = 0.55f), RoundedCornerShape(14.dp)).clickable(onClick = onOpen).padding(horizontal = 14.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Icon(Ic.globe, null, tint = accent, modifier = Modifier.size(18.dp))
            Spacer(Modifier.width(8.dp))
            Text("انتخاب کشور / سرورها", style = T.strong.copy(fontSize = 14.sp), color = K.champagne, modifier = Modifier.weight(1f))
            Text(fa(lists.of(cat).size + lists.customOf(cat).size), style = T.small, color = K.rose)
            Spacer(Modifier.width(6.dp))
            Icon(Ic.chevronDown, null, tint = K.rose, modifier = Modifier.size(18.dp))
        }
    }
}
