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
import cafe.kankipro.warp.core.GameJunk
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
    /** «اتصال از مخزن ذخیره»: connect from the current list's reserve pool, no scan. */
    onReserve: () -> Unit = {},
) {
    var tab by remember { mutableStateOf(initialTab) }
    CompositionLocalProvider(LocalLayoutDirection provides LayoutDirection.Rtl) {
        Column(Modifier.fillMaxSize().background(K.night)) {
            Box(Modifier.weight(1f).fillMaxWidth()) {
                when (tab) {
                    Tab.HOME -> Home(options, onOptions, onToggle, onScan, onReserve) { tab = Tab.IPTEST }
                    Tab.IPTEST -> IpTestScreen(options, onOptions, onScan, onReserve) {
                        val ph = Engine.state.value.phase
                        if (ph != Phase.RUNNING && ph != Phase.CONNECTING && ph != Phase.STOPPING) onToggle()
                    }
                    Tab.SETTINGS -> SettingsScreen(options, onOptions, onForget)
                    Tab.LOG -> LogScreen(options)
                }
            }
            // an error belongs to the screen it happened on: another tab clears it
            NavBar(tab, options.gamer) { if (it != tab) Engine.clearError(); tab = it }
        }
    }
}

@Composable
private fun NavBar(tab: Tab, gamer: Boolean, onTab: (Tab) -> Unit) {
    val accent = if (gamer) K.amber else K.gold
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

// ---------------------------------------------------------------- home

@Composable
private fun Home(
    options: Options, onOptions: (Options) -> Unit, onToggle: () -> Unit, onScan: (ScanJob, List<String>?) -> Unit,
    onReserve: () -> Unit, onIpTest: () -> Unit,
) {
    val raw by Engine.state.collectAsState()
    val ctx = LocalContext.current
    val lists by IpTest.state.collectAsState()
    LaunchedEffect(Unit) { IpTest.load(ctx) }
    // the error shows only on the mode, protocol and route it happened on (never Z's on the normal screen)
    val here = cafe.kankipro.warp.core.ErrScope.of(options, gameZ(options, ctx))
    val s = if (raw.phase == Phase.ERROR && raw.errorFor(here) == null) ConnState() else raw
    val running = s.phase == Phase.RUNNING
    val free = s.phase == Phase.IDLE || s.phase == Phase.ERROR
    val gamer = if (running || s.phase == Phase.CONNECTING) s.gamer else options.gamer
    var sheet by remember { mutableStateOf(false) }
    Box(Modifier.fillMaxSize()) {
        Column(
            Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(horizontal = 16.dp),
            horizontalAlignment = Alignment.CenterHorizontally,
        ) {
            Row(Modifier.fillMaxWidth().padding(top = 14.dp, bottom = 10.dp), verticalAlignment = Alignment.CenterVertically) {
                CompositionLocalProvider(LocalLayoutDirection provides LayoutDirection.Ltr) {
                    Text("KANKI WARP", style = T.title.copy(fontSize = 15.sp, letterSpacing = 3.sp, textDirection = TextDirection.Ltr), color = K.champagne)
                }
                Spacer(Modifier.weight(1f))
                if (!gamer && options.iran) Badge("حالت ایران", K.ok)
            }
            ModeSwitch(options.gamer, free) { onOptions(options.copy(gamer = it)) }
            Spacer(Modifier.height(10.dp))
            StatusStrip(s, options.copy(gamer = gamer))
            Spacer(Modifier.height(18.dp))
            Portal(s.copy(gamer = gamer), 208.dp, onToggle)
            Spacer(Modifier.height(12.dp))
            Status(s, options, lists)
            if (s.phase == Phase.CONNECTING || s.phase == Phase.ERROR) {
                Spacer(Modifier.height(12.dp))
                Pipeline(s.copy(gamer = gamer))
            }
            Spacer(Modifier.height(16.dp))
            if (running) {
                InfoGrid(s)
                Spacer(Modifier.height(14.dp))
            }
            if (gamer) GamerControls(options, free, onOptions, lists, onIpTest) { sheet = true }
            else ProtocolGrid(options, free, onOptions, lists, onReserve)
            Spacer(Modifier.height(20.dp))
        }
        if (sheet && gamer) {
            val z = gameZ(options, ctx)
            val cat = cafe.kankipro.warp.core.Category.gamer(options.gameTransport, z)
            ServerSheet(
                cat = cat, lists = lists, z = z, enabled = free,
                onClose = { sheet = false },
                onPick = { IpTest.pick(ctx, cat, it.endpoint); sheet = false },
                onReserve = { sheet = false; onReserve() },
                onIpTest = { sheet = false; onIpTest() },
            )
        }
    }
}

/** The list connect reads now: the gamer's engine and route, or the normal protocol (Iran mode starts on Masque H2). */
internal fun activeCategory(o: Options, z: Boolean): cafe.kankipro.warp.core.Category? = when {
    o.gamer -> cafe.kankipro.warp.core.Category.gamer(o.gameTransport, z)
    o.iran -> cafe.kankipro.warp.core.Category.NORMAL_H2
    else -> cafe.kankipro.warp.core.Category.normal(o.transport)
}

/** «مسیر Z» is on: the switch is on and a Zero Trust team is joined. */
internal fun gameZ(o: Options, ctx: Context): Boolean = o.gameZ && ZeroTrust.team(ctx) != null

/** One line, never two: the network, the DNS in use, and the route (gamer) or protocol (normal). */
@Composable
private fun StatusStrip(s: ConnState, options: Options) {
    val ctx = LocalContext.current
    val st by IpTest.state.collectAsState()
    val dns = remember(options.dnsId) { DnsStore(SharedPrefsKv.of(ctx)).byId(options.dnsId).name }
    val z = options.gamer && gameZ(options, ctx)
    val what = when {
        options.gamer -> rtl(if (z) "مسیر Z" else "مسیر عادی")
        s.phase == Phase.RUNNING && s.transport != null -> shortName(s.transport)
        options.iran -> "حالت ایران"
        else -> shortName(options.transport)
    }
    Row(
        Modifier.fillMaxWidth().height(34.dp).clip(RoundedCornerShape(12.dp)).background(K.wine).border(1.dp, K.wineLine, RoundedCornerShape(12.dp))
            .padding(horizontal = 10.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        StripItem(Modifier.weight(1f), Ic.wifi, st.network.title, K.rose)
        StripDivider()
        StripItem(Modifier.weight(1f), Ic.shield, "DNS $dns", K.ok)
        StripDivider()
        StripItem(Modifier.weight(1f), if (options.gamer) Ic.gamepad else Ic.bolt, what, if (z) K.z else if (options.gamer) K.amber else K.gold)
    }
}

@Composable
private fun StripDivider() = Box(Modifier.padding(horizontal = 6.dp).width(1.dp).height(14.dp).background(K.wineLine))

@Composable
private fun StripItem(modifier: Modifier, icon: ImageVector, text: String, tint: Color) {
    Row(modifier, verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.Center) {
        Icon(icon, null, tint = tint, modifier = Modifier.size(13.dp))
        Spacer(Modifier.width(4.dp))
        Text(text, style = T.small.copy(fontSize = 11.sp), color = K.champagne, maxLines = 1, overflow = TextOverflow.Ellipsis)
    }
}

/** «عادی» or «گیمر»: one capsule, the pill slides to the chosen side. */
@Composable
private fun ModeSwitch(gamer: Boolean, enabled: Boolean, onPick: (Boolean) -> Unit) {
    BoxWithConstraints(
        Modifier.fillMaxWidth().height(44.dp).clip(RoundedCornerShape(22.dp)).background(K.wine)
            .border(1.dp, K.wineLine, RoundedCornerShape(22.dp)).padding(3.dp)
    ) {
        val half = maxWidth / 2
        val x by animateDpAsState(if (gamer) half else 0.dp, tween(240), label = "pill")
        val pill by animateColorAsState(if (gamer) K.amber else K.gold, tween(240), label = "pillColor")
        Box(Modifier.offset(x = x).width(half).fillMaxHeight().clip(RoundedCornerShape(19.dp)).background(pill))
        Row(Modifier.fillMaxSize()) {
            listOf(Triple(false, "عادی", Ic.shield), Triple(true, "گیمر", Ic.gamepad)).forEach { (g, name, icon) ->
                val on = g == gamer
                Row(
                    Modifier.weight(1f).fillMaxHeight().clip(RoundedCornerShape(19.dp)).clickable(enabled = enabled) { onPick(g) },
                    horizontalArrangement = Arrangement.Center, verticalAlignment = Alignment.CenterVertically,
                ) {
                    Icon(icon, null, tint = if (on) K.night else K.rose, modifier = Modifier.size(18.dp))
                    Spacer(Modifier.width(8.dp))
                    Text(name, style = T.strong.copy(fontSize = 14.sp), color = if (on) K.night else K.champagne)
                }
            }
        }
    }
}

/** Under the button: the state in one word, then where the connection goes (or is going): city, ping, jitter. */
@Composable
private fun Status(s: ConnState, options: Options, lists: IpTest.State) {
    val ctx = LocalContext.current
    val title = when (s.phase) {
        Phase.RUNNING -> "وصل"
        Phase.CONNECTING -> "در حال اتصال"
        Phase.STOPPING -> "در حال قطع"
        Phase.ERROR -> "وصل نشد"
        Phase.IDLE -> "آماده"
    }
    Text(
        if (s.phase == Phase.RUNNING && s.gamer) "حالت بازی فعال" else title,
        style = T.big.copy(fontSize = 24.sp),
        color = when (s.phase) { Phase.ERROR -> K.ember; Phase.RUNNING -> K.ok; else -> K.champagne },
    )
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
            val line = if (options.gamer) {
                val cat = cafe.kankipro.warp.core.Category.gamer(options.gameTransport, gameZ(options, ctx))
                val ep = lists.chosen(cat)
                val top = lists.of(cat).firstOrNull { it.endpoint == ep }
                when {
                    top != null && top.unmeasured -> ltr(top.endpoint) + "  ·  بدون سنجش"
                    top != null -> destination(top.colo, top.pingMs) + "  ·  لرزش ${fa(top.jitterMs)}"
                    lists.reserveOf(cat).isNotEmpty() -> "${fa(lists.reserveOf(cat).size)} آی‌پی در مخزن ذخیره"
                    else -> "انتخاب خودکار هنگام اتصال"
                }
            } else {
                if (options.iran) "حالت ایران · Masque H2 ← Amnezia ← Gool"
                else shortName(options.transport) + (options.pins[options.transport]?.let { "  ·  آی‌پی انتخابی" } ?: "  ·  خودکار")
            }
            Text(line, style = T.small, color = K.rose, textAlign = TextAlign.Center, maxLines = 1, overflow = TextOverflow.Ellipsis)
        }
    }
}

/** «🇩🇪 فرانکفورت · 82 ms», or what part of it is known. */
private fun destination(colo: String?, ping: Int?): String {
    val c = colo?.uppercase().orEmpty()
    val flag = flag(Colos.country(c))
    val city = Colos.NAMES[c] ?: c.ifBlank { null }
    return listOfNotNull(listOfNotNull(flag, city).joinToString(" ").ifBlank { null }, ping?.let { ltr("$it ms") }).joinToString("  ·  ")
}

/** The four stages as one line: lit when proven, the current one blinks, a failed one is red. */
@Composable
private fun Pipeline(s: ConnState) {
    val blink by rememberInfiniteTransition(label = "blink")
        .animateFloat(0.3f, 1f, infiniteRepeatable(tween(650), RepeatMode.Reverse), label = "a")
    val accent = when { s.phase == Phase.RUNNING -> K.ok; s.gamer -> K.amber; else -> K.gold }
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
private fun InfoGrid(s: ConnState) {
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

/** The short name on each tile: never cut, whatever the screen width. */
internal fun shortName(t: Transport) = when (t) {
    Transport.MASQUE_H3 -> "Masque H3"
    Transport.MASQUE_H2 -> "Masque H2"
    Transport.MIM -> "Masque 2X"
    else -> t.title
}

/** Two or three words under each protocol's name: what it is good for. */
private fun short(t: Transport) = when (t) {
    Transport.AMNEZIA -> "پوشش کامل"
    Transport.WIREGUARD -> "سبک و سریع"
    Transport.MASQUE_H2 -> "شبیه HTTPS"
    Transport.MASQUE_H3 -> "QUIC سریع"
    Transport.GOOL -> "دولایه WG"
    Transport.MIM -> "دولایه QUIC"
}

/** The normal user's six tunnels as a symmetric 3×2 grid. */
private val GRID = listOf(
    listOf(Transport.AMNEZIA, Transport.WIREGUARD),
    listOf(Transport.MASQUE_H3, Transport.MASQUE_H2),
    listOf(Transport.GOOL, Transport.MIM),
)

/**
 * The normal user's protocols: no pencils. A gateway picked in «تست آی‌پی» shows as a small
 * «آی‌پی انتخابی» tag on its card, with one tap back to automatic; when the chosen protocol's
 * reserve pool has gateways, one tap connects from it.
 */
@Composable
private fun ProtocolGrid(options: Options, enabled: Boolean, onOptions: (Options) -> Unit, lists: IpTest.State, onReserve: () -> Unit) {
    Column(Modifier.fillMaxWidth(), verticalArrangement = Arrangement.spacedBy(8.dp)) {
        GRID.forEach { row ->
            Row(Modifier.fillMaxWidth().height(IntrinsicSize.Min), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                row.forEach { t -> ProtoTile(Modifier.weight(1f).fillMaxHeight(), t, options, enabled, onOptions) }
            }
        }
        val cat = cafe.kankipro.warp.core.Category.normal(options.transport)
        val reserve = cat?.let { lists.reserveOf(it).size } ?: 0
        if (reserve > 0 && !options.iran) {
            Row(
                Modifier.fillMaxWidth().clip(RoundedCornerShape(14.dp)).background(K.ok.copy(alpha = 0.08f))
                    .border(1.dp, K.ok.copy(alpha = 0.5f), RoundedCornerShape(14.dp))
                    .clickable(enabled = enabled, onClick = onReserve).heightIn(min = 44.dp).padding(horizontal = 12.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Icon(Ic.inbox, null, tint = K.ok, modifier = Modifier.size(18.dp))
                Spacer(Modifier.width(8.dp))
                Text("اتصال از مخزن ذخیره", style = T.strong.copy(fontSize = 13.sp), color = K.ok, modifier = Modifier.weight(1f), maxLines = 1)
                Badge("${fa(reserve)} آی‌پی", K.ok)
            }
        }
    }
}

@Composable
private fun ProtoTile(modifier: Modifier, t: Transport, options: Options, enabled: Boolean, onOptions: (Options) -> Unit) {
    val iranLocked = options.iran
    val on = t == options.transport && !iranLocked
    val inIran = iranLocked && t in Options.IRAN
    val pin = options.pins[t]
    val color = K.gold
    Column(
        modifier.heightIn(min = 68.dp).clip(RoundedCornerShape(16.dp))
            .background(if (on) color.copy(alpha = 0.12f) else K.wine)
            .border(if (on) 1.5.dp else 1.dp, when { on -> color; inIran -> K.ok.copy(alpha = 0.6f); else -> K.wineLine }, RoundedCornerShape(16.dp))
            .clickable(enabled = enabled && !iranLocked) { onOptions(options.copy(transport = t)) }
            .padding(horizontal = 12.dp, vertical = 8.dp),
        verticalArrangement = Arrangement.Center,
    ) {
        Text(shortName(t), style = T.strong.copy(fontSize = 14.sp),
            color = if (on) color else K.champagne, maxLines = 1, overflow = TextOverflow.Ellipsis)
        Text(short(t), style = T.small.copy(fontSize = 11.sp), color = K.rose, maxLines = 1, overflow = TextOverflow.Ellipsis)
        if (pin != null) {
            Spacer(Modifier.height(4.dp))
            Row(
                Modifier.clip(RoundedCornerShape(8.dp)).background(color.copy(alpha = 0.14f))
                    .clickable(enabled = enabled) { onOptions(options.copy(pins = options.pins - t, pinPing = options.pinPing - t)) }
                    .padding(start = 6.dp, end = 4.dp, top = 1.dp, bottom = 1.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Text("آی‌پی انتخابی", style = T.small.copy(fontSize = 10.sp), color = color, maxLines = 1)
                Spacer(Modifier.width(3.dp))
                Icon(Ic.close, "خودکار", tint = color, modifier = Modifier.size(11.dp))
            }
        }
    }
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

/**
 * The gamer's controls under the button: the engine as capsules, one slim «مسیر Z» bar (locked 🔒 until
 * a team is active: a tap opens «فعال‌سازی مسیر Z»), a small «تست آی‌پی» key to this route's list, and one
 * card with the chosen server (a tap opens the list). No scan key here: connect fills an empty list itself.
 */
@Composable
private fun GamerControls(options: Options, enabled: Boolean, onOptions: (Options) -> Unit, lists: IpTest.State, onIpTest: () -> Unit, onOpen: () -> Unit) {
    val ctx = LocalContext.current
    val zt by ZeroTrust.state.collectAsState()
    val team = remember(lists.lists, zt.step) { ZeroTrust.team(ctx) }
    val t = options.gameTransport
    val z = team != null && options.gameZ
    var asking by remember { mutableStateOf(false) }
    Column(Modifier.fillMaxWidth()) {
        PillRow(listOf(Transport.WIREGUARD to "WireGuard", Transport.AMNEZIA to "Amnezia", Transport.MASQUE_H3 to "Masque H3"), t, if (z) K.z else K.amber, enabled) {
            onOptions(options.copy(gameTransport = it))
        }
        Spacer(Modifier.height(8.dp))
        Row(verticalAlignment = Alignment.CenterVertically) {
            ZBar(Modifier.weight(1f), team != null, z, enabled) {
                if (team == null) asking = true else onOptions(options.copy(gameZ = !options.gameZ))
            }
            Spacer(Modifier.width(6.dp))
            Box(
                Modifier.height(36.dp).clip(RoundedCornerShape(18.dp)).border(1.dp, K.wineLine, RoundedCornerShape(18.dp))
                    .clickable(onClick = onIpTest).padding(horizontal = 12.dp),
                contentAlignment = Alignment.Center,
            ) { Text("تست آی‌پی", style = T.small.copy(fontSize = 12.sp), color = if (z) K.z else K.amber, maxLines = 1) }
        }
        Spacer(Modifier.height(12.dp))
        val cat = cafe.kankipro.warp.core.Category.gamer(t, z)
        ServerCard(cat, lists, z, onOpen)
    }
    if (asking) ZDialog(onClose = { asking = false }) {
        asking = false
        onOptions(options.copy(gameZ = true))
    }
}

/** «مسیر Z» in one slim line: a lock (closed until a team is active), the name kept right-to-left, a switch. */
@Composable
private fun ZBar(modifier: Modifier, unlocked: Boolean, on: Boolean, enabled: Boolean, onClick: () -> Unit) {
    Row(
        modifier.height(36.dp).clip(RoundedCornerShape(18.dp)).background(if (on) K.z.copy(alpha = 0.14f) else K.wine)
            .border(1.dp, if (on) K.z else K.wineLine, RoundedCornerShape(18.dp))
            .clickable(enabled = enabled, onClick = onClick).padding(horizontal = 12.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Icon(if (unlocked) Ic.lockOpen else Ic.lock, null, tint = if (on) K.z else K.rose, modifier = Modifier.size(14.dp))
        Spacer(Modifier.width(6.dp))
        Text(rtl("مسیر Z"), style = T.strong.copy(fontSize = 13.sp, textDirection = TextDirection.Rtl), color = if (on) K.z else K.champagne,
            maxLines = 1, modifier = Modifier.weight(1f))
        Switch(on, null, enabled = enabled && unlocked, modifier = Modifier.size(width = 36.dp, height = 20.dp),
            colors = SwitchDefaults.colors(checkedTrackColor = K.z, checkedThumbColor = K.champagne, uncheckedTrackColor = K.wineLine,
                uncheckedThumbColor = K.rose, uncheckedBorderColor = K.wineLine, disabledUncheckedTrackColor = K.wineLine,
                disabledUncheckedThumbColor = K.rose.copy(alpha = 0.6f), disabledUncheckedBorderColor = K.wineLine))
    }
}

/**
 * The chosen server, one glass card: flag, city, ip:port, a coloured ping chip, loss, and a small Z or
 * «عادی» tag. Nothing saved yet: «انتخاب خودکار هنگام اتصال» (connect scans this route's own pool).
 */
@Composable
private fun ServerCard(cat: cafe.kankipro.warp.core.Category, lists: IpTest.State, z: Boolean, onOpen: () -> Unit) {
    val accent = if (z) K.z else K.amber
    val top = lists.of(cat)
    val reserve = lists.reserveOf(cat)
    val chosen = lists.chosen(cat)
    val hit = top.firstOrNull { it.endpoint == chosen }
    val shape = RoundedCornerShape(18.dp)
    Column(
        Modifier.fillMaxWidth().clip(shape).background(K.wine).border(1.dp, accent.copy(alpha = 0.55f), shape)
            .clickable(enabled = top.isNotEmpty() || reserve.isNotEmpty() || chosen != null, onClick = onOpen).padding(14.dp),
    ) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Text("سرور انتخابی", style = T.small.copy(fontSize = 11.sp), color = K.rose, modifier = Modifier.weight(1f))
            Badge(if (z) rtl("مسیر Z") else "عادی", accent)
            Spacer(Modifier.width(6.dp))
            Icon(Ic.chevronDown, null, tint = K.rose, modifier = Modifier.size(18.dp))
        }
        Spacer(Modifier.height(6.dp))
        when {
            hit != null -> {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Column(Modifier.weight(1f)) {
                        Text(placeOf(hit), style = T.strong.copy(fontSize = 16.sp), color = K.champagne, maxLines = 1, overflow = TextOverflow.Ellipsis)
                        CompositionLocalProvider(LocalLayoutDirection provides LayoutDirection.Ltr) {
                            Text(hit.endpoint, style = T.small.copy(fontSize = 12.sp, textDirection = TextDirection.Ltr), color = K.rose, maxLines = 1)
                        }
                    }
                    PingChip(hit.pingMs)
                }
                Spacer(Modifier.height(6.dp))
                Text(lossLine(hit), style = T.small.copy(fontSize = 11.sp), color = if (hit.lossPct == 0) K.ok else K.warn, maxLines = 1)
            }
            chosen != null -> {
                CompositionLocalProvider(LocalLayoutDirection provides LayoutDirection.Ltr) {
                    Text(chosen, style = T.strong.copy(fontSize = 15.sp, textDirection = TextDirection.Ltr), color = K.champagne)
                }
            }
            reserve.isNotEmpty() -> Text("${fa(reserve.size)} آی‌پی در مخزن ذخیره؛ لمس کن", style = T.strong.copy(fontSize = 14.sp), color = K.champagne)
            else -> Text("انتخاب خودکار هنگام اتصال", style = T.strong.copy(fontSize = 14.sp), color = K.champagne)
        }
    }
}

/** «افت ۰٪ · لرزش ۳» for a measured row; a gateway known only from a real connection says so instead. */
internal fun lossLine(h: WgScan.Hit): String = when {
    h.unmeasured -> "اضافه‌شده بدون سنجش"
    h.lossMeasured -> "افت ${fa(h.lossPct)}٪ · لرزش ${fa(h.jitterMs)}"
    h.verified -> "وصل شده با اتصال واقعی"
    else -> "از مخزن · زنده در اسکن"
}

/** The round trip, coloured; a row added without measuring ([EndpointStore.UNMEASURED_RTT]) shows «—», never a number. */
@Composable
internal fun PingChip(ms: Int) {
    val known = ms < cafe.kankipro.warp.core.EndpointStore.UNMEASURED_RTT
    val c = if (known) pingColor(ms) else K.rose
    Box(Modifier.clip(RoundedCornerShape(10.dp)).background(c.copy(alpha = 0.16f)).padding(horizontal = 10.dp, vertical = 4.dp)) {
        Text(if (known) "$ms ms" else "—", style = T.strong.copy(fontSize = 14.sp, textDirection = TextDirection.Ltr), color = c, maxLines = 1)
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
    val gamer = s.gamer || options.gamer
    // the reserve of the list connect uses now (this mode, protocol and route on this network), not all lists together
    val active = activeCategory(options.copy(gamer = gamer), gamer && gameZ(options, ctx))
    val reserve = remember(lines.size, s.phase, active) {
        active?.let { cafe.kankipro.warp.core.EndpointStore.of(ctx).reserve(it, cafe.kankipro.warp.core.NetKind.of(ctx)).size } ?: 0
    }
    Column(Modifier.fillMaxSize().padding(16.dp)) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Text("گزارش", style = T.title, color = K.champagne)
            Spacer(Modifier.weight(1f))
            SmallButton("ارسال فایل گزارش (.txt)", K.gold, lines.isNotEmpty()) {
                val at = java.time.LocalDateTime.now()
                val header = cafe.kankipro.warp.core.LogFile.Header(
                    version = cafe.kankipro.warp.BuildConfig.VERSION_NAME,
                    mode = if (gamer) "gamer" + (if (gameZ(options, ctx)) " (route Z)" else "") else "normal",
                    protocol = (s.transport ?: if (options.gamer) options.gameTransport else options.transport).name,
                    gateway = s.gateway,
                    dns = "${dns.id} (${dns.servers.joinToString(", ")})",
                    network = cafe.kankipro.warp.core.NetKind.of(ctx).key,
                )
                saveLog(ctx, cafe.kankipro.warp.core.LogFile.fileName(at), cafe.kankipro.warp.core.LogFile.text(header, lines, at))
            }
            Spacer(Modifier.width(6.dp))
            SmallButton("کپی", K.gold, lines.isNotEmpty()) { copy(ctx, lines.joinToString("\n")) }
            Spacer(Modifier.width(6.dp))
            SmallButton("پاک کردن", K.rose, lines.isNotEmpty()) { Engine.clearLog() }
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
                Badge(if (gamer) "گیمر" else "عادی", if (gamer) K.amber else K.gold)
                Spacer(Modifier.weight(1f))
            }
            EngLine("پروتکل", (s.transport ?: if (options.gamer) options.gameTransport else options.transport).let { shortName(it) } +
                if (gamer && gameZ(options, ctx)) " · Z" else "")
            EngLine("دروازه", s.gateway.ifBlank { "—" }, ltr = true)
            EngLine("مخزن ذخیره", "${fa(reserve)} آی‌پی" + (active?.let { " · " + listName(it) } ?: ""))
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
                    Text("هنوز خالی است. وصل شو تا مراحل این‌جا بیاید.", style = T.body, color = K.rose)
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
