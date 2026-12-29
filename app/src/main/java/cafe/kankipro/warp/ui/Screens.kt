package cafe.kankipro.warp.ui

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.os.SystemClock
import android.widget.Toast
import androidx.compose.animation.AnimatedContent
import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.togetherWith
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.WindowInsetsSides
import androidx.compose.foundation.layout.asPaddingValues
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.ime
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.only
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawing
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.statusBars
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.windowInsetsPadding
import androidx.compose.material3.Icon
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.derivedStateOf
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.drawBehind
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalConfiguration
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.platform.LocalLayoutDirection
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextDirection
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.LayoutDirection
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import cafe.kankipro.warp.core.Category
import cafe.kankipro.warp.core.Colos
import cafe.kankipro.warp.core.ConnState
import cafe.kankipro.warp.core.Engine
import cafe.kankipro.warp.core.Err
import cafe.kankipro.warp.core.ErrScope
import cafe.kankipro.warp.core.ExitConfigs
import cafe.kankipro.warp.core.ExitStore
import cafe.kankipro.warp.core.IpTest
import cafe.kankipro.warp.core.Options
import cafe.kankipro.warp.core.Phase
import cafe.kankipro.warp.core.ScanJob
import cafe.kankipro.warp.core.Stage
import cafe.kankipro.warp.core.Transport
import cafe.kankipro.warp.core.WgScan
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
    val sheets = remember { SheetHost() }
    CompositionLocalProvider(LocalLayoutDirection provides LayoutDirection.Rtl, LocalSheets provides sheets) {
        Box(Modifier.fillMaxSize().background(K.canvas)) {
            // behind everything, the status bar too (edge to edge); an error counts only on the screen it belongs to
            val phase = if (s.phase == Phase.ERROR && s.errorFor(ErrScope.of(options)) == null) Phase.IDLE else s.phase
            val top = WindowInsets.statusBars.asPaddingValues().calculateTopPadding()
            val strength by animateFloatAsState(if (tab == Tab.HOME) 1f else 0.4f, Motion.fade(Motion.AURA), label = "aura strength")
            Aura(phase, if (phase == Phase.IDLE || phase == Phase.ERROR) options.zRoute else s.z, top + 170.dp, strength, Modifier.fillMaxSize())
            Column(Modifier.fillMaxSize().imePadding()) {
                AnimatedContent(tab, Modifier.weight(1f).fillMaxWidth().windowInsetsPadding(WindowInsets.safeDrawing.only(WindowInsetsSides.Top + WindowInsetsSides.Horizontal)),
                    transitionSpec = { fadeIn(Motion.fade(180)) togetherWith fadeOut(Motion.fade(90)) }, label = "tab") { t ->
                    Box(Modifier.fillMaxSize()) {
                        when (t) {
                            Tab.HOME -> Home(options, onOptions, onToggle, onReserve, onConnectNow) { tab = Tab.IPTEST }
                            Tab.IPTEST -> IpTestScreen(options, onOptions, onScan, onReserve, onConnectNow)
                            Tab.SETTINGS -> SettingsScreen(options, onOptions, onForget, onConnectNow)
                            Tab.LOG -> LogScreen(options)
                        }
                    }
                }
                // while typing the keyboard has the bar's place
                val ime = WindowInsets.ime
                val density = LocalDensity.current
                val typing by remember(ime, density) { derivedStateOf { ime.getBottom(density) > 0 } }
                // an error belongs to the screen it happened on: another tab clears it
                if (!typing) NavBar(tab, if (options.zRoute) K.zText else K.link) { if (it != tab) Engine.clearError(); tab = it }
            }
            SheetLayer(sheets)
        }
    }
}

/** The docked bar of the four tabs: a hairline of light on top, the open one on a pill of the accent. */
@Composable
private fun NavBar(tab: Tab, accent: Color, onTab: (Tab) -> Unit) {
    Column(Modifier.fillMaxWidth().background(K.surface).clickable(remember { MutableInteractionSource() }, indication = null) {}) {
        Hairline()
        Row(Modifier.fillMaxWidth().navigationBarsPadding().padding(horizontal = 8.dp), horizontalArrangement = Arrangement.SpaceAround) {
            Tab.entries.forEach { t ->
                val on = t == tab
                val fill by animateColorAsState(if (on) accent.copy(alpha = 0.18f) else Color.Transparent, Motion.fade(), label = "tab")
                val ink by animateColorAsState(if (on) accent else K.dim, Motion.fade(), label = "tab ink")
                Column(
                    Modifier.weight(1f).heightIn(min = 64.dp).tap { onTab(t) }.semantics { contentDescription = t.title },
                    horizontalAlignment = Alignment.CenterHorizontally, verticalArrangement = Arrangement.Center,
                ) {
                    Box(Modifier.size(width = 56.dp, height = 28.dp).clip(PillShape).background(fill), contentAlignment = Alignment.Center) {
                        Icon(t.icon, null, tint = ink, modifier = Modifier.size(20.dp))
                    }
                    Spacer(Modifier.height(2.dp))
                    Text(t.title, style = T.tiny.copy(fontWeight = if (on) FontWeight.Bold else FontWeight.Medium), color = ink, maxLines = 1)
                }
            }
        }
    }
}

/** The status under the orb is this high in every state (more only for a larger system font). */
@Composable
private fun statusHeight(): Dp = 106.dp * LocalDensity.current.fontScale.coerceIn(1f, 1.5f)

/**
 * Under the orb, one height for every state. Idle: «آماده» and where connect goes. Connecting: the four
 * steps and one line of what is being done. Connected: «متصل», the time, and what carries it with its
 * country. Failed: the short code, the step it stopped at and one hint.
 */
@Composable
internal fun Status(s: ConnState, options: Options, lists: IpTest.State) {
    AnimatedContent(s, Modifier.fillMaxWidth().height(statusHeight()), contentKey = { it.phase }, contentAlignment = Alignment.Center,
        transitionSpec = { fadeIn(Motion.fade(260)) togetherWith fadeOut(Motion.fade(120)) }, label = "status") { st ->
        Column(Modifier.fillMaxSize(), horizontalAlignment = Alignment.CenterHorizontally, verticalArrangement = Arrangement.Center) {
            when (st.phase) {
                Phase.RUNNING -> Connected(st)
                Phase.CONNECTING, Phase.STOPPING -> {
                    Text(if (st.phase == Phase.STOPPING) "در حال قطع" else "در حال اتصال", style = T.big.copy(fontSize = 19.sp), color = K.text)
                    Spacer(Modifier.height(5.dp))
                    if (st.phase == Phase.CONNECTING) Stepper(st)
                    Text(st.message, style = T.tiny.copy(textDirection = TextDirection.Content), color = K.dim, textAlign = TextAlign.Center,
                        maxLines = 1, overflow = TextOverflow.Ellipsis, modifier = Modifier.padding(top = 4.dp))
                }
                Phase.ERROR -> {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Text("وصل نشد", style = T.big.copy(fontSize = 17.sp), color = K.badText)
                        Spacer(Modifier.width(9.dp))
                        Badge(st.error.orEmpty(), K.badText, code = true)
                    }
                    Spacer(Modifier.height(4.dp))
                    Stepper(st)
                    Err.hint(st.errCode)?.let {
                        Text(it, style = T.tiny.copy(lineHeight = 15.sp), color = K.dim, textAlign = TextAlign.Center, maxLines = 2, overflow = TextOverflow.Ellipsis, modifier = Modifier.padding(top = 3.dp))
                    }
                }
                Phase.IDLE -> {
                    Text("آماده", style = T.big, color = K.text)
                    Spacer(Modifier.height(7.dp))
                    Destination(options, lists)
                }
            }
        }
    }
}

/** «متصل», the timer and «🇩🇪 AWG · Lite» on one row; with a country's config, under it, how the packets go. */
@Composable
private fun Connected(s: ConnState) {
    var now by remember { mutableLongStateOf(SystemClock.elapsedRealtime()) }
    LaunchedEffect(s.startedAt) { while (true) { now = SystemClock.elapsedRealtime(); delay(1000) } }
    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.Center) {
        Badge("متصل", K.okText, big = true)
        Spacer(Modifier.width(10.dp))
        Text(clock(((now - s.startedAt) / 1000).coerceAtLeast(0)), style = T.num.copy(fontSize = 18.sp), color = K.text, maxLines = 1, softWrap = false)
        Spacer(Modifier.width(10.dp))
        // where the traffic leaves (the flag, or the data centre when its country is unknown), then the protocol
        Row(Modifier.clip(PillShape).background(if (s.z) K.z.copy(alpha = 0.18f) else K.pill).padding(horizontal = 11.dp, vertical = 5.dp), verticalAlignment = Alignment.CenterVertically) {
            s.egress?.colo?.takeIf { it.isNotBlank() }?.let { c ->
                Text(flag(Colos.country(c.uppercase())) ?: c.uppercase(), style = T.strong.copy(fontSize = 13.sp, textDirection = TextDirection.Ltr), color = K.text, maxLines = 1)
                Spacer(Modifier.width(6.dp))
            }
            // on the narrowest phones the violet and the badge on top say «Z-Core»
            val tag = if (LocalConfiguration.current.screenWidthDp < 350) shortTag(s).removeSuffix(" · Z-Core") else shortTag(s)
            Text(tag, style = T.small.copy(fontWeight = FontWeight.Bold, textDirection = TextDirection.Ltr), color = if (s.z) K.zText else K.text, maxLines = 1, overflow = TextOverflow.Ellipsis)
        }
    }
    // «کشور دلخواه»: whether the config is off now (green) or still carries the traffic (amber)
    val how = s.exit?.how(shortTag(s).removeSuffix(" · Z-Core")).orEmpty()
    if (how.isNotBlank()) s.exit?.let { e ->
        Spacer(Modifier.height(8.dp))
        Text(how, style = T.tiny, color = if (e.path == "direct") K.okText else K.warn, maxLines = 1, overflow = TextOverflow.Ellipsis)
    }
}

/** Where connect goes: the country's config, the chosen server's city, or «خودکار» with the best server's. */
@Composable
private fun Destination(options: Options, lists: IpTest.State) {
    val cat = Category.of(options)
    val ep = lists.chosen(cat)
    val top = lists.of(cat).firstOrNull { it.endpoint == ep }
    val custom = lists.customOf(cat).firstOrNull { it.endpoint == ep }
    val picked = lists.selected[cat] != null
    val exits by ExitConfigs.state.collectAsState()
    val exit = exits.list.firstOrNull { it.id == options.exitId }?.takeIf { options.exitOn }
    val proto = ltr(options.transport.short + if (options.zRoute) " · Z-Core" else "")
    val place = top?.takeIf { it.colo.isNotBlank() }?.let { destination(it.colo, it.pingMs.takeIf { _ -> !it.unmeasured }) }
    val line = when {
        exit != null -> "$proto · از " + listOfNotNull(flag(exit.cc), ExitStore.labels(exits.list)[exit.id]).joinToString(" ")
        options.iran && !options.zRoute -> ltr("Iran · M-H2 → AWG → Gool")
        custom != null -> custom.name.ifBlank { null }
        picked -> place
        else -> if (place != null) "خودکار  ·  $place" else "$proto · خودکار"
    }
    // the bare address only where nothing better is known, or beside the name the user gave it
    val address = ep?.takeIf { exit == null && picked && (custom != null || place == null) && !(options.iran && !options.zRoute) }
    Row(Modifier.clip(PillShape).background(if (options.zRoute) K.z.copy(alpha = 0.16f) else K.pill).padding(horizontal = 15.dp, vertical = 7.dp), verticalAlignment = Alignment.CenterVertically) {
        line?.let { Text(it, style = T.small.copy(textDirection = TextDirection.Content), color = K.text, maxLines = 1, overflow = TextOverflow.Ellipsis) }
        if (line != null && address != null) Spacer(Modifier.width(9.dp))
        address?.let { Text(it, style = T.code, color = K.dim, maxLines = 1) }
    }
}

/**
 * What carries the traffic, as a short technical tag: «AWG · Full», «WG», «M-H3 · Z-Core». It is what came
 * up and not what was chosen, also where they differ (0.23.2 said AWG over a plain WG).
 */
internal fun shortTag(s: ConnState): String {
    val a = s.actual
    val base = listOf("AWG · Full", "AWG · Lite", "Gool", "MiM", "M-H3", "M-H2", "AWG", "WG").firstOrNull { it in a }
        ?: s.transport?.short ?: "—"
    return base + if (s.z) " · Z-Core" else ""
}

/** «🇩🇪 فرانکفورت · 82 ms», or what part of it is known. */
internal fun destination(colo: String?, ping: Int?): String {
    val c = colo?.uppercase().orEmpty()
    val flag = flag(Colos.country(c))
    val city = Colos.NAMES[c] ?: c.ifBlank { null }
    return listOfNotNull(listOfNotNull(flag, city).joinToString(" ").ifBlank { null }, ping?.let { ltr("$it ms") }).joinToString("  ·  ")
}

/** The four steps in one capsule: a line that lights as they are proven, the current one glowing, a failed one crimson. */
@Composable
internal fun Stepper(s: ConnState) {
    val accent = if (s.z) K.z else K.cyan
    val glow = breathing(s.phase == Phase.CONNECTING, 650)
    val stages = Stage.entries
    val rtl = LocalLayoutDirection.current == LayoutDirection.Rtl
    Row(Modifier.fillMaxWidth().clip(InnerShape).background(K.pill.copy(alpha = 0.72f)).padding(vertical = 7.dp)) {
        stages.forEachIndexed { i, st ->
            val proven = i < s.proven
            val current = s.phase == Phase.CONNECTING && i == s.proven
            val failed = s.phase == Phase.ERROR && i == s.proven
            val color = when { proven -> accent; failed -> K.bad; current -> accent; else -> K.muted }
            Column(Modifier.weight(1f), horizontalAlignment = Alignment.CenterHorizontally) {
                Box(Modifier.fillMaxWidth().height(9.dp).drawBehind {
                    fun x(v: Float) = if (rtl) size.width - v else v
                    val gap = 8.dp.toPx()
                    val wide = 1.5.dp.toPx()
                    val mid = size.width / 2
                    if (i > 0) drawLine(if (i <= s.proven) accent else K.muted.copy(alpha = 0.45f), Offset(x(0f), center.y), Offset(x(mid - gap), center.y), wide)
                    if (i < stages.size - 1) drawLine(if (i < s.proven) accent else K.muted.copy(alpha = 0.45f), Offset(x(mid + gap), center.y), Offset(x(size.width), center.y), wide)
                    if (current) drawCircle(Brush.radialGradient(listOf(color.copy(alpha = 0.7f * glow.value), Color.Transparent), center, 10.dp.toPx()), 10.dp.toPx())
                    drawCircle(if (current) color.copy(alpha = 0.55f + 0.45f * glow.value) else color, if (current || proven || failed) 3.5.dp.toPx() else 2.5.dp.toPx())
                })
                Text(st.title, style = T.tiny.copy(fontSize = 10.5.sp, fontWeight = if (current || failed) FontWeight.Bold else FontWeight.Medium),
                    color = when { failed -> K.badText; current -> K.text; proven -> if (s.z) K.zText else K.cyan; else -> K.dim }, maxLines = 1)
            }
        }
    }
}

internal fun copy(ctx: Context, text: String) {
    val cm = ctx.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
    cm.setPrimaryClip(ClipData.newPlainText("kanki-warp", text))
    Toast.makeText(ctx, "کپی شد", Toast.LENGTH_SHORT).show()
}

/** «Loss 0% · 8ms» for a measured row; a gateway known only from a real connection says so instead. */
internal fun lossLine(h: WgScan.Hit): String = when {
    h.unmeasured -> "بدون سنجش"
    h.lossMeasured -> ltr("Loss ${h.lossPct}% · ${h.jitterMs}ms")
    h.verified -> "اتصال واقعی"
    else -> "زنده"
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
