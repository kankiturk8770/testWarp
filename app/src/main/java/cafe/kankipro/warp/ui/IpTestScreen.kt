package cafe.kankipro.warp.ui

import android.widget.Toast
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.core.tween
import androidx.compose.foundation.ExperimentalFoundationApi
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.combinedClickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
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
import androidx.compose.foundation.lazy.LazyRow
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Icon
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.OutlinedTextFieldDefaults
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalLayoutDirection
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextDirection
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.LayoutDirection
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import cafe.kankipro.warp.core.Category
import cafe.kankipro.warp.core.Colos
import cafe.kankipro.warp.core.Engine
import cafe.kankipro.warp.core.IpTest
import cafe.kankipro.warp.core.Options
import cafe.kankipro.warp.core.Phase
import cafe.kankipro.warp.core.Proto
import cafe.kankipro.warp.core.ScanJob
import cafe.kankipro.warp.core.Transport
import cafe.kankipro.warp.core.WgScan
import cafe.kankipro.warp.core.ReserveHit
import cafe.kankipro.warp.core.ZeroTrust

/**
 * «تست آی‌پی»: the one command centre of every scanner and the reserve pools. Two tabs, «عادی» and
 * «گیمر», each fully on its own: the normal user's three lists (WG / Amnezia, Masque H3, Masque H2);
 * the gamer's engine (WireGuard, Amnezia, Masque H3) and source (عادی or مسیر Z). Quick and full
 * scans, live stage and numbers, then one toolbar (country, connect from the reserve, paste from a
 * channel, previous scan back, bin) over the top 50, and the reserve pool under it.
 * Tapping a row makes it the gateway connect uses; a long press copies it.
 */
@Composable
internal fun IpTestScreen(
    options: Options, onOptions: (Options) -> Unit, onScan: (ScanJob, List<String>?) -> Unit, onReserve: () -> Unit = {},
    /** Connects with the current settings (a connection already up is left as it is). */
    onConnect: () -> Unit = {},
) {
    val ctx = LocalContext.current
    val st by IpTest.state.collectAsState()
    LaunchedEffect(Unit) { IpTest.load(ctx) }
    var page by rememberSaveable { mutableStateOf(if (options.gamer) 1 else 0) }
    var normalProto by rememberSaveable { mutableStateOf(Category.normal(options.transport)?.proto ?: Proto.WG) }
    var importing by remember { mutableStateOf(false) }
    var exporting by remember { mutableStateOf(false) }
    var sharing by remember { mutableStateOf(false) }
    var configOf by remember { mutableStateOf<WgScan.Hit?>(null) }
    val launch = scanLauncher(onScan)
    val teamJoined = remember(st.lists) { ZeroTrust.team(ctx) != null }
    Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(horizontal = 16.dp)) {
        Row(Modifier.fillMaxWidth().padding(top = 14.dp, bottom = 12.dp), verticalAlignment = Alignment.CenterVertically) {
            Text("تست آی‌پی", style = T.title, color = K.champagne, modifier = Modifier.weight(1f))
            Icon(Ic.wifi, null, tint = K.rose, modifier = Modifier.size(16.dp))
            Spacer(Modifier.width(6.dp))
            Text(st.network.title, style = T.small, color = K.rose)
        }
        Segmented(listOf("عادی" to Ic.shield, "گیمر" to Ic.gamepad), page, if (page == 1) K.amber else K.gold, !st.running) { page = it }
        Spacer(Modifier.height(14.dp))
        val job: (Boolean) -> ScanJob
        val accent: Color
        var blocked: String? = null
        if (page == 0) {
            accent = K.gold
            job = { fast -> ScanJob.normal(normalProto, options.transport, fast) }
            Label("دسته")
            PillRow(listOf(Proto.WG to "WG / Amnezia", Proto.H3 to "Masque H3", Proto.H2 to "Masque H2"), normalProto, accent, !st.running) { normalProto = it }
        } else {
            val t = options.gameTransport
            val z = options.gameZ && teamJoined
            accent = if (z) K.z else K.amber
            job = { fast -> ScanJob.gamer(t, z, fast) }
            Label("پروتکل")
            PillRow(listOf(Transport.WIREGUARD to "WireGuard", Transport.AMNEZIA to "Amnezia", Transport.MASQUE_H3 to "Masque H3"), t, accent, !st.running) {
                onOptions(options.copy(gameTransport = it))
            }
            Spacer(Modifier.height(10.dp))
            Label("منبع")
            PillRow(listOf(false to "عادی", true to rtl("مسیر Z")), z, accent, !st.running && teamJoined) { onOptions(options.copy(gameZ = it)) }
            blocked = when {
                !teamJoined -> rtl("مسیر Z") + " بعد از فعال‌سازی Zero Trust (قفل کنار دکمه‌ی اتصال) باز می‌شود"
                z && t == Transport.MASQUE_H3 && ZeroTrust.masqueFile(ctx) == null -> "ERR: ${cafe.kankipro.warp.core.Err.Z_MASQUE_NO_CERT}"
                else -> null
            }
            blocked?.let {
                Spacer(Modifier.height(6.dp))
                Text(it, style = T.small.copy(fontSize = 11.sp), color = if (z) K.warn else K.rose)
            }
            if (!teamJoined) blocked = null
        }
        val scanJob = job(true)
        val category = scanJob.category
        val canScan = !st.running && !(page == 1 && scanJob.route == cafe.kankipro.warp.core.Route.ZERO_TRUST && scanJob.proto == Proto.H3 && ZeroTrust.masqueFile(ctx) == null)
        Spacer(Modifier.height(12.dp))
        Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            ActionButton("اسکن سریع", Ic.bolt, accent, filled = true, enabled = canScan, modifier = Modifier.weight(1f)) { launch(job(true), null) }
            ActionButton("اسکن کامل", Ic.radar, accent, filled = false, enabled = canScan, modifier = Modifier.weight(1f)) { launch(job(false), null) }
        }
        Spacer(Modifier.height(12.dp))
        ScanProgress(st, accent, category)
        Spacer(Modifier.height(12.dp))
        ServerList(
            hits = st.of(category), reserve = st.reserveOf(category), chosen = chosenOf(options, category, st),
            category = category, accent = accent, enabled = !st.running,
            hasBackup = category in st.backups,
            empty = "هنوز خالی؛ «اسکن سریع» را بزن",
            onRestore = { IpTest.restoreBackup(ctx, category) },
            onClear = { IpTest.clear(ctx, category) },
            onImport = { importing = true },
            onExport = if (cafe.kankipro.warp.core.ConfExport.exportable(category)) ({ exporting = true }) else null,
            onTxt = { sharing = true },
            onShare = if (category.proto != Proto.WG) ({ h -> configOf = h }) else null,
            onReserve = {
                // connect from this list's reserve: the mode and protocol of this list first
                onOptions(reserveOptions(options, category))
                onReserve()
            },
        ) { hit -> choose(ctx, options, onOptions, category, hit) }
        Spacer(Modifier.height(24.dp))
    }
    if (importing) {
        val j = job0(page, normalProto, options, teamJoined)
        // a friend's keyless MASQUE share names its own list (H2 / H3, normal / Z): that one, with this phone's account
        fun jobFor(c: Category) = if (c == j.category) j else ScanJob(c.route, c.proto, false, c.gamer, fast = false)
        ImportSheet(j.category, enabled = !st.running, onClose = { importing = false },
            onTest = { c, list -> importing = false; launch(jobFor(c), list) },
            onAdd = { c, list ->
                importing = false
                IpTest.addDirect(ctx, c, list, front = true)
                // the first one added becomes the server connect goes to, then connect
                list.firstOrNull()?.let { ep ->
                    val o = reserveOptions(options, c)
                    if (c.gamer || c != j.category) onOptions(o)
                    choose(ctx, o, onOptions, c, WgScan.Hit(ep, cafe.kankipro.warp.core.EndpointStore.UNMEASURED_RTT, 0, 0, samples = 0))
                    onConnect()
                }
            })
    }
    if (sharing) {
        val c = job0(page, normalProto, options, teamJoined).category
        TxtExportSheet(c, st.network, st.of(c), st.reserveOf(c), onClose = { sharing = false })
    }
    if (exporting) {
        val c = job0(page, normalProto, options, teamJoined).category
        ExportSheet(options, c, st.of(c), onClose = { exporting = false })
    }
    configOf?.let { h ->
        MasqueConfigSheet(options, job0(page, normalProto, options, teamJoined).category, h.endpoint, onClose = { configOf = null })
    }
}

private fun job0(page: Int, normalProto: Proto, options: Options, teamJoined: Boolean): ScanJob =
    if (page == 0) ScanJob.normal(normalProto, options.transport, fast = false)
    else ScanJob.gamer(options.gameTransport, options.gameZ && teamJoined, fast = false)

@Composable
private fun Label(text: String) {
    Text(text, style = T.small.copy(fontSize = 11.sp), color = K.rose, modifier = Modifier.padding(bottom = 4.dp))
}

/** The endpoint lit in [c]'s list: the normal user's pin of the protocol that reads it, the gamer's chosen server. */
internal fun chosenOf(o: Options, c: Category, st: IpTest.State): String? = when (c) {
    Category.NORMAL_WG -> o.pins[Transport.AMNEZIA] ?: o.pins[Transport.WIREGUARD]
    Category.NORMAL_H3 -> o.pins[Transport.MASQUE_H3]
    Category.NORMAL_H2 -> o.pins[Transport.MASQUE_H2]
    else -> st.chosen(c)
}

/** The settings that make connect use [c]'s reserve: its mode, and its protocol or engine and route. */
internal fun reserveOptions(o: Options, c: Category): Options = when (c) {
    Category.NORMAL_WG -> o.copy(gamer = false, iran = false, transport = if (o.transport == Transport.WIREGUARD) Transport.WIREGUARD else Transport.AMNEZIA)
    Category.NORMAL_H3 -> o.copy(gamer = false, iran = false, transport = Transport.MASQUE_H3)
    Category.NORMAL_H2 -> o.copy(gamer = false, iran = false, transport = Transport.MASQUE_H2)
    Category.GAME_NORMAL_WG -> o.copy(gamer = true, gameZ = false, gameTransport = if (o.gameTransport == Transport.MASQUE_H3) Transport.AMNEZIA else o.gameTransport)
    Category.GAME_Z_WG -> o.copy(gamer = true, gameZ = true, gameTransport = if (o.gameTransport == Transport.MASQUE_H3) Transport.AMNEZIA else o.gameTransport)
    Category.GAME_NORMAL_H3 -> o.copy(gamer = true, gameZ = false, gameTransport = Transport.MASQUE_H3)
    Category.GAME_Z_H3 -> o.copy(gamer = true, gameZ = true, gameTransport = Transport.MASQUE_H3)
}

/**
 * Makes [hit] the gateway connect uses: for the normal user the chosen IP of the protocol that reads
 * that list (Amnezia or WireGuard, Masque H3, Masque H2); for the gamer the server of that list.
 */
private fun choose(ctx: android.content.Context, options: Options, onOptions: (Options) -> Unit, c: Category, hit: WgScan.Hit) {
    val t = when (c) {
        Category.NORMAL_WG -> if (options.transport == Transport.WIREGUARD) Transport.WIREGUARD else Transport.AMNEZIA
        Category.NORMAL_H3 -> Transport.MASQUE_H3
        Category.NORMAL_H2 -> Transport.MASQUE_H2
        else -> null
    }
    if (t != null) {
        val ping = if (hit.unmeasured) options.pinPing - t else options.pinPing + (t to hit.pingMs)
        onOptions(options.copy(transport = t, pins = options.pins + (t to hit.endpoint), pinPing = ping))
        Toast.makeText(ctx, "آی‌پی انتخابی ${shortName(t)}: ${hit.endpoint}", Toast.LENGTH_SHORT).show()
    } else {
        IpTest.pick(ctx, c, hit.endpoint)
        Toast.makeText(ctx, "سرور بازی${if (c.route == cafe.kankipro.warp.core.Route.ZERO_TRUST) " (Z)" else ""}: ${hit.endpoint}", Toast.LENGTH_SHORT).show()
    }
}

/**
 * Starts a scan, but first asks when a connection is up: a scan measures this network itself, so
 * the tunnel goes down first («قطع اتصال و شروع اسکن»).
 */
@Composable
internal fun scanLauncher(onScan: (ScanJob, List<String>?) -> Unit): (ScanJob, List<String>?) -> Unit {
    val conn by Engine.state.collectAsState()
    var waiting by remember { mutableStateOf<Pair<ScanJob, List<String>?>?>(null) }
    waiting?.let { (job, list) ->
        AlertDialog(
            onDismissRequest = { waiting = null },
            containerColor = K.wine,
            title = { Text("اتصال برقرار است", style = T.strong, color = K.champagne) },
            text = { Text("اسکن باید خود شبکه را بسنجد، نه تونل را. اول اتصال قطع می‌شود، بعد اسکن شروع می‌شود.", style = T.small, color = K.rose) },
            confirmButton = { TextButton({ waiting = null; onScan(job, list) }) { Text("قطع اتصال و شروع اسکن", style = T.strong, color = K.ember) } },
            dismissButton = { TextButton({ waiting = null }) { Text("بستن", style = T.strong, color = K.champagne) } },
        )
    }
    return { job, list ->
        if (conn.phase == Phase.RUNNING || conn.phase == Phase.CONNECTING) waiting = job to list else onScan(job, list)
    }
}

// ---------------------------------------------------------------- shared parts (also on the home screen)

/** A capsule with [items]; the chosen one filled with [accent]. */
@Composable
internal fun Segmented(items: List<Pair<String, androidx.compose.ui.graphics.vector.ImageVector>>, selected: Int, accent: Color, enabled: Boolean = true, onPick: (Int) -> Unit) {
    Row(
        Modifier.fillMaxWidth().height(46.dp).clip(RoundedCornerShape(23.dp)).background(K.wine)
            .border(1.dp, K.wineLine, RoundedCornerShape(23.dp)).padding(4.dp),
    ) {
        items.forEachIndexed { i, (name, icon) ->
            val on = i == selected
            Row(
                Modifier.weight(1f).fillMaxHeight().clip(RoundedCornerShape(19.dp)).background(if (on) accent else Color.Transparent)
                    .clickable(enabled = enabled) { onPick(i) },
                horizontalArrangement = Arrangement.Center, verticalAlignment = Alignment.CenterVertically,
            ) {
                Icon(icon, null, tint = if (on) K.night else K.rose, modifier = Modifier.size(17.dp))
                Spacer(Modifier.width(8.dp))
                Text(name, style = T.strong.copy(fontSize = 14.sp), color = if (on) K.night else K.champagne)
            }
        }
    }
}

/** Equal capsules in one row (the names are short, so they never get cut). */
@Composable
internal fun <E> PillRow(items: List<Pair<E, String>>, selected: E, accent: Color, enabled: Boolean, onPick: (E) -> Unit) {
    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
        items.forEach { (v, name) ->
            val on = v == selected
            Box(
                Modifier.weight(1f).heightIn(min = 38.dp).clip(RoundedCornerShape(19.dp))
                    .background(if (on) accent.copy(alpha = 0.16f) else K.wine)
                    .border(1.dp, if (on) accent else K.wineLine, RoundedCornerShape(19.dp))
                    .clickable(enabled = enabled) { onPick(v) }.padding(horizontal = 4.dp, vertical = 6.dp),
                contentAlignment = Alignment.Center,
            ) {
                // Content, not Ltr: «مسیر Z» starts with a Persian letter and must stay right-to-left
                Text(name, style = T.strong.copy(fontSize = 13.sp, textDirection = TextDirection.Content), color = if (on) accent else K.champagne,
                    textAlign = TextAlign.Center, maxLines = 1)
            }
        }
    }
}

@Composable
internal fun ActionButton(text: String, icon: androidx.compose.ui.graphics.vector.ImageVector, color: Color, filled: Boolean, enabled: Boolean, modifier: Modifier = Modifier, onClick: () -> Unit) {
    val c = if (enabled) color else K.wineLine
    Row(
        modifier.heightIn(min = 44.dp).clip(RoundedCornerShape(14.dp))
            .background(if (filled && enabled) color else if (filled) K.wine else Color.Transparent)
            .border(1.dp, c, RoundedCornerShape(14.dp)).clickable(enabled = enabled, onClick = onClick).padding(horizontal = 10.dp),
        horizontalArrangement = Arrangement.Center, verticalAlignment = Alignment.CenterVertically,
    ) {
        val fg = when { !enabled -> K.rose; filled -> K.night; else -> color }
        Icon(icon, null, tint = fg, modifier = Modifier.size(17.dp))
        Spacer(Modifier.width(6.dp))
        Text(text, style = T.strong.copy(fontSize = 14.sp), color = fg)
    }
}

/** The three stages of every scan, as the bar names them. */
internal val STAGES = mapOf(1 to "کشف آی‌پی‌ها", 2 to "تست پایداری چرخشی", 3 to "تایید واقعی هسته")

/** «مرحله ۲: تست پایداری چرخشی». */
internal fun stageTitle(stage: Int): String = "مرحله ${fa(stage.coerceIn(1, 3))}: ${STAGES[stage.coerceIn(1, 3)]}"

/** «۰۱:۴۰ مانده», or «…» before the scan knows. */
internal fun etaText(seconds: Int): String =
    if (seconds < 0) "…" else ltr(faDigits(cafe.kankipro.warp.core.ScanEta.clock(seconds))) + " مانده"

/** Every ASCII digit of [s] as a Persian one. */
internal fun faDigits(s: String): String = s.map { if (it in '0'..'9') "۰۱۲۳۴۵۶۷۸۹"[it - '0'] else it }.joinToString("")

/**
 * The scan under way: the stage by name, one bar over all three stages with its percent, the time
 * left, the healthy gateways found so far, and «توقف», which keeps and saves what was found.
 */
@Composable
internal fun ScanProgress(st: IpTest.State, accent: Color, category: Category) {
    // only this list's scan and result: another category's numbers never show here
    if (!st.about(category)) return
    if (!st.running) {
        st.result?.let {
            Text(it, style = T.small.copy(fontSize = 12.sp), color = if (st.failed) K.ember else K.ok,
                modifier = Modifier.fillMaxWidth().clip(RoundedCornerShape(12.dp)).background((if (st.failed) K.ember else K.ok).copy(alpha = 0.08f))
                    .padding(horizontal = 10.dp, vertical = 8.dp))
        }
        return
    }
    val job = st.job
    Column(
        Modifier.fillMaxWidth().clip(RoundedCornerShape(16.dp)).background(K.wine)
            .border(1.dp, accent.copy(alpha = 0.6f), RoundedCornerShape(16.dp)).padding(12.dp),
    ) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Column(Modifier.weight(1f)) {
                Text(if (st.stage in 1..3) stageTitle(st.stage) else "آماده‌سازی", style = T.strong.copy(fontSize = 14.sp), color = K.champagne,
                    maxLines = 1, overflow = TextOverflow.Ellipsis)
                job?.let { Text("${it.tag} · ${if (it.fast) "سریع" else "کامل"}", style = T.small.copy(fontSize = 11.sp, textDirection = TextDirection.Ltr), color = K.rose) }
            }
            SmallButton(if (st.stopping) "در حال ذخیره" else "توقف", K.ember, !st.stopping) { IpTest.stop() }
        }
        Spacer(Modifier.height(10.dp))
        val anim by animateFloatAsState(st.progress.coerceIn(0f, 1f), tween(300), label = "scan")
        Box(Modifier.fillMaxWidth().height(6.dp).clip(CircleShape).background(K.wineLine)) {
            Box(Modifier.fillMaxWidth(anim).fillMaxHeight().background(accent))
        }
        Spacer(Modifier.height(6.dp))
        Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
            Text(fa((st.progress * 100).toInt().coerceIn(0, 100)) + "٪", style = T.strong.copy(fontSize = 13.sp), color = accent)
            Spacer(Modifier.width(8.dp))
            Text("${fa(st.foundSoFar)} ${if (st.stage >= 2) "سالم" else "زنده"} پیدا شد", style = T.small.copy(fontSize = 12.sp), color = K.ok,
                modifier = Modifier.weight(1f), maxLines = 1, overflow = TextOverflow.Ellipsis)
            Text(etaText(st.etaS), style = T.small.copy(fontSize = 12.sp), color = K.champagne, maxLines = 1)
        }
        Spacer(Modifier.height(10.dp))
        Row(Modifier.fillMaxWidth()) {
            Stat(Modifier.weight(1f), "تست‌شده", fa(st.tested))
            Stat(Modifier.weight(1f), "زنده", fa(minOf(st.answered, st.tested)))
            Stat(Modifier.weight(1f), "سالم", fa(st.healthy))
            Stat(Modifier.weight(1f), "تایید", fa(st.verified))
        }
        if (st.openPorts.isNotEmpty()) {
            Spacer(Modifier.height(6.dp))
            Text("پورت‌های پاسخ‌داده: " + ltr(st.openPorts.joinToString("  ")), style = T.small.copy(fontSize = 11.sp), color = accent,
                maxLines = 1, overflow = TextOverflow.Ellipsis)
        }
    }
}

@Composable
private fun Stat(modifier: Modifier, label: String, value: String) {
    Column(modifier, horizontalAlignment = Alignment.CenterHorizontally) {
        Text(value, style = T.strong.copy(fontSize = 15.sp), color = K.champagne)
        Text(label, style = T.small.copy(fontSize = 10.sp), color = K.rose)
    }
}

/**
 * One sorted list (loss 0 → ping → jitter) under one compact toolbar: the countries, «اتصال از مخزن»,
 * paste from a channel, the previous scan back, and a bin that asks first (it empties the top list and
 * the reserve of this list). Under the list, the reserve pool itself (fastest first).
 */
@Composable
internal fun ServerList(
    hits: List<WgScan.Hit>, reserve: List<ReserveHit>, chosen: String?, category: Category, accent: Color, enabled: Boolean,
    hasBackup: Boolean, empty: String,
    onRestore: () -> Unit, onClear: () -> Unit, onImport: () -> Unit, onReserve: () -> Unit,
    onExport: (() -> Unit)? = null, onTxt: (() -> Unit)? = null,
    /** «کپی کانفیگ» of a MASQUE row (H2 / H3 lists only). */
    onShare: ((WgScan.Hit) -> Unit)? = null,
    onPick: (WgScan.Hit) -> Unit,
) {
    var cc by rememberSaveable(category) { mutableStateOf("") }
    var asking by remember { mutableStateOf(false) }
    // the top 50 empty but the reserve not: the reserve itself is the list
    val fromReserve = hits.isEmpty() && reserve.isNotEmpty()
    var showReserve by rememberSaveable(category) { mutableStateOf(false) }
    val countries = IpTest.countries(hits)
    if (cc.isNotEmpty() && countries.none { it.first == cc }) cc = ""
    Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
        Text("${fa(hits.size)} برتر · ${fa(reserve.size)} مخزن", style = T.small.copy(fontSize = 11.sp), color = K.rose, maxLines = 1, modifier = Modifier.weight(1f))
    }
    Spacer(Modifier.height(4.dp))
    Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
        ToolIcon(Ic.inbox, "اتصال از مخزن", K.ok, enabled && reserve.isNotEmpty(), onReserve)
        ToolIcon(Ic.plane, "ورود آی‌پی (فایل .txt یا متن)", accent, enabled, onImport)
        onTxt?.let { ToolIcon(Ic.file, "خروجی لیست (.txt)", K.champagne, enabled && (hits.isNotEmpty() || reserve.isNotEmpty()), it) }
        onExport?.let { ToolIcon(Ic.download, "خروجی ZIP وایرگارد", K.champagne, enabled && hits.isNotEmpty(), it) }
        ToolIcon(Ic.restore, "بازیابی بکاپ قبلی", K.champagne, enabled && hasBackup, onRestore)
        ToolIcon(Ic.trash, "حذف لیست و مخزن این دسته", K.ember, enabled && (hits.isNotEmpty() || reserve.isNotEmpty())) { asking = true }
    }
    Spacer(Modifier.height(8.dp))
    LazyRow(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(6.dp), contentPadding = PaddingValues(vertical = 2.dp)) {
        item { Chip("همه", hits.size, cc == "", accent) { cc = "" } }
        items(countries, key = { it.first }) { (code, n) ->
            Chip(listOfNotNull(flag(code), if (code == "??") "دیگر" else Colos.countryName(code)).joinToString(" "), n, cc == code, accent) { cc = code }
        }
    }
    Spacer(Modifier.height(8.dp))
    val shown = if (fromReserve) IpTest.shown(hits, reserve).take(RESERVE_SHOWN) else IpTest.inCountry(hits, cc)
    if (fromReserve) {
        Text("لیست ۵۰ برتر خالی است؛ این‌ها آی‌پی‌های زنده‌ی مخزن ذخیره‌اند (سریع‌ترین اول)", style = T.small.copy(fontSize = 11.sp), color = K.ok,
            modifier = Modifier.padding(bottom = 4.dp))
    } else if (shown.isEmpty()) {
        Text(empty, style = T.small.copy(fontSize = 12.sp), color = K.rose, textAlign = TextAlign.Center,
            modifier = Modifier.fillMaxWidth().clip(RoundedCornerShape(14.dp)).border(1.dp, K.wineLine, RoundedCornerShape(14.dp)).padding(16.dp))
    }
    // the server connect goes to first sits on top of the list
    shown.sortedBy { it.endpoint != chosen }.forEach { h ->
        ServerRow(h, h.endpoint == chosen, category.route == cafe.kankipro.warp.core.Route.ZERO_TRUST, accent, enabled,
            onShare = onShare?.let { f -> { f(h) } }) { onPick(h) }
    }
    if (reserve.isNotEmpty() && !fromReserve) {
        Spacer(Modifier.height(10.dp))
        Row(
            Modifier.fillMaxWidth().clip(RoundedCornerShape(12.dp)).background(K.wine).border(1.dp, K.wineLine, RoundedCornerShape(12.dp))
                .clickable { showReserve = !showReserve }.padding(horizontal = 12.dp, vertical = 10.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Icon(Ic.inbox, null, tint = K.ok, modifier = Modifier.size(16.dp))
            Spacer(Modifier.width(8.dp))
            Text("مخزن ذخیره · ${fa(reserve.size)} آی‌پی زنده", style = T.strong.copy(fontSize = 13.sp), color = K.champagne, modifier = Modifier.weight(1f))
            Icon(if (showReserve) Ic.up else Ic.down, null, tint = K.rose, modifier = Modifier.size(18.dp))
        }
        if (showReserve) {
            val ctx = LocalContext.current
            reserve.take(RESERVE_SHOWN).forEach { r -> ReserveRow(r) { copy(ctx, r.endpoint) } }
            if (reserve.size > RESERVE_SHOWN) Text("و ${fa(reserve.size - RESERVE_SHOWN)} آی‌پی دیگر (اتصال از مخزن همه را به‌ترتیب امتحان می‌کند)",
                style = T.small.copy(fontSize = 11.sp), color = K.rose, modifier = Modifier.padding(top = 6.dp))
        }
    }
    if (asking) {
        AlertDialog(
            onDismissRequest = { asking = false },
            containerColor = K.wine,
            title = { Text("حذف لیست و مخزن این دسته؟", style = T.strong, color = K.champagne) },
            text = { Text("${fa(hits.size)} دروازه‌ی برتر و ${fa(reserve.size)} آی‌پی مخزن پاک می‌شود؛ بکاپ اسکن قبلی می‌ماند.", style = T.small, color = K.rose) },
            confirmButton = { TextButton({ asking = false; onClear() }) { Text("حذف", style = T.strong, color = K.ember) } },
            dismissButton = { TextButton({ asking = false }) { Text("بستن", style = T.strong, color = K.champagne) } },
        )
    }
}

private const val RESERVE_SHOWN = 30

/** One reserve gateway: the round trip of its scan, its city when known, ip:port; long press copies. */
@OptIn(ExperimentalFoundationApi::class)
@Composable
private fun ReserveRow(r: ReserveHit, onCopy: () -> Unit) {
    Row(
        Modifier.fillMaxWidth().padding(top = 4.dp).clip(RoundedCornerShape(10.dp)).background(K.glass)
            .combinedClickable(onClick = {}, onLongClick = onCopy).padding(horizontal = 12.dp, vertical = 7.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Text(if (r.colo.isNotBlank()) listOfNotNull(flag(r.country), Colos.NAMES[r.colo] ?: r.colo).joinToString(" ") else "رنج ${ltr(IpTest.range(r.endpoint) + ".x")}",
            style = T.small.copy(fontSize = 11.sp), color = K.champagne, modifier = Modifier.weight(1f), maxLines = 1, overflow = TextOverflow.Ellipsis)
        CompositionLocalProvider(LocalLayoutDirection provides LayoutDirection.Ltr) {
            Text(r.endpoint, style = T.small.copy(fontSize = 11.sp, textDirection = TextDirection.Ltr), color = K.rose, maxLines = 1)
        }
        Spacer(Modifier.width(8.dp))
        val known = r.rttMs < cafe.kankipro.warp.core.EndpointStore.UNMEASURED_RTT
        Text(if (known) "${r.rttMs} ms" else "—", style = T.small.copy(fontSize = 11.sp, textDirection = TextDirection.Ltr),
            color = if (known) pingColor(r.rttMs) else K.rose, maxLines = 1)
    }
}

@Composable
private fun ToolIcon(icon: androidx.compose.ui.graphics.vector.ImageVector, label: String, color: Color, enabled: Boolean, onClick: () -> Unit) {
    Box(
        Modifier.padding(end = 6.dp).size(38.dp).clip(CircleShape).background(K.wine).border(1.dp, if (enabled) color.copy(alpha = 0.5f) else K.wineLine, CircleShape)
            .clickable(enabled = enabled, onClick = onClick),
        contentAlignment = Alignment.Center,
    ) { Icon(icon, label, tint = if (enabled) color else K.rose.copy(alpha = 0.5f), modifier = Modifier.size(18.dp)) }
}

@Composable
private fun Chip(text: String, n: Int, on: Boolean, accent: Color, onClick: () -> Unit) {
    Row(
        Modifier.clip(RoundedCornerShape(18.dp)).background(if (on) accent else K.wine)
            .border(1.dp, if (on) accent else K.wineLine, RoundedCornerShape(18.dp))
            .clickable(onClick = onClick).padding(horizontal = 12.dp, vertical = 7.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Text(text, style = T.small.copy(fontSize = 12.sp), color = if (on) K.night else K.champagne, maxLines = 1)
        Spacer(Modifier.width(6.dp))
        Text(fa(n), style = T.small.copy(fontSize = 11.sp), color = if (on) K.night.copy(alpha = 0.7f) else K.rose)
    }
}

/** «🇩🇪 فرانکفورت», or the range when no city is known yet («162.159.198.x»). */
internal fun placeOf(h: WgScan.Hit): String =
    if (h.colo.isNotBlank()) listOfNotNull(flag(h.country), Colos.NAMES[h.colo] ?: h.colo).joinToString(" ")
    else "رنج " + ltr("${IpTest.range(h.endpoint)}.x")

/**
 * One server: flag and city, the exact ip:port under it, a coloured ping chip, loss and jitter, the
 * tunnel's tag, and «تایید هسته» when our core carried a request through it. The chosen one is lit.
 */
@OptIn(ExperimentalFoundationApi::class)
@Composable
internal fun ServerRow(h: WgScan.Hit, chosen: Boolean, z: Boolean, accent: Color, enabled: Boolean, onShare: (() -> Unit)? = null, onPick: () -> Unit) {
    val ctx = LocalContext.current
    val edge = if (chosen) accent else K.wineLine
    Column(
        Modifier.fillMaxWidth().padding(vertical = 4.dp).clip(RoundedCornerShape(14.dp))
            .background(if (chosen) accent.copy(alpha = 0.10f) else K.wine)
            .border(if (chosen) 1.5.dp else 1.dp, edge, RoundedCornerShape(14.dp))
            .combinedClickable(enabled = enabled, onClick = onPick, onLongClick = { copy(ctx, h.endpoint) })
            .padding(horizontal = 12.dp, vertical = 10.dp),
    ) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Column(Modifier.weight(1f)) {
                Text(placeOf(h), style = T.strong.copy(fontSize = 14.sp), color = if (chosen) accent else K.champagne, maxLines = 1, overflow = TextOverflow.Ellipsis)
                CompositionLocalProvider(LocalLayoutDirection provides LayoutDirection.Ltr) {
                    Text(h.endpoint, style = T.small.copy(fontSize = 12.sp, textDirection = TextDirection.Ltr), color = K.rose)
                }
            }
            PingChip(h.pingMs)
        }
        Spacer(Modifier.height(6.dp))
        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp)) {
            Text(lossLine(h), style = T.small.copy(fontSize = 11.sp),
                color = if (h.lossPct == 0) K.ok else K.warn, modifier = Modifier.weight(1f), maxLines = 1, overflow = TextOverflow.Ellipsis)
            h.tag.ifBlank { null }?.let { Badge(it, if (z || it.startsWith("Z")) K.z else K.rose) }
            if (h.verified) {
                Row(Modifier.clip(RoundedCornerShape(8.dp)).background(K.ok.copy(alpha = 0.14f)).padding(horizontal = 6.dp, vertical = 1.dp),
                    verticalAlignment = Alignment.CenterVertically) {
                    Icon(Ic.check, null, tint = K.ok, modifier = Modifier.size(12.dp))
                    Spacer(Modifier.width(3.dp))
                    Text("تایید واقعی هسته", style = T.small.copy(fontSize = 10.sp), color = K.ok)
                }
            }
            onShare?.let { share ->
                Row(Modifier.clip(RoundedCornerShape(8.dp)).border(1.dp, accent.copy(alpha = 0.6f), RoundedCornerShape(8.dp))
                    .clickable(onClick = share).padding(horizontal = 7.dp, vertical = 2.dp),
                    verticalAlignment = Alignment.CenterVertically) {
                    Icon(Ic.share, null, tint = accent, modifier = Modifier.size(12.dp))
                    Spacer(Modifier.width(3.dp))
                    Text("کپی کانفیگ", style = T.small.copy(fontSize = 10.sp), color = accent)
                }
            }
        }
    }
}
