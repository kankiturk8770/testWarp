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
import cafe.kankipro.warp.core.Route
import cafe.kankipro.warp.core.WgScan
import cafe.kankipro.warp.core.ReserveHit
import cafe.kankipro.warp.core.ZeroTrust

/**
 * «تست آی‌پی»: every scanner and reserve pool. The same five protocol keys as the connect screen pick
 * the list (AWG and WG share one; Z-Core switches to the Zero Trust pools). Quick and full scans, the
 * live stage, then one toolbar of equal keys (import, ZIP, copy config, .txt, restore, delete, crown:
 * which ranges are scanned) over the top 50 and the reserve.
 */
@Composable
internal fun IpTestScreen(
    options: Options, onOptions: (Options) -> Unit, onScan: (ScanJob, List<String>?) -> Unit, onReserve: () -> Unit = {},
    /** A server picked or added: connect to it now. */
    onConnectNow: () -> Unit = {},
) {
    val ctx = LocalContext.current
    val st by IpTest.state.collectAsState()
    LaunchedEffect(Unit) { IpTest.load(ctx) }
    var importing by remember { mutableStateOf(false) }
    var exporting by remember { mutableStateOf(false) }
    var sharing by remember { mutableStateOf(false) }
    var ranging by remember { mutableStateOf(false) }
    var configOf by remember { mutableStateOf<String?>(null) }
    val launch = scanLauncher(onScan)
    val category = Category.of(options)
    val accent = if (options.zRoute) K.z else K.gold
    val blocked = category.route == Route.ZERO_TRUST && category.proto != Proto.WG && ZeroTrust.masqueFile(ctx) == null
    Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(horizontal = 16.dp)) {
        Row(Modifier.fillMaxWidth().padding(top = 14.dp, bottom = 12.dp), verticalAlignment = Alignment.CenterVertically) {
            Text("تست آی‌پی", style = T.title, color = K.champagne, modifier = Modifier.weight(1f))
            Icon(Ic.wifi, null, tint = K.rose, modifier = Modifier.size(16.dp))
            Spacer(Modifier.width(6.dp))
            Text(st.network.title, style = T.small, color = K.rose)
        }
        ProtoBar(options, !st.running, onOptions)
        if (blocked) {
            Spacer(Modifier.height(6.dp))
            Text("ERR: ${cafe.kankipro.warp.core.Err.Z_MASQUE_NO_CERT}", style = T.small.copy(fontSize = 11.sp, textDirection = TextDirection.Ltr), color = K.warn)
        }
        Spacer(Modifier.height(12.dp))
        val canScan = !st.running && !blocked
        Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            ActionButton("اسکن سریع", Ic.bolt, accent, filled = true, enabled = canScan, modifier = Modifier.weight(1f)) { launch(ScanJob.of(category, fast = true), null) }
            ActionButton("اسکن کامل", Ic.radar, accent, filled = false, enabled = canScan, modifier = Modifier.weight(1f)) { launch(ScanJob.of(category, fast = false), null) }
        }
        Spacer(Modifier.height(12.dp))
        ScanProgress(st, accent, category)
        Spacer(Modifier.height(12.dp))
        val chosen = st.chosen(category)
        ServerList(
            hits = st.of(category), reserve = st.reserveOf(category), chosen = chosen,
            category = category, accent = accent, enabled = !st.running,
            hasBackup = category in st.backups,
            rangesOn = st.ranges[category]?.size ?: 0,
            onRestore = { IpTest.restoreBackup(ctx, category) },
            onClear = { IpTest.clear(ctx, category) },
            onImport = { importing = true },
            onExport = { exporting = true },
            onTxt = { sharing = true },
            onConfig = { chosen?.let { ep -> if (category.proto == Proto.WG) copyWgConf(ctx, options, category, ep) else configOf = ep } },
            onRanges = { ranging = true },
            onReserve = onReserve,
        ) { hit ->
            IpTest.pick(ctx, category, hit.endpoint)
            Toast.makeText(ctx, hit.endpoint, Toast.LENGTH_SHORT).show()
        }
        Spacer(Modifier.height(24.dp))
    }
    if (importing) {
        // a friend's keyless MASQUE share names its own list (H2 / H3, personal / Z): that one, with this phone's account
        ImportSheet(category, enabled = !st.running, onClose = { importing = false },
            onTest = { c, list -> importing = false; launch(ScanJob.of(c, fast = false), list) },
            onAdd = { c, list ->
                importing = false
                IpTest.addDirect(ctx, c, list, front = true)
                // the first one added becomes the server connect goes to, then connect
                list.firstOrNull()?.let { ep -> IpTest.pick(ctx, c, ep); if (c == category) onConnectNow() }
            })
    }
    if (sharing) TxtExportSheet(category, st.network, st.of(category), st.reserveOf(category), onClose = { sharing = false })
    if (exporting) ExportSheet(options, category, st.of(category), onClose = { exporting = false })
    if (ranging) RangeSheet(category, st.ranges[category].orEmpty(), accent, enabled = !st.running, onClose = { ranging = false }) { IpTest.setRanges(ctx, category, it) }
    configOf?.let { ep -> MasqueConfigSheet(options, category, ep, onClose = { configOf = null }) }
}

/** «کپی کانفیگ» of a WireGuard list: the chosen server's .conf (AmneziaVPN for AWG) with this phone's key. */
private fun copyWgConf(ctx: android.content.Context, o: Options, c: Category, endpoint: String) {
    val spec = cafe.kankipro.warp.core.ConfExport.specFor(ctx, o, c)
    if (spec == null) { Toast.makeText(ctx, "اکانت این دسته نیست", Toast.LENGTH_SHORT).show(); return }
    copy(ctx, cafe.kankipro.warp.core.ConfExport.render(spec.wg, endpoint, spec.format, spec.dns))
    Engine.note("config ${c.key}: ${spec.format.name.lowercase()} .conf of $endpoint copied")
}

/**
 * The crown: the ranges of the active list's pool, each with a box (all on by default); a scan covers
 * only the ones left on, each on every port of the pool. At least one stays on.
 */
@OptIn(androidx.compose.material3.ExperimentalMaterial3Api::class)
@Composable
private fun RangeSheet(c: Category, on: List<String>, accent: Color, enabled: Boolean, onClose: () -> Unit, onSave: (List<String>) -> Unit) {
    androidx.compose.material3.ModalBottomSheet(onDismissRequest = onClose,
        sheetState = androidx.compose.material3.rememberModalBottomSheetState(skipPartiallyExpanded = true), containerColor = K.wine) {
        Column(Modifier.fillMaxWidth().verticalScroll(rememberScrollState()).padding(horizontal = 16.dp).padding(bottom = 24.dp)) {
            RangeBody(c, on, accent, enabled, onSave)
        }
    }
}

/** What the crown sheet shows (also drawn alone in the screenshots). */
@Composable
internal fun RangeBody(c: Category, on: List<String>, accent: Color, enabled: Boolean, onSave: (List<String>) -> Unit) {
    val pools = cafe.kankipro.warp.core.EndpointPools.pools(c.route, c.proto)
    var picked by remember(c, on) { mutableStateOf(on.ifEmpty { pools.map { it.cidr } }.toSet()) }
    Row(verticalAlignment = Alignment.CenterVertically) {
        Icon(Ic.crown, null, tint = accent, modifier = Modifier.size(18.dp))
        Spacer(Modifier.width(8.dp))
        Text("رنج‌های اسکن", style = T.strong, color = K.champagne, modifier = Modifier.weight(1f))
        Text("${fa(picked.size)}/${fa(pools.size)}", style = T.strong.copy(fontSize = 14.sp), color = accent)
    }
    Text(listName(c) + " · " + ltr("${pools.firstOrNull()?.ports?.size ?: 0} ports"), style = T.small.copy(fontSize = 11.sp), color = K.rose)
    Spacer(Modifier.height(8.dp))
    pools.forEach { p ->
        val sel = p.cidr in picked
        Row(
            Modifier.fillMaxWidth().padding(vertical = 2.dp).clip(RoundedCornerShape(10.dp)).background(if (sel) accent.copy(alpha = 0.10f) else K.glass)
                .clickable(enabled = enabled && !(sel && picked.size == 1)) { picked = if (sel) picked - p.cidr else picked + p.cidr }
                .padding(horizontal = 12.dp, vertical = 8.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Box(Modifier.size(20.dp).clip(RoundedCornerShape(6.dp)).background(if (sel) accent else K.wine)
                .border(1.dp, if (sel) accent else K.wineLine, RoundedCornerShape(6.dp)), contentAlignment = Alignment.Center) {
                if (sel) Icon(Ic.check, null, tint = K.night, modifier = Modifier.size(14.dp))
            }
            Spacer(Modifier.width(10.dp))
            CompositionLocalProvider(LocalLayoutDirection provides LayoutDirection.Ltr) {
                Text(p.cidr, style = T.strong.copy(fontSize = 13.sp, textDirection = TextDirection.Ltr), color = K.champagne, modifier = Modifier.weight(1f))
            }
        }
    }
    Spacer(Modifier.height(12.dp))
    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
        ActionButton("ذخیره", Ic.check, accent, filled = true, enabled = enabled, modifier = Modifier.weight(1f)) { onSave(picked.toList()) }
        ActionButton("همه", Ic.restore, accent, filled = false, enabled = enabled, modifier = Modifier.weight(1f)) { picked = pools.map { it.cidr }.toSet() }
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
            confirmButton = { TextButton({ waiting = null; onScan(job, list) }) { Text("قطع و اسکن", style = T.strong, color = K.ember) } },
            dismissButton = { TextButton({ waiting = null }) { Text("بستن", style = T.strong, color = K.champagne) } },
        )
    }
    return { job, list ->
        if (conn.phase == Phase.RUNNING || conn.phase == Phase.CONNECTING) waiting = job to list else onScan(job, list)
    }
}

// ---------------------------------------------------------------- shared parts (also on the home screen)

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
internal val STAGES = mapOf(1 to "کشف", 2 to "پایداری", 3 to "تایید هسته")

/** «مرحله ۲: پایداری». */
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
 * One sorted list (loss 0 → ping → jitter) under one toolbar of seven equal keys, then the countries,
 * the rows and the reserve pool (fastest first).
 */
@Composable
internal fun ServerList(
    hits: List<WgScan.Hit>, reserve: List<ReserveHit>, chosen: String?, category: Category, accent: Color, enabled: Boolean,
    hasBackup: Boolean, rangesOn: Int,
    onRestore: () -> Unit, onClear: () -> Unit, onImport: () -> Unit, onReserve: () -> Unit,
    onExport: () -> Unit, onTxt: () -> Unit, onConfig: () -> Unit, onRanges: () -> Unit,
    onPick: (WgScan.Hit) -> Unit,
) {
    var cc by rememberSaveable(category) { mutableStateOf("") }
    var asking by remember { mutableStateOf(false) }
    // the top 50 empty but the reserve not: the reserve itself is the list
    val fromReserve = hits.isEmpty() && reserve.isNotEmpty()
    var showReserve by rememberSaveable(category) { mutableStateOf(false) }
    val countries = IpTest.countries(hits)
    if (cc.isNotEmpty() && countries.none { it.first == cc }) cc = ""
    val any = hits.isNotEmpty() || reserve.isNotEmpty()
    val allRanges = cafe.kankipro.warp.core.EndpointPools.pools(category.route, category.proto).size
    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
        ToolIcon(Modifier.weight(1f), Ic.inbox, "ورود", accent, enabled, onImport)
        ToolIcon(Modifier.weight(1f), Ic.download, "ZIP", K.champagne, enabled && hits.isNotEmpty() && cafe.kankipro.warp.core.ConfExport.exportable(category), onExport)
        ToolIcon(Modifier.weight(1f), Ic.copy, "کپی کانفیگ", K.champagne, enabled && chosen != null, onConfig)
        ToolIcon(Modifier.weight(1f), Ic.file, ".txt", K.champagne, enabled && any, onTxt)
        ToolIcon(Modifier.weight(1f), Ic.restore, "بازگردانی", K.champagne, enabled && hasBackup, onRestore)
        ToolIcon(Modifier.weight(1f), Ic.trash, "حذف", K.ember, enabled && any) { asking = true }
        ToolIcon(Modifier.weight(1f), Ic.crown, "رنج‌ها", if (rangesOn in 1 until allRanges) K.warn else accent, enabled, onRanges)
    }
    Spacer(Modifier.height(8.dp))
    Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
        Text("${fa(hits.size)} برتر · ${fa(reserve.size)} مخزن", style = T.small.copy(fontSize = 11.sp), color = K.rose, maxLines = 1, modifier = Modifier.weight(1f))
        if (reserve.isNotEmpty()) SmallButton("اتصال از مخزن", K.ok, enabled, onReserve)
    }
    Spacer(Modifier.height(6.dp))
    LazyRow(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(6.dp), contentPadding = PaddingValues(vertical = 2.dp)) {
        item { Chip("همه", hits.size, cc == "", accent) { cc = "" } }
        items(countries, key = { it.first }) { (code, n) ->
            Chip(listOfNotNull(flag(code), if (code == "??") "دیگر" else Colos.countryName(code)).joinToString(" "), n, cc == code, accent) { cc = code }
        }
    }
    Spacer(Modifier.height(6.dp))
    val shown = if (fromReserve) IpTest.shown(hits, reserve).take(RESERVE_SHOWN) else IpTest.inCountry(hits, cc)
    if (fromReserve) {
        Text("مخزن · سریع‌ترین اول", style = T.small.copy(fontSize = 11.sp), color = K.ok, modifier = Modifier.padding(bottom = 4.dp))
    } else if (shown.isEmpty()) {
        Text("—", style = T.small.copy(fontSize = 12.sp), color = K.rose, textAlign = TextAlign.Center,
            modifier = Modifier.fillMaxWidth().clip(RoundedCornerShape(14.dp)).border(1.dp, K.wineLine, RoundedCornerShape(14.dp)).padding(16.dp))
    }
    // the server connect goes to first sits on top of the list
    shown.sortedBy { it.endpoint != chosen }.forEach { h -> ServerRow(h, h.endpoint == chosen, accent, enabled) { onPick(h) } }
    if (reserve.isNotEmpty() && !fromReserve) {
        Spacer(Modifier.height(10.dp))
        Row(
            Modifier.fillMaxWidth().clip(RoundedCornerShape(12.dp)).background(K.wine).border(1.dp, K.wineLine, RoundedCornerShape(12.dp))
                .clickable { showReserve = !showReserve }.padding(horizontal = 12.dp, vertical = 10.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Icon(Ic.inbox, null, tint = K.ok, modifier = Modifier.size(16.dp))
            Spacer(Modifier.width(8.dp))
            Text("مخزن · ${fa(reserve.size)}", style = T.strong.copy(fontSize = 13.sp), color = K.champagne, modifier = Modifier.weight(1f))
            Icon(if (showReserve) Ic.up else Ic.down, null, tint = K.rose, modifier = Modifier.size(18.dp))
        }
        if (showReserve) {
            val ctx = LocalContext.current
            reserve.take(RESERVE_SHOWN).forEach { r -> ReserveRow(r) { copy(ctx, r.endpoint) } }
            if (reserve.size > RESERVE_SHOWN) Text("+${fa(reserve.size - RESERVE_SHOWN)}", style = T.small.copy(fontSize = 11.sp), color = K.rose,
                modifier = Modifier.padding(top = 6.dp))
        }
    }
    if (asking) {
        AlertDialog(
            onDismissRequest = { asking = false },
            containerColor = K.wine,
            title = { Text("حذف لیست و مخزن؟", style = T.strong, color = K.champagne) },
            text = { Text("${fa(hits.size)} برتر · ${fa(reserve.size)} مخزن", style = T.small, color = K.rose) },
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

/** One key of the toolbar: equal width, an icon and a one-word label under it. */
@Composable
private fun ToolIcon(modifier: Modifier, icon: androidx.compose.ui.graphics.vector.ImageVector, label: String, color: Color, enabled: Boolean, onClick: () -> Unit) {
    Column(
        modifier.clip(RoundedCornerShape(12.dp)).background(K.wine).border(1.dp, if (enabled) color.copy(alpha = 0.5f) else K.wineLine, RoundedCornerShape(12.dp))
            .clickable(enabled = enabled, onClick = onClick).padding(vertical = 7.dp),
        horizontalAlignment = Alignment.CenterHorizontally,
    ) {
        Icon(icon, label, tint = if (enabled) color else K.rose.copy(alpha = 0.5f), modifier = Modifier.size(20.dp))
        Spacer(Modifier.height(2.dp))
        Text(label, style = T.small.copy(fontSize = 9.sp), color = if (enabled) K.champagne else K.rose.copy(alpha = 0.6f), maxLines = 1)
    }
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
 * One server, one slim line: flag and city over ip:port, loss and jitter, a small check when our core
 * carried a request through it, and a coloured ping. The chosen one is lit; a long press copies it.
 */
@OptIn(ExperimentalFoundationApi::class)
@Composable
internal fun ServerRow(h: WgScan.Hit, chosen: Boolean, accent: Color, enabled: Boolean, onPick: () -> Unit) {
    val ctx = LocalContext.current
    Row(
        Modifier.fillMaxWidth().padding(vertical = 3.dp).clip(RoundedCornerShape(12.dp))
            .background(if (chosen) accent.copy(alpha = 0.10f) else K.wine)
            .border(if (chosen) 1.5.dp else 1.dp, if (chosen) accent else K.wineLine, RoundedCornerShape(12.dp))
            .combinedClickable(enabled = enabled, onClick = onPick, onLongClick = { copy(ctx, h.endpoint) })
            .padding(horizontal = 12.dp, vertical = 7.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Column(Modifier.weight(1f)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Text(placeOf(h), style = T.strong.copy(fontSize = 13.sp), color = if (chosen) accent else K.champagne, maxLines = 1,
                    overflow = TextOverflow.Ellipsis, modifier = Modifier.weight(1f, fill = false))
                if (h.verified) {
                    Spacer(Modifier.width(4.dp))
                    Icon(Ic.verified, "تایید", tint = K.ok, modifier = Modifier.size(13.dp))
                }
            }
            Row(verticalAlignment = Alignment.CenterVertically) {
                CompositionLocalProvider(LocalLayoutDirection provides LayoutDirection.Ltr) {
                    Text(h.endpoint, style = T.small.copy(fontSize = 11.sp, textDirection = TextDirection.Ltr), color = K.rose, maxLines = 1)
                }
                Spacer(Modifier.width(8.dp))
                Text(lossLine(h), style = T.small.copy(fontSize = 10.sp), color = if (h.lossPct == 0) K.ok.copy(alpha = 0.8f) else K.warn,
                    maxLines = 1, overflow = TextOverflow.Ellipsis)
            }
        }
        Spacer(Modifier.width(8.dp))
        PingChip(h.pingMs)
    }
}
