package cafe.kankipro.warp.ui

import android.widget.Toast
import androidx.compose.foundation.ExperimentalFoundationApi
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.combinedClickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.RowScope
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.LazyRow
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.Icon
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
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
import androidx.compose.ui.draw.drawBehind
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalLayoutDirection
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextDirection
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.LayoutDirection
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import cafe.kankipro.warp.core.Category
import cafe.kankipro.warp.core.Colos
import cafe.kankipro.warp.core.ConfExport
import cafe.kankipro.warp.core.EndpointPools
import cafe.kankipro.warp.core.EndpointStore
import cafe.kankipro.warp.core.Engine
import cafe.kankipro.warp.core.Err
import cafe.kankipro.warp.core.IpTest
import cafe.kankipro.warp.core.NetKind
import cafe.kankipro.warp.core.Options
import cafe.kankipro.warp.core.Phase
import cafe.kankipro.warp.core.Proto
import cafe.kankipro.warp.core.ReserveHit
import cafe.kankipro.warp.core.Route
import cafe.kankipro.warp.core.ScanEta
import cafe.kankipro.warp.core.ScanJob
import cafe.kankipro.warp.core.WgScan
import cafe.kankipro.warp.core.ZeroTrust

/** What a key of «مدیریت مخزن» opens. */
private enum class Tool { IMPORT, ZIP, TXT, RANGES }

/**
 * «تست آی‌پی»: the protocol (AWG and WG share a list; Z-Core switches to the Zero Trust pools), the two
 * scans, one line with what is saved, then the list itself. Everything else that can be done with a
 * list (in, out, ranges, back, delete) is in the «مدیریت مخزن» sheet.
 */
@Composable
internal fun IpTestScreen(
    options: Options, onOptions: (Options) -> Unit, onScan: (ScanJob, List<String>?) -> Unit, onReserve: () -> Unit = {},
    /** A server picked or added: connect to it now. */
    onConnectNow: () -> Unit = {},
) {
    val ctx = LocalContext.current
    val st by IpTest.state.collectAsState()
    val conn by Engine.state.collectAsState()
    LaunchedEffect(Unit) { IpTest.load(ctx) }
    var managing by rememberSaveable { mutableStateOf(false) }
    var tool by remember { mutableStateOf<Tool?>(null) }
    var configOf by remember { mutableStateOf<String?>(null) }
    val launch = scanLauncher(onScan)
    val category = Category.of(options)
    val accent = if (options.zRoute) K.zText else K.link
    val blocked = category.route == Route.ZERO_TRUST && category.proto != Proto.WG && ZeroTrust.masqueFile(ctx) == null
    val hits = st.of(category)
    val reserve = st.reserveOf(category)
    val chosen = st.chosen(category)
    Column(Modifier.fillMaxSize()) {
        Column(Modifier.padding(horizontal = 16.dp)) {
            Row(Modifier.fillMaxWidth().heightIn(min = 56.dp), verticalAlignment = Alignment.CenterVertically) {
                Text("تست آی‌پی", style = T.title, color = K.text, maxLines = 1)
                Spacer(Modifier.width(9.dp))
                NetPill(st.network)
                Spacer(Modifier.weight(1f))
                SmallButton("مدیریت مخزن", accent, icon = Ic.shelves) { managing = true }
            }
            ProtoBar(options, !st.running, onOptions)
            Spacer(Modifier.height(10.dp))
            ScanBar(st, category, blocked, launch)
            Spacer(Modifier.height(8.dp))
            Row(Modifier.fillMaxWidth().heightIn(min = 36.dp), verticalAlignment = Alignment.CenterVertically) {
                Text("${hits.size} برتر · ${reserve.size} مخزن", style = T.small, color = K.dim, maxLines = 1,
                    modifier = Modifier.clip(PillShape).background(K.row).padding(horizontal = 13.dp, vertical = 7.dp))
                Spacer(Modifier.weight(1f))
                if (reserve.isNotEmpty()) SmallButton("اتصال از مخزن", K.okText, !st.running, icon = Ic.power, onClick = onReserve)
            }
            if (blocked) { Spacer(Modifier.height(6.dp)); Badge("ERR: ${Err.Z_MASQUE_NO_CERT}", K.warn, code = true) }
            Spacer(Modifier.height(10.dp))
        }
        ServerList(st, category, hits, reserve, chosen, conn.gateway.takeIf { conn.phase == Phase.RUNNING }, accent, !st.running, Modifier.weight(1f)) { hit ->
            IpTest.pick(ctx, category, hit.endpoint)
            Toast.makeText(ctx, hit.endpoint, Toast.LENGTH_SHORT).show()
        }
    }
    if (managing) PoolSheet(
        category, hits.size, reserve.size, enabled = !st.running, hasBackup = category in st.backups, hasChosen = chosen != null,
        rangesOn = st.ranges[category]?.size ?: 0, onClose = { managing = false },
        onImport = { managing = false; tool = Tool.IMPORT }, onZip = { managing = false; tool = Tool.ZIP },
        onConfig = { managing = false; chosen?.let { ep -> if (category.proto == Proto.WG) copyWgConf(ctx, options, category, ep) else configOf = ep } },
        onRanges = { managing = false; tool = Tool.RANGES }, onTxt = { managing = false; tool = Tool.TXT },
        onRestore = { managing = false; IpTest.restoreBackup(ctx, category) },
        onClear = { managing = false; IpTest.clear(ctx, category) },
    )
    when (tool) {
        // a friend's keyless MASQUE share names its own list (H2 / H3, personal / Z): that one, with this phone's account
        Tool.IMPORT -> ImportSheet(category, enabled = !st.running, onClose = { tool = null },
            onTest = { c, list -> tool = null; launch(ScanJob.of(c, fast = false), list) },
            onAdd = { c, list ->
                tool = null
                IpTest.addDirect(ctx, c, list, front = true)
                // the first one added becomes the server connect goes to, then connect
                list.firstOrNull()?.let { ep -> IpTest.pick(ctx, c, ep); if (c == category) onConnectNow() }
            })
        Tool.TXT -> TxtExportSheet(category, st.network, hits, reserve, onClose = { tool = null })
        Tool.ZIP -> ExportSheet(options, category, hits, onClose = { tool = null })
        Tool.RANGES -> KSheet("رنج‌های اسکن", { tool = null }, badge = { Badge(listName(category), accent) }) {
            RangeBody(category, st.ranges[category].orEmpty(), accent, enabled = !st.running) { IpTest.setRanges(ctx, category, it); tool = null }
        }
        null -> Unit
    }
    configOf?.let { ep -> MasqueConfigSheet(options, category, ep, onClose = { configOf = null }) }
}

/** «کپی کانفیگ» of a WireGuard list: the chosen server's .conf (AmneziaVPN for AWG) with this phone's key. */
private fun copyWgConf(ctx: android.content.Context, o: Options, c: Category, endpoint: String) {
    val spec = ConfExport.specFor(ctx, o, c)
    if (spec == null) { Toast.makeText(ctx, "اکانت این دسته نیست", Toast.LENGTH_SHORT).show(); return }
    copy(ctx, ConfExport.render(spec.wg, endpoint, spec.format, spec.dns))
    Engine.note("config ${c.tag}: ${spec.format.name.lowercase()} .conf of $endpoint copied")
}

/** The network the lists on screen belong to. */
@Composable
private fun NetPill(net: NetKind) {
    Row(Modifier.clip(PillShape).background(K.row).padding(horizontal = 10.dp, vertical = 5.dp), verticalAlignment = Alignment.CenterVertically) {
        Icon(if (net == NetKind.WIFI) Ic.wifi else Ic.signal, null, tint = K.dim, modifier = Modifier.size(13.dp))
        Spacer(Modifier.width(5.dp))
        Text(if (net == NetKind.WIFI) net.title else "دیتا", style = T.tiny, color = K.dim, maxLines = 1)
    }
}

/** «اسکن سریع» and «اسکن کامل»; the one that runs fills as it goes, with its percent. */
@Composable
private fun ScanBar(st: IpTest.State, category: Category, blocked: Boolean, launch: (ScanJob, List<String>?) -> Unit) {
    val mine = st.running && st.about(category)
    val percent = (st.progress * 100).toInt().coerceIn(0, 100)
    val fast = mine && st.job?.fast == true
    val full = mine && st.job?.fast == false
    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
        PrimaryButton(if (fast) "سریع · " + ltr("$percent%") else "اسکن سریع", Ic.bolt, Modifier.weight(1.25f), enabled = !st.running && !blocked, progress = if (fast) st.progress else null) {
            launch(ScanJob.of(category, fast = true), null)
        }
        if (full) PrimaryButton("کامل · " + ltr("$percent%"), Ic.radar, Modifier.weight(1f), enabled = false, progress = st.progress) {}
        else TonalButton("اسکن کامل", Ic.radar, Modifier.weight(1f), !st.running && !blocked) { launch(ScanJob.of(category, fast = false), null) }
    }
}

/**
 * «مدیریت مخزن»: the seven things that can be done with this list, in three groups; each one tap away,
 * the one that cannot be undone asked first.
 */
@Composable
internal fun PoolSheet(
    c: Category, top: Int, reserve: Int, enabled: Boolean, hasBackup: Boolean, hasChosen: Boolean, rangesOn: Int, onClose: () -> Unit,
    onImport: () -> Unit, onZip: () -> Unit, onConfig: () -> Unit, onRanges: () -> Unit, onTxt: () -> Unit, onRestore: () -> Unit, onClear: () -> Unit,
) {
    var asking by remember { mutableStateOf(false) }
    val any = top + reserve > 0
    val all = EndpointPools.pools(c.route, c.proto).size
    val filtered = rangesOn in 1 until all
    KSheet("مدیریت مخزن", onClose, subtitle = "$top برتر · $reserve مخزن", badge = { Badge(listName(c), K.link) }) {
        Section("ورود و منابع") {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    ToolKey(Modifier.weight(1f), Ic.inbox, "ورود", "فایل یا متن آی‌پی‌ها", enabled, onClick = onImport)
                    ToolKey(Modifier.weight(1f), Ic.download, "ZIP", "تا 10 کانفیگ آماده", enabled && top > 0 && ConfExport.exportable(c), onClick = onZip)
                }
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    ToolKey(Modifier.weight(1f), Ic.copy, "کانفیگ", "کپی سرور انتخابی", enabled && hasChosen, onClick = onConfig)
                    ToolKey(Modifier.weight(1f), Ic.crown, "رنج‌ها", if (filtered) "$rangesOn از $all روشن" else "همه روشن", enabled, if (filtered) K.warn else K.link, onClick = onRanges)
                }
            }
        }
        Section("پشتیبان") {
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                ToolKey(Modifier.weight(1f), Ic.file, "خروجی " + ltr(".txt"), "ذخیره و اشتراک", enabled && any, onClick = onTxt)
                ToolKey(Modifier.weight(1f), Ic.restore, "بازگردانی", "لیست قبلی", enabled && hasBackup, onClick = onRestore)
            }
        }
        Section("عملیات حساس") { ToolKey(Modifier.fillMaxWidth(), Ic.trash, "حذف", "این لیست و مخزنش", enabled && any, K.badText) { asking = true } }
    }
    if (asking) ConfirmDialog("حذف لیست و مخزن؟", "$top برتر · $reserve مخزن", "حذف", no = "بستن", onClose = { asking = false }, onYes = onClear)
}

/** One key of «مدیریت مخزن»: an icon, its short name and what it does. */
@Composable
private fun ToolKey(modifier: Modifier, icon: ImageVector, label: String, about: String, enabled: Boolean, color: Color = K.link, onClick: () -> Unit) {
    Row(
        modifier.heightIn(min = 60.dp).tap(enabled, onClick = onClick).background(if (color == K.badText && enabled) K.bad.copy(alpha = 0.10f) else K.row).padding(horizontal = 12.dp)
            .semantics { contentDescription = label },
        verticalAlignment = Alignment.CenterVertically,
    ) {
        val ink = if (enabled) color else K.dim.copy(alpha = OFF)
        Box(Modifier.size(34.dp).clip(InnerShape).background(ink.copy(alpha = 0.13f)), contentAlignment = Alignment.Center) { Icon(icon, null, tint = ink, modifier = Modifier.size(18.dp)) }
        Spacer(Modifier.width(10.dp))
        Column(Modifier.weight(1f)) {
            Text(label, style = T.strong.copy(fontSize = 13.sp, textDirection = TextDirection.Content, textAlign = TextAlign.Right), color = when { !enabled -> K.dim.copy(alpha = OFF); color == K.badText -> color; else -> K.text }, maxLines = 1, modifier = Modifier.fillMaxWidth())
            Text(about, style = T.tiny.copy(fontSize = 10.5.sp), color = K.dim.copy(alpha = if (enabled) 1f else OFF), maxLines = 1, overflow = TextOverflow.Ellipsis)
        }
    }
}

/**
 * The ranges of the active list's pool, each with a box (all on by default); a scan covers only the
 * ones left on, each on every port of the pool. At least one stays on.
 */
@Composable
internal fun RangeBody(c: Category, on: List<String>, accent: Color, enabled: Boolean, onSave: (List<String>) -> Unit) {
    val pools = EndpointPools.pools(c.route, c.proto)
    var picked by remember(c, on) { mutableStateOf(on.ifEmpty { pools.map { it.cidr } }.toSet()) }
    Row(Modifier.fillMaxWidth().padding(bottom = 8.dp), Arrangement.SpaceBetween, Alignment.CenterVertically) {
        Text(ltr("${pools.firstOrNull()?.ports?.size ?: 0} ports"), style = T.code, color = K.dim)
        Text("${picked.size}/${pools.size}", style = T.num, color = accent)
    }
    Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
        pools.forEach { p ->
            val sel = p.cidr in picked
            Row(
                Modifier.fillMaxWidth().clip(InnerShape).background(if (sel) accent.copy(alpha = 0.12f) else K.row)
                    .clickable(enabled = enabled && !(sel && picked.size == 1)) { picked = if (sel) picked - p.cidr else picked + p.cidr }
                    .heightIn(min = 46.dp).padding(horizontal = 12.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                CheckMark(sel)
                Spacer(Modifier.width(12.dp))
                Text(p.cidr, style = T.code.copy(fontSize = 13.sp, textAlign = TextAlign.Right), color = if (sel) K.text else K.dim, modifier = Modifier.weight(1f))
            }
        }
    }
    Spacer(Modifier.height(14.dp))
    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
        PrimaryButton("ذخیره", Ic.check, Modifier.weight(1f), enabled) { onSave(picked.toList()) }
        TonalButton("همه", Ic.restore, Modifier.weight(1f), enabled) { picked = pools.map { it.cidr }.toSet() }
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
    waiting?.let { (job, list) -> ConfirmDialog("اتصال برقرار است", "", "قطع و اسکن", no = "بستن", onClose = { waiting = null }) { onScan(job, list) } }
    return { job, list ->
        if (conn.phase == Phase.RUNNING || conn.phase == Phase.CONNECTING) waiting = job to list else onScan(job, list)
    }
}

/** The three stages of every scan, as the bar names them. */
internal val STAGES = mapOf(1 to "کشف", 2 to "پایداری", 3 to "تایید هسته")

/** «مرحله 2: پایداری». */
internal fun stageTitle(stage: Int): String = "مرحله ${fa(stage.coerceIn(1, 3))}: ${STAGES[stage.coerceIn(1, 3)]}"

/** «01:40 مانده», or «…» before the scan knows. */
internal fun etaText(seconds: Int): String = if (seconds < 0) "…" else ltr(ScanEta.clock(seconds)) + " مانده"

/**
 * The scan under way: the stage by name, one bar over all three stages with its percent, the time
 * left, the healthy gateways found so far, and «توقف», which keeps and saves what was found.
 */
@Composable
internal fun ScanProgress(st: IpTest.State, accent: Color, category: Category) {
    // only this list's scan and result: another category's numbers never show here
    if (!st.about(category)) return
    if (!st.running) {
        st.result?.let { Note(it, if (st.failed) K.badText else K.okText) }
        return
    }
    Column(Modifier.fillMaxWidth().panel().padding(12.dp)) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Column(Modifier.weight(1f)) {
                Text(if (st.stage in 1..3) stageTitle(st.stage) else "آماده‌سازی", style = T.strong.copy(fontSize = 14.sp), color = K.text, maxLines = 1, overflow = TextOverflow.Ellipsis)
                st.job?.let { Text(rtl(ltr(it.tag) + " · " + if (it.fast) "سریع" else "کامل"), style = T.tiny, color = K.dim, maxLines = 1) }
            }
            SmallButton(if (st.stopping) "در حال ذخیره" else "توقف", K.badText, !st.stopping, icon = Ic.stop) { IpTest.stop() }
        }
        Spacer(Modifier.height(10.dp))
        ProgressLine(st.progress)
        Spacer(Modifier.height(7.dp))
        Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
            Text("${(st.progress * 100).toInt().coerceIn(0, 100)}%", style = T.num.copy(fontSize = 13.sp), color = accent)
            Spacer(Modifier.width(9.dp))
            Text("${fa(st.foundSoFar)} ${if (st.stage >= 2) "سالم" else "زنده"} پیدا شد", style = T.small, color = K.okText,
                modifier = Modifier.weight(1f), maxLines = 1, overflow = TextOverflow.Ellipsis)
            Text(etaText(st.etaS), style = T.small, color = K.text, maxLines = 1)
        }
        Spacer(Modifier.height(10.dp))
        Row(Modifier.fillMaxWidth()) {
            Count(Modifier.weight(1f), "تست‌شده", st.tested)
            Count(Modifier.weight(1f), "زنده", minOf(st.answered, st.tested))
            Count(Modifier.weight(1f), "سالم", st.healthy)
            Count(Modifier.weight(1f), "تایید", st.verified)
        }
        if (st.openPorts.isNotEmpty()) {
            Spacer(Modifier.height(8.dp))
            Row(verticalAlignment = Alignment.CenterVertically) {
                Text("پورت‌های پاسخ‌داده", style = T.tiny, color = K.dim)
                Spacer(Modifier.width(8.dp))
                Text(st.openPorts.joinToString("  "), style = T.code, color = accent, maxLines = 1, overflow = TextOverflow.Ellipsis)
            }
        }
    }
}

@Composable
private fun Count(modifier: Modifier, label: String, value: Int) {
    Column(modifier, horizontalAlignment = Alignment.CenterHorizontally) {
        Text(fa(value), style = T.num.copy(fontSize = 15.sp), color = K.text)
        Text(label, style = T.tiny.copy(fontSize = 10.5.sp), color = K.dim)
    }
}

private const val RESERVE_SHOWN = 30

/**
 * The live list: the scan's progress or its result, the countries, the top 50 sorted (loss 0 → ping →
 * jitter) with the server connect goes to first, then the reserve pool behind one line (fastest first).
 */
@Composable
internal fun ServerList(
    st: IpTest.State, category: Category, hits: List<WgScan.Hit>, reserve: List<ReserveHit>, chosen: String?, live: String?, accent: Color, enabled: Boolean,
    modifier: Modifier = Modifier, onPick: (WgScan.Hit) -> Unit,
) {
    val ctx = LocalContext.current
    var cc by rememberSaveable(category) { mutableStateOf("") }
    // the top 50 empty but the reserve not: the reserve itself is the list
    val fromReserve = hits.isEmpty() && reserve.isNotEmpty()
    var showReserve by rememberSaveable(category) { mutableStateOf(false) }
    val countries = remember(hits) { IpTest.countries(hits) }
    if (cc.isNotEmpty() && countries.none { it.first == cc }) cc = ""
    val shown = remember(hits, reserve, cc, chosen, live) {
        (if (fromReserve) IpTest.shown(hits, reserve).take(RESERVE_SHOWN) else IpTest.inCountry(hits, cc))
            // the connected server, then the one connect goes to first, sit on top of the list
            .sortedBy { if (it.endpoint == live) 0 else if (it.endpoint == chosen) 1 else 2 }
    }
    Column(modifier.fillMaxWidth()) {
        if (hits.isNotEmpty()) {
            LazyRow(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp), contentPadding = PaddingValues(horizontal = 16.dp)) {
                item { Chip("همه", cc == "", count = hits.size, color = accent) { cc = "" } }
                items(countries, key = { it.first }) { (code, n) ->
                    Chip(listOfNotNull(flag(code), if (code == "??") "دیگر" else Colos.countryName(code)).joinToString(" "), cc == code, count = n, color = accent) { cc = code }
                }
            }
            Spacer(Modifier.height(8.dp))
        }
        LazyColumn(Modifier.fillMaxWidth().weight(1f), contentPadding = PaddingValues(start = 16.dp, end = 16.dp, bottom = 16.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
            if (st.about(category) && (st.running || st.result != null)) item(key = "scan") { ScanProgress(st, accent, category) }
            if (fromReserve) item(key = "title") { Text("مخزن · سریع‌ترین اول", style = T.tiny, color = K.okText) }
            else if (shown.isEmpty() && !st.running) item(key = "empty") {
                Column(Modifier.fillMaxWidth().padding(vertical = 44.dp), horizontalAlignment = Alignment.CenterHorizontally) {
                    Icon(Ic.radar, null, tint = K.muted, modifier = Modifier.size(34.dp))
                    Spacer(Modifier.height(10.dp))
                    Text("لیست خالی است؛ یک اسکن بزن", style = T.small, color = K.dim)
                }
            }
            items(shown, key = { it.endpoint }) { h -> ServerRow(h, h.endpoint == chosen, accent, enabled, h.endpoint == live) { onPick(h) } }
            if (reserve.isNotEmpty() && !fromReserve) {
                item(key = "reserve") {
                    Row(
                        Modifier.fillMaxWidth().padding(top = 6.dp).clip(InnerShape).background(K.surface).clickable { showReserve = !showReserve }.heightIn(min = 46.dp).padding(horizontal = 12.dp),
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Icon(Ic.shelves, null, tint = K.okText, modifier = Modifier.size(17.dp))
                        Spacer(Modifier.width(9.dp))
                        Text("مخزن · ${reserve.size}", style = T.strong.copy(fontSize = 13.sp), color = K.text, modifier = Modifier.weight(1f))
                        Icon(if (showReserve) Ic.up else Ic.down, null, tint = K.dim, modifier = Modifier.size(18.dp))
                    }
                }
                if (showReserve) {
                    items(reserve.take(RESERVE_SHOWN), key = { "r:" + it.endpoint }) { r -> ReserveRow(r) { copy(ctx, r.endpoint) } }
                    if (reserve.size > RESERVE_SHOWN) item(key = "more") { Text("+${fa(reserve.size - RESERVE_SHOWN)}", style = T.num.copy(fontSize = 12.sp), color = K.dim) }
                }
            }
        }
    }
}

/** One reserve gateway, laid out as a server row; a long press copies it. */
@OptIn(ExperimentalFoundationApi::class)
@Composable
private fun ReserveRow(r: ReserveHit, onCopy: () -> Unit) {
    val place = if (r.colo.isNotBlank()) listOfNotNull(flag(r.country), Colos.NAMES[r.colo] ?: r.colo).joinToString(" ")
        else "رنج " + ltr(IpTest.range(r.endpoint) + ".x")
    val known = r.rttMs < EndpointStore.UNMEASURED_RTT
    RowFrame(Modifier.combinedClickable(onClick = {}, onLongClick = onCopy), K.row) {
        RowText(place, r.endpoint, if (known) "زنده" else "بدون سنجش", K.text, if (known) K.okText else K.dim, verified = false, live = false, modifier = Modifier.weight(1f))
        Spacer(Modifier.width(8.dp))
        PingChip(r.rttMs)
    }
}

/** A row's tone; [bar] a line of light on its right edge (the connected server). */
@Composable
private fun RowFrame(modifier: Modifier, fill: Color, bar: Color? = null, content: @Composable RowScope.() -> Unit) {
    val rtl = LocalLayoutDirection.current == LayoutDirection.Rtl
    Row(
        Modifier.fillMaxWidth().clip(InnerShape).background(fill).then(if (bar == null) Modifier else Modifier.drawBehind {
            val w = 3.5.dp.toPx()
            drawRect(bar, Offset(if (rtl) size.width - w else 0f, 0f), Size(w, size.height))
        }).then(modifier).heightIn(min = 58.dp).padding(horizontal = 12.dp, vertical = 7.dp),
        verticalAlignment = Alignment.CenterVertically, content = content,
    )
}

/**
 * The right side of a server row: flag, city and a green check on the first line; ip:port and the loss
 * and jitter, each in its own left-to-right piece with room between them, on the second.
 */
@Composable
private fun RowText(place: String, endpoint: String, metric: String, placeColor: Color, metricColor: Color, verified: Boolean, live: Boolean, modifier: Modifier) {
    Column(modifier, verticalArrangement = Arrangement.spacedBy(1.dp)) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Text(place, style = T.strong.copy(fontSize = 13.sp), color = placeColor, maxLines = 1, overflow = TextOverflow.Ellipsis, modifier = Modifier.weight(1f, fill = false))
            if (verified) {
                Spacer(Modifier.width(5.dp))
                Icon(Ic.verified, "تایید", tint = K.okText, modifier = Modifier.size(13.dp))
            }
            if (live) {
                Spacer(Modifier.width(7.dp))
                Row(Modifier.clip(PillShape).background(K.ok.copy(alpha = 0.18f)).padding(start = 3.dp, end = 9.dp), verticalAlignment = Alignment.CenterVertically) {
                    GlowDot(K.okText)
                    Text("اتصال واقعی", style = T.tiny.copy(fontSize = 10.5.sp), color = K.okText, maxLines = 1)
                }
            }
        }
        Row(verticalAlignment = Alignment.CenterVertically) {
            Text(endpoint, style = T.code, color = K.dim, maxLines = 1, overflow = TextOverflow.Ellipsis, modifier = Modifier.weight(1f, fill = false))
            Spacer(Modifier.width(10.dp))
            Text(metric, style = T.tiny.copy(fontSize = 10.5.sp, textDirection = TextDirection.Content, fontFeatureSettings = "tnum"), color = metricColor, maxLines = 1, softWrap = false)
        }
    }
}

/** «🇩🇪 فرانکفورت», or the range when no city is known yet («162.159.198.x»). */
internal fun placeOf(h: WgScan.Hit): String =
    if (h.colo.isNotBlank()) listOfNotNull(flag(h.country), Colos.NAMES[h.colo] ?: h.colo).joinToString(" ")
    else "رنج " + ltr("${IpTest.range(h.endpoint)}.x")

/**
 * One server: flag and city over ip:port, loss and jitter, a small check when our core carried a request
 * through it, and its ping. The chosen one is tinted; the one connected now ([live]) is emerald with a bar
 * and «اتصال واقعی»; a long press copies the address.
 */
@OptIn(ExperimentalFoundationApi::class)
@Composable
internal fun ServerRow(h: WgScan.Hit, chosen: Boolean, accent: Color, enabled: Boolean, live: Boolean = false, onPick: () -> Unit) {
    val ctx = LocalContext.current
    RowFrame(
        Modifier.combinedClickable(enabled = enabled, onClick = onPick, onLongClick = { copy(ctx, h.endpoint) }),
        when { live -> K.ok.copy(alpha = 0.13f); chosen -> accent.copy(alpha = 0.15f); else -> K.row }, bar = if (live) K.ok else if (chosen) accent else null,
    ) {
        RowText(placeOf(h), h.endpoint, lossLine(h), when { live -> K.okText; chosen -> accent; else -> K.text },
            when { h.unmeasured -> K.dim; h.lossPct == 0 -> K.okText; else -> K.warn }, h.verified, live, Modifier.weight(1f))
        Spacer(Modifier.width(8.dp))
        PingChip(h.pingMs)
    }
}
