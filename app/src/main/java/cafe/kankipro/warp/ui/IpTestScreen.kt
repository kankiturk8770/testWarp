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
import cafe.kankipro.warp.core.ZeroTrust

/**
 * «تست آی‌پی»: the one place every scanner lives. Two tabs, «عادی» and «گیمر», each one list (the
 * best 40 of its kind on this network), a country filter, the previous list back, and a bin.
 * Tapping a row makes it the gateway connect goes to first; a long press copies it.
 */
@Composable
internal fun IpTestScreen(options: Options, onOptions: (Options) -> Unit, onScan: (ScanJob, List<String>?) -> Unit) {
    val ctx = LocalContext.current
    val st by IpTest.state.collectAsState()
    LaunchedEffect(Unit) { IpTest.load(ctx) }
    var page by rememberSaveable { mutableStateOf(if (options.gamer) 1 else 0) }
    var normalProto by rememberSaveable { mutableStateOf(Proto.WG) }
    var listZ by rememberSaveable { mutableStateOf(false) }
    var importing by remember { mutableStateOf(false) }
    val launch = scanLauncher(onScan)
    val teamJoined = remember(st.lists) { ZeroTrust.team(ctx) != null }
    Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(horizontal = 16.dp)) {
        Row(Modifier.fillMaxWidth().padding(top = 14.dp, bottom = 12.dp), verticalAlignment = Alignment.CenterVertically) {
            Text("تست آی‌پی", style = T.title, color = K.champagne, modifier = Modifier.weight(1f))
            Icon(Ic.wifi, null, tint = K.rose, modifier = Modifier.size(16.dp))
            Spacer(Modifier.width(6.dp))
            Text(st.network.title, style = T.small, color = K.rose)
        }
        Segmented(listOf("عادی" to Ic.shield, "گیمر" to Ic.gamepad), page, if (page == 1) K.amber else K.gold) { page = it }
        Spacer(Modifier.height(14.dp))
        val category: Category
        val accent: Color
        if (page == 0) {
            accent = K.gold
            val job = { fast: Boolean -> ScanJob.normal(normalProto, options.transport, fast) }
            category = job(true).category
            PillRow(listOf(Proto.WG to "WG / Amnezia", Proto.H3 to "Masque H3", Proto.H2 to "Masque H2"), normalProto, accent, !st.running) { normalProto = it }
            Spacer(Modifier.height(10.dp))
            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                ActionButton("اسکن سریع", Ic.bolt, accent, filled = true, enabled = !st.running, modifier = Modifier.weight(1f)) { launch(job(true), null) }
                ActionButton("اسکن کامل", Ic.radar, accent, filled = false, enabled = !st.running, modifier = Modifier.weight(1f)) { launch(job(false), null) }
            }
        } else {
            accent = K.amber
            val t = options.gameTransport
            val zOk = teamJoined && t != Transport.MASQUE_H3
            if (!zOk) listZ = false
            category = ScanJob.gamer(t, listZ, fast = false).category
            PillRow(listOf(Transport.WIREGUARD to "WireGuard", Transport.AMNEZIA to "Amnezia", Transport.MASQUE_H3 to "Masque H3"), t, accent, !st.running) {
                onOptions(options.copy(gameTransport = it))
            }
            Spacer(Modifier.height(10.dp))
            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                ActionButton("اسکن عادی", Ic.radar, accent, filled = true, enabled = !st.running, modifier = Modifier.weight(1f)) {
                    listZ = false; launch(ScanJob.gamer(t, false, fast = false), null)
                }
                ActionButton("اسکن Z", Ic.lock, K.z, filled = true, enabled = !st.running && zOk, modifier = Modifier.weight(1f)) {
                    listZ = true; launch(ScanJob.gamer(t, true, fast = false), null)
                }
            }
            if (!zOk) {
                Spacer(Modifier.height(6.dp))
                Text(
                    if (!teamJoined) "اسکن Z بعد از ثبت Zero Trust (تنظیمات گیمر) فعال می‌شود" else "مسیر Z فقط برای WireGuard و Amnezia است",
                    style = T.small.copy(fontSize = 11.sp), color = K.rose,
                )
            } else {
                Spacer(Modifier.height(10.dp))
                PillRow(listOf(false to "لیست عادی", true to "لیست Z"), listZ, if (listZ) K.z else accent, true) { listZ = it }
            }
        }
        Spacer(Modifier.height(10.dp))
        Text("چسباندن آی‌پی از کانال", style = T.small.copy(fontSize = 12.sp), color = accent,
            modifier = Modifier.clip(RoundedCornerShape(8.dp)).clickable(enabled = !st.running) { importing = true }.padding(vertical = 4.dp))
        Spacer(Modifier.height(10.dp))
        ScanProgress(st, accent)
        Spacer(Modifier.height(12.dp))
        ServerList(
            hits = st.of(category), category = category, accent = accent, enabled = !st.running,
            hasBackup = category in st.backups,
            empty = if (page == 0) "هنوز خالی؛ «اسکن سریع» را بزن" else "هنوز خالی؛ «اسکن عادی» را بزن",
            onRestore = { IpTest.restoreBackup(ctx, category) },
            onClear = { IpTest.clear(ctx, category) },
        ) { hit -> choose(ctx, options, onOptions, category, hit) }
        Spacer(Modifier.height(24.dp))
    }
    if (importing) {
        val job = if (page == 0) ScanJob.normal(normalProto, options.transport, fast = false)
            else ScanJob.gamer(options.gameTransport, listZ && options.gameTransport != Transport.MASQUE_H3, fast = false)
        ImportDialog(job.proto, onClose = { importing = false }) { list -> importing = false; launch(job, list) }
    }
}

/**
 * Makes [hit] the gateway connect uses first: the top of its list, and for the normal user the
 * fixed IP of the protocol that reads that list (Amnezia or WireGuard, MASQUE H3, MASQUE H2).
 */
private fun choose(ctx: android.content.Context, options: Options, onOptions: (Options) -> Unit, c: Category, hit: WgScan.Hit) {
    IpTest.pick(ctx, c, hit)
    val t = when (c) {
        Category.NORMAL_WG -> if (options.transport == Transport.WIREGUARD) Transport.WIREGUARD else Transport.AMNEZIA
        Category.NORMAL_H3 -> Transport.MASQUE_H3
        Category.NORMAL_H2 -> Transport.MASQUE_H2
        else -> null
    }
    when {
        t != null -> {
            onOptions(options.copy(transport = t, pins = options.pins + (t to hit.endpoint), pinPing = options.pinPing + (t to hit.pingMs)))
            Toast.makeText(ctx, "دروازه‌ی ${t.title}: ${hit.endpoint}", Toast.LENGTH_SHORT).show()
        }
        c == Category.GAME_Z -> { onOptions(options.copy(gameZ = true)); Toast.makeText(ctx, "دروازه‌ی بازی (Z): ${hit.endpoint}", Toast.LENGTH_SHORT).show() }
        else -> Toast.makeText(ctx, "دروازه‌ی بازی: ${hit.endpoint}", Toast.LENGTH_SHORT).show()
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
            ) { Text(name, style = T.strong.copy(fontSize = 13.sp, textDirection = TextDirection.Ltr), color = if (on) accent else K.champagne, textAlign = TextAlign.Center) }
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

private val STAGES = listOf("کشف پورت", "اسکن گسترده", "سنجش دقیق", "تایید هسته")

/** The scan under way: its four stages as segments, the current one filling; then the numbers; tap «توقف». */
@Composable
internal fun ScanProgress(st: IpTest.State, accent: Color) {
    if (!st.running) {
        st.result?.let { Text(it, style = T.small.copy(fontSize = 12.sp), color = if (st.failed) K.ember else K.ok) }
        return
    }
    val job = st.job
    Column(
        Modifier.fillMaxWidth().clip(RoundedCornerShape(16.dp)).background(K.wine)
            .border(1.dp, accent.copy(alpha = 0.6f), RoundedCornerShape(16.dp)).padding(12.dp),
    ) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Column(Modifier.weight(1f)) {
                Text("مرحله‌ی ${fa(st.stage)}: ${STAGES[st.stage.coerceIn(0, 3)]}", style = T.strong.copy(fontSize = 14.sp), color = K.champagne)
                job?.let { Text("${it.tag} · ${if (it.fast) "سریع" else "کامل"}", style = T.small.copy(fontSize = 11.sp, textDirection = TextDirection.Ltr), color = K.rose) }
            }
            SmallButton("توقف", K.ember, true) { IpTest.cancel() }
        }
        Spacer(Modifier.height(10.dp))
        Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(4.dp)) {
            for (i in 0..3) {
                val frac = when {
                    i < st.stage -> 1f
                    i == st.stage && st.total > 0 -> st.done.toFloat() / st.total
                    else -> 0f
                }
                val anim by animateFloatAsState(frac.coerceIn(0f, 1f), tween(300), label = "seg")
                Box(Modifier.weight(1f).height(4.dp).clip(CircleShape).background(K.wineLine)) {
                    Box(Modifier.fillMaxWidth(anim).fillMaxHeight().background(if (i < st.stage) K.ok else accent))
                }
            }
        }
        Spacer(Modifier.height(10.dp))
        Row(Modifier.fillMaxWidth()) {
            Stat(Modifier.weight(1f), "پورت باز", if (st.stage == 0) "…" else if (st.openPorts.isEmpty()) "همه" else fa(st.openPorts.size))
            Stat(Modifier.weight(1f), "تست‌شده", "${fa(st.done)}/${fa(st.total)}")
            Stat(Modifier.weight(1f), "جواب", fa(st.answered))
            Stat(Modifier.weight(1f), "سالم", fa(st.healthy))
        }
        if (st.openPorts.isNotEmpty()) {
            Spacer(Modifier.height(6.dp))
            Text(st.openPorts.joinToString("  "), style = T.small.copy(fontSize = 11.sp, textDirection = TextDirection.Ltr), color = accent)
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
 * One sorted list (loss 0 → ping → jitter) with its toolbar: countries that slide sideways, the
 * previous list back, and a bin that asks first.
 */
@Composable
internal fun ServerList(
    hits: List<WgScan.Hit>, category: Category, accent: Color, enabled: Boolean, hasBackup: Boolean, empty: String,
    onRestore: () -> Unit, onClear: () -> Unit, onPick: (WgScan.Hit) -> Unit,
) {
    var cc by rememberSaveable(category) { mutableStateOf("") }
    var asking by remember { mutableStateOf(false) }
    val countries = IpTest.countries(hits)
    if (cc.isNotEmpty() && countries.none { it.first == cc }) cc = ""
    Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
        LazyRow(Modifier.weight(1f), horizontalArrangement = Arrangement.spacedBy(6.dp), contentPadding = PaddingValues(vertical = 2.dp)) {
            item { Chip("همه", hits.size, cc == "", accent) { cc = "" } }
            items(countries, key = { it.first }) { (code, n) ->
                Chip(listOfNotNull(flag(code), if (code == "??") "دیگر" else Colos.countryName(code)).joinToString(" "), n, cc == code, accent) { cc = code }
            }
        }
        if (hasBackup) ToolIcon(Ic.restore, "بازیابی بکاپ قبلی", K.champagne, enabled) { onRestore() }
        if (hits.isNotEmpty()) ToolIcon(Ic.trash, "حذف لیست این دسته", K.ember, enabled) { asking = true }
    }
    Spacer(Modifier.height(8.dp))
    val shown = IpTest.inCountry(hits, cc)
    if (shown.isEmpty()) {
        Text(empty, style = T.small.copy(fontSize = 12.sp), color = K.rose, textAlign = TextAlign.Center,
            modifier = Modifier.fillMaxWidth().clip(RoundedCornerShape(14.dp)).border(1.dp, K.wineLine, RoundedCornerShape(14.dp)).padding(16.dp))
    }
    val top = hits.firstOrNull()?.endpoint
    shown.forEach { h -> ServerRow(h, h.endpoint == top, category == Category.GAME_Z, accent, enabled) { onPick(h) } }
    if (asking) {
        AlertDialog(
            onDismissRequest = { asking = false },
            containerColor = K.wine,
            title = { Text("حذف لیست این دسته؟", style = T.strong, color = K.champagne) },
            text = { Text("${fa(hits.size)} دروازه پاک می‌شود؛ لیست قبلی به‌عنوان بکاپ می‌ماند.", style = T.small, color = K.rose) },
            confirmButton = { TextButton({ asking = false; onClear() }) { Text("حذف", style = T.strong, color = K.ember) } },
            dismissButton = { TextButton({ asking = false }) { Text("بستن", style = T.strong, color = K.champagne) } },
        )
    }
}

@Composable
private fun ToolIcon(icon: androidx.compose.ui.graphics.vector.ImageVector, label: String, color: Color, enabled: Boolean, onClick: () -> Unit) {
    Box(
        Modifier.padding(start = 4.dp).size(38.dp).clip(CircleShape).background(K.wine).border(1.dp, K.wineLine, CircleShape)
            .clickable(enabled = enabled, onClick = onClick),
        contentAlignment = Alignment.Center,
    ) { Icon(icon, label, tint = if (enabled) color else K.rose, modifier = Modifier.size(18.dp)) }
}

@Composable
private fun Chip(text: String, n: Int, on: Boolean, accent: Color, onClick: () -> Unit) {
    Row(
        Modifier.clip(RoundedCornerShape(18.dp)).background(if (on) accent else K.wine)
            .border(1.dp, if (on) accent else K.wineLine, RoundedCornerShape(18.dp))
            .clickable(onClick = onClick).padding(horizontal = 12.dp, vertical = 7.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Text(text, style = T.small.copy(fontSize = 12.sp), color = if (on) K.night else K.champagne)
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
internal fun ServerRow(h: WgScan.Hit, chosen: Boolean, z: Boolean, accent: Color, enabled: Boolean, onPick: () -> Unit) {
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
                Text(placeOf(h), style = T.strong.copy(fontSize = 14.sp), color = if (chosen) accent else K.champagne)
                CompositionLocalProvider(LocalLayoutDirection provides LayoutDirection.Ltr) {
                    Text(h.endpoint, style = T.small.copy(fontSize = 12.sp, textDirection = TextDirection.Ltr), color = K.rose)
                }
            }
            Box(Modifier.clip(RoundedCornerShape(10.dp)).background(pingColor(h.pingMs).copy(alpha = 0.16f)).padding(horizontal = 10.dp, vertical = 4.dp)) {
                Text("${h.pingMs} ms", style = T.strong.copy(fontSize = 14.sp, textDirection = TextDirection.Ltr), color = pingColor(h.pingMs))
            }
        }
        Spacer(Modifier.height(6.dp))
        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp)) {
            Text("افت ${fa(h.lossPct)}٪ · لرزش ${fa(h.jitterMs)}", style = T.small.copy(fontSize = 11.sp),
                color = if (h.lossPct == 0) K.ok else K.warn, modifier = Modifier.weight(1f))
            h.tag.ifBlank { null }?.let { Badge(it, if (z || it.startsWith("Z")) K.z else K.rose) }
            if (h.verified) {
                Row(Modifier.clip(RoundedCornerShape(8.dp)).background(K.ok.copy(alpha = 0.14f)).padding(horizontal = 6.dp, vertical = 1.dp),
                    verticalAlignment = Alignment.CenterVertically) {
                    Icon(Ic.check, null, tint = K.ok, modifier = Modifier.size(12.dp))
                    Spacer(Modifier.width(3.dp))
                    Text("تایید هسته", style = T.small.copy(fontSize = 10.sp), color = K.ok)
                }
            }
        }
    }
}

/** Paste what a channel posted: every «ip:port» in it (other words skipped) is tested like a scan. */
@Composable
internal fun ImportDialog(proto: Proto, onClose: () -> Unit, onGo: (List<String>) -> Unit) {
    val ctx = LocalContext.current
    var text by remember { mutableStateOf("") }
    val found = remember(text, proto) { IpTest.parseList(text, proto) }
    AlertDialog(
        onDismissRequest = onClose,
        containerColor = K.wine,
        title = { Text("آی‌پی از کانال", style = T.strong, color = K.champagne) },
        text = {
            Column {
                CompositionLocalProvider(LocalLayoutDirection provides LayoutDirection.Ltr) {
                    OutlinedTextField(
                        text, { text = it }, minLines = 4, maxLines = 8,
                        placeholder = { Text("162.159.192.7:2408\n188.114.97.3:1002\n…", color = K.rose.copy(alpha = 0.6f)) },
                        textStyle = T.small.copy(textDirection = TextDirection.Ltr, color = K.champagne),
                        colors = OutlinedTextFieldDefaults.colors(focusedBorderColor = K.gold, unfocusedBorderColor = K.wineLine, cursorColor = K.gold),
                        modifier = Modifier.fillMaxWidth(),
                    )
                }
                Spacer(Modifier.height(6.dp))
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Text(
                        if (found.isEmpty()) (if (proto == Proto.H2) "آی‌پی یا آی‌پی:پورت بچسبان" else "آی‌پی:پورت بچسبان (پورت لازم است)")
                        else "${fa(found.size)} آی‌پی:پورت پیدا شد",
                        style = T.small.copy(fontSize = 11.sp), color = if (found.isEmpty()) K.rose else K.ok, modifier = Modifier.weight(1f),
                    )
                    SmallButton("چسباندن", K.gold, true) {
                        val cm = ctx.getSystemService(android.content.Context.CLIPBOARD_SERVICE) as android.content.ClipboardManager
                        cm.primaryClip?.getItemAt(0)?.coerceToText(ctx)?.toString()?.let { text = if (text.isBlank()) it else text + "\n" + it }
                    }
                }
            }
        },
        confirmButton = {
            TextButton({ onGo(found) }, enabled = found.isNotEmpty()) {
                Text("تست و ذخیره", style = T.strong, color = if (found.isNotEmpty()) K.gold else K.rose)
            }
        },
        dismissButton = { TextButton(onClose) { Text("بستن", style = T.strong, color = K.champagne) } },
    )
}
