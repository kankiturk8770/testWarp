package cafe.kankipro.warp.ui

import android.widget.Toast
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.foundation.layout.widthIn
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.OutlinedTextFieldDefaults
import androidx.compose.material3.Text
import androidx.compose.material3.rememberModalBottomSheetState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalLayoutDirection
import androidx.compose.ui.text.style.TextDirection
import androidx.compose.ui.unit.LayoutDirection
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import cafe.kankipro.warp.core.Category
import cafe.kankipro.warp.core.ConfExport
import cafe.kankipro.warp.core.Engine
import cafe.kankipro.warp.core.IpTest
import cafe.kankipro.warp.core.Kanki
import cafe.kankipro.warp.core.ListShare
import cafe.kankipro.warp.core.MasqueShare
import cafe.kankipro.warp.core.NetKind
import cafe.kankipro.warp.core.ReserveHit
import cafe.kankipro.warp.core.Options
import cafe.kankipro.warp.core.Proto
import cafe.kankipro.warp.core.Route
import cafe.kankipro.warp.core.WgScan
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.time.LocalDateTime

/** The short name of list [c] in a sheet's title: «AWG / WG», «M-H3», «Z-Core · AWG / WG». */
internal fun listName(c: Category): String = listOfNotNull(
    if (c.route == Route.ZERO_TRUST) "Z-Core" else null,
    when (c.proto) { Proto.WG -> "AWG / WG"; Proto.H3 -> "M-H3"; Proto.H2 -> "M-H2" },
).joinToString(" · ")

/**
 * «ورود آی‌پی»: a .txt file picked on the phone (OpenDocument: no storage permission), or text pasted
 * from the clipboard or a channel post. Every IPv4:port and [IPv6]:port in it is found (comments,
 * emoji and Persian words skipped, doubles once); only those of list [c]'s pool are used, and the
 * others are counted by the pool they belong to, so pools never mix. «تست واقعی و ذخیره در لیست» runs
 * stage 2 (three rounds) and stage 3 (our core) on them; «افزودن فوری و اتصال» puts them on top
 * unmeasured and connects with the first.
 */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
internal fun ImportSheet(c0: Category, enabled: Boolean, onClose: () -> Unit, onTest: (Category, List<String>) -> Unit, onAdd: (Category, List<String>) -> Unit) {
    val ctx = LocalContext.current
    val scope = rememberCoroutineScope()
    var text by remember { mutableStateOf("") }
    var fileName by remember { mutableStateOf<String?>(null) }
    // a friend's keyless MASQUE share («#kanki-h2-normal») goes to the list it names, used with this phone's own account
    val shared = remember(text) { MasqueShare.parseFriend(text) }
    val c = remember(shared, c0) { shared.firstOrNull()?.let { MasqueShare.categoryFor(it) } ?: c0 }
    val found = remember(text, c) { IpTest.parseList(text, c.proto) }
    val (inside, outside) = remember(found, c) { IpTest.splitForCategory(c, found) }
    val foreign = remember(outside, c) { IpTest.foreign(c, outside) }
    val pick = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        if (uri == null) return@rememberLauncherForActivityResult
        scope.launch {
            val r = runCatching {
                withContext(Dispatchers.IO) {
                    ctx.contentResolver.openInputStream(uri)?.use { ListShare.readCapped(it) } ?: error("no stream")
                }
            }
            r.onSuccess { bytes ->
                text = ListShare.decode(bytes)
                fileName = uri.lastPathSegment?.substringAfterLast('/') ?: "file.txt"
                Engine.note("import: read ${bytes.size} bytes from ${fileName}")
            }.onFailure { Toast.makeText(ctx, "فایل خوانده نشد: ${it.message}", Toast.LENGTH_LONG).show() }
        }
    }
    ModalBottomSheet(onDismissRequest = onClose, sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true), containerColor = K.night, shape = SheetShape, dragHandle = { SheetHandle() }, modifier = Modifier.border(1.dp, K.edge, SheetShape)) {
        Column(Modifier.fillMaxWidth().verticalScroll(rememberScrollState()).padding(horizontal = 16.dp).padding(bottom = 24.dp)) {
            ImportBody(c, text, { text = it; fileName = null }, fileName, found.size, inside.size, foreign, enabled, friend = shared.isNotEmpty(),
                onFile = { pick.launch(arrayOf("text/plain", "text/*", "application/octet-stream")) },
                onPaste = {
                    val cm = ctx.getSystemService(android.content.Context.CLIPBOARD_SERVICE) as android.content.ClipboardManager
                    cm.primaryClip?.getItemAt(0)?.coerceToText(ctx)?.toString()?.let { text = if (text.isBlank()) it else text + "\n" + it }
                },
                onTest = { onTest(c, inside) }, onAdd = { onAdd(c, inside) })
        }
    }
}

/** What the sheet shows (also drawn alone in the screenshots, without the sheet's window). */
@Composable
internal fun ImportBody(
    c: Category, text: String, onText: (String) -> Unit, fileName: String?, found: Int, inside: Int, foreign: Map<String, Int>, enabled: Boolean,
    onFile: () -> Unit, onPaste: () -> Unit, onTest: () -> Unit, onAdd: () -> Unit,
    /** The text is a friend's keyless MASQUE share. */
    friend: Boolean = false,
) {
    Text("ورود آی‌پی", style = T.strong, color = K.champagne)
    Text(listName(c), style = T.small.copy(fontSize = 11.sp), color = K.rose)
    if (friend) Text("کانفیگ بدون کلید · با کلید همین گوشی", style = T.small.copy(fontSize = 11.sp), color = K.ok)
    Spacer(Modifier.height(10.dp))
    ActionButton("فایل " + ltr(".txt"), Ic.file, K.gold, filled = true, enabled = enabled, modifier = Modifier.fillMaxWidth(), onClick = onFile)
    fileName?.let {
        Spacer(Modifier.height(4.dp))
        Text("فایل: " + ltr(it), style = T.small.copy(fontSize = 11.sp), color = K.ok, maxLines = 1)
    }
    Spacer(Modifier.height(8.dp))
    Row(verticalAlignment = Alignment.CenterVertically) {
        Text("متن", style = T.small.copy(fontSize = 12.sp), color = K.rose, modifier = Modifier.weight(1f))
        SmallButton("چسباندن", K.gold, enabled, onClick = onPaste)
    }
    Spacer(Modifier.height(6.dp))
    CompositionLocalProvider(LocalLayoutDirection provides LayoutDirection.Ltr) {
        OutlinedTextField(
            text, onText, minLines = 4, maxLines = 8,
            placeholder = { Text("162.159.192.7:2408\n[2606:4700:d0::a29f:c001]:2408\n…", color = K.rose.copy(alpha = 0.6f)) },
            textStyle = T.small.copy(textDirection = TextDirection.Ltr, color = K.champagne),
            colors = OutlinedTextFieldDefaults.colors(focusedBorderColor = K.gold, unfocusedBorderColor = K.wineLine, cursorColor = K.gold),
            modifier = Modifier.fillMaxWidth(),
        )
    }
    Spacer(Modifier.height(8.dp))
    Text(
        when {
            found == 0 -> if (c.proto == Proto.H2) "IP یا IP:Port" else "IP:Port"
            foreign.isEmpty() -> "${fa(found)} معتبر"
            else -> "${fa(found)} معتبر · ${fa(inside)} در این استخر"
        },
        style = T.small.copy(fontSize = 12.sp), color = if (inside == 0) K.rose else K.ok,
    )
    if (foreign.isNotEmpty()) {
        Spacer(Modifier.height(4.dp))
        Text(
            "خارج از استخر: " + foreign.entries.sortedByDescending { it.value }
                .joinToString(" · ") { (home, k) -> "${fa(k)} آی‌پی: ${rtl(home)}" },
            style = T.small.copy(fontSize = 11.sp), color = K.warn,
            modifier = Modifier.fillMaxWidth().clip(RoundedCornerShape(10.dp)).background(K.warn.copy(alpha = 0.08f)).padding(8.dp),
        )
    }
    Spacer(Modifier.height(14.dp))
    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
        ActionButton("تست و ذخیره", Ic.bolt, K.gold, filled = true, enabled = enabled && inside > 0, modifier = Modifier.weight(1f), onClick = onTest)
        ActionButton("افزودن و اتصال", Ic.power, K.gold, filled = false, enabled = enabled && inside > 0, modifier = Modifier.weight(1f), onClick = onAdd)
    }
}

/**
 * «خروجی لیست (.txt)»: how many (the first ten, the top 50, every healthy one), then a .txt file in
 * Downloads/KankiWarp with the Android share sheet right after, or the endpoints copied in one tap.
 */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
internal fun TxtExportSheet(c: Category, net: NetKind, top: List<WgScan.Hit>, reserve: List<ReserveHit>, onClose: () -> Unit) {
    val ctx = LocalContext.current
    val scope = rememberCoroutineScope()
    var amount by remember(c) { mutableStateOf(ListShare.Amount.TOP_50) }
    var busy by remember { mutableStateOf(false) }
    var saved by remember { mutableStateOf<String?>(null) }
    val rows = remember(top, reserve, amount) { ListShare.rows(top, reserve, amount) }
    ModalBottomSheet(onDismissRequest = onClose, sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true), containerColor = K.night, shape = SheetShape, dragHandle = { SheetHandle() }, modifier = Modifier.border(1.dp, K.edge, SheetShape)) {
        Column(Modifier.fillMaxWidth().verticalScroll(rememberScrollState()).padding(horizontal = 16.dp).padding(bottom = 24.dp)) {
            TxtExportBody(c, amount, { amount = it }, rows, saved, !busy,
                onSave = {
                    busy = true
                    scope.launch {
                        val at = LocalDateTime.now()
                        val name = ListShare.fileName(c, at)
                        val body = ListShare.text(c, net, rows, at).toByteArray(Charsets.UTF_8)
                        val r = runCatching { withContext(Dispatchers.IO) { ConfExport.save(ctx, name, body, ListShare.MIME) } }
                        busy = false
                        r.onSuccess {
                            saved = it.shown
                            Engine.note("export ${c.tag}: ${rows.size} endpoints (${amount.name}) → ${it.shown}")
                            runCatching { ConfExport.share(ctx, it, ListShare.MIME) }
                        }.onFailure { Toast.makeText(ctx, "ذخیره نشد: ${it.message}", Toast.LENGTH_LONG).show() }
                    }
                },
                onCopy = { copy(ctx, ListShare.plain(rows)) })
        }
    }
}

@Composable
internal fun TxtExportBody(
    c: Category, amount: ListShare.Amount, onAmount: (ListShare.Amount) -> Unit, rows: List<ListShare.Row>, saved: String?, enabled: Boolean,
    onSave: () -> Unit, onCopy: () -> Unit,
) {
    Text("خروجی لیست (" + ltr(".txt") + ")", style = T.strong, color = K.champagne)
    Text(listName(c), style = T.small.copy(fontSize = 11.sp), color = K.rose)
    Spacer(Modifier.height(10.dp))
    PillRow(ListShare.Amount.entries.map { it to it.title }, amount, K.gold, enabled, onAmount)
    Spacer(Modifier.height(8.dp))
    Text("${fa(rows.size)} IP:Port", style = T.small.copy(fontSize = 12.sp), color = if (rows.isEmpty()) K.rose else K.ok)
    if (rows.isNotEmpty()) {
        Spacer(Modifier.height(6.dp))
        CompositionLocalProvider(LocalLayoutDirection provides LayoutDirection.Ltr) {
            Text(rows.take(3).joinToString("\n") { ListShare.line(it) } + if (rows.size > 3) "\n…" else "",
                style = T.small.copy(fontSize = 11.sp, textDirection = TextDirection.Ltr), color = K.rose,
                modifier = Modifier.fillMaxWidth().clip(RoundedCornerShape(10.dp)).background(K.glass).padding(8.dp))
        }
    }
    saved?.let {
        Spacer(Modifier.height(8.dp))
        Text("ذخیره شد: " + ltr(it), style = T.small.copy(fontSize = 12.sp), color = K.ok,
            modifier = Modifier.fillMaxWidth().clip(RoundedCornerShape(12.dp)).background(K.ok.copy(alpha = 0.08f)).padding(10.dp))
    }
    Spacer(Modifier.height(14.dp))
    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
        ActionButton("ذخیره و اشتراک", Ic.share, K.gold, filled = true, enabled = enabled && rows.isNotEmpty(), modifier = Modifier.weight(1f), onClick = onSave)
        ActionButton("کپی", Ic.copy, K.gold, filled = false, enabled = rows.isNotEmpty(), modifier = Modifier.weight(1f), onClick = onCopy)
    }
}

/**
 * «خروجی ZIP»: up to ten servers of WG list [c] as AmneziaVPN or plain WireGuard configs with this
 * phone's own account keys and the DNS picked here; saved in Downloads/KankiWarp, then «اشتراک‌گذاری».
 */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
internal fun ExportSheet(o: Options, c: Category, hits: List<WgScan.Hit>, onClose: () -> Unit) {
    val ctx = LocalContext.current
    val scope = rememberCoroutineScope()
    var picked by remember(c) { mutableStateOf(listOf<String>()) }
    var saved by remember { mutableStateOf<ConfExport.Saved?>(null) }
    var busy by remember { mutableStateOf(false) }
    var format by remember(c) { mutableStateOf(ConfExport.defaultFormat(o)) }
    var dns by remember(c) { mutableStateOf(ConfExport.DnsChoice.STANDARD) }
    val appDns = remember(o.dnsId) { Kanki.dnsFor(ctx, o) }
    ModalBottomSheet(onDismissRequest = onClose, sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true), containerColor = K.night, shape = SheetShape, dragHandle = { SheetHandle() }, modifier = Modifier.border(1.dp, K.edge, SheetShape)) {
        Column(Modifier.fillMaxWidth().padding(horizontal = 16.dp).padding(bottom = 24.dp)) {
            Text("خروجی ZIP", style = T.strong, color = K.champagne)
            Text(listName(c), style = T.small.copy(fontSize = 11.sp), color = K.rose)
            Spacer(Modifier.height(8.dp))
            Text("فرمت", style = T.small.copy(fontSize = 11.sp), color = K.rose)
            Spacer(Modifier.height(4.dp))
            PillRow(ConfExport.Format.entries.map { it to if (it == ConfExport.Format.WIREGUARD) rtl(it.title) else it.title }, format, K.gold, !busy) { format = it; saved = null }
            Spacer(Modifier.height(8.dp))
            Text("DNS", style = T.small.copy(fontSize = 11.sp), color = K.rose)
            Spacer(Modifier.height(4.dp))
            // «DNS برنامه» is a Persian label with a Latin word in it: isolated right to left
            PillRow(ConfExport.DnsChoice.entries.map { it to rtl(it.title) }, dns, K.gold, !busy) { dns = it; saved = null }
            Text(ltr((if (dns == ConfExport.DnsChoice.STANDARD) ConfExport.STANDARD_DNS else appDns).joinToString(", ")),
                style = T.small.copy(fontSize = 11.sp, textDirection = TextDirection.Ltr), color = K.rose)
            Spacer(Modifier.height(10.dp))
            Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                SmallButton("10 تای اول", K.gold, hits.isNotEmpty()) { picked = hits.take(ConfExport.MAX).map { it.endpoint } }
                Spacer(Modifier.weight(1f))
                Box(Modifier.heightIn(min = 34.dp), contentAlignment = Alignment.Center) {
                    Text("${picked.size}/${ConfExport.MAX}", style = T.mono.copy(fontSize = 15.sp),
                        color = if (picked.size == ConfExport.MAX) K.warn else K.gold)
                }
            }
            Spacer(Modifier.height(8.dp))
            Column(Modifier.heightIn(max = 340.dp).verticalScroll(rememberScrollState())) {
                hits.forEach { h ->
                    val on = h.endpoint in picked
                    val full = !on && picked.size >= ConfExport.MAX
                    Row(
                        Modifier.fillMaxWidth().padding(vertical = 3.dp)
                            .glass(RowShape, fill = if (on) K.gold.copy(alpha = 0.10f) else K.glass)
                            .clickable(enabled = !full) { picked = if (on) picked - h.endpoint else picked + h.endpoint }
                            .padding(horizontal = 12.dp, vertical = 8.dp),
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Box(Modifier.size(20.dp).clip(RoundedCornerShape(6.dp)).background(if (on) K.gold else K.wine)
                            .border(1.dp, if (on) K.gold else K.wineLine, RoundedCornerShape(6.dp)), contentAlignment = Alignment.Center) {
                            if (on) Icon(Ic.check, null, tint = K.night, modifier = Modifier.size(14.dp))
                        }
                        Spacer(Modifier.width(10.dp))
                        Text(placeOf(h), style = T.small.copy(fontSize = 12.sp), color = if (full) K.rose else K.champagne, modifier = Modifier.weight(1f), maxLines = 1)
                        CompositionLocalProvider(LocalLayoutDirection provides LayoutDirection.Ltr) {
                            Text(h.endpoint, style = T.mono.copy(fontSize = 11.sp), color = K.rose, maxLines = 1,
                                modifier = Modifier.widthIn(min = 128.dp))
                        }
                    }
                }
            }
            Spacer(Modifier.height(12.dp))
            saved?.let { s ->
                Text("ذخیره شد: " + ltr(s.shown), style = T.small.copy(fontSize = 12.sp), color = K.ok,
                    modifier = Modifier.fillMaxWidth().clip(RoundedCornerShape(12.dp)).background(K.ok.copy(alpha = 0.08f)).padding(10.dp))
                Spacer(Modifier.height(8.dp))
            }
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                ActionButton("ساخت ZIP", Ic.download, K.gold, filled = true, enabled = picked.isNotEmpty() && !busy, modifier = Modifier.weight(1f)) {
                    val spec = ConfExport.specFor(ctx, o, c, format, dns)
                    if (spec == null) {
                        Toast.makeText(ctx, "اکانت این دسته نیست", Toast.LENGTH_LONG).show()
                        return@ActionButton
                    }
                    busy = true
                    scope.launch {
                        val servers = picked.map { ep -> ConfExport.Server(ep, hits.firstOrNull { it.endpoint == ep }?.colo.orEmpty()) }
                        val name = ConfExport.zipName(c, format, servers, LocalDateTime.now())
                        val files = ConfExport.confs(spec, servers)
                        val r = runCatching { withContext(Dispatchers.IO) { ConfExport.save(ctx, name, ConfExport.zip(files)) } }
                        busy = false
                        r.onSuccess { saved = it; Engine.note("export ${c.tag} (${format.name.lowercase()}, dns ${spec.dns.joinToString(", ")}): ${files.joinToString(" ") { f -> f.first }} → ${it.shown}") }
                            .onFailure { Toast.makeText(ctx, "ذخیره نشد: ${it.message}", Toast.LENGTH_LONG).show() }
                    }
                }
                ActionButton("اشتراک‌گذاری", Ic.share, K.gold, filled = false, enabled = saved != null, modifier = Modifier.weight(1f)) {
                    saved?.let { ConfExport.share(ctx, it) }
                }
            }
        }
    }
}

/**
 * «کپی کانفیگ» of one MASQUE server ([endpoint] of list [c]): the full v2rayNG / Happ JSON with this
 * phone's real MASQUE key, ALPN of the list (h2 / h3), SNI cloudflare.dev and the app's DNS; or the
 * keyless text for a friend's KankiWarp (it is used there with the friend's own key).
 */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
internal fun MasqueConfigSheet(o: Options, c: Category, endpoint: String, onClose: () -> Unit) {
    val ctx = LocalContext.current
    val dns = remember(o.dnsId) { Kanki.dnsFor(ctx, o) }
    val keys = remember(c) { MasqueShare.accountFile(ctx, c)?.let { MasqueShare.keys(it) } }
    val z = c.route == Route.ZERO_TRUST
    ModalBottomSheet(onDismissRequest = onClose, sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true), containerColor = K.night, shape = SheetShape, dragHandle = { SheetHandle() }, modifier = Modifier.border(1.dp, K.edge, SheetShape)) {
        Column(Modifier.fillMaxWidth().verticalScroll(rememberScrollState()).padding(horizontal = 16.dp).padding(bottom = 24.dp)) {
            MasqueConfigBody(c, endpoint, dns.ifEmpty { MasqueShare.DEFAULT_DNS }, keys != null,
                onV2ray = {
                    val k = keys ?: return@MasqueConfigBody
                    copy(ctx, MasqueShare.v2rayJson(k, endpoint, c.proto, dns, z))
                    Engine.note("config ${c.tag}: v2rayNG JSON of $endpoint copied (alpn ${MasqueShare.alpn(c.proto)}, dns ${dns.ifEmpty { MasqueShare.DEFAULT_DNS }.joinToString(",")})")
                    onClose()
                },
                onFriend = {
                    copy(ctx, MasqueShare.friendText(endpoint, c.proto, z))
                    Engine.note("config ${c.tag}: keyless share of $endpoint copied")
                    onClose()
                })
        }
    }
}

/** What the sheet shows (also drawn alone in the screenshots). */
@Composable
internal fun MasqueConfigBody(c: Category, endpoint: String, dns: List<String>, hasKey: Boolean, onV2ray: () -> Unit, onFriend: () -> Unit) {
    Text("کپی کانفیگ", style = T.strong, color = K.champagne)
    Text(listName(c), style = T.small.copy(fontSize = 11.sp), color = K.rose)
    Spacer(Modifier.height(4.dp))
    Text(ltr(endpoint), style = T.strong.copy(fontSize = 15.sp, textDirection = TextDirection.Ltr), color = K.gold)
    Spacer(Modifier.height(10.dp))
    ActionButton("v2rayNG / Happ (JSON)", Ic.copy, K.gold, filled = true, enabled = hasKey, modifier = Modifier.fillMaxWidth(), onClick = onV2ray)
    Spacer(Modifier.height(4.dp))
    Text(
        if (hasKey) "ALPN ${MasqueShare.alpn(c.proto)} · SNI ${MasqueShare.SNI} · DNS " + ltr(dns.joinToString(", ")) else "اکانت MASQUE نیست",
        style = T.small.copy(fontSize = 11.sp), color = if (hasKey) K.rose else K.warn,
    )
    Text("شامل کلید خصوصی", style = T.small.copy(fontSize = 11.sp), color = K.warn)
    Spacer(Modifier.height(12.dp))
    ActionButton("بدون کلید (KankiWarp)", Ic.share, K.gold, filled = false, enabled = true, modifier = Modifier.fillMaxWidth(), onClick = onFriend)
}

/** Every bottom sheet: 24dp top corners, the light glass edge. */
internal val SheetShape = RoundedCornerShape(topStart = 24.dp, topEnd = 24.dp)

@Composable
internal fun SheetHandle() {
    Box(Modifier.padding(top = 10.dp, bottom = 6.dp).size(width = 36.dp, height = 4.dp).clip(RoundedCornerShape(50)).background(K.wineLine))
}
