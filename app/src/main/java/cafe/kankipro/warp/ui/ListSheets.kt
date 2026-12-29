package cafe.kankipro.warp.ui

import android.widget.Toast
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.material3.Text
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
import androidx.compose.ui.unit.LayoutDirection
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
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
    KSheet("ورود آی‌پی", onClose, badge = { Badge(listName(c), K.link) }) {
        ImportBody(c, text, { text = it; fileName = null }, fileName, found.size, inside.size, foreign, enabled, friend = shared.isNotEmpty(),
            onFile = { pick.launch(arrayOf("text/plain", "text/*", "application/octet-stream")) },
            onPaste = {
                val cm = ctx.getSystemService(android.content.Context.CLIPBOARD_SERVICE) as android.content.ClipboardManager
                cm.primaryClip?.getItemAt(0)?.coerceToText(ctx)?.toString()?.let { text = if (text.isBlank()) it else text + "\n" + it }
            },
            onTest = { onTest(c, inside) }, onAdd = { onAdd(c, inside) })
    }
}

/** What the sheet shows (also drawn alone in the screenshots, without the sheet). */
@Composable
internal fun ImportBody(
    c: Category, text: String, onText: (String) -> Unit, fileName: String?, found: Int, inside: Int, foreign: Map<String, Int>, enabled: Boolean,
    onFile: () -> Unit, onPaste: () -> Unit, onTest: () -> Unit, onAdd: () -> Unit,
    /** The text is a friend's keyless MASQUE share. */
    friend: Boolean = false,
) {
    if (friend) { Note("کانفیگ بدون کلید · با کلید همین گوشی", K.okText); Spacer(Modifier.height(10.dp)) }
    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
        TonalButton("فایل " + ltr(".txt"), Ic.file, Modifier.weight(1f), enabled, onClick = onFile)
        TonalButton("چسباندن", Ic.copy, Modifier.weight(1f), enabled, onClick = onPaste)
    }
    fileName?.let {
        Spacer(Modifier.height(6.dp))
        Text("فایل: " + ltr(it), style = T.tiny, color = K.okText, maxLines = 1, overflow = TextOverflow.Ellipsis)
    }
    Spacer(Modifier.height(10.dp))
    Entry(text, "162.159.192.7:2408\n[2606:4700:d0::a29f:c001]:2408\n…", KeyboardType.Uri, label = "متن", lines = 5..9, onChange = onText)
    Spacer(Modifier.height(10.dp))
    Text(
        when {
            found == 0 -> if (c.proto == Proto.H2) "IP یا IP:Port" else "IP:Port"
            foreign.isEmpty() -> "${fa(found)} معتبر"
            else -> "${fa(found)} معتبر · ${fa(inside)} در این استخر"
        },
        style = T.small, color = if (inside == 0) K.dim else K.okText,
    )
    if (foreign.isNotEmpty()) {
        Spacer(Modifier.height(8.dp))
        Note("خارج از استخر: " + foreign.entries.sortedByDescending { it.value }.joinToString(" · ") { (home, k) -> "${fa(k)} آی‌پی: $home" }, K.warn)
    }
    Spacer(Modifier.height(14.dp))
    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
        PrimaryButton("تست و ذخیره", Ic.bolt, Modifier.weight(1f), enabled && inside > 0, onClick = onTest)
        TonalButton("افزودن و اتصال", Ic.power, Modifier.weight(1f), enabled && inside > 0, onClick = onAdd)
    }
}

/**
 * «خروجی لیست (.txt)»: how many (the first ten, the top 50, every healthy one), then a .txt file in
 * Downloads/KankiWarp with the Android share sheet right after, or the endpoints copied in one tap.
 */
@Composable
internal fun TxtExportSheet(c: Category, net: NetKind, top: List<WgScan.Hit>, reserve: List<ReserveHit>, onClose: () -> Unit) {
    val ctx = LocalContext.current
    val scope = rememberCoroutineScope()
    var amount by remember(c) { mutableStateOf(ListShare.Amount.TOP_50) }
    var busy by remember { mutableStateOf(false) }
    var saved by remember { mutableStateOf<String?>(null) }
    val rows = remember(top, reserve, amount) { ListShare.rows(top, reserve, amount) }
    KSheet("خروجی لیست (" + ltr(".txt") + ")", onClose, badge = { Badge(listName(c), K.link) }) {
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

@Composable
internal fun TxtExportBody(
    c: Category, amount: ListShare.Amount, onAmount: (ListShare.Amount) -> Unit, rows: List<ListShare.Row>, saved: String?, enabled: Boolean,
    onSave: () -> Unit, onCopy: () -> Unit,
) {
    Segmented(ListShare.Amount.entries, amount, { it.title }, enabled = enabled, onPick = onAmount)
    Spacer(Modifier.height(12.dp))
    Text(ltr("${rows.size} IP:Port"), style = T.small, color = if (rows.isEmpty()) K.dim else K.okText)
    if (rows.isNotEmpty()) {
        Spacer(Modifier.height(8.dp))
        CompositionLocalProvider(LocalLayoutDirection provides LayoutDirection.Ltr) {
            Text(rows.take(3).joinToString("\n") { ListShare.line(it) } + if (rows.size > 3) "\n…" else "", style = T.code.copy(lineHeight = 18.sp), color = K.dim,
                modifier = Modifier.fillMaxWidth().clip(InnerShape).background(K.inset).padding(12.dp))
        }
    }
    saved?.let { Spacer(Modifier.height(10.dp)); Note("ذخیره شد: " + ltr(it), K.okText) }
    Spacer(Modifier.height(16.dp))
    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
        PrimaryButton("ذخیره و اشتراک", Ic.share, Modifier.weight(1.3f), enabled && rows.isNotEmpty(), onClick = onSave)
        TonalButton("کپی", Ic.copy, Modifier.weight(1f), rows.isNotEmpty(), onClick = onCopy)
    }
}

/**
 * «خروجی ZIP»: up to ten servers of WG list [c] as AmneziaVPN or plain WireGuard configs with this
 * phone's own account keys and the DNS picked here; saved in Downloads/KankiWarp, then «اشتراک‌گذاری».
 */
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
    KSheet("خروجی ZIP", onClose, tall = true, scroll = false, badge = { Badge(listName(c), K.link) }, footer = {
        saved?.let { s -> Note("ذخیره شد: " + ltr(s.shown), K.okText); Spacer(Modifier.height(10.dp)) }
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            PrimaryButton("ساخت ZIP", Ic.download, Modifier.weight(1f), picked.isNotEmpty() && !busy) {
                val spec = ConfExport.specFor(ctx, o, c, format, dns)
                if (spec == null) {
                    Toast.makeText(ctx, "اکانت این دسته نیست", Toast.LENGTH_LONG).show()
                    return@PrimaryButton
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
            TonalButton("اشتراک‌گذاری", Ic.share, Modifier.weight(1f), saved != null) { saved?.let { ConfExport.share(ctx, it) } }
        }
    }) {
        Column(Modifier.padding(horizontal = 16.dp)) {
            Text("فرمت", style = T.small, color = K.dim)
            Spacer(Modifier.height(6.dp))
            Segmented(ConfExport.Format.entries, format, { if (it == ConfExport.Format.WIREGUARD) rtl(it.title) else it.title }, enabled = !busy) { format = it; saved = null }
            Spacer(Modifier.height(12.dp))
            Row(verticalAlignment = Alignment.CenterVertically) {
                Text("DNS", style = T.small, color = K.dim, modifier = Modifier.weight(1f))
                Text((if (dns == ConfExport.DnsChoice.STANDARD) ConfExport.STANDARD_DNS else appDns).joinToString(", "), style = T.code, color = K.dim)
            }
            Spacer(Modifier.height(6.dp))
            // «DNS برنامه» is a Persian label with a Latin word in it: isolated right to left
            Segmented(ConfExport.DnsChoice.entries, dns, { rtl(it.title) }, enabled = !busy) { dns = it; saved = null }
            Spacer(Modifier.height(12.dp))
            Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                SmallButton("10 تای اول", K.link, hits.isNotEmpty()) { picked = hits.take(ConfExport.MAX).map { it.endpoint } }
                Spacer(Modifier.weight(1f))
                Text("${picked.size}/${ConfExport.MAX}", style = T.num.copy(fontSize = 15.sp), color = if (picked.size == ConfExport.MAX) K.warn else K.link)
            }
            Spacer(Modifier.height(8.dp))
        }
        LazyColumn(Modifier.fillMaxWidth().weight(1f), contentPadding = PaddingValues(start = 16.dp, end = 16.dp, bottom = 12.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
            items(hits, key = { it.endpoint }) { h ->
                val on = h.endpoint in picked
                val full = !on && picked.size >= ConfExport.MAX
                Row(
                    Modifier.fillMaxWidth().clip(InnerShape).background(if (on) K.accent.copy(alpha = 0.14f) else K.row)
                        .clickable(enabled = !full) { picked = if (on) picked - h.endpoint else picked + h.endpoint }
                        .heightIn(min = 48.dp).padding(horizontal = 12.dp),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    CheckMark(on)
                    Spacer(Modifier.width(11.dp))
                    Text(placeOf(h), style = T.small, color = if (full) K.dim else K.text, modifier = Modifier.weight(1f), maxLines = 1, overflow = TextOverflow.Ellipsis)
                    Spacer(Modifier.width(8.dp))
                    Text(h.endpoint, style = T.code, color = K.dim, maxLines = 1)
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
@Composable
internal fun MasqueConfigSheet(o: Options, c: Category, endpoint: String, onClose: () -> Unit) {
    val ctx = LocalContext.current
    val dns = remember(o.dnsId) { Kanki.dnsFor(ctx, o) }
    val keys = remember(c) { MasqueShare.accountFile(ctx, c)?.let { MasqueShare.keys(it) } }
    val z = c.route == Route.ZERO_TRUST
    KSheet("کپی کانفیگ", onClose, badge = { Badge(listName(c), K.link) }) {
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

/** What the sheet shows (also drawn alone in the screenshots). */
@Composable
internal fun MasqueConfigBody(c: Category, endpoint: String, dns: List<String>, hasKey: Boolean, onV2ray: () -> Unit, onFriend: () -> Unit) {
    Text(endpoint, style = T.code.copy(fontSize = 15.sp, textAlign = TextAlign.Center), color = K.link,
        modifier = Modifier.fillMaxWidth().clip(InnerShape).background(K.inset).padding(12.dp))
    Spacer(Modifier.height(12.dp))
    PrimaryButton("v2rayNG / Happ (JSON)", Ic.copy, Modifier.fillMaxWidth(), hasKey, onClick = onV2ray)
    Spacer(Modifier.height(8.dp))
    Text(
        if (hasKey) ltr("ALPN ${MasqueShare.alpn(c.proto)} · SNI ${MasqueShare.SNI} · DNS " + dns.joinToString(", ")) else "اکانت MASQUE نیست",
        style = T.tiny, color = if (hasKey) K.dim else K.warn,
    )
    Text("شامل کلید خصوصی", style = T.tiny, color = K.warn)
    Spacer(Modifier.height(14.dp))
    TonalButton("بدون کلید (KankiWarp)", Ic.share, Modifier.fillMaxWidth(), onClick = onFriend)
}
