package cafe.kankipro.warp.ui

import androidx.compose.animation.AnimatedVisibility
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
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
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Icon
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.produceState
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import cafe.kankipro.warp.core.DnsStore
import cafe.kankipro.warp.core.EndpointStore
import cafe.kankipro.warp.core.Engine
import cafe.kankipro.warp.core.ExitConfig
import cafe.kankipro.warp.core.ExitConfigs
import cafe.kankipro.warp.core.ExitStore
import cafe.kankipro.warp.core.Frag
import cafe.kankipro.warp.core.FragMode
import cafe.kankipro.warp.core.IpFamily
import cafe.kankipro.warp.core.IpTest
import cafe.kankipro.warp.core.Junk
import cafe.kankipro.warp.core.Kanki
import cafe.kankipro.warp.core.Nat64
import cafe.kankipro.warp.core.Noize
import cafe.kankipro.warp.core.Opener
import cafe.kankipro.warp.core.Options
import cafe.kankipro.warp.core.Phase
import cafe.kankipro.warp.core.SharedPrefsKv
import cafe.kankipro.warp.core.Sni
import cafe.kankipro.warp.core.TlsPrint
import cafe.kankipro.warp.core.ZeroTrust
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/** The pages of «تنظیمات»; [holds] are the settings inside, for the search. */
internal enum class SettingsPage(val title: String, val icon: ImageVector, val color: Color, val holds: List<String>) {
    ACCOUNT("اکانت و Z-Core", Ic.person, K.zText, listOf("اکانت WARP", "ساخت اکانت تازه", "جزئیات فنی", "Zero Trust", "کد فعال‌سازی", "گواهی Masque", "ساخت کد دعوت (KZ1)", "ورود با توکن")),
    EXIT("کشور دلخواه و Gool", Ic.globe, K.okText, listOf("روش", "افزودن کانفیگ", "Handoff", "NAT64", "vless · vmess · trojan · hysteria2 · WireGuard")),
    DNS("DNS و شبکه", Ic.wifi, K.link, listOf("DNS دلخواه", "خروج DNS از تونل", "Split", "DoH", "نوع آی‌پی", "IPv4 · IPv6", "شکن · الکترو", "Cloudflare · AdGuard")),
    ROUTES("مسیر سایت‌ها", Ic.fork, K.cyan, listOf("شبکه‌ی خانه", "سایت‌ها و بانک‌های ایران", "سایت‌ها و بانک‌های ترکیه", "مستقیم", "بسته")),
    CONNECT("اتصال و حافظه", Ic.bolt, K.warn, listOf("حالت ایران", "پروتکل جایگزین", "Fallback", "MTU", "پاک کردن مخزن", "پاک کردن بکاپ")),
    ANTI("ضد فیلترینگ (پیشرفته)", Ic.lock, K.badText, listOf("Noise", "AWG Junk", "Fragment", "SNI", "ECH", "QUIC v2", "پوشش API", "شروع UDP (M-H3)", "STUN", "TLS Fingerprint",
        "فیلتر خروج (کشور / colo)", "پروکسی بالادستی", "بازگشت به پیش‌فرض")),
}

/** Persian text as it is compared: one ی and one ک, no half spaces, no case. */
private fun plain(s: String) = s.lowercase().replace('ي', 'ی').replace('ك', 'ک').replace("\u200c", "").replace(" ", "")

/**
 * What [query] finds of page [p] (pure, tested): null, nothing; empty, the page itself; else the
 * settings inside it whose names match.
 */
internal fun searchPage(p: SettingsPage, query: String): List<String>? {
    val q = plain(query)
    if (q.isEmpty() || q in plain(p.title)) return emptyList()
    return p.holds.filter { q in plain(it) }.ifEmpty { null }
}

/**
 * «تنظیمات» (0.23.0): six rows, each with what is set in it now; a tap opens its page over the whole
 * screen. The search names the settings it finds under their page. «کشور دلخواه» is the very sheet of
 * the connect screen: one place for it.
 */
@Composable
internal fun SettingsScreen(options: Options, onOptions: (Options) -> Unit, onForget: () -> Unit, onConnectNow: () -> Unit = {}) {
    val s by Engine.state.collectAsState()
    val ctx = LocalContext.current
    val locked = s.phase == Phase.CONNECTING || s.phase == Phase.RUNNING
    val on = !locked
    var open by rememberSaveable { mutableStateOf<SettingsPage?>(null) }
    var query by rememberSaveable { mutableStateOf("") }
    val dns = remember(options.dnsId) { DnsStore(SharedPrefsKv.of(ctx)).byId(options.dnsId) }
    val zt by ZeroTrust.state.collectAsState()
    val exits by ExitConfigs.state.collectAsState()
    LaunchedEffect(Unit) { ExitConfigs.load(ctx) }
    val account by Engine.account.collectAsState()
    val warp = remember(account) { Engine.accountInfo(ctx).device.isNotBlank() }
    val lists by IpTest.state.collectAsState()
    val store = remember { EndpointStore.of(ctx) }
    // every list of every network is read and parsed: off the main thread
    val sizes by produceState(0 to 0, lists) {
        value = withContext(Dispatchers.IO) { store.reserveCount() to (store.backupBytes() + 1023) / 1024 }
    }
    fun summary(p: SettingsPage): String = when (p) {
        SettingsPage.ACCOUNT -> ltr((if (warp) "WARP ✓" else "WARP —") + " · " + if (zt.step == ZeroTrust.Step.ON) "Z-Core ✓" else "Z-Core —")
        SettingsPage.EXIT -> exitSummary(options, exits.list)
        SettingsPage.DNS -> dns.name + " · " + ltr(options.ip.title) + (if (options.dnsBypass) " · Split" else "") + (if (options.doh) " · DoH" else "")
        SettingsPage.ROUTES -> routeSummary(options)
        SettingsPage.CONNECT -> listOfNotNull("مخزن ${sizes.first}", "MTU " + mtuTitle(options.mtu), if (options.iran) "Iran" else null, if (options.autoFallback) "Fallback" else null).joinToString(" · ")
        SettingsPage.ANTI -> antiSummary(options)
    }
    Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(horizontal = 16.dp)) {
        Row(Modifier.fillMaxWidth().heightIn(min = 56.dp), verticalAlignment = Alignment.CenterVertically) {
            Text("تنظیمات", style = T.title, color = K.text, modifier = Modifier.weight(1f))
            if (locked) LockedBadge()
        }
        Box(Modifier.fillMaxWidth(), contentAlignment = Alignment.CenterEnd) {
            Entry(query, "جستجو در تنظیمات...", KeyboardType.Text, label = "جستجو در تنظیمات", persian = true, icon = Ic.search) { query = it }
            if (query.isNotEmpty()) IconKey(Ic.close, "پاک کردن جستجو", bare = true) { query = "" }
        }
        Spacer(Modifier.height(14.dp))
        val found = SettingsPage.entries.mapNotNull { p -> searchPage(p, query)?.let { p to it } }
        if (found.isEmpty()) Text("چیزی پیدا نشد", style = T.small, color = K.dim, textAlign = TextAlign.Center, modifier = Modifier.fillMaxWidth().padding(vertical = 36.dp))
        found.forEach { (p, names) ->
            PageRow(p, summary(p), names) { open = p }
            Spacer(Modifier.height(10.dp))
        }
        Spacer(Modifier.height(10.dp))
    }
    val close = { open = null }
    val badge: (@Composable () -> Unit)? = if (locked) ({ LockedBadge() }) else null
    when (val p = open) {
        null -> Unit
        SettingsPage.EXIT -> ExitSheet(options, onOptions, onConnectNow, close)
        else -> KSheet(p.title, close, subtitle = summary(p), tall = true, badge = badge) {
            when (p) {
                SettingsPage.ACCOUNT -> {
                    AccountPart(locked, onForget)
                    Spacer(Modifier.height(12.dp))
                    // the team gone: Z-Core off too, or the next connect asks for a route that is no longer there
                    ZeroTrustCard(locked) { if (options.z) onOptions(options.copy(z = false)) }
                }
                SettingsPage.DNS -> DnsPart(options, onOptions, on)
                SettingsPage.ROUTES -> RoutesPart(options, onOptions, on)
                SettingsPage.CONNECT -> ConnectPart(options, onOptions, on, sizes.first, sizes.second, store)
                else -> AntiPart(options, onOptions, on)
            }
        }
    }
}

@Composable
private fun LockedBadge() = Badge("قفل · متصل", K.warn)

/** One row of «تنظیمات»: its sign, name, what is set now (or what the search found in it), and the way in. */
@Composable
private fun PageRow(p: SettingsPage, summary: String, found: List<String>, onOpen: () -> Unit) {
    Row(
        Modifier.fillMaxWidth().tap(shape = CardShape, onClick = onOpen).panel().heightIn(min = 72.dp).padding(horizontal = 14.dp, vertical = 12.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Box(Modifier.size(42.dp).clip(InnerShape).background(p.color.copy(alpha = 0.13f)), contentAlignment = Alignment.Center) {
            Icon(p.icon, null, tint = p.color, modifier = Modifier.size(21.dp))
        }
        Spacer(Modifier.width(13.dp))
        Column(Modifier.weight(1f)) {
            Text(p.title, style = T.strong, color = K.text, maxLines = 1, overflow = TextOverflow.Ellipsis)
            Spacer(Modifier.height(1.dp))
            Text(if (found.isEmpty()) summary else found.joinToString(" · "), style = T.tiny,
                color = if (found.isEmpty()) K.dim else K.link, maxLines = 1, overflow = TextOverflow.Ellipsis, modifier = Modifier.fillMaxWidth())
        }
        Spacer(Modifier.width(8.dp))
        Icon(Ic.next, null, tint = K.muted, modifier = Modifier.size(22.dp))
    }
}

internal fun mtuTitle(m: Int): String = if (m == 0) "خودکار هوشمند" else fa(m)

/** The anti-filtering settings back as a fresh install has them; everything else as it is. */
internal fun antiDefaults(o: Options): Options {
    val d = Options()
    return o.copy(
        fragment = d.fragment, frag = d.frag, fragMode = d.fragMode, noize = d.noize, sni = d.sni, ech = d.ech,
        quicV2 = d.quicV2, tlsPrint = d.tlsPrint, apiShield = d.apiShield, exitAllow = d.exitAllow, proxy = d.proxy,
        opener = d.opener,
    )
}

private fun antiSummary(o: Options): String = listOfNotNull(
    o.junk.title,
    if (o.fragment || o.iran) "Fragment" else null,
    o.noize.title,
    if (o.ech) "ECH" else null,
    if (o.quicV2) "QUIC v2" else null,
    o.tlsPrint.title,
).joinToString(" · ")

/** The line under «کشور دلخواه»: the country in use and how, or how many configs are saved. */
internal fun exitSummary(o: Options, list: List<ExitConfig>): String {
    val c = list.firstOrNull { it.id == o.exitId }
    val nat = if (o.nat64 != Nat64.OFF) ltr("Gool ${o.nat64.cc.ifBlank { "NAT64" }}") else null
    return listOfNotNull(
        when {
            c != null && o.exitOn -> listOfNotNull(flag(c.cc), ExitStore.labels(list)[c.id], "· " + o.exitMode.title).joinToString(" ")
            list.isEmpty() -> "کانفیگی نیست"
            else -> "خاموش · ${list.size} کانفیگ"
        }, nat,
    ).joinToString(" · ")
}

/** The WARP account: its state and «ساخت اکانت تازه»; the device's details under «جزئیات فنی». */
@Composable
private fun AccountPart(locked: Boolean, onForget: () -> Unit) {
    val ctx = LocalContext.current
    val account by Engine.account.collectAsState()
    val busy by Engine.accountBusy.collectAsState()
    val info = remember(account, busy) { Engine.accountInfo(ctx) }
    val endpoint = remember(account) { Kanki.account(ctx, Kanki.WG)?.endpoint.orEmpty() }
    var details by remember { mutableStateOf(false) }
    var ask by remember { mutableStateOf(false) }
    Panel {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Text("اکانت WARP", style = T.strong, color = K.text, modifier = Modifier.weight(1f))
            Badge(if (info.device.isNotBlank()) "فعال" else "ساخته نشده", if (info.device.isNotBlank()) K.okText else K.dim)
        }
        Spacer(Modifier.height(12.dp))
        Row(verticalAlignment = Alignment.CenterVertically) {
            SmallButton(if (busy) "…" else "ساخت اکانت تازه", K.badText, !locked && !busy) { ask = true }
            Spacer(Modifier.weight(1f))
            FoldLink("جزئیات فنی", details, K.link) { details = !details }
        }
        account?.let {
            Spacer(Modifier.height(8.dp))
            Note(it, if (it.startsWith("ساخته نشد")) K.badText else K.okText)
        }
        AnimatedVisibility(details) {
            Column(Modifier.fillMaxWidth().padding(top = 10.dp).clip(InnerShape).background(K.inset).padding(horizontal = 12.dp, vertical = 6.dp)) {
                KeyLine("Device", info.device.take(8).ifBlank { "—" } + if (info.device.length > 8) "…" else "")
                KeyLine("IPv4", info.ipv4.ifBlank { "—" })
                KeyLine("Endpoint", endpoint.ifBlank { "—" })
                KeyLine("WG / AWG", if (info.wireguard) "✓" else "—")
                KeyLine("MASQUE", if (info.masque) "✓" else "—")
            }
        }
    }
    if (ask) ConfirmDialog("اکانت تازه؟", "اکانت فعلی حذف می‌شود.", "بساز", onClose = { ask = false }, onYes = onForget)
}

/** A quiet word that opens and closes what is under it. */
@Composable
internal fun FoldLink(text: String, open: Boolean, color: Color, modifier: Modifier = Modifier, onClick: () -> Unit) {
    Row(modifier.clip(InnerShape).clickable(onClick = onClick).heightIn(min = 40.dp).padding(horizontal = 6.dp), verticalAlignment = Alignment.CenterVertically) {
        Text(text, style = T.small, color = color)
        Spacer(Modifier.width(4.dp))
        Icon(if (open) Ic.up else Ic.down, null, tint = color, modifier = Modifier.size(17.dp))
    }
}

/** «DNS و شبکه»: which DNS, by which way it goes, and the kind of address. */
@Composable
private fun DnsPart(options: Options, onOptions: (Options) -> Unit, on: Boolean) {
    DnsCard(options.dnsId, options.dnsBypass, on) { onOptions(options.copy(dnsId = it)) }
    Spacer(Modifier.height(14.dp))
    Panel(padding = PaddingValues(horizontal = 16.dp, vertical = 10.dp)) {
        Row(Modifier.heightIn(min = 40.dp), verticalAlignment = Alignment.CenterVertically) {
            Text("مسیر DNS:", style = T.small, color = K.dim, modifier = Modifier.weight(1f))
            Badge(if (options.dnsBypass) "مستقیم (Split)" else "داخل تونل", if (options.dnsBypass) K.warn else K.okText)
        }
        Toggle("خروج DNS از تونل", options.dnsBypass, on) { onOptions(options.copy(dnsBypass = it)) }
        Toggle("DoH", options.doh, on) { onOptions(options.copy(doh = it)) }
    }
    Spacer(Modifier.height(16.dp))
    Section("نوع آی‌پی") { Segmented(IpFamily.entries, options.ip, { it.title }, enabled = on) { onOptions(options.copy(ip = it)) } }
}

/** «اتصال و حافظه»: Iran mode, the fallback protocol, MTU, then the reserve and the backups and their clearing. */
@Composable
private fun ConnectPart(options: Options, onOptions: (Options) -> Unit, on: Boolean, reserve: Int, backupKb: Int, store: EndpointStore) {
    val ctx = LocalContext.current
    val scope = rememberCoroutineScope()
    var ask by remember { mutableStateOf<Ask?>(null) }
    Panel(padding = PaddingValues(horizontal = 16.dp, vertical = 8.dp)) {
        Toggle("حالت ایران", options.iran, on) { onOptions(options.copy(iran = it)) }
        Toggle("پروتکل جایگزین", options.autoFallback, on && !options.iran) { onOptions(options.copy(autoFallback = it)) }
    }
    Spacer(Modifier.height(16.dp))
    Section("MTU") {
        Segmented(Options.MTU_CHOICES, options.mtu.takeIf { it in Options.MTU_CHOICES } ?: 0, { mtuTitle(it) }, enabled = on, weights = Options.MTU_CHOICES.map { if (it == 0) 1.9f else 1f }) {
            onOptions(options.copy(mtu = it))
        }
    }
    Panel(title = "حافظه و پشتیبان") {
        Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            Amount(Modifier.weight(1f), "مخزن", "$reserve")
            Amount(Modifier.weight(1f), "بکاپ", "$backupKb KB")
        }
        Spacer(Modifier.height(10.dp))
        Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            SmallButton("پاک کردن مخزن", K.badText, reserve > 0, Modifier.weight(1f), height = 42.dp) { ask = Ask.RESERVE }
            SmallButton("پاک کردن بکاپ", K.badText, backupKb > 0, Modifier.weight(1f), height = 42.dp) { ask = Ask.BACKUP }
        }
    }
    ask?.let { a ->
        ConfirmDialog(a.title, a.body, "پاک کن", onClose = { ask = null }) {
            when (a) {
                Ask.RESERVE -> scope.launch(Dispatchers.IO) { store.clearAllReserves(); IpTest.load(ctx) }
                Ask.BACKUP -> scope.launch(Dispatchers.IO) { store.clearAllBackups(); IpTest.load(ctx) }
            }
        }
    }
}

@Composable
private fun Amount(modifier: Modifier, label: String, value: String) {
    Column(modifier.clip(InnerShape).background(K.inset).padding(vertical = 10.dp), horizontalAlignment = Alignment.CenterHorizontally) {
        Text(value, style = T.num.copy(fontSize = 17.sp), color = K.text)
        Text(label, style = T.tiny, color = K.dim)
    }
}

private enum class Ask(val title: String, val body: String) {
    RESERVE("پاک کردن مخزن؟", "همه‌ی دسته‌ها و شبکه‌ها؛ 50 برتر می‌ماند."),
    BACKUP("پاک کردن بکاپ؟", "بکاپ اسکن‌های قبلی برنمی‌گردد."),
}

/** «ضد فیلترینگ»: the profile (noise, junk, fragments), then SNI and TLS, then where the traffic may leave. */
@Composable
private fun AntiPart(options: Options, onOptions: (Options) -> Unit, on: Boolean) {
    var ask by remember { mutableStateOf(false) }
    Panel(title = "پروفایل کلی", padding = PaddingValues(start = 16.dp, end = 16.dp, top = 16.dp, bottom = 4.dp)) {
        Section("Noise") { Choice(Noize.entries, options.noize, { it.title }, on) { onOptions(options.copy(noize = it)) } }
        Section("AWG Junk") { Segmented(Junk.entries, options.junk, { it.title }, enabled = on) { onOptions(options.copy(junk = it)) } }
        Toggle("Fragment", options.fragment || options.iran, on && !options.iran) { onOptions(options.copy(fragment = it)) }
        if (options.fragment || options.iran) {
            Section("اندازه") { Segmented(Frag.entries, options.frag, { it.title }, enabled = on, weights = listOf(1.3f, 1f, 1f, 1f)) { onOptions(options.copy(frag = it)) } }
            Section("روش") { Segmented(FragMode.entries, options.fragMode, { it.title }, enabled = on) { onOptions(options.copy(fragMode = it)) } }
        }
    }
    Spacer(Modifier.height(12.dp))
    Panel(title = "SNI & TLS", padding = PaddingValues(start = 16.dp, end = 16.dp, top = 16.dp, bottom = 4.dp)) {
        Section("SNI") { Choice(Sni.entries, options.sni, { it.title }, on, code = { '.' in it.title }) { onOptions(options.copy(sni = it)) } }
        Toggle("ECH", options.ech, on) { onOptions(options.copy(ech = it)) }
        Toggle("QUIC v2", options.quicV2, on) { onOptions(options.copy(quicV2 = it)) }
        Toggle("پوشش API", options.apiShield, on) { onOptions(options.copy(apiShield = it)) }
        Spacer(Modifier.height(8.dp))
        Section(rtl("شروع " + ltr("UDP") + " (" + ltr("M-H3") + ")")) { Segmented(Opener.entries, options.opener, { it.title }, enabled = on) { onOptions(options.copy(opener = it)) } }
        Section("TLS Fingerprint") { Choice(TlsPrint.entries, options.tlsPrint, { it.title }, on) { onOptions(options.copy(tlsPrint = it)) } }
    }
    Spacer(Modifier.height(12.dp))
    Panel(title = "مسیریابی پیشرفته", padding = PaddingValues(start = 16.dp, end = 16.dp, top = 16.dp, bottom = 4.dp)) {
        TextOption("فیلتر خروج (کشور / colo)", options.exitAllow, "DE, TR, FRA", on) { onOptions(options.copy(exitAllow = it)) }
        TextOption("پروکسی بالادستی", options.proxy, "socks5://127.0.0.1:1080", on) { onOptions(options.copy(proxy = it)) }
    }
    Spacer(Modifier.height(16.dp))
    SmallButton("بازگشت به پیش‌فرض", K.badText, on, Modifier.fillMaxWidth(), Ic.restore, 46.dp) { ask = true }
    if (ask) ConfirmDialog("بازگشت به پیش‌فرض؟", "تنظیمات ضد فیلترینگ مثل روز اول می‌شود.", "برگردان", onClose = { ask = false }) { onOptions(antiDefaults(options)) }
}

/** One line of text kept left-to-right (codes and addresses), saved as it is typed. */
@Composable
private fun TextOption(label: String, value: String, hint: String, enabled: Boolean, onSave: (String) -> Unit) {
    var text by remember(value) { mutableStateOf(value) }
    Section(label) { Entry(text, hint, KeyboardType.Uri, label = label, enabled = enabled) { text = it; onSave(it) } }
}
