package cafe.kankipro.warp.ui

import androidx.compose.animation.AnimatedVisibility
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
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Icon
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.OutlinedTextFieldDefaults
import androidx.compose.material3.Switch
import androidx.compose.material3.SwitchDefaults
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.collectAsState
import kotlinx.coroutines.withContext
import kotlinx.coroutines.launch
import kotlinx.coroutines.Dispatchers
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.produceState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalLayoutDirection
import androidx.compose.ui.text.style.TextDirection
import androidx.compose.ui.unit.LayoutDirection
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
import cafe.kankipro.warp.core.Junk
import cafe.kankipro.warp.core.IpFamily
import cafe.kankipro.warp.core.IpTest
import cafe.kankipro.warp.core.Kanki
import cafe.kankipro.warp.core.Nat64
import cafe.kankipro.warp.core.Noize
import cafe.kankipro.warp.core.Opener
import cafe.kankipro.warp.core.Options
import cafe.kankipro.warp.core.Phase
import cafe.kankipro.warp.core.SharedPrefsKv
import cafe.kankipro.warp.core.Sni
import cafe.kankipro.warp.core.TlsPrint

/**
 * «تنظیمات» (0.20.0): folding glass cards, one open at a time (an accordion; all closed at the
 * start, and the open one stays open across tabs): اکانت و Z-Core، کشور دلخواه (0.21.0)، DNS و شبکه،
 * مسیر سایت‌ها (0.22.0)، اتصال و حافظه، ضد فیلترینگ (پیشرفته). Every setting of 0.19.0 is still here, only grouped anew.
 */
@Composable
internal fun SettingsScreen(options: Options, onOptions: (Options) -> Unit, onForget: () -> Unit) {
    val s by Engine.state.collectAsState()
    val ctx = LocalContext.current
    val locked = s.phase == Phase.CONNECTING || s.phase == Phase.RUNNING
    val on = !locked
    val active = SettingsFolds.active
    val dns = remember(options.dnsId) { DnsStore(SharedPrefsKv.of(ctx)).byId(options.dnsId) }
    val zt by cafe.kankipro.warp.core.ZeroTrust.state.collectAsState()
    val exits by ExitConfigs.state.collectAsState()
    LaunchedEffect(Unit) { ExitConfigs.load(ctx) }
    val account by Engine.account.collectAsState()
    val warp = remember(account) { Engine.accountInfo(ctx).device.isNotBlank() }
    Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(16.dp)) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Text("تنظیمات", style = T.title, color = K.champagne, modifier = Modifier.weight(1f))
            if (locked) Badge("قفل · متصل", K.warn)
        }
        Spacer(Modifier.height(14.dp))

        Fold("اکانت و Z-Core", Ic.lockOpen, K.z,
            listOf(if (warp) "WARP ✓" else "WARP —",
                if (zt.step == cafe.kankipro.warp.core.ZeroTrust.Step.ON) "Z-Core ✓" else "Z-Core —").joinToString(" · "),
            active == SettingsFolds.CARD_ACCOUNT, { SettingsFolds.toggle(SettingsFolds.CARD_ACCOUNT) }) {
            AccountPart(locked, onForget)
            Divider()
            // the team gone: Z-Core off too, or the next connect asks for a route that is no longer there
            ZeroTrustCard(locked) { if (options.z) onOptions(options.copy(z = false)) }
        }

        Fold("کشور دلخواه", Ic.share, K.ok, exitSummary(options, exits.list),
            active == SettingsFolds.CARD_EXIT, { SettingsFolds.toggle(SettingsFolds.CARD_EXIT) }) {
            ExitPart(options, onOptions, { onOptions(options.copy(exitId = it)) }, on)
        }

        Fold("DNS و شبکه", Ic.globe, K.gold,
            dns.name + " · " + ltr(options.ip.title) + (if (options.dnsBypass) " · Split" else "") + (if (options.doh) " · DoH" else ""),
            active == SettingsFolds.CARD_DNS, { SettingsFolds.toggle(SettingsFolds.CARD_DNS) }) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Text("مسیر DNS:", style = T.small, color = K.rose)
                Spacer(Modifier.width(6.dp))
                Badge(if (options.dnsBypass) "مستقیم (Split)" else "داخل تونل", if (options.dnsBypass) K.warn else K.ok)
            }
            Spacer(Modifier.height(10.dp))
            DnsCard(options.dnsId, options.dnsBypass, on) { onOptions(options.copy(dnsId = it)) }
            Spacer(Modifier.height(10.dp))
            Toggle("خروج DNS از تونل", options.dnsBypass, on) { onOptions(options.copy(dnsBypass = it)) }
            Section("نوع آی‌پی") { Choice(IpFamily.entries, options.ip, { it.title }, on) { onOptions(options.copy(ip = it)) } }
            Toggle("DoH", options.doh, on) { onOptions(options.copy(doh = it)) }
        }

        Fold("مسیر سایت‌ها", Ic.fork, K.zLight, routeSummary(options),
            active == SettingsFolds.CARD_ROUTES, { SettingsFolds.toggle(SettingsFolds.CARD_ROUTES) }) {
            RoutesPart(options, onOptions, on)
        }

        MemoryFold(options, onOptions, on, active == SettingsFolds.CARD_CONNECT)

        Fold("ضد فیلترینگ (پیشرفته)", Ic.lock, K.ember, antiSummary(options),
            active == SettingsFolds.CARD_ANTI, { SettingsFolds.toggle(SettingsFolds.CARD_ANTI) }) {
            Section("AWG Junk") { Choice(Junk.entries, options.junk, { it.title }, on) { onOptions(options.copy(junk = it)) } }
            Toggle("Fragment", options.fragment || options.iran, on && !options.iran) { onOptions(options.copy(fragment = it)) }
            if (options.fragment || options.iran) {
                Section("اندازه") { Choice(Frag.entries, options.frag, { it.title }, on) { onOptions(options.copy(frag = it)) } }
                Section("روش") { Choice(FragMode.entries, options.fragMode, { it.title }, on) { onOptions(options.copy(fragMode = it)) } }
            }
            Section("Noise") { Choice(Noize.entries, options.noize, { it.title }, on) { onOptions(options.copy(noize = it)) } }
            Section("SNI") { Choice(Sni.entries, options.sni, { it.title }, on) { onOptions(options.copy(sni = it)) } }
            Toggle("ECH", options.ech, on) { onOptions(options.copy(ech = it)) }
            Section(rtl("شروع " + ltr("UDP") + " (" + ltr("M-H3") + ")")) { Choice(Opener.entries, options.opener, { it.title }, on) { onOptions(options.copy(opener = it)) } }
            Toggle("QUIC v2", options.quicV2, on) { onOptions(options.copy(quicV2 = it)) }
            Section("TLS Fingerprint") { Choice(TlsPrint.entries, options.tlsPrint, { it.title }, on) { onOptions(options.copy(tlsPrint = it)) } }
            Toggle("پوشش API", options.apiShield, on) { onOptions(options.copy(apiShield = it)) }
            TextOption("فیلتر خروج (کشور / colo)", options.exitAllow, "DE, TR, FRA", on) { onOptions(options.copy(exitAllow = it)) }
            TextOption("پروکسی بالادستی", options.proxy, "socks5://127.0.0.1:1080", on) { onOptions(options.copy(proxy = it)) }
            Spacer(Modifier.height(6.dp))
            SmallButton("بازگشت به پیش‌فرض", K.ember, on) { onOptions(antiDefaults(options)) }
        }
    }
}

/** Which settings card is open, for the whole app run: one at a time, none at the start. */
internal object SettingsFolds {
    const val CARD_ACCOUNT = 1
    const val CARD_DNS = 2
    const val CARD_CONNECT = 3
    const val CARD_ANTI = 4
    const val CARD_EXIT = 5
    const val CARD_ROUTES = 6
    /** Z-Core lives in the account card. */
    const val CARD_ZCORE = CARD_ACCOUNT
    var active by mutableStateOf<Int?>(null)
        private set
    /** Opens [card] and closes the one that was open; the open one again closes it. */
    fun toggle(card: Int) { active = if (active == card) null else card }
    fun isOpen(card: Int) = active == card
    /** For tests: back to the start. */
    fun reset() { active = null }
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

@Composable
private fun Divider() {
    Spacer(Modifier.height(12.dp))
    Box(Modifier.fillMaxWidth().height(1.dp).background(K.wineLine))
    Spacer(Modifier.height(12.dp))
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
    Row(verticalAlignment = Alignment.CenterVertically) {
        Text("اکانت WARP", style = T.strong, color = K.champagne, modifier = Modifier.weight(1f))
        Badge(if (info.device.isNotBlank()) "فعال" else "ساخته نشده", if (info.device.isNotBlank()) K.ok else K.rose)
    }
    Spacer(Modifier.height(8.dp))
    Row(verticalAlignment = Alignment.CenterVertically) {
        SmallButton(if (busy) "…" else "ساخت اکانت تازه", if (busy) K.rose else K.ember, !locked && !busy) { ask = true }
        Spacer(Modifier.weight(1f))
        Row(Modifier.clip(RowShape).clickable { details = !details }.padding(horizontal = 6.dp, vertical = 6.dp), verticalAlignment = Alignment.CenterVertically) {
            Text("جزئیات فنی", style = T.small.copy(fontSize = 12.sp), color = K.gold)
            Icon(if (details) Ic.up else Ic.down, null, tint = K.gold, modifier = Modifier.size(16.dp))
        }
    }
    account?.let {
        Spacer(Modifier.height(6.dp))
        Text(it, style = T.small.copy(textDirection = TextDirection.Content), color = if (it.startsWith("ساخته نشد")) K.ember else K.ok)
    }
    AnimatedVisibility(details) {
        Column(Modifier.fillMaxWidth().padding(top = 8.dp).glass(RowShape, fill = K.night).padding(10.dp)) {
            KeyLine("Device", info.device.take(8).ifBlank { "—" } + if (info.device.length > 8) "…" else "")
            KeyLine("IPv4", info.ipv4.ifBlank { "—" })
            KeyLine("Endpoint", endpoint.ifBlank { "—" })
            KeyLine("WG / AWG", if (info.wireguard) "✓" else "—")
            KeyLine("MASQUE", if (info.masque) "✓" else "—")
        }
    }
    if (ask) Confirm(Ask.ACCOUNT, { ask = false }) { onForget() }
}

/** «اتصال و حافظه»: Iran mode, the fallback protocol, MTU, then the reserve and the backups and their clearing. */
@Composable
private fun MemoryFold(options: Options, onOptions: (Options) -> Unit, on: Boolean, expanded: Boolean) {
    val ctx = LocalContext.current
    val lists by IpTest.state.collectAsState()
    val store = remember { EndpointStore.of(ctx) }
    // every list of every network is read and parsed: off the main thread
    val sizes by produceState(0 to 0, lists) {
        value = withContext(Dispatchers.IO) { store.reserveCount() to (store.backupBytes() + 1023) / 1024 }
    }
    val (reserve, backupKb) = sizes
    var ask by remember { mutableStateOf<Ask?>(null) }
    val scope = rememberCoroutineScope()
    Fold("اتصال و حافظه", Ic.bolt, K.ok,
        listOfNotNull(if (options.iran) "Iran" else null, if (options.autoFallback) "Fallback" else null, rtl("MTU " + mtuTitle(options.mtu)),
            ltr("$reserve") + " مخزن").joinToString(" · "),
        expanded, { SettingsFolds.toggle(SettingsFolds.CARD_CONNECT) }) {
        Toggle("حالت ایران", options.iran, on) { onOptions(options.copy(iran = it)) }
        Toggle("پروتکل جایگزین", options.autoFallback, on && !options.iran) { onOptions(options.copy(autoFallback = it)) }
        Section("MTU") {
            Choice(Options.MTU_CHOICES, options.mtu.takeIf { it in Options.MTU_CHOICES } ?: 0, { mtuTitle(it) }, on) { onOptions(options.copy(mtu = it)) }
        }
        Divider()
        Text("حافظه و پشتیبان", style = T.strong.copy(fontSize = 14.sp), color = K.champagne)
        Spacer(Modifier.height(6.dp))
        KeyLine("مخزن", "$reserve")
        KeyLine("بکاپ", "$backupKb KB")
        Spacer(Modifier.height(8.dp))
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            SmallButton("پاک کردن مخزن", K.ember, reserve > 0) { ask = Ask.RESERVE }
            SmallButton("پاک کردن بکاپ", K.ember, backupKb > 0) { ask = Ask.BACKUP }
        }
    }
    ask?.let { a ->
        Confirm(a, { ask = null }) {
            when (a) {
                Ask.RESERVE -> scope.launch(Dispatchers.IO) { store.clearAllReserves(); IpTest.load(ctx) }
                Ask.BACKUP -> scope.launch(Dispatchers.IO) { store.clearAllBackups(); IpTest.load(ctx) }
                Ask.ACCOUNT -> Unit
            }
        }
    }
}

@Composable
private fun Confirm(a: Ask, onClose: () -> Unit, onYes: () -> Unit) {
    AlertDialog(
        onDismissRequest = onClose,
        containerColor = K.wine,
        title = { Text(a.title, style = T.strong, color = K.champagne) },
        text = { Text(a.body, style = T.body, color = K.rose) },
        confirmButton = { TextButton({ onClose(); onYes() }) { Text(a.yes, style = T.strong, color = K.ember) } },
        dismissButton = { TextButton(onClose) { Text("نه", style = T.strong, color = K.champagne) } },
    )
}

private enum class Ask(val title: String, val body: String, val yes: String) {
    ACCOUNT("اکانت تازه؟", "اکانت فعلی حذف می‌شود.", "بساز"),
    RESERVE("پاک کردن مخزن؟", "همه‌ی دسته‌ها و شبکه‌ها؛ 50 برتر می‌ماند.", "پاک کن"),
    BACKUP("پاک کردن بکاپ؟", "بکاپ اسکن‌های قبلی برنمی‌گردد.", "پاک کن"),
}

/** A folding card: icon, title and a one-line summary of what is set; tapping the head opens or closes it. */
@Composable
private fun Fold(title: String, icon: ImageVector, color: Color, summary: String, expanded: Boolean, onToggle: () -> Unit, content: @Composable () -> Unit) {
    Column(
        Modifier.fillMaxWidth().padding(bottom = 12.dp)
            .glass(CardShape, edge = if (expanded) Brush.verticalGradient(listOf(color.copy(alpha = 0.6f), color.copy(alpha = 0.12f))) else K.edge),
    ) {
        Row(Modifier.fillMaxWidth().clickable(onClick = onToggle).padding(14.dp), verticalAlignment = Alignment.CenterVertically) {
            Box(Modifier.size(34.dp).clip(CircleShape).background(color.copy(alpha = 0.14f)), contentAlignment = Alignment.Center) {
                Icon(icon, null, tint = color, modifier = Modifier.size(18.dp))
            }
            Spacer(Modifier.width(10.dp))
            Column(Modifier.weight(1f)) {
                Text(title, style = T.strong, color = K.champagne)
                Text(summary, style = T.small.copy(fontSize = 11.sp, textDirection = TextDirection.Content), color = K.rose,
                    maxLines = 1, overflow = androidx.compose.ui.text.style.TextOverflow.Ellipsis)
            }
            Icon(if (expanded) Ic.up else Ic.down, null, tint = K.rose, modifier = Modifier.size(20.dp))
        }
        AnimatedVisibility(expanded) {
            Column(Modifier.fillMaxWidth().padding(start = 14.dp, end = 14.dp, bottom = 14.dp)) { content() }
        }
    }
}



@Composable
private fun KeyLine(label: String, value: String) {
    Row(Modifier.fillMaxWidth().padding(vertical = 2.dp), verticalAlignment = Alignment.CenterVertically) {
        Text(label, style = T.small, color = K.rose, modifier = Modifier.weight(1f))
        Spacer(Modifier.width(8.dp))
        Text(value, style = T.mono.copy(fontSize = 12.sp, fontWeight = androidx.compose.ui.text.font.FontWeight.Medium), color = K.champagne, maxLines = 1)
    }
}

@Composable
internal fun Section(title: String, content: @Composable () -> Unit) {
    Text(title, style = T.small, color = K.rose)
    Spacer(Modifier.height(6.dp))
    content()
    Spacer(Modifier.height(6.dp))
}

/**
 * Chips that wrap onto the next line when they do not fit (never cut with «…»); the chosen one is
 * filled. No frame around them: the card is the only frame.
 */
@OptIn(androidx.compose.foundation.layout.ExperimentalLayoutApi::class)
@Composable
internal fun <E> Choice(items: List<E>, selected: E, name: (E) -> String, enabled: Boolean, onPick: (E) -> Unit) {
    androidx.compose.foundation.layout.FlowRow(
        Modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.spacedBy(6.dp),
        verticalArrangement = Arrangement.spacedBy(6.dp),
    ) {
        items.forEach { e ->
            val sel = e == selected
            Box(
                Modifier.heightIn(min = 34.dp).glass(RowShape, fill = if (sel) K.gold else K.night)
                    .clickable(enabled = enabled) { onPick(e) }.padding(horizontal = 12.dp),
                contentAlignment = Alignment.Center,
            ) { Text(name(e), style = T.small.copy(fontSize = 12.sp, textDirection = TextDirection.Content), color = if (sel) K.night else K.champagne, maxLines = 1, softWrap = false) }
        }
    }
}

@Composable
internal fun Toggle(title: String, value: Boolean, enabled: Boolean, onChange: (Boolean) -> Unit) {
    Row(Modifier.fillMaxWidth().padding(bottom = 6.dp), verticalAlignment = Alignment.CenterVertically) {
        Text(title, style = T.body, color = K.champagne, modifier = Modifier.weight(1f))
        Switch(
            value, onChange, enabled = enabled,
            colors = SwitchDefaults.colors(
                checkedThumbColor = K.night, checkedTrackColor = K.gold,
                uncheckedThumbColor = K.rose, uncheckedTrackColor = K.night, uncheckedBorderColor = K.wineLine,
            ),
        )
    }
}

/** One line of text kept left-to-right (codes and addresses), saved as it is typed. */
@Composable
private fun TextOption(label: String, value: String, hint: String, enabled: Boolean, onSave: (String) -> Unit) {
    var text by remember(value) { mutableStateOf(value) }
    Section(label) {
        CompositionLocalProvider(LocalLayoutDirection provides LayoutDirection.Ltr) {
            OutlinedTextField(
                text, { text = it; onSave(it) }, singleLine = true, enabled = enabled,
                placeholder = { Text(hint, color = K.rose.copy(alpha = 0.6f)) },
                textStyle = T.strong.copy(textDirection = TextDirection.Ltr, color = K.champagne),
                colors = OutlinedTextFieldDefaults.colors(focusedBorderColor = K.gold, unfocusedBorderColor = K.wineLine, cursorColor = K.gold,
                    focusedContainerColor = K.night, unfocusedContainerColor = K.night),
                shape = RowShape,
                modifier = Modifier.fillMaxWidth(),
            )
        }
    }
}
