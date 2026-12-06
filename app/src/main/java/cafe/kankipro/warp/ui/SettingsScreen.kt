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
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.collectAsState
import kotlinx.coroutines.withContext
import kotlinx.coroutines.launch
import kotlinx.coroutines.Dispatchers
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.produceState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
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
import cafe.kankipro.warp.core.Frag
import cafe.kankipro.warp.core.FragMode
import cafe.kankipro.warp.core.Junk
import cafe.kankipro.warp.core.IpFamily
import cafe.kankipro.warp.core.IpTest
import cafe.kankipro.warp.core.Kanki
import cafe.kankipro.warp.core.Noize
import cafe.kankipro.warp.core.Options
import cafe.kankipro.warp.core.Phase
import cafe.kankipro.warp.core.SharedPrefsKv
import cafe.kankipro.warp.core.Sni
import cafe.kankipro.warp.core.TlsPrint

/**
 * «تنظیمات»: five folding cards (DNS, اتصال, Z-Core, ضد فیلترینگ, اکانت), each with its icon, title and
 * a one-line summary; all closed at the start, and what is opened stays open across tabs.
 */
@Composable
internal fun SettingsScreen(options: Options, onOptions: (Options) -> Unit, onForget: () -> Unit) {
    val s by Engine.state.collectAsState()
    val ctx = LocalContext.current
    val locked = s.phase == Phase.CONNECTING || s.phase == Phase.RUNNING
    val on = !locked
    // kept for the whole run of the app (not per visit), so going to another tab and back keeps it
    val open = SettingsFolds.open
    fun toggle(bit: Int) = SettingsFolds.toggle(bit)
    val dns = remember(options.dnsId) { DnsStore(SharedPrefsKv.of(ctx)).byId(options.dnsId) }
    Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(16.dp)) {
        Text("تنظیمات", style = T.title, color = K.champagne)
        if (locked) Text("قفل · متصل", style = T.small, color = K.warn)
        Spacer(Modifier.height(14.dp))

        Fold("DNS", Ic.globe, K.gold, "${dns.name} · ${options.ip.title}${if (options.dnsBypass) " · خروج از تونل" else ""}${if (options.doh) " · DoH" else ""}",
            open and DNS != 0, { toggle(DNS) }) {
            DnsCard(options.dnsId, options.dnsBypass, on) { onOptions(options.copy(dnsId = it)) }
            Spacer(Modifier.height(10.dp))
            Toggle("خروج DNS از تونل", options.dnsBypass, on) { onOptions(options.copy(dnsBypass = it)) }
            Section("نوع آی‌پی") { Choice(IpFamily.entries, options.ip, { it.title }, on) { onOptions(options.copy(ip = it)) } }
            Toggle("DoH", options.doh, on) { onOptions(options.copy(doh = it)) }
        }

        Fold("اتصال", Ic.bolt, K.gold, listOfNotNull(if (options.iran) "Iran" else null, if (options.autoFallback) "Fallback" else null,
            "MTU ${mtuTitle(options.mtu)}", options.junk.title).joinToString(" · "), open and CONNECT != 0, { toggle(CONNECT) }) {
            Toggle("حالت ایران", options.iran, on) { onOptions(options.copy(iran = it)) }
            Toggle("پروتکل جایگزین", options.autoFallback, on && !options.iran) { onOptions(options.copy(autoFallback = it)) }
            Section("AWG Junk") { Choice(Junk.entries, options.junk, { it.title }, on) { onOptions(options.copy(junk = it)) } }
            Section("MTU") {
                Choice(Options.MTU_CHOICES, options.mtu.takeIf { it in Options.MTU_CHOICES } ?: 0, { mtuTitle(it) }, on) { onOptions(options.copy(mtu = it)) }
            }
        }

        Fold("Z-Core", Ic.lockOpen, K.z, if (options.z) "روشن" else "خاموش", open and ZCORE != 0, { toggle(ZCORE) }) {
            // the team gone: Z-Core off too, or the next connect asks for a route that is no longer there
            ZeroTrustCard(locked) { if (options.z) onOptions(options.copy(z = false)) }
        }

        Fold("ضد فیلترینگ", Ic.lock, K.ember, antiSummary(options), open and ANTI != 0, { toggle(ANTI) }) {
            Toggle("Fragment", options.fragment || options.iran, on && !options.iran) { onOptions(options.copy(fragment = it)) }
            if (options.fragment || options.iran) {
                Section("اندازه") { Choice(Frag.entries, options.frag, { it.title }, on) { onOptions(options.copy(frag = it)) } }
                Section("روش") { Choice(FragMode.entries, options.fragMode, { it.title }, on) { onOptions(options.copy(fragMode = it)) } }
            }
            Section("Noise") { Choice(Noize.entries, options.noize, { it.title }, on) { onOptions(options.copy(noize = it)) } }
            Section("SNI") { Choice(Sni.entries, options.sni, { it.title }, on) { onOptions(options.copy(sni = it)) } }
            Toggle("ECH", options.ech, on) { onOptions(options.copy(ech = it)) }
            Toggle("QUIC v2", options.quicV2, on) { onOptions(options.copy(quicV2 = it)) }
            Section("TLS fingerprint") { Choice(TlsPrint.entries, options.tlsPrint, { it.title }, on) { onOptions(options.copy(tlsPrint = it)) } }
            Toggle("پوشش API", options.apiShield, on) { onOptions(options.copy(apiShield = it)) }
            TextOption("کشور خروج", options.exitAllow, "DE, TR, FRA", on) { onOptions(options.copy(exitAllow = it)) }
            TextOption("پروکسی", options.proxy, "socks5://127.0.0.1:1080", on) { onOptions(options.copy(proxy = it)) }
            Spacer(Modifier.height(6.dp))
            SmallButton("پیش‌فرض", K.ember, on) { onOptions(antiDefaults(options)) }
        }

        AccountCard(locked, open and ACCOUNT != 0, { toggle(ACCOUNT) }, onForget)
    }
}

private const val DNS = 1
private const val CONNECT = 2
private const val ZCORE = 4
private const val ANTI = 8
private const val ACCOUNT = 16

/** Which settings cards are open, for the whole app run; all five closed at the start. */
internal object SettingsFolds {
    const val DEFAULT = 0
    var open by mutableIntStateOf(DEFAULT)
        private set
    fun toggle(bit: Int) { open = open xor bit }
    fun isOpen(bit: Int) = open and bit != 0
    /** For tests: back to the start. */
    fun reset() { open = DEFAULT }
    const val CARD_DNS = DNS
    const val CARD_CONNECT = CONNECT
    const val CARD_ZCORE = ZCORE
    const val CARD_ANTI = ANTI
    const val CARD_ACCOUNT = ACCOUNT
}

internal fun mtuTitle(m: Int): String = if (m == 0) "خودکار هوشمند" else fa(m)

/** The anti-filtering settings back as a fresh install has them; everything else as it is. */
internal fun antiDefaults(o: Options): Options {
    val d = Options()
    return o.copy(
        fragment = d.fragment, frag = d.frag, fragMode = d.fragMode, noize = d.noize, sni = d.sni, ech = d.ech,
        quicV2 = d.quicV2, tlsPrint = d.tlsPrint, apiShield = d.apiShield, exitAllow = d.exitAllow, proxy = d.proxy,
    )
}

private fun antiSummary(o: Options): String = listOfNotNull(
    if (o.fragment || o.iran) "Fragment" else null,
    o.noize.title,
    if (o.ech) "ECH" else null,
    if (o.quicV2) "QUIC v2" else null,
    o.tlsPrint.title,
).joinToString(" · ")

@Composable
private fun AccountCard(locked: Boolean, expanded: Boolean, onToggle: () -> Unit, onForget: () -> Unit) {
    val ctx = LocalContext.current
    val account by Engine.account.collectAsState()
    val busy by Engine.accountBusy.collectAsState()
    val info = remember(account, busy) { Engine.accountInfo(ctx) }
    val endpoint = remember(account) { Kanki.account(ctx, Kanki.WG)?.endpoint.orEmpty() }
    val lists by IpTest.state.collectAsState()
    val store = remember { EndpointStore.of(ctx) }
    // every list of every network is read and parsed: off the main thread
    val sizes by produceState(0 to 0, lists) {
        value = withContext(Dispatchers.IO) { store.reserveCount() to (store.backupBytes() + 1023) / 1024 }
    }
    val (reserve, backupKb) = sizes
    var ask by remember { mutableStateOf<Ask?>(null) }
    val scope = rememberCoroutineScope()
    Fold("اکانت و پشتیبان", Ic.inbox, K.ok, "${fa(reserve)} مخزن · ${fa(backupKb)} KB", expanded, onToggle) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Text("اکانت WARP", style = T.strong, color = K.champagne, modifier = Modifier.weight(1f))
            Badge(if (info.device.isNotBlank()) "فعال" else "ساخته نشده", if (info.device.isNotBlank()) K.ok else K.rose)
        }
        Spacer(Modifier.height(8.dp))
        KeyLine("Device", info.device.take(8).ifBlank { "—" } + if (info.device.length > 8) "…" else "")
        KeyLine("IPv4", info.ipv4.ifBlank { "—" })
        KeyLine("Endpoint", endpoint.ifBlank { "—" })
        KeyLine("WG / AWG", if (info.wireguard) "✓" else "—")
        KeyLine("MASQUE", if (info.masque) "✓" else "—")
        Spacer(Modifier.height(10.dp))
        SmallButton(if (busy) "…" else "اکانت تازه", if (busy) K.rose else K.ember, !locked && !busy) { ask = Ask.ACCOUNT }
        account?.let {
            Spacer(Modifier.height(6.dp))
            Text(it, style = T.small, color = if (it.startsWith("ساخته نشد")) K.ember else K.ok)
        }
        Spacer(Modifier.height(12.dp))
        KeyLine("مخزن", fa(reserve))
        KeyLine("بکاپ", "${fa(backupKb)} KB")
        Spacer(Modifier.height(8.dp))
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            SmallButton("پاک کردن مخزن", K.ember, reserve > 0) { ask = Ask.RESERVE }
            SmallButton("پاک کردن بکاپ", K.ember, backupKb > 0) { ask = Ask.BACKUP }
        }
    }
    ask?.let { a ->
        AlertDialog(
            onDismissRequest = { ask = null },
            containerColor = K.wine,
            title = { Text(a.title, style = T.strong, color = K.champagne) },
            text = { Text(a.body, style = T.body, color = K.rose) },
            confirmButton = {
                TextButton({
                    ask = null
                    when (a) {
                        Ask.ACCOUNT -> onForget()
                        Ask.RESERVE -> scope.launch(Dispatchers.IO) { store.clearAllReserves(); IpTest.load(ctx) }
                        Ask.BACKUP -> scope.launch(Dispatchers.IO) { store.clearAllBackups(); IpTest.load(ctx) }
                    }
                }) { Text(a.yes, style = T.strong, color = K.ember) }
            },
            dismissButton = { TextButton({ ask = null }) { Text("نه", style = T.strong, color = K.champagne) } },
        )
    }
}

private enum class Ask(val title: String, val body: String, val yes: String) {
    ACCOUNT("اکانت تازه؟", "اکانت فعلی حذف می‌شود.", "بساز"),
    RESERVE("پاک کردن مخزن؟", "همه‌ی دسته‌ها و شبکه‌ها؛ ۵۰ برتر می‌ماند.", "پاک کن"),
    BACKUP("پاک کردن بکاپ؟", "بکاپ اسکن‌های قبلی برنمی‌گردد.", "پاک کن"),
}

/** A folding card: icon, title and a one-line summary of what is set; tapping the head opens or closes it. */
@Composable
private fun Fold(title: String, icon: ImageVector, color: Color, summary: String, expanded: Boolean, onToggle: () -> Unit, content: @Composable () -> Unit) {
    Column(
        Modifier.fillMaxWidth().padding(bottom = 12.dp).clip(RoundedCornerShape(18.dp)).background(K.wine)
            .border(1.dp, if (expanded) color.copy(alpha = 0.45f) else K.wineLine, RoundedCornerShape(18.dp)),
    ) {
        Row(Modifier.fillMaxWidth().clickable(onClick = onToggle).padding(14.dp), verticalAlignment = Alignment.CenterVertically) {
            Box(Modifier.size(34.dp).clip(CircleShape).background(color.copy(alpha = 0.14f)), contentAlignment = Alignment.Center) {
                Icon(icon, null, tint = color, modifier = Modifier.size(18.dp))
            }
            Spacer(Modifier.width(10.dp))
            Column(Modifier.weight(1f)) {
                Text(title, style = T.strong, color = K.champagne)
                Text(summary, style = T.small.copy(fontSize = 11.sp), color = K.rose)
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
        Text(value, style = T.small.copy(textDirection = TextDirection.Ltr), color = K.champagne, maxLines = 1)
    }
}

@Composable
private fun Section(title: String, content: @Composable () -> Unit) {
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
private fun <E> Choice(items: List<E>, selected: E, name: (E) -> String, enabled: Boolean, onPick: (E) -> Unit) {
    androidx.compose.foundation.layout.FlowRow(
        Modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.spacedBy(6.dp),
        verticalArrangement = Arrangement.spacedBy(6.dp),
    ) {
        items.forEach { e ->
            val sel = e == selected
            Box(
                Modifier.heightIn(min = 34.dp).clip(RoundedCornerShape(17.dp))
                    .background(if (sel) K.gold else K.night)
                    .clickable(enabled = enabled) { onPick(e) }.padding(horizontal = 12.dp),
                contentAlignment = Alignment.Center,
            ) { Text(name(e), style = T.small.copy(fontSize = 12.sp), color = if (sel) K.night else K.champagne, maxLines = 1, softWrap = false) }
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
                colors = OutlinedTextFieldDefaults.colors(focusedBorderColor = K.gold, unfocusedBorderColor = K.wineLine, cursorColor = K.gold),
                modifier = Modifier.fillMaxWidth(),
            )
        }
    }
}
