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
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalLayoutDirection
import androidx.compose.ui.text.style.TextDirection
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.LayoutDirection
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import cafe.kankipro.warp.core.DnsStore
import cafe.kankipro.warp.core.EndpointStore
import cafe.kankipro.warp.core.Engine
import cafe.kankipro.warp.core.Frag
import cafe.kankipro.warp.core.FragMode
import cafe.kankipro.warp.core.GameJunk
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
 * «تنظیمات»: five folding cards, each with its icon, title and a one-line summary of what is set,
 * so the page stays short: all closed at the start, and what is opened stays open across tabs. One MTU for every mode (in
 * the gamer's card, where it matters most); the account card shows what is saved and how big the
 * reserve pools and backups are, with clear buttons that ask first.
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
        if (locked) Text("برای تغییر، اول قطع کن", style = T.small, color = K.warn)
        Spacer(Modifier.height(14.dp))

        Fold("DNS", Ic.globe, K.gold, "${dns.name} · ${options.ip.title}${if (options.doh) " · DoH" else ""}", open and DNS != 0, { toggle(DNS) }) {
            DnsCard(options.dnsId, on, options.dnsDirect, { onOptions(options.copy(dnsDirect = it)) }) { onOptions(options.copy(dnsId = it)) }
            Spacer(Modifier.height(10.dp))
            Section("نوع آی‌پی") { Choice(IpFamily.entries, options.ip, { it.title }, on) { onOptions(options.copy(ip = it)) } }
            Toggle("DNS رمزشده (DoH) داخل تونل", options.doh, on) { onOptions(options.copy(doh = it)) }
            Hint("پرسش‌های DNS گوشی با HTTPS داخل تونل می‌رود؛ هیچ DNS بی‌رمزی بیرون نمی‌رود. فقط با DNS کلادفلر؛ با شکن، الکترو و DNS دلخواه مستقیم خاموش می‌ماند.")
        }

        Fold("تنظیمات گیمر", Ic.gamepad, K.amber, "${options.gameJunk.title} · MTU ${mtuTitle(options.mtu)}", open and GAMER != 0, { toggle(GAMER) }) {
            Section("پوشش Amnezia (بسته‌ی آشغال)") { Choice(GameJunk.entries, options.gameJunk, { it.title }, on) { onOptions(options.copy(gameJunk = it)) } }
            Hint("فقط موقع دست‌دادن می‌رود، روی پینگ بازی اثری ندارد. سطحی که آخرین بار رد شد برای هر شبکه یادش می‌ماند.")
            Spacer(Modifier.height(12.dp))
            Section("MTU (برای همه‌ی حالت‌ها)") {
                Choice(Options.MTU_CHOICES, options.mtu.takeIf { it in Options.MTU_CHOICES } ?: 0, { mtuTitle(it) }, on) { onOptions(options.copy(mtu = it)) }
            }
            Hint("خودکار: ۱۲۸۰ (هیچ‌وقت کمتر، وگرنه اندروید آدرس IPv6 را نمی‌گذارد)؛ تونل داخلی Gool و Masque 2X همیشه ۱۱۸۰.")
            Spacer(Modifier.height(12.dp))
            ZeroTrustCard(locked)
        }

        Fold("کاربر عادی", Ic.shield, K.gold, listOfNotNull(if (options.iran) "حالت ایران" else null, if (options.autoFallback) "جایگزین خودکار" else "بی جایگزین").joinToString(" · "),
            open and NORMAL != 0, { toggle(NORMAL) }) {
            Toggle("حالت ایران", options.iran, on) { onOptions(options.copy(iran = it)) }
            Hint("اول MASQUE · HTTP/2 روی ۴۴۳ با تکه‌تکه؛ نشد Amnezia و بعد Gool.")
            Spacer(Modifier.height(10.dp))
            Toggle("پروتکل جایگزین خودکار", options.autoFallback, on && !options.iran) { onOptions(options.copy(autoFallback = it)) }
            Hint("اگر پروتکل انتخابی وصل نشد، تا دو پروتکل دیگر خودش امتحان می‌شود.")
        }

        Fold("ضد فیلترینگ", Ic.lock, K.ember, antiSummary(options), open and ANTI != 0, { toggle(ANTI) }) {
            Toggle("تکه‌تکه کردن دست‌دادن (Fragment)", options.fragment || options.iran, on && !options.iran) { onOptions(options.copy(fragment = it)) }
            if (options.fragment || options.iran) {
                Section("اندازه‌ی تکه‌ها") { Choice(Frag.entries, options.frag, { it.title }, on) { onOptions(options.copy(frag = it)) } }
                Section("روش تکه کردن") { Choice(FragMode.entries, options.fragMode, { it.title }, on) { onOptions(options.copy(fragMode = it)) } }
            }
            Section("بسته‌های آشغال (Noise)") { Choice(Noize.entries, options.noize, { it.title }, on) { onOptions(options.copy(noize = it)) } }
            Section("نام سرور MASQUE (SNI)") { Choice(Sni.entries, options.sni, { it.title }, on) { onOptions(options.copy(sni = it)) } }
            Toggle("پنهان کردن نام سرور (ECH)", options.ech, on) { onOptions(options.copy(ech = it)) }
            Toggle("QUIC v2 برای HTTP/3", options.quicV2, on) { onOptions(options.copy(quicV2 = it)) }
            Hint("پیش‌فرض خاموش: روی هیچ دروازه‌ای جواب نداد و هر بار چند ثانیه وقت می‌گرفت.")
            Spacer(Modifier.height(8.dp))
            Section("اثر انگشت TLS") { Choice(TlsPrint.entries, options.tlsPrint, { it.title }, on) { onOptions(options.copy(tlsPrint = it)) } }
            Toggle("همین پوشش برای ساخت اکانت", options.apiShield, on) { onOptions(options.copy(apiShield = it)) }
            TextOption("کشور یا شهر خروج", options.exitAllow, "DE, TR, FRA", on) { onOptions(options.copy(exitAllow = it)) }
            Hint("خالی = هر جا؛ کد کشور یا شهر، با ویرگول.")
            Spacer(Modifier.height(8.dp))
            TextOption("پروکسی بیرونی", options.proxy, "socks5://127.0.0.1:1080", on) { onOptions(options.copy(proxy = it)) }
            Spacer(Modifier.height(6.dp))
            SmallButton("برگرداندن پیش‌فرض‌ها", K.ember, on) { onOptions(antiDefaults(options)) }
        }

        AccountCard(locked, open and ACCOUNT != 0, { toggle(ACCOUNT) }, onForget)
    }
}

private const val DNS = 1
private const val GAMER = 2
private const val NORMAL = 4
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
    const val CARD_GAMER = GAMER
    const val CARD_NORMAL = NORMAL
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
    val busy = account?.startsWith("در حال") == true
    val info = remember(account, busy) { Engine.accountInfo(ctx) }
    val endpoint = remember(account) { Kanki.account(ctx, Kanki.WG)?.endpoint.orEmpty() }
    val lists by IpTest.state.collectAsState()
    val store = remember { EndpointStore.of(ctx) }
    val reserve = remember(lists) { store.reserveCount() }
    val backupKb = remember(lists) { (store.backupBytes() + 1023) / 1024 }
    var ask by remember { mutableStateOf<Ask?>(null) }
    Fold("اکانت و پشتیبان", Ic.inbox, K.ok, "${fa(reserve)} آی‌پی مخزن · بکاپ ${fa(backupKb)} KB", expanded, onToggle) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Text("اکانت WARP", style = T.strong, color = K.champagne, modifier = Modifier.weight(1f))
            Badge(if (info.device.isNotBlank()) "فعال" else "ساخته نشده", if (info.device.isNotBlank()) K.ok else K.rose)
        }
        Spacer(Modifier.height(8.dp))
        KeyLine("شناسه‌ی دستگاه", info.device.take(8).ifBlank { "—" } + if (info.device.length > 8) "…" else "")
        KeyLine("آی‌پی داخلی", info.ipv4.ifBlank { "—" })
        KeyLine("دروازه‌ی اختصاصی", endpoint.ifBlank { "—" })
        KeyLine("کلید WireGuard / Amnezia", if (info.wireguard) "✓" else "—")
        KeyLine("گواهی MASQUE", if (info.masque) "✓" else "—")
        Spacer(Modifier.height(10.dp))
        SmallButton(if (busy) "در حال ساخت…" else "اکانت تازه", if (busy) K.rose else K.ember, !locked && !busy) { ask = Ask.ACCOUNT }
        account?.let {
            Spacer(Modifier.height(6.dp))
            Text(it, style = T.small, color = if (it.startsWith("ساخته نشد")) K.ember else K.ok)
        }
        Spacer(Modifier.height(12.dp))
        KeyLine("آی‌پی‌های مخزن ذخیره (همه‌ی دسته‌ها)", fa(reserve))
        KeyLine("اندازه‌ی بکاپ اسکن‌های قبلی", "${fa(backupKb)} KB")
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
                        Ask.RESERVE -> { store.clearAllReserves(); IpTest.load(ctx) }
                        Ask.BACKUP -> { store.clearAllBackups(); IpTest.load(ctx) }
                    }
                }) { Text(a.yes, style = T.strong, color = K.ember) }
            },
            dismissButton = { TextButton({ ask = null }) { Text("نه", style = T.strong, color = K.champagne) } },
        )
    }
}

private enum class Ask(val title: String, val body: String, val yes: String) {
    ACCOUNT("اکانت تازه بسازم؟", "اکانت فعلی از این گوشی پاک و همین الان یک اکانت تازه ساخته می‌شود.", "بساز"),
    RESERVE("مخزن ذخیره پاک شود؟", "همه‌ی آی‌پی‌های زنده‌ی ذخیره‌شده (همه‌ی دسته‌ها و شبکه‌ها) پاک می‌شود؛ ۵۰ برتر هر دسته می‌ماند.", "پاک کن"),
    BACKUP("بکاپ اسکن‌ها پاک شود؟", "لیست‌های اسکن قبلی پاک می‌شود و دیگر برنمی‌گردند.", "پاک کن"),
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
private fun Hint(text: String) = Text(text, style = T.small.copy(fontSize = 11.sp), color = K.rose.copy(alpha = 0.85f))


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
