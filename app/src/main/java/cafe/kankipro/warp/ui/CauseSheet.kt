package cafe.kankipro.warp.ui

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.material3.Icon
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import cafe.kankipro.warp.core.Cause
import cafe.kankipro.warp.core.Check
import cafe.kankipro.warp.core.ConnState

/** The line under «وصل نشد»: the main cause, and with a tap all of it. */
@Composable
internal fun CauseLine(text: String, onOpen: (() -> Unit)?) {
    Row(
        Modifier.clip(InnerShape).then(if (onOpen != null) Modifier.tap(onClick = onOpen).background(K.bad.copy(alpha = 0.10f)) else Modifier).padding(start = 10.dp, end = 6.dp, top = 2.dp, bottom = 2.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Text(text, style = T.tiny.copy(lineHeight = 15.sp), color = K.text, maxLines = 2, overflow = TextOverflow.Ellipsis, modifier = Modifier.weight(1f, fill = false))
        if (onOpen != null) Icon(Ic.next, "چرا وصل نشد", tint = K.badText, modifier = Modifier.padding(start = 4.dp).size(18.dp))
    }
}

/** «چرا وصل نشد» (0.23.4): the main cause, what was measured one after the other, and what can be done. */
@Composable
internal fun CauseSheet(s: ConnState, onClose: () -> Unit) {
    val cause = s.cause ?: return
    val ctx = LocalContext.current
    val who = listOfNotNull(
        s.errScope?.let { ltr(it.transport.short + if (it.z) " · Z-Core" else "") },
        s.exit?.let { "از کانفیگ " + listOfNotNull(flag(it.cc), it.place().takeIf { p -> p != "کانفیگ" }).joinToString(" ") }?.trim(),
    ).joinToString("  ·  ")
    KSheet("چرا وصل نشد", onClose, subtitle = who.ifBlank { null },
        footer = { TonalButton("کپی علت", Ic.copy, Modifier.fillMaxWidth()) { copy(ctx, cause.text("$who  ·  ${s.error.orEmpty()}")) } }) { CausePart(cause, s.error.orEmpty()) }
}

/** What the sheet holds. */
@Composable
internal fun ColumnScope.CausePart(cause: Cause, code: String) {
    Column(Modifier.fillMaxWidth().clip(InnerShape).background(K.bad.copy(alpha = 0.10f)).padding(14.dp)) {
        Text(cause.short, style = T.strong.copy(lineHeight = 25.sp), color = K.text)
        if (cause.story != cause.short) {
            Spacer(Modifier.height(6.dp))
            Text(cause.story, style = T.small.copy(lineHeight = 21.sp), color = K.dim)
        }
    }
    if (cause.checks.isNotEmpty()) {
        Spacer(Modifier.height(16.dp))
        Section("آن‌چه اندازه گرفته شد") {
            Column(Modifier.fillMaxWidth().clip(InnerShape).background(K.row).padding(horizontal = 12.dp, vertical = 5.dp)) {
                cause.checks.forEachIndexed { i, c ->
                    if (i > 0) Hairline()
                    CheckRow(c)
                }
            }
        }
    }
    if (cause.sites.size > 1) {
        Section("مرکز کلادفلر از هر بازه") {
            Column(Modifier.fillMaxWidth().clip(InnerShape).background(K.row).padding(horizontal = 12.dp, vertical = 5.dp)) {
                SiteRow("بازه", "کانفیگ", "خط خودت", head = true)
                cause.sites.forEach { Hairline(); SiteRow(it.net, it.config.ifEmpty { "—" }, it.line.ifEmpty { "—" }) }
            }
        }
    }
    if (cause.tips.isNotEmpty()) {
        if (cause.checks.isEmpty()) Spacer(Modifier.height(16.dp))
        Section("چه کار می‌شود کرد") {
            Column(Modifier.fillMaxWidth(), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                cause.tips.forEach { t ->
                    Row {
                        Box(Modifier.height(21.dp), contentAlignment = Alignment.Center) { Dot(K.link, 5.dp) }
                        Spacer(Modifier.width(9.dp))
                        Text(t, style = T.small.copy(lineHeight = 21.sp), color = K.text)
                    }
                }
            }
        }
    }
    if (cause.checks.isEmpty() && cause.tips.isEmpty()) Spacer(Modifier.height(16.dp))
    Section("متن هسته") {
        SelectionContainer { Text(cause.raw.ifBlank { code }, style = T.code.copy(lineHeight = 16.sp), color = K.dim, modifier = Modifier.fillMaxWidth()) }
    }
}

/** One address range and the site it leads to, by the config and by the own line. */
@Composable
private fun SiteRow(net: String, config: String, line: String, head: Boolean = false) {
    Row(Modifier.fillMaxWidth().padding(vertical = 7.dp)) {
        listOf(net to 1.4f, config to 1f, line to 1f).forEach { (text, share) ->
            Text(if (head) text else ltr(text), style = if (head) T.tiny else T.code.copy(lineHeight = 16.sp), color = if (head || text == "—") K.dim else K.text,
                textAlign = TextAlign.Right, modifier = Modifier.weight(share))
        }
    }
}

@Composable
private fun CheckRow(c: Check) {
    val color = when (c.ok) { true -> K.okText; false -> K.badText; null -> K.link }
    Row(Modifier.fillMaxWidth().padding(vertical = 7.dp)) {
        Icon(when (c.ok) { true -> Ic.check; false -> Ic.close; null -> Ic.info }, when (c.ok) { true -> "درست"; false -> "خراب"; null -> "دانستنی" },
            tint = color, modifier = Modifier.padding(top = 2.dp).size(17.dp))
        Spacer(Modifier.width(9.dp))
        Text(c.text, style = T.small.copy(lineHeight = 21.sp), color = if (c.ok == false) K.text else K.dim, modifier = Modifier.weight(1f))
    }
}
