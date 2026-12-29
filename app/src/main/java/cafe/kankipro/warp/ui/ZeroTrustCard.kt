package cafe.kankipro.warp.ui

import android.content.ClipboardManager
import android.content.Context
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import cafe.kankipro.warp.core.ZeroTrust

private fun clip(ctx: Context): String? {
    val cm = ctx.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
    return cm.primaryClip?.getItemAt(0)?.coerceToText(ctx)?.toString()?.trim()
}

/**
 * The Zero Trust card in the settings. Off: the activation code (KZ1-… from whoever runs the
 * team) or, under a faint link, a browser token. On: the team, whether its MASQUE certificate is there
 * («تکمیل گواهی Masque تیم» when not) and «حذف». Always: «ساخت کد دعوت (KZ1)» for the team's owner.
 */
@Composable
fun ZeroTrustCard(locked: Boolean, onRemoved: () -> Unit) {
    val ctx = LocalContext.current
    val z by ZeroTrust.state.collectAsState()
    LaunchedEffect(Unit) { ZeroTrust.refresh(ctx) }
    ZeroTrustView(z, locked, onRemoved)
}

/** The card for the state [z] (also drawn alone in the screenshots). */
@OptIn(ExperimentalLayoutApi::class)
@Composable
internal fun ZeroTrustView(z: ZeroTrust.State, locked: Boolean = false, onRemoved: () -> Unit = {}) {
    val ctx = LocalContext.current
    var code by remember { mutableStateOf("") }
    var link by remember { mutableStateOf("") }
    var manual by remember { mutableStateOf(false) }
    var admin by remember { mutableStateOf(false) }
    val on = z.step == ZeroTrust.Step.ON
    val working = z.step == ZeroTrust.Step.WORKING
    var ask by remember { mutableStateOf(false) }
    Panel {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Text("Z-Core · Zero Trust", style = T.strong, color = K.text, modifier = Modifier.weight(1f))
            Badge(if (on) "فعال" else if (working) "…" else "خاموش", if (on) K.okText else K.dim)
        }
        Spacer(Modifier.height(12.dp))
        when {
            working -> Row(Modifier.heightIn(min = 44.dp), verticalAlignment = Alignment.CenterVertically) {
                CircularProgressIndicator(color = K.z, strokeWidth = 2.dp, trackColor = K.pill, modifier = Modifier.size(18.dp))
                Spacer(Modifier.width(10.dp))
                Text(z.message, style = T.small, color = K.zText)
            }
            on -> {
                Row(Modifier.fillMaxWidth().clip(InnerShape).background(K.z.copy(alpha = 0.10f)).heightIn(min = 54.dp).padding(horizontal = 14.dp), verticalAlignment = Alignment.CenterVertically) {
                    Icon(Ic.shield, null, tint = K.zText, modifier = Modifier.size(20.dp))
                    Spacer(Modifier.width(11.dp))
                    Text("${z.team}.cloudflareaccess.com", style = T.code.copy(fontSize = 12.sp, textAlign = TextAlign.Right), color = K.text, maxLines = 1, overflow = TextOverflow.Ellipsis, modifier = Modifier.weight(1f))
                }
                Spacer(Modifier.height(10.dp))
                FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    Badge(rtl("دستگاه " + ltr("WireGuard") + ": ثبت شده"), K.okText, big = true)
                    Badge(rtl("کلید " + ltr("Masque") + ": " + if (z.masque) "ثبت شده" else "ندارد"), if (z.masque) K.okText else K.warn, big = true)
                }
                if (!z.masque) {
                    Spacer(Modifier.height(12.dp))
                    if (!ZeroTrust.hasServiceToken(ctx)) {
                        Field("توکن مرورگر (com.cloudflare.warp://…)", link, KeyboardType.Uri) { link = it.trim() }
                        Spacer(Modifier.height(8.dp))
                    }
                    TonalButton("تکمیل گواهی Masque", Ic.verified, Modifier.fillMaxWidth(), !locked && (ZeroTrust.hasServiceToken(ctx) || link.length >= 32), 44.dp, K.zText, on = true) {
                        ZeroTrust.completeMasque(ctx, link)
                    }
                }
                Spacer(Modifier.height(12.dp))
                SmallButton("حذف", K.badText, !locked, icon = Ic.trash) { ask = true }
            }
            else -> {
                CodeField(code) { code = it }
                Spacer(Modifier.height(10.dp))
                TonalButton("فعال‌سازی", Ic.shield, Modifier.fillMaxWidth(), !locked && code.isNotBlank(), 44.dp, K.zText, on = true) { ZeroTrust.activate(ctx, code) }
            }
        }
        if (z.error.isNotEmpty()) { Spacer(Modifier.height(10.dp)); Badge("ERR: ${z.error}", K.badText, code = true) }
    }
    Spacer(Modifier.height(12.dp))
    // what only the team's owner needs: a friend's KZ1 code, and joining with a browser token
    Panel(padding = PaddingValues(horizontal = 12.dp, vertical = 6.dp)) {
        FoldLink("گزینه‌های مدیر تیم", admin, K.zText, Modifier.fillMaxWidth()) { admin = !admin }
        if (admin) {
            InviteBuilder()
            if (!on && !working) {
                ManualLink(manual) { manual = !manual }
                if (manual) {
                    Field("لینک com.cloudflare.warp://… یا توکن", link, KeyboardType.Uri) { link = it.trim() }
                    Spacer(Modifier.height(8.dp))
                    SmallButton("ثبت", K.link, !locked && link.length >= 32) { ZeroTrust.join(ctx, link) }
                    Spacer(Modifier.height(8.dp))
                }
            }
        }
    }
    if (ask) ConfirmDialog("حذف Z-Core؟", "گوشی از تیم بیرون می‌آید؛ برای برگشت کد فعال‌سازی لازم است.", "حذف", onClose = { ask = false }) { ZeroTrust.remove(ctx); onRemoved() }
}

/**
 * «ساخت کد دعوت (KZ1)»: team, Service Token client ID and secret (prefilled from the saved code) into
 * one KZ1-… line, copied with one tap, for a friend's «کد فعال‌سازی».
 */
@Composable
private fun InviteBuilder() {
    val ctx = LocalContext.current
    var open by remember { mutableStateOf(false) }
    val saved = remember(open) { ZeroTrust.savedInvite(ctx) }
    var team by remember(saved) { mutableStateOf(saved?.team.orEmpty()) }
    var id by remember(saved) { mutableStateOf(saved?.clientId.orEmpty()) }
    var secret by remember(saved) { mutableStateOf(saved?.secret.orEmpty()) }
    var bad by remember { mutableStateOf(false) }
    FoldLink("ساخت کد دعوت (KZ1)", open, K.dim) { open = !open }
    if (!open) return
    Field("تیم", team, KeyboardType.Uri) { team = it.trim(); bad = false }
    Spacer(Modifier.height(8.dp))
    Field("CF-Access-Client-Id", id, KeyboardType.Ascii) { id = it.trim(); bad = false }
    Spacer(Modifier.height(8.dp))
    Field("CF-Access-Client-Secret", secret, KeyboardType.Password) { secret = it.trim(); bad = false }
    Spacer(Modifier.height(10.dp))
    SmallButton("ساخت و کپی", K.zText, team.isNotBlank() && id.isNotBlank() && secret.isNotBlank(), icon = Ic.copy) {
        val inv = ZeroTrust.Invite(ZeroTrust.normalize(team), id, secret)
        if (!ZeroTrust.valid(inv)) bad = true else copy(ctx, ZeroTrust.encodeInvite(inv.team, inv.clientId, inv.secret))
    }
    if (bad) { Spacer(Modifier.height(8.dp)); Badge("ERR: INVALID_Z_CODE", K.badText, code = true) }
    Spacer(Modifier.height(8.dp))
}

/** The activation code field with «چسباندن». */
@Composable
private fun CodeField(value: String, onChange: (String) -> Unit) {
    val ctx = LocalContext.current
    Row(verticalAlignment = Alignment.Bottom) {
        Column(Modifier.weight(1f)) { Field("کد فعال‌سازی", value, KeyboardType.Ascii, onChange) }
        Spacer(Modifier.width(8.dp))
        SmallButton("چسباندن", K.link, height = 42.dp) { clip(ctx)?.let(onChange) }
    }
}

@Composable
private fun ManualLink(open: Boolean, onClick: () -> Unit) = FoldLink("ورود با توکن", open, K.dim, onClick = onClick)

/**
 * «فعال‌سازی Z-Core»: the small window the Z-Core button opens while no team is active. On success it
 * closes and [onActive] turns Z-Core on.
 */
@Composable
internal fun ZDialog(onClose: () -> Unit, onActive: () -> Unit) {
    val ctx = LocalContext.current
    val z by ZeroTrust.state.collectAsState()
    var code by remember { mutableStateOf("") }
    var link by remember { mutableStateOf("") }
    var manual by remember { mutableStateOf(false) }
    val working = z.step == ZeroTrust.Step.WORKING
    LaunchedEffect(Unit) { ZeroTrust.clearError() }
    AlertDialog(
        onDismissRequest = { if (!working) onClose() },
        containerColor = K.elevated, shape = CardShape,
        title = { Text("فعال‌سازی Z-Core", style = T.strong.copy(fontSize = 17.sp), color = K.text) },
        text = {
            Column {
                CodeField(code) { code = it }
                Spacer(Modifier.height(12.dp))
                val ready = code.isNotBlank() && !working
                Row(
                    Modifier.fillMaxWidth().heightIn(min = 46.dp).tap(ready) { ZeroTrust.activate(ctx, code) { onActive() } }
                        .background(if (ready) K.zText else K.pill),
                    horizontalArrangement = Arrangement.Center, verticalAlignment = Alignment.CenterVertically,
                ) {
                    if (working) {
                        CircularProgressIndicator(color = K.zText, strokeWidth = 2.dp, trackColor = K.pill, modifier = Modifier.size(18.dp))
                        Spacer(Modifier.width(8.dp))
                    }
                    Text(if (working) "ثبت…" else "فعال‌سازی", style = T.strong.copy(fontSize = 14.sp), color = if (ready) K.canvas else K.dim)
                }
                if (z.error.isNotEmpty()) { Spacer(Modifier.height(10.dp)); Badge("ERR: ${z.error}", K.badText, code = true) }
                Spacer(Modifier.height(6.dp))
                ManualLink(manual) { manual = !manual }
                if (manual) {
                    Field("لینک com.cloudflare.warp://… یا توکن", link, KeyboardType.Uri) { link = it.trim() }
                    Spacer(Modifier.height(8.dp))
                    SmallButton("ثبت", K.link, !working && link.length >= 32) { ZeroTrust.join(ctx, link) { onActive() } }
                }
            }
        },
        confirmButton = {},
        dismissButton = { if (!working) TextButton(onClose) { Text("بستن", style = T.strong, color = K.dim) } },
    )
}

/** The yes a Zero Trust enrolment link needs before this phone joins [team] (any app can open such a link). */
@Composable
fun JoinDialog(team: String, onJoin: () -> Unit, onCancel: () -> Unit) {
    AlertDialog(
        onDismissRequest = onCancel,
        containerColor = K.elevated, shape = CardShape,
        title = { Text(ZeroTrust.joinQuestion(team), style = T.strong, color = K.text) },
        text = { Text("این لینک گوشی را عضو تیم Zero Trust «$team» می‌کند. فقط اگر خودت لینک را باز کردی بپذیر.", style = T.body, color = K.dim) },
        confirmButton = { TextButton(onJoin) { Text("عضویت", style = T.strong, color = K.zText) } },
        dismissButton = { TextButton(onCancel) { Text("لغو", style = T.strong, color = K.text) } },
    )
}
