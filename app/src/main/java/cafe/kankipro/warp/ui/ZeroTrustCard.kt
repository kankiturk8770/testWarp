package cafe.kankipro.warp.ui

import android.content.ClipboardManager
import android.content.Context
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.BasicTextField
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.CircularProgressIndicator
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
import androidx.compose.ui.graphics.SolidColor
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.text.style.TextDirection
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
    var code by remember { mutableStateOf("") }
    var link by remember { mutableStateOf("") }
    var manual by remember { mutableStateOf(false) }
    var admin by remember { mutableStateOf(false) }
    val on = z.step == ZeroTrust.Step.ON
    val working = z.step == ZeroTrust.Step.WORKING
    Column(Modifier.fillMaxWidth()) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Text("Z-Core · Zero Trust", style = T.strong, color = K.champagne, modifier = Modifier.weight(1f))
            Badge(if (on) "فعال" else if (working) "…" else "خاموش", if (on) K.ok else K.rose)
        }
        Spacer(Modifier.height(10.dp))
        when {
            working -> Row(verticalAlignment = Alignment.CenterVertically) {
                CircularProgressIndicator(color = K.z, strokeWidth = 2.dp, modifier = Modifier.size(18.dp))
                Spacer(Modifier.width(10.dp))
                Text(z.message, style = T.small, color = K.z)
            }
            on -> {
                KeyLineSmall("تیم", ltr("${z.team}.cloudflareaccess.com"))
                KeyLineSmall("دستگاه WireGuard", "ثبت شده")
                KeyLineSmall("گواهی Masque", if (z.masque) "ثبت شده" else "ندارد")
                if (!z.masque) {
                    Spacer(Modifier.height(8.dp))
                    if (!ZeroTrust.hasServiceToken(ctx)) {
                        Field("توکن مرورگر (com.cloudflare.warp://…)", link, KeyboardType.Uri) { link = it.trim() }
                        Spacer(Modifier.height(6.dp))
                    }
                    SmallButton("تکمیل گواهی Masque", K.z, !locked && (ZeroTrust.hasServiceToken(ctx) || link.length >= 32)) {
                        ZeroTrust.completeMasque(ctx, link)
                    }
                }
                Spacer(Modifier.height(8.dp))
                SmallButton("حذف", K.ember, !locked) { ZeroTrust.remove(ctx); onRemoved() }
            }
            else -> {
                CodeField(code) { code = it }
                Spacer(Modifier.height(8.dp))
                SmallButton("فعال‌سازی", K.z, !locked && code.isNotBlank()) { ZeroTrust.activate(ctx, code) }
            }
        }
        if (z.error.isNotEmpty()) {
            Spacer(Modifier.height(6.dp))
            Text("ERR: ${z.error}", style = T.small.copy(textDirection = TextDirection.Ltr), color = K.ember)
        }
        Spacer(Modifier.height(12.dp))
        // what only the team's owner needs: a friend's KZ1 code, and joining with a browser token
        Row(
            Modifier.fillMaxWidth().clip(RowShape).clickable { admin = !admin }.padding(vertical = 6.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Text("گزینه‌های مدیر تیم", style = T.small.copy(fontSize = 12.sp), color = K.zLight, modifier = Modifier.weight(1f))
            androidx.compose.material3.Icon(if (admin) Ic.up else Ic.down, null, tint = K.rose, modifier = Modifier.size(18.dp))
        }
        if (admin) {
            InviteBuilder()
            if (!on && !working) {
                Spacer(Modifier.height(8.dp))
                ManualLink(manual) { manual = !manual }
                if (manual) {
                    Spacer(Modifier.height(6.dp))
                    Field("لینک com.cloudflare.warp://… یا توکن", link, KeyboardType.Uri) { link = it.trim() }
                    Spacer(Modifier.height(6.dp))
                    SmallButton("ثبت", K.gold, !locked && link.length >= 32) { ZeroTrust.join(ctx, link) }
                }
            }
        }
    }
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
    Text("ساخت کد دعوت (KZ1)", style = T.small.copy(fontSize = 12.sp), color = K.z,
        modifier = Modifier.clip(RoundedCornerShape(8.dp)).clickable { open = !open }.padding(vertical = 4.dp))
    if (!open) return
    Spacer(Modifier.height(6.dp))
    Field("تیم", team, KeyboardType.Uri) { team = it.trim(); bad = false }
    Spacer(Modifier.height(6.dp))
    Field("CF-Access-Client-Id", id, KeyboardType.Ascii) { id = it.trim(); bad = false }
    Spacer(Modifier.height(6.dp))
    Field("CF-Access-Client-Secret", secret, KeyboardType.Password) { secret = it.trim(); bad = false }
    Spacer(Modifier.height(8.dp))
    SmallButton("ساخت و کپی", K.z, team.isNotBlank() && id.isNotBlank() && secret.isNotBlank()) {
        val inv = ZeroTrust.Invite(ZeroTrust.normalize(team), id, secret)
        if (!ZeroTrust.valid(inv)) bad = true else copy(ctx, ZeroTrust.encodeInvite(inv.team, inv.clientId, inv.secret))
    }
    if (bad) {
        Spacer(Modifier.height(4.dp))
        Text("ERR: INVALID_Z_CODE", style = T.small.copy(textDirection = TextDirection.Ltr), color = K.ember)
    }
}

/** The activation code field with «چسباندن». */
@Composable
private fun CodeField(value: String, onChange: (String) -> Unit) {
    val ctx = LocalContext.current
    Row(verticalAlignment = Alignment.Bottom) {
        Column(Modifier.weight(1f)) { Field("کد فعال‌سازی", value, KeyboardType.Ascii, onChange) }
        Spacer(Modifier.width(8.dp))
        SmallButton("چسباندن", K.gold, true) { clip(ctx)?.let(onChange) }
    }
}

@Composable
private fun ManualLink(open: Boolean, onClick: () -> Unit) {
    Text("ورود با توکن", style = T.small.copy(fontSize = 11.sp), color = K.rose.copy(alpha = if (open) 0.9f else 0.6f),
        modifier = Modifier.clip(RoundedCornerShape(8.dp)).clickable(onClick = onClick).padding(vertical = 4.dp))
}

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
        containerColor = K.night,
        title = { Text("فعال‌سازی Z-Core", style = T.strong, color = K.champagne) },
        text = {
            Column {
                CodeField(code) { code = it }
                Spacer(Modifier.height(12.dp))
                Row(
                    Modifier.fillMaxWidth().heightIn(min = 44.dp).clip(RoundedCornerShape(14.dp))
                        .background(if (code.isNotBlank() && !working) K.z else K.wine)
                        .border(1.dp, K.z, RoundedCornerShape(14.dp))
                        .clickable(enabled = code.isNotBlank() && !working) {
                            ZeroTrust.activate(ctx, code) { onActive() }
                        },
                    horizontalArrangement = Arrangement.Center, verticalAlignment = Alignment.CenterVertically,
                ) {
                    if (working) {
                        CircularProgressIndicator(color = K.z, strokeWidth = 2.dp, modifier = Modifier.size(18.dp))
                        Spacer(Modifier.width(8.dp))
                    }
                    Text(if (working) "ثبت…" else "فعال‌سازی", style = T.strong.copy(fontSize = 14.sp),
                        color = if (code.isNotBlank() && !working) K.night else K.champagne)
                }
                if (z.error.isNotEmpty()) {
                    Spacer(Modifier.height(8.dp))
                    Text("ERR: ${z.error}", style = T.small.copy(textDirection = TextDirection.Ltr), color = K.ember)
                }
                Spacer(Modifier.height(10.dp))
                ManualLink(manual) { manual = !manual }
                if (manual) {
                    Spacer(Modifier.height(6.dp))
                    Field("لینک com.cloudflare.warp://… یا توکن", link, KeyboardType.Uri) { link = it.trim() }
                    Spacer(Modifier.height(6.dp))
                    SmallButton("ثبت", K.gold, !working && link.length >= 32) { ZeroTrust.join(ctx, link) { onActive() } }
                }
            }
        },
        confirmButton = {},
        dismissButton = { if (!working) androidx.compose.material3.TextButton(onClose) { Text("بستن", style = T.strong, color = K.rose) } },
    )
}

@Composable
private fun KeyLineSmall(label: String, value: String) {
    Row(Modifier.fillMaxWidth().padding(vertical = 2.dp)) {
        Text(label, style = T.small, color = K.rose, modifier = Modifier.weight(1f))
        Text(value, style = T.small.copy(textDirection = TextDirection.Content), color = K.champagne)
    }
}

/** A one-line field in the card's style; text inside is left to right (team, code, token). */
@Composable
internal fun Field(hint: String, value: String, type: KeyboardType, onChange: (String) -> Unit) {
    Column {
        Text(hint, style = T.small.copy(fontSize = 11.sp), color = K.rose)
        Spacer(Modifier.height(4.dp))
        BasicTextField(
            value, onChange, singleLine = true,
            keyboardOptions = KeyboardOptions(keyboardType = type, autoCorrectEnabled = false),
            textStyle = T.mono.copy(color = K.champagne, fontSize = 14.sp, textDirection = TextDirection.Ltr),
            cursorBrush = SolidColor(K.gold),
            // a secret is shown as dots, as any password field
            visualTransformation = if (type == KeyboardType.Password) PasswordVisualTransformation() else VisualTransformation.None,
            modifier = Modifier.fillMaxWidth().glass(RowShape, fill = K.night).padding(horizontal = 12.dp, vertical = 10.dp),
        )
    }
}

/** The yes a Zero Trust enrolment link needs before this phone joins [team] (any app can open such a link). */
@Composable
fun JoinDialog(team: String, onJoin: () -> Unit, onCancel: () -> Unit) {
    AlertDialog(
        onDismissRequest = onCancel,
        containerColor = K.wine,
        title = { Text(ZeroTrust.joinQuestion(team), style = T.strong, color = K.champagne) },
        text = { Text("این لینک گوشی را عضو تیم Zero Trust «$team» می‌کند. فقط اگر خودت لینک را باز کردی بپذیر.", style = T.body, color = K.rose) },
        confirmButton = { TextButton(onJoin) { Text("عضویت", style = T.strong, color = K.z) } },
        dismissButton = { TextButton(onCancel) { Text("لغو", style = T.strong, color = K.champagne) } },
    )
}
