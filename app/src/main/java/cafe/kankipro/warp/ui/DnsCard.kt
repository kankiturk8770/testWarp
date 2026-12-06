package cafe.kankipro.warp.ui

import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Icon
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import androidx.lifecycle.compose.LocalLifecycleOwner
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.style.TextDirection
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import cafe.kankipro.warp.core.DnsProfile
import cafe.kankipro.warp.core.DnsStore
import cafe.kankipro.warp.core.PrivateDns
import cafe.kankipro.warp.core.DnsRouting
import cafe.kankipro.warp.core.SharedPrefsKv

/**
 * The DNS choice: the four that come with the app and the user's own, each a row with its two
 * addresses; the user's own can be edited or deleted, and a small form adds one (checked before saving).
 */
@Composable
fun DnsCard(
    selected: String,
    bypass: Boolean,
    enabled: Boolean,
    privateDns: String? = null,
    onPick: (String) -> Unit,
) {
    val ctx = LocalContext.current
    val store = remember { DnsStore(SharedPrefsKv.of(ctx)) }
    var version by remember { mutableIntStateOf(0) }
    val all = remember(version) { store.all() }
    val chosen = all.firstOrNull { it.id == selected } ?: DnsStore.BUILT_IN[0]
    val plan = remember(chosen, bypass) { DnsRouting.plan(chosen, bypass) }
    // read again each time the app comes back to the front: the user may have just changed it in the phone's settings
    var resumed by remember { mutableIntStateOf(0) }
    val owner = LocalLifecycleOwner.current
    DisposableEffect(owner) {
        val watch = LifecycleEventObserver { _, e -> if (e == Lifecycle.Event.ON_RESUME) resumed++ }
        owner.lifecycle.addObserver(watch)
        onDispose { owner.lifecycle.removeObserver(watch) }
    }
    val pdns = privateDns ?: remember(selected, version, resumed) { PrivateDns.mode(ctx) }
    var editing by remember { mutableStateOf<DnsProfile?>(null) }
    var adding by remember { mutableStateOf(false) }
    var name by remember { mutableStateOf("") }
    var primary by remember { mutableStateOf("") }
    var secondary by remember { mutableStateOf("") }
    var error by remember { mutableStateOf<String?>(null) }
    fun open(p: DnsProfile?) {
        editing = p; adding = p == null
        name = p?.name.orEmpty(); primary = p?.primary.orEmpty(); secondary = p?.secondary.orEmpty(); error = null
    }
    Column(
        Modifier.fillMaxWidth().clip(RoundedCornerShape(16.dp)).background(K.wine)
            .border(1.dp, K.wineLine, RoundedCornerShape(16.dp)).padding(10.dp)
    ) {
        all.forEach { p ->
            val on = p.id == selected
            Row(
                Modifier.fillMaxWidth().padding(vertical = 2.dp).clip(RoundedCornerShape(10.dp))
                    .background(if (on) K.night else Color.Transparent)
                    .clickable(enabled = enabled) { onPick(p.id) }.padding(horizontal = 8.dp, vertical = 6.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Column(Modifier.weight(1f)) {
                    Text(p.name, style = T.strong.copy(fontSize = 13.sp), color = if (on) K.gold else K.champagne, maxLines = 1)
                    Text(ltr(p.servers.joinToString("  ")), style = T.small.copy(fontSize = 11.sp, textDirection = TextDirection.Ltr),
                        color = K.rose, maxLines = 1)
                }
                if (!p.isBuiltIn) {
                    Icon(Ic.close, "حذف", tint = K.rose, modifier = Modifier.size(18.dp).clip(CircleShape).clickable(enabled = enabled) {
                        store.delete(p.id)
                        if (on) onPick(DnsStore.DEFAULT_ID)
                        version++
                    })
                    Spacer(Modifier.width(8.dp))
                    Text("ویرایش", style = T.small.copy(fontSize = 11.sp), color = K.gold,
                        modifier = Modifier.clickable(enabled = enabled) { open(p) })
                    Spacer(Modifier.width(8.dp))
                }
                Box16(on)
            }
        }
        Text(if (plan.bypass) "Split · " + ltr(plan.excluded.joinToString(", ")) else "Tunnel · 0.0.0.0/0" + if (plan.ipv6) "" else " · IPv4",
            style = T.small.copy(fontSize = 11.sp, textDirection = TextDirection.Ltr), color = K.ok)
        if (chosen.id != DnsStore.DEFAULT_ID && chosen.id != "adguard" && PrivateDns.blocks(pdns)) {
            Spacer(Modifier.height(4.dp))
            Text(PrivateDns.WARNING, style = T.small.copy(fontSize = 11.sp), color = K.ember)
        }
        Spacer(Modifier.height(6.dp))
        if (adding || editing != null) {
            Field("اسم", name, KeyboardType.Text) { name = it }
            Spacer(Modifier.height(6.dp))
            Field("DNS 1", primary, KeyboardType.Uri) { primary = it.trim() }
            Spacer(Modifier.height(6.dp))
            Field("DNS 2", secondary, KeyboardType.Uri) { secondary = it.trim() }
            error?.let { Spacer(Modifier.height(4.dp)); Text(it, style = T.small, color = K.ember) }
            Spacer(Modifier.height(8.dp))
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                SmallButton("ذخیره", K.gold, enabled) {
                    val r = editing?.let { store.update(it.id, name, primary, secondary) } ?: store.add(name, primary, secondary)
                    r.onSuccess { p -> adding = false; editing = null; version++; onPick(p.id) }
                        .onFailure { error = it.message }
                }
                SmallButton("انصراف", K.rose, true) { adding = false; editing = null; error = null }
            }
        } else {
            SmallButton("+ DNS دلخواه", K.gold, enabled) { open(null) }
        }
    }
}

@Composable
private fun Box16(on: Boolean) {
    androidx.compose.foundation.layout.Box(
        Modifier.size(16.dp).clip(CircleShape)
            .border(2.dp, if (on) K.gold else K.wineLine, CircleShape)
            .padding(4.dp).clip(CircleShape).background(if (on) K.gold else Color.Transparent)
    )
}
