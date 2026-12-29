package cafe.kankipro.warp.ui

import androidx.compose.foundation.background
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
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import cafe.kankipro.warp.core.DnsProfile
import cafe.kankipro.warp.core.DnsStore
import cafe.kankipro.warp.core.PrivateDns
import cafe.kankipro.warp.core.SharedPrefsKv

/**
 * The DNS choice: the four that come with the app and the user's own, each a card with its two
 * addresses; the user's own can be edited or deleted, and a small form adds one (checked before saving).
 */
@Composable
fun DnsCard(
    selected: String,
    // the route is the «مسیر DNS» chip's alone now (0.20.1); kept so the callers stay as they are
    @Suppress("UNUSED_PARAMETER") bypass: Boolean,
    enabled: Boolean,
    privateDns: String? = null,
    onPick: (String) -> Unit,
) {
    val ctx = LocalContext.current
    val store = remember { DnsStore(SharedPrefsKv.of(ctx)) }
    var version by remember { mutableIntStateOf(0) }
    val all = remember(version) { store.all() }
    val chosen = all.firstOrNull { it.id == selected } ?: DnsStore.BUILT_IN[0]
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
    var removing by remember { mutableStateOf<DnsProfile?>(null) }
    Column(Modifier.fillMaxWidth(), verticalArrangement = Arrangement.spacedBy(8.dp)) {
        all.forEach { p ->
            val on = p.id == selected
            Row(
                Modifier.fillMaxWidth().tap(enabled) { onPick(p.id) }.background(if (on) K.accent.copy(alpha = 0.14f) else K.surface).heightIn(min = 58.dp)
                    .padding(start = 14.dp, end = if (p.isBuiltIn) 14.dp else 4.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                RadioMark(on)
                Spacer(Modifier.width(12.dp))
                Column(Modifier.weight(1f)) {
                    Text(p.name, style = T.strong.copy(fontSize = 14.sp), color = if (on) K.link else K.text, maxLines = 1, overflow = TextOverflow.Ellipsis)
                    Text(p.servers.joinToString("  "), style = T.code, color = K.dim, maxLines = 1, overflow = TextOverflow.Ellipsis)
                }
                if (!p.isBuiltIn) {
                    IconKey(Ic.edit, "ویرایش", color = K.link, enabled = enabled, bare = true) { open(p) }
                    IconKey(Ic.trash, "حذف", enabled = enabled, bare = true) { removing = p }
                }
            }
        }
        if (chosen.id != DnsStore.DEFAULT_ID && chosen.id != "adguard" && PrivateDns.blocks(pdns)) Note(PrivateDns.WARNING, K.warn)
        if (adding || editing != null) {
            Column(Modifier.fillMaxWidth().clip(CardShape).background(K.surface).padding(14.dp)) {
                Field("اسم", name, KeyboardType.Text) { name = it }
                Spacer(Modifier.height(8.dp))
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    Column(Modifier.weight(1f)) { Field("DNS 1", primary, KeyboardType.Uri) { primary = it.trim() } }
                    Column(Modifier.weight(1f)) { Field("DNS 2", secondary, KeyboardType.Uri) { secondary = it.trim() } }
                }
                error?.let { Spacer(Modifier.height(8.dp)); Note(it, K.badText) }
                Spacer(Modifier.height(12.dp))
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    PrimaryButton("ذخیره", Ic.check, Modifier.weight(1f), enabled, 44.dp) {
                        val r = editing?.let { store.update(it.id, name, primary, secondary) } ?: store.add(name, primary, secondary)
                        r.onSuccess { p -> adding = false; editing = null; version++; onPick(p.id) }
                            .onFailure { error = it.message }
                    }
                    TonalButton("انصراف", null, Modifier.weight(1f), height = 44.dp) { adding = false; editing = null; error = null }
                }
            }
        } else TonalButton(rtl("DNS دلخواه"), Ic.plus, Modifier.fillMaxWidth(), enabled, 44.dp) { open(null) }
    }
    removing?.let { p ->
        ConfirmDialog("حذف DNS؟", p.name, "حذف", onClose = { removing = null }) {
            store.delete(p.id)
            if (p.id == selected) onPick(DnsStore.DEFAULT_ID)
            version++
        }
    }
}
