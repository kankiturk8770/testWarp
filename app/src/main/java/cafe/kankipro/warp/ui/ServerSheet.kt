package cafe.kankipro.warp.ui

import android.widget.Toast
import androidx.compose.animation.AnimatedVisibility
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.LazyRow
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import cafe.kankipro.warp.core.Category
import cafe.kankipro.warp.core.Colos
import cafe.kankipro.warp.core.CustomServer
import cafe.kankipro.warp.core.EndpointStore
import cafe.kankipro.warp.core.Engine
import cafe.kankipro.warp.core.IpTest
import cafe.kankipro.warp.core.LivePing
import cafe.kankipro.warp.core.Phase

/**
 * The servers of the active list over the connect screen: «تست پینگ» (it fills as it goes) and
 * «خودکار», then «افزودن دلخواه» (IP, port, name; connect right away with this phone's key) and
 * «تست آی‌پی», the countries and the reserve, then the user's own servers and the top 50.
 */
@Composable
internal fun ServerSheet(
    cat: Category, lists: IpTest.State, z: Boolean, enabled: Boolean, connected: Boolean = false,
    onClose: () -> Unit, onPick: (String?) -> Unit, onAdd: (CustomServer) -> Unit, onRemove: (String) -> Unit,
    onReserve: () -> Unit, onIpTest: () -> Unit,
) {
    val accent = if (z) K.zText else K.link
    val ctx = LocalContext.current
    val ping by LivePing.state.collectAsState()
    val conn by Engine.state.collectAsState()
    val hits = lists.of(cat)
    val customs = lists.customOf(cat)
    val reserve = lists.reserveOf(cat).size
    val picked = lists.selected[cat]
    var cc by remember(cat) { mutableStateOf("") }
    var adding by remember { mutableStateOf(false) }
    val countries = IpTest.countries(hits).filter { it.first != "??" }
    if (cc.isNotEmpty() && countries.none { it.first == cc }) cc = ""
    KSheet("سرورها", onClose, tall = true, scroll = false, badge = { Badge(listName(cat), accent) }) {
        Column(Modifier.padding(horizontal = 16.dp)) {
            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                // the country on screen («همه» = the user's own and the top 50, the reserve's best if too few answer)
                PingButton(ping, cat, accent, enabled = !lists.running, modifier = Modifier.weight(1.3f)) {
                    if (ping.running) LivePing.cancel()
                    else if (!LivePing.start(ctx, cat, cc.ifEmpty { null }, connected)) LivePing.state.value.note.ifBlank { null }?.let {
                        Toast.makeText(ctx, it, Toast.LENGTH_SHORT).show()
                    }
                }
                TonalButton("خودکار", Ic.bolt, Modifier.weight(1f), enabled, 46.dp, accent, on = picked == null) { onPick(null) }
            }
            Spacer(Modifier.height(8.dp))
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                SmallButton("افزودن دلخواه", accent, enabled, icon = if (adding) Ic.up else Ic.plus) { adding = !adding }
                SmallButton("تست آی‌پی", accent, icon = Ic.radar, onClick = onIpTest)
            }
            AnimatedVisibility(adding) { Column { Spacer(Modifier.height(10.dp)); AddCustom(accent, enabled) { adding = false; onAdd(it) } } }
            Spacer(Modifier.height(12.dp))
        }
        LazyRow(horizontalArrangement = Arrangement.spacedBy(8.dp), contentPadding = PaddingValues(horizontal = 16.dp)) {
            item { Chip("همه", cc == "", count = hits.size, color = accent) { cc = "" } }
            items(countries, key = { it.first }) { (code, n) ->
                Chip(listOfNotNull(flag(code), Colos.countryName(code)).joinToString(" "), cc == code, count = n, color = accent) { cc = code }
            }
            if (reserve > 0) item { Chip("مخزن", false, count = reserve, dot = K.ok) { onReserve() } }
        }
        Spacer(Modifier.height(10.dp))
        // the top 50 empty but the reserve not: the reserve's live gateways are the list (fastest first)
        val shown = if (hits.isEmpty()) lists.shownOf(cat) else IpTest.inCountry(hits, cc)
        val live = conn.gateway.takeIf { conn.phase == Phase.RUNNING }
        LazyColumn(Modifier.fillMaxWidth().weight(1f), contentPadding = PaddingValues(start = 16.dp, end = 16.dp, bottom = 16.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
            if (shown.isEmpty() && customs.isEmpty()) item {
                Text("هنوز سروری در لیست نیست", style = T.small, color = K.dim, textAlign = TextAlign.Center, modifier = Modifier.fillMaxWidth().padding(vertical = 32.dp))
            }
            items(customs, key = { "c:" + it.endpoint }) { c ->
                CustomRow(c, c.endpoint == picked, accent, enabled, ping.pings[c.endpoint], c.endpoint in ping.pings, onRemove = { onRemove(c.endpoint) }) { onPick(c.endpoint) }
            }
            items(shown, key = { it.endpoint }) { hit ->
                ServerRow(hit, hit.endpoint == picked, accent, enabled, live = hit.endpoint == live) { onPick(hit.endpoint) }
            }
        }
    }
}

/** «افزودن دلخواه»: IP, port and a name or country code; checked before it is added. */
@Composable
internal fun AddCustom(accent: Color, enabled: Boolean, onAdd: (CustomServer) -> Unit) {
    var ip by remember { mutableStateOf("") }
    var port by remember { mutableStateOf("") }
    var name by remember { mutableStateOf("") }
    val ep = CustomServer.parse(ip, port)
    Column(Modifier.fillMaxWidth().clip(CardShape).background(K.surface).padding(12.dp)) {
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            Column(Modifier.weight(2f)) { Field("IP", ip, KeyboardType.Uri) { ip = it.trim() } }
            Column(Modifier.weight(1f)) { Field("Port", port, KeyboardType.Number) { port = it.filter(Char::isDigit).take(5) } }
        }
        Spacer(Modifier.height(8.dp))
        Field("نام / کشور (DE)", name, KeyboardType.Text) { name = it.take(24) }
        if (ip.isNotBlank() && port.isNotBlank() && ep == null) {
            Spacer(Modifier.height(8.dp))
            Badge("ERR: INVALID_ENDPOINT", K.badText, code = true)
        }
        Spacer(Modifier.height(12.dp))
        TonalButton("ذخیره و اتصال", Ic.power, Modifier.fillMaxWidth(), enabled && ep != null, 44.dp, accent, on = true) {
            ep?.let { onAdd(CustomServer(it, name.trim())) }
        }
    }
}

/** One of the user's own servers: its name over ip:port, «دلخواه» or its last ping, and the bin (asked first). */
@Composable
private fun CustomRow(
    c: CustomServer, chosen: Boolean, accent: Color, enabled: Boolean, pingMs: Int?, tested: Boolean, onRemove: () -> Unit, onPick: () -> Unit,
) {
    var ask by remember(c.endpoint) { mutableStateOf(false) }
    val title = listOfNotNull(flag(c.country), c.name.ifBlank { null }).joinToString(" ").ifBlank { "دلخواه" }
    Row(
        Modifier.fillMaxWidth().clip(InnerShape).background(if (chosen) accent.copy(alpha = 0.15f) else K.row)
            .clickable(enabled = enabled, onClick = onPick).heightIn(min = 58.dp).padding(start = 12.dp, end = 4.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Column(Modifier.weight(1f)) {
            Text(title, style = T.strong.copy(fontSize = 13.sp), color = if (chosen) accent else K.text, maxLines = 1, overflow = TextOverflow.Ellipsis)
            Text(c.endpoint, style = T.code, color = K.dim, maxLines = 1, overflow = TextOverflow.Ellipsis)
        }
        Spacer(Modifier.width(8.dp))
        // the last «تست پینگ» of it (the user's own servers are not in the store's ping columns)
        if (tested) PingChip(pingMs ?: EndpointStore.UNMEASURED_RTT) else Badge("دلخواه", accent)
        IconKey(Ic.trash, "حذف", enabled = enabled, bare = true) { ask = true }
    }
    if (ask) ConfirmDialog("حذف سرور دلخواه؟", ltr(c.endpoint), "حذف", onClose = { ask = false }, onYes = onRemove)
}
