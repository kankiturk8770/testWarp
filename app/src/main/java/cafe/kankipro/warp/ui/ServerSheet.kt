package cafe.kankipro.warp.ui

import androidx.activity.compose.BackHandler
import androidx.compose.animation.core.Animatable
import androidx.compose.animation.core.tween
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.foundation.layout.offset
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.LazyRow
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Icon
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import cafe.kankipro.warp.core.LivePing
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import cafe.kankipro.warp.core.Category
import cafe.kankipro.warp.core.Colos
import cafe.kankipro.warp.core.IpTest
import cafe.kankipro.warp.core.CustomServer
import androidx.compose.ui.text.style.TextDirection
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.ui.platform.LocalLayoutDirection
import androidx.compose.ui.unit.LayoutDirection
import androidx.compose.ui.text.input.KeyboardType

/**
 * The servers of the active list, as a sheet over the connect screen (drawn in the screen itself, so
 * it shows in every picture): «خودکار», the user's own servers, «افزودن دلخواه» (IP, port, name; connect
 * right away with this phone's key), the countries, the reserve, then the top 50 as slim rows.
 */
/** The server sheet's height, a share of the screen, the same however many rows it has. */
internal const val SHEET_HEIGHT = 0.68f

@Composable
internal fun ServerSheet(
    cat: Category, lists: IpTest.State, z: Boolean, enabled: Boolean, connected: Boolean = false,
    onClose: () -> Unit, onPick: (String?) -> Unit, onAdd: (CustomServer) -> Unit, onRemove: (String) -> Unit,
    onReserve: () -> Unit, onIpTest: () -> Unit,
) {
    val accent = if (z) K.z else K.gold
    val ctx = androidx.compose.ui.platform.LocalContext.current
    val ping by LivePing.state.collectAsState()
    val hits = lists.of(cat)
    val customs = lists.customOf(cat)
    val reserve = lists.reserveOf(cat).size
    val picked = lists.selected[cat]
    var cc by remember(cat) { mutableStateOf("") }
    var adding by remember { mutableStateOf(false) }
    val countries = IpTest.countries(hits).filter { it.first != "??" }
    if (cc.isNotEmpty() && countries.none { it.first == cc }) cc = ""
    val slide = remember { Animatable(1f) }
    LaunchedEffect(Unit) { slide.animateTo(0f, tween(220)) }
    // the phone's back closes the sheet, as a tap outside does (not the app)
    BackHandler(onBack = onClose)
    BoxWithConstraints(Modifier.fillMaxSize()) {
        val h = maxHeight
        Box(
            Modifier.fillMaxSize().background(Color(0xB3000000))
                .clickable(interactionSource = remember { MutableInteractionSource() }, indication = null, onClick = onClose)
        )
        Column(
            Modifier.align(Alignment.BottomCenter).fillMaxWidth().height(h * SHEET_HEIGHT).offset(y = h * slide.value)
                .glass(RoundedCornerShape(topStart = 24.dp, topEnd = 24.dp), fill = K.night)
                .clickable(interactionSource = remember { MutableInteractionSource() }, indication = null) {}
                .padding(horizontal = 16.dp),
        ) {
            Box(Modifier.align(Alignment.CenterHorizontally).padding(top = 8.dp).size(width = 36.dp, height = 4.dp).clip(CircleShape).background(K.wineLine))
            // the title and × on top; «تست پینگ» and «تست آی‌پی» side by side under it (fits 320dp, 0.20.1)
            Row(Modifier.fillMaxWidth().padding(top = 10.dp, bottom = 8.dp), verticalAlignment = Alignment.CenterVertically) {
                Text("سرورها", style = T.strong, color = K.champagne)
                Spacer(Modifier.width(6.dp))
                Badge(listName(cat), accent)
                Spacer(Modifier.weight(1f))
                Box(
                    Modifier.size(34.dp).glass(CircleShape).clickable(onClick = onClose).semantics { contentDescription = "بستن" },
                    contentAlignment = Alignment.Center,
                ) { Icon(Ic.close, null, tint = K.champagne, modifier = Modifier.size(16.dp)) }
            }
            Row(Modifier.fillMaxWidth().padding(bottom = 8.dp), horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically) {
                // the country on screen («همه» = the user's own and the top 50, the reserve's best if too few answer)
                PingButton(ping, cat, accent, enabled = !lists.running, modifier = Modifier.weight(1f)) {
                    if (ping.running) LivePing.cancel()
                    else if (!LivePing.start(ctx, cat, cc.ifEmpty { null }, connected)) LivePing.state.value.note.ifBlank { null }?.let {
                        android.widget.Toast.makeText(ctx, it, android.widget.Toast.LENGTH_SHORT).show()
                    }
                }
                SmallButton("تست آی‌پی", accent, true, modifier = Modifier.weight(1f), onClick = onIpTest)
            }
            if (ping.running && ping.category == cat) {
                val p by androidx.compose.animation.core.animateFloatAsState(
                    if (ping.total == 0) 0f else ping.done.toFloat() / ping.total, tween(250), label = "ping")
                Box(Modifier.fillMaxWidth().padding(bottom = 8.dp).height(4.dp).clip(CircleShape).background(K.wineLine)) {
                    Box(Modifier.fillMaxWidth(p).height(4.dp).clip(CircleShape).background(accent))
                }
            }
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                ActionButton("خودکار", Ic.bolt, accent, filled = picked == null, enabled = enabled, modifier = Modifier.weight(1f), height = 40.dp) { onPick(null) }
                ActionButton("افزودن دلخواه", Ic.plus, accent, filled = false, enabled = enabled, modifier = Modifier.weight(1f), height = 40.dp) { adding = !adding }
            }
            if (adding) {
                Spacer(Modifier.height(8.dp))
                AddCustom(accent, enabled) { adding = false; onAdd(it) }
            }
            Spacer(Modifier.height(8.dp))
            LazyRow(horizontalArrangement = Arrangement.spacedBy(6.dp), contentPadding = PaddingValues(vertical = 2.dp)) {
                item { SheetChip("همه", hits.size, cc == "", accent) { cc = "" } }
                items(countries, key = { it.first }) { (code, n) ->
                    SheetChip(listOfNotNull(flag(code), Colos.countryName(code)).joinToString(" "), n, cc == code, accent) { cc = code }
                }
                if (reserve > 0) item { SheetChip("مخزن", reserve, false, K.ok) { onReserve() } }
            }
            Spacer(Modifier.height(6.dp))
            // the top 50 empty but the reserve not: the reserve's live gateways are the list (fastest first)
            val shown = if (hits.isEmpty()) lists.shownOf(cat) else IpTest.inCountry(hits, cc)
            if (shown.isEmpty() && customs.isEmpty()) {
                Text("—", style = T.small, color = K.rose, textAlign = TextAlign.Center, modifier = Modifier.fillMaxWidth().padding(vertical = 24.dp))
            }
            // only the list scrolls: the sheet has one height whatever is in it (0.20.1)
            LazyColumn(Modifier.fillMaxWidth().weight(1f), contentPadding = PaddingValues(bottom = 16.dp)) {
                items(customs, key = { "c:" + it.endpoint }) { c ->
                    CustomRow(c, c.endpoint == picked, accent, enabled, ping.pings[c.endpoint], c.endpoint in ping.pings, onRemove = { onRemove(c.endpoint) }) { onPick(c.endpoint) }
                }
                items(shown, key = { it.endpoint }) { hit ->
                    ServerRow(hit, hit.endpoint == picked, accent, enabled) { onPick(hit.endpoint) }
                }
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
    Column(
        Modifier.fillMaxWidth().glass(RowShape).padding(10.dp),
    ) {
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            Column(Modifier.weight(2f)) { Field("IP", ip, KeyboardType.Uri) { ip = it.trim() } }
            Column(Modifier.weight(1f)) { Field("Port", port, KeyboardType.Number) { port = it.filter(Char::isDigit).take(5) } }
        }
        Spacer(Modifier.height(6.dp))
        Field("نام / کشور (DE)", name, KeyboardType.Text) { name = it.take(24) }
        Spacer(Modifier.height(8.dp))
        ActionButton("ذخیره و اتصال", Ic.power, accent, filled = true, enabled = enabled && ep != null, modifier = Modifier.fillMaxWidth()) {
            ep?.let { onAdd(CustomServer(it, name.trim())) }
        }
        if (ip.isNotBlank() && port.isNotBlank() && ep == null) {
            Text("ERR: INVALID_ENDPOINT", style = T.small.copy(fontSize = 11.sp, textDirection = TextDirection.Ltr), color = K.ember)
        }
    }
}

/** One of the user's own servers: name (or flag), ip:port, «دلخواه», a ✕ that removes it. */
@Composable
private fun CustomRow(
    c: CustomServer, chosen: Boolean, accent: Color, enabled: Boolean, pingMs: Int?, tested: Boolean, onRemove: () -> Unit, onPick: () -> Unit,
) {
    Row(
        Modifier.fillMaxWidth().padding(vertical = 3.dp)
            .glass(RowShape, fill = if (chosen) accent.copy(alpha = 0.12f) else K.wine,
                edge = if (chosen) androidx.compose.ui.graphics.Brush.verticalGradient(listOf(accent, accent.copy(alpha = 0.45f))) else K.edge)
            .clickable(enabled = enabled, onClick = onPick).padding(start = 12.dp, end = 4.dp, top = 6.dp, bottom = 6.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Text(listOfNotNull(flag(c.country), c.name.ifBlank { null }).joinToString(" ").ifBlank { "دلخواه" },
            style = T.strong.copy(fontSize = 13.sp), color = if (chosen) accent else K.champagne, maxLines = 1, overflow = TextOverflow.Ellipsis,
            modifier = Modifier.weight(1f))
        CompositionLocalProvider(LocalLayoutDirection provides LayoutDirection.Ltr) {
            Text(c.endpoint, style = T.mono.copy(fontSize = 11.sp), color = K.rose, maxLines = 1)
        }
        Spacer(Modifier.width(6.dp))
        // the last «تست پینگ» of it (the user's own servers are not in the store's ping columns)
        if (tested) PingChip(pingMs ?: cafe.kankipro.warp.core.EndpointStore.UNMEASURED_RTT) else Badge("دلخواه", accent)
        Box(Modifier.size(32.dp).clip(CircleShape).clickable(enabled = enabled, onClick = onRemove), contentAlignment = Alignment.Center) {
            Icon(Ic.close, "حذف", tint = K.rose, modifier = Modifier.size(14.dp))
        }
    }
}

@Composable
private fun SheetChip(text: String, n: Int, on: Boolean, accent: Color, onClick: () -> Unit) = GlassChip(text, n, on, accent, onClick)
