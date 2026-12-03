package cafe.kankipro.warp.ui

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
import cafe.kankipro.warp.core.WgScan

/**
 * The gamer's server list, as a sheet over the connect screen (drawn in the screen itself, so it
 * shows in every picture and never fights a popup window): a header with «تست آی‌پی جدید», the
 * countries that have healthy servers, one clear «اتصال هوشمند از مخزن ذخیره», then the top 50
 * (loss 0 → ping → jitter). Tapping a row makes it the server connect goes to, exactly that one.
 */
@Composable
internal fun ServerSheet(
    cat: Category, lists: IpTest.State, z: Boolean, enabled: Boolean,
    onClose: () -> Unit, onPick: (WgScan.Hit) -> Unit, onReserve: () -> Unit, onIpTest: () -> Unit,
) {
    val accent = if (z) K.z else K.amber
    val hits = lists.of(cat)
    val reserve = lists.reserveOf(cat).size
    val chosen = lists.chosen(cat)
    var cc by remember(cat) { mutableStateOf("") }
    val countries = IpTest.countries(hits).filter { it.first != "??" }
    if (cc.isNotEmpty() && countries.none { it.first == cc }) cc = ""
    val slide = remember { Animatable(1f) }
    LaunchedEffect(Unit) { slide.animateTo(0f, tween(220)) }
    BoxWithConstraints(Modifier.fillMaxSize()) {
        val h = maxHeight
        Box(
            Modifier.fillMaxSize().background(Color(0xB3000000))
                .clickable(interactionSource = remember { MutableInteractionSource() }, indication = null, onClick = onClose)
        )
        Column(
            Modifier.align(Alignment.BottomCenter).fillMaxWidth().heightIn(max = h * 0.86f).offset(y = h * slide.value)
                .clip(RoundedCornerShape(topStart = 24.dp, topEnd = 24.dp)).background(K.night)
                .border(1.dp, K.wineLine, RoundedCornerShape(topStart = 24.dp, topEnd = 24.dp))
                .clickable(interactionSource = remember { MutableInteractionSource() }, indication = null) {}
                .padding(horizontal = 16.dp),
        ) {
            Box(Modifier.align(Alignment.CenterHorizontally).padding(top = 8.dp).size(width = 36.dp, height = 4.dp).clip(CircleShape).background(K.wineLine))
            Row(Modifier.fillMaxWidth().padding(top = 10.dp, bottom = 10.dp), verticalAlignment = Alignment.CenterVertically) {
                Text("سرورهای گیم", style = T.strong, color = K.champagne)
                Spacer(Modifier.width(6.dp))
                Badge(if (z) "Z" else "عادی", accent)
                Spacer(Modifier.weight(1f))
                SmallButton("تست آی‌پی جدید", accent, true, onIpTest)
            }
            LazyRow(horizontalArrangement = Arrangement.spacedBy(6.dp), contentPadding = PaddingValues(vertical = 2.dp)) {
                item { SheetChip("همه", hits.size, cc == "", accent) { cc = "" } }
                items(countries, key = { it.first }) { (code, n) ->
                    SheetChip(listOfNotNull(flag(code), Colos.countryName(code)).joinToString(" "), n, cc == code, accent) { cc = code }
                }
            }
            Spacer(Modifier.height(10.dp))
            ActionButton(
                "اتصال هوشمند از مخزن ذخیره (${fa(reserve)} آی‌پی)", Ic.inbox, K.ok, filled = true, enabled = enabled && reserve > 0,
                modifier = Modifier.fillMaxWidth(), onClick = onReserve,
            )
            Spacer(Modifier.height(8.dp))
            // the top 50 empty but the reserve not: the reserve's live gateways are the list (fastest first)
            val shown = if (hits.isEmpty()) lists.shownOf(cat) else IpTest.inCountry(hits, cc)
            if (hits.isEmpty() && shown.isNotEmpty()) {
                Text("لیست ۵۰ برتر خالی است؛ آی‌پی‌های زنده‌ی مخزن ذخیره", style = T.small.copy(fontSize = 11.sp), color = K.ok,
                    modifier = Modifier.padding(bottom = 4.dp))
            } else if (shown.isEmpty()) {
                Text("هنوز سروری نیست؛ «تست آی‌پی جدید» را بزن",
                    style = T.small, color = K.rose, textAlign = TextAlign.Center,
                    modifier = Modifier.fillMaxWidth().padding(vertical = 24.dp))
            }
            LazyColumn(Modifier.fillMaxWidth(), contentPadding = PaddingValues(bottom = 16.dp)) {
                items(shown, key = { it.endpoint }) { hit ->
                    ServerRow(hit, hit.endpoint == chosen, z, accent, enabled) { onPick(hit) }
                }
            }
        }
    }
}

@Composable
private fun SheetChip(text: String, n: Int, on: Boolean, accent: Color, onClick: () -> Unit) {
    Row(
        Modifier.clip(RoundedCornerShape(18.dp)).background(if (on) accent else K.wine)
            .border(1.dp, if (on) accent else K.wineLine, RoundedCornerShape(18.dp))
            .clickable(onClick = onClick).padding(horizontal = 12.dp, vertical = 7.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Text(text, style = T.small.copy(fontSize = 12.sp), color = if (on) K.night else K.champagne, maxLines = 1, overflow = TextOverflow.Ellipsis)
        Spacer(Modifier.width(6.dp))
        Text(fa(n), style = T.small.copy(fontSize = 11.sp), color = if (on) K.night.copy(alpha = 0.7f) else K.rose)
    }
}
