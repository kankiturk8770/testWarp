package cafe.kankipro.warp.ui

import androidx.activity.compose.BackHandler
import androidx.compose.animation.core.Animatable
import androidx.compose.animation.core.spring
import androidx.compose.animation.core.tween
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.gestures.Orientation
import androidx.compose.foundation.gestures.draggable
import androidx.compose.foundation.gestures.rememberDraggableState
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.SideEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.key
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateListOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.rememberUpdatedState
import androidx.compose.runtime.setValue
import androidx.compose.runtime.staticCompositionLocalOf
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.input.nestedscroll.NestedScrollConnection
import androidx.compose.ui.input.nestedscroll.NestedScrollSource
import androidx.compose.ui.input.nestedscroll.nestedScroll
import androidx.compose.ui.layout.onSizeChanged
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.Velocity
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import kotlinx.coroutines.launch

/** What one sheet shows. The title, the footer and × stay; only the middle scrolls. */
internal class SheetSpec(
    val title: String, val subtitle: String?, val onClose: () -> Unit, val tall: Boolean, val scroll: Boolean,
    val badge: (@Composable () -> Unit)?, val footer: (@Composable ColumnScope.() -> Unit)?, val content: @Composable ColumnScope.() -> Unit,
)

internal class SheetEntry(spec: SheetSpec) {
    var spec by mutableStateOf(spec)
    var closing by mutableStateOf(false)
}

/**
 * The sheets that are open. They are drawn by [App] over everything, the bottom bar included (0.23.0;
 * before, a sheet ended above the bar), whichever screen asked for them.
 */
internal class SheetHost { val open = mutableStateListOf<SheetEntry>() }

internal val LocalSheets = staticCompositionLocalOf<SheetHost?> { null }

/**
 * A sheet from the bottom of the screen, there as long as this is called. [tall]: the whole height
 * whatever is in it (a list). [scroll] false: the content scrolls by itself.
 */
@Composable
internal fun KSheet(
    title: String, onClose: () -> Unit, subtitle: String? = null, tall: Boolean = false, scroll: Boolean = true,
    badge: (@Composable () -> Unit)? = null, footer: (@Composable ColumnScope.() -> Unit)? = null, content: @Composable ColumnScope.() -> Unit,
) {
    val host = LocalSheets.current
    val spec = SheetSpec(title, subtitle, onClose, tall, scroll, badge, footer, content)
    val entry = remember { SheetEntry(spec) }
    SideEffect { entry.spec = spec }
    if (host == null) { // on its own (a test, a preview)
        SheetFrame(entry) {}
        return
    }
    DisposableEffect(host, entry) {
        host.open += entry
        onDispose { entry.closing = true } // it slides out, then goes
    }
}

/** Where [App] draws the open sheets. */
@Composable
internal fun SheetLayer(host: SheetHost) {
    host.open.toList().forEach { e -> key(e) { SheetFrame(e) { host.open -= e } } }
}

@Composable
private fun SheetFrame(e: SheetEntry, onGone: () -> Unit) {
    val spec = e.spec
    val close by rememberUpdatedState(spec.onClose)
    val gone by rememberUpdatedState(onGone)
    val scope = rememberCoroutineScope()
    val hidden = remember { Animatable(1f) } // a share of the sheet's own height
    val pulled = remember { Animatable(0f) } // pixels, under the finger
    var height by remember { mutableIntStateOf(1) }
    LaunchedEffect(e.closing) {
        if (e.closing) { hidden.animateTo(1f, tween(200)); gone() } else hidden.animateTo(0f, spring(dampingRatio = 1f, stiffness = 420f))
    }
    BackHandler(enabled = !e.closing) { close() }
    val settle: (Float) -> Unit = { speed ->
        if (pulled.value > height * 0.28f || speed > 1400f && pulled.value > 0f) close() else scope.launch { pulled.animateTo(0f, Motion.slide()) }
    }
    val scroll = remember {
        object : NestedScrollConnection {
            // the list first goes back up with the sheet, and pulls the sheet down once it is at its top
            override fun onPreScroll(available: Offset, source: NestedScrollSource): Offset {
                if (available.y >= 0 || pulled.value <= 0f) return Offset.Zero
                val to = (pulled.value + available.y).coerceAtLeast(0f)
                val used = to - pulled.value
                scope.launch { pulled.snapTo(to) }
                return Offset(0f, used)
            }
            override fun onPostScroll(consumed: Offset, available: Offset, source: NestedScrollSource): Offset {
                if (available.y <= 0 || source != NestedScrollSource.UserInput) return Offset.Zero
                val to = pulled.value + available.y
                scope.launch { pulled.snapTo(to) }
                return Offset(0f, available.y)
            }
            override suspend fun onPreFling(available: Velocity): Velocity {
                if (pulled.value <= 0f) return Velocity.Zero
                settle(available.y)
                return available
            }
        }
    }
    val quiet = remember { MutableInteractionSource() }
    Box(Modifier.fillMaxSize()) {
        Box(
            Modifier.fillMaxSize().graphicsLayer { alpha = (1f - hidden.value - pulled.value / height).coerceIn(0f, 1f) }
                .background(Color.Black.copy(alpha = 0.65f)).clickable(quiet, indication = null, enabled = !e.closing) { close() }
        )
        Column(
            Modifier.align(Alignment.BottomCenter).statusBarsPadding().padding(top = 20.dp).imePadding()
                .then(if (spec.tall) Modifier.fillMaxHeight() else Modifier).fillMaxWidth()
                .onSizeChanged { height = it.height.coerceAtLeast(1) }
                .graphicsLayer { translationY = hidden.value * size.height + pulled.value }
                .clip(SheetShape).background(K.elevated).border(1.dp, K.edgeHigh, SheetShape)
                .clickable(quiet, indication = null) {} // a tap on the sheet stays on it
                .nestedScroll(scroll).navigationBarsPadding(),
        ) {
            Column(
                Modifier.fillMaxWidth().draggable(
                    rememberDraggableState { d -> scope.launch { pulled.snapTo((pulled.value + d).coerceAtLeast(0f)) } },
                    Orientation.Vertical, onDragStopped = { settle(it) },
                ).padding(horizontal = 16.dp),
            ) {
                Box(Modifier.align(Alignment.CenterHorizontally).padding(top = 10.dp).size(width = 40.dp, height = 4.dp).clip(PillShape).background(Color.White.copy(alpha = 0.18f)))
                Row(Modifier.fillMaxWidth().padding(top = 8.dp, bottom = if (spec.subtitle == null) 12.dp else 2.dp), verticalAlignment = Alignment.CenterVertically) {
                    Row(Modifier.weight(1f), verticalAlignment = Alignment.CenterVertically) {
                        Text(spec.title, style = T.strong.copy(fontSize = 18.sp), color = K.text, maxLines = 1, overflow = TextOverflow.Ellipsis, modifier = Modifier.weight(1f, fill = false))
                        spec.badge?.let { Spacer(Modifier.width(8.dp)); it() }
                    }
                    Spacer(Modifier.width(8.dp))
                    IconKey(Ic.close, "بستن", color = K.text, size = 38.dp) { close() }
                }
                spec.subtitle?.let {
                    Text(it, style = T.small, color = K.dim, maxLines = 2, overflow = TextOverflow.Ellipsis,
                        modifier = Modifier.padding(bottom = 12.dp))
                }
            }
            val body = Modifier.fillMaxWidth().weight(1f, fill = spec.tall)
            Column(if (spec.scroll) body.verticalScroll(rememberScrollState()).padding(horizontal = 16.dp).padding(bottom = 16.dp) else body) { spec.content(this) }
            spec.footer?.let { f ->
                Hairline()
                Column(Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 12.dp)) { f() }
            }
        }
    }
}
