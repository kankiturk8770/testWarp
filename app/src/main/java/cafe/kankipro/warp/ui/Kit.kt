package cafe.kankipro.warp.ui

import android.view.HapticFeedbackConstants
import android.view.View
import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.core.animateDpAsState
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.foundation.LocalIndication
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.interaction.collectIsPressedAsState
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.offset
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.selection.toggleable
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.BasicTextField
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Icon
import androidx.compose.material3.Switch
import androidx.compose.material3.SwitchDefaults
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.alpha
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.drawBehind
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Shape
import androidx.compose.ui.graphics.SolidColor
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalView
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextDirection
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.IntOffset
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp

// The parts every screen is made of (0.23.0). A screen never draws its own button, chip or card.

/** A light touch under the finger, for what matters: the orb, a protocol, a scan, a switch. */
internal fun View.tick() { performHapticFeedback(HapticFeedbackConstants.CLOCK_TICK) }

/** A key: it gives way a little under the finger, and with [tick] is felt. Put it before the background. */
@Composable
internal fun Modifier.tap(enabled: Boolean = true, shape: Shape = InnerShape, tick: Boolean = false, onClick: () -> Unit): Modifier {
    val source = remember { MutableInteractionSource() }
    val pressed by source.collectIsPressedAsState()
    val scale = animateFloatAsState(if (pressed && enabled) 0.97f else 1f, Motion.slide(), label = "press")
    val view = LocalView.current
    return graphicsLayer { scaleX = scale.value; scaleY = scale.value }.clip(shape)
        .clickable(source, LocalIndication.current, enabled = enabled, role = Role.Button) { if (tick) view.tick(); onClick() }
}

/** A card: one tone above the canvas, lit from above. */
internal fun Modifier.panel(shape: Shape = CardShape, fill: Color = K.surface, edge: Brush = K.edge): Modifier =
    clip(shape).background(fill).border(1.dp, edge, shape)

@Composable
internal fun Panel(
    modifier: Modifier = Modifier, padding: PaddingValues = PaddingValues(16.dp), title: String? = null,
    content: @Composable ColumnScope.() -> Unit,
) {
    Column(modifier.fillMaxWidth().panel().padding(padding)) {
        if (title != null) {
            Text(title, style = T.strong, color = K.text)
            Spacer(Modifier.height(12.dp))
        }
        content()
    }
}

/** A thin line between two parts of a card. */
@Composable
internal fun Hairline(modifier: Modifier = Modifier) = Box(modifier.fillMaxWidth().height(1.dp).background(K.line))

// ---------------------------------------------------------------- buttons

/** The first thing to press on a screen: blue into cyan. With [progress] it fills as the work goes on. */
@Composable
internal fun PrimaryButton(
    text: String, icon: ImageVector?, modifier: Modifier = Modifier, enabled: Boolean = true, height: Dp = 48.dp,
    progress: Float? = null, onClick: () -> Unit,
) {
    val part by animateFloatAsState(progress?.coerceIn(0f, 1f) ?: 0f, Motion.fade(300), label = "progress")
    val lit = enabled && progress == null
    Row(
        modifier.heightIn(min = height).tap(enabled, tick = true, onClick = onClick)
            .then(if (lit) Modifier.background(K.action) else Modifier.background(K.pill))
            // the filled part starts on the right, where the line of text starts
            .then(if (progress != null) Modifier.drawBehind { drawRect(K.action, topLeft = androidx.compose.ui.geometry.Offset(size.width * (1 - part), 0f), size = Size(size.width * part, size.height), alpha = 0.35f) } else Modifier)
            .padding(horizontal = 12.dp),
        horizontalArrangement = Arrangement.Center, verticalAlignment = Alignment.CenterVertically,
    ) {
        val color = when { lit -> K.canvas; progress != null -> K.text; else -> K.dim.copy(alpha = OFF) }
        icon?.let { Icon(it, null, tint = color, modifier = Modifier.size(18.dp)); Spacer(Modifier.width(7.dp)) }
        Text(text, style = T.strong.copy(fontSize = 14.sp, textDirection = TextDirection.Content), color = color, maxLines = 1, overflow = TextOverflow.Ellipsis)
    }
}

/** How much of [K.dim] is left on a control that cannot be used now: quiet, still read at a glance. */
internal const val OFF = 0.62f

/** The next thing to press: a tone, no colour but its icon's. */
@Composable
internal fun TonalButton(
    text: String, icon: ImageVector?, modifier: Modifier = Modifier, enabled: Boolean = true, height: Dp = 48.dp,
    color: Color = K.link, on: Boolean = false, onClick: () -> Unit,
) {
    Row(
        modifier.heightIn(min = height).tap(enabled, onClick = onClick).background(if (on && enabled) color.copy(alpha = 0.18f) else K.pill).padding(horizontal = 12.dp),
        horizontalArrangement = Arrangement.Center, verticalAlignment = Alignment.CenterVertically,
    ) {
        icon?.let { Icon(it, null, tint = if (enabled) color else K.dim.copy(alpha = OFF), modifier = Modifier.size(18.dp)); Spacer(Modifier.width(7.dp)) }
        Text(text, style = T.strong.copy(fontSize = 14.sp, textDirection = TextDirection.Content),
            color = when { !enabled -> K.dim.copy(alpha = OFF); on -> color; else -> K.text }, maxLines = 1, overflow = TextOverflow.Ellipsis)
    }
}

/** A short key inside a card or a header: tinted with what it does ([K.badText]: it deletes). */
@Composable
internal fun SmallButton(
    text: String, color: Color, enabled: Boolean = true, modifier: Modifier = Modifier, icon: ImageVector? = null, height: Dp = 36.dp,
    onClick: () -> Unit,
) {
    val c = if (enabled) color else K.dim.copy(alpha = OFF)
    Row(
        modifier.heightIn(min = height).tap(enabled, PillShape, onClick = onClick)
            .background(if (enabled) color.copy(alpha = 0.12f) else K.pill).padding(horizontal = 14.dp),
        horizontalArrangement = Arrangement.Center, verticalAlignment = Alignment.CenterVertically,
    ) {
        icon?.let { Icon(it, null, tint = c, modifier = Modifier.size(15.dp)); Spacer(Modifier.width(6.dp)) }
        Text(text, style = T.small.copy(fontWeight = FontWeight.Bold, textDirection = TextDirection.Content), color = c, maxLines = 1)
    }
}

/** A round key with only an icon; [label] is what a screen reader says. */
@Composable
internal fun IconKey(icon: ImageVector, label: String, modifier: Modifier = Modifier, color: Color = K.dim, enabled: Boolean = true, size: Dp = 40.dp, bare: Boolean = false, onClick: () -> Unit) {
    Box(
        modifier.size(size).tap(enabled, CircleShape, onClick = onClick).background(if (bare) Color.Transparent else K.pill)
            .semantics { contentDescription = label },
        contentAlignment = Alignment.Center,
    ) { Icon(icon, null, tint = if (enabled) color else K.dim.copy(alpha = OFF), modifier = Modifier.size(size * 0.45f)) }
}

// ---------------------------------------------------------------- choices

/**
 * One choice of a few on a track, the chosen one under a pill that slides ([weights]: a longer name gets
 * more room). [selected] not among [items]: no pill.
 */
@Composable
internal fun <E> Segmented(
    items: List<E>, selected: E?, name: (E) -> String, modifier: Modifier = Modifier, enabled: Boolean = true, height: Dp = 40.dp,
    weights: List<Float>? = null, latin: Boolean = false, color: (E) -> Color = { K.link }, sign: ImageVector? = null, onPick: (E) -> Unit,
) {
    val view = LocalView.current
    SegmentTrack(items.size, items.indexOf(selected).takeIf { it >= 0 }, modifier, height, weights, selected?.let(color) ?: K.link) { i, m ->
        val e = items[i]
        val on = e == selected
        SegmentCell(m, name(e), on, if (on) color(e) else K.text, enabled, latin, if (on) sign else null) { view.tick(); onPick(e) }
    }
}

/** The track and its sliding pill under [n] cells; [index] null: the pill fades out where it was. */
@Composable
internal fun SegmentTrack(
    n: Int, index: Int?, modifier: Modifier = Modifier, height: Dp = 40.dp, weights: List<Float>? = null, color: Color = K.link,
    cell: @Composable (Int, Modifier) -> Unit,
) {
    val w = weights ?: List(n) { 1f }
    val sum = w.sum()
    BoxWithConstraints(modifier.fillMaxWidth().height(height).clip(InnerShape).background(K.pill).padding(3.dp)) {
        var last by remember { mutableStateOf(index ?: 0) }
        if (index != null && last != index) last = index
        val x by animateDpAsState(maxWidth * (w.take(last).sum() / sum), Motion.slide(), label = "pill")
        val wide by animateDpAsState(maxWidth * (w[last.coerceIn(0, n - 1)] / sum), Motion.slide(), label = "pill width")
        val shown by animateFloatAsState(if (index == null) 0f else 1f, Motion.fade(), label = "pill shown")
        val tint by animateColorAsState(color, Motion.fade(), label = "pill colour")
        Box(
            Modifier.offset { IntOffset(x.roundToPx(), 0) }.width(wide).fillMaxHeight().alpha(shown).clip(RoundedCornerShape(11.dp))
                .background(tint.copy(alpha = 0.22f)).border(1.dp, Brush.verticalGradient(listOf(tint.copy(alpha = 0.55f), tint.copy(alpha = 0.15f))), RoundedCornerShape(11.dp))
        )
        Row(Modifier.fillMaxWidth()) { repeat(n) { cell(it, Modifier.weight(w[it])) } }
    }
}

@Composable
internal fun SegmentCell(
    modifier: Modifier, text: String, on: Boolean, color: Color, enabled: Boolean, latin: Boolean = false, sign: ImageVector? = null,
    fill: Color = Color.Transparent, onClick: () -> Unit,
) {
    val c by animateColorAsState(when { on -> color; enabled -> color; else -> K.dim.copy(alpha = OFF) }, Motion.fade(), label = "segment")
    Row(
        modifier.fillMaxHeight().clip(RoundedCornerShape(11.dp)).background(fill)
            .clickable(enabled = enabled, role = Role.Tab, onClick = onClick).padding(horizontal = 2.dp),
        horizontalArrangement = Arrangement.Center, verticalAlignment = Alignment.CenterVertically,
    ) {
        sign?.let { Icon(it, null, tint = c, modifier = Modifier.size(10.dp)); Spacer(Modifier.width(3.dp)) }
        Text(text, style = T.small.copy(fontWeight = if (on) FontWeight.Bold else FontWeight.Medium, textDirection = if (latin) TextDirection.Ltr else TextDirection.Content),
            color = c, maxLines = 1, textAlign = TextAlign.Center)
    }
}

/** A chip that filters or chooses; [count] beside its name, [dot] for its state. */
@Composable
internal fun Chip(
    text: String, on: Boolean, modifier: Modifier = Modifier, count: Int? = null, dot: Color? = null, color: Color = K.link, enabled: Boolean = true,
    code: Boolean = false, height: Dp = 36.dp, onClick: () -> Unit,
) {
    val fill by animateColorAsState(if (on) color.copy(alpha = 0.20f) else K.pill, Motion.fade(160), label = "chip")
    Row(
        modifier.heightIn(min = height).tap(enabled, PillShape, onClick = onClick).background(fill).padding(horizontal = 14.dp),
        verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.Center,
    ) {
        val c = when { on -> color; enabled -> K.text; else -> K.dim.copy(alpha = OFF) }
        val style = if (code) T.code.copy(fontSize = 12.sp) else T.small.copy(textDirection = TextDirection.Content)
        Text(text, style = style.copy(fontWeight = if (on) FontWeight.Bold else FontWeight.Medium), color = c, maxLines = 1)
        count?.let { Spacer(Modifier.width(7.dp)); Text("$it", style = T.num.copy(fontSize = 11.sp), color = if (on) color else K.dim) }
        dot?.let { Spacer(Modifier.width(7.dp)); Dot(it) }
    }
}

/** Chips that wrap onto the next line, never cut; one of them is chosen. */
@OptIn(ExperimentalLayoutApi::class)
@Composable
internal fun <E> Choice(items: List<E>, selected: E, name: (E) -> String, enabled: Boolean, code: (E) -> Boolean = { false }, onPick: (E) -> Unit) {
    FlowRow(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
        items.forEach { e -> Chip(name(e), e == selected, enabled = enabled, code = code(e)) { onPick(e) } }
    }
}

/** A line with a switch; the whole line can be pressed. */
@Composable
internal fun Toggle(title: String, value: Boolean, enabled: Boolean, icon: ImageVector? = null, note: String? = null, onChange: (Boolean) -> Unit) {
    val view = LocalView.current
    Row(
        Modifier.fillMaxWidth().clip(InnerShape).toggleable(value, enabled = enabled, role = Role.Switch) { view.tick(); onChange(it) }.heightIn(min = 52.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        icon?.let { Icon(it, null, tint = if (value) K.link else K.muted, modifier = Modifier.size(20.dp)); Spacer(Modifier.width(12.dp)) }
        Column(Modifier.weight(1f)) {
            Text(title, style = T.body.copy(textDirection = TextDirection.Content), color = if (enabled) K.text else K.dim)
            note?.let { Text(it, style = T.tiny, color = K.dim) }
        }
        Spacer(Modifier.width(12.dp))
        Switch(value, null, enabled = enabled, modifier = Modifier.graphicsLayer { scaleX = 0.86f; scaleY = 0.86f }, colors = SwitchDefaults.colors(
            checkedThumbColor = K.text, checkedTrackColor = K.accent, checkedBorderColor = Color.Transparent,
            uncheckedThumbColor = K.dim, uncheckedTrackColor = K.track, uncheckedBorderColor = Color.Transparent,
            disabledCheckedThumbColor = K.dim, disabledCheckedTrackColor = K.accent.copy(alpha = 0.35f), disabledCheckedBorderColor = Color.Transparent,
            disabledUncheckedThumbColor = K.muted, disabledUncheckedTrackColor = K.pill, disabledUncheckedBorderColor = Color.Transparent,
        ))
    }
}

/** One of several rows to choose from (a DNS). */
@Composable
internal fun RadioMark(on: Boolean) {
    Box(Modifier.size(20.dp).clip(CircleShape).then(if (on) Modifier.background(K.accent) else Modifier.border(2.dp, K.muted, CircleShape)), contentAlignment = Alignment.Center) {
        if (on) Box(Modifier.size(8.dp).clip(CircleShape).background(K.text))
    }
}

/** A ticked box of a list where several can be on. */
@Composable
internal fun CheckMark(on: Boolean) {
    Box(Modifier.size(22.dp).clip(RoundedCornerShape(7.dp)).then(if (on) Modifier.background(K.accent) else Modifier.border(2.dp, K.muted, RoundedCornerShape(7.dp))), contentAlignment = Alignment.Center) {
        if (on) Icon(Ic.check, null, tint = K.canvas, modifier = Modifier.size(15.dp))
    }
}

/** A caption over what it is about. */
@Composable
internal fun Section(title: String, content: @Composable () -> Unit) {
    Text(title, style = T.small, color = K.dim)
    Spacer(Modifier.height(8.dp))
    content()
    Spacer(Modifier.height(14.dp))
}

// ---------------------------------------------------------------- small signs

@Composable
internal fun Dot(color: Color, size: Dp = 7.dp) = Box(Modifier.size(size).clip(CircleShape).background(color))

/** A dot with its own light around it. */
@Composable
internal fun GlowDot(color: Color) = Box(
    Modifier.size(16.dp).drawBehind {
        drawCircle(Brush.radialGradient(listOf(color.copy(alpha = 0.45f), Color.Transparent)))
        drawCircle(color, radius = 3.5.dp.toPx())
    }
)

/** A state in a word or two: tinted, no frame. */
@Composable
internal fun Badge(text: String, color: Color, big: Boolean = false, code: Boolean = false) {
    val base = if (code) T.code else T.tiny.copy(textDirection = TextDirection.Content)
    Box(Modifier.clip(PillShape).background(color.copy(alpha = 0.14f)).padding(horizontal = if (big) 14.dp else 9.dp, vertical = if (big) 5.dp else 3.dp)) {
        Text(text, style = base.copy(fontSize = if (big) 13.sp else 11.sp, fontWeight = FontWeight.Bold), color = color, maxLines = 1, overflow = TextOverflow.Ellipsis)
    }
}

/** A technical word on its own quiet tag: vless+reality, ARN, v0.23.0. */
@Composable
internal fun Tag(text: String, color: Color = K.dim) {
    Box(Modifier.clip(RoundedCornerShape(7.dp)).background(Color.White.copy(alpha = 0.05f)).padding(horizontal = 7.dp, vertical = 3.dp)) {
        Text(text, style = T.code, color = color, maxLines = 1)
    }
}

/** Under 95 ms emerald, to 150 amber, over it crimson (all three fit for small text). */
internal fun pingColor(ms: Int?): Color = when {
    ms == null -> K.dim
    ms < 95 -> K.okText
    ms <= 150 -> K.warn
    else -> K.badText
}

/** A round trip in its colour, always as wide as the next one, so a list of them stands in a column. */
@Composable
internal fun PingChip(ms: Int) {
    val known = ms < cafe.kankipro.warp.core.EndpointStore.UNMEASURED_RTT
    val c = if (known) pingColor(ms) else K.dim
    Box(Modifier.width(72.dp).clip(PillShape).background(c.copy(alpha = 0.12f)).padding(vertical = 5.dp), contentAlignment = Alignment.Center) {
        Text(if (known) "$ms ms" else "—", style = T.num.copy(fontSize = 12.sp), color = c, maxLines = 1, textAlign = TextAlign.Center)
    }
}

/** What to know, in a line or two on a soft tint. */
@Composable
internal fun Note(text: String, color: Color = K.link, modifier: Modifier = Modifier, maxLines: Int = Int.MAX_VALUE) {
    Text(text, style = T.tiny.copy(lineHeight = 18.sp), color = if (color == K.link) K.dim else color, maxLines = maxLines,
        overflow = TextOverflow.Ellipsis, modifier = modifier.fillMaxWidth().clip(InnerShape).background(color.copy(alpha = 0.08f)).padding(horizontal = 12.dp, vertical = 9.dp))
}

/** A thin bar of how far something has come. */
@Composable
internal fun ProgressLine(part: Float) {
    val p by animateFloatAsState(part.coerceIn(0f, 1f), Motion.fade(300), label = "progress")
    Box(Modifier.fillMaxWidth().height(5.dp).clip(PillShape).background(K.pill)) {
        Box(Modifier.fillMaxWidth(p).fillMaxHeight().clip(PillShape).background(K.action))
    }
}

/** A name and its value on one line of a card. */
@Composable
internal fun KeyLine(label: String, value: String, code: Boolean = true) {
    Row(Modifier.fillMaxWidth().heightIn(min = 30.dp), verticalAlignment = Alignment.CenterVertically) {
        Text(label, style = T.small.copy(textDirection = TextDirection.Content), color = K.dim, modifier = Modifier.weight(1f), maxLines = 1)
        Spacer(Modifier.width(8.dp))
        Text(value, style = if (code) T.code.copy(fontSize = 12.sp) else T.small.copy(textDirection = TextDirection.Content), color = K.text, maxLines = 1, overflow = TextOverflow.Ellipsis)
    }
}

// ---------------------------------------------------------------- text in

/** A field: a dark well with its text left to right (addresses, codes) unless [persian]. */
@Composable
internal fun Entry(
    value: String, hint: String, type: KeyboardType, modifier: Modifier = Modifier, label: String = hint, enabled: Boolean = true,
    lines: IntRange = 1..1, persian: Boolean = false, icon: ImageVector? = null, onChange: (String) -> Unit,
) {
    val style = if (persian) T.body else T.code.copy(fontSize = 13.sp, lineHeight = 20.sp)
    BasicTextField(
        value, onChange, enabled = enabled, singleLine = lines.last == 1, minLines = lines.first, maxLines = lines.last,
        keyboardOptions = KeyboardOptions(keyboardType = type, autoCorrectEnabled = persian),
        textStyle = style.copy(color = if (enabled) K.text else K.dim),
        cursorBrush = SolidColor(K.cyan),
        // a secret is shown as dots, as any password field
        visualTransformation = if (type == KeyboardType.Password) PasswordVisualTransformation() else VisualTransformation.None,
        modifier = modifier.fillMaxWidth().semantics { contentDescription = label },
        decorationBox = { field ->
            Row(Modifier.fillMaxWidth().clip(InnerShape).background(K.inset).border(1.dp, K.line, InnerShape).padding(horizontal = 14.dp, vertical = 12.dp), verticalAlignment = Alignment.CenterVertically) {
                icon?.let { Icon(it, null, tint = K.dim, modifier = Modifier.size(18.dp)); Spacer(Modifier.width(9.dp)) }
                Box(Modifier.weight(1f)) {
                    if (value.isEmpty()) Text(hint, style = style, color = K.stamp, modifier = Modifier.fillMaxWidth())
                    field()
                }
            }
        },
    )
}

/** A field under its own name. */
@Composable
internal fun Field(name: String, value: String, type: KeyboardType, onChange: (String) -> Unit) {
    Column {
        Text(name, style = T.tiny.copy(textDirection = TextDirection.Content), color = K.dim)
        Spacer(Modifier.height(5.dp))
        Entry(value, "", type, label = name, onChange = onChange)
    }
}

// ---------------------------------------------------------------- questions

/** Asked before anything that cannot be undone. */
@Composable
internal fun ConfirmDialog(title: String, body: String, yes: String, no: String = "نه", onClose: () -> Unit, onYes: () -> Unit) {
    AlertDialog(
        onDismissRequest = onClose, containerColor = K.elevated, shape = CardShape,
        title = { Text(title, style = T.strong.copy(fontSize = 17.sp), color = K.text) },
        text = if (body.isBlank()) null else ({ Text(body, style = T.body.copy(textDirection = TextDirection.Content), color = K.dim) }),
        confirmButton = { TextButton({ onClose(); onYes() }) { Text(yes, style = T.strong, color = K.badText) } },
        dismissButton = { TextButton(onClose) { Text(no, style = T.strong, color = K.text) } },
    )
}
