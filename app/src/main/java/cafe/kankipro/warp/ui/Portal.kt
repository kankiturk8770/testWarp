package cafe.kankipro.warp.ui

import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.core.Animatable
import androidx.compose.animation.core.LinearEasing
import androidx.compose.animation.core.LinearOutSlowInEasing
import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.tween
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.clickable
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.interaction.collectIsPressedAsState
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.material3.Icon
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.State
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableFloatStateOf
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.drawscope.rotate
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.platform.LocalView
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import cafe.kankipro.warp.core.ConnState
import cafe.kankipro.warp.core.Phase

/** The room around the orb its ring and halo are drawn in. */
internal val ORB_HALO = 22.dp

private val GlassHigh = Color(0xFF22304D)
private val GlassLow = Color(0xFF070B14)
private val Silver = Color(0xFFBCD0EC)
private val EmeraldHigh = Color(0xFF34D399)
private val EmeraldLow = Color(0xFF065F46)

/**
 * The connect key: a glass orb of [size] in a ring. Idle it is obsidian with a silver power sign;
 * connecting, a cyan light runs round the ring; connected it turns emerald and one ripple goes out;
 * a failure flashes the ring crimson and is over. On Z-Core the light before «متصل» is violet.
 * All of it is drawn from states read while drawing: nothing here recomposes, and each movement runs
 * only in the phase that shows it.
 */
@Composable
fun Portal(state: ConnState, size: Dp, onTap: () -> Unit) {
    val running = state.phase == Phase.RUNNING
    val connecting = state.phase == Phase.CONNECTING
    val failed = state.phase == Phase.ERROR
    val stopping = state.phase == Phase.STOPPING
    val label = when (state.phase) {
        Phase.RUNNING -> "قطع"
        Phase.CONNECTING -> "لغو"
        Phase.STOPPING -> "در حال قطع"
        else -> "اتصال"
    }
    val light = animateColorAsState(
        when { running -> K.ok; failed -> K.bad; connecting || stopping -> if (state.z) K.z else K.cyan; state.z -> K.z; else -> Color(0xFF4F7CB8) },
        tween(Motion.AURA), label = "orb light",
    )
    val lit = animateFloatAsState(if (running) 1f else 0f, tween(Motion.AURA), label = "orb lit")
    val sign = animateColorAsState(when { running -> K.text; failed -> K.badText; connecting -> if (state.z) K.zText else K.cyan; else -> Silver }, tween(300), label = "sign")
    val spin = turning(connecting || stopping)
    val breath = breathing(connecting, 900)
    val ripple = remember { Animatable(1f) }
    val seen = remember { booleanArrayOf(false) }
    LaunchedEffect(running) {
        // only when it has just connected, not each time the screen is opened
        if (running && seen[0]) { ripple.snapTo(0f); ripple.animateTo(1f, tween(1100, easing = LinearOutSlowInEasing)) }
        seen[0] = true
    }
    val source = remember { MutableInteractionSource() }
    val pressed by source.collectIsPressedAsState()
    val press = animateFloatAsState(if (pressed) 0.97f else 1f, Motion.slide(), label = "press")
    val view = LocalView.current

    Box(Modifier.size(size + ORB_HALO * 2), contentAlignment = Alignment.Center) {
        Canvas(Modifier.fillMaxSize()) {
            val r = size.toPx() / 2
            val edge = this.size.minDimension / 2
            val c = light.value
            drawCircle(Brush.radialGradient(0.62f to c.copy(alpha = 0.30f + 0.25f * breath.value + 0.12f * lit.value), 1f to Color.Transparent, center = center, radius = edge), edge)
            // the ring: dark track, then the light on it
            val ring = r + 9.dp.toPx()
            val wide = 3.dp.toPx()
            val box = Offset(center.x - ring, center.y - ring)
            drawCircle(Color.White.copy(alpha = 0.07f), ring, style = Stroke(wide))
            if (connecting || stopping) rotate(spin.value) {
                drawArc(Brush.sweepGradient(0f to Color.Transparent, 0.72f to c, 1f to Color.Transparent, center = center), 0f, 260f, false,
                    box, Size(ring * 2, ring * 2), style = Stroke(wide, cap = StrokeCap.Round))
            } else drawCircle(c.copy(alpha = if (running) 0.75f else if (failed) 0.55f else 0.22f), ring, style = Stroke(wide))
            val p = ripple.value
            if (p < 1f) for (k in 0..1) {
                val q = (p - k * 0.18f).coerceIn(0f, 1f)
                if (q > 0f) drawCircle(K.ok.copy(alpha = 0.55f * (1 - q)), r + (edge + 26.dp.toPx() - r) * q, style = Stroke(2.dp.toPx()))
            }
        }
        Box(
            Modifier.size(size).graphicsLayer { scaleX = press.value; scaleY = press.value }.clip(CircleShape)
                // while stopping a tap would only queue a connect behind the stop
                .clickable(source, indication = null, enabled = !stopping, role = Role.Button) { view.tick(); onTap() }
                .semantics { contentDescription = label },
            contentAlignment = Alignment.Center,
        ) {
            Canvas(Modifier.fillMaxSize()) {
                val r = this.size.minDimension / 2
                val top = Offset(center.x - r * 0.35f, center.y - r * 0.55f)
                drawCircle(Brush.radialGradient(listOf(GlassHigh, K.surface, GlassLow), top, r * 1.75f))
                drawCircle(Brush.radialGradient(listOf(light.value.copy(alpha = 0.20f), Color.Transparent), Offset(center.x, center.y + r * 0.9f), r * 1.2f))
                if (lit.value > 0f) drawCircle(Brush.radialGradient(listOf(EmeraldHigh, K.ok, EmeraldLow), top, r * 1.75f), alpha = lit.value)
                // the well in the middle: dark above, a line of light below
                val well = r * 0.70f
                drawCircle(Brush.verticalGradient(listOf(Color.Black.copy(alpha = 0.42f), Color.Black.copy(alpha = 0.12f)), center.y - well, center.y + well), well)
                drawCircle(Brush.verticalGradient(listOf(Color.Black.copy(alpha = 0.55f), Color.White.copy(alpha = 0.16f)), center.y - well, center.y + well), well, style = Stroke(1.5.dp.toPx()))
                // light on the upper edge of the glass
                drawCircle(Brush.verticalGradient(listOf(Color.White.copy(alpha = 0.42f), Color.White.copy(alpha = 0.03f))), r - 0.75.dp.toPx(), style = Stroke(1.5.dp.toPx()))
            }
            Icon(Ic.power, contentDescription = null, tint = sign.value, modifier = Modifier.size(size * 0.32f))
        }
    }
}

/**
 * The light behind the whole top of the screen, under the status bar too: slate and cobalt at rest, a
 * cyan pulse while connecting, slow emerald when connected, crimson for a moment when it failed.
 * [y] is where the orb's middle is; [strength] less on the other tabs.
 */
@Composable
internal fun Aura(phase: Phase, z: Boolean, y: Dp, strength: Float, modifier: Modifier) {
    val connecting = phase == Phase.CONNECTING || phase == Phase.STOPPING
    val running = phase == Phase.RUNNING
    val color = animateColorAsState(
        when { running -> K.ok; connecting -> if (z) K.z else Color(0xFF1D8FE0); z -> Color(0xFF5B3FA8); else -> Color(0xFF2A4C85) }, tween(Motion.AURA), label = "aura")
    val base = animateFloatAsState((if (running) 0.30f else if (connecting) 0.32f else 0.26f) * strength, tween(Motion.AURA), label = "aura base")
    val breath = breathing(connecting || running, if (running) 2600 else 900)
    val flash = remember { Animatable(0f) }
    LaunchedEffect(phase) { if (phase == Phase.ERROR) { flash.animateTo(0.38f, tween(180)); flash.animateTo(0f, tween(1100)) } else flash.snapTo(0f) }
    Canvas(modifier) {
        val c = Offset(size.width / 2, y.toPx())
        val r = maxOf(size.width * 0.86f, 300.dp.toPx())
        val a = base.value + 0.14f * breath.value * strength
        drawRect(Brush.radialGradient(0f to color.value.copy(alpha = a), 0.45f to color.value.copy(alpha = a * 0.38f), 1f to Color.Transparent, center = c, radius = r))
        if (flash.value > 0f) drawRect(Brush.radialGradient(listOf(K.bad.copy(alpha = flash.value * strength), Color.Transparent), c, r * 0.8f))
    }
}

private val Still = mutableFloatStateOf(0f)

/** 0 → 1 → 0, each way [ms], only while [active]: otherwise 0 and no frames. */
@Composable
internal fun breathing(active: Boolean, ms: Int): State<Float> =
    if (!active) Still else rememberInfiniteTransition(label = "breath").animateFloat(0f, 1f, infiniteRepeatable(tween(ms), RepeatMode.Reverse), label = "breath")

@Composable
private fun turning(active: Boolean): State<Float> =
    if (!active) Still else rememberInfiniteTransition(label = "turn").animateFloat(0f, 360f, infiniteRepeatable(tween(1300, easing = LinearEasing)), label = "turn")
