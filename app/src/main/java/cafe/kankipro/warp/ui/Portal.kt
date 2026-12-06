package cafe.kankipro.warp.ui

import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.tween
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.clickable
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.material3.Icon
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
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
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import cafe.kankipro.warp.core.ConnState
import cafe.kankipro.warp.core.Phase
import cafe.kankipro.warp.core.Stage

/**
 * Connected, everything turns green (a glance tells anyone it is on); on Z-Core the key is purple
 * into green and the halo glows slowly.
 *
 * The connect button: a power key inside one ring cut into four arcs, one arc per stage of the
 * connection (engine, tunnel, edge, open internet), clockwise from the top. An arc lights when its
 * stage is proven; the one being worked on pulses; a failed one turns red. Connected, the key fills
 * with the accent and a soft halo sits behind it. Idle, only the halo breathes, slowly. Nothing
 * rotates: only alpha animates.
 */
@Composable
fun Portal(state: ConnState, size: Dp, onTap: () -> Unit) {
    val running = state.phase == Phase.RUNNING
    val connecting = state.phase == Phase.CONNECTING
    val failed = state.phase == Phase.ERROR
    val stopping = state.phase == Phase.STOPPING
    // each animation runs only in the phase that shows it: none keeps drawing frames for nothing
    val breath = wave(state.phase == Phase.IDLE, 0.15f, 0.4f, 2800, "breath")
    val pulse = wave(connecting, 0.3f, 1f, 650, "pulse")
    val glow = wave(running && state.z, 0.25f, 0.5f, 1600, "glow")
    // Connected is green for everyone, so a glance is enough; Z-Core is purple until then.
    val accent = when {
        running -> K.ok
        state.z -> K.z
        else -> K.gold
    }
    val label = when (state.phase) {
        Phase.RUNNING -> "قطع"
        Phase.CONNECTING -> "لغو"
        Phase.STOPPING -> "در حال قطع"
        else -> "اتصال"
    }

    Box(Modifier.size(size), contentAlignment = Alignment.Center) {
        Canvas(Modifier.fillMaxSize()) {
            val c = Offset(this.size.width / 2, this.size.height / 2)
            val outer = this.size.minDimension / 2
            // halo
            val haloAlpha = when {
                running && state.z -> glow
                running -> 0.32f
                state.phase == Phase.IDLE -> breath
                else -> 0.18f
            }
            drawCircle(Brush.radialGradient(listOf(accent.copy(alpha = haloAlpha), Color.Transparent), c, outer), outer, c)
            // the four stage arcs
            val stroke = 6.dp.toPx()
            val r = outer * 0.80f
            val gap = 10f
            val n = Stage.entries.size
            val sweep = 360f / n - gap
            for (i in 0 until n) {
                val color = when {
                    i < state.proven -> accent
                    connecting && i == state.proven -> accent.copy(alpha = pulse)
                    failed && i == state.proven -> K.ember
                    else -> K.wineLine
                }
                drawArc(
                    color, startAngle = -90f + gap / 2 + i * (sweep + gap), sweepAngle = sweep, useCenter = false,
                    topLeft = Offset(c.x - r, c.y - r), size = Size(r * 2, r * 2),
                    style = Stroke(stroke, cap = StrokeCap.Round),
                )
            }
            // a thin inner guide ring
            drawCircle(Color.White.copy(alpha = 0.06f), outer * 0.64f, c, style = Stroke(1.dp.toPx()))
        }
        val key = size * 0.46f
        Box(
            Modifier.size(key).clip(CircleShape)
                // while stopping a tap would only queue a connect behind the stop
                .clickable(remember { MutableInteractionSource() }, indication = null, enabled = !stopping, role = Role.Button, onClick = onTap)
                .semantics { contentDescription = label },
            contentAlignment = Alignment.Center,
        ) {
            Canvas(Modifier.fillMaxSize()) {
                // crystal: a tinted glass body, a light rim on top and a soft highlight in its upper half
                drawCircle(
                    when {
                        running && state.z -> Brush.linearGradient(listOf(K.z, K.ok), Offset.Zero, Offset(this.size.width, this.size.height))
                        running -> Brush.radialGradient(listOf(accent, accent.copy(alpha = 0.72f)), center, this.size.minDimension / 2)
                        else -> Brush.linearGradient(listOf(accent.copy(alpha = 0.22f), K.wine, K.night), Offset.Zero, Offset(this.size.width, this.size.height))
                    }
                )
                val rr = this.size.minDimension / 2
                drawOval(
                    Brush.verticalGradient(listOf(Color.White.copy(alpha = if (running) 0.28f else 0.14f), Color.Transparent), center.y - rr, center.y),
                    topLeft = Offset(center.x - rr * 0.72f, center.y - rr * 0.92f), size = Size(rr * 1.44f, rr * 0.9f),
                )
                drawCircle(
                    Brush.verticalGradient(listOf(Color.White.copy(alpha = 0.35f), (if (running) accent else accent.copy(alpha = 0.35f)))),
                    style = Stroke(1.5.dp.toPx()),
                )
            }
            Icon(
                Ic.power, contentDescription = null,
                tint = when {
                    running -> K.night
                    failed -> K.ember
                    connecting -> accent
                    else -> K.champagne
                },
                modifier = Modifier.size(key * 0.38f),
            )
        }
    }
}

/** A value going [from] → [to] and back every [ms], only while [active] (otherwise [from], no frames). */
@Composable
private fun wave(active: Boolean, from: Float, to: Float, ms: Int, label: String): Float {
    if (!active) return from
    val t = rememberInfiniteTransition(label = label)
    val v by t.animateFloat(from, to, infiniteRepeatable(tween(ms), RepeatMode.Reverse), label = label)
    return v
}
