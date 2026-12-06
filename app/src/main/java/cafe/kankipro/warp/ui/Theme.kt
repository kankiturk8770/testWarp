package cafe.kankipro.warp.ui

import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.core.tween
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.runtime.getValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Shape
import androidx.compose.ui.unit.dp
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.Font
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextDirection
import androidx.compose.ui.unit.sp
import cafe.kankipro.warp.R

/**
 * «Kanki Glass» (0.20.0): deep night (#080C14) under a soft halo at the top, glass cards (#111827)
 * with a light top edge; emerald for connected and good ping, purple for Z-Core (light while off,
 * neon while on), amber for a middling ping, red for errors; one electric blue carries every action.
 * (gold is the accent, wine the glass surface: the old names stay, every screen uses them.)
 */
object K {
    val night = Color(0xFF080C14)     // background: deep night
    val wine = Color(0xFF111827)      // glass cards
    val wineLine = Color(0xFF1F2937)  // fine card borders, idle ring segments
    val gold = Color(0xFF4D9FFF)      // the accent: actions, proven stages
    val champagne = Color(0xFFE6EEFF) // primary text
    val rose = Color(0xFF7F90AE)      // secondary text
    val ember = Color(0xFFEF4444)     // error
    val ok = Color(0xFF10B981)        // emerald: connected, excellent ping
    val warn = Color(0xFFF59E0B)      // amber: middling ping
    val z = Color(0xFF8B5CF6)         // purple: Z-Core (the Zero Trust route) when on
    val zLight = Color(0xFFC4B5FD)    // light purple: Z-Core when off
    val ash = Color(0xFF5B6B86)       // timestamps in the log
    val glass = Color(0x99111827)     // a key or chip over the background
    /** The specular top edge of every glass surface: light above, almost nothing below. */
    val edge = Brush.verticalGradient(listOf(Color.White.copy(alpha = 0.14f), Color.White.copy(alpha = 0.03f)))
}

/** Corners: 16 for cards and sheets, 12 for rows and keys. */
val CardShape = RoundedCornerShape(16.dp)
val RowShape = RoundedCornerShape(12.dp)

/** A glass surface: [K.wine] (or [fill]) with the light top edge, clipped to [shape]. */
fun Modifier.glass(shape: Shape = CardShape, fill: Color = K.wine, edge: Brush = K.edge): Modifier =
    clip(shape).background(fill, shape).border(1.dp, edge, shape)

/** A glass card: 16dp corners, the light top edge, 14dp of room inside. */
@Composable
fun GlassCard(
    modifier: Modifier = Modifier,
    padding: PaddingValues = PaddingValues(horizontal = 14.dp, vertical = 12.dp),
    edge: Brush = K.edge,
    content: @Composable ColumnScope.() -> Unit,
) {
    Column(modifier.glass(CardShape, edge = edge).padding(padding), content = content)
}

/** The halo at the top of every screen: blue idle, purple on Z-Core, emerald connected (it fades between them). */
@Composable
fun Ambient(color: Color, modifier: Modifier = Modifier) {
    val c by animateColorAsState(color, tween(700), label = "ambient")
    Canvas(modifier) {
        val center = Offset(size.width / 2, -size.width * 0.15f)
        drawRect(K.night)
        drawCircle(Brush.radialGradient(listOf(c.copy(alpha = 0.20f), c.copy(alpha = 0.06f), Color.Transparent), center, size.width * 0.95f),
            size.width * 0.95f, center)
    }
}

val Vazir = FontFamily(
    Font(R.font.vazir_regular, FontWeight.Normal),
    Font(R.font.vazir_medium, FontWeight.Medium),
    Font(R.font.vazir_bold, FontWeight.Bold),
    Font(R.font.vazir_black, FontWeight.Black),
)

/** Persian first: a line that starts with a Latin word (WireGuard, MASQUE) must still read right to left. */
private val rtl = TextDirection.Rtl

object T {
    val title = TextStyle(fontFamily = Vazir, fontWeight = FontWeight.Black, fontSize = 20.sp, textDirection = rtl)
    val big = TextStyle(fontFamily = Vazir, fontWeight = FontWeight.Bold, fontSize = 28.sp, textDirection = rtl)
    val body = TextStyle(fontFamily = Vazir, fontWeight = FontWeight.Normal, fontSize = 14.sp, lineHeight = 22.sp, textDirection = rtl)
    val strong = TextStyle(fontFamily = Vazir, fontWeight = FontWeight.Bold, fontSize = 16.sp, textDirection = rtl)
    /** Numbers, addresses, timers: Vazirmatn with English digits, always left to right. */
    val mono = TextStyle(fontFamily = Vazir, fontWeight = FontWeight.Bold, fontSize = 20.sp, textDirection = TextDirection.Ltr)
    val small = TextStyle(fontFamily = Vazir, fontWeight = FontWeight.Medium, fontSize = 12.sp, textDirection = rtl)
}

@Composable
fun KankiTheme(content: @Composable () -> Unit) {
    MaterialTheme(
        colorScheme = darkColorScheme(
            primary = K.gold, onPrimary = K.night,
            background = K.night, onBackground = K.champagne,
            surface = K.wine, onSurface = K.champagne,
            error = K.ember,
        ),
        content = content,
    )
}
