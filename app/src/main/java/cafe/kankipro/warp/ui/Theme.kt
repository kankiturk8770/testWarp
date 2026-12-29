package cafe.kankipro.warp.ui

import androidx.compose.animation.core.FiniteAnimationSpec
import androidx.compose.animation.core.spring
import androidx.compose.animation.core.tween
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.Font
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextDirection
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import cafe.kankipro.warp.R

/**
 * «Obsidian Tactical Glass» (0.23.0): layers are told apart by their tone, not by frames. The canvas is
 * nearly black, cards are a step lighter, sheets another, tracks and chips the lightest; only cards and
 * sheets have an edge, and it is lit from above. Blue into cyan is what can be pressed first, emerald is
 * connected and fast, amber middling, crimson slow or wrong, violet only ever Z-Core.
 */
object K {
    val canvas = Color(0xFF05080F)
    val surface = Color(0xFF0C1220)   // cards
    val elevated = Color(0xFF121B2E)  // sheets, dialogs, menus
    val pill = Color(0xFF182338)      // segmented tracks, chips at rest
    val inset = Color(0xFF080D18)     // fields, wells
    val track = Color(0xFF26344F)     // a switch that is off
    val terminal = Color(0xFF04070D)
    val accent = Color(0xFF3B82F6)
    val cyan = Color(0xFF22D3EE)
    val link = Color(0xFF60A5FA)      // the accent as small text (AA on every surface)
    val ok = Color(0xFF10B981)
    val okText = Color(0xFF34D399)
    val warn = Color(0xFFF59E0B)
    val bad = Color(0xFFEF4444)
    val badText = Color(0xFFF87171)   // crimson as text (AA on every surface)
    val z = Color(0xFF8B5CF6)
    val zText = Color(0xFFC4B5FD)
    val text = Color(0xFFF8FAFC)
    val dim = Color(0xFF94A3B8)       // secondary text
    val muted = Color(0xFF64748B)     // icons and marks; too dark for small text
    val stamp = Color(0xFF7B8CA5)     // times in the log
    val line = Color(0x12FFFFFF)      // hairlines
    val row = Color(0x09FFFFFF)       // a row on a card or a sheet
    /** What can be pressed first. Text on it is [canvas]. */
    val action = Brush.linearGradient(listOf(accent, cyan))
    /** The light on the upper edge of a card. */
    val edge = Brush.verticalGradient(listOf(Color.White.copy(alpha = 0.10f), Color.White.copy(alpha = 0.04f)))
    val edgeHigh = Brush.verticalGradient(listOf(Color.White.copy(alpha = 0.14f), Color.White.copy(alpha = 0.05f)))
}

val CardShape = RoundedCornerShape(20.dp)
val InnerShape = RoundedCornerShape(14.dp)
val PillShape = RoundedCornerShape(50)
val SheetShape = RoundedCornerShape(topStart = 28.dp, topEnd = 28.dp)

/** The two movements of the app: things that slide, and colours that change. */
object Motion {
    fun <V> slide(): FiniteAnimationSpec<V> = spring(dampingRatio = 0.82f, stiffness = 400f)
    fun <V> fade(ms: Int = 220): FiniteAnimationSpec<V> = tween(ms)
    /** The state of the connection changes its light over this long. */
    const val AURA = 500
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
    val title = TextStyle(fontFamily = Vazir, fontWeight = FontWeight.Bold, fontSize = 21.sp, textDirection = rtl)
    val big = TextStyle(fontFamily = Vazir, fontWeight = FontWeight.Bold, fontSize = 22.sp, textDirection = rtl)
    val strong = TextStyle(fontFamily = Vazir, fontWeight = FontWeight.Bold, fontSize = 15.sp, textDirection = rtl)
    val body = TextStyle(fontFamily = Vazir, fontWeight = FontWeight.Medium, fontSize = 14.sp, lineHeight = 22.sp, textDirection = rtl)
    val small = TextStyle(fontFamily = Vazir, fontWeight = FontWeight.Medium, fontSize = 12.sp, textDirection = rtl)
    val tiny = TextStyle(fontFamily = Vazir, fontWeight = FontWeight.Medium, fontSize = 11.sp, textDirection = rtl)
    /** Numbers that change while they are looked at: every digit as wide as the next, always left to right. */
    val num = TextStyle(fontFamily = Vazir, fontWeight = FontWeight.Bold, fontSize = 14.sp, textDirection = TextDirection.Ltr, fontFeatureSettings = "tnum")
    /** Addresses, kinds of configs, versions: monospaced, left to right. */
    val code = TextStyle(fontFamily = FontFamily.Monospace, fontWeight = FontWeight.Medium, fontSize = 11.sp, textDirection = TextDirection.Ltr)
}

@Composable
fun KankiTheme(content: @Composable () -> Unit) {
    MaterialTheme(
        colorScheme = darkColorScheme(
            primary = K.accent, onPrimary = K.canvas,
            background = K.canvas, onBackground = K.text,
            surface = K.surface, onSurface = K.text,
            surfaceContainer = K.elevated, surfaceContainerHigh = K.elevated,
            error = K.bad,
        ),
        content = content,
    )
}
