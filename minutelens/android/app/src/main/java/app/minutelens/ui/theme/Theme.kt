package app.minutelens.ui.theme

import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Typography
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.Immutable
import androidx.compose.runtime.staticCompositionLocalOf
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.sp
import app.minutelens.domain.BadgeKind
import app.minutelens.domain.Direction
import app.minutelens.settings.ThemeChoice

@Immutable
data class MarketColors(
    val up: Color, val down: Color, val flat: Color,
    val realtime: Color, val delayed: Color, val stale: Color, val closed: Color, val offline: Color, val demo: Color,
    val onBadge: Color, val mixed: Color, val partial: Color, val volume: Color,
)

private val DarkMarket = MarketColors(
    up = Color(0xFF4ADE80), down = Color(0xFFF87171), flat = Color(0xFFB0BEC5),
    realtime = Color(0xFF22C55E), delayed = Color(0xFFF59E0B), stale = Color(0xFFF97316), closed = Color(0xFF94A3B8),
    offline = Color(0xFFEF4444), demo = Color(0xFFA855F7), onBadge = Color(0xFF0B0F14),
    mixed = Color(0xFFFBBF24), partial = Color(0xFF60A5FA), volume = Color(0xFF64748B),
)
private val LightMarket = MarketColors(
    up = Color(0xFF15803D), down = Color(0xFFB91C1C), flat = Color(0xFF546E7A),
    realtime = Color(0xFF15803D), delayed = Color(0xFFB45309), stale = Color(0xFFC2410C), closed = Color(0xFF475569),
    offline = Color(0xFFB91C1C), demo = Color(0xFF7E22CE), onBadge = Color(0xFFFFFFFF),
    mixed = Color(0xFFB45309), partial = Color(0xFF1D4ED8), volume = Color(0xFF94A3B8),
)

val LocalMarketColors = staticCompositionLocalOf { DarkMarket }

fun MarketColors.forDirection(d: Direction) = when (d) { Direction.UP -> up; Direction.DOWN -> down; else -> flat }
fun MarketColors.forBadge(k: BadgeKind) = when (k) {
    BadgeKind.REALTIME -> realtime; BadgeKind.DELAYED -> delayed; BadgeKind.STALE -> stale
    BadgeKind.CLOSED -> closed; BadgeKind.OFFLINE -> offline; BadgeKind.DEMO -> demo
}

/** Tabular (fixed-width) digits so columns of prices line up. */
val Tabular = TextStyle(fontFeatureSettings = "tnum")

private val AppTypography = Typography().let { t ->
    t.copy(
        displaySmall = t.displaySmall.merge(Tabular).copy(fontWeight = FontWeight.SemiBold),
        headlineMedium = t.headlineMedium.merge(Tabular).copy(fontWeight = FontWeight.SemiBold),
        titleLarge = t.titleLarge.merge(Tabular),
        titleMedium = t.titleMedium.merge(Tabular).copy(fontSize = 18.sp),
        bodyLarge = t.bodyLarge.merge(Tabular).copy(fontSize = 17.sp),
        bodyMedium = t.bodyMedium.merge(Tabular).copy(fontSize = 15.sp),
        labelLarge = t.labelLarge.merge(Tabular),
    )
}

@Composable
fun MinuteLensTheme(choice: ThemeChoice = ThemeChoice.DARK, content: @Composable () -> Unit) {
    val dark = when (choice) { ThemeChoice.DARK -> true; ThemeChoice.LIGHT -> false; ThemeChoice.SYSTEM -> isSystemInDarkTheme() }
    val scheme = if (dark) darkColorScheme(
        primary = Color(0xFF4FC3F7), onPrimary = Color(0xFF00222E),
        background = Color(0xFF0F1419), surface = Color(0xFF0F1419),
        surfaceVariant = Color(0xFF1C252E), onSurfaceVariant = Color(0xFFC7D0D9),
    ) else lightColorScheme(primary = Color(0xFF006A8E))
    androidx.compose.runtime.CompositionLocalProvider(LocalMarketColors provides if (dark) DarkMarket else LightMarket) {
        MaterialTheme(colorScheme = scheme, typography = AppTypography, content = content)
    }
}
