package dev.voidctx.sentinel.ui.theme

import androidx.compose.runtime.Composable
import androidx.compose.ui.graphics.Color
import top.yukonga.miuix.kmp.theme.MiuixTheme
import top.yukonga.miuix.kmp.theme.darkColorScheme

object SentinelColors {
    val Black = Color(0xFF000000)
    val Background = Color(0xFF000000)
    val Charcoal = Color(0xFF161619)
    val CharcoalHigh = Color(0xFF1F1F24)
    val CharcoalElevated = Color(0xFF292930)
    val DockSurface = Color(0xF21A1A1F)
    val DockIndicator = Color(0x333482FF)
    val RimLight = Color(0x1CFFFFFF)
    val RimSubtle = Color(0x10FFFFFF)
    val Outline = Color(0xFF2B2B33)
    val Divider = Color(0xFF23232A)
    val Accent = Color(0xFF3482FF)
    val AccentPressed = Color(0xFF1F6FEB)
    val AccentTint = Color(0x263482FF)
    val TextPrimary = Color(0xFFF5F6FA)
    val TextSecondary = Color(0xFF9EA2B0)
    val TextTertiary = Color(0xFF6B6E7D)
    val Success = Color(0xFF32C77D)
    val SuccessTint = Color(0x2232C77D)
    val Danger = Color(0xFFF24B4B)
    val Warning = Color(0xFFF5A623)

    val HeroOkBg = Color(0xFF172F21)
    val HeroPartialBg = Color(0xFF2B2314)
    val HeroDangerBg = Color(0xFF2F1718)
    val HeroNeutralBg = Color(0xFF19191D)
}

private val SentinelDarkColorScheme = darkColorScheme(
    primary = SentinelColors.Accent,
    onPrimary = Color.White,
    primaryVariant = SentinelColors.AccentPressed,
    onPrimaryVariant = Color(0xFF9AC5FF),
    error = SentinelColors.Danger,
    onError = Color.White,
    errorContainer = Color(0xFF2B1111),
    onErrorContainer = Color(0xFFFFD6D6),
    primaryContainer = SentinelColors.AccentTint,
    onPrimaryContainer = SentinelColors.Accent,
    secondary = SentinelColors.CharcoalElevated,
    onSecondary = SentinelColors.TextPrimary,
    secondaryVariant = SentinelColors.CharcoalHigh,
    onSecondaryVariant = SentinelColors.TextPrimary,
    secondaryContainer = SentinelColors.CharcoalHigh,
    onSecondaryContainer = SentinelColors.TextSecondary,
    secondaryContainerVariant = SentinelColors.CharcoalElevated,
    onSecondaryContainerVariant = SentinelColors.TextSecondary,
    tertiaryContainer = SentinelColors.AccentTint,
    onTertiaryContainer = SentinelColors.Accent,
    tertiaryContainerVariant = SentinelColors.CharcoalElevated,
    background = SentinelColors.Background,
    onBackground = SentinelColors.TextPrimary,
    onBackgroundVariant = SentinelColors.TextSecondary,
    surface = SentinelColors.Black,
    onSurface = SentinelColors.TextPrimary,
    surfaceVariant = SentinelColors.Charcoal,
    onSurfaceSecondary = SentinelColors.TextSecondary,
    onSurfaceVariantSummary = SentinelColors.TextTertiary,
    onSurfaceVariantActions = SentinelColors.TextSecondary,
    surfaceContainer = SentinelColors.Charcoal,
    onSurfaceContainer = SentinelColors.TextPrimary,
    onSurfaceContainerVariant = SentinelColors.TextSecondary,
    surfaceContainerHigh = SentinelColors.CharcoalHigh,
    onSurfaceContainerHigh = SentinelColors.TextSecondary,
    surfaceContainerHighest = SentinelColors.CharcoalElevated,
    onSurfaceContainerHighest = SentinelColors.TextPrimary,
    outline = SentinelColors.Outline,
    dividerLine = SentinelColors.Divider,
)

@Composable
fun SentinelTheme(content: @Composable () -> Unit) {
    MiuixTheme(colors = SentinelDarkColorScheme, content = content)
}
