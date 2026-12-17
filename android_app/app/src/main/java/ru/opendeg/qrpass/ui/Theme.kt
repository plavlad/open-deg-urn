package ru.opendeg.qrpass.ui

import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.graphics.Color

object AppColors {
    val Background = Color(0xFFF6F7F9)
    val Surface = Color(0xFFFFFFFF)
    val SurfaceVariant = Color(0xFFEDF0F5)
    val Primary = Color(0xFF1B365D)
    val OnPrimary = Color(0xFFFFFFFF)
    val PrimaryContainer = Color(0xFFDCE5F5)
    val OnPrimaryContainer = Color(0xFF102442)
    val AcceptedBg = Color(0xFFE6F4EF)
    val AcceptedFg = Color(0xFF0B6B4D)
    val RejectedBg = Color(0xFFFDECEC)
    val RejectedFg = Color(0xFFB3261E)
    val WarningBg = Color(0xFFFFF4E5)
    val WarningFg = Color(0xFF9A5B00)
    val TextPrimary = Color(0xFF111827)
    val TextSecondary = Color(0xFF4B5563)
    val Border = Color(0xFFD1D5DB)
}

private val LightColors = lightColorScheme(
    primary = AppColors.Primary,
    onPrimary = AppColors.OnPrimary,
    primaryContainer = AppColors.PrimaryContainer,
    onPrimaryContainer = AppColors.OnPrimaryContainer,
    background = AppColors.Background,
    onBackground = AppColors.TextPrimary,
    surface = AppColors.Surface,
    onSurface = AppColors.TextPrimary,
    surfaceVariant = AppColors.SurfaceVariant,
    onSurfaceVariant = AppColors.TextSecondary,
    error = AppColors.RejectedFg
)

@Composable
fun ElectoralQrPassTheme(content: @Composable () -> Unit) {
    MaterialTheme(
        colorScheme = LightColors,
        content = content
    )
}
