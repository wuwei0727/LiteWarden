package com.litewarden.app.ui.theme

import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.graphics.Color

private val LightColors = lightColorScheme(
    primary = Color(0xFF2563EB),
    onPrimary = Color.White,
    primaryContainer = Color(0xFFE0EBFF),
    onPrimaryContainer = Color(0xFF1E3A8A),
    secondary = Color(0xFF475569),
    secondaryContainer = Color(0xFFDBEAFE),
    onSecondaryContainer = Color(0xFF1D4ED8),
    surfaceContainer = Color(0xFFF1F5FA),
    outlineVariant = Color(0xFFD9E2EF),
    onSecondary = Color.White,
    background = Color(0xFFF5F7FB),
    onBackground = Color(0xFF0F172A),
    surface = Color.White,
    onSurface = Color(0xFF0F172A),
    surfaceVariant = Color(0xFFF1F5F9),
    onSurfaceVariant = Color(0xFF475569),
    outline = Color(0xFF8797AD),
    error = Color(0xFFDC2626),
    onError = Color.White,
)

private val DarkColors = darkColorScheme(
    primary = Color(0xFF60A5FA),
    onPrimary = Color(0xFF0F172A),
    primaryContainer = Color(0xFF1E3A8A),
    onPrimaryContainer = Color(0xFFE0EBFF),
    secondary = Color(0xFF94A3B8),
    secondaryContainer = Color(0xFF203557),
    onSecondaryContainer = Color(0xFFBFDBFE),
    surfaceContainer = Color(0xFF202A38),
    outlineVariant = Color(0xFF37465B),
    onSecondary = Color(0xFF0F172A),
    background = Color(0xFF10141D),
    onBackground = Color(0xFFF1F5F9),
    surface = Color(0xFF181E29),
    onSurface = Color(0xFFF1F5F9),
    surfaceVariant = Color(0xFF222B39),
    onSurfaceVariant = Color(0xFF94A3B8),
    outline = Color(0xFF7889A1),
    error = Color(0xFFF87171),
    onError = Color(0xFF0F172A),
)

@Composable
fun LiteWardenTheme(
    darkTheme: Boolean = isSystemInDarkTheme(),
    content: @Composable () -> Unit,
) {
    MaterialTheme(
        colorScheme = if (darkTheme) DarkColors else LightColors,
        content = content,
    )
}
