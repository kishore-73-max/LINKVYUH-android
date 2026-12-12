package com.linkvyuh.app.ui.theme

import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.graphics.Color

private val DarkCyberColorScheme = darkColorScheme(
    primary = BlueAction,
    onPrimary = Color.White,
    primaryContainer = NavySurfaceElevated,
    onPrimaryContainer = CyanGlow,
    secondary = CyanAccent,
    onSecondary = NavyBackground,
    secondaryContainer = NavySurfaceElevated,
    onSecondaryContainer = CyanAccent,
    background = NavyBackground,
    onBackground = TextPrimary,
    surface = NavySurface,
    onSurface = TextPrimary,
    surfaceVariant = NavySurfaceElevated,
    onSurfaceVariant = TextSecondary,
    outline = NavyBorder
)

@Composable
fun LINKVYUHTheme(
    content: @Composable () -> Unit
) {
    // LINKVYUH uses a consistent, dedicated cybersecurity dark navy palette
    MaterialTheme(
        colorScheme = DarkCyberColorScheme,
        typography = Typography,
        content = content
    )
}
