package com.neo.mualiy.larp.flare.ui

import android.os.Build
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.material3.MaterialExpressiveTheme
import androidx.compose.material3.MotionScheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.dynamicDarkColorScheme
import androidx.compose.material3.dynamicLightColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext

private val LightColors = lightColorScheme(
    primary = Color(0xFF6654C7), onPrimary = Color.White,
    primaryContainer = Color(0xFFE8DEFF), onPrimaryContainer = Color(0xFF21005D),
    secondary = Color(0xFF006B5E), secondaryContainer = Color(0xFF9CF2DF),
    tertiary = Color(0xFF0061A4), tertiaryContainer = Color(0xFFD1E4FF),
    surface = Color(0xFFFFFBFF), surfaceVariant = Color(0xFFE7E0EC),
    error = Color(0xFFBA1A1A),
)
private val DarkColors = darkColorScheme(
    primary = Color(0xFFCFBDFF), onPrimary = Color(0xFF381E72),
    primaryContainer = Color(0xFF4F378B), onPrimaryContainer = Color(0xFFE8DEFF),
    secondary = Color(0xFF80D5C6), secondaryContainer = Color(0xFF005148),
    tertiary = Color(0xFF9CCAFF), tertiaryContainer = Color(0xFF00497D),
    surface = Color(0xFF141218), surfaceVariant = Color(0xFF49454F),
    error = Color(0xFFFFB4AB),
)

@Composable
fun FlareTheme(content: @Composable () -> Unit) {
    val dark = isSystemInDarkTheme()
    val context = LocalContext.current
    val colors = when {
        Build.VERSION.SDK_INT >= Build.VERSION_CODES.S ->
            if (dark) dynamicDarkColorScheme(context) else dynamicLightColorScheme(context)
        dark -> DarkColors
        else -> LightColors
    }
    MaterialExpressiveTheme(
        colorScheme = colors,
        motionScheme = MotionScheme.expressive(),
        content = content,
    )
}
