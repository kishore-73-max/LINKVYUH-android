package com.linkvyuh.app.config

import android.content.Context
import com.linkvyuh.app.BuildConfig
import java.net.URI

/**
 * Manages the LINKVYUH backend base URL cleanly across debug and release builds:
 * - Debug (`ALLOW_BACKEND_OVERRIDE == true` && `BuildConfig.DEBUG`): retains local HTTP, emulator/LAN presets,
 *   and developer SharedPreferences overrides.
 * - Release: ignores SharedPreferences and presets, requires a valid `https://` non-local URL configured at
 *   build time (`DEFAULT_BACKEND_URL`), and fails closed (`""`) when unconfigured or invalid.
 */
object BackendConfig {
    private const val PREFS_NAME = "linkvyuh_backend_prefs"
    private const val KEY_BASE_URL = "backend_base_url"

    // Development-only presets for emulator and local LAN testing
    const val PRESET_LOCAL_PC = "http://192.168.10.4:8000"
    const val PRESET_EMULATOR = "http://10.0.2.2:8000"

    fun isBackendOverrideAllowed(
        isDebug: Boolean = BuildConfig.DEBUG,
        allowOverrideFlag: Boolean = BuildConfig.ALLOW_BACKEND_OVERRIDE
    ): Boolean {
        return isDebug && allowOverrideFlag
    }

    fun getBaseUrl(context: Context): String {
        val overrideAllowed = isBackendOverrideAllowed()
        val stored = if (overrideAllowed) {
            context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
                .getString(KEY_BASE_URL, null)
        } else {
            null
        }
        return resolveEffectiveBaseUrl(
            storedPref = stored,
            defaultBackendUrl = BuildConfig.DEFAULT_BACKEND_URL,
            isDebug = BuildConfig.DEBUG,
            allowOverrideFlag = BuildConfig.ALLOW_BACKEND_OVERRIDE
        )
    }

    fun getValidatedBaseUrlOrNull(context: Context): String? {
        return getBaseUrl(context).takeIf { it.isNotBlank() }
    }

    fun resolveEffectiveBaseUrl(
        storedPref: String?,
        defaultBackendUrl: String,
        isDebug: Boolean,
        allowOverrideFlag: Boolean
    ): String {
        if (!isBackendOverrideAllowed(isDebug, allowOverrideFlag)) {
            return validateReleaseHttpsUrl(defaultBackendUrl) ?: ""
        }

        val rawUrl = if (!storedPref.isNullOrBlank() && storedPref != "http://10.0.2.2:8000/") {
            storedPref
        } else {
            defaultBackendUrl
        }
        return normalizeDebugUrl(rawUrl)
    }

    /**
     * Validates a production release backend URL:
     * - Non-blank valid URI with `https` scheme.
     * - Non-empty public host (rejects localhost, loopback, emulator 10.0.2.2, and RFC1918/link-local IPs).
     * - Rejects embedded userinfo credentials.
     * - Ensures trailing `/` required by Retrofit.
     */
    fun validateReleaseHttpsUrl(rawUrl: String?): String? {
        val trimmed = rawUrl?.trim().orEmpty()
        if (trimmed.isEmpty()) return null
        val uri = try {
            URI(trimmed)
        } catch (_: Exception) {
            return null
        }
        if (!uri.scheme.equals("https", ignoreCase = true)) return null
        if (!uri.rawUserInfo.isNullOrEmpty()) return null
        val host = (uri.host ?: "").lowercase().trim('[', ']')
        if (host.isEmpty()) return null
        if (host == "localhost" || host == "127.0.0.1" || host == "::1" || host == "10.0.2.2") return null
        if (host.startsWith("192.168.") || host.startsWith("10.") || host.startsWith("169.254.")) return null
        val parts = host.split(".")
        if (parts.size == 4) {
            val first = parts[0].toIntOrNull()
            val second = parts[1].toIntOrNull()
            if (first == 172 && second != null && second in 16..31) return null
        }
        return if (trimmed.endsWith("/")) trimmed else "$trimmed/"
    }

    fun setBaseUrl(context: Context, newUrl: String) {
        if (!isBackendOverrideAllowed()) return
        val normalized = normalizeDebugUrl(newUrl)
        val prefs = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        prefs.edit().putString(KEY_BASE_URL, normalized).apply()
    }

    fun resetToDefault(context: Context) {
        if (!isBackendOverrideAllowed()) return
        val prefs = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        prefs.edit().remove(KEY_BASE_URL).apply()
    }

    private fun normalizeDebugUrl(url: String): String {
        val trimmed = url.trim()
        if (trimmed.isEmpty()) return ""
        val withScheme = if (!trimmed.startsWith("http://", ignoreCase = true) &&
            !trimmed.startsWith("https://", ignoreCase = true)
        ) {
            "http://$trimmed"
        } else {
            trimmed
        }
        return if (withScheme.endsWith("/")) withScheme else "$withScheme/"
    }
}
