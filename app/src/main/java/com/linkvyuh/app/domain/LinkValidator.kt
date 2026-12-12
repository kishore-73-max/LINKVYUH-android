package com.linkvyuh.app.domain

import android.content.Intent
import android.net.Uri
import com.linkvyuh.app.model.LinkInspectionState

/**
 * Outcome of pure-JVM URL bounds and structural pre-validation.
 * Aligns Unicode code-point counting with backend M021-B Python `len()`.
 */
sealed interface UrlPreValidationResult {
    data class Valid(
        val cleanedUrl: String,
        val scheme: String,
        val host: String
    ) : UrlPreValidationResult

    data class UnsupportedScheme(
        val scheme: String,
        val rawInputPreview: String?
    ) : UrlPreValidationResult

    data class Invalid(
        val rawInputPreview: String?,
        val reason: String
    ) : UrlPreValidationResult
}

/**
 * Validates and extracts links safely from incoming Android Intents.
 * Ensures only well-formed HTTP/HTTPS URIs within M021-B bounds (<= 2048 code points) are passed through.
 * Preserves the full valid URL (including query strings and fragments) for local scan analysis and browser navigation.
 */
object LinkValidator {

    /**
     * Authoritative max URL length in Unicode code points, matching backend M021-B (`MAX_URL_LENGTH = 2048`).
     */
    const val MAX_URL_LENGTH = 2048

    /**
     * Raw input ceiling (before `.trim()`) matching backend M021-B (`MAX_RAW_URL_INPUT_LENGTH = 4096`).
     */
    const val MAX_RAW_URL_INPUT_LENGTH = 4096

    /**
     * Safe UTF-16 code-unit bailout (at most 2 UTF-16 chars per Unicode code point).
     */
    private const val MAX_RAW_UTF16_LENGTH = MAX_RAW_URL_INPUT_LENGTH * 2

    /**
     * Maximum length rendered in error previews; oversized inputs are omitted completely.
     */
    private const val MAX_ERROR_PREVIEW_CODE_POINTS = 160

    /**
     * Pure-JVM length and pre-parse validator using Unicode code-point counts (`codePointCount`)
     * so astral characters (e.g., emojis = 2 UTF-16 Chars, 1 code point) match Python 3 `len()` semantics.
     */
    fun validateRawUrlInput(rawUrl: String): UrlPreValidationResult {
        if (rawUrl.length > MAX_RAW_UTF16_LENGTH) {
            return UrlPreValidationResult.Invalid(
                rawInputPreview = null,
                reason = "URL exceeds maximum allowed length of $MAX_URL_LENGTH characters."
            )
        }
        val rawCodePoints = rawUrl.codePointCount(0, rawUrl.length)
        if (rawCodePoints > MAX_RAW_URL_INPUT_LENGTH) {
            return UrlPreValidationResult.Invalid(
                rawInputPreview = null,
                reason = "URL exceeds maximum allowed length of $MAX_URL_LENGTH characters."
            )
        }

        val trimmed = rawUrl.trim()
        if (trimmed.isEmpty()) {
            return UrlPreValidationResult.Invalid(
                rawInputPreview = null,
                reason = "The provided URL string is blank."
            )
        }

        val cleanedCodePoints = trimmed.codePointCount(0, trimmed.length)
        if (cleanedCodePoints > MAX_URL_LENGTH) {
            return UrlPreValidationResult.Invalid(
                rawInputPreview = null,
                reason = "URL exceeds maximum allowed length of $MAX_URL_LENGTH characters."
            )
        }

        val schemeSepIdx = trimmed.indexOf(':')
        if (schemeSepIdx <= 0) {
            return UrlPreValidationResult.Invalid(
                rawInputPreview = sanitizeRawInputPreview(trimmed),
                reason = "The URL is missing a protocol scheme (such as https://)."
            )
        }
        val rawScheme = trimmed.substring(0, schemeSepIdx).lowercase()
        val validSchemeSyntax = rawScheme.first().isLetter() &&
            rawScheme.all { it.isLetterOrDigit() || it == '+' || it == '-' || it == '.' }
        if (!validSchemeSyntax) {
            return UrlPreValidationResult.Invalid(
                rawInputPreview = sanitizeRawInputPreview(trimmed),
                reason = "The URL is missing a protocol scheme (such as https://)."
            )
        }

        if (rawScheme != "http" && rawScheme != "https") {
            return UrlPreValidationResult.UnsupportedScheme(
                scheme = rawScheme,
                rawInputPreview = sanitizeRawInputPreview(trimmed)
            )
        }

        if (!trimmed.startsWith("$rawScheme://", ignoreCase = true)) {
            return UrlPreValidationResult.Invalid(
                rawInputPreview = sanitizeRawInputPreview(trimmed),
                reason = "The URL does not specify a valid host or domain name."
            )
        }

        val afterSlashes = trimmed.substring(rawScheme.length + 3)
        val authority = afterSlashes.substringBefore('/').substringBefore('?').substringBefore('#')
        val hostPart = authority.substringAfterLast('@').let { hp ->
            if (hp.startsWith("[")) {
                val endBracket = hp.indexOf(']')
                if (endBracket > 1) hp.substring(0, endBracket + 1) else ""
            } else {
                hp.substringBefore(':')
            }
        }

        if (hostPart.isBlank()) {
            return UrlPreValidationResult.Invalid(
                rawInputPreview = sanitizeRawInputPreview(trimmed),
                reason = "The URL does not specify a valid host or domain name."
            )
        }

        return UrlPreValidationResult.Valid(
            cleanedUrl = trimmed,
            scheme = rawScheme,
            host = hostPart
        )
    }

    /**
     * Returns null for oversized inputs so huge or sensitive raw URLs are never rendered in error cards.
     */
    fun sanitizeRawInputPreview(rawInput: String?): String? {
        if (rawInput.isNullOrBlank()) return null
        if (rawInput.length > MAX_RAW_UTF16_LENGTH) return null
        val cpCount = rawInput.codePointCount(0, rawInput.length)
        if (cpCount > MAX_URL_LENGTH) return null
        if (cpCount <= MAX_ERROR_PREVIEW_CODE_POINTS) return rawInput
        val endOffset = rawInput.offsetByCodePoints(0, MAX_ERROR_PREVIEW_CODE_POINTS)
        return rawInput.substring(0, endOffset) + "..."
    }

    /**
     * Parses an incoming Android [Intent] and extracts the target link.
     */
    fun parseIntent(intent: Intent?): LinkInspectionState {
        if (intent == null) {
            return LinkInspectionState.Standby
        }

        // When opened normally from the launcher without a target URI
        if (intent.action == Intent.ACTION_MAIN && intent.data == null) {
            return LinkInspectionState.Standby
        }

        val data: Uri? = intent.data
        if (data == null) {
            val extraText = intent.getStringExtra(Intent.EXTRA_TEXT)
            if (!extraText.isNullOrBlank()) {
                return parseRawUrl(extraText)
            }

            return if (intent.action == Intent.ACTION_VIEW) {
                LinkInspectionState.Invalid(
                    rawInput = null,
                    reason = "No target URL was provided in the incoming request."
                )
            } else {
                LinkInspectionState.Standby
            }
        }

        return validateUri(data)
    }

    /**
     * Parses and validates a raw URL string, rejecting >2048 code points or >4096 raw chars before Uri.parse().
     */
    fun parseRawUrl(rawUrl: String): LinkInspectionState {
        return when (val preCheck = validateRawUrlInput(rawUrl)) {
            is UrlPreValidationResult.Invalid -> LinkInspectionState.Invalid(
                rawInput = preCheck.rawInputPreview,
                reason = preCheck.reason
            )
            is UrlPreValidationResult.UnsupportedScheme -> LinkInspectionState.UnsupportedScheme(
                scheme = preCheck.scheme,
                rawInput = preCheck.rawInputPreview ?: ""
            )
            is UrlPreValidationResult.Valid -> {
                try {
                    val uri = Uri.parse(preCheck.cleanedUrl)
                    validateUri(uri)
                } catch (_: Exception) {
                    LinkInspectionState.Invalid(
                        rawInput = sanitizeRawInputPreview(preCheck.cleanedUrl),
                        reason = "Failed to parse URL due to invalid syntax."
                    )
                }
            }
        }
    }

    private fun validateUri(uri: Uri): LinkInspectionState {
        val raw = uri.toString()
        when (val preCheck = validateRawUrlInput(raw)) {
            is UrlPreValidationResult.Invalid -> {
                return LinkInspectionState.Invalid(
                    rawInput = preCheck.rawInputPreview,
                    reason = preCheck.reason
                )
            }
            is UrlPreValidationResult.UnsupportedScheme -> {
                return LinkInspectionState.UnsupportedScheme(
                    scheme = preCheck.scheme,
                    rawInput = preCheck.rawInputPreview ?: ""
                )
            }
            is UrlPreValidationResult.Valid -> {
                val scheme = uri.scheme?.lowercase() ?: preCheck.scheme
                val host = uri.host
                if (host.isNullOrBlank()) {
                    return LinkInspectionState.Invalid(
                        rawInput = sanitizeRawInputPreview(preCheck.cleanedUrl),
                        reason = "The URL does not specify a valid host or domain name."
                    )
                }

                val path = buildString {
                    append(uri.path.orEmpty())
                    if (!uri.query.isNullOrEmpty()) {
                        append("?").append(uri.query)
                    }
                    if (!uri.fragment.isNullOrEmpty()) {
                        append("#").append(uri.fragment)
                    }
                }

                return LinkInspectionState.Intercepted(
                    rawUrl = preCheck.cleanedUrl,
                    uri = uri,
                    scheme = scheme,
                    host = host,
                    path = path
                )
            }
        }
    }
}
