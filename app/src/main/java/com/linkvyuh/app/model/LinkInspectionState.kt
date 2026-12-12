package com.linkvyuh.app.model

import android.net.Uri

/**
 * Represents the current inspection state of a link in LINKVYUH.
 */
sealed interface LinkInspectionState {

    /**
     * The app was opened directly (e.g. from the app drawer or home screen)
     * without any link to intercept.
     */
    data object Standby : LinkInspectionState

    /**
     * A link was received, but it is empty, missing, or malformed.
     */
    data class Invalid(
        val rawInput: String?,
        val reason: String
    ) : LinkInspectionState

    /**
     * A URI was received with a scheme other than HTTP or HTTPS (e.g. file://, ftp://).
     */
    data class UnsupportedScheme(
        val scheme: String?,
        val rawInput: String
    ) : LinkInspectionState

    /**
     * A valid HTTP or HTTPS link was intercepted and is displayed for user review.
     */
    data class Intercepted(
        val rawUrl: String,
        val uri: Uri,
        val scheme: String,
        val host: String,
        val path: String
    ) : LinkInspectionState
}
