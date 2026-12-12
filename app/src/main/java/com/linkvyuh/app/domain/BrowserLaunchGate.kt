package com.linkvyuh.app.domain

import com.linkvyuh.app.model.ScanUiState
import com.linkvyuh.app.network.models.RiskClassification

/**
 * Result of enforcing the mandatory MainActivity browser-launch security policy.
 */
data class BrowserGateResult(
    val allowed: Boolean,
    val reason: String,
    val requiresExplicitConfirmation: Boolean = false
)

/**
 * Binds an interactive override confirmation dialog to the exact target URL, risk classification,
 * and active scan-session identifier for which the dialog was opened.
 */
data class PendingOverrideConfirmation(
    val targetUrl: String,
    val classification: RiskClassification,
    val scanSessionId: Long = 0L
) {
    fun isValidFor(
        activeUrl: String?,
        activeUiState: ScanUiState,
        activeScanSessionId: Long
    ): Boolean {
        if (targetUrl.isBlank() || activeUrl.isNullOrBlank() || targetUrl != activeUrl) {
            return false
        }
        if (scanSessionId != activeScanSessionId) {
            return false
        }
        if (activeUiState !is ScanUiState.Success) {
            return false
        }
        val response = activeUiState.response
        if (response.hasExplicitKnownMaliciousIntel()) {
            return false
        }
        val activeClassification = response.effectiveDecision.classification
        if (activeClassification == RiskClassification.CONFIRMED_MALICIOUS) {
            return false
        }
        return activeClassification == classification
    }
}

/**
 * Pure JVM guard that assigns monotonic request IDs and rejects stale async scan results
 * when a new link arrives or a retry supersedes an earlier request.
 */
class ScanSessionGuard {

    private var currentRequestId: Long = 0L
    private var currentTargetUrl: String? = null

    @Synchronized
    fun startRequest(url: String): Long {
        currentRequestId += 1L
        currentTargetUrl = url
        return currentRequestId
    }

    @Synchronized
    fun invalidate(newTargetUrl: String? = null): Long {
        currentRequestId += 1L
        currentTargetUrl = newTargetUrl
        return currentRequestId
    }

    @Synchronized
    fun shouldApplyResult(requestId: Long, targetUrl: String): Boolean {
        return requestId == currentRequestId && targetUrl == currentTargetUrl
    }

    @Synchronized
    fun activeTargetUrl(): String? = currentTargetUrl

    @Synchronized
    fun currentSessionId(): Long = currentRequestId
}

/**
 * Mandatory fail-closed browser-launch gate enforced by MainActivity before opening any browser.
 */
object BrowserLaunchGate {

    fun authorize(
        scanUiState: ScanUiState,
        expectedUrl: String?,
        requestedUrl: String?,
        confirmationGranted: Boolean
    ): BrowserGateResult {
        if (expectedUrl.isNullOrBlank() || requestedUrl.isNullOrBlank() || expectedUrl != requestedUrl) {
            return BrowserGateResult(
                allowed = false,
                reason = "Blocked: target URL does not match the currently inspected link."
            )
        }

        return when (scanUiState) {
            is ScanUiState.Idle -> BrowserGateResult(
                allowed = false,
                reason = "Blocked: scan has not completed."
            )
            is ScanUiState.Loading -> BrowserGateResult(
                allowed = false,
                reason = "Blocked: scan is still in progress."
            )
            is ScanUiState.Error -> BrowserGateResult(
                allowed = false,
                reason = "Blocked: scan failed and no trustworthy decision is available."
            )
            is ScanUiState.Success -> {
                val response = scanUiState.response
                // Mandatory defense-in-depth escalation: explicit known_malicious threat intel
                // can never be bypassed even if another field claims clean or confirmationGranted=true.
                if (response.hasExplicitKnownMaliciousIntel()) {
                    return BrowserGateResult(
                        allowed = false,
                        reason = "Blocked: explicit malicious threat intelligence overrides any override attempt."
                    )
                }

                val classification = response.effectiveDecision.classification
                when (classification) {
                    RiskClassification.CONFIRMED_MALICIOUS -> BrowserGateResult(
                        allowed = false,
                        reason = "Blocked: confirmed malicious links cannot be opened in a browser."
                    )
                    RiskClassification.NO_KNOWN_THREAT_DETECTED -> BrowserGateResult(
                        allowed = true,
                        reason = "Allowed: user initiated open after no-known-threat scan completion."
                    )
                    RiskClassification.SUSPICIOUS,
                    RiskClassification.UNKNOWN,
                    RiskClassification.PROVIDER_UNAVAILABLE,
                    RiskClassification.INCOMPLETE_SCAN -> {
                        if (confirmationGranted) {
                            BrowserGateResult(
                                allowed = true,
                                reason = "Allowed: explicit user override confirmed for $classification."
                            )
                        } else {
                            BrowserGateResult(
                                allowed = false,
                                reason = "Blocked: explicit risk confirmation required for $classification.",
                                requiresExplicitConfirmation = true
                            )
                        }
                    }
                }
            }
        }
    }
}
