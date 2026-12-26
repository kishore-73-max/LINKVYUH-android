package com.linkvyuh.app.network.models

import com.google.gson.annotations.SerializedName
import java.time.Instant
import java.time.OffsetDateTime
import java.time.format.DateTimeParseException

/**
 * Authoritative six risk classifications returned by M018/M019 backend `risk_decision`.
 */
enum class RiskClassification {
    CONFIRMED_MALICIOUS,
    SUSPICIOUS,
    NO_KNOWN_THREAT_DETECTED,
    UNKNOWN,
    PROVIDER_UNAVAILABLE,
    INCOMPLETE_SCAN
}

/**
 * Resolution metadata produced by [resolveEffectiveDecision].
 */
data class EffectiveDecisionResult(
    val classification: RiskClassification,
    val hasAuthoritativeRiskDecision: Boolean,
    val usedLegacyFallback: Boolean,
    val malformedRiskDecision: Boolean,
    val hasDeepInspection: Boolean,
    val fallbackNote: String? = null
)

/**
 * Individual heuristic signal from M004 URL analyzer.
 * Gson-populated backing fields are nullable to prevent runtime NullPointerExceptions.
 */
data class DetectedSignal(
    @SerializedName("rule")
    private val rawRule: String? = null,

    @SerializedName("severity")
    private val rawSeverity: String? = null,

    @SerializedName("score")
    private val rawScore: Int? = null,

    @SerializedName("description")
    private val rawDescription: String? = null
) {
    val rule: String
        get() = rawRule.orEmpty()

    val severity: String
        get() = rawSeverity.orEmpty()

    val score: Int
        get() = rawScore ?: 0

    val description: String
        get() = rawDescription.orEmpty()
}

/**
 * Legacy M006-M009 threat reputation summary.
 * Gson-populated backing fields are nullable so explicit JSON nulls never crash Kotlin accessors.
 */
data class ReputationInfo(
    @SerializedName("provider_status")
    private val rawProviderStatus: String? = null,

    @SerializedName("reputation")
    private val rawReputation: String? = null,

    @SerializedName("source")
    private val rawSource: String? = null,

    @SerializedName("cached")
    private val rawCached: Boolean? = null,

    @SerializedName("checked_at")
    val checkedAt: String? = null,

    @SerializedName("details")
    val details: String? = null
) {
    val providerStatus: String
        get() = rawProviderStatus.orEmpty()

    val reputation: String
        get() = rawReputation.orEmpty()

    val source: String
        get() = rawSource.orEmpty()

    val cached: Boolean
        get() = rawCached ?: false

    val isKnownMalicious: Boolean
        get() = reputation.trim().equals("known_malicious", ignoreCase = true)

    val isNoKnownThreat: Boolean
        get() = reputation.trim().equals("no_known_threat", ignoreCase = true)

    val isUnknown: Boolean
        get() = reputation.trim().equals("unknown", ignoreCase = true)

    val isProviderError: Boolean
        get() = reputation.trim().equals("provider_error", ignoreCase = true) ||
                reputation.trim().equals("unavailable", ignoreCase = true) ||
                providerStatus.trim().equals("error", ignoreCase = true)

    val isNotConfigured: Boolean
        get() = providerStatus.trim().equals("not_configured", ignoreCase = true) ||
                source.trim().equals("none", ignoreCase = true)

    val isQueried: Boolean
        get() = !isNotConfigured && (
                providerStatus.trim().equals("queried", ignoreCase = true) ||
                        providerStatus.trim().equals("cached", ignoreCase = true)
                )

    val isCachedResponse: Boolean
        get() = cached || providerStatus.trim().equals("cached", ignoreCase = true)

    val safeDetails: String
        get() = details.orEmpty()

    /**
     * Verifies cache freshness against [maxAgeMillis] (default 1h matching backend clean cache TTL).
     * Missing, blank, or unparseable [checkedAt] timestamps fail closed as expired/unverified.
     */
    fun isFreshWithinCleanTtl(
        nowMillis: Long = System.currentTimeMillis(),
        maxAgeMillis: Long = CLEAN_CACHE_TTL_MS
    ): Boolean {
        val checkedAtMillis = parseIsoTimestampMillis(checkedAt) ?: return false
        val ageMillis = nowMillis - checkedAtMillis
        if (ageMillis < -MAX_CACHE_CLOCK_SKEW_MS) {
            return false
        }
        return ageMillis <= maxAgeMillis
    }

    companion object {
        const val CLEAN_CACHE_TTL_MS: Long = 3_600_000L
        private const val MAX_CACHE_CLOCK_SKEW_MS: Long = 300_000L

        internal fun parseIsoTimestampMillis(raw: String?): Long? {
            val cleaned = raw?.trim().orEmpty()
            if (cleaned.isEmpty()) return null
            return try {
                OffsetDateTime.parse(cleaned).toInstant().toEpochMilli()
            } catch (_: DateTimeParseException) {
                try {
                    Instant.parse(cleaned).toEpochMilli()
                } catch (_: DateTimeParseException) {
                    null
                }
            }
        }
    }
}

/**
 * Contributing decision factor returned by M018 `risk_decision.factors`.
 */
data class DecisionFactor(
    @SerializedName("rule_id")
    val ruleId: String? = null,

    @SerializedName("group")
    val group: String? = null,

    @SerializedName("points")
    val points: Int? = null,

    @SerializedName("summary")
    val summary: String? = null
)

/**
 * Per-layer collection coverage returned by M018 `risk_decision.coverage`.
 */
data class CoverageReport(
    @SerializedName("url_structure")
    val urlStructure: String? = null,

    @SerializedName("reputation")
    val reputation: String? = null,

    @SerializedName("fetch_and_redirects")
    val fetchAndRedirects: String? = null,

    @SerializedName("content_analysis")
    val contentAnalysis: String? = null,

    @SerializedName("static_scan")
    val staticScan: String? = null
)

/**
 * Optional M018 hybrid risk engine decision returned when `LINKVYUH_RISK_ENGINE_ENABLED=true`
 * or M019 deep inspection is active.
 */
data class RiskDecision(
    @SerializedName("decision")
    val decision: String? = null,

    @SerializedName("risk_score")
    val riskScore: Int? = null,

    @SerializedName("risk_band")
    val riskBand: String? = null,

    @SerializedName("confidence")
    val confidence: String? = null,

    @SerializedName("scan_mode")
    val scanMode: String? = null,

    @SerializedName("coverage")
    val coverage: CoverageReport? = null,

    @SerializedName("gaps")
    val gaps: List<String>? = null,

    @SerializedName("factors")
    val factors: List<DecisionFactor>? = null,

    @SerializedName("decision_path")
    val decisionPath: String? = null,

    @SerializedName("headline")
    val headline: String? = null,

    @SerializedName("reasons")
    val reasons: List<String>? = null,

    @SerializedName("config_id")
    val configId: String? = null,

    @SerializedName("engine_version")
    val engineVersion: String? = null
) {
    val safeGaps: List<String>
        get() = (gaps as List<*>?).orEmpty().filterIsInstance<String>()

    val safeFactors: List<DecisionFactor>
        get() = (factors as List<*>?).orEmpty().filterIsInstance<DecisionFactor>()

    val safeReasons: List<String>
        get() = (reasons as List<*>?).orEmpty().filterIsInstance<String>()
}

/**
 * Optional redacted M019 deep inspection summary returned when
 * `LINKVYUH_DEEP_INSPECTION_ENABLED=true`.
 */
data class DeepInspectionSummary(
    @SerializedName("status")
    val status: String? = null,

    @SerializedName("evidence_complete")
    val evidenceComplete: Boolean? = null,

    @SerializedName("analysis_complete")
    val analysisComplete: Boolean? = null,

    @SerializedName("analysis_limit_reached")
    val analysisLimitReached: Boolean? = null,

    @SerializedName("static_scan_complete")
    val staticScanComplete: Boolean? = null,

    @SerializedName("score_reliable")
    val scoreReliable: Boolean? = null,

    @SerializedName("url_fingerprint")
    val urlFingerprint: String? = null,

    @SerializedName("http_status")
    val httpStatus: Int? = null,

    @SerializedName("http_error")
    val httpError: Boolean? = null,

    @SerializedName("truncated")
    val truncated: Boolean? = null,

    @SerializedName("redirect_count")
    val redirectCount: Int? = null,

    @SerializedName("chain_status")
    val chainStatus: String? = null,

    @SerializedName("content_risk_score")
    val contentRiskScore: Int? = null,

    @SerializedName("analysis_status")
    val analysisStatus: String? = null,

    @SerializedName("errors")
    val errors: List<String>? = null,

    @SerializedName("timings_ms")
    val timingsMs: Map<String, Double>? = null
) {
    val safeErrors: List<String>
        get() = (errors as List<*>?).orEmpty().filterIsInstance<String>()

    val safeTimingsMs: Map<String, Double>
        get() {
            val raw = (timingsMs as Map<*, *>?) ?: return emptyMap()
            return buildMap {
                for ((k, v) in raw) {
                    if (k is String && v is Number) {
                        put(k, v.toDouble())
                    }
                }
            }
        }
}

/**
 * Completeness breakdown for M017 multi-provider `threat_intel`.
 */
data class ThreatIntelCompleteness(
    @SerializedName("enabled")
    val enabled: Int? = null,

    @SerializedName("answered")
    val answered: Int? = null,

    @SerializedName("complete")
    val complete: Boolean? = null
)

/**
 * Single provider verdict item inside M017 `threat_intel.providers`.
 */
data class ThreatIntelProviderItem(
    @SerializedName("provider_id")
    val providerId: String? = null,

    @SerializedName("status")
    val status: String? = null,

    @SerializedName("verdict")
    val verdict: String? = null,

    @SerializedName("reason_code")
    val reasonCode: String? = null,

    @SerializedName("cached")
    val cached: Boolean? = null,

    @SerializedName("checked_at")
    val checkedAt: String? = null,

    @SerializedName("report_age_seconds")
    val reportAgeSeconds: Int? = null,

    @SerializedName("provider_stats")
    val providerStats: Map<String, Int>? = null
)

/**
 * Optional M017 multi-provider aggregator summary (`threat_intel`).
 */
data class ThreatIntelSummary(
    @SerializedName("summary_verdict")
    val summaryVerdict: String? = null,

    @SerializedName("completeness")
    val completeness: ThreatIntelCompleteness? = null,

    @SerializedName("providers")
    val providers: List<ThreatIntelProviderItem>? = null
) {
    val safeProviders: List<ThreatIntelProviderItem>
        get() = (providers as List<*>?).orEmpty().filterIsInstance<ThreatIntelProviderItem>()
}

/**
 * Complete backward-compatible response payload returned from `POST /api/v1/scan`.
 * All Gson-populated properties use nullable backing fields and safe accessors so explicit
 * JSON nulls or missing fields never throw runtime NullPointerExceptions.
 */
data class ScanResponse(
    @SerializedName("scan_id")
    private val rawScanId: String? = null,

    @SerializedName("original_url")
    private val rawOriginalUrl: String? = null,

    @SerializedName("verdict")
    private val rawVerdict: String? = null,

    @SerializedName("risk_score")
    private val rawRiskScore: Int? = null,

    @SerializedName("detected_signals")
    private val rawDetectedSignals: List<DetectedSignal?>? = null,

    @SerializedName("explanation")
    private val rawExplanation: String? = null,

    @SerializedName("scanned_at")
    private val rawScannedAt: String? = null,

    @SerializedName("reputation")
    val reputation: ReputationInfo? = null,

    // Milestone 002 compatibility fields
    @SerializedName("url")
    private val rawLegacyUrl: String? = null,

    @SerializedName("status")
    private val rawStatus: String? = null,

    @SerializedName("risk_level")
    private val rawRiskLevel: String? = null,

    @SerializedName("message")
    private val rawMessage: String? = null,

    // M017–M019 optional additive payloads
    @SerializedName("threat_intel")
    val threatIntel: ThreatIntelSummary? = null,

    @SerializedName("risk_decision")
    val riskDecision: RiskDecision? = null,

    @SerializedName("deep_inspection")
    val deepInspection: DeepInspectionSummary? = null
) {
    val scanId: String
        get() = rawScanId.orEmpty()

    val originalUrl: String
        get() = rawOriginalUrl.orEmpty()

    val verdict: String
        get() = rawVerdict.orEmpty()

    val riskScore: Int
        get() = rawRiskScore ?: 0

    val detectedSignals: List<DetectedSignal>
        get() = (rawDetectedSignals as List<*>?).orEmpty().filterIsInstance<DetectedSignal>()

    val explanation: String
        get() = rawExplanation.orEmpty()

    val scannedAt: String
        get() = rawScannedAt.orEmpty()

    val url: String
        get() = rawLegacyUrl.orEmpty()

    val status: String
        get() = rawStatus.orEmpty()

    val riskLevel: String
        get() = rawRiskLevel.orEmpty()

    val message: String
        get() = rawMessage.orEmpty()

    val safeSignals: List<DetectedSignal>
        get() = detectedSignals

    val displayUrl: String
        get() = originalUrl.ifBlank { url }

    val hasRequiredIdentity: Boolean
        get() = scanId.isNotBlank() && displayUrl.isNotBlank()

    val normalizedVerdict: String
        get() = when (verdict.lowercase().trim()) {
            "suspicious" -> "suspicious"
            "no_known_threat" -> "no_known_threat"
            "unknown" -> "unknown"
            else -> when (riskLevel.lowercase().trim()) {
                "suspicious" -> "suspicious"
                "no_known_threat" -> "no_known_threat"
                else -> "unknown"
            }
        }

    val isSuspicious: Boolean
        get() = normalizedVerdict == "suspicious"

    val isNoKnownThreat: Boolean
        get() = normalizedVerdict == "no_known_threat"

    val isUnknown: Boolean
        get() = normalizedVerdict == "unknown"

    val isKnownMalicious: Boolean
        get() = effectiveDecision.classification == RiskClassification.CONFIRMED_MALICIOUS ||
                hasExplicitKnownMaliciousIntel()

    /**
     * Legacy compatibility property; reflects whether reputation confirmed maliciousness
     * specifically from PhishTank or an explicit PhishTank feed record.
     */
    val isPhishingConfirmed: Boolean
        get() = (reputation?.isKnownMalicious == true &&
                (reputation.source.equals("phishtank", ignoreCase = true) ||
                        displayExplanation.contains("phishtank", ignoreCase = true)))

    val displayExplanation: String
        get() = explanation.ifBlank { message }

    val effectiveDecision: EffectiveDecisionResult
        get() = resolveEffectiveDecision(this)

    val effectiveRiskScore: Int
        get() = if (hasExplicitKnownMaliciousIntel()) {
            maxOf((riskDecision?.riskScore ?: riskScore).coerceIn(0, 100), 100)
        } else {
            (riskDecision?.riskScore ?: riskScore).coerceIn(0, 100)
        }

    /**
     * Returns true when any explicit reputation or multi-provider threat-intelligence field
     * confirms `known_malicious`.
     */
    fun hasExplicitKnownMaliciousIntel(): Boolean {
        if (reputation?.isKnownMalicious == true) {
            return true
        }
        val ti = threatIntel ?: return false
        if (ti.summaryVerdict?.trim().equals("known_malicious", ignoreCase = true)) {
            return true
        }
        return ti.safeProviders.any { item ->
            item.verdict?.trim().equals("known_malicious", ignoreCase = true)
        }
    }

    /**
     * Returns true ONLY when external threat-intelligence evidence explicitly verified
     * no known threat:
     * A. Multi-provider `threat_intel` reports `no_known_threat_by_all_enabled` with
     *    `completeness.complete == true` and all listed providers clean; OR
     * B. When `threat_intel` is absent, legacy `reputation` represents a genuine clean
     *    provider lookup (`isQueried && isNoKnownThreat`), not unconfigured/unknown/error,
     *    and respects the 1h clean-cache TTL whenever served from cache.
     */
    fun hasVerifiedCleanReputation(nowMillis: Long = System.currentTimeMillis()): Boolean {
        val ti = threatIntel
        if (ti != null) {
            val summaryClean = ti.summaryVerdict?.trim()
                .equals("no_known_threat_by_all_enabled", ignoreCase = true)
            val comp = ti.completeness
            val enabledCount = comp?.enabled ?: 0
            val answeredCount = comp?.answered ?: 0
            val complete = comp?.complete == true &&
                enabledCount > 0 &&
                answeredCount >= enabledCount
            val providers = ti.safeProviders
            val hasSufficientProviders = providers.isNotEmpty() && providers.size >= enabledCount
            val allProvidersClean = hasSufficientProviders && providers.all { item ->
                val hasProviderId = !item.providerId.isNullOrBlank()
                val verdictClean = item.verdict?.trim().equals("no_known_threat", ignoreCase = true)
                val statusNorm = item.status?.trim()?.lowercase().orEmpty()
                val statusOk = statusNorm == "queried" || statusNorm == "cached"
                val isItemCached = item.cached == true || statusNorm == "cached"
                val notStaleReason = !item.reasonCode?.trim()
                    .equals("stale_or_undated_report", ignoreCase = true)
                val freshIfCached = !isItemCached ||
                    (ReputationInfo.parseIsoTimestampMillis(item.checkedAt)?.let { ts ->
                        val age = nowMillis - ts
                        age >= -300_000L && age <= ReputationInfo.CLEAN_CACHE_TTL_MS
                    } ?: false)
                hasProviderId && verdictClean && statusOk && notStaleReason && freshIfCached
            }
            if (!(summaryClean && complete && allProvidersClean)) {
                return false
            }
            val rep = reputation
            if (rep != null) {
                if (rep.isNotConfigured || rep.isProviderError || rep.isUnknown) {
                    return false
                }
                if (!rep.isQueried || !rep.isNoKnownThreat || rep.source.trim().isBlank()) {
                    return false
                }
                if (rep.safeDetails.contains("stale_or_undated_report", ignoreCase = true)) {
                    return false
                }
                if (rep.isCachedResponse && !rep.isFreshWithinCleanTtl(nowMillis)) {
                    return false
                }
            }
            return true
        }

        val rep = reputation ?: return false
        if (rep.isNotConfigured || rep.isProviderError || rep.isUnknown) {
            return false
        }
        if (!rep.isQueried || !rep.isNoKnownThreat) {
            return false
        }
        if (rep.source.trim().isBlank()) {
            return false
        }
        if (rep.safeDetails.contains("stale_or_undated_report", ignoreCase = true)) {
            return false
        }
        if (rep.isCachedResponse && !rep.isFreshWithinCleanTtl(nowMillis)) {
            return false
        }
        return true
    }

    /**
     * Resolves genuine confirmed-threat source labels without hardcoding PhishTank.
     */
    fun resolveConfirmedThreatSources(): List<String> {
        val sources = mutableListOf<String>()
        threatIntel?.safeProviders.orEmpty()
            .filter { it.verdict?.trim().equals("known_malicious", ignoreCase = true) }
            .mapNotNull { it.providerId?.takeIf { id -> id.isNotBlank() } }
            .forEach { if (!sources.contains(it)) sources.add(it) }

        val repSource = reputation?.source?.trim().orEmpty()
        if (reputation?.isKnownMalicious == true &&
            repSource.isNotBlank() &&
            !repSource.equals("none", ignoreCase = true) &&
            !sources.contains(repSource)
        ) {
            sources.add(repSource)
        }
        return sources
    }
}

/**
 * Pure, fail-closed M020 decision resolver mapping backend `ScanResponse` into one of the
 * six authoritative [RiskClassification] outcomes without trusting malformed or incomplete states.
 */
fun resolveEffectiveDecision(
    response: ScanResponse?,
    nowMillisProvider: () -> Long = { System.currentTimeMillis() }
): EffectiveDecisionResult {
    if (response == null) {
        return EffectiveDecisionResult(
            classification = RiskClassification.UNKNOWN,
            hasAuthoritativeRiskDecision = false,
            usedLegacyFallback = false,
            malformedRiskDecision = false,
            hasDeepInspection = false,
            fallbackNote = "Empty scan response."
        )
    }

    val hasDeep = response.deepInspection != null
    val rd = response.riskDecision
    val explicitMalicious = response.hasExplicitKnownMaliciousIntel()

    // Mandatory security escalation: explicit known_malicious reputation or threat-intel verdict
    // must NEVER be downgraded by any clean or lower-severity risk_decision or legacy verdict.
    if (explicitMalicious) {
        val parsed = rd?.let { parseRiskClassification(it.decision) }
        val contradictedClean = parsed != null && parsed != RiskClassification.CONFIRMED_MALICIOUS
        return EffectiveDecisionResult(
            classification = RiskClassification.CONFIRMED_MALICIOUS,
            hasAuthoritativeRiskDecision = parsed == RiskClassification.CONFIRMED_MALICIOUS,
            usedLegacyFallback = rd == null,
            malformedRiskDecision = rd != null && parsed == null,
            hasDeepInspection = hasDeep,
            fallbackNote = if (contradictedClean) {
                "Explicit malicious reputation escalated decision to CONFIRMED_MALICIOUS."
            } else if (rd == null) {
                "Basic reputation feed reported known malicious."
            } else {
                null
            }
        )
    }

    // 1 & 2. When `risk_decision` object is present, it is authoritative.
    // A null, blank, or unrecognized `risk_decision.decision` MUST fail closed to UNKNOWN
    // (never falling back to a legacy clean verdict).
    if (rd != null) {
        val parsed = parseRiskClassification(rd.decision)
        return if (parsed != null) {
            EffectiveDecisionResult(
                classification = parsed,
                hasAuthoritativeRiskDecision = true,
                usedLegacyFallback = false,
                malformedRiskDecision = false,
                hasDeepInspection = hasDeep
            )
        } else {
            EffectiveDecisionResult(
                classification = RiskClassification.UNKNOWN,
                hasAuthoritativeRiskDecision = false,
                usedLegacyFallback = false,
                malformedRiskDecision = true,
                hasDeepInspection = hasDeep,
                fallbackNote = "Backend returned unrecognized or missing risk_decision.decision."
            )
        }
    }

    // 3 & 4. Legacy fallback ONLY when `risk_decision` is genuinely absent.
    val rawVerdict = response.verdict.trim().lowercase()
    val rawLegacyRisk = response.riskLevel.trim().lowercase()
    val effectiveLegacyToken = rawVerdict.ifBlank { rawLegacyRisk }

    if (effectiveLegacyToken == "suspicious") {
        return EffectiveDecisionResult(
            classification = RiskClassification.SUSPICIOUS,
            hasAuthoritativeRiskDecision = false,
            usedLegacyFallback = true,
            malformedRiskDecision = false,
            hasDeepInspection = hasDeep,
            fallbackNote = "Legacy URL heuristic scan reported suspicious patterns (hybrid engine unavailable)."
        )
    }

    // Do NOT treat provider errors or unavailable feeds as clean in legacy fallback
    if (response.reputation?.isProviderError == true ||
        response.threatIntel?.summaryVerdict?.trim().equals("all_providers_failed", ignoreCase = true)
    ) {
        return EffectiveDecisionResult(
            classification = RiskClassification.PROVIDER_UNAVAILABLE,
            hasAuthoritativeRiskDecision = false,
            usedLegacyFallback = true,
            malformedRiskDecision = false,
            hasDeepInspection = hasDeep,
            fallbackNote = "External threat-intelligence provider error occurred during legacy scan."
        )
    }

    if (effectiveLegacyToken == "no_known_threat" && response.hasRequiredIdentity) {
        if (response.hasVerifiedCleanReputation(nowMillisProvider())) {
            return EffectiveDecisionResult(
                classification = RiskClassification.NO_KNOWN_THREAT_DETECTED,
                hasAuthoritativeRiskDecision = false,
                usedLegacyFallback = true,
                malformedRiskDecision = false,
                hasDeepInspection = hasDeep,
                fallbackNote = "Basic scan only: hybrid risk engine and deep page inspection were not evaluated."
            )
        }
        return EffectiveDecisionResult(
            classification = RiskClassification.UNKNOWN,
            hasAuthoritativeRiskDecision = false,
            usedLegacyFallback = true,
            malformedRiskDecision = false,
            hasDeepInspection = hasDeep,
            fallbackNote = "Basic heuristic check found no syntax issues, but external threat intelligence has not verified this link."
        )
    }

    return EffectiveDecisionResult(
        classification = RiskClassification.UNKNOWN,
        hasAuthoritativeRiskDecision = false,
        usedLegacyFallback = true,
        malformedRiskDecision = false,
        hasDeepInspection = hasDeep,
        fallbackNote = "Basic scan result was incomplete or inconclusive."
    )
}

fun parseRiskClassification(raw: String?): RiskClassification? {
    val token = raw?.trim()?.uppercase() ?: return null
    return when (token) {
        "CONFIRMED_MALICIOUS" -> RiskClassification.CONFIRMED_MALICIOUS
        "SUSPICIOUS" -> RiskClassification.SUSPICIOUS
        "NO_KNOWN_THREAT_DETECTED" -> RiskClassification.NO_KNOWN_THREAT_DETECTED
        "UNKNOWN" -> RiskClassification.UNKNOWN
        "PROVIDER_UNAVAILABLE" -> RiskClassification.PROVIDER_UNAVAILABLE
        "INCOMPLETE_SCAN" -> RiskClassification.INCOMPLETE_SCAN
        else -> null
    }
}
