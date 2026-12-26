package com.linkvyuh.app

import com.google.gson.Gson
import com.google.gson.JsonSyntaxException
import com.linkvyuh.app.domain.BrowserLaunchGate
import com.linkvyuh.app.domain.PendingOverrideConfirmation
import com.linkvyuh.app.domain.ScanSessionGuard
import com.linkvyuh.app.model.ScanUiState
import com.linkvyuh.app.network.ApiClient
import com.linkvyuh.app.network.ScanRepository
import com.linkvyuh.app.network.models.HealthResponse
import com.linkvyuh.app.network.models.RiskClassification
import com.linkvyuh.app.network.models.ScanRequest
import com.linkvyuh.app.network.models.ScanResponse
import com.linkvyuh.app.network.models.resolveEffectiveDecision
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class NetworkEndpointTest {

    private val gson = Gson()

    @Test
    fun testScanRequestSerialization() {
        val request = ScanRequest(url = "https://example.com")
        val json = gson.toJson(request)
        assertEquals("""{"url":"https://example.com"}""", json)
    }

    @Test
    fun testDeserializeSuspiciousResponseWithSignals() {
        val mockJson = """
            {
                "scan_id": "test-uuid-suspicious",
                "original_url": "https://paypal-security-update.com/login",
                "verdict": "suspicious",
                "risk_score": 45,
                "detected_signals": [
                    {
                        "rule": "hyphen_stuffing",
                        "severity": "medium",
                        "score": 15,
                        "description": "Hostname contains 3 hyphens."
                    },
                    {
                        "rule": "deceptive_brand_pattern",
                        "severity": "high",
                        "score": 30,
                        "description": "Hostname contains target brand name 'paypal' on unofficial domain."
                    }
                ],
                "explanation": "Suspicious URL characteristics detected (hyphen_stuffing, deceptive_brand_pattern). Total risk score: 45/100.",
                "scanned_at": "2026-11-27T15:07:51.792629+00:00",
                "url": "https://paypal-security-update.com/login",
                "status": "completed",
                "risk_level": "suspicious",
                "message": "Suspicious URL characteristics detected."
            }
        """.trimIndent()

        val response = gson.fromJson(mockJson, ScanResponse::class.java)

        assertNotNull(response)
        assertEquals("test-uuid-suspicious", response.scanId)
        assertEquals("https://paypal-security-update.com/login", response.originalUrl)
        assertEquals("suspicious", response.verdict)
        assertEquals("suspicious", response.normalizedVerdict)
        assertTrue(response.isSuspicious)
        assertFalse(response.isNoKnownThreat)
        assertFalse(response.isUnknown)
        assertEquals(45, response.riskScore)
        assertEquals(2, response.detectedSignals.size)
        assertEquals("hyphen_stuffing", response.detectedSignals[0].rule)
        assertEquals("medium", response.detectedSignals[0].severity)
        assertEquals(15, response.detectedSignals[0].score)
        assertEquals("deceptive_brand_pattern", response.detectedSignals[1].rule)
        assertEquals("high", response.detectedSignals[1].severity)
        assertEquals(30, response.detectedSignals[1].score)
        assertTrue(response.explanation.contains("hyphen_stuffing"))
        assertEquals("https://paypal-security-update.com/login", response.displayUrl)
    }

    @Test
    fun testDeserializeNoKnownThreatResponse() {
        val mockJson = """
            {
                "scan_id": "test-uuid-clean",
                "original_url": "https://example.com",
                "verdict": "no_known_threat",
                "risk_score": 0,
                "detected_signals": [],
                "explanation": "No suspicious structural patterns detected by local heuristic analysis.",
                "scanned_at": "2026-11-27T15:07:51.422777+00:00",
                "url": "https://example.com",
                "status": "completed",
                "risk_level": "no_known_threat",
                "message": "No suspicious structural patterns detected."
            }
        """.trimIndent()

        val response = gson.fromJson(mockJson, ScanResponse::class.java)

        assertNotNull(response)
        assertEquals("test-uuid-clean", response.scanId)
        assertEquals("no_known_threat", response.verdict)
        assertEquals("no_known_threat", response.normalizedVerdict)
        assertTrue(response.isNoKnownThreat)
        assertFalse(response.isSuspicious)
        assertFalse(response.isUnknown)
        assertEquals(0, response.riskScore)
        assertTrue(response.detectedSignals.isEmpty())
    }

    @Test
    fun testDeserializeResponseWithReputationMetadata() {
        val mockJson = """
            {
                "scan_id": "test-uuid-rep",
                "original_url": "https://example.com",
                "verdict": "no_known_threat",
                "risk_score": 0,
                "detected_signals": [],
                "explanation": "No suspicious patterns detected.",
                "scanned_at": "2026-11-28T08:00:00.000000+00:00",
                "reputation": {
                    "provider_status": "cached",
                    "reputation": "no_known_threat",
                    "source": "sqlite_cache",
                    "cached": true,
                    "checked_at": "2026-11-28T07:55:00.000000+00:00",
                    "details": "Cached assessment from sqlite_cache."
                }
            }
        """.trimIndent()

        val response = gson.fromJson(mockJson, ScanResponse::class.java)

        assertNotNull(response)
        assertNotNull(response.reputation)
        val rep = response.reputation!!
        assertEquals("cached", rep.providerStatus)
        assertEquals("no_known_threat", rep.reputation)
        assertEquals("sqlite_cache", rep.source)
        assertTrue(rep.cached)
        assertEquals("Cached assessment from sqlite_cache.", rep.details)
    }

    @Test
    fun testDeserializeReputationErrorMetadata() {
        val mockJson = """
            {
                "scan_id": "test-uuid-err",
                "original_url": "https://example.com",
                "verdict": "no_known_threat",
                "risk_score": 0,
                "detected_signals": [],
                "explanation": "No suspicious patterns detected.",
                "scanned_at": "2026-11-28T08:00:00.000000+00:00",
                "reputation": {
                    "provider_status": "error",
                    "reputation": "provider_error",
                    "source": "slow_feed",
                    "cached": false,
                    "checked_at": "2026-11-28T08:00:00.000000+00:00",
                    "details": "Threat reputation check timed out after 2.5s."
                }
            }
        """.trimIndent()

        val response = gson.fromJson(mockJson, ScanResponse::class.java)

        assertNotNull(response)
        assertNotNull(response.reputation)
        val rep = response.reputation!!
        assertEquals("error", rep.providerStatus)
        assertEquals("provider_error", rep.reputation)
        assertFalse(rep.cached)
        assertTrue(rep.safeDetails.contains("timed out"))
    }

    @Test
    fun testDeserializeUnknownVerdictResponse() {
        val mockJson = """
            {
                "scan_id": "test-uuid-unknown",
                "original_url": "https://custom-service.local",
                "verdict": "unknown",
                "risk_score": 50,
                "detected_signals": [],
                "explanation": "Inconclusive scan.",
                "scanned_at": "2026-11-27T15:07:51.000000+00:00"
            }
        """.trimIndent()

        val response = gson.fromJson(mockJson, ScanResponse::class.java)

        assertNotNull(response)
        assertEquals("unknown", response.normalizedVerdict)
        assertTrue(response.isUnknown)
        assertFalse(response.isSuspicious)
        assertFalse(response.isNoKnownThreat)
    }

    @Test
    fun testDeserializeMilestone002LegacyResponse() {
        val mockLegacyJson = """
            {
                "scan_id": "legacy-uuid-1234",
                "url": "https://example.com",
                "status": "not_scanned",
                "risk_level": "unknown",
                "message": "URL format validated successfully."
            }
        """.trimIndent()

        val response = gson.fromJson(mockLegacyJson, ScanResponse::class.java)

        assertNotNull(response)
        assertEquals("legacy-uuid-1234", response.scanId)
        assertEquals("https://example.com", response.url)
        assertEquals("https://example.com", response.displayUrl)
        assertEquals("not_scanned", response.status)
        assertEquals("unknown", response.riskLevel)
        assertEquals("unknown", response.normalizedVerdict)
        assertEquals("URL format validated successfully.", response.displayExplanation)
        assertTrue(response.detectedSignals.isEmpty())
        assertNull(response.reputation)
    }

    @Test
    fun testMalformedJsonThrowsSyntaxExceptionSafely() {
        var caughtException = false
        try {
            gson.fromJson("{invalid-json-body", ScanResponse::class.java)
        } catch (e: JsonSyntaxException) {
            caughtException = true
        }
        assertTrue(caughtException)
    }

    @Test
    fun testScanUiStateHierarchy() {
        val idle: ScanUiState = ScanUiState.Idle
        val loading: ScanUiState = ScanUiState.Loading
        val error: ScanUiState = ScanUiState.Error("Connection timed out", 408)

        assertTrue(idle is ScanUiState.Idle)
        assertTrue(loading is ScanUiState.Loading)
        assertTrue(error is ScanUiState.Error)
        assertEquals(408, (error as ScanUiState.Error).statusCode)
        assertEquals("Connection timed out", error.message)
    }

    // ==========================================
    // Milestone 009: Threat Intelligence Tests
    // ==========================================

    @Test
    fun testDeserializePhishTankKnownMaliciousResponse() {
        val mockJson = """
            {
                "scan_id": "m009-uuid-malicious",
                "original_url": "http://verified-phish-target.com/login",
                "verdict": "suspicious",
                "risk_score": 85,
                "detected_signals": [],
                "explanation": "Threat reputation provider flagged this URL as known malicious (source: phishtank). PhishTank confirmed active verified phishing URL. Phish ID: 9876543.",
                "scanned_at": "2026-11-28T09:30:00.000000+00:00",
                "reputation": {
                    "provider_status": "queried",
                    "reputation": "known_malicious",
                    "source": "phishtank",
                    "cached": false,
                    "checked_at": "2026-11-28T09:30:00.000000+00:00",
                    "details": "PhishTank confirmed active verified phishing URL. Phish ID: 9876543."
                }
            }
        """.trimIndent()

        val response = gson.fromJson(mockJson, ScanResponse::class.java)

        assertNotNull(response)
        assertEquals("suspicious", response.verdict)
        assertEquals("suspicious", response.normalizedVerdict)
        assertTrue(response.isSuspicious)
        assertEquals(85, response.riskScore)
        assertTrue(response.isKnownMalicious)
        assertTrue(response.isPhishingConfirmed)

        assertNotNull(response.reputation)
        val rep = response.reputation!!
        assertEquals("queried", rep.providerStatus)
        assertEquals("known_malicious", rep.reputation)
        assertEquals("phishtank", rep.source)
        assertFalse(rep.cached)
        assertTrue(rep.isKnownMalicious)
        assertFalse(rep.isNoKnownThreat)
        assertFalse(rep.isUnknown)
        assertFalse(rep.isProviderError)
        assertFalse(rep.isNotConfigured)
        assertTrue(rep.isQueried)
        assertTrue(response.displayExplanation.contains("phishtank"))
    }

    @Test
    fun testDeserializeUnknownReputationResponse() {
        val mockJson = """
            {
                "scan_id": "m009-uuid-inconclusive",
                "original_url": "https://www.google.com",
                "verdict": "no_known_threat",
                "risk_score": 0,
                "detected_signals": [],
                "explanation": "No suspicious structural patterns detected by local heuristic analysis. External threat intelligence (phishtank) returned an inconclusive/unverified result.",
                "scanned_at": "2026-11-28T09:35:00.000000+00:00",
                "reputation": {
                    "provider_status": "queried",
                    "reputation": "unknown",
                    "source": "phishtank",
                    "cached": false,
                    "checked_at": "2026-11-28T09:35:00.000000+00:00",
                    "details": "URL exists in PhishTank database but is unverified or invalid."
                }
            }
        """.trimIndent()

        val response = gson.fromJson(mockJson, ScanResponse::class.java)

        assertNotNull(response)
        assertEquals("no_known_threat", response.normalizedVerdict)
        assertFalse(response.isKnownMalicious)
        assertFalse(response.isPhishingConfirmed)

        assertNotNull(response.reputation)
        val rep = response.reputation!!
        assertEquals("unknown", rep.reputation)
        assertEquals("phishtank", rep.source)
        assertTrue(rep.isUnknown)
        assertFalse(rep.isKnownMalicious)
        assertFalse(rep.isNoKnownThreat)
        assertFalse(rep.isNotConfigured)
    }

    @Test
    fun testDeserializeNoKnownThreatReputationResponse() {
        val mockJson = """
            {
                "scan_id": "m009-uuid-not-in-db",
                "original_url": "https://example.org",
                "verdict": "no_known_threat",
                "risk_score": 0,
                "detected_signals": [],
                "explanation": "No suspicious patterns detected. External threat intelligence (phishtank) found no known threat records for this link.",
                "scanned_at": "2026-11-28T09:40:00.000000+00:00",
                "reputation": {
                    "provider_status": "queried",
                    "reputation": "no_known_threat",
                    "source": "phishtank",
                    "cached": false,
                    "checked_at": "2026-11-28T09:40:00.000000+00:00",
                    "details": "URL not found in PhishTank phishing database."
                }
            }
        """.trimIndent()

        val response = gson.fromJson(mockJson, ScanResponse::class.java)

        assertNotNull(response)
        assertTrue(response.isNoKnownThreat)
        assertFalse(response.isKnownMalicious)

        assertNotNull(response.reputation)
        val rep = response.reputation!!
        assertTrue(rep.isNoKnownThreat)
        assertFalse(rep.isKnownMalicious)
        assertFalse(rep.isUnknown)
    }

    @Test
    fun testDeserializeProviderErrorResponse() {
        val mockJson = """
            {
                "scan_id": "m009-uuid-prov-error",
                "original_url": "https://sample-site.net",
                "verdict": "no_known_threat",
                "risk_score": 0,
                "detected_signals": [],
                "explanation": "External threat intelligence check encountered a provider error.",
                "scanned_at": "2026-11-28T09:42:00.000000+00:00",
                "reputation": {
                    "provider_status": "error",
                    "reputation": "provider_error",
                    "source": "phishtank",
                    "cached": false,
                    "checked_at": "2026-11-28T09:42:00.000000+00:00",
                    "details": "PhishTank API rate limit or bandwidth limit exceeded (HTTP 509)."
                }
            }
        """.trimIndent()

        val response = gson.fromJson(mockJson, ScanResponse::class.java)

        assertNotNull(response)
        assertNotNull(response.reputation)
        val rep = response.reputation!!
        assertTrue(rep.isProviderError)
        assertFalse(rep.isNoKnownThreat)
        assertFalse(rep.isKnownMalicious)
    }

    @Test
    fun testDeserializeNotConfiguredReputationResponse() {
        val mockJson = """
            {
                "scan_id": "m009-uuid-not-conf",
                "original_url": "https://unconfigured-feed-test.com",
                "verdict": "no_known_threat",
                "risk_score": 0,
                "detected_signals": [],
                "explanation": "Threat-intelligence reputation feeds are not yet connected.",
                "scanned_at": "2026-11-28T09:45:00.000000+00:00",
                "reputation": {
                    "provider_status": "not_configured",
                    "reputation": "unknown",
                    "source": "none",
                    "cached": false,
                    "details": "No external threat reputation provider configured."
                }
            }
        """.trimIndent()

        val response = gson.fromJson(mockJson, ScanResponse::class.java)

        assertNotNull(response)
        assertNotNull(response.reputation)
        val rep = response.reputation!!
        assertTrue(rep.isNotConfigured)
        assertFalse(rep.isKnownMalicious)
        assertFalse(rep.isNoKnownThreat)
    }

    @Test
    fun testLocalSuspiciousPreservedWhenReputationIsClean() {
        val mockJson = """
            {
                "scan_id": "m009-uuid-heuristic-preserved",
                "original_url": "http://192.168.1.1/admin",
                "verdict": "suspicious",
                "risk_score": 30,
                "detected_signals": [
                    {
                        "rule": "ip_address_host",
                        "severity": "high",
                        "score": 30,
                        "description": "Host is an IP address."
                    }
                ],
                "explanation": "Suspicious URL characteristics detected (ip_address_host).",
                "scanned_at": "2026-11-28T09:48:00.000000+00:00",
                "reputation": {
                    "provider_status": "queried",
                    "reputation": "no_known_threat",
                    "source": "phishtank",
                    "cached": false,
                    "details": "URL not found in PhishTank phishing database."
                }
            }
        """.trimIndent()

        val response = gson.fromJson(mockJson, ScanResponse::class.java)

        assertNotNull(response)
        assertTrue(response.isSuspicious)
        assertFalse(response.isNoKnownThreat)
        assertEquals(1, response.detectedSignals.size)
        assertEquals("ip_address_host", response.detectedSignals[0].rule)
        assertTrue(response.reputation?.isNoKnownThreat == true)
        assertFalse(response.isKnownMalicious)
    }

    // ─────────────────────────────────────────────────────────────────────────────
    // M020 TESTS: RiskDecision, DeepInspection, Fail-Closed Gate, Timeouts, Guard
    // ─────────────────────────────────────────────────────────────────────────────

    @Test
    fun testDeserializeAllSixRiskDecisionClassifications() {
        val classifications = listOf(
            "CONFIRMED_MALICIOUS" to RiskClassification.CONFIRMED_MALICIOUS,
            "SUSPICIOUS" to RiskClassification.SUSPICIOUS,
            "NO_KNOWN_THREAT_DETECTED" to RiskClassification.NO_KNOWN_THREAT_DETECTED,
            "UNKNOWN" to RiskClassification.UNKNOWN,
            "PROVIDER_UNAVAILABLE" to RiskClassification.PROVIDER_UNAVAILABLE,
            "INCOMPLETE_SCAN" to RiskClassification.INCOMPLETE_SCAN
        )

        for ((rawDecision, expectedEnum) in classifications) {
            val json = """
                {
                    "scan_id": "m020-$rawDecision",
                    "original_url": "https://example.org/check",
                    "verdict": "no_known_threat",
                    "risk_score": 5,
                    "risk_decision": {
                        "decision": "$rawDecision",
                        "risk_score": 42,
                        "risk_band": "elevated",
                        "confidence": "high",
                        "scan_mode": "deep",
                        "coverage": {
                            "url_structure": "collected",
                            "reputation": "collected",
                            "fetch_and_redirects": "collected",
                            "content_analysis": "collected",
                            "static_scan": "collected"
                        },
                        "gaps": ["TEST_GAP"],
                        "factors": [
                            {
                                "rule_id": "provider_check",
                                "group": "reputation",
                                "points": 42,
                                "summary": "Sample factor"
                            }
                        ],
                        "headline": "Decision headline for $rawDecision",
                        "reasons": ["Reason 1"],
                        "decision_path": "risk_engine.v1",
                        "engine_version": "1.0.0"
                    }
                }
            """.trimIndent()

            val response = gson.fromJson(json, ScanResponse::class.java)
            val resolved = resolveEffectiveDecision(response)

            assertEquals(expectedEnum, resolved.classification)
            assertTrue(resolved.hasAuthoritativeRiskDecision)
            assertFalse(resolved.usedLegacyFallback)
            assertFalse(resolved.malformedRiskDecision)
            assertEquals(42, response.effectiveRiskScore)
            assertEquals("elevated", response.riskDecision?.riskBand)
            assertEquals("high", response.riskDecision?.confidence)
            assertEquals("deep", response.riskDecision?.scanMode)
            assertEquals("collected", response.riskDecision?.coverage?.contentAnalysis)
            assertEquals("collected", response.riskDecision?.coverage?.staticScan)
            assertEquals(listOf("TEST_GAP"), response.riskDecision?.gaps)
            assertEquals(1, response.riskDecision?.factors?.size)
            assertEquals("Decision headline for $rawDecision", response.riskDecision?.headline)
            assertEquals(listOf("Reason 1"), response.riskDecision?.reasons)
            assertEquals("risk_engine.v1", response.riskDecision?.decisionPath)
            assertEquals("1.0.0", response.riskDecision?.engineVersion)
        }
    }

    @Test
    fun testDeserializeDeepInspectionAndThreatIntelSummary() {
        val json = """
            {
                "scan_id": "m020-deep-01",
                "original_url": "https://login-verify.example.test",
                "verdict": "suspicious",
                "risk_score": 68,
                "threat_intel": {
                    "summary_verdict": "known_malicious",
                    "providers": [
                        {
                            "provider_id": "safe_browsing",
                            "status": "queried",
                            "verdict": "known_malicious",
                            "cached": true
                        },
                        {
                            "provider_id": "virustotal",
                            "status": "queried",
                            "verdict": "no_known_threat",
                            "cached": false
                        }
                    ]
                },
                "deep_inspection": {
                    "status": "completed",
                    "evidence_complete": true,
                    "analysis_complete": true,
                    "static_scan_complete": true,
                    "score_reliable": true,
                    "redirect_count": 2,
                    "errors": [],
                    "timings_ms": {
                        "fetch": 1400,
                        "worker": 850,
                        "total": 2250
                    }
                },
                "risk_decision": {
                    "decision": "CONFIRMED_MALICIOUS",
                    "risk_score": 95,
                    "risk_band": "critical",
                    "confidence": "high",
                    "scan_mode": "deep"
                }
            }
        """.trimIndent()

        val response = gson.fromJson(json, ScanResponse::class.java)
        val effective = response.effectiveDecision

        assertEquals(RiskClassification.CONFIRMED_MALICIOUS, effective.classification)
        assertTrue(effective.hasDeepInspection)
        assertEquals("completed", response.deepInspection?.status)
        assertEquals(true, response.deepInspection?.evidenceComplete)
        assertEquals(true, response.deepInspection?.analysisComplete)
        assertEquals(true, response.deepInspection?.staticScanComplete)
        assertEquals(true, response.deepInspection?.scoreReliable)
        assertEquals(2, response.deepInspection?.redirectCount)
        assertEquals(1400.0, response.deepInspection?.timingsMs?.get("fetch"))
        assertEquals(850.0, response.deepInspection?.timingsMs?.get("worker"))
        assertEquals(2250.0, response.deepInspection?.timingsMs?.get("total"))
        assertEquals(listOf("safe_browsing"), response.resolveConfirmedThreatSources())
    }

    @Test
    fun testAbsentRiskDecisionUsesSafeLegacyFallback() {
        // Legacy clean without external reputation MUST fail closed to UNKNOWN
        val unverifiedLegacy = gson.fromJson(
            """
                {
                    "scan_id": "m020-legacy-unverified",
                    "original_url": "https://example.com",
                    "verdict": "no_known_threat",
                    "risk_score": 0,
                    "detected_signals": [],
                    "explanation": "No suspicious URL patterns found."
                }
            """.trimIndent(),
            ScanResponse::class.java
        )
        val unverifiedResolved = resolveEffectiveDecision(unverifiedLegacy)
        assertEquals(RiskClassification.UNKNOWN, unverifiedResolved.classification)
        assertTrue(unverifiedResolved.usedLegacyFallback)
        assertFalse(unverifiedResolved.hasAuthoritativeRiskDecision)
        assertEquals(
            "Basic heuristic check found no syntax issues, but external threat intelligence has not verified this link.",
            unverifiedResolved.fallbackNote
        )

        // Legacy clean WITH verified external reputation resolves to NO_KNOWN_THREAT_DETECTED
        val verifiedLegacy = gson.fromJson(
            """
                {
                    "scan_id": "m020-legacy-verified-clean",
                    "original_url": "https://example.com",
                    "verdict": "no_known_threat",
                    "risk_score": 0,
                    "detected_signals": [],
                    "reputation": {
                        "provider_status": "queried",
                        "reputation": "no_known_threat",
                        "source": "safebrowsing",
                        "cached": false,
                        "checked_at": "2026-12-16T09:00:00Z"
                    }
                }
            """.trimIndent(),
            ScanResponse::class.java
        )
        val cleanResolved = resolveEffectiveDecision(verifiedLegacy)
        assertEquals(RiskClassification.NO_KNOWN_THREAT_DETECTED, cleanResolved.classification)
        assertTrue(cleanResolved.usedLegacyFallback)
        assertFalse(cleanResolved.hasAuthoritativeRiskDecision)
        assertNotNull(cleanResolved.fallbackNote)

        val suspiciousLegacy = gson.fromJson(
            """
                {
                    "scan_id": "m020-legacy-susp",
                    "original_url": "http://192.168.1.5/login",
                    "verdict": "suspicious",
                    "risk_score": 30
                }
            """.trimIndent(),
            ScanResponse::class.java
        )
        assertEquals(RiskClassification.SUSPICIOUS, resolveEffectiveDecision(suspiciousLegacy).classification)

        val phishLegacy = gson.fromJson(
            """
                {
                    "scan_id": "m020-legacy-malicious",
                    "original_url": "http://bad.example/login",
                    "verdict": "suspicious",
                    "risk_score": 100,
                    "reputation": {
                        "provider_status": "queried",
                        "reputation": "known_malicious",
                        "source": "phishtank"
                    }
                }
            """.trimIndent(),
            ScanResponse::class.java
        )
        assertEquals(RiskClassification.CONFIRMED_MALICIOUS, resolveEffectiveDecision(phishLegacy).classification)
        assertEquals(listOf("phishtank"), phishLegacy.resolveConfirmedThreatSources())

        val unknownLegacy = gson.fromJson(
            """
                {
                    "scan_id": "m020-legacy-unknown",
                    "original_url": "https://example.org",
                    "verdict": "unknown",
                    "risk_score": 0
                }
            """.trimIndent(),
            ScanResponse::class.java
        )
        assertEquals(RiskClassification.UNKNOWN, resolveEffectiveDecision(unknownLegacy).classification)
    }

    @Test
    fun testMalformedOrUnrecognizedRiskDecisionResolvesToUnknownEvenIfLegacyVerdictIsClean() {
        val unrecognizedJson = """
            {
                "scan_id": "m020-bad-decision",
                "original_url": "https://example.org",
                "verdict": "no_known_threat",
                "risk_score": 0,
                "risk_decision": {
                    "decision": "DEFINITELY_SAFE_TRUST_ME",
                    "risk_score": 0
                }
            }
        """.trimIndent()
        val responseUnrecognized = gson.fromJson(unrecognizedJson, ScanResponse::class.java)
        val resolvedUnrecognized = resolveEffectiveDecision(responseUnrecognized)

        assertEquals(RiskClassification.UNKNOWN, resolvedUnrecognized.classification)
        assertTrue(resolvedUnrecognized.malformedRiskDecision)
        assertFalse(resolvedUnrecognized.hasAuthoritativeRiskDecision)

        val nullDecisionJson = """
            {
                "scan_id": "m020-null-decision",
                "original_url": "https://example.org",
                "verdict": "no_known_threat",
                "risk_score": 0,
                "risk_decision": {
                    "decision": null
                }
            }
        """.trimIndent()
        val responseNull = gson.fromJson(nullDecisionJson, ScanResponse::class.java)
        val resolvedNull = resolveEffectiveDecision(responseNull)

        assertEquals(RiskClassification.UNKNOWN, resolvedNull.classification)
        assertTrue(resolvedNull.malformedRiskDecision)
    }

    @Test
    fun testNullOptionalNestedFieldsNormalizedSafelyWithoutCrash() {
        assertEquals(RiskClassification.UNKNOWN, resolveEffectiveDecision(null).classification)

        val sparseJson = """
            {
                "scan_id": null,
                "original_url": null,
                "verdict": null,
                "detected_signals": null,
                "risk_decision": {
                    "decision": "INCOMPLETE_SCAN",
                    "gaps": null,
                    "factors": null,
                    "reasons": null,
                    "coverage": null
                },
                "deep_inspection": {
                    "status": null,
                    "errors": null,
                    "timings_ms": null
                },
                "threat_intel": {
                    "summary_verdict": null,
                    "providers": null
                }
            }
        """.trimIndent()

        val response = gson.fromJson(sparseJson, ScanResponse::class.java)
        assertEquals(RiskClassification.INCOMPLETE_SCAN, response.effectiveDecision.classification)
        assertTrue(response.safeSignals.isEmpty())
        assertTrue(response.riskDecision!!.gaps.orEmpty().isEmpty())
        assertTrue(response.riskDecision!!.factors.orEmpty().isEmpty())
        assertTrue(response.riskDecision!!.reasons.orEmpty().isEmpty())
        assertTrue(response.deepInspection!!.errors.orEmpty().isEmpty())
        assertTrue(response.deepInspection!!.timingsMs.orEmpty().isEmpty())
        assertTrue(response.threatIntel!!.providers.orEmpty().isEmpty())
        assertEquals(0, response.effectiveRiskScore)
    }

    @Test
    fun testApiClientTimeoutValuesMeetM019Budget() {
        assertEquals(10L, ApiClient.CONNECT_TIMEOUT_SECONDS)
        assertEquals(25L, ApiClient.READ_TIMEOUT_SECONDS)
        assertEquals(10L, ApiClient.WRITE_TIMEOUT_SECONDS)
        assertEquals(30L, ApiClient.CALL_TIMEOUT_SECONDS)

        val client = ApiClient.createOkHttpClient(enableAndroidLogging = false)
        assertEquals(10_000, client.connectTimeoutMillis)
        assertEquals(25_000, client.readTimeoutMillis)
        assertEquals(10_000, client.writeTimeoutMillis)
        assertEquals(30_000, client.callTimeoutMillis)
    }

    @Test
    fun testBrowserLaunchGatePolicyAcrossAllStatesAndDecisions() {
        val url = "https://example.org/item"
        val otherUrl = "https://other.example.net/"

        // Reject Idle, Loading, Error even if confirmationGranted=true
        assertFalse(BrowserLaunchGate.authorize(ScanUiState.Idle, url, url, confirmationGranted = true).allowed)
        assertFalse(BrowserLaunchGate.authorize(ScanUiState.Loading, url, url, confirmationGranted = true).allowed)
        assertFalse(
            BrowserLaunchGate.authorize(
                ScanUiState.Error("Timeout", 504),
                url,
                url,
                confirmationGranted = true
            ).allowed
        )

        // Reject CONFIRMED_MALICIOUS even if confirmationGranted=true
        val maliciousResp = gson.fromJson(
            """{"risk_decision":{"decision":"CONFIRMED_MALICIOUS","risk_score":100}}""",
            ScanResponse::class.java
        )
        assertFalse(
            BrowserLaunchGate.authorize(
                ScanUiState.Success(maliciousResp),
                url,
                url,
                confirmationGranted = true
            ).allowed
        )

        // Allow NO_KNOWN_THREAT_DETECTED on normal user tap
        val cleanResp = gson.fromJson(
            """{"risk_decision":{"decision":"NO_KNOWN_THREAT_DETECTED","risk_score":0}}""",
            ScanResponse::class.java
        )
        assertTrue(
            BrowserLaunchGate.authorize(
                ScanUiState.Success(cleanResp),
                url,
                url,
                confirmationGranted = false
            ).allowed
        )

        // Reject URL mismatch even on NO_KNOWN_THREAT_DETECTED
        assertFalse(
            BrowserLaunchGate.authorize(
                ScanUiState.Success(cleanResp),
                url,
                otherUrl,
                confirmationGranted = true
            ).allowed
        )

        // Require explicit confirmation for SUSPICIOUS, UNKNOWN, PROVIDER_UNAVAILABLE, INCOMPLETE_SCAN
        val gatedDecisions = listOf("SUSPICIOUS", "UNKNOWN", "PROVIDER_UNAVAILABLE", "INCOMPLETE_SCAN")
        for (decision in gatedDecisions) {
            val resp = gson.fromJson(
                """{"risk_decision":{"decision":"$decision","risk_score":30}}""",
                ScanResponse::class.java
            )
            val withoutConfirm = BrowserLaunchGate.authorize(
                ScanUiState.Success(resp),
                url,
                url,
                confirmationGranted = false
            )
            assertFalse("Decision $decision must require confirmation", withoutConfirm.allowed)
            assertTrue(withoutConfirm.requiresExplicitConfirmation)

            val withConfirm = BrowserLaunchGate.authorize(
                ScanUiState.Success(resp),
                url,
                url,
                confirmationGranted = true
            )
            assertTrue("Decision $decision should allow after explicit confirmation", withConfirm.allowed)
        }
    }

    @Test
    fun testScanSessionGuardPreventsStaleResponseOverwrite() {
        val guard = ScanSessionGuard()
        val firstUrl = "https://first.example.com/a"
        val secondUrl = "https://second.example.com/b"

        val firstReq = guard.startRequest(firstUrl)
        assertTrue(guard.shouldApplyResult(firstReq, firstUrl))

        // Retrying same URL invalidates previous request ID
        val retryReq = guard.startRequest(firstUrl)
        assertFalse(guard.shouldApplyResult(firstReq, firstUrl))
        assertTrue(guard.shouldApplyResult(retryReq, firstUrl))

        // New link arriving invalidates retry request and earlier URL
        val secondReq = guard.startRequest(secondUrl)
        assertFalse(guard.shouldApplyResult(retryReq, firstUrl))
        assertFalse(guard.shouldApplyResult(secondReq, firstUrl))
        assertTrue(guard.shouldApplyResult(secondReq, secondUrl))

        // Invalidating (e.g. non-intercepted Standby intent) rejects in-flight requests
        guard.invalidate(null)
        assertFalse(guard.shouldApplyResult(secondReq, secondUrl))
    }

    // ─────────────────────────────────────────────────────────────────────────────
    // M020-D REMEDIATION TESTS
    // ─────────────────────────────────────────────────────────────────────────────

    @Test
    fun testPendingOverrideConfirmationBindsUrlClassificationAndSessionId() {
        val guard = ScanSessionGuard()
        val urlA = "https://suspicious-a.example.test/login"
        val urlB = "https://unverified-b.example.test/page"

        val sessionA = guard.startRequest(urlA)
        val respA = gson.fromJson(
            """{"scan_id":"id-a","original_url":"$urlA","risk_decision":{"decision":"SUSPICIOUS","risk_score":55}}""",
            ScanResponse::class.java
        )
        val uiA = ScanUiState.Success(respA)

        val dialogA = PendingOverrideConfirmation(
            targetUrl = urlA,
            classification = RiskClassification.SUSPICIOUS,
            scanSessionId = sessionA
        )

        // Valid only for exact URL, classification, and scan session
        assertTrue(dialogA.isValidFor(urlA, uiA, sessionA))

        // 1. Link A dialog state cannot authorize Link B (even if Link B has same or different classification)
        val sessionB = guard.startRequest(urlB)
        val respB = gson.fromJson(
            """{"scan_id":"id-b","original_url":"$urlB","risk_decision":{"decision":"UNKNOWN","risk_score":20}}""",
            ScanResponse::class.java
        )
        val uiB = ScanUiState.Success(respB)
        assertFalse(dialogA.isValidFor(urlB, uiB, sessionB))
        assertFalse(dialogA.isValidFor(urlB, uiB, sessionA))

        // 2. Classification mismatch on same URL/session is rejected
        val respAUnknown = gson.fromJson(
            """{"scan_id":"id-a2","original_url":"$urlA","risk_decision":{"decision":"UNKNOWN","risk_score":20}}""",
            ScanResponse::class.java
        )
        assertFalse(dialogA.isValidFor(urlA, ScanUiState.Success(respAUnknown), sessionA))

        // CONFIRMED_MALICIOUS can never hold a valid override confirmation
        val maliciousConfirm = PendingOverrideConfirmation(
            targetUrl = urlA,
            classification = RiskClassification.CONFIRMED_MALICIOUS,
            scanSessionId = sessionA
        )
        val respAMalicious = gson.fromJson(
            """{"scan_id":"id-mal","original_url":"$urlA","risk_decision":{"decision":"CONFIRMED_MALICIOUS","risk_score":100}}""",
            ScanResponse::class.java
        )
        assertFalse(maliciousConfirm.isValidFor(urlA, ScanUiState.Success(respAMalicious), sessionA))

        // 3. Starting a new scan (retry or loading state) invalidates prior confirmation state
        val retrySessionA = guard.startRequest(urlA)
        assertFalse(dialogA.isValidFor(urlA, ScanUiState.Loading, sessionA))
        assertFalse(dialogA.isValidFor(urlA, uiA, retrySessionA))
    }

    @Test
    fun testExplicitJsonNullsInAllAffectedModelsDoNotCrashOrClaimClean() {
        val allNullsJson = """
            {
                "scan_id": null,
                "original_url": null,
                "verdict": null,
                "risk_score": null,
                "detected_signals": [
                    {
                        "rule": null,
                        "severity": null,
                        "score": null,
                        "description": null
                    },
                    null
                ],
                "explanation": null,
                "scanned_at": null,
                "url": null,
                "status": null,
                "risk_level": null,
                "message": null,
                "reputation": {
                    "provider_status": null,
                    "reputation": null,
                    "source": null,
                    "cached": null,
                    "checked_at": null,
                    "details": null
                },
                "risk_decision": {
                    "decision": null,
                    "risk_score": null,
                    "risk_band": null,
                    "confidence": null,
                    "scan_mode": null,
                    "gaps": [null, "URL_STRUCTURE_FAILED"],
                    "factors": [null],
                    "reasons": [null, "Fallback reason"],
                    "headline": null
                },
                "deep_inspection": {
                    "status": null,
                    "errors": [null, "worker_timeout"],
                    "timings_ms": {"fetch": null, "total": 120.0}
                },
                "threat_intel": {
                    "summary_verdict": null,
                    "providers": [null]
                }
            }
        """.trimIndent()

        val response = gson.fromJson(allNullsJson, ScanResponse::class.java)

        // All String properties must remain non-null empty Strings for safe UI String operations
        assertFalse(response.scanId.isNotBlank())
        assertFalse(response.scannedAt.isNotBlank())
        assertFalse(response.originalUrl.isNotBlank())
        assertFalse(response.explanation.isNotBlank())
        assertFalse(response.reputation!!.source.isNotBlank())
        assertFalse(response.reputation!!.safeDetails.isNotBlank())
        assertEquals("", response.reputation!!.source.uppercase())

        // DetectedSignals with null elements and null fields must normalize safely
        assertEquals(1, response.detectedSignals.size)
        val sig = response.detectedSignals[0]
        assertEquals("", sig.rule.replace("_", " ").uppercase())
        assertEquals("", sig.severity.lowercase())
        assertEquals("", sig.description)
        assertEquals(0, sig.score)

        // Nested collections with null entries must filter cleanly
        assertEquals(listOf("URL_STRUCTURE_FAILED"), response.riskDecision!!.safeGaps)
        assertEquals(listOf("Fallback reason"), response.riskDecision!!.safeReasons)
        assertTrue(response.riskDecision!!.safeFactors.isEmpty())
        assertEquals(listOf("worker_timeout"), response.deepInspection!!.safeErrors)
        assertEquals(mapOf("total" to 120.0), response.deepInspection!!.safeTimingsMs)
        assertTrue(response.threatIntel!!.safeProviders.isEmpty())

        // HealthResponse with explicit nulls must also stay non-null safe
        val health = gson.fromJson("""{"status": null, "message": null}""", HealthResponse::class.java)
        assertEquals("", health.status)
        assertEquals("", health.message)

        // Explicit null risk_decision must fail closed to UNKNOWN
        assertEquals(RiskClassification.UNKNOWN, response.effectiveDecision.classification)
    }

    @Test
    fun testMissingRequiredScanIdentityFailsSafelyAndMissingOptionalNestedValuesRemainValid() {
        val missingScanId = gson.fromJson(
            """{"scan_id": null, "original_url": "https://example.org", "risk_decision": {"decision": "NO_KNOWN_THREAT_DETECTED"}}""",
            ScanResponse::class.java
        )
        assertNotNull(ScanRepository.validateScanPayload(missingScanId))

        val missingUrl = gson.fromJson(
            """{"scan_id": "abc-123", "original_url": null, "url": "", "risk_decision": {"decision": "NO_KNOWN_THREAT_DETECTED"}}""",
            ScanResponse::class.java
        )
        assertNotNull(ScanRepository.validateScanPayload(missingUrl))
        assertNotNull(ScanRepository.validateScanPayload(null))

        val validMinimal = gson.fromJson(
            """{"scan_id": "abc-123", "original_url": "https://example.org", "risk_decision": {"decision": "NO_KNOWN_THREAT_DETECTED", "risk_score": 0}}""",
            ScanResponse::class.java
        )
        assertNull(ScanRepository.validateScanPayload(validMinimal))
        assertEquals(RiskClassification.NO_KNOWN_THREAT_DETECTED, validMinimal.effectiveDecision.classification)
        assertTrue(validMinimal.riskDecision!!.safeReasons.isEmpty())
        assertTrue(validMinimal.riskDecision!!.safeFactors.isEmpty())
        assertTrue(validMinimal.riskDecision!!.safeGaps.isEmpty())
    }

    @Test
    fun testContradictoryKnownMaliciousReputationOverridesCleanDecisionAndBlocksUnconditionally() {
        val url = "https://phish-contradiction.example.test/auth"

        // Case 1: risk_decision says NO_KNOWN_THREAT_DETECTED, reputation says known_malicious
        val contradictoryReputation = gson.fromJson(
            """
                {
                    "scan_id": "m020d-contra-1",
                    "original_url": "$url",
                    "verdict": "no_known_threat",
                    "risk_score": 0,
                    "reputation": {
                        "provider_status": "queried",
                        "reputation": "known_malicious",
                        "source": "safe_browsing"
                    },
                    "risk_decision": {
                        "decision": "NO_KNOWN_THREAT_DETECTED",
                        "risk_score": 0
                    }
                }
            """.trimIndent(),
            ScanResponse::class.java
        )
        assertEquals(RiskClassification.CONFIRMED_MALICIOUS, contradictoryReputation.effectiveDecision.classification)
        assertTrue(contradictoryReputation.isKnownMalicious)
        assertFalse(
            BrowserLaunchGate.authorize(
                ScanUiState.Success(contradictoryReputation),
                url,
                url,
                confirmationGranted = false
            ).allowed
        )
        assertFalse(
            BrowserLaunchGate.authorize(
                ScanUiState.Success(contradictoryReputation),
                url,
                url,
                confirmationGranted = true
            ).allowed
        )

        // Case 2: risk_decision says NO_KNOWN_THREAT_DETECTED, threat_intel provider says known_malicious
        val contradictoryProvider = gson.fromJson(
            """
                {
                    "scan_id": "m020d-contra-2",
                    "original_url": "$url",
                    "verdict": "no_known_threat",
                    "threat_intel": {
                        "summary_verdict": "known_malicious",
                        "providers": [
                            {"provider_id": "virustotal", "status": "queried", "verdict": "known_malicious"}
                        ]
                    },
                    "risk_decision": {
                        "decision": "NO_KNOWN_THREAT_DETECTED",
                        "risk_score": 5
                    }
                }
            """.trimIndent(),
            ScanResponse::class.java
        )
        assertEquals(RiskClassification.CONFIRMED_MALICIOUS, contradictoryProvider.effectiveDecision.classification)
        assertFalse(
            BrowserLaunchGate.authorize(
                ScanUiState.Success(contradictoryProvider),
                url,
                url,
                confirmationGranted = true
            ).allowed
        )
    }

    @Test
    fun testHttpErrorLogFormatterNeverIncludesSensitiveBodyOrSecrets() {
        val log422 = ScanRepository.formatSafeHttpErrorLog(422)
        assertTrue(log422.contains("422"))
        assertTrue(log422.contains("client_validation_error"))
        assertFalse(log422.contains("token="))

        val log500 = ScanRepository.formatSafeHttpErrorLog(500)
        assertTrue(log500.contains("500"))
        assertTrue(log500.contains("server_error"))

        val log403 = ScanRepository.formatSafeHttpErrorLog(403)
        assertTrue(log403.contains("403"))
        assertTrue(log403.contains("auth_error"))
    }

    @Test
    fun testHeuristicOnlyAndUnverifiedLegacyResponsesRequireConfirmationAndNeverClaimVerifiedClean() {
        val targetUrl = "https://example.com/path"
        val fixedNowMs = java.time.Instant.parse("2026-12-16T10:00:00Z").toEpochMilli()

        // 1. Missing reputation
        val missingRep = gson.fromJson(
            """{"scan_id": "c2a-1", "original_url": "$targetUrl", "verdict": "no_known_threat", "risk_score": 0}""",
            ScanResponse::class.java
        )
        assertEquals(RiskClassification.UNKNOWN, resolveEffectiveDecision(missingRep) { fixedNowMs }.classification)
        assertFalse(missingRep.hasVerifiedCleanReputation(fixedNowMs))
        val gateMissing = BrowserLaunchGate.authorize(ScanUiState.Success(missingRep), targetUrl, targetUrl, confirmationGranted = false)
        assertFalse(gateMissing.allowed)
        assertTrue(gateMissing.requiresExplicitConfirmation)
        assertTrue(BrowserLaunchGate.authorize(ScanUiState.Success(missingRep), targetUrl, targetUrl, confirmationGranted = true).allowed)

        // 2. Unconfigured reputation
        val notConfigured = gson.fromJson(
            """
                {
                    "scan_id": "c2a-2",
                    "original_url": "$targetUrl",
                    "verdict": "no_known_threat",
                    "risk_score": 0,
                    "reputation": {"provider_status": "not_configured", "reputation": "unknown", "source": "none", "cached": false}
                }
            """.trimIndent(),
            ScanResponse::class.java
        )
        assertEquals(RiskClassification.UNKNOWN, resolveEffectiveDecision(notConfigured) { fixedNowMs }.classification)
        assertFalse(BrowserLaunchGate.authorize(ScanUiState.Success(notConfigured), targetUrl, targetUrl, confirmationGranted = false).allowed)

        // 3. Unknown reputation from queried provider (e.g. VT 404 or PhishTank unverified)
        val unknownRep = gson.fromJson(
            """
                {
                    "scan_id": "c2a-3",
                    "original_url": "$targetUrl",
                    "verdict": "no_known_threat",
                    "risk_score": 0,
                    "reputation": {"provider_status": "queried", "reputation": "unknown", "source": "virustotal", "cached": false, "checked_at": "2026-12-16T09:59:00Z"}
                }
            """.trimIndent(),
            ScanResponse::class.java
        )
        assertEquals(RiskClassification.UNKNOWN, resolveEffectiveDecision(unknownRep) { fixedNowMs }.classification)

        // 4. Incomplete or partial threat_intel must NOT yield NO_KNOWN_THREAT_DETECTED
        val incompleteThreatIntel = gson.fromJson(
            """
                {
                    "scan_id": "c2a-4",
                    "original_url": "$targetUrl",
                    "verdict": "no_known_threat",
                    "risk_score": 0,
                    "threat_intel": {
                        "summary_verdict": "no_known_threat_by_all_enabled",
                        "completeness": {"enabled": 2, "answered": 1, "complete": false},
                        "providers": [{"provider_id": "safebrowsing", "status": "queried", "verdict": "no_known_threat"}]
                    }
                }
            """.trimIndent(),
            ScanResponse::class.java
        )
        assertEquals(RiskClassification.UNKNOWN, resolveEffectiveDecision(incompleteThreatIntel) { fixedNowMs }.classification)

        // 5. Complete threat_intel cleanly verifies -> NO_KNOWN_THREAT_DETECTED
        val completeThreatIntel = gson.fromJson(
            """
                {
                    "scan_id": "c2a-5",
                    "original_url": "$targetUrl",
                    "verdict": "no_known_threat",
                    "risk_score": 0,
                    "threat_intel": {
                        "summary_verdict": "no_known_threat_by_all_enabled",
                        "completeness": {"enabled": 1, "answered": 1, "complete": true},
                        "providers": [{"provider_id": "safebrowsing", "status": "queried", "verdict": "no_known_threat"}]
                    }
                }
            """.trimIndent(),
            ScanResponse::class.java
        )
        assertEquals(RiskClassification.NO_KNOWN_THREAT_DETECTED, resolveEffectiveDecision(completeThreatIntel) { fixedNowMs }.classification)
        assertTrue(BrowserLaunchGate.authorize(ScanUiState.Success(completeThreatIntel), targetUrl, targetUrl, confirmationGranted = false).allowed)

        // 6. Fresh cached clean reputation (< 1h TTL) vs Expired cached clean reputation (> 1h TTL) & undated cache
        val freshCached = gson.fromJson(
            """
                {
                    "scan_id": "c2a-6a",
                    "original_url": "$targetUrl",
                    "verdict": "no_known_threat",
                    "risk_score": 0,
                    "reputation": {"provider_status": "cached", "reputation": "no_known_threat", "source": "safebrowsing", "cached": true, "checked_at": "2026-12-16T09:30:00Z"}
                }
            """.trimIndent(),
            ScanResponse::class.java
        )
        assertEquals(RiskClassification.NO_KNOWN_THREAT_DETECTED, resolveEffectiveDecision(freshCached) { fixedNowMs }.classification)

        val expiredCached = gson.fromJson(
            """
                {
                    "scan_id": "c2a-6b",
                    "original_url": "$targetUrl",
                    "verdict": "no_known_threat",
                    "risk_score": 0,
                    "reputation": {"provider_status": "cached", "reputation": "no_known_threat", "source": "safebrowsing", "cached": true, "checked_at": "2026-12-16T08:00:00Z"}
                }
            """.trimIndent(),
            ScanResponse::class.java
        )
        assertFalse(expiredCached.hasVerifiedCleanReputation(fixedNowMs))
        assertEquals(RiskClassification.UNKNOWN, resolveEffectiveDecision(expiredCached) { fixedNowMs }.classification)

        val undatedCached = gson.fromJson(
            """
                {
                    "scan_id": "c2a-6c",
                    "original_url": "$targetUrl",
                    "verdict": "no_known_threat",
                    "risk_score": 0,
                    "reputation": {"provider_status": "cached", "reputation": "no_known_threat", "source": "safebrowsing", "cached": true}
                }
            """.trimIndent(),
            ScanResponse::class.java
        )
        assertFalse(undatedCached.hasVerifiedCleanReputation(fixedNowMs))
        assertEquals(RiskClassification.UNKNOWN, resolveEffectiveDecision(undatedCached) { fixedNowMs }.classification)

        // 7. Malicious blocked even with confirmationGranted = true; scan errors remain fail closed
        val maliciousResp = gson.fromJson(
            """{"scan_id": "c2a-7", "original_url": "$targetUrl", "risk_decision": {"decision": "CONFIRMED_MALICIOUS", "risk_score": 100}}""",
            ScanResponse::class.java
        )
        assertFalse(BrowserLaunchGate.authorize(ScanUiState.Success(maliciousResp), targetUrl, targetUrl, confirmationGranted = true).allowed)
        assertFalse(BrowserLaunchGate.authorize(ScanUiState.Error("Network error", null), targetUrl, targetUrl, confirmationGranted = true).allowed)

        // 8. Malformed timestamps and >5-minute future timestamps on cached reputation fail closed
        for (badTs in listOf("not-a-timestamp", "2026-13-99T00:00:00Z", "", "2026-12-16T10:06:00Z", "2026-12-16T11:30:00Z")) {
            val badCached = gson.fromJson(
                """
                    {
                        "scan_id": "c2a-8",
                        "original_url": "$targetUrl",
                        "verdict": "no_known_threat",
                        "risk_score": 0,
                        "reputation": {"provider_status": "cached", "reputation": "no_known_threat", "source": "safebrowsing", "cached": true, "checked_at": "$badTs"}
                    }
                """.trimIndent(),
                ScanResponse::class.java
            )
            assertFalse("Expected unverified for timestamp '$badTs'", badCached.hasVerifiedCleanReputation(fixedNowMs))
            assertEquals("Expected UNKNOWN for timestamp '$badTs'", RiskClassification.UNKNOWN, resolveEffectiveDecision(badCached) { fixedNowMs }.classification)
        }

        // Minor clock skew within 5 minutes (+2m) remains valid for fresh cache
        val minorSkewCached = gson.fromJson(
            """
                {
                    "scan_id": "c2a-8-skew-ok",
                    "original_url": "$targetUrl",
                    "verdict": "no_known_threat",
                    "risk_score": 0,
                    "reputation": {"provider_status": "cached", "reputation": "no_known_threat", "source": "safebrowsing", "cached": true, "checked_at": "2026-12-16T10:02:00Z"}
                }
            """.trimIndent(),
            ScanResponse::class.java
        )
        assertTrue(minorSkewCached.hasVerifiedCleanReputation(fixedNowMs))
        assertEquals(RiskClassification.NO_KNOWN_THREAT_DETECTED, resolveEffectiveDecision(minorSkewCached) { fixedNowMs }.classification)

        // 9. Empty or insufficient threat_intel providers & omitted completeness counts fail closed
        val emptyProviders = gson.fromJson(
            """
                {
                    "scan_id": "c2a-9a",
                    "original_url": "$targetUrl",
                    "verdict": "no_known_threat",
                    "risk_score": 0,
                    "threat_intel": {
                        "summary_verdict": "no_known_threat_by_all_enabled",
                        "completeness": {"complete": true},
                        "providers": []
                    }
                }
            """.trimIndent(),
            ScanResponse::class.java
        )
        assertFalse(emptyProviders.hasVerifiedCleanReputation(fixedNowMs))
        assertEquals(RiskClassification.UNKNOWN, resolveEffectiveDecision(emptyProviders) { fixedNowMs }.classification)

        val mismatchedCountProviders = gson.fromJson(
            """
                {
                    "scan_id": "c2a-9b",
                    "original_url": "$targetUrl",
                    "verdict": "no_known_threat",
                    "risk_score": 0,
                    "threat_intel": {
                        "summary_verdict": "no_known_threat_by_all_enabled",
                        "completeness": {"enabled": 2, "answered": 2, "complete": true},
                        "providers": [{"provider_id": "safebrowsing", "status": "queried", "verdict": "no_known_threat"}]
                    }
                }
            """.trimIndent(),
            ScanResponse::class.java
        )
        assertFalse(mismatchedCountProviders.hasVerifiedCleanReputation(fixedNowMs))
        assertEquals(RiskClassification.UNKNOWN, resolveEffectiveDecision(mismatchedCountProviders) { fixedNowMs }.classification)

        val expiredCachedProviderItem = gson.fromJson(
            """
                {
                    "scan_id": "c2a-9c",
                    "original_url": "$targetUrl",
                    "verdict": "no_known_threat",
                    "risk_score": 0,
                    "threat_intel": {
                        "summary_verdict": "no_known_threat_by_all_enabled",
                        "completeness": {"enabled": 1, "answered": 1, "complete": true},
                        "providers": [{"provider_id": "safebrowsing", "status": "cached", "verdict": "no_known_threat", "cached": true, "checked_at": "2026-12-16T08:00:00Z"}]
                    }
                }
            """.trimIndent(),
            ScanResponse::class.java
        )
        assertFalse(expiredCachedProviderItem.hasVerifiedCleanReputation(fixedNowMs))
        assertEquals(RiskClassification.UNKNOWN, resolveEffectiveDecision(expiredCachedProviderItem) { fixedNowMs }.classification)

        // 10. Contradictory or unrecognized legacy reputation values fail closed even when threat_intel claims clean
        for ((repStatus, repVal) in listOf(
            "queried" to "suspicious",
            "queried" to "garbage_verdict",
            "queried" to "",
            "unexpected_status" to "no_known_threat"
        )) {
            val contradictoryLegacy = gson.fromJson(
                """
                    {
                        "scan_id": "c2a-10",
                        "original_url": "$targetUrl",
                        "verdict": "no_known_threat",
                        "risk_score": 0,
                        "reputation": {"provider_status": "$repStatus", "reputation": "$repVal", "source": "safebrowsing", "cached": false},
                        "threat_intel": {
                            "summary_verdict": "no_known_threat_by_all_enabled",
                            "completeness": {"enabled": 1, "answered": 1, "complete": true},
                            "providers": [{"provider_id": "safebrowsing", "status": "queried", "verdict": "no_known_threat"}]
                        }
                    }
                """.trimIndent(),
                ScanResponse::class.java
            )
            assertFalse("Expected rejection for $repStatus / $repVal", contradictoryLegacy.hasVerifiedCleanReputation(fixedNowMs))
            assertEquals(RiskClassification.UNKNOWN, resolveEffectiveDecision(contradictoryLegacy) { fixedNowMs }.classification)
        }
    }
}
