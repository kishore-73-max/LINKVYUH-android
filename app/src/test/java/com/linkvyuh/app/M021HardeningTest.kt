package com.linkvyuh.app

import com.google.gson.Gson
import com.linkvyuh.app.config.BackendConfig
import com.linkvyuh.app.domain.BrowserLaunchGate
import com.linkvyuh.app.domain.LinkValidator
import com.linkvyuh.app.domain.UrlPreValidationResult
import com.linkvyuh.app.model.ScanUiState
import com.linkvyuh.app.network.ApiClient
import com.linkvyuh.app.network.NetworkResult
import com.linkvyuh.app.network.ScanRepository
import com.linkvyuh.app.network.models.RiskClassification
import com.linkvyuh.app.network.models.ScanRequest
import com.linkvyuh.app.network.models.ScanResponse
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

class M021HardeningTest {

    private val gson = Gson()

    private fun resolveAppFile(relativePath: String): File {
        val candidates = listOf(
            File(relativePath),
            File("app", relativePath)
        )
        return candidates.firstOrNull { it.exists() }
            ?: error("Could not locate $relativePath from working directory ${System.getProperty("user.dir")}")
    }

    @Test
    fun testDebugVsReleaseBackendUrlSeparationAndFailClosedValidation() {
        // Debug retains local URL, emulator preset, and SharedPreferences override
        assertTrue(BackendConfig.isBackendOverrideAllowed(isDebug = true, allowOverrideFlag = true))
        assertEquals(
            "http://192.168.10.4:8000/",
            BackendConfig.resolveEffectiveBaseUrl(
                storedPref = null,
                defaultBackendUrl = "http://192.168.10.4:8000",
                isDebug = true,
                allowOverrideFlag = true
            )
        )
        assertEquals(
            "http://192.168.10.99:8000/",
            BackendConfig.resolveEffectiveBaseUrl(
                storedPref = "192.168.10.99:8000",
                defaultBackendUrl = "http://192.168.10.4:8000",
                isDebug = true,
                allowOverrideFlag = true
            )
        )

        // Release disables override controls completely and ignores dev SharedPreferences
        assertFalse(BackendConfig.isBackendOverrideAllowed(isDebug = false, allowOverrideFlag = false))
        assertFalse(BackendConfig.isBackendOverrideAllowed(isDebug = false, allowOverrideFlag = true))
        assertEquals(
            "https://api.linkvyuh.example/",
            BackendConfig.resolveEffectiveBaseUrl(
                storedPref = "http://192.168.10.4:8000/",
                defaultBackendUrl = "https://api.linkvyuh.example",
                isDebug = false,
                allowOverrideFlag = false
            )
        )

        // Release rejects blank, HTTP, LAN, emulator, loopback, malformed, and credentialed URLs
        val invalidReleaseCandidates = listOf(
            "",
            "   ",
            "http://api.linkvyuh.example",
            "https://192.168.10.4:8000",
            "https://10.0.2.2:8000",
            "https://127.0.0.1:8000",
            "https://localhost:8000",
            "https://10.0.0.5:8000",
            "https://172.16.0.10:8000",
            "https://user:pass@api.linkvyuh.example",
            "not-a-valid-url"
        )
        for (bad in invalidReleaseCandidates) {
            assertNull("Expected null for invalid release URL: $bad", BackendConfig.validateReleaseHttpsUrl(bad))
            assertEquals(
                "",
                BackendConfig.resolveEffectiveBaseUrl(
                    storedPref = "http://192.168.10.4:8000/",
                    defaultBackendUrl = bad,
                    isDebug = false,
                    allowOverrideFlag = false
                )
            )
        }
    }

    @Test
    fun testBuildVariantConfigAndApiClientLoggingAndReleaseUrlGuard() {
        // Logging disabled cleanly when isDebug=false
        assertFalse(ApiClient.isLoggingEnabled(isDebug = false))
        assertTrue(ApiClient.isLoggingEnabled(isDebug = true))

        val releaseClient = ApiClient.createOkHttpClient(enableAndroidLogging = false)
        assertTrue(releaseClient.interceptors.isEmpty())

        val debugClient = ApiClient.createOkHttpClient(enableAndroidLogging = true)
        assertEquals(2, debugClient.interceptors.size)

        // Release service resolver rejects empty or HTTP URLs fail-closed
        val rejected = listOf(null, "", "http://api.linkvyuh.example", "https://192.168.10.4:8000")
        for (bad in rejected) {
            var threw = false
            try {
                ApiClient.resolveServiceBaseUrlOrThrow(bad, isDebug = false)
            } catch (_: IllegalStateException) {
                threw = true
            }
            assertTrue("Expected IllegalStateException for release URL '$bad'", threw)
        }
        assertEquals(
            "https://api.linkvyuh.example/",
            ApiClient.resolveServiceBaseUrlOrThrow("https://api.linkvyuh.example", isDebug = false)
        )

        // Verify current BuildConfig matches active build variant contract
        if (BuildConfig.DEBUG) {
            assertTrue(BuildConfig.ALLOW_BACKEND_OVERRIDE)
            assertTrue(BuildConfig.DEFAULT_BACKEND_URL.startsWith("http://"))
        } else {
            assertFalse(BuildConfig.ALLOW_BACKEND_OVERRIDE)
            assertFalse(BuildConfig.DEFAULT_BACKEND_URL.contains("192.168.10.4"))
            assertFalse(BuildConfig.DEFAULT_BACKEND_URL.contains("10.0.2.2"))
            assertFalse(BuildConfig.DEFAULT_BACKEND_URL.startsWith("http://", ignoreCase = true))
        }
    }

    @Test
    fun testLinkValidatorHttpHttpsAndExactLengthAndUnicodeBoundaries() {
        val prefix = "https://example.com/"
        val exact2048 = prefix + "a".repeat(2048 - prefix.length)
        val over2049 = prefix + "b".repeat(2049 - prefix.length)

        assertEquals(2048, exact2048.codePointCount(0, exact2048.length))
        assertEquals(2049, over2049.codePointCount(0, over2049.length))

        val res2048 = LinkValidator.validateRawUrlInput(exact2048)
        assertTrue(res2048 is UrlPreValidationResult.Valid)
        assertEquals(exact2048, (res2048 as UrlPreValidationResult.Valid).cleanedUrl)

        val res2049 = LinkValidator.validateRawUrlInput(over2049)
        assertTrue(res2049 is UrlPreValidationResult.Invalid)
        assertNull((res2049 as UrlPreValidationResult.Invalid).rawInputPreview)

        // > 4096 raw padded input rejected before processing and omitted from preview
        val paddedOver4096 = " ".repeat(4000) + "https://example.com/" + " ".repeat(100)
        assertTrue(paddedOver4096.codePointCount(0, paddedOver4096.length) > 4096)
        val resPadded = LinkValidator.validateRawUrlInput(paddedOver4096)
        assertTrue(resPadded is UrlPreValidationResult.Invalid)
        assertNull((resPadded as UrlPreValidationResult.Invalid).rawInputPreview)

        // Unicode code-point parity: astral emoji takes 2 UTF-16 Chars but 1 Unicode code point (like Python len())
        val emoji = "\uD83D\uDE80"
        val exact2048Unicode = prefix + emoji.repeat(2048 - prefix.length)
        assertEquals(2048, exact2048Unicode.codePointCount(0, exact2048Unicode.length))
        assertTrue(exact2048Unicode.length > 2048)
        assertTrue(LinkValidator.validateRawUrlInput(exact2048Unicode) is UrlPreValidationResult.Valid)

        val over2049Unicode = prefix + emoji.repeat(2049 - prefix.length)
        assertEquals(2049, over2049Unicode.codePointCount(0, over2049Unicode.length))
        val resUnicodeOver = LinkValidator.validateRawUrlInput(over2049Unicode)
        assertTrue(resUnicodeOver is UrlPreValidationResult.Invalid)
        assertNull((resUnicodeOver as UrlPreValidationResult.Invalid).rawInputPreview)

        // Preserves full HTTP/HTTPS target URL with query string and fragment for backend/browser
        val fullTarget = "http://user:pw@example.org:8080/login?token=CANARY_QP#CANARY_FRAG"
        val validTarget = LinkValidator.validateRawUrlInput(fullTarget)
        assertTrue(validTarget is UrlPreValidationResult.Valid)
        assertEquals(fullTarget, (validTarget as UrlPreValidationResult.Valid).cleanedUrl)

        // Unsupported schemes still rejected
        assertTrue(LinkValidator.validateRawUrlInput("javascript:alert(1)") is UrlPreValidationResult.UnsupportedScheme)
        assertTrue(LinkValidator.validateRawUrlInput("file:///etc/passwd") is UrlPreValidationResult.UnsupportedScheme)
    }

    @Test
    fun testBrowserLaunchGateAndGsonSchemaCompatibilityPreserved() {
        val targetUrl = "https://target.example.com/path?a=1#frag"
        val fullJson = """
            {
                "scan_id": "m021c-r8-1",
                "original_url": "$targetUrl",
                "verdict": "suspicious",
                "risk_score": 65,
                "detected_signals": [
                    {"rule": "deceptive_brand_pattern", "severity": "high", "score": 30, "description": "Match."}
                ],
                "explanation": "Suspicious indicators detected.",
                "scanned_at": "2026-12-11T05:00:00+00:00",
                "url": "$targetUrl",
                "status": "completed",
                "risk_level": "suspicious",
                "message": "Suspicious indicators detected.",
                "threat_intel": {
                    "summary_verdict": "unknown",
                    "completeness": {"enabled": 1, "answered": 1, "complete": true},
                    "providers": [{"provider_id": "safe_browsing", "status": "queried", "verdict": "no_known_threat", "cached": false}]
                },
                "risk_decision": {
                    "decision": "SUSPICIOUS",
                    "risk_score": 65,
                    "risk_band": "high",
                    "confidence": "medium",
                    "scan_mode": "DEEP",
                    "coverage": {"url_structure": "collected", "reputation": "collected", "fetch_and_redirects": "collected", "content_analysis": "collected", "static_scan": "collected"},
                    "gaps": [],
                    "factors": [{"rule_id": "url_brand", "group": "url", "points": 30, "summary": "Brand pattern"}],
                    "headline": "Suspicious indicators found",
                    "reasons": ["Query parameters were omitted from external threat lookup; path/host coverage only."],
                    "decision_path": "score_threshold",
                    "engine_version": "m018"
                },
                "deep_inspection": {
                    "status": "INSPECTED",
                    "evidence_complete": true,
                    "analysis_complete": true,
                    "analysis_limit_reached": false,
                    "static_scan_complete": true,
                    "score_reliable": true,
                    "url_fingerprint": "abcd1234",
                    "http_status": 200,
                    "http_error": false,
                    "truncated": false,
                    "redirect_count": 0,
                    "chain_status": "NO_REDIRECT",
                    "content_risk_score": 35,
                    "analysis_status": "completed",
                    "errors": [],
                    "timings_ms": {"fetch": 110.5, "worker": 42.0, "total": 165.0}
                }
            }
        """.trimIndent()

        val serializedReq = gson.toJson(ScanRequest(url = targetUrl))
        val roundTripReq = gson.fromJson(serializedReq, ScanRequest::class.java)
        assertEquals(targetUrl, roundTripReq.url)

        val parsed = gson.fromJson(fullJson, ScanResponse::class.java)
        assertNotNull(parsed)
        assertEquals("m021c-r8-1", parsed.scanId)
        assertEquals(targetUrl, parsed.originalUrl)
        assertEquals(RiskClassification.SUSPICIOUS, parsed.effectiveDecision.classification)
        assertEquals(65, parsed.effectiveRiskScore)
        assertEquals("INSPECTED", parsed.deepInspection?.status)
        assertEquals(1, parsed.threatIntel?.safeProviders?.size)
        assertEquals(1, parsed.detectedSignals.size)

        // Browser gate still blocks without explicit confirmation and never auto-opens
        assertFalse(BrowserLaunchGate.authorize(ScanUiState.Loading, targetUrl, targetUrl, confirmationGranted = false).allowed)
        assertFalse(BrowserLaunchGate.authorize(ScanUiState.Success(parsed), targetUrl, targetUrl, confirmationGranted = false).allowed)
        assertTrue(BrowserLaunchGate.authorize(ScanUiState.Success(parsed), targetUrl, targetUrl, confirmationGranted = true).allowed)
    }

    @Test
    fun testManifestNetworkSecurityBackupAndDebugMergerConfiguration() {
        val mainManifest = resolveAppFile("src/main/AndroidManifest.xml").readText()
        val debugManifest = resolveAppFile("src/debug/AndroidManifest.xml").readText()
        val releaseNsc = resolveAppFile("src/main/res/xml/network_security_config.xml").readText()
        val debugNsc = resolveAppFile("src/debug/res/xml/network_security_config.xml").readText()
        val backupRules = resolveAppFile("src/main/res/xml/backup_rules.xml").readText()
        val dataExtraction = resolveAppFile("src/main/res/xml/data_extraction_rules.xml").readText()
        val keepRules = resolveAppFile("src/main/keepRules/rules.keep").readText()

        // Main/release manifest disables backup & cleartext and binds networkSecurityConfig
        assertTrue(mainManifest.contains("android:allowBackup=\"false\""))
        assertTrue(mainManifest.contains("android:usesCleartextTraffic=\"false\""))
        assertTrue(mainManifest.contains("android:networkSecurityConfig=\"@xml/network_security_config\""))

        // Debug manifest overrides usesCleartextTraffic cleanly using tools:replace
        assertTrue(debugManifest.contains("android:usesCleartextTraffic=\"true\""))
        assertTrue(debugManifest.contains("tools:replace=\"android:usesCleartextTraffic,android:networkSecurityConfig\""))

        // Release NSC bans cleartext & omits user CAs; debug NSC preserves dev local HTTP
        assertTrue(releaseNsc.contains("cleartextTrafficPermitted=\"false\""))
        assertTrue(releaseNsc.contains("<certificates src=\"system\" />"))
        assertFalse(releaseNsc.contains("<certificates src=\"user\" />"))
        assertTrue(debugNsc.contains("cleartextTrafficPermitted=\"true\""))

        // Backup XMLs exclude backend prefs
        assertTrue(backupRules.contains("linkvyuh_backend_prefs.xml"))
        assertTrue(dataExtraction.contains("linkvyuh_backend_prefs.xml"))

        // Targeted R8 rules preserve Gson models & Retrofit interface/methods without shrinking
        assertTrue(keepRules.contains("com.linkvyuh.app.network.models.**"))
        assertTrue(keepRules.contains("com.linkvyuh.app.network.LinkvyuhApiService"))
        assertTrue(keepRules.contains("@retrofit2.http.* <methods>;"))
        assertTrue(keepRules.contains("RuntimeVisibleParameterAnnotations"))
        assertTrue(keepRules.contains("Signature"))
        assertFalse(keepRules.contains("allowshrinking"))

        // Blank release backend URL fails closed with recoverable NetworkResult.Error before Retrofit construction
        val releaseResolved = BackendConfig.resolveEffectiveBaseUrl(
            storedPref = "http://192.168.10.4:8000/",
            defaultBackendUrl = "",
            isDebug = false,
            allowOverrideFlag = false
        )
        val failClosedError = ScanRepository.unconfiguredServiceErrorOrNull(releaseResolved)
        assertNotNull(failClosedError)
        assertTrue(failClosedError is NetworkResult.Error)
        assertNotNull(ScanRepository.unconfiguredServiceErrorOrNull(null))
        assertNull(ScanRepository.unconfiguredServiceErrorOrNull("https://api.linkvyuh.example/"))
    }
}
