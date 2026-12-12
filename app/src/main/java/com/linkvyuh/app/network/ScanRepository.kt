package com.linkvyuh.app.network

import android.content.Context
import android.util.Log
import com.google.gson.JsonParser
import com.linkvyuh.app.BuildConfig
import com.linkvyuh.app.config.BackendConfig
import com.linkvyuh.app.network.models.ScanRequest
import com.linkvyuh.app.network.models.ScanResponse
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.IOException
import java.net.ConnectException
import java.net.SocketTimeoutException
import java.net.UnknownHostException

/**
 * Repository responsible for executing URL scan requests against the backend.
 * Validates parsed payloads defensively and masks URL query/userinfo values in Logcat.
 * Never logs raw HTTP error bodies, submitted URLs, query strings, or secrets.
 */
class ScanRepository(private val context: Context) {

    companion object {
        private const val TAG = "LINKVYUH-Network"

        /**
         * Validates required backend scan identity fields so missing or explicit-null
         * identities fail closed with a clear diagnostic message instead of crashing or proceeding.
         */
        fun validateScanPayload(body: ScanResponse?): String? {
            if (body == null) {
                return "Backend returned an empty scan payload."
            }
            if (!body.hasRequiredIdentity) {
                return "Backend returned an incomplete scan payload (missing scan identifier or target URL)."
            }
            return null
        }

        /**
         * Builds a safe Logcat diagnostic string for HTTP errors without logging raw error bodies.
         */
        fun formatSafeHttpErrorLog(statusCode: Int): String {
            val category = when (statusCode) {
                400, 422 -> "client_validation_error"
                401, 403 -> "auth_error"
                404 -> "endpoint_not_found"
                429 -> "rate_limited"
                in 500..599 -> "server_error"
                else -> "http_error"
            }
            return "Backend HTTP error: status=$statusCode category=$category"
        }

        fun unconfiguredServiceErrorOrNull(validatedBaseUrl: String?): NetworkResult.Error? {
            return if (validatedBaseUrl.isNullOrBlank()) {
                NetworkResult.Error("Security verification service is not configured for this build.")
            } else {
                null
            }
        }
    }

    suspend fun submitScan(url: String): NetworkResult<ScanResponse> = withContext(Dispatchers.IO) {
        val baseUrl = BackendConfig.getValidatedBaseUrlOrNull(context)
        val unconfiguredError = unconfiguredServiceErrorOrNull(baseUrl)
        if (unconfiguredError != null || baseUrl == null) {
            if (BuildConfig.DEBUG) {
                Log.w(TAG, "Backend URL is not configured securely; failing closed.")
            }
            return@withContext unconfiguredError
                ?: NetworkResult.Error("Security verification service is not configured for this build.")
        }
        val fullEndpoint = "${baseUrl.trimEnd('/')}/api/v1/scan"
        if (BuildConfig.DEBUG) {
            val sanitizedLogUrl = sanitizeUrlForLogging(url)
            Log.i(TAG, "Submitting URL to backend endpoint (POST $fullEndpoint): '$sanitizedLogUrl'")
        }

        try {
            val apiService = ApiClient.getService(context)
            val response = apiService.submitScan(ScanRequest(url = url))

            if (BuildConfig.DEBUG) {
                Log.i(TAG, "Backend HTTP response: code=${response.code()} message=${response.message()}")
            }

            if (response.isSuccessful) {
                val body = response.body()
                val validationError = validateScanPayload(body)
                if (validationError != null || body == null) {
                    if (BuildConfig.DEBUG) {
                        Log.w(TAG, "Backend returned invalid scan identity on HTTP ${response.code()}; failing closed.")
                    }
                    return@withContext NetworkResult.Error(
                        validationError ?: "Backend returned an empty scan payload.",
                        response.code()
                    )
                }
                if (BuildConfig.DEBUG) {
                    val resolved = body.effectiveDecision
                    Log.i(
                        TAG,
                        "Backend scan succeeded: scan_id=${body.scanId}, decision=${resolved.classification}, score=${body.effectiveRiskScore}, deep=${resolved.hasDeepInspection}"
                    )
                }
                NetworkResult.Success(body)
            } else {
                if (BuildConfig.DEBUG) {
                    Log.w(TAG, formatSafeHttpErrorLog(response.code()))
                }
                val errorBodyStr = try {
                    response.errorBody()?.string()
                } catch (_: Exception) {
                    null
                }
                val parsedDetail = parseErrorDetail(errorBodyStr)
                    ?.takeIf { !it.contains("http://", ignoreCase = true) && !it.contains("https://", ignoreCase = true) }
                val errorMessage = parsedDetail ?: if (BuildConfig.DEBUG) {
                    "Backend returned HTTP ${response.code()}: ${response.message()}"
                } else {
                    "Security verification failed (HTTP ${response.code()}). Please retry."
                }
                NetworkResult.Error(errorMessage, response.code())
            }
        } catch (e: SocketTimeoutException) {
            val timeoutMsg = e.message ?: ""
            val isConnectTimeout = timeoutMsg.contains("connect", ignoreCase = true) ||
                    timeoutMsg.contains("failed to connect", ignoreCase = true)
            if (BuildConfig.DEBUG) {
                Log.e(
                    TAG,
                    "SocketTimeoutException on POST $fullEndpoint (isConnectTimeout=$isConnectTimeout)"
                )
            } else {
                Log.e(TAG, "Scan connection timed out (connectTimeout=$isConnectTimeout)")
            }
            val diagnosticMessage = if (BuildConfig.DEBUG) {
                if (isConnectTimeout) {
                    "Connection timed out after ${ApiClient.CONNECT_TIMEOUT_SECONDS}s trying to reach $baseUrl. Check that FastAPI is running and port 8000 is reachable."
                } else {
                    "Deep inspection or backend scan timed out before completing (read limit ${ApiClient.READ_TIMEOUT_SECONDS}s, call limit ${ApiClient.CALL_TIMEOUT_SECONDS}s). The link has not been cleared."
                }
            } else {
                if (isConnectTimeout) {
                    "Connection timed out while contacting the security verification service. Please check your connection and retry."
                } else {
                    "Security scan timed out before completing. The link has not been cleared."
                }
            }
            NetworkResult.NetworkFailure(diagnosticMessage, e)
        } catch (e: ConnectException) {
            if (BuildConfig.DEBUG) {
                Log.e(TAG, "ConnectException reaching POST $fullEndpoint")
            } else {
                Log.e(TAG, "Unable to connect to security verification service")
            }
            val msg = if (BuildConfig.DEBUG) {
                "Connection refused at $baseUrl. Start the backend server before retrying."
            } else {
                "Unable to connect to the security verification service. Please retry."
            }
            NetworkResult.NetworkFailure(msg, e)
        } catch (e: UnknownHostException) {
            if (BuildConfig.DEBUG) {
                Log.e(TAG, "UnknownHostException resolving backend host for $fullEndpoint")
            } else {
                Log.e(TAG, "Unable to resolve security verification host")
            }
            val msg = if (BuildConfig.DEBUG) {
                "Unable to resolve backend host ($baseUrl). Check the configured server URL."
            } else {
                "Unable to reach the security verification service. Please check your internet connection and retry."
            }
            NetworkResult.NetworkFailure(msg, e)
        } catch (e: com.google.gson.JsonSyntaxException) {
            if (BuildConfig.DEBUG) {
                Log.e(TAG, "JsonSyntaxException on POST $fullEndpoint: malformed response payload")
            } else {
                Log.e(TAG, "Malformed security verification payload")
            }
            NetworkResult.NetworkFailure(
                "Backend response could not be parsed (malformed JSON). Failing closed.",
                e
            )
        } catch (e: IOException) {
            val isCallTimeout = (e.message ?: "").contains("timeout", ignoreCase = true)
            if (BuildConfig.DEBUG) {
                Log.e(TAG, "IOException on POST $fullEndpoint (timeout=$isCallTimeout)")
            } else {
                Log.e(TAG, "Network I/O error communicating with verification service (timeout=$isCallTimeout)")
            }
            val msg = if (isCallTimeout) {
                "Scan request exceeded the ${ApiClient.CALL_TIMEOUT_SECONDS}s overall timeout budget. Please retry."
            } else {
                "Network error while contacting the security verification service. Please retry."
            }
            NetworkResult.NetworkFailure(msg, e)
        } catch (e: Exception) {
            if (BuildConfig.DEBUG) {
                Log.e(TAG, "Unexpected exception [${e.javaClass.simpleName}] on POST $fullEndpoint")
            } else {
                Log.e(TAG, "Unexpected verification failure [${e.javaClass.simpleName}]")
            }
            NetworkResult.NetworkFailure(
                "Unable to complete security scan safely. Please retry.",
                e
            )
        }
    }

    /**
     * Sanitizes a URL for secure logging by stripping credentials and masking query/fragment data.
     */
    fun sanitizeUrlForLogging(rawUrl: String): String {
        return try {
            val uri = android.net.Uri.parse(rawUrl.trim())
            val scheme = uri.scheme ?: "http"
            val host = uri.host ?: "unknown_host"
            val port = if (uri.port != -1 && uri.port != 80 && uri.port != 443) ":${uri.port}" else ""
            val path = uri.path ?: ""
            val queryMask = if (!uri.query.isNullOrBlank()) "?***" else ""
            "$scheme://$host$port$path$queryMask"
        } catch (_: Exception) {
            "[malformed_url]"
        }
    }

    private fun parseErrorDetail(errorJson: String?): String? {
        if (errorJson.isNullOrBlank()) return null
        return try {
            val jsonElement = JsonParser.parseString(errorJson)
            if (jsonElement.isJsonObject) {
                val obj = jsonElement.asJsonObject
                if (obj.has("detail")) {
                    val detail = obj.get("detail")
                    if (detail.isJsonPrimitive) {
                        return detail.asString
                    } else if (detail.isJsonArray) {
                        val arr = detail.asJsonArray
                        val firstMsg = arr.firstOrNull()?.asJsonObject?.get("msg")?.asString
                        if (!firstMsg.isNullOrBlank()) return firstMsg
                    }
                }
            }
            null
        } catch (_: Exception) {
            null
        }
    }
}
