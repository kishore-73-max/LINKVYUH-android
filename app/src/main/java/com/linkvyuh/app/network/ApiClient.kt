package com.linkvyuh.app.network

import android.content.Context
import android.util.Log
import com.google.gson.GsonBuilder
import com.linkvyuh.app.BuildConfig
import com.linkvyuh.app.config.BackendConfig
import okhttp3.Interceptor
import okhttp3.OkHttpClient
import okhttp3.logging.HttpLoggingInterceptor
import retrofit2.Retrofit
import retrofit2.converter.gson.GsonConverterFactory
import java.util.concurrent.TimeUnit

/**
 * Singleton factory creating and caching Retrofit client instances.
 * Automatically updates when the user modifies the development backend URL.
 * Timeouts accommodate M019 deep inspection (15s pipeline + 2.5s reputation + headroom).
 */
object ApiClient {
    private const val TAG = "LINKVYUH-Network"

    const val CONNECT_TIMEOUT_SECONDS = 10L
    const val READ_TIMEOUT_SECONDS = 25L
    const val WRITE_TIMEOUT_SECONDS = 10L
    const val CALL_TIMEOUT_SECONDS = 30L

    private var cachedBaseUrl: String? = null
    private var cachedService: LinkvyuhApiService? = null

    fun isLoggingEnabled(isDebug: Boolean = BuildConfig.DEBUG): Boolean = isDebug

    fun resolveServiceBaseUrlOrThrow(
        candidateUrl: String?,
        isDebug: Boolean = BuildConfig.DEBUG
    ): String {
        val cleaned = candidateUrl?.trim().orEmpty()
        if (cleaned.isEmpty()) {
            throw IllegalStateException("Security verification service is not configured for this build.")
        }
        if (!isDebug) {
            return BackendConfig.validateReleaseHttpsUrl(cleaned)
                ?: throw IllegalStateException("Release backend URL must use HTTPS and a valid public host.")
        }
        return if (cleaned.endsWith("/")) cleaned else "$cleaned/"
    }

    /**
     * Builds an OkHttpClient with M020-compliant connect/read/write/call timeouts.
     * Android HTTP logging is strictly disabled in release builds.
     */
    fun createOkHttpClient(enableAndroidLogging: Boolean = isLoggingEnabled()): OkHttpClient {
        val builder = OkHttpClient.Builder()
            .connectTimeout(CONNECT_TIMEOUT_SECONDS, TimeUnit.SECONDS)
            .readTimeout(READ_TIMEOUT_SECONDS, TimeUnit.SECONDS)
            .writeTimeout(WRITE_TIMEOUT_SECONDS, TimeUnit.SECONDS)
            .callTimeout(CALL_TIMEOUT_SECONDS, TimeUnit.SECONDS)

        if (enableAndroidLogging) {
            val diagnosticInterceptor = Interceptor { chain ->
                val request = chain.request()
                val startTime = System.currentTimeMillis()
                Log.i(
                    TAG,
                    "--> ${request.method} ${request.url} [connect=${chain.connectTimeoutMillis()}ms, read=${chain.readTimeoutMillis()}ms, call=${CALL_TIMEOUT_SECONDS}s]"
                )
                try {
                    val response = chain.proceed(request)
                    val elapsed = System.currentTimeMillis() - startTime
                    Log.i(
                        TAG,
                        "<-- HTTP ${response.code} ${response.message} for ${request.url} (${elapsed}ms)"
                    )
                    response
                } catch (e: Exception) {
                    val elapsed = System.currentTimeMillis() - startTime
                    Log.e(
                        TAG,
                        "<-- FAILED ${request.method} ${request.url} after ${elapsed}ms: [${e.javaClass.simpleName}] ${e.message}",
                        e
                    )
                    throw e
                }
            }

            val loggingInterceptor = HttpLoggingInterceptor { message ->
                Log.d(TAG, message)
            }.apply {
                // Keep BASIC level to avoid leaking request body URLs, tokens, or payloads
                level = HttpLoggingInterceptor.Level.BASIC
            }

            builder.addInterceptor(diagnosticInterceptor)
            builder.addInterceptor(loggingInterceptor)
        }

        return builder.build()
    }

    @Synchronized
    fun getService(context: Context): LinkvyuhApiService {
        val currentBaseUrl = resolveServiceBaseUrlOrThrow(
            BackendConfig.getValidatedBaseUrlOrNull(context),
            BuildConfig.DEBUG
        )
        val service = cachedService
        if (service != null && cachedBaseUrl == currentBaseUrl) {
            return service
        }

        val okHttpClient = createOkHttpClient(enableAndroidLogging = isLoggingEnabled())
        val gson = GsonBuilder().create()

        val retrofit = Retrofit.Builder()
            .baseUrl(currentBaseUrl)
            .client(okHttpClient)
            .addConverterFactory(GsonConverterFactory.create(gson))
            .build()

        val newService = retrofit.create(LinkvyuhApiService::class.java)
        cachedBaseUrl = currentBaseUrl
        cachedService = newService
        return newService
    }
}
