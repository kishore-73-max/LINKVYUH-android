package com.linkvyuh.app.network

import com.linkvyuh.app.network.models.HealthResponse
import com.linkvyuh.app.network.models.ScanRequest
import com.linkvyuh.app.network.models.ScanResponse
import retrofit2.Response
import retrofit2.http.Body
import retrofit2.http.GET
import retrofit2.http.POST

/**
 * Retrofit interface defining endpoints for the LINKVYUH cybersecurity backend.
 */
interface LinkvyuhApiService {

    @GET("health")
    suspend fun getHealth(): Response<HealthResponse>

    @POST("api/v1/scan")
    suspend fun submitScan(@Body request: ScanRequest): Response<ScanResponse>
}
