package com.linkvyuh.app.network.models

import com.google.gson.annotations.SerializedName

/**
 * Response payload returned from GET /health on the LINKVYUH backend.
 */
data class HealthResponse(
    @SerializedName("status")
    private val rawStatus: String? = null,

    @SerializedName("message")
    private val rawMessage: String? = null
) {
    val status: String
        get() = rawStatus.orEmpty()

    val message: String
        get() = rawMessage.orEmpty()
}
