package com.linkvyuh.app.network.models

import com.google.gson.annotations.SerializedName

/**
 * Request payload sent to POST /api/v1/scan on the LINKVYUH backend.
 */
data class ScanRequest(
    @SerializedName("url")
    val url: String
)
