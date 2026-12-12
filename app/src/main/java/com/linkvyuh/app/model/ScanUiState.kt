package com.linkvyuh.app.model

import com.linkvyuh.app.network.models.ScanResponse

/**
 * Represents the state of backend security scanning for an intercepted link.
 */
sealed interface ScanUiState {

    /**
     * Initial state before user requests a scan.
     */
    data object Idle : ScanUiState

    /**
     * Actively communicating with the FastAPI backend.
     */
    data object Loading : ScanUiState

    /**
     * Scan response successfully received from the backend.
     */
    data class Success(val response: ScanResponse) : ScanUiState

    /**
     * An error occurred during communication (connection refused, timeout, invalid URL).
     */
    data class Error(val message: String, val statusCode: Int? = null) : ScanUiState
}
