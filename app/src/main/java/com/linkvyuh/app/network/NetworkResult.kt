package com.linkvyuh.app.network

/**
 * Generic wrapper representing the outcome of a network operation.
 */
sealed interface NetworkResult<out T> {
    data class Success<T>(val data: T) : NetworkResult<T>
    data class Error(val message: String, val statusCode: Int? = null) : NetworkResult<Nothing>
    data class NetworkFailure(val message: String, val throwable: Throwable) : NetworkResult<Nothing>
}
