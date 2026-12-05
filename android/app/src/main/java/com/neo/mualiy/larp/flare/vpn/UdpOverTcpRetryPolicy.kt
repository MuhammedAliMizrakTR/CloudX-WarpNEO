package com.neo.mualiy.larp.flare.vpn

/**
 * A UDP relay that silently drops native UDP can prevent even the first WARP IP
 * probe. For proxy types with a prebuilt UDP-over-TCP config, retry earlier
 * verification failures as well as the explicit STUN failure.
 */
internal object UdpOverTcpRetryPolicy {
    private val retryableFailures = setOf(
        "IP_PROBE_FAILED",
        "HTTP_PROBE_FAILED",
        "UDP_PROBE_FAILED",
    )

    fun shouldRetry(failureCode: String): Boolean = failureCode in retryableFailures
}
