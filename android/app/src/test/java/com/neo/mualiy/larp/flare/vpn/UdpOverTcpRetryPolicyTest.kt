package com.neo.mualiy.larp.flare.vpn

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class UdpOverTcpRetryPolicyTest {
    @Test
    fun retriesWhenNativeUdpBreaksTheInitialWarpPath() {
        listOf("IP_PROBE_FAILED", "HTTP_PROBE_FAILED", "UDP_PROBE_FAILED")
            .forEach { assertTrue(it, UdpOverTcpRetryPolicy.shouldRetry(it)) }
    }

    @Test
    fun doesNotRetryConfigurationOrProxyAuthenticationFailures() {
        listOf("START_ERROR", "EXIT_PROXY_HTTP_530", "EXIT_PROXY_AUTH_FAILED", "NO_PHYSICAL_NETWORK")
            .forEach { assertFalse(it, UdpOverTcpRetryPolicy.shouldRetry(it)) }
    }
}
