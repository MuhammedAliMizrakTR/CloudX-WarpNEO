package com.neo.mualiy.larp.flare.vpn

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class NetworkInterfaceFlagsTest {
    @Test
    fun internetInterfaceIsMarkedUpAndRunning() {
        val flags = networkInterfaceFlags(
            hasInternet = true,
            isLoopback = false,
            isPointToPoint = false,
            supportsMulticast = true,
        )
        assertTrue(flags and 0x1 != 0) // IFF_UP
        assertTrue(flags and 0x40 != 0) // IFF_RUNNING
        assertTrue(flags and 0x20 != 0) // IFF_MULTICAST
    }

    @Test
    fun nonInternetInterfaceDoesNotBecomeDefaultRoute() {
        val flags = networkInterfaceFlags(
            hasInternet = false,
            isLoopback = true,
            isPointToPoint = false,
            supportsMulticast = false,
        )
        assertEquals(0x8, flags) // IFF_LOOPBACK
    }
}
