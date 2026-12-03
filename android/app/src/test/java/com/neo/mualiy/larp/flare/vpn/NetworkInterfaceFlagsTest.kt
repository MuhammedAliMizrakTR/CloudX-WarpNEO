package com.neo.mualiy.larp.flare.vpn

import android.system.OsConstants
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
        assertTrue(flags and OsConstants.IFF_UP != 0)
        assertTrue(flags and OsConstants.IFF_RUNNING != 0)
        assertTrue(flags and OsConstants.IFF_MULTICAST != 0)
    }

    @Test
    fun nonInternetInterfaceDoesNotBecomeDefaultRoute() {
        val flags = networkInterfaceFlags(
            hasInternet = false,
            isLoopback = true,
            isPointToPoint = false,
            supportsMulticast = false,
        )
        assertEquals(OsConstants.IFF_LOOPBACK, flags)
    }
}
