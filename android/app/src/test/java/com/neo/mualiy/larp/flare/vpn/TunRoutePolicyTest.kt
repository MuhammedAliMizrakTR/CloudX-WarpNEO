package com.neo.mualiy.larp.flare.vpn

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class TunRoutePolicyTest {
    private val address4 = listOf(TunPrefix("192.0.2.0", 24))
    private val address6 = listOf(TunPrefix("2001:db8::", 32))
    private val range4 = listOf(TunPrefix("0.0.0.0", 0))
    private val range6 = listOf(TunPrefix("::", 0))
    private val exclude4 = listOf(TunPrefix("10.0.0.0", 8))
    private val exclude6 = listOf(TunPrefix("fd00::", 8))

    @Test
    fun android13UsesRouteAddressAndExcludes() {
        val plan = planTunRoutes(
            sdkInt = 33,
            hasInet4Address = true,
            hasInet6Address = true,
            routeAddress4 = address4,
            routeAddress6 = address6,
            routeRange4 = range4,
            routeRange6 = range6,
            routeExcludeAddress4 = exclude4,
            routeExcludeAddress6 = exclude6,
        )

        assertTrue(plan.useExcludeRouteApi)
        assertEquals(address4, plan.inet4)
        assertEquals(address6, plan.inet6)
        assertEquals(exclude4, plan.inet4Excludes)
        assertEquals(exclude6, plan.inet6Excludes)
    }

    @Test
    fun preAndroid33UsesRouteRangeAndIgnoresExcludes() {
        val plan = planTunRoutes(
            sdkInt = 32,
            hasInet4Address = true,
            hasInet6Address = true,
            routeAddress4 = address4,
            routeAddress6 = address6,
            routeRange4 = range4,
            routeRange6 = range6,
            routeExcludeAddress4 = exclude4,
            routeExcludeAddress6 = exclude6,
        )

        assertFalse(plan.useExcludeRouteApi)
        assertEquals(range4, plan.inet4)
        assertEquals(range6, plan.inet6)
        assertTrue(plan.inet4Excludes.isEmpty())
        assertTrue(plan.inet6Excludes.isEmpty())
    }

    @Test
    fun emptyModernRoutesFallBackToDefaultForConfiguredFamilies() {
        val plan = planTunRoutes(
            sdkInt = 37,
            hasInet4Address = true,
            hasInet6Address = false,
            routeAddress4 = emptyList(),
            routeAddress6 = emptyList(),
            routeRange4 = emptyList(),
            routeRange6 = emptyList(),
            routeExcludeAddress4 = emptyList(),
            routeExcludeAddress6 = emptyList(),
        )

        assertEquals(listOf(TunPrefix("0.0.0.0", 0)), plan.inet4)
        assertTrue(plan.inet6.isEmpty())
    }

    @Test
    fun emptyLegacyRoutesAlsoFallBackToDefault() {
        val plan = planTunRoutes(
            sdkInt = 32,
            hasInet4Address = false,
            hasInet6Address = true,
            routeAddress4 = emptyList(),
            routeAddress6 = emptyList(),
            routeRange4 = emptyList(),
            routeRange6 = emptyList(),
            routeExcludeAddress4 = emptyList(),
            routeExcludeAddress6 = emptyList(),
        )

        assertTrue(plan.inet4.isEmpty())
        assertEquals(listOf(TunPrefix("::", 0)), plan.inet6)
    }
}
