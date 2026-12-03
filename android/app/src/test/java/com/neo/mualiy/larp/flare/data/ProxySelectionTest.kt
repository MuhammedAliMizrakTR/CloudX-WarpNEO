package com.neo.mualiy.larp.flare.data

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class ProxySelectionTest {
    private fun proxy() = ProxyEntry(
        scheme = "vless", name = "selected", host = "proxy.example", port = 443,
        uuid = "11111111-1111-1111-1111-111111111111",
        health = ProxyHealth.HEALTHY,
    )

    @Test
    fun failedRetestInvalidatesPreviouslySelectedCopy() {
        val selected = proxy()
        val retested = selected.copy().apply {
            health = ProxyHealth.UNHEALTHY
            healthDetail = "URL testi başarısız"
        }

        val current = selected.latestMatching(listOf(retested))

        assertEquals("URL testi başarısız", current.healthDetail)
        assertFalse(current.selectable)
    }

    @Test
    fun latestMatchDoesNotUseADifferentEndpoint() {
        val selected = proxy()
        val other = selected.copy().apply {
            host = "other.example"
            health = ProxyHealth.UNHEALTHY
        }

        val current = selected.latestMatching(listOf(other))

        assertTrue(current.selectable)
        assertEquals(selected.host, current.host)
    }
}
