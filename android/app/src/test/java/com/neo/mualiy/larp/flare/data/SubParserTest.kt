package com.neo.mualiy.larp.flare.data

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit

class SubParserTest {
    @Test
    fun dnsLookupReturnsWithinConfiguredBudget() {
        val release = CountDownLatch(1)
        val started = CountDownLatch(1)
        val startedAt = System.nanoTime()
        try {
            val result = SubParser.resolveHost("proxy.example", timeoutMs = 50) {
                started.countDown()
                release.await()
                "192.0.2.10"
            }

            assertNull(result)
            assertTrue(started.await(1, TimeUnit.SECONDS))
            val elapsedMs = (System.nanoTime() - startedAt) / 1_000_000L
            assertTrue("DNS lookup exceeded its budget: ${elapsedMs}ms", elapsedMs < 2_000)
        } finally {
            release.countDown()
        }
    }

    @Test
    fun numericHostsDoNotNeedDns() {
        assertEquals("192.0.2.10", SubParser.resolveHost("192.0.2.10", 0) {
            error("numeric hosts must not invoke DNS")
        })
    }
}
