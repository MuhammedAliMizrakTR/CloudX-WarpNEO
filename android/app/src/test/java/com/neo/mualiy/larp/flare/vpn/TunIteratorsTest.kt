package com.neo.mualiy.larp.flare.vpn

import org.junit.Assert.assertEquals
import org.junit.Assert.fail
import org.junit.Test

class TunIteratorsTest {
    @Test
    fun drainsOneCachedIteratorExactlyOnce() {
        val values = mutableListOf("172.19.0.1/30", "fdfe:dcba:9876::1/126")
        val consumed = mutableListOf<String>()

        drainTunItems(2, "test", { values.isNotEmpty() }, { values.removeAt(0) }) {
            consumed += it
        }

        assertEquals(listOf("172.19.0.1/30", "fdfe:dcba:9876::1/126"), consumed)
        assertEquals(emptyList<String>(), values)
    }

    @Test
    fun rejectsRunawayIteratorInsteadOfExhaustingHeap() {
        var calls = 0
        var message: String? = null
        try {
            drainTunItems(3, "test", { true }, { calls++; "item" }) { }
            fail("Expected iterator limit failure")
        } catch (e: IllegalStateException) {
            message = e.message
        }

        assertEquals(3, calls)
        assertEquals("TUN test siniri asildi (3)", message)
    }
}
