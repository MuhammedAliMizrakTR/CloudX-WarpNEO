package com.neo.mualiy.larp.flare.vpn

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class DiagnosticLogTest {
    @Test
    fun redactsKeysPasswordsAndSubscriptionTokens() {
        val text = DiagnosticLog.sanitize(
            "private_key=SUPERSECRET password=hello token=abc " +
                "\"private_key\":\"JSONSECRET\" Authorization: Bearer AUTH " +
                "https://user:pass@example.com/sub?token=abc",
        )
        assertFalse(text.contains("SUPERSECRET"))
        assertFalse(text.contains("JSONSECRET"))
        assertFalse(text.contains("hello"))
        assertFalse(text.contains("user:pass"))
        assertFalse(text.contains("AUTH"))
        assertFalse(text.contains("token=abc"))
        assertTrue(text.contains("[redacted]"))
    }

    @Test
    fun collapsesNewlinesAndBoundsLineLength() {
        val text = DiagnosticLog.sanitize("one\ntwo\r\nthree", 80)
        assertEquals("one two three", text)
        assertTrue(DiagnosticLog.sanitize("x".repeat(5_000), 100).length <= 100)
    }
}
