package com.neo.mualiy.larp.flare.data

import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.nio.charset.StandardCharsets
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

    @Test
    fun decodesStandardAndUrlSafeBase64Alphabets() {
        val expected = byteArrayOf(0xfb.toByte(), 0xef.toByte(), 0xff.toByte())
        assertArrayEquals(expected, SubParser.decodeBase64Fuzzy("++//"))
        assertArrayEquals(expected, SubParser.decodeBase64Fuzzy("--__"))
        assertArrayEquals(expected, SubParser.decodeBase64Fuzzy("++//===="))
    }

    @Test
    fun proxyUriCredentialsPreserveLiteralAndPercentEncodedPlusSigns() {
        val literal = SubParser.parseUri("hysteria2://ab+c%2Bdef@proxy.example:443?sni=proxy.example")
        val encoded = SubParser.parseUri("hysteria2://ab%2Bc%2Bdef@proxy.example:443?sni=proxy.example")
        val trojan = SubParser.parseUri("trojan://ab+c%2Bdef@proxy.example:443")
        val shadowsocks = SubParser.parseUri("ss://aes-128-gcm:ab+c%2Bdef@proxy.example:8388")

        assertEquals("ab+c+def", literal?.password)
        assertEquals("ab+c+def", encoded?.password)
        assertEquals("ab+c+def", trojan?.password)
        assertEquals("ab+c+def", shadowsocks?.password)
    }

    @Test
    fun parsesBase64SubscriptionProducedByStandardEncoder() {
        val uri = "vless://11111111-1111-1111-1111-111111111111@proxy.example:443" +
            "?security=tls&sni=proxy.example#Test"
        val encoded = java.util.Base64.getEncoder()
            .encodeToString(uri.toByteArray(StandardCharsets.UTF_8))

        val entries = SubParser.parseSubscription(encoded)

        assertEquals(1, entries.size)
        assertEquals("vless", entries.single().scheme)
        assertEquals("proxy.example", entries.single().host)
        assertEquals(443, entries.single().port)
    }

    @Test
    fun hysteria2IsParsedFromUriAndClashSubscriptionFormats() {
        val uri = "hysteria2://secret@hy2.example:443?sni=hy2.example&obfs=salamander&obfs-password=key#HY2"
        val uriEntry = SubParser.parseSubscription(uri).single()
        assertEquals("hysteria2", uriEntry.scheme)
        assertEquals("secret", uriEntry.password)
        assertTrue(SingBoxConfig.isSupported(uriEntry))

        val clashEntry = SubParser.parseSubscription("""
            proxies:
              - name: HY2 node
                type: hysteria2
                server: hy2.example
                port: 443
                password: secret
                sni: hy2.example
        """.trimIndent()).single()
        assertEquals("hysteria2", clashEntry.scheme)
        assertEquals("hy2.example", clashEntry.host)
        assertTrue(SingBoxConfig.isSupported(clashEntry))
    }

    @Test
    fun migratesRemovedZeroRadikalSubscriptionUrl() {
        assertEquals(
            "https://raw.githubusercontent.com/0xRadikal/Free-v2ray-Configs/main/verified/configs_base64.txt",
            SubParser.normalizeUrl(
                "https://raw.githubusercontent.com/0xRadikal/Free-v2ray-Configs/main/all_configs.txt"),
        )
    }

    @Test
    fun rawTcpCheckCannotBlockForever() = runBlocking {
        val entry = ProxyEntry(
            scheme = "vless", name = "blocked", host = "127.0.0.1", port = 9,
        )
        val started = CountDownLatch(1)
        val release = CountDownLatch(1)
        val startedAt = System.nanoTime()
        try {
            val result = SubParser.checkRaw(entry, 500) { _, _, _, _ ->
                started.countDown()
                release.await()
                true
            }
            val elapsedMs = (System.nanoTime() - startedAt) / 1_000_000L
            assertFalse(result.alive == true)
            assertTrue("raw TCP check took ${elapsedMs}ms", elapsedMs < 5_000)
            assertTrue(started.await(1, TimeUnit.SECONDS))
        } finally {
            release.countDown()
        }
    }
}
