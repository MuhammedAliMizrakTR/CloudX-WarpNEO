package com.neo.mualiy.larp.flare.vpn

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class ConnectionVerifierTest {
    private val ip = "https://ip.test/ip"
    private val url = "https://url.test/generate_204"
    private val stun = "stun.test:3478"

    private fun verifier(
        http: HttpProbe,
        stunProbe: StunProbe = StunProbe { StunProbeResponse("203.0.113.20:5000", 42) },
    ) = ConnectionVerifier(http, stunProbe, listOf(ip), listOf(url), listOf(stun))

    @Test
    fun connectsOnlyAfterIpHttpAndUdpPass() {
        val calls = mutableListOf<String>()
        val http = object : HttpProbe {
            override fun get(url: String, socksPort: Int?): HttpProbeResponse {
                calls += if (socksPort == null) "physical-$url" else "vpn-$url"
                return if (url == ip) response(200, "{\"ip\":\"203.0.113.10\"}")
                else response(204, "")
            }
        }
        val udp = StunProbe {
            calls += "udp"
            StunProbeResponse("203.0.113.20:5000", 42)
        }
        val stages = mutableListOf<String>()

        val outcome = verifier(http, udp).verify(18080, true) { stage, _ -> stages += stage }

        assertTrue(outcome.success)
        assertEquals("203.0.113.10", outcome.diagnostics.exitIp)
        assertEquals(204, outcome.diagnostics.httpStatus)
        assertEquals(42, outcome.diagnostics.udpLatencyMs)
        assertEquals(listOf("physical-ip", "physical-url", "ip", "http", "udp"),
            outcome.diagnostics.checks.map { it.name })
        assertTrue(calls.indexOf("udp") > calls.indexOf("vpn-$url"))
        assertEquals(listOf("physical-$ip", "physical-$url", "vpn-$ip", "vpn-$url"), calls.dropLast(1))
        assertEquals("Bağlantı doğrulandı", stages.last())
    }

    @Test
    fun ipFailureNeverReportsConnected() {
        val http = object : HttpProbe {
            override fun get(url: String, socksPort: Int?): HttpProbeResponse {
                if (socksPort == null) return if (url == ip) response(200, "{\"ip\":\"192.0.2.1\"}")
                    else response(204, "")
                if (url == ip) throw ProbeException("DNS_FAILED", "VPN DNS yanıtı yok")
                return response(204, "")
            }
        }
        val stages = mutableListOf<String>()

        val outcome = verifier(http).verify(18080, true) { stage, _ -> stages += stage }

        assertFalse(outcome.success)
        assertEquals("IP_PROBE_FAILED", outcome.diagnostics.failureCode)
        assertTrue(outcome.diagnostics.failureDetail.contains("DNS_FAILED"))
        assertFalse(stages.contains("Bağlantı doğrulandı"))
    }

    @Test
    fun httpFailureNeverReportsConnected() {
        val http = object : HttpProbe {
            override fun get(url: String, socksPort: Int?): HttpProbeResponse {
                if (url == ip) return response(200, "{\"ip\":\"203.0.113.10\"}")
                return if (socksPort == null) response(204, "") else response(503, "")
            }
        }

        val outcome = verifier(http).verify(18080, true) { _, _ -> }

        assertFalse(outcome.success)
        assertEquals("HTTP_PROBE_FAILED", outcome.diagnostics.failureCode)
        assertTrue("failureDetail=${outcome.diagnostics.failureDetail}",
            outcome.diagnostics.failureDetail.contains("alınan HTTP 503"))
    }

    @Test
    fun udpFailureNeverReportsConnected() {
        val http = object : HttpProbe {
            override fun get(url: String, socksPort: Int?): HttpProbeResponse =
                if (url == ip) response(200, "{\"ip\":\"203.0.113.10\"}") else response(204, "")
        }
        val udp = StunProbe { throw ProbeException("UDP_TIMEOUT", "STUN yanıtı yok") }

        val outcome = verifier(http, udp).verify(18080, true) { _, _ -> }

        assertFalse(outcome.success)
        assertEquals("UDP_PROBE_FAILED", outcome.diagnostics.failureCode)
        assertTrue(outcome.diagnostics.failureDetail.contains("UDP_TIMEOUT"))
    }

    @Test
    fun physicalProbeFailureDoesNotBlockHealthyVpn() {
        val http = object : HttpProbe {
            override fun get(url: String, socksPort: Int?): HttpProbeResponse {
                if (socksPort == null) throw ProbeException("PROBE_TIMEOUT", "physical timeout")
                return if (url == ip) response(200, "{\"ip\":\"203.0.113.10\"}") else response(204, "")
            }
        }

        val outcome = verifier(http).verify(18080, true) { _, _ -> }

        assertTrue(outcome.success)
        assertTrue(outcome.diagnostics.checks.first { it.name == "physical-ip" }.let { !it.ok })
    }

    @Test
    fun missingPhysicalNetworkFailsBeforeTunnelProbes() {
        var called = false
        val http = HttpProbe { _, _ -> called = true; response(204, "") }
        val udp = StunProbe { called = true; StunProbeResponse("203.0.113.20:5000", 1) }

        val outcome = verifier(http, udp).verify(18080, false) { _, _ -> }

        assertFalse(outcome.success)
        assertEquals("NO_PHYSICAL_NETWORK", outcome.diagnostics.failureCode)
        assertFalse(called)
    }

    @Test
    fun fallbackEndpointsCanRecoverAndAllFailuresAreLoggedInDetail() {
        val ipEndpoints = listOf("https://ip.test/fail", "https://ip.test/ok")
        val urlEndpoints = listOf("https://url.test/fail", "https://url.test/ok")
        val stunServers = listOf("stun-fail.test:3478", "stun-ok.test:3478")
        val http = object : HttpProbe {
            override fun get(url: String, socksPort: Int?): HttpProbeResponse = when {
                url.endsWith("/fail") -> if (socksPort == null) {
                    response(200, "ip=192.0.2.10\n")
                } else response(503, "")
                url.contains("ip.test") -> response(200, "ip=203.0.113.10\n")
                else -> response(204, "")
            }
        }
        val udp = StunProbe { server ->
            if (server.contains("fail")) throw ProbeException("UDP_TIMEOUT", "timeout")
            StunProbeResponse("203.0.113.20:5000", 10)
        }
        val verifier = ConnectionVerifier(http, udp, ipEndpoints, urlEndpoints, stunServers)

        val outcome = verifier.verify(18080, true) { _, _ -> }

        assertTrue(outcome.success)
        assertEquals("203.0.113.10", outcome.diagnostics.exitIp)
        assertEquals(listOf("physical-ip", "physical-url", "ip", "http", "udp"),
            outcome.diagnostics.checks.map { it.name })
        assertTrue(outcome.diagnostics.failureDetail.isBlank())
    }

    @Test
    fun parsesJsonCloudflareAndPlainTextIpResponses() {
        assertEquals("203.0.113.7", ConnectionVerifier.parseIp("{\"ip\":\"203.0.113.7\"}"))
        assertEquals("2001:db8::7", ConnectionVerifier.parseIp("fl=abc\nip=2001:db8::7\nwarp=on\n"))
        assertEquals("198.51.100.8", ConnectionVerifier.parseIp("198.51.100.8\n"))
    }

    @Test
    fun defaultIpChecksAvoidIpifyAndHaveIndependentFallbacks() {
        assertFalse(ConnectionVerifier.DEFAULT_IP_ENDPOINTS.any { it.contains("ipify.org") })
        assertTrue(ConnectionVerifier.DEFAULT_IP_ENDPOINTS.size >= 3)
    }

    @Test
    fun rejectsInvalidIpResponses() {
        listOf("", "{\"ip\":\"not-an-ip\"}", "ip=999.2.3.4").forEach { body ->
            val error = runCatching { ConnectionVerifier.parseIp(body) }.exceptionOrNull()
            assertTrue(error is ProbeException)
            assertEquals("INVALID_IP_RESPONSE", (error as ProbeException).code)
        }
    }

    private fun response(status: Int, body: String) =
        HttpProbeResponse(status, body, 1)
}
