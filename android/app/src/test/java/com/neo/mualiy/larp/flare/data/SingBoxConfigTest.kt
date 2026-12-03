package com.neo.mualiy.larp.flare.data

import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class SingBoxConfigTest {
    private val key = "AAIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eH2A="

    private fun profile() = WarpProfile(
        id = "test", name = "test", privateKey = key,
        addressV4 = "172.16.0.2", addressV6 = "2606:4700:110::1",
        peerPublicKey = key, endpointHost = "162.159.192.2:0:2408", endpointPort = 0,
    )

    @Test
    fun wireGuardEndpointUsesCidrAndNormalizedPeer() {
        val config = JSONObject(SingBoxConfig.build(profile()))
        val endpoint = config.getJSONArray("endpoints").getJSONObject(0)
        assertEquals("wireguard", endpoint.getString("type"))
        assertEquals("warp-out", endpoint.getString("tag"))
        assertEquals("172.16.0.2/32", endpoint.getJSONArray("address").getString(0))
        assertEquals("2606:4700:110::1/128", endpoint.getJSONArray("address").getString(1))
        val peer = endpoint.getJSONArray("peers").getJSONObject(0)
        assertEquals("162.159.192.2", peer.getString("address"))
        assertEquals(2408, peer.getInt("port"))
        assertEquals("warp-out", config.getJSONObject("route").getString("final"))
        assertTrue(config.getJSONArray("outbounds").toString().contains("\"tag\":\"direct\""))
    }

    @Test
    fun proxyChainKeepsBootstrapDnsOnDirectOutbound() {
        val proxy = ProxyEntry(
            scheme = "ss", name = "test", host = "192.0.2.10", port = 8388,
            method = "aes-256-gcm", password = "test",
        )
        val config = JSONObject(SingBoxConfig.build(profile(), proxy))
        val endpoint = config.getJSONArray("endpoints").getJSONObject(0)
        assertEquals("exit-proxy", endpoint.getString("detour"))
        val dns = config.getJSONObject("dns").getJSONArray("servers").getJSONObject(0)
        assertEquals("direct", dns.getString("detour"))
        val outbounds = config.getJSONArray("outbounds")
        val tags = (0 until outbounds.length()).map { outbounds.getJSONObject(it).getString("tag") }
        assertTrue(tags.containsAll(listOf("direct", "exit-proxy")))
    }

    @Test
    fun urlTestConfigIsLoopbackOnlyAndRoutesEachInbound() {
        val first = ProxyEntry(scheme = "socks5", name = "one", host = "192.0.2.1", port = 1080)
        val second = ProxyEntry(scheme = "ss", name = "two", host = "192.0.2.2", port = 8388,
            method = "aes-256-gcm", password = "test")
        val config = JSONObject(SingBoxConfig.buildUrlTestConfig(listOf(first, second), listOf(19001, 19002)))
        val inbounds = config.getJSONArray("inbounds")
        assertEquals(2, inbounds.length())
        for (i in 0 until inbounds.length()) {
            val inbound = inbounds.getJSONObject(i)
            assertEquals("127.0.0.1", inbound.getString("listen"))
            assertEquals(19001 + i, inbound.getInt("listen_port"))
        }
        val rules = config.getJSONObject("route").getJSONArray("rules")
        assertEquals("test-out-1", rules.getJSONObject(1).getString("outbound"))
        assertFalse(config.toString().contains("\"listen\":\"0.0.0.0\""))
    }

    @Test
    fun realityOptionsAreIncludedInUrlTestOutbound() {
        val proxy = ProxyEntry(
            scheme = "vless", name = "reality", host = "192.0.2.3", port = 443,
            uuid = "11111111-1111-1111-1111-111111111111",
            params = mapOf("security" to "reality", "sni" to "example.com",
                "pbk" to key, "sid" to "abcd", "fp" to "chrome", "type" to "tcp"),
        )
        val outbound = SingBoxConfig.proxyOutbound(proxy)
        val tls = outbound.getJSONObject("tls")
        assertTrue(tls.getBoolean("enabled"))
        assertEquals(key, tls.getJSONObject("reality").getString("public_key"))
        assertEquals("chrome", tls.getJSONObject("utls").getString("fingerprint"))
    }
}
