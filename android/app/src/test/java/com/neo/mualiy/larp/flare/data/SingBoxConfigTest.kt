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
        val inbound = config.getJSONArray("inbounds").getJSONObject(0)
        assertFalse("legacy inet4_address must not be emitted", inbound.has("inet4_address"))
        assertFalse("legacy inet6_address must not be emitted", inbound.has("inet6_address"))
        assertFalse("legacy inbound sniff must not be emitted", inbound.has("sniff"))
        assertEquals("sniff", config.getJSONObject("route").getJSONArray("rules")
            .getJSONObject(0).getString("action"))
        assertEquals("172.19.0.1/30", inbound.getJSONArray("address").getString(0))
        assertEquals("fdfe:dcba:9876::1/126", inbound.getJSONArray("address").getString(1))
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
    fun udpCapableMatchesSingBoxPacketSupport() {
        fun entry(scheme: String) = ProxyEntry(scheme = scheme, name = scheme,
            host = "192.0.2.1", port = 443)
        listOf("socks5", "ss", "vless", "vmess", "trojan", "hysteria2", "hysteria", "tuic")
            .forEach { assertTrue(it, entry(it).udpCapable) }
        assertFalse(entry("http").udpCapable)
        assertFalse(entry("https").udpCapable)
    }

    @Test
    fun httpsProxyUsesHttpOutboundWithTls() {
        val proxy = ProxyEntry(scheme = "https", name = "https", host = "192.0.2.6",
            port = 8443, uuid = "user", password = "pass")
        val outbound = SingBoxConfig.proxyOutbound(proxy)
        assertEquals("http", outbound.getString("type"))
        assertTrue(outbound.getJSONObject("tls").getBoolean("enabled"))
        assertEquals("user", outbound.getString("username"))
        assertEquals("pass", outbound.getString("password"))
    }

    @Test
    fun hysteriaV1UsesAuthStringAndPlainObfs() {
        val proxy = ProxyEntry(scheme = "hysteria", name = "hy1", host = "192.0.2.4",
            port = 443, password = "secret", params = mapOf("obfs" to "obfs-value"))
        val outbound = SingBoxConfig.proxyOutbound(proxy)
        assertEquals("secret", outbound.getString("auth_str"))
        assertEquals("obfs-value", outbound.getString("obfs"))
        assertFalse(outbound.has("password"))
    }

    @Test
    fun vmessAlterIdAndPacketEncodingAreIncluded() {
        val proxy = ProxyEntry(scheme = "vmess", name = "vmess", host = "192.0.2.5",
            port = 443, uuid = "11111111-1111-1111-1111-111111111111",
            params = mapOf("alter_id" to "8", "packet_encoding" to "xudp"))
        val outbound = SingBoxConfig.proxyOutbound(proxy)
        assertEquals(8, outbound.getInt("alter_id"))
        assertEquals("xudp", outbound.getString("packet_encoding"))
    }

    @Test
    fun realityWithoutFingerprintUsesDefaultChromeUtls() {
        val proxy = ProxyEntry(
            scheme = "vless", name = "reality-no-fp", host = "192.0.2.7", port = 443,
            uuid = "11111111-1111-1111-1111-111111111111",
            params = mapOf("security" to "reality", "sni" to "example.com",
                "pbk" to key, "sid" to "abcd", "type" to "tcp"),
        )
        val tls = SingBoxConfig.proxyOutbound(proxy).getJSONObject("tls")
        assertTrue(tls.getJSONObject("utls").getBoolean("enabled"))
        assertEquals("chrome", tls.getJSONObject("utls").getString("fingerprint"))
        assertTrue(tls.getJSONObject("reality").getBoolean("enabled"))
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
