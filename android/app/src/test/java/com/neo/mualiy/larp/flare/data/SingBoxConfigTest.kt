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
        assertEquals("TUN MTU must not exceed the WARP inner MTU",
            endpoint.getInt("mtu"), inbound.getInt("mtu"))
        assertEquals(1280, inbound.getInt("mtu"))
        assertEquals("gvisor", inbound.getString("stack"))
        val peer = endpoint.getJSONArray("peers").getJSONObject(0)
        assertEquals("162.159.192.2", peer.getString("address"))
        assertEquals(2408, peer.getInt("port"))
        assertEquals("warp-out", config.getJSONObject("route").getString("final"))
        assertEquals("bootstrap", endpoint.getString("domain_resolver"))
        assertTrue(config.getJSONArray("outbounds").toString().contains("\"tag\":\"direct\""))
        val probe = config.getJSONArray("inbounds").getJSONObject(1)
        assertEquals("mixed", probe.getString("type"))
        assertEquals("127.0.0.1", probe.getString("listen"))
        assertEquals(SingBoxConfig.DEFAULT_PROBE_PORT, probe.getInt("listen_port"))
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
        assertEquals("bootstrap", dns.getString("tag"))
        assertFalse("empty direct DNS detour must not be emitted", dns.has("detour"))
        val outbounds = config.getJSONArray("outbounds")
        val tags = (0 until outbounds.length()).map { outbounds.getJSONObject(it).getString("tag") }
        assertTrue(tags.containsAll(listOf("direct", "exit-proxy")))
        val proxyOutbound = (0 until outbounds.length())
            .map { outbounds.getJSONObject(it) }
            .first { it.getString("tag") == "exit-proxy" }
        assertEquals("bootstrap", proxyOutbound.getString("domain_resolver"))
    }

    @Test
    fun shadowsocksUdpOverTcpIsOptInForFallback() {
        val proxy = ProxyEntry(
            scheme = "ss", name = "ss", host = "192.0.2.10", port = 8388,
            method = "aes-256-gcm", password = "test",
        )
        assertFalse(SingBoxConfig.proxyOutbound(proxy).has("udp_over_tcp"))
        // Eski kod {} yazıyordu; sing-box bunu enabled=false okuyordu.
        // Düz boolean true, şemaya göre etkinleştirir.
        assertTrue(SingBoxConfig.proxyOutbound(proxy, udpOverTcp = true)
            .getBoolean("udp_over_tcp"))
    }

    @Test
    fun socksUdpOverTcpUsesNativeSingBoxOption() {
        val proxy = ProxyEntry(scheme = "socks5", name = "socks", host = "192.0.2.11", port = 1080)
        assertTrue(SingBoxConfig.proxyOutbound(proxy, udpOverTcp = true)
            .getBoolean("udp_over_tcp"))
    }

    @Test
    fun vlessPacketEncodingDefaultsToXudpAndAlternateUsesPacketAddr() {
        val proxy = ProxyEntry(
            scheme = "vless", name = "vless", host = "192.0.2.12", port = 443,
            uuid = "11111111-1111-1111-1111-111111111111",
        )
        assertEquals("xudp", SingBoxConfig.proxyOutbound(proxy).getString("packet_encoding"))
        assertEquals("packetaddr",
            SingBoxConfig.proxyOutbound(proxy, udpOverTcp = true).getString("packet_encoding"))
    }

    @Test
    fun vlessGrpcServiceNameComesFromServiceNameParam() {
        val proxy = SubParser.parseUri(
            "vless://11111111-1111-1111-1111-111111111111@grpc.example:443" +
                "?security=tls&type=grpc&serviceName=TunService&sni=grpc.example"
        )!!
        val transport = SingBoxConfig.proxyOutbound(proxy).getJSONObject("transport")
        assertEquals("grpc", transport.getString("type"))
        assertEquals("TunService", transport.getString("service_name"))
    }

    @Test
    fun hysteria2InsecureParamDisablesCertVerification() {
        val proxy = SubParser.parseUri(
            "hysteria2://secret@hy2.example:443?insecure=1&sni=hy2.example" +
                "&obfs=salamander&obfs-password=key&upmbps=100"
        )!!
        val outbound = SingBoxConfig.proxyOutbound(proxy)
        assertTrue(outbound.getJSONObject("tls").getBoolean("insecure"))
        assertEquals("salamander", outbound.getJSONObject("obfs").getString("type"))
        assertEquals(100, outbound.getInt("up_mbps"))
    }

    @Test
    fun shadowsocksPluginIsEmitted() {
        val proxy = SubParser.parseUri(
            "ss://aes-256-gcm:pw@pl.example:8388" +
                "?plugin=v2ray-plugin%3Btls%3Bhost%3Dcdn.example%3Bpath%3D%2Fray"
        )!!
        val outbound = SingBoxConfig.proxyOutbound(proxy)
        assertEquals("v2ray-plugin", outbound.getString("plugin"))
        assertEquals("tls;host=cdn.example;path=/ray", outbound.getString("plugin_opts"))
        assertTrue(SingBoxConfig.isSupported(proxy))
    }

    @Test
    fun xhttpTransportIsUnsupportedInsteadOfSilentlyFailing() {
        val proxy = SubParser.parseUri(
            "vless://11111111-1111-1111-1111-111111111111@xh.example:443" +
                "?security=tls&type=xhttp&path=/xh&sni=xh.example"
        )!!
        assertFalse(proxy.udpCapable)
        assertFalse(SingBoxConfig.isSupported(proxy))
        assertTrue(proxy.unsupportedReason.contains("xhttp"))
    }

    @Test
    fun tuicUdpRelayModeAndInsecureAreEmitted() {
        val proxy = SubParser.parseUri(
            "tuic://11111111-1111-1111-1111-111111111111:pw@tu.example:443" +
                "?congestion_control=bbr&udp_relay_mode=quic&allow_insecure=1&sni=tu.example"
        )!!
        val outbound = SingBoxConfig.proxyOutbound(proxy)
        assertEquals("quic", outbound.getString("udp_relay_mode"))
        assertTrue(outbound.getJSONObject("tls").getBoolean("insecure"))
    }

    @Test
    fun shadowsocksUsesSingBoxOutboundType() {
        val proxy = ProxyEntry(
            scheme = "ss", name = "ss", host = "192.0.2.10", port = 8388,
            method = "aes-256-gcm", password = "test",
        )
        val outbound = SingBoxConfig.proxyOutbound(proxy)
        assertEquals("shadowsocks", outbound.getString("type"))
        assertEquals("aes-256-gcm", outbound.getString("method"))
        assertEquals("test", outbound.getString("password"))
    }

    @Test
    fun udpCapableMatchesSingBoxPacketSupport() {
        fun entry(scheme: String) = ProxyEntry(
            scheme = scheme, name = scheme, host = "192.0.2.1", port = 443,
            uuid = "11111111-1111-1111-1111-111111111111",
            password = "pw", method = "aes-256-gcm",
        )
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
        assertEquals("abcd", tls.getJSONObject("reality").getString("short_id"))
    }

    @Test
    fun realityOptionsAreIncludedInProxyOutbound() {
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
