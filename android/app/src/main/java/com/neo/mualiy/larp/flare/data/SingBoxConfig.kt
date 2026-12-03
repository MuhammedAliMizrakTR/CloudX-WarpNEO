package com.neo.mualiy.larp.flare.data

import org.json.JSONArray
import org.json.JSONObject

/** Python `exporters.py::export_singbox` çıktısının Android karşılığı. */
object SingBoxConfig {

    fun build(profile: WarpProfile, proxy: ProxyEntry? = null): String {
        val endpoint = EndpointParser.parse(profile.endpointHost, profile.endpointPort)
        val root = JSONObject()
        root.put("log", JSONObject().put("level", "info").put("timestamp", true))
        root.put("dns", JSONObject().apply {
            put("servers", JSONArray().apply {
                // Yalnızca WARP/proxy uç noktalarını çözen fiziksel ağ DNS'i.
                put(JSONObject().put("tag", "bootstrap").put("type", "udp")
                    .put("server", "1.1.1.1").put("detour", "direct"))
                // Kullanıcı trafiğinin DNS'i WARP içinden gider.
                put(JSONObject().put("tag", "warp-dns").put("type", "udp")
                    .put("server", "1.1.1.1").put("detour", "warp-out"))
            })
            put("rules", JSONArray().apply {
                put(JSONObject().put("domain", JSONArray().put(endpoint.host))
                    .put("server", "bootstrap"))
                proxy?.host?.takeIf { it.isNotBlank() }?.let {
                    put(JSONObject().put("domain", JSONArray().put(it)).put("server", "bootstrap"))
                }
            })
            put("final", "warp-dns")
        })
        root.put("inbounds", JSONArray().put(JSONObject().apply {
            put("type", "tun"); put("tag", "in"); put("interface_name", "flare0")
            // sing-box 1.12+ eski inet4_address/inet6_address alanlarını reddeder.
            put("address", JSONArray().put("172.19.0.1/30")
                .put("fdfe:dcba:9876::1/126"))
            put("mtu", 1500); put("auto_route", true); put("strict_route", false)
            // sniff artık route rule action'ı; inbound alanı sing-box 1.13'te kaldırıldı.
            put("stack", "mixed")
        }))

        val warpEndpoint = JSONObject().apply {
            put("type", "wireguard"); put("tag", "warp-out")
            put("address", JSONArray().apply {
                profile.wireGuardAddresses().forEach { put(it) }
            })
            put("private_key", profile.privateKey); put("mtu", 1280)
            put("peers", JSONArray().put(JSONObject().apply {
                put("address", endpoint.host); put("port", endpoint.port)
                put("public_key", profile.peerPublicKey)
                put("allowed_ips", JSONArray().put("0.0.0.0/0").put("::/0"))
                put("persistent_keepalive_interval", 25)
                put("reserved", JSONArray().put(0).put(0).put(0))
            }))
            if (proxy != null) put("detour", "exit-proxy")
        }
        root.put("endpoints", JSONArray().put(warpEndpoint))

        val outbounds = JSONArray()
        // bootstrap DNS ve platform ağ erişimi açıkça tanımlanmalı; aksi halde
        // "direct" detour'u bulunamayan bir outbound'a işaret eder.
        outbounds.put(JSONObject().put("type", "direct").put("tag", "direct"))
        proxy?.let { outbounds.put(proxyOutbound(it)) }
        root.put("outbounds", outbounds)
        root.put("route", JSONObject().apply {
            put("rules", JSONArray().put(JSONObject().put("action", "sniff")))
            put("final", "warp-out")
        })
        return root.toString(2)
    }

    fun isSupported(entry: ProxyEntry): Boolean = entry.scheme.lowercase() in setOf(
        "socks5", "socks5h", "socks", "ss", "trojan", "vless", "vmess",
        "hysteria2", "hy2", "hysteria", "tuic", "http", "https",
    )

    fun proxyOutbound(e: ProxyEntry, tag: String = "exit-proxy"): JSONObject {
        val scheme = e.scheme.lowercase()
        val type = when (scheme) {
            "socks5", "socks5h", "socks" -> "socks"
            "hy2" -> "hysteria2"
            "https" -> "http" // sing-box HTTPS proxy'si HTTP outbound + TLS ile temsil edilir.
            else -> scheme
        }
        val out = JSONObject().put("type", type).put("tag", tag)
            .put("server", e.host).put("server_port", e.port)
        val security = (e.params["security"] ?: "").lowercase()
        val tls = security in setOf("tls", "reality", "xtls") ||
            scheme in setOf("trojan", "hysteria2", "hy2", "hysteria", "tuic", "https")
        val sni = e.params["sni"]?.takeIf { it.isNotBlank() }
            ?: e.params["servername"]?.takeIf { it.isNotBlank() }
            ?: e.params["host"]?.takeIf { it.isNotBlank() } ?: e.host
        when (scheme) {
            "socks5", "socks5h", "socks" -> {
                out.put("version", "5")
                if (e.uuid.isNotBlank()) out.put("username", e.uuid)
                if (e.password.isNotBlank()) out.put("password", e.password)
            }
            "ss" -> out.put("method", e.method).put("password", e.password)
            "trojan" -> out.put("password", e.password)
            "vless" -> {
                out.put("uuid", e.uuid)
                e.params["flow"]?.takeIf { it.isNotBlank() }?.let { out.put("flow", it) }
                (e.params["packet_encoding"] ?: e.params["packetEncoding"])
                    ?.takeIf { it.isNotBlank() }?.let { out.put("packet_encoding", it) }
            }
            "vmess" -> {
                out.put("uuid", e.uuid).put("security", e.method.ifBlank { "auto" })
                (e.params["alter_id"] ?: e.params["alterId"])?.toIntOrNull()?.let {
                    out.put("alter_id", it)
                }
                (e.params["packet_encoding"] ?: e.params["packetEncoding"])
                    ?.takeIf { it.isNotBlank() }?.let { out.put("packet_encoding", it) }
            }
            "hysteria2", "hy2" -> {
                out.put("password", e.password)
                e.params["obfs"]?.takeIf { it.isNotBlank() }?.let { obfs ->
                    e.params["obfs-password"]?.takeIf { it.isNotBlank() }?.let { password ->
                        out.put("obfs", JSONObject().put("type", obfs).put("password", password))
                    }
                }
            }
            "hysteria" -> {
                // Hysteria v1 `password` değil `auth_str` ve düz obfs metni ister.
                if (e.password.isNotBlank()) out.put("auth_str", e.password)
                e.params["obfs"]?.takeIf { it.isNotBlank() }?.let { out.put("obfs", it) }
                (e.params["up_mbps"] ?: e.params["upmbps"])?.toIntOrNull()?.let { out.put("up_mbps", it) }
                (e.params["down_mbps"] ?: e.params["downmbps"])?.toIntOrNull()?.let { out.put("down_mbps", it) }
            }
            "tuic" -> {
                out.put("uuid", e.uuid).put("password", e.password)
                (e.params["congestion_control"] ?: e.params["congestion-controller"])
                    ?.takeIf { it.isNotBlank() }?.let { out.put("congestion_control", it) }
            }
            "http", "https" -> {
                if (e.uuid.isNotBlank()) out.put("username", e.uuid)
                if (e.password.isNotBlank()) out.put("password", e.password)
            }
        }
        if (scheme in setOf("vless", "vmess", "trojan", "hysteria2", "hy2", "hysteria", "tuic", "https")) {
            out.put("tls", JSONObject().apply {
                put("enabled", tls); put("server_name", sni)
                val fingerprint = (e.params["fingerprint"] ?: e.params["fp"])
                    ?.takeIf { it.isNotBlank() }
                // Reality client uTLS olmadan başlatılamaz; fp vermeyen listelerde
                // yaygın kullanılan chrome parmak izini varsayılan yap.
                val effectiveFingerprint = fingerprint ?: "chrome".takeIf { security == "reality" }
                effectiveFingerprint?.let {
                    put("utls", JSONObject().put("enabled", true).put("fingerprint", it))
                }
                e.params["alpn"]?.split(',', ';')?.map { it.trim() }?.filter { it.isNotBlank() }
                    ?.takeIf { it.isNotEmpty() }?.let {
                        put("alpn", JSONArray().apply { it.forEach { value -> put(value) } })
                    }
                if (e.params["allowInsecure"] in setOf("1", "true") ||
                    e.params["allow_insecure"] in setOf("1", "true")) put("insecure", true)
                if (security == "reality") {
                    val publicKey = e.params["pbk"] ?: e.params["publicKey"]
                    if (!publicKey.isNullOrBlank()) put("reality", JSONObject().apply {
                        put("enabled", true); put("public_key", publicKey)
                        e.params["sid"] ?: e.params["shortId"]?.let { put("short_id", it) }
                    })
                }
            })
            if (scheme in setOf("vless", "vmess", "trojan")) {
                val net = (e.params["type"] ?: e.params["network"] ?: "tcp").lowercase()
                val path = e.params["path"].orEmpty().ifBlank { "/" }
                val host = e.params["host"].orEmpty().ifBlank { sni }
                when (net) {
                    "ws", "websocket" -> out.put("transport", JSONObject().apply {
                        put("type", "ws"); put("path", path)
                        put("headers", JSONObject().put("Host", host))
                    })
                    "grpc" -> out.put("transport", JSONObject().put("type", "grpc")
                        .put("service_name", path.trimStart('/')))
                    "h2", "http" -> out.put("transport", JSONObject().put("type", "http")
                        .put("host", JSONArray().put(host)).put("path", path))
                }
            }
        }
        return out
    }

    /** Gerçek URL testleri için yalnızca loopback dinleyen tek kullanımlık bir toplu test yapılandırması. */
    fun buildUrlTestConfig(entries: List<ProxyEntry>, ports: List<Int>): String {
        require(ports.size == entries.size)
        val root = JSONObject()
        root.put("log", JSONObject().put("level", "error"))
        root.put("dns", JSONObject().put("servers", JSONArray().put(
            JSONObject().put("type", "udp").put("server", "1.1.1.1"))))
        val inbounds = JSONArray()
        val outbounds = JSONArray().put(JSONObject().put("type", "direct").put("tag", "direct"))
        val rules = JSONArray()
        entries.forEachIndexed { index, entry ->
            val port = ports[index]
            inbounds.put(JSONObject().put("type", "mixed").put("tag", "test-in-$index")
                .put("listen", "127.0.0.1").put("listen_port", port))
            outbounds.put(proxyOutbound(entry, "test-out-$index"))
            rules.put(JSONObject().put("inbound", JSONArray().put("test-in-$index"))
                .put("outbound", "test-out-$index"))
        }
        root.put("inbounds", inbounds); root.put("outbounds", outbounds)
        root.put("route", JSONObject().put("rules", rules).put("final", "direct"))
        return root.toString()
    }
}
