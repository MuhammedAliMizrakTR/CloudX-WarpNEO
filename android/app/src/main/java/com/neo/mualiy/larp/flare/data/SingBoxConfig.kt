package com.neo.mualiy.larp.flare.data

import org.json.JSONArray
import org.json.JSONObject

/** Python `exporters.py::export_singbox` çıktısının Android karşılığı. */
object SingBoxConfig {
    const val DEFAULT_PROBE_PORT = 18080
    // WARP'in iç IP paketleri 1280 bayttır. Android TUN da aynı MTU'yu
    // kullanmalı; aksi halde küçük IP/HTTPS/STUN testleri geçerken büyük TCP/UDP
    // aktarımları WireGuard kapsüllemesinde parçalanıp yarım kalır.
    const val WARP_MTU = 1280
    const val TUN_MTU = WARP_MTU

    fun build(
        profile: WarpProfile,
        proxy: ProxyEntry? = null,
        probePort: Int = DEFAULT_PROBE_PORT,
        udpOverTcp: Boolean = false,
    ): String {
        val endpoint = EndpointParser.parse(profile.endpointHost, profile.endpointPort)
        val root = JSONObject()
        root.put("log", JSONObject().put("level", "debug").put("timestamp", true))
        root.put("dns", JSONObject().apply {
            put("servers", JSONArray().apply {
                // Yalnızca WARP/proxy uç noktalarını çözen fiziksel ağ DNS'i.
                // sing-box 1.14+, boş direct outbound'a verilen DNS detour'unu reddeder.
                put(JSONObject().put("tag", "bootstrap").put("type", "udp")
                    .put("server", "1.1.1.1"))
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
        root.put("inbounds", JSONArray().apply {
            put(JSONObject().apply {
                put("type", "tun"); put("tag", "in"); put("interface_name", "flare0")
                // sing-box 1.12+ eski inet4_address/inet6_address alanlarını reddeder.
                put("address", JSONArray().put("172.19.0.1/30")
                    .put("fdfe:dcba:9876::1/126"))
                put("mtu", TUN_MTU); put("auto_route", true); put("strict_route", false)
                // sniff artık route rule action'ı; inbound alanı sing-box 1.13'te kaldırıldı.
                // Android'de mixed stack TCP NAT'ı yerel listener'a geri yazımı
                // bazı cihazlarda takıldığı için TCP ve UDP'yi gVisor yönetir.
                put("stack", "gvisor")
            })
            // Uygulama kendi TUN politikasından muaf. Bağlantı testini bu
            // yalnızca localhost dinleyen girişten geçirerek aynı WARP/proxy
            // zincirini zorunlu olarak kullanıyoruz.
            if (probePort > 0) {
                put(JSONObject().apply {
                    put("type", "mixed"); put("tag", "flare-probe")
                    put("listen", "127.0.0.1"); put("listen_port", probePort)
                })
            }
        })

        val warpEndpoint = JSONObject().apply {
            put("type", "wireguard"); put("tag", "warp-out")
            put("address", JSONArray().apply {
                profile.wireGuardAddresses().forEach { put(it) }
            })
            put("private_key", profile.privateKey); put("mtu", WARP_MTU)
            // Uç nokta alan adıysa WARP DNS'ine geri düşmeden fiziksel
            // ağdaki bootstrap DNS ile çözümlenir.
            put("domain_resolver", "bootstrap")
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
        proxy?.let {
            outbounds.put(proxyOutbound(it, udpOverTcp = udpOverTcp)
                .put("domain_resolver", "bootstrap"))
        }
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

    fun proxyOutbound(
        e: ProxyEntry,
        tag: String = "exit-proxy",
        udpOverTcp: Boolean = false,
    ): JSONObject {
        val scheme = e.scheme.lowercase()
        val type = when (scheme) {
            "socks5", "socks5h", "socks" -> "socks"
            "ss" -> "shadowsocks"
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
                if (udpOverTcp) out.put("udp_over_tcp", JSONObject())
            }
            "ss" -> {
                out.put("method", e.method).put("password", e.password)
                if (udpOverTcp) out.put("udp_over_tcp", JSONObject())
            }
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
                        val shortId = e.params["sid"]?.takeIf { it.isNotBlank() }
                            ?: e.params["shortId"]?.takeIf { it.isNotBlank() }
                        shortId?.let { put("short_id", it) }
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

}
