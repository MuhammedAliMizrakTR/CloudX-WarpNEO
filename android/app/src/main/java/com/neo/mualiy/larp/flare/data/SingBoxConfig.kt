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

    fun isSupported(entry: ProxyEntry): Boolean =
        entry.scheme.lowercase() in SUPPORTED_SCHEMES && entry.unsupportedReason.isBlank()

    private val SUPPORTED_SCHEMES = setOf(
        "socks5", "socks5h", "socks", "ss", "trojan", "vless", "vmess",
        "hysteria2", "hy2", "hysteria", "tuic", "http", "https",
    )

    /** Parametreyi büyük/küçük harf duyarsız bulur (fp/fingerprint, pbk/publicKey…). */
    private fun ProxyEntry.param(vararg keys: String): String? {
        for (key in keys) {
            params[key]?.let { return it }
            params.entries.firstOrNull { it.key.equals(key, ignoreCase = true) }
                ?.let { return it.value }
        }
        return null
    }

    private fun ProxyEntry.paramTruthy(vararg keys: String): Boolean =
        param(*keys)?.trim()?.lowercase() in setOf("1", "true", "yes", "on")

    private fun ProxyEntry.intParam(vararg keys: String): Int? =
        param(*keys)?.trim()?.let { it.toIntOrNull() ?: it.toDoubleOrNull()?.toInt() }

    private fun ProxyEntry.transport(): String {
        val net = (param("type", "network", "net") ?: "tcp").lowercase()
        return when (net) {
            "websocket" -> "ws"
            "h2" -> "http"
            "http-upgrade" -> "httpupgrade"
            else -> net
        }
    }

    private fun ProxyEntry.sniOrHost(): String =
        param("sni", "servername", "server_name", "peer")?.takeIf { it.isNotBlank() }
            ?: param("host")?.takeIf { it.isNotBlank() } ?: host

    /**
     * packet_encoding parametresini normalize eder.
     * null = parametre yok; "" = açıkça kapatılmış; aksi halde xudp/packetaddr.
     */
    private fun ProxyEntry.packetEncoding(): String? {
        val raw = param("packet_encoding", "packetencoding", "packet-encoding")
            ?: return null
        return when (raw.trim().lowercase().replace("-", "").replace("_", "")) {
            "xudp" -> "xudp"
            "packetaddr" -> "packetaddr"
            else -> ""
        }
    }

    private fun ProxyEntry.ssPlugin(): Pair<String, String>? {
        val raw = param("plugin")?.takeIf { it.isNotBlank() } ?: return null
        val name = raw.substringBefore(';').trim().lowercase()
        val opts = raw.substringAfter(';', "").trim()
        val mapped = when (name) {
            "obfs", "obfs-local" -> "obfs-local"
            "v2ray-plugin" -> "v2ray-plugin"
            else -> return null
        }
        return mapped to opts
    }

    /**
     * @param udpOverTcp true ise alternatif UDP taşıma konfigürasyonu üretilir:
     * SS/SOCKS'ta gerçek UDP-over-TCP açılır; VLESS/VMess'te packet_encoding
     * diğer kodlamaya çevrilir. (Eski kod `{}` boş nesnesi yazıyordu; sing-box
     * bunu enabled=false olarak okuduğu için yedek hiç devreye girmiyordu.)
     */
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
        val security = (e.param("security") ?: "").lowercase()
        val sni = e.sniOrHost()
        val tlsEnabled = when (scheme) {
            "trojan", "hysteria2", "hy2", "hysteria", "tuic", "https" ->
                security !in setOf("none", "off")
            else -> security in setOf("tls", "reality", "xtls") ||
                !e.param("pbk", "publickey", "public_key").isNullOrBlank()
        }
        when (scheme) {
            "socks5", "socks5h", "socks" -> {
                out.put("version", "5")
                if (e.uuid.isNotBlank()) out.put("username", e.uuid)
                if (e.password.isNotBlank()) out.put("password", e.password)
                if (udpOverTcp) out.put("udp_over_tcp", true)
            }
            "ss" -> {
                out.put("method", e.method).put("password", e.password)
                e.ssPlugin()?.let { (name, opts) ->
                    out.put("plugin", name)
                    if (opts.isNotBlank()) out.put("plugin_opts", opts)
                }
                if (udpOverTcp) out.put("udp_over_tcp", true)
            }
            "trojan" -> out.put("password", e.password)
            "vless" -> {
                out.put("uuid", e.uuid)
                e.param("flow")?.takeIf { it.isNotBlank() }?.let { out.put("flow", it) }
                val explicit = e.packetEncoding()
                val encoding = if (udpOverTcp) {
                    if (explicit == "packetaddr") "xudp" else "packetaddr"
                } else {
                    explicit ?: "xudp"
                }
                out.put("packet_encoding", encoding)
            }
            "vmess" -> {
                out.put("uuid", e.uuid).put("security", e.method.ifBlank { "auto" })
                e.intParam("alter_id", "alterid", "aid")?.let { out.put("alter_id", it) }
                val explicit = e.packetEncoding()
                if (explicit != null) {
                    out.put("packet_encoding", explicit)
                } else if (udpOverTcp) {
                    // Alternatif denemede XUDP kodlamasını zorla; varsayılan
                    // (çalışan) davranış alanın yokluğudur, dokunulmuyor.
                    out.put("packet_encoding", "xudp")
                }
            }
            "hysteria2", "hy2" -> {
                out.put("password", e.password)
                val obfsType = e.param("obfs")?.takeIf { it.isNotBlank() }
                val obfsPassword = e.param("obfs-password", "obfs_password")
                    ?.takeIf { it.isNotBlank() }
                if (obfsType != null) {
                    val obfs = JSONObject().put("type", obfsType)
                    if (obfsPassword != null) obfs.put("password", obfsPassword)
                    out.put("obfs", obfs)
                } else if (obfsPassword != null) {
                    out.put("obfs", JSONObject().put("type", "salamander")
                        .put("password", obfsPassword))
                }
                e.intParam("up_mbps", "upmbps", "up")?.let { out.put("up_mbps", it) }
                e.intParam("down_mbps", "downmbps", "down")?.let { out.put("down_mbps", it) }
                e.param("ports", "mport")?.takeIf { it.isNotBlank() }?.let { ports ->
                    out.put("server_ports", JSONArray().apply {
                        ports.split(',').map { it.trim() }
                            .filter { it.isNotBlank() }.forEach { put(it) }
                    })
                }
            }
            "hysteria" -> {
                // Hysteria v1 `password` değil `auth_str` ve düz obfs metni ister.
                if (e.password.isNotBlank()) out.put("auth_str", e.password)
                e.param("obfs")?.takeIf { it.isNotBlank() }?.let { out.put("obfs", it) }
                e.intParam("up_mbps", "upmbps", "up")?.let { out.put("up_mbps", it) }
                e.intParam("down_mbps", "downmbps", "down")?.let { out.put("down_mbps", it) }
            }
            "tuic" -> {
                out.put("uuid", e.uuid).put("password", e.password)
                e.param("congestion_control", "congestion-controller", "congestioncontrol")
                    ?.takeIf { it.isNotBlank() }
                    ?.let { out.put("congestion_control", it) }
                e.param("udp_relay_mode", "udp-relay-mode")?.lowercase()
                    ?.takeIf { it == "native" || it == "quic" }
                    ?.let { out.put("udp_relay_mode", it) }
            }
            "http", "https" -> {
                if (e.uuid.isNotBlank()) out.put("username", e.uuid)
                if (e.password.isNotBlank()) out.put("password", e.password)
            }
        }
        if (scheme in setOf("vless", "vmess", "trojan", "hysteria2", "hy2",
                "hysteria", "tuic", "https")) {
            out.put("tls", JSONObject().apply {
                put("enabled", tlsEnabled); put("server_name", sni)
                // Bedava hy2/tuic/vless düğümlerinin çoğu self-signed sertifika
                // kullanır ve bunu `insecure=1` ile belirtir; eskiden bu
                // parametre hiç okunmuyordu ve TLS doğrulama takılıyordu.
                if (e.paramTruthy("insecure", "allow_insecure", "allowinsecure"))
                    put("insecure", true)
                val fingerprint = e.param("fingerprint", "fp")?.takeIf { it.isNotBlank() }
                // Reality client uTLS olmadan başlatılamaz; fp vermeyen listelerde
                // yaygın kullanılan chrome parmak izini varsayılan yap.
                val effectiveFingerprint = fingerprint ?: "chrome".takeIf { security == "reality" }
                effectiveFingerprint?.let {
                    put("utls", JSONObject().put("enabled", true).put("fingerprint", it))
                }
                e.param("alpn")?.split(',', ';', '|')?.map { it.trim() }?.filter { it.isNotBlank() }
                    ?.takeIf { it.isNotEmpty() }?.let {
                        put("alpn", JSONArray().apply { it.forEach { value -> put(value) } })
                    }
                if (security == "reality") {
                    val publicKey = e.param("pbk", "publickey", "public_key")
                        ?.takeIf { it.isNotBlank() }
                    if (publicKey != null) put("reality", JSONObject().apply {
                        put("enabled", true); put("public_key", publicKey)
                        e.param("sid", "shortid", "short_id")?.takeIf { it.isNotBlank() }
                            ?.let { put("short_id", it) }
                    })
                }
            })
            if (scheme in setOf("vless", "vmess", "trojan")) {
                val net = e.transport()
                val path = e.param("path")?.takeIf { it.isNotBlank() } ?: "/"
                val host = e.param("host")?.takeIf { it.isNotBlank() } ?: sni
                when (net) {
                    "ws" -> out.put("transport", JSONObject().apply {
                        put("type", "ws"); put("path", path)
                        put("headers", JSONObject().put("Host", host))
                        e.intParam("ed", "max_early_data")?.takeIf { it > 0 }?.let {
                            put("max_early_data", it)
                            put("early_data_header_name", "Sec-WebSocket-Protocol")
                        }
                    })
                    "grpc" -> {
                        // gRPC servis adı URI'de `serviceName` parametresiyle gelir;
                        // path'ten okumak servis adını boş bırakıyordu.
                        val service = (e.param("servicename", "service_name", "service-name")
                            ?: path).trimStart('/')
                        out.put("transport", JSONObject().put("type", "grpc")
                            .put("service_name", service))
                    }
                    "http" -> out.put("transport", JSONObject().put("type", "http")
                        .put("host", JSONArray().put(host)).put("path", path))
                    "httpupgrade" -> out.put("transport", JSONObject().apply {
                        put("type", "httpupgrade"); put("host", host); put("path", path)
                        put("headers", JSONObject().put("Host", host))
                    })
                    "quic" -> out.put("transport", JSONObject().put("type", "quic"))
                }
            }
        }
        return out
    }

}
