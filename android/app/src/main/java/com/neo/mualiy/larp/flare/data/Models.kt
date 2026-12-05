package com.neo.mualiy.larp.flare.data

import org.json.JSONObject
import java.util.Locale

fun normalizeCountryCode(code: String): String {
    val normalized = code.uppercase(Locale.ROOT).filter { it in 'A'..'Z' }
    return if (normalized.length == 2 && normalized in Locale.getISOCountries()) normalized else ""
}

private fun cidrAddress(value: String, prefix: Int, fallback: String): String {
    val address = value.trim().substringBefore('%')
    if (address.isBlank()) return fallback
    val base = address.substringBefore('/')
    if (base.isBlank()) return fallback
    val supplied = address.substringAfter('/', "").toIntOrNull()
    val mask = supplied?.takeIf { it in 0..prefix } ?: prefix
    return "$base/$mask"
}

enum class ProxyHealth { UNKNOWN, CHECKING, HEALTHY, UNHEALTHY, UNSUPPORTED }

data class WarpProfile(
    val id: String,
    val name: String,
    val privateKey: String,
    val addressV4: String,
    val addressV6: String,
    val peerPublicKey: String,
    val endpointHost: String,
    val endpointPort: Int,
    val deviceId: String = "",
    val token: String = "",
    val license: String = "",
    val createdAt: Long = System.currentTimeMillis(),
) {
    /** sing-box WireGuard endpoint'leri netip.Prefix ister; çıplak IP'yi /32 veya /128 yapar. */
    fun interfaceV4(): String = cidrAddress(addressV4, 32, "172.16.0.2/32")
    fun interfaceV6(): String = cidrAddress(addressV6, 128, "2606:4700:110::1/128")
    fun wireGuardAddresses(): List<String> = listOfNotNull(
        interfaceV4().takeIf { addressV4.isNotBlank() },
        interfaceV6().takeIf { addressV6.isNotBlank() },
    ).ifEmpty { listOf(interfaceV4()) }

    fun endpoint(): String {
        val parsed = EndpointParser.parse(endpointHost, endpointPort)
        return if (parsed.host.contains(':')) "[${parsed.host}]:${parsed.port}"
        else "${parsed.host}:${parsed.port}"
    }

    fun toJson(): JSONObject = JSONObject().apply {
        put("id", id); put("name", name); put("private_key", privateKey)
        put("address_v4", interfaceV4()); put("address_v6", interfaceV6())
        put("peer_public_key", peerPublicKey); put("endpoint_host", endpointHost)
        put("endpoint_port", endpointPort); put("device_id", deviceId)
        put("token", token); put("license", license); put("created_at", createdAt)
    }

    companion object {
        fun fromJson(o: JSONObject): WarpProfile = WarpProfile(
            id = o.optString("id"), name = o.optString("name"),
            privateKey = o.optString("private_key"),
            addressV4 = o.optString("address_v4"), addressV6 = o.optString("address_v6"),
            peerPublicKey = o.optString("peer_public_key"),
            endpointHost = o.optString("endpoint_host"),
            endpointPort = o.optInt("endpoint_port", 2408),
            deviceId = o.optString("device_id"), token = o.optString("token"),
            license = o.optString("license"), createdAt = o.optLong("created_at"),
        )
    }
}

data class ProxyEntry(
    val scheme: String,
    val name: String,
    val host: String,
    val port: Int,
    val uuid: String = "",
    val password: String = "",
    val method: String = "",
    val params: Map<String, String> = emptyMap(),
    var country: String = "",
    var alive: Boolean? = null,
    var rttMs: Double = 0.0,
    var urlLatencyMs: Double = 0.0,
    var health: ProxyHealth = ProxyHealth.UNKNOWN,
    var healthDetail: String = "",
    var checkedAt: Long = 0L,
    var geoGuessed: Boolean = false,
    var source: String = "",
    val raw: String = "",
) {
    private fun paramCI(vararg keys: String): String? {
        val lowered = params.entries.associate { it.key.lowercase() to it.value }
        for (key in keys) lowered[key.lowercase()]?.let { return it }
        return null
    }

    /** QUIC tabanlı şemalar: sunucu yalnızca UDP dinler, TCP testi yapılmaz. */
    val isQuic: Boolean
        get() = scheme.lowercase() in setOf("hysteria2", "hy2", "hysteria", "tuic")

    /**
     * Bu düğümün sing-box zincirinde neden kullanılamayacağı; boşsa kullanılabilir.
     * (XHTTP/KCP transport'ları ve eksik kimlik bilgileri eskiden "sağlıklı"
     * işaretlenip seçimden sonra sessizce başarısız oluyordu.)
     */
    val unsupportedReason: String
        get() {
            val s = scheme.lowercase()
            val net = (paramCI("type", "network", "net") ?: "tcp").lowercase()
            return when {
                s == "ssr" -> "SSR, sing-box tarafından desteklenmiyor"
                s in setOf("vless", "vmess", "trojan") &&
                    net in setOf("xhttp", "splithttp", "kcp") ->
                    "sing-box $net transport'unu desteklemiyor"
                s == "vless" && uuid.isBlank() -> "VLESS UUID eksik"
                s == "vmess" && uuid.isBlank() -> "VMess UUID eksik"
                s == "trojan" && password.isBlank() -> "Trojan parolası eksik"
                s in setOf("hysteria2", "hy2", "hysteria") && password.isBlank() ->
                    "Hysteria parolası eksik"
                s == "tuic" && uuid.isBlank() -> "TUIC UUID eksik"
                s == "ss" && (method.isBlank() || password.isBlank()) ->
                    "Shadowsocks method/parolası eksik"
                s == "ss" && paramCI("plugin")?.substringBefore(';')?.trim()?.lowercase()
                    ?.let { it !in setOf("obfs", "obfs-local", "v2ray-plugin") } == true ->
                    "Shadowsocks plugin'i desteklenmiyor: ${paramCI("plugin")}"
                else -> ""
            }
        }

    val udpCapable: Boolean
        get() = unsupportedReason.isBlank() && when (scheme.lowercase()) {
            // sing-box 1.14.7 bu protokollerin tamamında UDP paket bağlantısını
            // TCP/QUIC üzerinden taşıyabilir. VLESS'ta varsayılan packet_encoding
            // xudp'dir; Trojan ve VMess de UDP-over-TCP destekler.
            "socks5", "socks5h", "socks", "ss", "vless", "vmess", "trojan",
            "hysteria2", "hy2", "hysteria", "tuic" -> true
            else -> false
        }

    val stableId: String
        get() = listOf(scheme.lowercase(), host.lowercase(), port.toString(), uuid, password, method).joinToString("|")

    val selectable: Boolean
        get() = udpCapable && health != ProxyHealth.UNHEALTHY &&
            health != ProxyHealth.UNSUPPORTED

    /** Aynı çıkışın yeniden test edilmiş kopyasını bulur; health bilgisini tazeler. */
    fun latestMatching(entries: List<ProxyEntry>): ProxyEntry =
        entries.firstOrNull { it.matchesTarget(this) } ?: this

    fun matchesTarget(other: ProxyEntry): Boolean =
        scheme.equals(other.scheme, ignoreCase = true) &&
            host.equals(other.host, ignoreCase = true) &&
            port == other.port && uuid == other.uuid && password == other.password

    val sortRank: Int
        get() = when {
            !udpCapable || health == ProxyHealth.UNSUPPORTED -> 4
            health == ProxyHealth.UNHEALTHY -> 3
            health == ProxyHealth.CHECKING -> 2
            health == ProxyHealth.HEALTHY -> 0
            else -> 1
        }

    val latencyMs: Double
        get() = rttMs

    val label: String
        get() {
            val safe = name.replace(FLAG_REGEX.toRegex(), "").trim()
            val display = if (safe.isNotBlank()) safe else "$host:$port"
            return "$display  [${if (scheme.equals("hy2", true)) "hysteria2" else scheme}${if (country.isNotBlank()) " · $country" else ""}]"
        }

    fun toJson(): JSONObject = JSONObject().apply {
        put("scheme", scheme); put("name", name); put("host", host); put("port", port)
        put("uuid", uuid); put("password", password); put("method", method)
        put("params", JSONObject(params)); put("country", country); put("raw", raw)
        put("source", source); put("url_latency_ms", urlLatencyMs)
        put("health", health.name); put("health_detail", healthDetail)
        put("checked_at", checkedAt); put("tcp_rtt_ms", rttMs)
        if (alive != null) put("alive", alive)
    }

    companion object {
        fun fromJson(o: JSONObject): ProxyEntry {
            val p = o.optJSONObject("params") ?: JSONObject()
            val params = mutableMapOf<String, String>()
            p.keys().forEach { params[it] = p.optString(it) }
            return ProxyEntry(
                scheme = o.optString("scheme"), name = o.optString("name"),
                host = o.optString("host"), port = o.optInt("port"),
                uuid = o.optString("uuid"), password = o.optString("password"),
                method = o.optString("method"), params = params,
                country = o.optString("country"), raw = o.optString("raw"),
                source = o.optString("source"), urlLatencyMs = o.optDouble("url_latency_ms", 0.0),
                health = runCatching { ProxyHealth.valueOf(o.optString("health")) }
                    .getOrDefault(ProxyHealth.UNKNOWN),
                healthDetail = o.optString("health_detail"), checkedAt = o.optLong("checked_at"),
                rttMs = o.optDouble("tcp_rtt_ms", 0.0),
                alive = if (o.has("alive") && !o.isNull("alive")) o.optBoolean("alive") else null,
            )
        }

        private val FLAG_REGEX =
            "[\uD83C-\uDBFF\uDC00-\uDFFF\u2600-\u27BF]"
    }
}

data class Subscription(
    val name: String,
    val url: String,
    val original: String = "",
    val added: Long = System.currentTimeMillis(),
    var lastFetch: Long = 0L,
    var count: Int = 0,
    var lastError: String = "",
) {
    fun toJson(): JSONObject = JSONObject().apply {
        put("name", name); put("url", url); put("original", original)
        put("added", added); put("last_fetch", lastFetch); put("count", count)
        put("last_error", lastError)
    }

    companion object {
        fun fromJson(o: JSONObject): Subscription = Subscription(
            name = o.optString("name"), url = o.optString("url"),
            original = o.optString("original"), added = o.optLong("added"),
            lastFetch = o.optLong("last_fetch"), count = o.optInt("count"),
            lastError = o.optString("last_error"),
        )
    }
}

enum class VpnState { DISCONNECTED, CONNECTING, CONNECTED, DISCONNECTING, ERROR }

/** Bağlantı doğrulamasının kullanıcıya gösterilebilir sonucu. */
data class ProbeStep(
    val name: String,
    val ok: Boolean,
    val code: String,
    val detail: String = "",
    val elapsedMs: Long = 0L,
    val value: String = "",
)

data class VpnDiagnostics(
    val physicalIp: String = "",
    val exitIp: String = "",
    val httpStatus: Int? = null,
    val udpExternalAddress: String = "",
    val udpLatencyMs: Int? = null,
    val checks: List<ProbeStep> = emptyList(),
    val failureCode: String = "",
    val failureDetail: String = "",
    val checkedAt: Long = 0L,
)

data class VpnStatus(
    val state: VpnState = VpnState.DISCONNECTED,
    val message: String = "",
    val elapsedSeconds: Long = 0L,
    val rxBytes: Long = 0L,
    val txBytes: Long = 0L,
    val diagnostics: VpnDiagnostics = VpnDiagnostics(),
)
