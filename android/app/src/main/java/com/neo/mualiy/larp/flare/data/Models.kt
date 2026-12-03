package com.neo.mualiy.larp.flare.data

import org.json.JSONObject
import java.util.Locale

fun normalizeCountryCode(code: String): String {
    val normalized = code.uppercase(Locale.ROOT).filter { it in 'A'..'Z' }
    return if (normalized.length == 2 && normalized in Locale.getISOCountries()) normalized else ""
}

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
    fun endpoint(): String {
        val parsed = EndpointParser.parse(endpointHost, endpointPort)
        return if (parsed.host.contains(':')) "[${parsed.host}]:${parsed.port}"
        else "${parsed.host}:${parsed.port}"
    }

    fun toJson(): JSONObject = JSONObject().apply {
        put("id", id); put("name", name); put("private_key", privateKey)
        put("address_v4", addressV4); put("address_v6", addressV6)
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
    var geoGuessed: Boolean = false,
    val raw: String = "",
) {
    val udpCapable: Boolean
        get() = when (scheme.lowercase()) {
            "socks5", "socks5h", "socks", "ss", "hysteria2", "hy2",
            "hysteria", "tuic" -> true
            "vless" -> (params["flow"] ?: "").contains("xudp", true)
            else -> false
        }

    val label: String
        get() {
            val safe = name.replace(FLAG_REGEX.toRegex(), "").trim()
            val display = if (safe.isNotBlank()) safe else "$host:$port"
            return "$display  [$scheme${if (country.isNotBlank()) " · $country" else ""}]"
        }

    fun toJson(): JSONObject = JSONObject().apply {
        put("scheme", scheme); put("name", name); put("host", host); put("port", port)
        put("uuid", uuid); put("password", password); put("method", method)
        put("params", JSONObject(params)); put("country", country); put("raw", raw)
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
) {
    fun toJson(): JSONObject = JSONObject().apply {
        put("name", name); put("url", url); put("original", original)
        put("added", added); put("last_fetch", lastFetch); put("count", count)
    }

    companion object {
        fun fromJson(o: JSONObject): Subscription = Subscription(
            name = o.optString("name"), url = o.optString("url"),
            original = o.optString("original"), added = o.optLong("added"),
            lastFetch = o.optLong("last_fetch"), count = o.optInt("count"),
        )
    }
}

enum class VpnState { DISCONNECTED, CONNECTING, CONNECTED, DISCONNECTING, ERROR }

data class VpnStatus(
    val state: VpnState = VpnState.DISCONNECTED,
    val message: String = "",
    val elapsedSeconds: Long = 0L,
    val rxBytes: Long = 0L,
    val txBytes: Long = 0L,
)
