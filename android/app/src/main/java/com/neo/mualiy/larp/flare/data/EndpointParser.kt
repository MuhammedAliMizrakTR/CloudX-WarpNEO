package com.neo.mualiy.larp.flare.data

/** Cloudflare WARP endpoint metinlerini güvenli biçimde host/port olarak ayırır. */
object EndpointParser {
    data class Endpoint(val host: String, val port: Int)

    fun parse(raw: String, fallbackPort: Int = 2408): Endpoint {
        val value = raw.trim().trim('"', '\'')
        if (value.isBlank()) return Endpoint("", fallbackPort)

        if (value.startsWith("[")) {
            val close = value.indexOf(']')
            if (close > 0) {
                val host = value.substring(1, close)
                val suffix = value.substring(close + 1).removePrefix(":")
                val port = suffix.toIntOrNull()?.takeIf { it in 1..65535 } ?: fallbackPort
                return Endpoint(host, port)
            }
        }

        val parts = value.split(':')
        // Cloudflare bazı yanıtlarda IPv4 adresini "162.159.192.2:0:2408"
        // biçiminde döndürüyor. Bu durumda host ilk, port son parçadır.
        if (parts.size >= 2 && parts.first().contains('.')) {
            val port = parts.last().toIntOrNull()?.takeIf { it in 1..65535 } ?: fallbackPort
            return Endpoint(parts.first(), port)
        }
        if (parts.size == 2) {
            val port = parts[1].toIntOrNull()?.takeIf { it in 1..65535 } ?: fallbackPort
            return Endpoint(parts[0], port)
        }

        // Köşeli parantezsiz IPv6 adreslerinde son ":0" Cloudflare'nın
        // endpoint eki olabilir; gerçek IPv6 adresini koru.
        val host = if (value.endsWith(":0")) value.dropLast(2) else value
        return Endpoint(host, fallbackPort)
    }
}
