package com.neo.mualiy.larp.flare.data

import android.os.Build
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.json.JSONObject
import java.io.IOException
import java.net.HttpURLConnection
import java.net.URL
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.TimeZone
import java.util.UUID

/** Hesapsız Cloudflare consumer WARP API istemcisi. */
object CloudflareApi {
    const val API_VERSION = "v0a5641"
    const val CLIENT_VERSION = "a-6.38.9-5641"

    class ApiException(message: String) : IOException(message)

    data class Registration(
        val profile: WarpProfile,
        val deviceId: String,
        val token: String,
        val license: String,
    )

    suspend fun register(publicKey: String, viaProxy: String = ""): Registration =
        withContext(Dispatchers.IO) {
            val installId = UUID.randomUUID().toString()
            val body = JSONObject().apply {
                put("key", publicKey)
                put("fcm_token", "")
                put("install_id", installId)
                put("locale", "tr_TR")
                put("model", "Android")
                put("tos", SimpleDateFormat("yyyy-MM-dd'T'HH:mm:ss'Z'", Locale.US).apply {
                    timeZone = TimeZone.getTimeZone("UTC")
                }.format(Date()))
                put("serial_number", UUID.randomUUID().toString())
                put("os_version", "${Build.VERSION.RELEASE}.0")
                put("key_type", "curve25519")
                put("tunnel_type", "wireguard")
            }
            val connection = URL("https://api.cloudflareclient.com/$API_VERSION/reg")
                .openConnection() as HttpURLConnection
            try {
                connection.requestMethod = "POST"
                connection.connectTimeout = 25_000
                connection.readTimeout = 25_000
                connection.doOutput = true
                connection.setRequestProperty("Content-Type", "application/json")
                connection.setRequestProperty("Accept", "application/json")
                connection.setRequestProperty("CF-Client-Version", CLIENT_VERSION)
                connection.setRequestProperty(
                    "User-Agent",
                    "1.1.1.1/$CLIENT_VERSION (Android ${Build.VERSION.RELEASE}.0)",
                )
                connection.outputStream.use { it.write(body.toString().toByteArray()) }
                val code = connection.responseCode
                val stream = if (code in 200..299) connection.inputStream
                             else connection.errorStream
                val text = stream?.bufferedReader()?.use { it.readText() }.orEmpty()
                if (code !in 200..299) {
                    throw ApiException("Cloudflare kaydı başarısız (HTTP $code): ${text.take(200)}")
                }
                val root = JSONObject(text)
                val config = root.getJSONObject("config")
                val iface = config.getJSONObject("interface")
                val peer = config.getJSONArray("peers").getJSONObject(0)
                val endpoint = peer.getJSONObject("endpoint")
                val addresses = iface.getJSONObject("addresses")
                val account = root.optJSONObject("account")
                val endpointPort = endpoint.getJSONArray("ports").optInt(0, 2408)
                val parsedEndpoint = EndpointParser.parse(
                    endpoint.optString("v4", endpoint.optString("v6")), endpointPort,
                )
                val profile = WarpProfile(
                    id = root.optString("id", UUID.randomUUID().toString()),
                    name = "WARP-${UUID.randomUUID().toString().take(4).uppercase()}",
                    privateKey = "", // çağıran private key'i bilir
                    addressV4 = addresses.optString("v4"),
                    addressV6 = addresses.optString("v6"),
                    peerPublicKey = peer.optString("public_key"),
                    endpointHost = parsedEndpoint.host,
                    endpointPort = parsedEndpoint.port,
                    deviceId = root.optString("id"),
                    token = root.optString("token"),
                    license = account?.optString("license") ?: "",
                )
                Registration(profile, profile.deviceId, profile.token, profile.license)
            } finally {
                connection.disconnect()
            }
        }
}
