package com.neo.mualiy.larp.flare.data

import android.content.Context
import org.json.JSONArray
import org.json.JSONObject
import java.io.File

/** `profiles.json` tabanlı, 0600 izinli yerel profil deposu. */
object ProfileStore {
    private lateinit var file: File
    private var data = JSONObject()

    fun init(context: Context) {
        file = File(context.filesDir, "profiles.json")
        if (file.exists()) {
            runCatching { data = JSONObject(file.readText()) }.getOrElse { data = JSONObject() }
        }
        data.put("profiles", data.optJSONArray("profiles") ?: JSONArray())
    }

    @Synchronized
    fun all(): List<WarpProfile> {
        val arr = data.optJSONArray("profiles") ?: return emptyList()
        return (0 until arr.length()).mapNotNull { i ->
            runCatching { WarpProfile.fromJson(arr.getJSONObject(i)) }.getOrNull()
        }
    }

    @Synchronized
    fun active(): WarpProfile? {
        val id = data.optString("active")
        return all().firstOrNull { it.id == id } ?: all().lastOrNull()
    }

    @Synchronized
    fun save(profile: WarpProfile) {
        val arr = data.optJSONArray("profiles") ?: JSONArray()
        val index = (0 until arr.length()).firstOrNull {
            arr.getJSONObject(it).optString("id") == profile.id
        } ?: -1
        if (index >= 0) arr.put(index, profile.toJson()) else arr.put(profile.toJson())
        data.put("profiles", arr)
        data.put("active", profile.id)
        persist()
    }

    @Synchronized
    fun remove(id: String) {
        val arr = data.optJSONArray("profiles") ?: return
        val out = JSONArray()
        for (i in 0 until arr.length()) {
            val o = arr.getJSONObject(i)
            if (o.optString("id") != id) out.put(o)
        }
        data.put("profiles", out)
        if (data.optString("active") == id) {
            data.put("active", if (out.length() > 0) out.getJSONObject(out.length() - 1)
                .optString("id") else "")
        }
        persist()
    }

    @Synchronized
    fun importWgQuick(text: String, name: String): WarpProfile {
        fun field(key: String): String = Regex("(?m)^\\s*$key\\s*=\\s*(.+?)\\s*$")
            .find(text)?.groupValues?.get(1).orEmpty()
        val addresses = field("Address").split(',').map { it.trim() }
        val dns = field("DNS").split(',').firstOrNull { it.contains('.') || it.contains(':') }
            ?: "1.1.1.1"
        val endpoint = field("Endpoint")
        val host = endpoint.substringBeforeLast(':', endpoint)
        val port = endpoint.substringAfterLast(':', "2408").toIntOrNull() ?: 2408
        val profile = WarpProfile(
            id = java.util.UUID.randomUUID().toString().take(12),
            name = name.ifBlank { "ice-aktarilan" },
            privateKey = field("PrivateKey"),
            addressV4 = addresses.firstOrNull { it.contains('.') } ?: "172.16.0.2/32",
            addressV6 = addresses.firstOrNull { it.contains(':') } ?: "2606:4700:110::1/128",
            peerPublicKey = field("PublicKey"), endpointHost = host, endpointPort = port,
        )
        save(profile)
        return profile
    }

    private fun persist() {
        runCatching {
            val tmp = File(file.parentFile, "profiles.tmp")
            tmp.writeText(data.toString(2))
            tmp.setReadable(false, false); tmp.setWritable(false, false)
            tmp.setReadable(true, true); tmp.setWritable(true, true)
            if (!tmp.renameTo(file)) { tmp.copyTo(file, overwrite = true); tmp.delete() }
        }
    }
}
