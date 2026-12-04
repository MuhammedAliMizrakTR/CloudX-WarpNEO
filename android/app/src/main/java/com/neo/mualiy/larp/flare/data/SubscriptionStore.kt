package com.neo.mualiy.larp.flare.data

import android.content.Context
import org.json.JSONArray
import org.json.JSONObject
import java.io.File

object SubscriptionStore {
    private lateinit var file: File
    private var data = JSONObject()

    fun init(context: Context) {
        file = File(context.filesDir, "subscriptions.json")
        if (file.exists()) {
            runCatching { data = JSONObject(file.readText()) }.getOrElse { data = JSONObject() }
        }
        data.put("subscriptions", data.optJSONArray("subscriptions") ?: JSONArray())
    }

    @Synchronized
    fun all(): List<Subscription> {
        val arr = data.optJSONArray("subscriptions") ?: return emptyList()
        return (0 until arr.length()).mapNotNull {
            runCatching { Subscription.fromJson(arr.getJSONObject(it)) }.getOrNull()
        }
    }

    @Synchronized
    fun add(input: String, customName: String = ""): Subscription {
        val original = input.trim()
        val url = SubParser.normalizeUrl(original)
        all().firstOrNull { it.url == url || it.original == original }?.let { return it }
        val base = customName.ifBlank { SubParser.nameFromUrl(url) }
        var name = base
        var n = 2
        while (all().any { it.name == name }) name = "$base-${n++}"
        val sub = Subscription(name = name, url = url, original = original)
        val arr = data.optJSONArray("subscriptions") ?: JSONArray()
        arr.put(sub.toJson()); data.put("subscriptions", arr)
        if (data.optString("active").isBlank()) data.put("active", name)
        persist()
        return sub
    }

    @Synchronized
    fun remove(name: String): Boolean {
        val arr = data.optJSONArray("subscriptions") ?: return false
        val out = JSONArray()
        for (i in 0 until arr.length()) {
            val o = arr.getJSONObject(i)
            if (o.optString("name") != name) out.put(o)
        }
        if (out.length() == arr.length()) return false
        data.put("subscriptions", out)
        if (data.optString("active") == name) {
            data.put("active", if (out.length() > 0) out.getJSONObject(0).optString("name") else "")
        }
        persist(); return true
    }

    @Synchronized
    fun markFetched(name: String, count: Int) {
        val arr = data.optJSONArray("subscriptions") ?: return
        for (i in 0 until arr.length()) {
            val o = arr.getJSONObject(i)
            if (o.optString("name") == name) {
                o.put("last_fetch", System.currentTimeMillis()); o.put("count", count)
                o.remove("last_error")
            }
        }
        data.put("subscriptions", arr); persist()
    }

    @Synchronized
    fun markFailed(name: String, error: String) {
        val arr = data.optJSONArray("subscriptions") ?: return
        for (i in 0 until arr.length()) {
            val o = arr.getJSONObject(i)
            if (o.optString("name") == name) {
                o.put("last_fetch", System.currentTimeMillis())
                o.put("last_error", error.take(300))
            }
        }
        data.put("subscriptions", arr); persist()
    }

    @Synchronized
    fun countryCache(): Map<String, String> {
        val obj = data.optJSONObject("geo_cache") ?: return emptyMap()
        return buildMap { obj.keys().forEach { key -> put(key, obj.optString(key)) } }
    }

    @Synchronized
    fun cacheCountries(values: Map<String, String>) {
        if (values.isEmpty()) return
        val obj = data.optJSONObject("geo_cache") ?: JSONObject()
        values.forEach { (ip, code) -> if (code.isNotBlank()) obj.put(ip, code) }
        data.put("geo_cache", obj); persist()
    }

    @Synchronized
    fun selectedProxy(): ProxyEntry? {
        val json = data.optJSONObject("selected_proxy") ?: return null
        return runCatching { ProxyEntry.fromJson(json) }.getOrNull()
    }

    @Synchronized
    fun selectProxy(entry: ProxyEntry?) {
        if (entry == null) data.remove("selected_proxy") else data.put("selected_proxy", entry.toJson())
        persist()
    }

    private fun persist() {
        runCatching {
            val tmp = File(file.parentFile, "subscriptions.tmp")
            tmp.writeText(data.toString(2))
            tmp.setReadable(false, false); tmp.setWritable(false, false)
            tmp.setReadable(true, true); tmp.setWritable(true, true)
            if (!tmp.renameTo(file)) { tmp.copyTo(file, overwrite = true); tmp.delete() }
        }
    }
}
