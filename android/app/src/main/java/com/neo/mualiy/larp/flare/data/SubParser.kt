package com.neo.mualiy.larp.flare.data

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.sync.Semaphore
import kotlinx.coroutines.sync.withPermit
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import org.json.JSONObject
import java.io.ByteArrayOutputStream
import java.net.HttpURLConnection
import java.net.InetSocketAddress
import java.net.Socket
import java.net.URI
import java.net.URL
import java.net.URLDecoder
import java.nio.charset.StandardCharsets
import java.util.Locale
import java.util.concurrent.Callable
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.Executors
import java.util.concurrent.FutureTask
import java.util.concurrent.TimeUnit
import java.util.concurrent.TimeoutException
import java.util.concurrent.atomic.AtomicReference
import java.util.zip.GZIPInputStream
import java.util.zip.Inflater

/**
 * Python `subs.py` modülünün Android portu.
 * Base64 liste + düz URI listesi + basit Clash YAML; sn:// kısayolları.
 */
object SubParser {

    val SUB_SOURCES: Map<String, Pair<String, String>> = linkedMapOf(
        "alirewa" to ("https://raw.githubusercontent.com/Alirewa/V2ray-Configs/main/sub1.txt"
            to "trojan + vless, 15 dk'da bir"),
        "dabao" to ("https://raw.githubusercontent.com/DaBao-Lee/V2RayN-NodeShare/main/base64"
            to "vless/ss/socks/trojan, Çince ad + ülke"),
        "miladtahanian" to ("https://raw.githubusercontent.com/miladtahanian/Config-Collector/main/mixed_iran.txt"
            to "315+ proxy, en büyük liste"),
        "pawdroid" to ("https://raw.githubusercontent.com/Pawdroid/Free-servers/main/sub"
            to "ss/vless/hysteria2, 6 saatte bir"),
        "barry-far" to ("https://raw.githubusercontent.com/barry-far/V2ray-Config/main/Sub1.txt"
            to "202+ ss proxy, bayrak emojili"),
        "0xradikal" to ("https://raw.githubusercontent.com/0xRadikal/Free-v2ray-Configs/main/verified/configs_base64.txt"
            to "vless/vmess/ss, doğrulanmış liste"),
    )

    private val URL_REPLACEMENTS = mapOf(
        "https://raw.githubusercontent.com/0xRadikal/Free-v2ray-Configs/main/all_configs.txt" to
            "https://raw.githubusercontent.com/0xRadikal/Free-v2ray-Configs/main/verified/configs_base64.txt",
    )

    // --- sn:// -----------------------------------------------------------

    fun decodeSnLink(link: String): String {
        require(link.startsWith("sn://", true)) { "sn:// bağlantısı değil" }
        val uri = URI(link)
        val payload = uri.rawQuery ?: uri.path.orEmpty()
        require(payload.isNotBlank()) { "sn:// yükü boş" }
        val bytes = decodeBase64Fuzzy(payload) ?: error("sn:// Base64 yükü çözümlenemedi")
        val inflated = try {
            val inflater = Inflater()
            inflater.setInput(bytes)
            val out = ByteArrayOutputStream()
            val buf = ByteArray(8192)
            while (!inflater.finished()) {
                val n = inflater.inflate(buf)
                if (n == 0 && (inflater.needsDictionary() || inflater.needsInput())) break
                out.write(buf, 0, n)
            }
            inflater.end()
            out.toByteArray()
        } catch (_: Exception) {
            bytes
        }
        val text = String(inflated, StandardCharsets.UTF_8)
        return Regex("https?://[^\\s\\x00-\\x1F\\x7F]+")
            .find(text)?.value?.trimEnd('\u0000')
            ?: error("sn:// yükünde URL bulunamadı")
    }

    fun normalizeUrl(input: String): String {
        val value = input.trim()
        URL_REPLACEMENTS[value]?.let { return it }
        return if (value.startsWith("sn://", true)) decodeSnLink(value) else value
    }

    fun nameFromUrl(url: String): String {
        val uri = URI(url)
        val parts = uri.path.orEmpty().split('/').filter { it.isNotBlank() }
        val label = if (uri.host?.endsWith("raw.githubusercontent.com") == true && parts.size >= 2)
            parts.take(2).joinToString("-") else parts.lastOrNull() ?: uri.host ?: "sub"
        return label.replace(Regex("\\.(txt|yaml|yml|json|b64|base64|sub)$"), "")
            .replace(Regex("[^A-Za-z0-9_-]"), "-").trim('-').ifBlank { "sub" }
    }

    // --- çekme -----------------------------------------------------------

    private const val MAX_SUBSCRIPTION_BYTES = 8 * 1024 * 1024

    // Android/Java DNS çözümlemesi kesilebilir değildir. Toplam iş akışının bir
    // dakikayı aşmaması için yalnızca bu sınırlı havuzda çalıştırıp Future.get
    // ile süreyi kesin olarak sınırlıyoruz.
    private val dnsExecutor = Executors.newFixedThreadPool(32) { runnable ->
        Thread(runnable, "flare-dns").apply { isDaemon = true }
    }
    // Android/Java DNS ve bazı cihazlarin TCP connect() implementasyonu
    // kesintiyi geciktirebilir. Cagiranın mutlak surede donmasini onlemek icin
    // baglantinin tamamini ayri bir Future icinde calistirip socket'i kapatiriz.
    private val tcpExecutor = Executors.newFixedThreadPool(32) { runnable ->
        Thread(runnable, "flare-tcp").apply { isDaemon = true }
    }
    private val ipv4Regex = Regex("^\\d{1,3}(?:\\.\\d{1,3}){3}$")

    internal fun resolveHost(
        host: String,
        timeoutMs: Int,
        resolver: (String) -> String = {
            java.net.InetAddress.getByName(it).hostAddress
        },
    ): String? {
        val value = host.trim().trim('[', ']')
        if (value.isBlank()) return null
        if (value.contains(':')) return value
        if (ipv4Regex.matches(value) &&
            value.split('.').all { (it.toIntOrNull() ?: -1) in 0..255 }) {
            return value
        }
        if (timeoutMs <= 0) return null
        val task = FutureTask(Callable { resolver(value) })
        return try {
            dnsExecutor.execute(task)
            task.get(timeoutMs.toLong(), TimeUnit.MILLISECONDS)
        } catch (e: InterruptedException) {
            task.cancel(true)
            Thread.currentThread().interrupt()
            null
        } catch (_: Exception) {
            task.cancel(true)
            null
        }
    }

    suspend fun fetch(url: String, timeoutMs: Int = 12_000): String =
        withContext(Dispatchers.IO) {
            val conn = URL(normalizeUrl(url)).openConnection() as HttpURLConnection
            try {
                conn.connectTimeout = minOf(timeoutMs, 7_000)
                conn.readTimeout = timeoutMs
                conn.instanceFollowRedirects = true
                conn.setRequestProperty("User-Agent", "CloudX-Flare/0.1.18")
                conn.setRequestProperty("Accept", "text/plain,application/octet-stream,*/*")
                conn.setRequestProperty("Accept-Encoding", "gzip")
                val code = conn.responseCode
                if (code !in 200..299) {
                    val detail = conn.errorStream?.bufferedReader()?.use { it.readText() }
                        .orEmpty().replace(Regex("\\s+"), " ").take(120)
                    error("HTTP $code" + if (detail.isBlank()) "" else " · $detail")
                }
                val raw = conn.inputStream.use { input ->
                    val out = ByteArrayOutputStream()
                    val buffer = ByteArray(16 * 1024)
                    while (true) {
                        val count = input.read(buffer)
                        if (count < 0) break
                        if (out.size() + count > MAX_SUBSCRIPTION_BYTES)
                            error("Abonelik 8 MB sınırını aşıyor")
                        out.write(buffer, 0, count)
                    }
                    out.toByteArray()
                }
                val bytes = if (raw.size > 2 && raw[0] == 0x1f.toByte() && raw[1] == 0x8b.toByte()) {
                    GZIPInputStream(raw.inputStream()).use { input ->
                        val out = ByteArrayOutputStream()
                        val buffer = ByteArray(16 * 1024)
                        while (true) {
                            val count = input.read(buffer)
                            if (count < 0) break
                            if (out.size() + count > MAX_SUBSCRIPTION_BYTES)
                                error("Açılan abonelik 8 MB sınırını aşıyor")
                            out.write(buffer, 0, count)
                        }
                        out.toByteArray()
                    }
                } else raw
                val charset = conn.contentType?.let { type ->
                    Regex("charset=([^; ]+)", RegexOption.IGNORE_CASE).find(type)
                        ?.groupValues?.get(1)?.let { runCatching {
                            java.nio.charset.Charset.forName(it.trim('"', '\''))
                        }.getOrNull() }
                } ?: StandardCharsets.UTF_8
                String(bytes, charset)
            } finally {
                conn.disconnect()
            }
        }

    // --- ülke ------------------------------------------------------------

    private val FLAG_REGEX = Regex("[\\uD83C-\\uDBFF\\uDC00-\\uDFFF]")
    private val FLAG_OFFSET = 0x1F1E6

    private val COUNTRY_TR = mapOf(
        "TÜRKİYE" to "TR", "ALMANYA" to "DE", "HOLLANDA" to "NL",
        "İNGİLTERE" to "GB", "BİRLEŞİK KRALLIK" to "GB", "FRANSA" to "FR",
        "İRLANDA" to "IE", "BELÇİKA" to "BE", "İSVEÇ" to "SE", "NORVEÇ" to "NO",
        "FİNLANDİYA" to "FI", "DANİMARKA" to "DK", "POLONYA" to "PL", "AVUSTURYA" to "AT",
        "İSVİÇRE" to "CH", "İTALYA" to "IT", "İSPANYA" to "ES", "PORTEKİZ" to "PT",
        "YUNANİSTAN" to "GR", "ROMANYA" to "RO", "BULGARİSTAN" to "BG",
        "MACARİSTAN" to "HU", "ÇEKYA" to "CZ", "UKRAYNA" to "UA", "RUSYA" to "RU",
        "ABD" to "US", "AMERİKA" to "US", "KANADA" to "CA", "BREZİLYA" to "BR",
        "JAPONYA" to "JP", "GÜNEY KORE" to "KR", "ÇİN" to "CN", "HİNDİSTAN" to "IN",
        "AVUSTRALYA" to "AU", "YENİ ZELANDA" to "NZ", "GÜNEY AFRİKA" to "ZA",
        "SINGAPUR" to "SG", "ENDONEZYA" to "ID", "MALEZYA" to "MY", "TAYLAND" to "TH",
    )
    private val COUNTRY_EN = mapOf(
        "TURKEY" to "TR", "GERMANY" to "DE", "NETHERLANDS" to "NL", "HOLLAND" to "NL",
        "UNITED KINGDOM" to "GB", "GREAT BRITAIN" to "GB", "ENGLAND" to "GB",
        "FRANCE" to "FR", "IRELAND" to "IE", "BELGIUM" to "BE", "SWEDEN" to "SE",
        "NORWAY" to "NO", "FINLAND" to "FI", "DENMARK" to "DK", "POLAND" to "PL",
        "AUSTRIA" to "AT", "SWITZERLAND" to "CH", "ITALY" to "IT", "SPAIN" to "ES",
        "PORTUGAL" to "PT", "GREECE" to "GR", "ROMANIA" to "RO", "BULGARIA" to "BG",
        "HUNGARY" to "HU", "CZECHIA" to "CZ", "CZECH REPUBLIC" to "CZ",
        "UKRAINE" to "UA", "RUSSIA" to "RU", "UNITED STATES" to "US", "USA" to "US",
        "CANADA" to "CA", "BRAZIL" to "BR", "JAPAN" to "JP", "SOUTH KOREA" to "KR",
        "KOREA" to "KR", "CHINA" to "CN", "INDIA" to "IN", "AUSTRALIA" to "AU",
        "NEW ZEALAND" to "NZ", "SOUTH AFRICA" to "ZA", "SINGAPORE" to "SG",
        "INDONESIA" to "ID", "MALAYSIA" to "MY", "THAILAND" to "TH",
        "ESTONIA" to "EE", "LATVIA" to "LV", "LITHUANIA" to "LT", "SLOVENIA" to "SI",
        "CROATIA" to "HR", "SERBIA" to "RS", "SLOVAKIA" to "SK", "ICELAND" to "IS",
        "LUXEMBOURG" to "LU", "MALTA" to "MT", "CYPRUS" to "CY", "ISRAEL" to "IL",
        "UNITED ARAB EMIRATES" to "AE", "SAUDI ARABIA" to "SA", "EGYPT" to "EG",
        "MOROCCO" to "MA", "KENYA" to "KE", "NIGERIA" to "NG", "SEYCHELLES" to "SC",
    )
    private val COUNTRY_ZH = mapOf(
        "中国" to "CN", "香港" to "HK", "台湾" to "TW", "美国" to "US", "日本" to "JP",
        "韩国" to "KR", "新加坡" to "SG", "马来西亚" to "MY", "泰国" to "TH", "越南" to "VN",
        "印度尼西亚" to "ID", "菲律宾" to "PH", "印度" to "IN", "巴基斯坦" to "PK",
        "德国" to "DE", "法国" to "FR", "英国" to "GB", "荷兰" to "NL", "比利时" to "BE",
        "瑞士" to "CH", "奥地利" to "AT", "意大利" to "IT", "西班牙" to "ES",
        "葡萄牙" to "PT", "瑞典" to "SE", "挪威" to "NO", "芬兰" to "FI", "丹麦" to "DK",
        "冰岛" to "IS", "爱尔兰" to "IE", "波兰" to "PL", "捷克" to "CZ",
        "斯洛伐克" to "SK", "匈牙利" to "HU", "罗马尼亚" to "RO", "保加利亚" to "BG",
        "希腊" to "GR", "克罗地亚" to "HR", "塞尔维亚" to "RS", "斯洛文尼亚" to "SI",
        "乌克兰" to "UA", "俄罗斯" to "RU", "白俄罗斯" to "BY", "立陶宛" to "LT",
        "拉脱维亚" to "LV", "爱沙尼亚" to "EE", "卢森堡" to "LU", "摩尔多瓦" to "MD",
        "塞浦路斯" to "CY", "马耳他" to "MT", "土耳其" to "TR", "以色列" to "IL",
        "阿联酋" to "AE", "沙特阿拉伯" to "SA", "卡塔尔" to "QA", "科威特" to "KW",
        "巴林" to "BH", "阿曼" to "OM", "约旦" to "JO", "黎巴嫩" to "LB",
        "伊拉克" to "IQ", "伊朗" to "IR", "埃及" to "EG", "摩洛哥" to "MA",
        "阿尔及利亚" to "DZ", "突尼斯" to "TN", "肯尼亚" to "KE", "尼日利亚" to "NG",
        "加纳" to "GH", "南非" to "ZA", "坦桑尼亚" to "TZ", "乌干达" to "UG",
        "毛里求斯" to "MU", "塞舌尔" to "SC", "马达加斯加" to "MG", "莫桑比克" to "MZ",
        "加拿大" to "CA", "墨西哥" to "MX", "巴西" to "BR", "阿根廷" to "AR",
        "智利" to "CL", "哥伦比亚" to "CO", "秘鲁" to "PE", "委内瑞拉" to "VE",
        "澳大利亚" to "AU", "新西兰" to "NZ", "斐济" to "FJ", "巴布亚新几内亚" to "PG",
    )
    private val COUNTRY_ZH_ALIAS = mapOf(
        "阿拉伯" to "SA", "南韩" to "KR", "北韩" to "KP", "英格兰" to "GB",
        "苏格兰" to "GB", "威尔士" to "GB", "北爱尔兰" to "GB", "大不列颠" to "GB",
        "老挝" to "LA", "汉城" to "KR", "留尼汪" to "RE", "法属圭亚那" to "GF",
        "波多黎各" to "PR", "关岛" to "GU", "新喀里多尼亚" to "NC",
    )

    fun guessCountry(name: String): String {
        val text = name
        // Bayrak emojisi: iki regional indicator (U+1F1E6..U+1F1FF)
        var i = 0
        while (i < text.length) {
            val first = text.codePointAt(i)
            val firstLength = Character.charCount(first)
            if (first in FLAG_OFFSET..(FLAG_OFFSET + 25) && i + firstLength < text.length) {
                val second = text.codePointAt(i + firstLength)
                if (second in FLAG_OFFSET..(FLAG_OFFSET + 25)) {
                    val firstLetter = (first - FLAG_OFFSET) + 'A'.code
                    val secondLetter = (second - FLAG_OFFSET) + 'A'.code
                    val country = String(charArrayOf(firstLetter.toChar(), secondLetter.toChar()))
                    return normalizeCountryCode(country)
                }
            }
            i += firstLength
        }
        val upper = text.uppercase(Locale.ROOT)
        val patterns = listOf(
            Regex("\\b([A-Z]{2})\\s*[-_|]\\s*\\d+"),
            Regex("[|\\[(]\\s*([A-Z]{2})\\s*[|\\])]"),
            Regex("\\b([A-Z]{2})\\s+\\d+\\b"),
        )
        for (pattern in patterns) {
            val m = pattern.find(upper) ?: continue
            val code = m.groupValues[1]
            if (code in KNOWN_CODES) return normalizeCountryCode(code)
        }
        for ((word, code) in COUNTRY_EN) if (word.length > 4 && word in upper) return normalizeCountryCode(code)
        for ((word, code) in COUNTRY_TR) if (word.length > 4 && word in upper) return normalizeCountryCode(code)
        val zh = LinkedHashMap<String, String>()
        COUNTRY_ZH_ALIAS.forEach { (k, v) -> zh[k] = v }
        COUNTRY_ZH.forEach { (k, v) -> zh.putIfAbsent(k, v) }
        return normalizeCountryCode(zh.entries.sortedByDescending { it.key.length }
            .firstOrNull { it.key in text }?.value.orEmpty())
    }

    private val KNOWN_CODES: Set<String> = (
        COUNTRY_TR.values + COUNTRY_EN.values + COUNTRY_ZH.values).toSet()

    // --- URI ayrıştırma --------------------------------------------------

    /** Decode URI components, not HTML form fields: `+` is a literal plus in proxy links. */
    private fun unquote(s: String): String =
        try { URLDecoder.decode(s.replace("+", "%2B"), "UTF-8") } catch (_: Exception) { s }

    private fun unquoteUserInfo(s: String): String = unquote(s)

    fun parseUri(line: String): ProxyEntry? {
        val text = line.trim()
        if (text.isEmpty() || text.startsWith('#')) return null
        val idx = text.indexOf("://")
        if (idx <= 0) return null
        val scheme = text.substring(0, idx).lowercase()
        var rest = text.substring(idx + 3)
        if (scheme !in setOf("vmess", "vless", "trojan", "ss", "ssr", "socks5",
                "socks5h", "socks", "http", "https", "hysteria2", "hy2",
                "hysteria", "tuic")) return null
        var name = ""
        val hash = rest.indexOf('#')
        if (hash >= 0) {
            name = unquote(rest.substring(hash + 1)); rest = rest.substring(0, hash)
        }
        var query = ""
        val qm = rest.indexOf('?')
        if (qm >= 0) {
            query = rest.substring(qm + 1); rest = rest.substring(0, qm)
        }
        val params = query.split('&').mapNotNull {
            val p = it.split('=', limit = 2)
            // Anahtarlar küçük harfe indirilir; SingBoxConfig de harf duyarsız
            // arar (kayıtlı eski girdiler karışık yazım taşıyabilir).
            if (p.size == 2) unquote(p[0]).lowercase() to unquote(p[1]) else null
        }.toMap()
        // Eski Shadowsocks biçimi: ss://base64(method:password@host:port)#name
        if (scheme == "ss" && '@' !in rest) {
            val decoded = decodeBase64Fuzzy(rest)?.let { String(it, StandardCharsets.UTF_8) }
            if (decoded != null && '@' in decoded) rest = decoded
        }
        if (scheme == "vmess") {
            val decoded = decodeBase64Fuzzy(rest) ?: return null
            val o = runCatching { JSONObject(String(decoded, StandardCharsets.UTF_8)) }.getOrNull()
                ?: return null
            val vmessName = o.optString("ps", name)
            return ProxyEntry(
                scheme = scheme, name = vmessName,
                host = o.optString("add").trim().trim('[', ']'),
                port = o.optString("port").toIntOrNull()?.takeIf { it in 1..65535 } ?: return null,
                uuid = o.optString("id"), method = o.optString("scy", "auto"),
                params = buildMap {
                    put("type", o.optString("net", "tcp"))
                    put("host", o.optString("host")); put("path", o.optString("path"))
                    put("security", o.optString("tls")); put("sni", o.optString("sni"))
                    put("alter_id", o.optInt("aid", 0).toString())
                    o.optString("alpn").takeIf { it.isNotBlank() }?.let { put("alpn", it) }
                    o.optString("fp").takeIf { it.isNotBlank() }?.let { put("fingerprint", it) }
                },
                country = guessCountry(vmessName), raw = text,
            )
        }
        val at = rest.lastIndexOf('@')
        val userinfo = if (at >= 0) rest.substring(0, at) else ""
        val authority = if (at >= 0) rest.substring(at + 1) else rest
        val host: String
        val port: Int
        if (authority.startsWith('[')) {
            val close = authority.indexOf(']')
            if (close < 0) return null
            host = authority.substring(1, close)
            port = authority.substring(close + 1).removePrefix(":").toIntOrNull()
                ?.takeIf { it in 1..65535 } ?: return null
        } else {
            val colon = authority.lastIndexOf(':')
            if (colon < 0) return null
            host = authority.substring(0, colon)
            port = authority.substring(colon + 1).toIntOrNull()
                ?.takeIf { it in 1..65535 } ?: return null
        }
        var uuid = unquoteUserInfo(userinfo.substringBefore(':', userinfo))
        var password = if (':' in userinfo) unquoteUserInfo(userinfo.substringAfter(':')) else ""
        var method = ""
        when (scheme) {
            "ss" -> {
                val decoded = decodeBase64Fuzzy(userinfo)
                if (decoded != null) {
                    val content = String(decoded, StandardCharsets.UTF_8)
                    if (':' in content) {
                        method = content.substringBefore(':'); password = content.substringAfter(':')
                        uuid = ""
                    }
                } else if (userinfo.isNotBlank()) {
                    val content = unquote(userinfo)
                    if (':' in content) {
                        method = content.substringBefore(':'); password = content.substringAfter(':')
                        uuid = ""
                    }
                }
            }
            "trojan" -> { password = unquoteUserInfo(userinfo); uuid = "" }
            "tuic" -> {
                uuid = unquoteUserInfo(userinfo.substringBefore(':'))
                password = if (':' in userinfo)
                    unquoteUserInfo(userinfo.substringAfter(':')) else ""
            }
            "hysteria2", "hy2" -> { password = unquoteUserInfo(userinfo); uuid = "" }
            "hysteria" -> {
                password = unquoteUserInfo(userinfo.ifBlank { params["auth"].orEmpty() })
                uuid = ""
            }
        }
        if (host.isBlank()) return null
        val entry = ProxyEntry(
            scheme = scheme, name = name, host = host, port = port,
            uuid = uuid, password = password, method = method, params = params,
            country = guessCountry(name), raw = text,
        )
        return entry
    }

    /**
     * Standart ve URL-safe Base64 alfabelerini birlikte kabul eder. Android'in
     * URL_SAFE decoder'ı standart listelerdeki `/` karakterini reddettiği için
     * bu yolları ayırmadan, padding olsun ya da olmasın çözeriz.
     */
    internal fun decodeBase64Fuzzy(s: String): ByteArray? {
        val clean = s.replace(Regex("\\s+"), "").trimEnd('=')
        if (clean.isEmpty() || clean.length % 4 == 1) return null
        val out = ByteArrayOutputStream(clean.length * 3 / 4)
        var buffer = 0
        var bits = 0
        for (char in clean) {
            val value = when (char) {
                in 'A'..'Z' -> char - 'A'
                in 'a'..'z' -> char - 'a' + 26
                in '0'..'9' -> char - '0' + 52
                '+', '-' -> 62
                '/', '_' -> 63
                else -> return null
            }
            buffer = (buffer shl 6) or value
            bits += 6
            if (bits >= 8) {
                bits -= 8
                out.write((buffer shr bits) and 0xFF)
                buffer = buffer and ((1 shl bits) - 1)
            }
        }
        return out.toByteArray()
    }

    private fun maybeBase64(text: String): String? {
        val compact = text.replace(Regex("\\s+"), "")
        if (compact.length < 16) return null
        val decoded = decodeBase64Fuzzy(compact) ?: return null
        val out = String(decoded, StandardCharsets.UTF_8)
        return if (out.contains("://") || out.contains("proxies:")) out else null
    }

    fun parseSubscription(text: String): List<ProxyEntry> {
        if (text.isBlank()) return emptyList()
        val body = maybeBase64(text) ?: text
        val entries = body.lineSequence().mapNotNull { parseUri(it) }.toList()
        if (entries.isNotEmpty()) return entries.distinctBy {
            Triple(it.scheme, "${it.host}:${it.port}", it.uuid.ifBlank { it.password })
        }
        if (body.contains("proxies:")) return parseClash(body)
        return emptyList()
    }

    /** Satıiçi ve çok satırlı basit Clash YAML proxy listeleri. */
    private fun parseClash(body: String): List<ProxyEntry> {
        val blocks = mutableListOf<Map<String, String>>()
        val inline = Regex("^\\s*-\\s*\\{(.*)\\}\\s*$", RegexOption.MULTILINE)
        for (m in inline.findAll(body)) {
            blocks += splitFlowAware(m.groupValues[1]).mapNotNull {
                val p = it.split(':', limit = 2)
                if (p.size == 2) cleanYamlValue(p[0]).lowercase() to cleanYamlValue(p[1]) else null
            }.toMap()
        }
        if (blocks.isEmpty()) {
            var current: MutableMap<String, String>? = null
            var inProxies = false
            for (line in body.lineSequence()) {
                if (line.trim().isEmpty()) continue
                if (!line.first().isWhitespace()) {
                    if (inProxies) break
                    inProxies = line.trim() == "proxies:"
                    continue
                }
                if (!inProxies) continue
                val text = line.trim()
                if (text.startsWith("- ")) {
                    current?.let { blocks += it }
                    current = mutableMapOf()
                    parseYamlField(text.removePrefix("- "))?.let { (k, v) -> current[k] = v }
                } else {
                    parseYamlField(text)?.let { (k, v) -> current?.put(k, v) }
                }
            }
            current?.let { blocks += it }
        }
        return blocks.mapNotNull { fields ->
            val type = fields["type"]?.lowercase() ?: return@mapNotNull null
            val host = fields["server"] ?: return@mapNotNull null
            val port = fields["port"]?.toIntOrNull()?.takeIf { it in 1..65535 } ?: return@mapNotNull null
            val n = fields["name"].orEmpty()
            val params = mutableMapOf(
                "type" to (fields["network"] ?: "tcp"),
                "security" to if (fields["tls"] == "true") "tls" else "",
                "sni" to (fields["servername"] ?: fields["sni"].orEmpty()),
            )
            fields["flow"]?.let { params["flow"] = it }
            fields["alterid"]?.let { params["alter_id"] = it }
            fields["alter-id"]?.let { params["alter_id"] = it }
            fields["alpn"]?.let { params["alpn"] = it }
            fields["obfs"]?.let { params["obfs"] = it }
            fields["obfs-password"]?.let { params["obfs-password"] = it }
            fields["up-mbps"]?.let { params["up_mbps"] = it }
            fields["up"]?.let { params["up_mbps"] = it }
            fields["down-mbps"]?.let { params["down_mbps"] = it }
            fields["down"]?.let { params["down_mbps"] = it }
            fields["congestion-controller"]?.let { params["congestion_control"] = it }
            fields["fingerprint"]?.let { params["fingerprint"] = it }
            fields["client-fingerprint"]?.let { params["fingerprint"] = it }
            fields["fp"]?.let { params["fingerprint"] = it }
            fields["public-key"]?.let { params["pbk"] = it }
            fields["short-id"]?.let { params["sid"] = it }
            fields["packet-encoding"]?.let { params["packet_encoding"] = it }
            fields["skip-cert-verify"]?.let { params["allow_insecure"] = it }
            fields["insecure"]?.let { params["insecure"] = it }
            fields["path"]?.let { params["path"] = it }
            fields["host"]?.let { params["host"] = it }
            fields["peer"]?.let { params["peer"] = it }
            fields["ed"]?.let { params["ed"] = it }
            fields["ports"]?.let { params["ports"] = it }
            fields["udp-relay-mode"]?.let { params["udp_relay_mode"] = it }
            fields["service-name"]?.let { params["service_name"] = it }
            fields["grpc-service-name"]?.let { params["service_name"] = it }
            fields["ws-opts"]?.let { raw ->
                val nested = parseNestedFlow(raw)
                nested["path"]?.let { params["path"] = it }
                nested["host"]?.let { params["host"] = it }
            }
            fields["grpc-opts"]?.let { raw ->
                val nested = parseNestedFlow(raw)
                (nested["grpc-service-name"] ?: nested["service-name"])
                    ?.let { params["service_name"] = it }
            }
            fields["reality-opts"]?.let { raw ->
                val nested = parseNestedFlow(raw)
                nested["public-key"]?.let { params["pbk"] = it }
                nested["short-id"]?.let { params["sid"] = it }
                if (params["pbk"].isNullOrBlank()) {
                    Regex("public-key\\s*[:=]\\s*([^,}]+)").find(raw)
                        ?.groupValues?.get(1)?.trim()?.trim('"', '\'')
                        ?.let { params["pbk"] = it }
                }
            }
            clashPluginParam(fields)?.let { params["plugin"] = it }
            val e = ProxyEntry(
                scheme = when (type) { "shadowsocks" -> "ss"; else -> type },
                name = n, host = host, port = port,
                uuid = fields["uuid"].orEmpty(),
                password = fields["password"] ?: fields["auth-str"].orEmpty(),
                method = fields["cipher"] ?: fields["method"].orEmpty(),
                params = params, country = guessCountry(n),
            )
            if (e.scheme in setOf("vless", "trojan", "ss", "vmess", "socks5",
                    "hysteria2", "hy2", "hysteria", "tuic", "http", "https")) e else null
        }.distinctBy { Triple(it.scheme, "${it.host}:${it.port}", it.uuid.ifBlank { it.password }) }
    }

    private fun cleanYamlValue(value: String): String =
        value.trim().substringBefore(" #").trim().trim('"', '\'')

    private fun parseYamlField(line: String): Pair<String, String>? {
        val p = line.split(':', limit = 2)
        return if (p.size == 2) cleanYamlValue(p[0]).lowercase() to cleanYamlValue(p[1]) else null
    }

    /** Virgül ayracını tırnak ve iç içe blokların dışında arayan bölme. */
    private fun splitFlowAware(s: String): List<String> {
        val parts = mutableListOf<String>()
        val buf = StringBuilder()
        var quote: Char? = null
        var depth = 0
        for (ch in s) {
            if (quote != null) {
                if (ch == quote) quote = null else buf.append(ch)
            } else if (ch == '"' || ch == '\'') {
                quote = ch
            } else if (ch == '{') {
                depth++; buf.append(ch)
            } else if (ch == '}') {
                if (depth > 0) depth--
                buf.append(ch)
            } else if (ch == ',' && depth == 0) {
                parts += buf.toString(); buf.setLength(0)
            } else {
                buf.append(ch)
            }
        }
        if (buf.isNotEmpty()) parts += buf.toString()
        return parts
    }

    /** `{key: value, ...}` iç içe akış haritasını küçük harfli sözlüğe çevirir. */
    private fun parseNestedFlow(value: String): Map<String, String> {
        val inner = value.trim().removePrefix("{").removeSuffix("}")
        return splitFlowAware(inner).mapNotNull {
            val p = it.split(':', limit = 2)
            if (p.size == 2) cleanYamlValue(p[0]).lowercase() to cleanYamlValue(p[1]) else null
        }.toMap()
    }

    /** Clash plugin + plugin-opts alanlarından SIP003 plugin parametresi kurar. */
    private fun clashPluginParam(fields: Map<String, String>): String? {
        val plugin = fields["plugin"]?.lowercase()?.takeIf { it.isNotBlank() } ?: return null
        val opts = fields["plugin-opts"]?.let { parseNestedFlow(it) }.orEmpty()
        fun opt(key: String): String? = opts[key]?.takeIf { it.isNotBlank() }
            ?: fields[key]?.takeIf { it.isNotBlank() }
        return when (plugin) {
            "obfs", "obfs-local" -> {
                val parts = mutableListOf<String>()
                opt("mode")?.let { parts += "obfs=$it" }
                opt("host")?.let { parts += "obfs-host=$it" }
                "obfs-local" + if (parts.isEmpty()) "" else ";" + parts.joinToString(";")
            }
            "v2ray-plugin" -> {
                val parts = mutableListOf<String>()
                opt("mode")?.let { parts += it }
                if (opt("tls") in setOf("true", "1")) parts += "tls"
                opt("host")?.let { parts += "host=$it" }
                opt("path")?.let { parts += "path=$it" }
                "v2ray-plugin" + if (parts.isEmpty()) "" else ";" + parts.joinToString(";")
            }
            else -> plugin
        }
    }

    // --- canlılık + IP coğrafyası ----------------------------------------

    suspend fun checkRaw(entry: ProxyEntry, timeoutMs: Int = 1_800): ProxyEntry =
        checkRaw(entry, timeoutMs, ::connectRaw)

    internal suspend fun checkRaw(
        entry: ProxyEntry,
        timeoutMs: Int,
        connector: (host: String, port: Int, timeoutMs: Int, socketRef: AtomicReference<Socket>) -> Boolean,
    ): ProxyEntry = withContext(Dispatchers.IO) {
        val start = System.nanoTime()
        val totalTimeoutMs = timeoutMs.coerceAtLeast(1)
        val socketRef = AtomicReference<Socket>()
        val task = FutureTask(Callable {
            val address = resolveHost(entry.host, minOf(totalTimeoutMs, 1_200))
                ?: return@Callable false
            val elapsedMs = (System.nanoTime() - start) / 1_000_000L
            val connectTimeout = (totalTimeoutMs - elapsedMs).coerceAtLeast(1L).toInt()
            connector(address, entry.port, connectTimeout, socketRef)
        })
        try {
            tcpExecutor.execute(task)
            entry.alive = task.get(totalTimeoutMs.toLong(), TimeUnit.MILLISECONDS)
            entry.rttMs = if (entry.alive == true) {
                (System.nanoTime() - start) / 1_000_000.0
            } else 0.0
        } catch (_: TimeoutException) {
            runCatching { socketRef.get()?.close() }
            task.cancel(true)
            entry.alive = false
            entry.rttMs = 0.0
        } catch (e: InterruptedException) {
            runCatching { socketRef.get()?.close() }
            task.cancel(true)
            Thread.currentThread().interrupt()
            entry.alive = false
            entry.rttMs = 0.0
        } catch (_: Exception) {
            task.cancel(true)
            entry.alive = false
            entry.rttMs = 0.0
        }
        entry.checkedAt = System.currentTimeMillis()
        entry
    }

    private fun connectRaw(
        host: String,
        port: Int,
        timeoutMs: Int,
        socketRef: AtomicReference<Socket>,
    ): Boolean {
        val socket = Socket()
        socketRef.set(socket)
        if (Thread.currentThread().isInterrupted) {
            socket.close()
            return false
        }
        socket.use {
            it.connect(InetSocketAddress(host, port), timeoutMs.coerceAtLeast(1))
        }
        return true
    }

    /**
     * QUIC (Hysteria2/TUIC/Hysteria) sunucuları yalnızca UDP dinler; TCP testi
     * sağlıklı düğümleri "kapalı" işaretlerdi. Bağlı UDP soketiyle datagram
     * gönderilir: ICMP port-unreachable gelirse port kapalıdır, yanıt
     * gelmemesi (QUIC ham datagrama cevap vermez) tek başına ölü sayılmaz.
     */
    internal fun checkUdpPort(entry: ProxyEntry, timeoutMs: Int = 1_800): Boolean {
        val ip = resolveHost(entry.host, minOf(timeoutMs, 1_200)) ?: return false
        val socket = try {
            java.net.DatagramSocket()
        } catch (_: Exception) {
            return false
        }
        return try {
            socket.soTimeout = minOf(timeoutMs, 400).coerceAtLeast(50)
            socket.connect(java.net.InetSocketAddress(ip, entry.port))
            val payload = ByteArray(64)
            payload[0] = 0xC0.toByte()
            socket.send(java.net.DatagramPacket(payload, payload.size))
            try {
                val buf = ByteArray(2048)
                socket.receive(java.net.DatagramPacket(buf, buf.size))
            } catch (_: java.net.SocketTimeoutException) {
                // Yanıt yok ama ICMP de yok: port açık kabul edilir.
            }
            true
        } catch (_: Exception) {
            false
        } finally {
            socket.close()
        }
    }

    suspend fun checkAlive(entry: ProxyEntry, timeoutMs: Int = 5_000): ProxyEntry =
        checkRaw(entry, timeoutMs)

    private fun httpText(url: String, timeoutMs: Int): String {
        val conn = URL(url).openConnection() as HttpURLConnection
        return try {
            conn.connectTimeout = minOf(timeoutMs, 3_000)
            conn.readTimeout = timeoutMs
            conn.instanceFollowRedirects = true
            conn.setRequestProperty("User-Agent", "CloudX-Flare/0.1.18")
            conn.setRequestProperty("Accept", "application/json,text/plain,*/*")
            if (conn.responseCode !in 200..299) "" else
                conn.inputStream.bufferedReader().use { it.readText() }
        } finally {
            conn.disconnect()
        }
    }

    private fun postJson(url: String, body: String, timeoutMs: Int): String {
        val conn = URL(url).openConnection() as HttpURLConnection
        return try {
            conn.requestMethod = "POST"
            conn.connectTimeout = minOf(timeoutMs, 3_000)
            conn.readTimeout = timeoutMs
            conn.doOutput = true
            conn.instanceFollowRedirects = true
            conn.setRequestProperty("User-Agent", "CloudX-Flare/0.1.18")
            conn.setRequestProperty("Accept", "application/json")
            conn.setRequestProperty("Content-Type", "application/json")
            conn.outputStream.use { it.write(body.toByteArray(StandardCharsets.UTF_8)) }
            if (conn.responseCode !in 200..299) "" else
                conn.inputStream.bufferedReader().use { it.readText() }
        } finally {
            conn.disconnect()
        }
    }

    /** 100 IP'lik HTTPS batch sorgusu; yanıt IP -> ülke şeklindedir. */
    private fun geoBatch(ips: List<String>, timeoutMs: Int): Map<String, String> {
        val request = org.json.JSONArray().apply { ips.forEach { put(it) } }.toString()
        val countryIs = runCatching {
            val array = org.json.JSONArray(postJson("https://api.country.is/", request, timeoutMs))
            buildMap {
                for (i in 0 until array.length()) {
                    val row = array.optJSONObject(i) ?: continue
                    val code = normalizeCountryCode(row.optString("country"))
                    val ip = row.optString("ip")
                    if (code.isNotBlank() && ip.isNotBlank()) put(ip, code)
                }
            }
        }.getOrDefault(emptyMap())
        if (countryIs.size == ips.size) return countryIs

        // country.is ulaşılamazsa ücretsiz ip-api batch yedeği (en fazla 15 istek/dk).
        val fallback = runCatching {
            val array = org.json.JSONArray(postJson(
                "http://ip-api.com/batch?fields=status,query,countryCode", request, timeoutMs))
            buildMap {
                for (i in 0 until array.length()) {
                    val row = array.optJSONObject(i) ?: continue
                    if (row.optString("status") != "success") continue
                    val code = normalizeCountryCode(row.optString("countryCode"))
                    val ip = row.optString("query")
                    if (code.isNotBlank() && ip.isNotBlank()) put(ip, code)
                }
            }
        }.getOrDefault(emptyMap())
        return countryIs + fallback
    }

    private fun geoIp(ip: String, timeoutMs: Int): String {
        val providers: List<Pair<String, (String) -> String>> = listOf(
            "https://ipwho.is/$ip?fields=country_code" to
                { text -> JSONObject(text).optString("country_code") },
            "https://ipapi.co/$ip/country/" to
                { text -> text.trim() },
            "http://ip-api.com/json/$ip?fields=status,countryCode" to
                { text -> if (JSONObject(text).optString("status") == "success")
                    JSONObject(text).optString("countryCode") else "" },
        )
        for ((url, parse) in providers) {
            val code = runCatching { parse(httpText(url, timeoutMs)) }.getOrDefault("")
            val normalized = normalizeCountryCode(code)
            if (normalized.isNotBlank()) return normalized
        }
        return ""
    }

    suspend fun locateMissing(entries: List<ProxyEntry>, limit: Int = Int.MAX_VALUE,
                              timeoutMs: Int = 12_000): Int {
        var count = 0
        withTimeoutOrNull(timeoutMs.toLong()) {
            coroutineScope {
                val targets = entries.filter { normalizeCountryCode(it.country).isBlank() }
                    .take(limit.coerceAtLeast(0))
                if (targets.isEmpty()) return@coroutineScope
                val cached = SubscriptionStore.countryCache()
                val resolved = ConcurrentHashMap<ProxyEntry, String>()
                val dnsGate = Semaphore(64)
                targets.map { entry -> async(Dispatchers.IO) {
                    dnsGate.withPermit {
                        val ip = resolveHost(entry.host, minOf(1_500, timeoutMs)).orEmpty()
                        if (ip.isNotBlank()) resolved[entry] = ip
                    }
                } }.awaitAll()

                val byIp = LinkedHashMap<String, MutableList<ProxyEntry>>()
                targets.forEach { entry ->
                    val ip = resolved[entry] ?: return@forEach
                    if (ip.isNotBlank()) byIp.getOrPut(ip) { mutableListOf() }.add(entry)
                }
                val located = mutableMapOf<String, String>()
                located.putAll(cached)

                fun applyLocated() {
                    byIp.forEach { (ip, proxies) ->
                        val code = located[ip].orEmpty()
                        if (code.isNotBlank()) proxies.forEach { entry ->
                            if (normalizeCountryCode(entry.country).isBlank()) {
                                entry.country = code
                                entry.geoGuessed = true
                                count++
                            }
                        }
                    }
                }

                applyLocated()
                val pending = byIp.keys.filter { located[it].isNullOrBlank() }.toList()
                pending.chunked(100).forEach { batch ->
                    val result = geoBatch(batch, minOf(4_000, timeoutMs))
                    located.putAll(result)
                    applyLocated()
                    SubscriptionStore.cacheCountries(result)
                }

                // Batch sağlayıcısının bilmediği IP'ler için sınırlı paralel yedek.
                val unresolved = pending.filter { located[it].isNullOrBlank() }
                val gate = Semaphore(16)
                unresolved.map { ip -> async(Dispatchers.IO) {
                    gate.withPermit {
                        geoIp(ip, 2_500).takeIf { it.isNotBlank() }?.let { located[ip] = it }
                    }
                } }.awaitAll()
                applyLocated()
                SubscriptionStore.cacheCountries(located)
            }
        }
        return count
    }
}
