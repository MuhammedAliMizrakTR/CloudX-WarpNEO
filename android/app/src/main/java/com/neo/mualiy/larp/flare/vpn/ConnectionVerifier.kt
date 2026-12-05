package com.neo.mualiy.larp.flare.vpn

import com.neo.mualiy.larp.flare.data.ProbeStep
import com.neo.mualiy.larp.flare.data.VpnDiagnostics
import java.io.IOException
import java.io.InterruptedIOException
import java.net.ConnectException
import java.net.HttpURLConnection
import java.net.InetSocketAddress
import java.net.Proxy
import java.net.SocketTimeoutException
import java.net.URL
import java.net.UnknownHostException
import java.util.concurrent.CancellationException
import javax.net.ssl.SSLException

class ProbeException(val code: String, detail: String, cause: Throwable? = null) :
    IOException(detail, cause)

data class HttpProbeResponse(
    val status: Int,
    val body: String,
    val elapsedMs: Long,
)

data class StunProbeResponse(
    val externalAddress: String,
    val latencyMs: Int,
)

fun interface HttpProbe {
    fun get(url: String, socksPort: Int?): HttpProbeResponse
}

fun interface StunProbe {
    fun test(server: String): StunProbeResponse
}

data class VerificationOutcome(
    val success: Boolean,
    val diagnostics: VpnDiagnostics,
)

/**
 * TUN'un açılması başarı değildir. Bu sınıf çıkış IP'sini, HTTPS erişimini ve
 * UDP taşıyıcısını gerçekten yanıt verene kadar bağlantıyı doğrulamaz.
 */
class ConnectionVerifier(
    private val http: HttpProbe = NetworkHttpProbe,
    private val stun: StunProbe = LibboxStunProbe,
    private val ipEndpoints: List<String> = DEFAULT_IP_ENDPOINTS,
    private val urlEndpoints: List<String> = DEFAULT_URL_ENDPOINTS,
    private val stunServers: List<String> = DEFAULT_STUN_SERVERS,
) {
    fun verify(
        socksPort: Int,
        hasPhysicalNetwork: Boolean,
        onUpdate: (stage: String, diagnostics: VpnDiagnostics) -> Unit,
    ): VerificationOutcome {
        var diagnostics = VpnDiagnostics()
        fun publish(stage: String) {
            DiagnosticLog.log("verify-stage", stage)
            onUpdate(stage, diagnostics)
        }

        if (!hasPhysicalNetwork) {
            return failure(diagnostics, "NO_PHYSICAL_NETWORK",
                "Fiziksel internet ağı bulunamadı. Wi-Fi/mobil veriyi açıp tekrar dene.", ::publish)
        }

        // Fiziksel ağ testi teşhis içindir; tek bir sağlayıcının engellemesi
        // bağlantıyı otomatik olarak başarısız kılmamalı.
        publish("Fiziksel ağ IP'si ölçülüyor")
        val physicalIpResult = firstSuccessful(ipEndpoints, "physical-ip") { endpoint ->
            val response = http.get(endpoint, null)
            ensureHttpSuccess(response)
            parseIp(response.body)
        }
        val physicalIp = physicalIpResult.value.orEmpty()
        if (physicalIp.isNotBlank()) {
            diagnostics = diagnostics.copy(physicalIp = physicalIp)
            diagnostics = addCheck(diagnostics, ProbeStep("physical-ip", true, "OK",
                "Fiziksel çıkış IP'si alındı", physicalIpResult.elapsedMs, physicalIp))
            DiagnosticLog.log("physical-ip", physicalIp)
        } else {
            diagnostics = addCheck(diagnostics, ProbeStep("physical-ip", false,
                "IP_PROBE_FAILED", physicalIpResult.detail.ifBlank { "Fiziksel IP servisi yanıt vermedi" }))
            DiagnosticLog.log("physical-ip-failed", physicalIpResult.detail)
        }
        publish("Fiziksel ağ IP'si ölçülüyor")

        publish("Fiziksel ağ HTTPS erişimi ölçülüyor")
        runCatching {
            val response = http.get(urlEndpoints.first(), null)
            ensureExpectedStatus(response, 204)
        }.onSuccess {
            diagnostics = addCheck(diagnostics, ProbeStep("physical-url", true, "OK",
                "Fiziksel ağ HTTPS testi başarılı", value = "HTTP 204"))
            DiagnosticLog.log("physical-url", "HTTP 204")
            publish("Fiziksel ağ HTTPS erişimi ölçülüyor")
        }.onFailure { error ->
            val step = errorStep("physical-url", error)
            diagnostics = addCheck(diagnostics, step)
            DiagnosticLog.log("physical-url-failed", "${step.code}: ${step.detail}")
            publish("Fiziksel ağ HTTPS erişimi ölçülüyor")
        }

        publish("VPN çıkış IP'si alınıyor")
        val ipResult = firstSuccessful(ipEndpoints, "ip") { endpoint ->
            val response = http.get(endpoint, socksPort)
            ensureHttpSuccess(response)
            parseIp(response.body).also {
                diagnostics = diagnostics.copy(exitIp = it)
            }
        }
        val exitIp = ipResult.value.orEmpty()
        if (exitIp.isBlank()) {
            return failure(diagnostics, "IP_PROBE_FAILED",
                "VPN üzerinden geçerli çıkış IP'si alınamadı. ${ipResult.detail}", ::publish)
        }
        diagnostics = addCheck(diagnostics, ProbeStep("ip", true, "OK",
            "VPN çıkış IP'si doğrulandı", ipResult.elapsedMs, exitIp))
        if (physicalIp.isNotBlank() && physicalIp == ipResult.value) {
            DiagnosticLog.log("ip-warning", "VPN çıkış IP'si fiziksel IP ile aynı: ${ipResult.value}")
        }
        publish("VPN çıkış IP'si alınıyor")

        publish("HTTPS URL erişimi doğrulanıyor")
        val urlResult = firstSuccessful(urlEndpoints, "http") { endpoint ->
            val response = http.get(endpoint, socksPort)
            ensureExpectedStatus(response, 204)
            diagnostics = diagnostics.copy(httpStatus = response.status)
            response.status
        }
        val httpStatus = urlResult.value
        if (httpStatus == null) {
            return failure(diagnostics, "HTTP_PROBE_FAILED",
                "VPN üzerinden HTTPS/204 testi geçmedi. ${urlResult.detail}", ::publish)
        }
        diagnostics = addCheck(diagnostics, ProbeStep("http", true, "OK",
            "HTTPS URL testi başarılı", urlResult.elapsedMs, "HTTP $httpStatus"))
        publish("HTTPS URL erişimi doğrulanıyor")

        publish("UDP erişimi doğrulanıyor")
        val udpResult = firstSuccessful(stunServers, "udp") { server ->
            stun.test(server).also {
                diagnostics = diagnostics.copy(udpExternalAddress = it.externalAddress,
                    udpLatencyMs = it.latencyMs)
                DiagnosticLog.log("stun-result",
                    "server=$server external=${it.externalAddress} latencyMs=${it.latencyMs}")
            }.externalAddress
        }
        val udpAddress = udpResult.value.orEmpty()
        if (udpAddress.isBlank()) {
            return failure(diagnostics, "UDP_PROBE_FAILED",
                "UDP yanıtı alınamadı; WARP/proxy UDP taşıyamıyor olabilir. ${udpResult.detail}", ::publish)
        }
        diagnostics = addCheck(diagnostics, ProbeStep("udp", true, "OK",
            "UDP/STUN testi başarılı", udpResult.elapsedMs,
            "$udpAddress · ${diagnostics.udpLatencyMs ?: 0} ms"))
        diagnostics = diagnostics.copy(checkedAt = System.currentTimeMillis())
        DiagnosticLog.log("verify-success",
            "physical=${diagnostics.physicalIp.ifBlank { "unknown" }} exit=${diagnostics.exitIp} " +
                "http=${diagnostics.httpStatus} udp=${diagnostics.udpExternalAddress} " +
                "udpMs=${diagnostics.udpLatencyMs}")
        publish("Bağlantı doğrulandı")
        return VerificationOutcome(true, diagnostics)
    }

    private fun failure(
        diagnostics: VpnDiagnostics,
        code: String,
        detail: String,
        publish: (String) -> Unit,
    ): VerificationOutcome {
        val failed = diagnostics.copy(failureCode = code, failureDetail = detail,
            checkedAt = System.currentTimeMillis())
        DiagnosticLog.log("verify-failed", "$code: $detail")
        publish("$code: $detail")
        return VerificationOutcome(false, failed)
    }

    private fun addCheck(diagnostics: VpnDiagnostics, step: ProbeStep): VpnDiagnostics =
        diagnostics.copy(checks = diagnostics.checks.filterNot { it.name == step.name } + step)

    private fun errorStep(name: String, error: Throwable): ProbeStep {
        val probeError = error as? ProbeException
        return ProbeStep(name, false, probeError?.code ?: "PROBE_ERROR",
            probeError?.message ?: error.message ?: error.javaClass.simpleName)
    }

    private data class Attempt<T>(val value: T?, val detail: String, val elapsedMs: Long)

    private fun <T> firstSuccessful(
        endpoints: List<String>,
        name: String,
        block: (String) -> T,
    ): Attempt<T> {
        val failures = mutableListOf<String>()
        var elapsed = 0L
        for (endpoint in endpoints) {
            val started = System.nanoTime()
            try {
                val value = block(endpoint)
                val duration = ((System.nanoTime() - started) / 1_000_000L).coerceAtLeast(0)
                return Attempt(value, failures.joinToString("; "), duration)
            } catch (cancelled: CancellationException) {
                throw cancelled
            } catch (error: Throwable) {
                if (error is InterruptedException || error is InterruptedIOException)
                    throw CancellationException("Verification cancelled").apply { initCause(error) }
                val duration = ((System.nanoTime() - started) / 1_000_000L).coerceAtLeast(0)
                elapsed += duration
                val step = errorStep(name, error)
                val detail = "${endpoint.substringBefore('?')}: ${step.code} (${step.detail})"
                failures += detail
                DiagnosticLog.log("probe-failed", "$name $detail elapsedMs=$duration")
            }
        }
        return Attempt(null, failures.joinToString("; "), elapsed)
    }

    private fun ensureHttpSuccess(response: HttpProbeResponse) {
        if (response.status !in 200..299)
            throw ProbeException("HTTP_${response.status}", "Sunucu HTTP ${response.status} döndürdü")
    }

    private fun ensureExpectedStatus(response: HttpProbeResponse, expected: Int) {
        if (response.status != expected)
            throw ProbeException("UNEXPECTED_HTTP_STATUS",
                "Beklenen HTTP $expected, alınan HTTP ${response.status} (HTTP_${response.status})")
    }

    companion object {
        // ipify is filtered by some private-DNS/mobile networks (often as 0.0.0.0).
        // Use independent plain-text and Cloudflare endpoints instead.
        val DEFAULT_IP_ENDPOINTS = listOf(
            "https://checkip.amazonaws.com/",
            "https://www.cloudflare.com/cdn-cgi/trace",
            "https://icanhazip.com/",
        )
        val DEFAULT_URL_ENDPOINTS = listOf(
            "https://www.gstatic.com/generate_204",
            "https://cp.cloudflare.com/generate_204",
        )
        val DEFAULT_STUN_SERVERS = listOf(
            "stun.cloudflare.com:3478",
            "stun.l.google.com:19302",
        )

        internal fun parseIp(body: String): String {
            val candidates = mutableListOf<String>()
            Regex("\"ip\"\\s*:\\s*\"([^\"]+)\"").find(body)?.groupValues?.get(1)?.let(candidates::add)
            Regex("(?m)^ip=([^\\r\\n]+)").find(body)?.groupValues?.get(1)?.let(candidates::add)
            candidates.firstOrNull(::isIpLiteral)?.let { return it }
            body.trim().takeIf(::isIpLiteral)?.let { return it }
            throw ProbeException("INVALID_IP_RESPONSE", "Yanıtta geçerli bir IP adresi bulunamadı")
        }

        internal fun isIpLiteral(value: String): Boolean {
            val text = value.trim().trim('"')
            if (text.isEmpty()) return false
            if (text.contains(':')) {
                return text.length <= 45 && text.all { it in "0123456789abcdefABCDEF:." } &&
                    text.count { it == ':' } >= 2
            }
            val parts = text.split('.')
            return parts.size == 4 && parts.all { part ->
                part.length in 1..3 && part.all { it.isDigit() } && (part.toIntOrNull() ?: -1) in 0..255
            }
        }
    }
}

object NetworkHttpProbe : HttpProbe {
    private const val CONNECT_TIMEOUT_MS = 6_000
    private const val READ_TIMEOUT_MS = 6_000
    private const val MAX_BODY_BYTES = 32 * 1024

    override fun get(url: String, socksPort: Int?): HttpProbeResponse {
        val started = System.nanoTime()
        val proxy = socksPort?.let {
            Proxy(Proxy.Type.SOCKS, InetSocketAddress("127.0.0.1", it))
        } ?: Proxy.NO_PROXY
        val connection = URL(url).openConnection(proxy) as HttpURLConnection
        try {
            connection.requestMethod = "GET"
            connection.connectTimeout = CONNECT_TIMEOUT_MS
            connection.readTimeout = READ_TIMEOUT_MS
            connection.instanceFollowRedirects = false
            connection.useCaches = false
            connection.setRequestProperty("User-Agent", "CloudX-Flare-connectivity-check")
            connection.setRequestProperty("Accept", "application/json,text/plain,*/*")
            connection.setRequestProperty("Connection", "close")
            val status = connection.responseCode
            val stream = if (status in 200..299) connection.inputStream else connection.errorStream
            val body = stream?.let { readLimited(it, MAX_BODY_BYTES) }.orEmpty()
            return HttpProbeResponse(status, body,
                ((System.nanoTime() - started) / 1_000_000L).coerceAtLeast(0))
        } catch (error: SocketTimeoutException) {
            throw ProbeException("PROBE_TIMEOUT", "Ağ yanıtı süre doldu", error)
        } catch (error: ConnectException) {
            throw ProbeException("TCP_CONNECT_FAILED", error.message ?: "TCP bağlantısı kurulamadı", error)
        } catch (error: UnknownHostException) {
            throw ProbeException("DNS_FAILED", "Sunucu adı çözümlenemedi", error)
        } catch (error: SSLException) {
            throw ProbeException("TLS_FAILED", error.message ?: "TLS el sıkışması başarısız", error)
        } catch (error: IOException) {
            val code = if (socksPort != null && error.message?.contains("SOCKS", true) == true)
                "SOCKS_PROXY_FAILED" else "IO_FAILED"
            throw ProbeException(code, error.message ?: "Ağ isteği başarısız", error)
        } finally {
            connection.disconnect()
        }
    }

    private fun readLimited(stream: java.io.InputStream, maxBytes: Int): String {
        val output = java.io.ByteArrayOutputStream()
        val buffer = ByteArray(4 * 1024)
        while (true) {
            val count = stream.read(buffer)
            if (count < 0) break
            if (output.size() + count > maxBytes) break
            output.write(buffer, 0, count)
        }
        return output.toString(Charsets.UTF_8.name())
    }
}
