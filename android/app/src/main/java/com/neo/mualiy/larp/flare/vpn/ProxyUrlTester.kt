package com.neo.mualiy.larp.flare.vpn

import android.content.Context
import com.neo.mualiy.larp.flare.data.ProxyEntry
import com.neo.mualiy.larp.flare.data.ProxyHealth
import com.neo.mualiy.larp.flare.data.SingBoxConfig
import com.neo.mualiy.larp.flare.data.SubParser
import io.nekohasekai.libbox.CommandServer
import io.nekohasekai.libbox.CommandServerHandler
import io.nekohasekai.libbox.OverrideOptions
import io.nekohasekai.libbox.SystemProxyStatus
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.sync.Semaphore
import kotlinx.coroutines.sync.withPermit
import kotlinx.coroutines.withContext
import java.net.HttpURLConnection
import java.net.InetSocketAddress
import java.net.Proxy
import java.net.ServerSocket
import java.net.URL

/**
 * TCP portunu değil, proxy protokolünün gerçekten HTTP(S) isteği taşıdığını ölçer.
 * Testler tek bir sing-box içinde toplu yapılır; her proxy yalnızca loopback'in
 * kendine ayrılmış portunu dinler ve uygulama TUN'ı başlatmaz.
 */
object ProxyUrlTester {
    // Mihomo/MikuBox URL testleriyle aynı yaygın 204 hedefi.
    const val URL_TEST_TARGET = "http://www.gstatic.com/generate_204"
    private const val BATCH_SIZE = 128
    private const val CONNECT_TIMEOUT_MS = 1_200

    private data class UrlResult(val ok: Boolean, val ms: Double, val detail: String)

    suspend fun test(
        context: Context,
        entries: List<ProxyEntry>,
        deadlineNanos: Long,
        onBatch: suspend () -> Unit,
    ): Int = withContext(Dispatchers.IO) {
        LibboxRuntime.ensure(context)
        val candidates = entries.filter { it.udpCapable && SingBoxConfig.isSupported(it) }
        val supported = candidates.toHashSet()
        val unsupported = entries.filter { it !in supported }
        unsupported.forEach {
            it.health = if (it.udpCapable) ProxyHealth.UNHEALTHY else ProxyHealth.UNSUPPORTED
            it.healthDetail = if (it.udpCapable) "Desteklenmeyen proxy protokolü"
                else "WARP UDP trafiğini taşıyamaz"
            it.checkedAt = System.currentTimeMillis()
        }

        // TCP-only kayıtlar için ham gecikmeyi ayrı ve paralel ölç.
        val gate = Semaphore(128)
        for (chunk in unsupported.chunked(256)) {
            if (System.nanoTime() >= deadlineNanos - 2_500_000_000L) {
                entries.filter { it.health == ProxyHealth.UNKNOWN }.forEach {
                    it.healthDetail = "Test süresi doldu; yeniden test edebilirsin"
                }
                return@withContext 0
            }
            coroutineScope {
                chunk.map { entry -> async {
                    gate.withPermit { SubParser.checkRaw(entry) }
                } }.awaitAll()
            }
        }
        onBatch()

        candidates.chunked(BATCH_SIZE).forEach { batch ->
            if (System.nanoTime() >= deadlineNanos - 2_500_000_000L) {
                candidates.filter { it.health == ProxyHealth.UNKNOWN }.forEach {
                    it.healthDetail = "Test süresi doldu; yeniden test edebilirsin"
                    it.checkedAt = System.currentTimeMillis()
                }
                return@withContext candidates.count { it.health == ProxyHealth.HEALTHY }
            }
            batch.forEach { it.health = ProxyHealth.CHECKING; it.healthDetail = "" }
            onBatch()
            if (!testBatch(context, batch, deadlineNanos)) {
                // Bozuk bir kayıt tüm partiyi düşürmesin; hatayı alt partilere ayır.
                if (batch.size > 1 && System.nanoTime() < deadlineNanos - 2_500_000_000L) {
                    val middle = batch.size / 2
                    testBatch(context, batch.subList(0, middle), deadlineNanos)
                    testBatch(context, batch.subList(middle, batch.size), deadlineNanos)
                } else if (System.nanoTime() >= deadlineNanos - 2_500_000_000L) {
                    batch.forEach {
                        it.health = ProxyHealth.UNKNOWN
                        it.healthDetail = "Test süresi doldu; yeniden test edebilirsin"
                    }
                }
            }
            onBatch()
        }
        candidates.count { it.health == ProxyHealth.HEALTHY }
    }

    private suspend fun testBatch(context: Context, batch: List<ProxyEntry>, deadlineNanos: Long): Boolean {
        if (batch.isEmpty()) return true
        val reservations = batch.map { ServerSocket(0, 1, java.net.InetAddress.getByName("127.0.0.1")) }
        val ports = try {
            reservations.map { it.localPort }
        } finally {
            reservations.forEach { runCatching { it.close() } }
        }
        var server: CommandServer? = null
        return try {
            server = CommandServer(TestHandler(), FlarePlatform(context)).also { it.start() }
            val config = SingBoxConfig.buildUrlTestConfig(batch, ports)
            server.startOrReloadService(config, OverrideOptions())
            coroutineScope {
                batch.mapIndexed { index, entry -> async {
                    val remainingMs = ((deadlineNanos - System.nanoTime()) / 1_000_000L)
                        .toInt().coerceAtLeast(1)
                    val raw = async { SubParser.checkRaw(entry, minOf(1_800, remainingMs)) }
                    val url = async { requestUrl(ports[index], minOf(3_000, remainingMs)) }
                    raw.await()
                    val result = url.await()
                    entry.checkedAt = System.currentTimeMillis()
                    if (result.ok) {
                        entry.health = ProxyHealth.HEALTHY
                        entry.urlLatencyMs = result.ms
                        entry.healthDetail = "URL testi başarılı"
                    } else {
                        entry.health = ProxyHealth.UNHEALTHY
                        entry.urlLatencyMs = 0.0
                        entry.healthDetail = result.detail
                    }
                } }.awaitAll()
            }
            true
        } catch (e: Exception) {
            batch.forEach {
                it.health = ProxyHealth.UNHEALTHY
                it.healthDetail = "Test yapılandırması: ${e.message?.take(120) ?: e.javaClass.simpleName}"
                it.checkedAt = System.currentTimeMillis()
            }
            false
        } finally {
            runCatching { server?.closeService() }
            runCatching { server?.close() }
        }
    }

    private fun requestUrl(port: Int, timeoutMs: Int): UrlResult {
        val start = System.nanoTime()
        var connection: HttpURLConnection? = null
        return try {
            connection = URL(URL_TEST_TARGET).openConnection(
                Proxy(Proxy.Type.HTTP, InetSocketAddress("127.0.0.1", port))) as HttpURLConnection
            connection.requestMethod = "GET"
            connection.instanceFollowRedirects = false
            val connectTimeout = minOf(CONNECT_TIMEOUT_MS, timeoutMs / 2).coerceAtLeast(1)
            connection.connectTimeout = connectTimeout
            connection.readTimeout = (timeoutMs - connectTimeout).coerceAtLeast(1)
            connection.setRequestProperty("User-Agent", "CloudX-Flare/0.1.5")
            connection.setRequestProperty("Connection", "close")
            val code = connection.responseCode
            val elapsed = (System.nanoTime() - start) / 1_000_000.0
            if (code in 200..299) UrlResult(true, elapsed, "URL testi başarılı")
            else UrlResult(false, 0.0, "URL testi HTTP $code")
        } catch (e: Exception) {
            val reason = e.message?.take(120)?.ifBlank { e.javaClass.simpleName }
                ?: e.javaClass.simpleName
            UrlResult(false, 0.0, "URL testi başarısız: $reason")
        } finally {
            connection?.disconnect()
        }
    }

    private class TestHandler : CommandServerHandler {
        override fun serviceStop() {}
        override fun serviceReload() {}
        override fun getSystemProxyStatus(): SystemProxyStatus = SystemProxyStatus().apply {
            available = false; enabled = false
        }
        override fun setSystemProxyEnabled(enabled: Boolean) {}
        override fun triggerNativeCrash() {}
        override fun writeDebugMessage(message: String?) {}
        override fun connectSSHAgent(): Int = -1
    }
}
