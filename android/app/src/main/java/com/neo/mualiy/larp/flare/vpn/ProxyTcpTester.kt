package com.neo.mualiy.larp.flare.vpn

import com.neo.mualiy.larp.flare.data.ProxyEntry
import com.neo.mualiy.larp.flare.data.ProxyHealth
import com.neo.mualiy.larp.flare.data.SingBoxConfig
import com.neo.mualiy.larp.flare.data.SubParser
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.sync.Semaphore
import kotlinx.coroutines.sync.withPermit
import kotlinx.coroutines.withContext
import java.util.concurrent.atomic.AtomicInteger

/**
 * NekoBox/Mihomo'daki gibi yalnızca hedef TCP portuna bağlantı kurar.
 * HTTP isteği, sing-box test servisi veya TUN başlatmaz; WARP profili de gerekmez.
 */
object ProxyTcpTester {
    private const val CONNECT_TIMEOUT_MS = 2_500
    private const val PARALLELISM = 24
    private const val BATCH_SIZE = 128
    private const val PROGRESS_EVERY = 32

    suspend fun test(
        entries: List<ProxyEntry>,
        deadlineNanos: Long,
        onBatch: suspend () -> Unit,
    ): Int = withContext(Dispatchers.IO) {
        val candidates = entries.filter { it.udpCapable && SingBoxConfig.isSupported(it) }
        val supported = candidates.toHashSet()
        entries.filter { it !in supported }.forEach {
            it.health = if (it.udpCapable) ProxyHealth.UNHEALTHY else ProxyHealth.UNSUPPORTED
            it.healthDetail = if (it.udpCapable) "Desteklenmeyen proxy protokolü"
                else "WARP UDP trafiğini taşıyamaz"
            it.urlLatencyMs = 0.0
            it.checkedAt = System.currentTimeMillis()
        }
        candidates.forEach {
            it.health = ProxyHealth.CHECKING
            it.healthDetail = ""
            it.urlLatencyMs = 0.0
        }
        onBatch()

        val gate = Semaphore(PARALLELISM)
        val completed = AtomicInteger(0)
        coroutineScope {
            // Her proxy için ayrı coroutine açmak yerine küçük partiler halinde
            // çalışırız; büyük aboneliklerde bellek ve görev sayısı kontrollü kalır.
            candidates.chunked(BATCH_SIZE).map { batch ->
                async {
                    for (entry in batch) {
                        gate.withPermit {
                            val remainingMs = ((deadlineNanos - System.nanoTime()) / 1_000_000L)
                                .toInt()
                            if (remainingMs <= 0) {
                                entry.health = ProxyHealth.UNKNOWN
                                entry.healthDetail = "Test süresi doldu; tekrar TCP testi yap"
                            } else {
                                val checked = try {
                                    SubParser.checkRaw(
                                        entry,
                                        minOf(CONNECT_TIMEOUT_MS, remainingMs),
                                    )
                                } catch (_: Exception) {
                                    entry.apply {
                                        alive = false
                                        rttMs = 0.0
                                        checkedAt = System.currentTimeMillis()
                                    }
                                }
                                entry.checkedAt = System.currentTimeMillis()
                                entry.urlLatencyMs = 0.0
                                if (checked.alive == true) {
                                    entry.health = ProxyHealth.HEALTHY
                                    entry.healthDetail = "TCP bağlantısı başarılı"
                                } else {
                                    entry.health = ProxyHealth.UNHEALTHY
                                    entry.healthDetail = "TCP bağlantısı başarısız"
                                }
                            }
                        }
                        if (completed.incrementAndGet() % PROGRESS_EVERY == 0) onBatch()
                    }
                }
            }.awaitAll()
        }
        onBatch()
        candidates.count { it.health == ProxyHealth.HEALTHY }
    }
}
