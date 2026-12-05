package com.neo.mualiy.larp.flare.vpn

import com.neo.mualiy.larp.flare.data.ProxyEntry
import com.neo.mualiy.larp.flare.data.ProxyHealth
import com.neo.mualiy.larp.flare.data.SingBoxConfig
import com.neo.mualiy.larp.flare.data.SubParser
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.Semaphore
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.sync.withPermit
import kotlinx.coroutines.withContext
import java.util.concurrent.atomic.AtomicInteger

/**
 * NekoBox/Mihomo'daki gibi yalnızca hedef TCP portuna bağlantı kurar.
 * HTTP isteği, sing-box test servisi veya TUN başlatmaz; WARP profili de gerekmez.
 */
object ProxyTcpTester {
    private const val CONNECT_TIMEOUT_MS = 2_500
    private const val PARALLELISM = 12
    private const val BATCH_SIZE = 64
    private const val PROGRESS_EVERY = 16

    suspend fun test(
        entries: List<ProxyEntry>,
        deadlineNanos: Long,
        onProgress: suspend (completed: Int, total: Int, healthy: Int) -> Unit,
    ): Int = withContext(Dispatchers.IO) {
        val candidates = entries.filter { it.udpCapable && SingBoxConfig.isSupported(it) }
        val candidateSet = candidates.toHashSet()
        entries.filter { it !in candidateSet }.forEach {
            it.health = if (it.udpCapable) ProxyHealth.UNHEALTHY else ProxyHealth.UNSUPPORTED
            it.healthDetail = it.unsupportedReason.ifBlank {
                if (it.udpCapable) "Desteklenmeyen proxy protokolü"
                else "WARP UDP trafiğini taşıyamaz"
            }

            it.urlLatencyMs = 0.0
            it.checkedAt = System.currentTimeMillis()
        }
        candidates.forEach {
            it.health = ProxyHealth.CHECKING
            it.healthDetail = ""
            it.urlLatencyMs = 0.0
        }
        val completed = AtomicInteger(0)
        val healthy = AtomicInteger(0)
        val progressMutex = Mutex()
        var lastReported = 0
        onProgress(0, candidates.size, 0)

        val gate = Semaphore(PARALLELISM)
        coroutineScope {
            // Proxy listesi test sonrana kadar UI'da degismez; yalnizca ucuz
            // ilerleme sayacini guncelleriz. Boylece buyuk listeler her adimda
            // yeniden filtrelenip siralanmaz.
            candidates.chunked(BATCH_SIZE).map { batch ->
                async {
                    for (entry in batch) {
                        gate.withPermit {
                            val remainingMs = ((deadlineNanos - System.nanoTime()) / 1_000_000L)
                                .coerceAtMost(Int.MAX_VALUE.toLong()).toInt()
                            if (remainingMs <= 0) {
                                entry.health = ProxyHealth.UNKNOWN
                                entry.healthDetail = "Test süresi doldu; tekrar TCP testi yap"
                                entry.checkedAt = System.currentTimeMillis()
                            } else {
                                // QUIC düğümleri (Hysteria2/TUIC) yalnızca UDP dinler;
                                // TCP testi sağlıklı düğümleri eliyordu. Onlarda
                                // UDP probu kullanılır.
                                val (ok, okDetail, failDetail) = if (entry.isQuic) {
                                    val udpStart = System.nanoTime()
                                    val udpAlive = SubParser.checkUdpPort(
                                        entry, minOf(CONNECT_TIMEOUT_MS, remainingMs))
                                    entry.alive = udpAlive
                                    entry.rttMs = if (udpAlive) {
                                        (System.nanoTime() - udpStart) / 1_000_000.0
                                    } else 0.0
                                    Triple(udpAlive, "UDP/QUIC portu açık",
                                        "UDP portuna ulaşılamadı")
                                } else {
                                    val checked = try {
                                        SubParser.checkRaw(
                                            entry,
                                            minOf(CONNECT_TIMEOUT_MS, remainingMs),
                                        )
                                    } catch (e: CancellationException) {
                                        throw e
                                    } catch (_: Exception) {
                                        entry.apply {
                                            alive = false
                                            rttMs = 0.0
                                            checkedAt = System.currentTimeMillis()
                                        }
                                    }
                                    Triple(checked.alive == true,
                                        "TCP bağlantısı başarılı", "TCP bağlantısı başarısız")
                                }
                                entry.checkedAt = System.currentTimeMillis()
                                entry.urlLatencyMs = 0.0
                                if (ok) {
                                    entry.health = ProxyHealth.HEALTHY
                                    entry.healthDetail = okDetail
                                    healthy.incrementAndGet()
                                } else {
                                    entry.health = ProxyHealth.UNHEALTHY
                                    entry.healthDetail = failDetail
                                }
                            }
                        }
                        val done = completed.incrementAndGet()
                        if (done % PROGRESS_EVERY == 0 || done == candidates.size) {
                            progressMutex.withLock {
                                if (done > lastReported) {
                                    lastReported = done
                                    onProgress(done, candidates.size, healthy.get())
                                }
                            }
                        }
                    }
                }
            }.awaitAll()
        }
        onProgress(candidates.size, candidates.size, healthy.get())
        healthy.get()
    }
}
