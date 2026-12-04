package com.neo.mualiy.larp.flare.vpn

import io.nekohasekai.libbox.CommandClient
import io.nekohasekai.libbox.CommandClientHandler
import io.nekohasekai.libbox.CommandClientOptions
import io.nekohasekai.libbox.ConnectionEvents
import io.nekohasekai.libbox.LogIterator
import io.nekohasekai.libbox.OutboundGroupIterator
import io.nekohasekai.libbox.OutboundGroupItemIterator
import io.nekohasekai.libbox.STUNTestHandler
import io.nekohasekai.libbox.STUNTestProgress
import io.nekohasekai.libbox.STUNTestResult
import io.nekohasekai.libbox.STUNTestSession
import io.nekohasekai.libbox.StatusMessage
import io.nekohasekai.libbox.StringIterator
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit

/** libbox'un kendi UDP çıkışını kullanarak STUN testi yapar. */
object LibboxStunProbe : StunProbe {
    private const val TIMEOUT_MS = 15_000L

    override fun test(server: String): StunProbeResponse {
        val latch = CountDownLatch(1)
        var result: StunProbeResponse? = null
        var failure: String? = null
        var session: STUNTestSession? = null
        val client = CommandClient(NoopCommandClientHandler, CommandClientOptions())
        try {
            client.connect()
            session = client.startSTUNTest(server, "warp-out", object : STUNTestHandler {
                override fun onProgress(progress: STUNTestProgress?) {
                    if (progress != null) {
                        DiagnosticLog.log("stun-progress",
                            "server=$server phase=${progress.phase} external=${progress.externalAddr} " +
                                "latencyMs=${progress.latencyMs}")
                    }
                }

                override fun onResult(value: STUNTestResult?) {
                    if (value != null) {
                        result = StunProbeResponse(value.externalAddr, value.latencyMs.toInt())
                    } else {
                        failure = "Boş STUN sonucu"
                    }
                    latch.countDown()
                }

                override fun onError(message: String?) {
                    failure = message ?: "STUN testi başarısız"
                    latch.countDown()
                }
            })
            if (!latch.await(TIMEOUT_MS, TimeUnit.MILLISECONDS)) {
                throw ProbeException("UDP_TIMEOUT",
                    "$server adresinden $TIMEOUT_MS ms içinde STUN yanıtı gelmedi")
            }
            failure?.let { throw ProbeException("STUN_FAILED", it) }
            return result ?: throw ProbeException("STUN_EMPTY_RESULT", "STUN dış adresi boş")
        } catch (error: ProbeException) {
            throw error
        } catch (error: Exception) {
            throw ProbeException("STUN_CLIENT_FAILED", error.message ?: "STUN istemcisi başlatılamadı", error)
        } finally {
            runCatching { session?.close() }
            runCatching { client.disconnect() }
        }
    }
}

private object NoopCommandClientHandler : CommandClientHandler {
    override fun connected() {}
    override fun disconnected(message: String?) {}
    override fun setDefaultLogLevel(level: Int) {}
    override fun clearLogs() {}
    override fun writeLogs(messageList: LogIterator?) {}
    override fun writeStatus(message: StatusMessage) {}
    override fun writeGroups(message: OutboundGroupIterator?) {}
    override fun writeOutbounds(message: OutboundGroupItemIterator?) {}
    override fun initializeClashMode(modeList: StringIterator, currentMode: String) {}
    override fun updateClashMode(newMode: String) {}
    override fun writeConnectionEvents(events: ConnectionEvents?) {}
}
