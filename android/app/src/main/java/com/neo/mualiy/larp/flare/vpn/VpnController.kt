package com.neo.mualiy.larp.flare.vpn

import android.content.Context
import android.content.Intent
import androidx.core.content.ContextCompat
import com.neo.mualiy.larp.flare.data.ProfileStore
import com.neo.mualiy.larp.flare.data.ProxyEntry
import com.neo.mualiy.larp.flare.data.SingBoxConfig
import com.neo.mualiy.larp.flare.data.SubParser
import com.neo.mualiy.larp.flare.data.SubscriptionStore
import com.neo.mualiy.larp.flare.data.VpnState
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.withContext
import java.io.File
import java.net.InetAddress
import java.net.ServerSocket

object VpnController {
    val status: StateFlow<com.neo.mualiy.larp.flare.data.VpnStatus> get() = VpnRuntime.status
    private var selectedProxy: ProxyEntry? = null
    private var startedAt: Long = 0

    fun selectProxy(entry: ProxyEntry?) { selectedProxy = entry }

    suspend fun start(context: Context) {
        val profile = ProfileStore.active() ?: error("Önce bir WARP profili ekleyin")
        val proxy = selectedProxy
        val probePort = withContext(Dispatchers.IO) {
            ServerSocket(0, 0, InetAddress.getByName("127.0.0.1")).use { it.localPort }
        }
        val files = withContext(Dispatchers.IO) {
            val file = File(context.cacheDir, "flare-config.json")
            file.writeText(SingBoxConfig.build(profile, proxy, probePort))
            val uotFile = File(context.cacheDir, "flare-config-uot.json")
            // Alternatif UDP taşıma konfigürasyonu: SS/SOCKS'ta UDP-over-TCP,
            // VLESS/VMess'te diğer packet_encoding. Trojan UDP'yi zaten TCP
            // üzerinden taşır; Hysteria2/TUIC QUIC ile taşır, yedeği yok.
            val uotPath = if (proxy != null &&
                proxy.scheme.lowercase() in setOf(
                    "ss", "socks5", "socks5h", "socks", "vless", "vmess")) {
                uotFile.writeText(SingBoxConfig.build(profile, proxy, probePort, udpOverTcp = true))
                uotFile.absolutePath
            } else {
                uotFile.delete()
                ""
            }
            file.absolutePath to uotPath
        }
        startedAt = System.currentTimeMillis()
        VpnRuntime.report(VpnState.CONNECTING, "Tünel kuruluyor…")
        val intent = Intent(context, FlareVpnService::class.java)
            .setAction(FlareVpnService.ACTION_START)
            .putExtra(FlareVpnService.EXTRA_CONFIG, files.first)
            .putExtra(FlareVpnService.EXTRA_UOT_CONFIG, files.second)
            .putExtra(FlareVpnService.EXTRA_PROBE_PORT, probePort)
        ContextCompat.startForegroundService(context, intent)
    }

    fun verify(context: Context) {
        context.startService(Intent(context, FlareVpnService::class.java)
            .setAction(FlareVpnService.ACTION_VERIFY))
    }

    fun stop(context: Context) {
        VpnRuntime.report(VpnState.DISCONNECTING, "Bağlantı kapatılıyor…")
        context.startService(Intent(context, FlareVpnService::class.java)
            .setAction(FlareVpnService.ACTION_STOP))
    }

    @Synchronized
    fun markConnected() {
        startedAt = System.currentTimeMillis()
        VpnRuntime.updateElapsed(0)
    }

    @Synchronized
    fun refreshElapsed() {
        if (status.value.state == VpnState.CONNECTED && startedAt > 0) {
            VpnRuntime.updateElapsed((System.currentTimeMillis() - startedAt) / 1000)
        }
    }

    /** UI'dan çağrılır: tüm abonelikleri indirip tek listede birleştirir. */
    suspend fun refreshSubscriptions(): List<ProxyEntry> = withContext(Dispatchers.IO) {
        val all = mutableListOf<ProxyEntry>()
        for (sub in SubscriptionStore.all()) {
            val entries = runCatching { SubParser.parseSubscription(SubParser.fetch(sub.url)) }
                .getOrDefault(emptyList())
            SubscriptionStore.markFetched(sub.name, entries.size)
            all += entries
        }
        all.distinctBy { Triple(it.scheme, "${it.host}:${it.port}", it.uuid.ifBlank { it.password }) }
    }
}
