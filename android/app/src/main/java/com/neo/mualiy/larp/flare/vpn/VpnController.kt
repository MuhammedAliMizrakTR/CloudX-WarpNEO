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
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.withContext
import java.io.File

object VpnController {
    val status: StateFlow<com.neo.mualiy.larp.flare.data.VpnStatus> get() = VpnRuntime.status
    private var selectedProxy: ProxyEntry? = null
    private var startedAt: Long = 0

    fun selectProxy(entry: ProxyEntry?) { selectedProxy = entry }

    suspend fun start(context: Context) {
        val profile = ProfileStore.active() ?: error("Önce bir WARP profili ekleyin")
        val file = File(context.cacheDir, "flare-config.json")
        withContext(Dispatchers.IO) { file.writeText(SingBoxConfig.build(profile, selectedProxy)) }
        startedAt = System.currentTimeMillis()
        VpnRuntime.report(VpnState.CONNECTING, "Tünel kuruluyor…")
        val intent = Intent(context, FlareVpnService::class.java)
            .setAction(FlareVpnService.ACTION_START)
            .putExtra(FlareVpnService.EXTRA_CONFIG, file.absolutePath)
        ContextCompat.startForegroundService(context, intent)
    }

    fun stop(context: Context) {
        VpnRuntime.report(VpnState.DISCONNECTING, "Bağlantı kapatılıyor…")
        context.startService(Intent(context, FlareVpnService::class.java)
            .setAction(FlareVpnService.ACTION_STOP))
    }

    fun refreshElapsed() {
        if (status.value.state == VpnState.CONNECTED && startedAt > 0) {
            VpnRuntime.status.update {
                it.copy(elapsedSeconds = (System.currentTimeMillis() - startedAt) / 1000)
            }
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
