package com.neo.mualiy.larp.flare

import android.app.Application
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import com.neo.mualiy.larp.flare.data.CloudflareApi
import com.neo.mualiy.larp.flare.data.Crypto
import com.neo.mualiy.larp.flare.data.ProfileStore
import com.neo.mualiy.larp.flare.data.ProxyEntry
import com.neo.mualiy.larp.flare.data.SingBoxConfig
import com.neo.mualiy.larp.flare.data.SubParser
import com.neo.mualiy.larp.flare.data.Subscription
import com.neo.mualiy.larp.flare.data.SubscriptionStore
import com.neo.mualiy.larp.flare.data.VpnState
import com.neo.mualiy.larp.flare.data.WarpProfile
import com.neo.mualiy.larp.flare.vpn.VpnController
import com.neo.mualiy.larp.flare.vpn.VpnRuntime
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Semaphore
import kotlinx.coroutines.sync.withPermit
import kotlinx.coroutines.withContext

data class FlareUiState(
    val profiles: List<WarpProfile> = emptyList(),
    val subscriptions: List<Subscription> = emptyList(),
    val proxies: List<ProxyEntry> = emptyList(),
    val selectedProxy: ProxyEntry? = null,
    val busy: Boolean = false,
    val loadingProxies: Boolean = false,
    val message: String = "",
    val registrationEnabled: Boolean = true,
)

class FlareViewModel(app: Application) : AndroidViewModel(app) {
    private val _ui = MutableStateFlow(load())
    val ui = _ui.asStateFlow()
    val vpnStatus = VpnController.status

    private fun load() = FlareUiState(
        profiles = ProfileStore.all(), subscriptions = SubscriptionStore.all(),
        selectedProxy = SubscriptionStore.selectedProxy(),
    )

    fun reload() { _ui.update { it.copy(profiles = ProfileStore.all(),
        subscriptions = SubscriptionStore.all(), selectedProxy = SubscriptionStore.selectedProxy()) } }

    fun consumeMessage() { _ui.update { it.copy(message = "") } }

    fun registerWarp() {
        if (_ui.value.busy) return
        _ui.update { it.copy(busy = true, message = "Cloudflare'a hesapsız WARP kaydı yapılıyor…") }
        viewModelScope.launch {
            try {
                val keys = withContext(Dispatchers.IO) { Crypto.newKeyPair() }
                val registration = withContext(Dispatchers.IO) {
                    CloudflareApi.register(keys.publicKey)
                }
                val profile = registration.profile.copy(privateKey = keys.privateKey,
                    name = "WARP-${registration.deviceId.take(4).uppercase()}")
                withContext(Dispatchers.IO) { ProfileStore.save(profile) }
                reload()
                _ui.update { it.copy(message = "WARP profili oluşturuldu. Artık çıkış proxy'si seçebilirsin.") }
                if (SubscriptionStore.all().isEmpty()) {
                    withContext(Dispatchers.IO) {
                        listOf("alirewa", "dabao", "pawdroid").forEach { key ->
                            SubParser.SUB_SOURCES[key]?.let { SubscriptionStore.add(it.first) }
                        }
                    }
                    reload()
                }
            } catch (e: Exception) {
                _ui.update { it.copy(message = "WARP kaydı başarısız: ${e.message ?: "ağ hatası"}") }
            } finally {
                _ui.update { it.copy(busy = false) }
            }
        }
    }

    fun importProfile(text: String, name: String = "İçe aktarılan WARP") {
        if (_ui.value.busy) return
        viewModelScope.launch {
            _ui.update { it.copy(busy = true) }
            try {
                require(text.contains("[Interface]") && text.contains("PrivateKey")) {
                    "Geçerli bir wg-quick WARP yapılandırması yapıştır"
                }
                withContext(Dispatchers.IO) { ProfileStore.importWgQuick(text, name) }
                reload(); _ui.update { it.copy(message = "WARP profili içe aktarıldı") }
            } catch (e: Exception) {
                _ui.update { it.copy(message = e.message ?: "Profil içe aktarılamadı") }
            } finally { _ui.update { it.copy(busy = false) } }
        }
    }

    fun deleteProfile(id: String) {
        viewModelScope.launch {
            withContext(Dispatchers.IO) { ProfileStore.remove(id) }
            reload()
        }
    }

    fun exportWg(profile: WarpProfile): String = buildString {
        appendLine("[Interface]")
        appendLine("PrivateKey = ${profile.privateKey}")
        appendLine("Address = ${profile.addressV4}, ${profile.addressV6}")
        appendLine("DNS = 1.1.1.1")
        appendLine()
        appendLine("[Peer]")
        appendLine("PublicKey = ${profile.peerPublicKey}")
        appendLine("AllowedIPs = 0.0.0.0/0, ::/0")
        appendLine("Endpoint = ${profile.endpoint()}")
        appendLine("PersistentKeepalive = 25")
    }

    fun exportSingBox(): String? {
        val profile = ProfileStore.active() ?: return null
        return SingBoxConfig.build(profile, _ui.value.selectedProxy)
    }

    fun addSubscription(url: String, name: String = "") {
        if (_ui.value.busy) return
        viewModelScope.launch {
            _ui.update { it.copy(busy = true) }
            val added = try {
                val sub = withContext(Dispatchers.IO) { SubscriptionStore.add(url, name) }
                reload(); _ui.update { it.copy(message = "${sub.name} aboneliği eklendi") }
                true
            } catch (e: Exception) {
                _ui.update { it.copy(message = "Abonelik eklenemedi: ${e.message}") }
                false
            } finally {
                _ui.update { it.copy(busy = false) }
            }
            if (added) refreshSubscriptions()
        }
    }

    fun removeSubscription(name: String) {
        viewModelScope.launch {
            withContext(Dispatchers.IO) { SubscriptionStore.remove(name) }
            reload()
        }
    }

    fun refreshSubscriptions() {
        if (_ui.value.loadingProxies) return
        _ui.update { it.copy(loadingProxies = true, message = "Abonelikler indiriliyor…") }
        viewModelScope.launch {
            try {
                val entries = withContext(Dispatchers.IO) {
                    coroutineScope {
                        SubscriptionStore.all().map { sub ->
                            async {
                                runCatching { SubParser.parseSubscription(SubParser.fetch(sub.url)) }
                                    .onSuccess { withContext(Dispatchers.IO) {
                                        SubscriptionStore.markFetched(sub.name, it.size)
                                    } }.getOrDefault(emptyList())
                            }
                        }.awaitAll().flatten()
                    }.distinctBy { Triple(it.scheme, "${it.host}:${it.port}", it.uuid.ifBlank { it.password }) }
                }
                val located = withContext(Dispatchers.IO) { SubParser.locateMissing(entries, 20) }
                _ui.update { it.copy(proxies = entries, message =
                    "${entries.size} proxy yüklendi" + if (located > 0) " · $located ülke IP'den çözüldü" else "") }
                reload()
            } finally {
                _ui.update { it.copy(loadingProxies = false) }
            }
        }
    }

    fun testProxies() {
        if (_ui.value.loadingProxies) return
        _ui.update { it.copy(loadingProxies = true, message = "Uygun proxy'ler test ediliyor…") }
        viewModelScope.launch {
            try {
                withContext(Dispatchers.IO) {
                    val targets = _ui.value.proxies.filter { it.udpCapable }.take(120)
                    val gate = Semaphore(24)
                    coroutineScope {
                        targets.map { p -> async { gate.withPermit { SubParser.checkAlive(p) } } }
                            .awaitAll()
                    }
                }
                _ui.update { it.copy(message = "Bağlantı testi tamamlandı") }
            } finally { _ui.update { it.copy(loadingProxies = false) } }
        }
    }

    fun selectProxy(proxy: ProxyEntry?) {
        if (VpnRuntime.status.value.state == VpnState.CONNECTED ||
            VpnRuntime.status.value.state == VpnState.CONNECTING) {
            _ui.update { it.copy(message = "Çıkışı değiştirmek için önce VPN'yi durdur") }
            return
        }
        if (proxy != null && !proxy.udpCapable) {
            _ui.update { it.copy(message = "${proxy.scheme.uppercase()} çıkışı WARP'ın UDP trafiğini taşıyamaz; UDP-capable bir proxy seç") }
            return
        }
        viewModelScope.launch {
            withContext(Dispatchers.IO) { SubscriptionStore.selectProxy(proxy) }
            VpnController.selectProxy(proxy)
            reload()
            _ui.update { it.copy(message = if (proxy == null) "Doğrudan WARP çıkışı seçildi"
                else "Çıkış proxy'si seçildi: ${proxy.name.ifBlank { proxy.host }}") }
        }
    }

    fun connect() {
        viewModelScope.launch {
            try { VpnController.start(getApplication()) }
            catch (e: Exception) { VpnRuntime.report(VpnState.ERROR, e.message.orEmpty()) }
        }
    }

    fun disconnect() { VpnController.stop(getApplication()) }

    fun tick() { VpnController.refreshElapsed() }
}
