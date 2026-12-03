package com.neo.mualiy.larp.flare

import android.app.Application
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import com.neo.mualiy.larp.flare.data.CloudflareApi
import com.neo.mualiy.larp.flare.data.Crypto
import com.neo.mualiy.larp.flare.data.ProfileStore
import com.neo.mualiy.larp.flare.data.ProxyEntry
import com.neo.mualiy.larp.flare.data.ProxyHealth
import com.neo.mualiy.larp.flare.data.SingBoxConfig
import com.neo.mualiy.larp.flare.data.SubParser
import com.neo.mualiy.larp.flare.data.Subscription
import com.neo.mualiy.larp.flare.data.SubscriptionStore
import com.neo.mualiy.larp.flare.data.VpnState
import com.neo.mualiy.larp.flare.data.WarpProfile
import com.neo.mualiy.larp.flare.vpn.VpnController
import com.neo.mualiy.larp.flare.vpn.VpnRuntime
import com.neo.mualiy.larp.flare.vpn.ProxyUrlTester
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
import kotlinx.coroutines.withTimeoutOrNull

data class FlareUiState(
    val profiles: List<WarpProfile> = emptyList(),
    val subscriptions: List<Subscription> = emptyList(),
    val proxies: List<ProxyEntry> = emptyList(),
    val selectedProxy: ProxyEntry? = null,
    val busy: Boolean = false,
    val loadingProxies: Boolean = false,
    val progress: String = "",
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

    init {
        // Kalıcı seçim UI'da görünse de VPN kontrolörü process başında boş kalırdı.
        VpnController.selectProxy(_ui.value.selectedProxy)
    }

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
        appendLine("Address = ${profile.wireGuardAddresses().joinToString(", ")}")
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
        if (VpnRuntime.status.value.state == VpnState.CONNECTED ||
            VpnRuntime.status.value.state == VpnState.CONNECTING) {
            _ui.update { it.copy(message = "Test için önce VPN'yi durdur") }
            return
        }
        _ui.update { it.copy(loadingProxies = true, progress = "Abonelikler paralel indiriliyor…",
            message = "Abonelikler indiriliyor…") }
        viewModelScope.launch {
            val started = System.nanoTime()
            val deadline = started + 55_000_000_000L
            val failures = java.util.concurrent.atomic.AtomicInteger(0)
            try {
                val fetched = withTimeoutOrNull(16_000) {
                    coroutineScope {
                        val subscriptions = SubscriptionStore.all()
                        val gate = Semaphore(8)
                        subscriptions.map { sub ->
                            async {
                                gate.withPermit {
                                    val result = runCatching {
                                        val text = SubParser.fetch(sub.url)
                                        withContext(Dispatchers.Default) {
                                            SubParser.parseSubscription(text)
                                        }
                                    }
                                    result.onSuccess { entries ->
                                        entries.forEach { it.source = sub.name }
                                        SubscriptionStore.markFetched(sub.name, entries.size)
                                    }.onFailure { error ->
                                        failures.incrementAndGet()
                                        SubscriptionStore.markFailed(sub.name,
                                            error.message ?: "Abonelik indirilemedi")
                                    }
                                    result.getOrElse {
                                        _ui.value.proxies.filter { it.source == sub.name }
                                    }
                                }
                            }
                        }.awaitAll().flatten()
                    }
                }
                val entries = (fetched ?: _ui.value.proxies).distinctBy {
                    Triple(it.scheme, "${it.host}:${it.port}", it.uuid.ifBlank { it.password })
                }
                _ui.update { it.copy(proxies = entries,
                    progress = "${entries.size} proxy · ülkeler belirleniyor…") }
                reload()

                val remainingMs = ((deadline - System.nanoTime()) / 1_000_000L).toInt()
                val located = if (remainingMs > 3_000) withContext(Dispatchers.IO) {
                    SubParser.locateMissing(entries, timeoutMs = minOf(10_000, remainingMs / 3))
                } else 0
                _ui.update { it.copy(proxies = entries.toList(),
                    progress = "Ham gecikme ve gerçek URL testleri…") }

                val healthy = withContext(Dispatchers.IO) {
                    ProxyUrlTester.test(getApplication(), entries, deadline) {
                        _ui.update { state -> state.copy(proxies = entries.toList(),
                            progress = "URL testi · ${entries.count { it.health == ProxyHealth.HEALTHY }} sağlıklı") }
                    }
                }
                val unhealthy = entries.count { it.health == ProxyHealth.UNHEALTHY }
                val unknown = entries.count { it.health == ProxyHealth.UNKNOWN }
                _ui.update { it.copy(proxies = entries.toList(), message =
                    "${entries.size} proxy · $healthy sağlıklı · $unhealthy bağlanamıyor" +
                    (if (located > 0) " · $located ülke IP'den çözüldü" else "") +
                    (if (failures.get() > 0) " · ${failures.get()} abonelik hatası" else "") +
                    (if (unknown > 0) " · $unknown test edilmedi" else "")) }
            } catch (e: Exception) {
                _ui.update { it.copy(message = "Abonelik/test işlemi başarısız: ${e.message ?: "ağ hatası"}") }
            } finally {
                _ui.update { it.copy(loadingProxies = false, progress = "") }
            }
        }
    }

    fun testProxies() {
        if (_ui.value.loadingProxies) return
        if (_ui.value.proxies.isEmpty()) return
        if (VpnRuntime.status.value.state == VpnState.CONNECTED ||
            VpnRuntime.status.value.state == VpnState.CONNECTING) {
            _ui.update { it.copy(message = "Test için önce VPN'yi durdur") }
            return
        }
        val entries = _ui.value.proxies.map { it.copy() }
        entries.forEach {
            it.health = ProxyHealth.UNKNOWN
            it.healthDetail = ""; it.urlLatencyMs = 0.0
        }
        _ui.update { it.copy(proxies = entries, loadingProxies = true,
            progress = "Ham gecikme ve gerçek URL testleri…", message = "Proxy'ler test ediliyor…") }
        viewModelScope.launch {
            try {
                val healthy = withContext(Dispatchers.IO) {
                    ProxyUrlTester.test(getApplication(), entries,
                        System.nanoTime() + 50_000_000_000L) {
                        _ui.update { state -> state.copy(proxies = entries.toList(),
                            progress = "URL testi · ${entries.count { it.health == ProxyHealth.HEALTHY }} sağlıklı") }
                    }
                }
                val unhealthy = entries.count { it.health == ProxyHealth.UNHEALTHY }
                _ui.update { it.copy(proxies = entries.toList(),
                    message = "Test tamamlandı · $healthy sağlıklı · $unhealthy bağlanamıyor") }
            } catch (e: Exception) {
                _ui.update { it.copy(message = "Proxy testi başarısız: ${e.message ?: "bilinmeyen hata"}") }
            } finally {
                _ui.update { it.copy(loadingProxies = false, progress = "") }
            }
        }
    }

    fun selectProxy(proxy: ProxyEntry?) {
        if (VpnRuntime.status.value.state == VpnState.CONNECTED ||
            VpnRuntime.status.value.state == VpnState.CONNECTING) {
            _ui.update { it.copy(message = "Çıkışı değiştirmek için önce VPN'yi durdur") }
            return
        }
        if (proxy != null && proxy.health == ProxyHealth.UNHEALTHY) {
            _ui.update { it.copy(message = "Bu proxy bağlanamıyor: ${proxy.healthDetail.ifBlank { "URL testi başarısız" }}") }
            return
        }
        if (proxy != null && !proxy.selectable) {
            _ui.update { it.copy(message = "${proxy.scheme.uppercase()} çıkışı WARP'ın UDP trafiğini taşıyamaz veya desteklenmiyor; UDP-capable bir proxy seç") }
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
        if (_ui.value.loadingProxies) {
            _ui.update { it.copy(message = "Proxy testleri bitince VPN'yi başlat") }
            return
        }
        val selected = _ui.value.selectedProxy?.latestMatching(_ui.value.proxies)
        val fallbackToWarp = selected != null && !selected.selectable
        viewModelScope.launch {
            if (fallbackToWarp) {
                val detail = selected?.healthDetail?.takeIf { it.isNotBlank() }
                    ?.let { ": $it" }.orEmpty()
                withContext(Dispatchers.IO) { SubscriptionStore.selectProxy(null) }
                VpnController.selectProxy(null)
                reload()
                _ui.update { it.copy(message = "Seçili proxy kullanılamıyor$detail; " +
                    "doğrudan WARP çıkışına geçildi") }
            }
            try { VpnController.start(getApplication()) }
            catch (e: Exception) { VpnRuntime.report(VpnState.ERROR, e.message.orEmpty()) }
        }
    }

    fun disconnect() { VpnController.stop(getApplication()) }

    fun tick() { VpnController.refreshElapsed() }
}
