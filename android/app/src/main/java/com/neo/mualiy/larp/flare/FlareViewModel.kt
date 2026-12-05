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
import com.neo.mualiy.larp.flare.data.VpnDiagnostics
import com.neo.mualiy.larp.flare.data.VpnState
import com.neo.mualiy.larp.flare.data.WarpProfile
import com.neo.mualiy.larp.flare.vpn.VpnController
import com.neo.mualiy.larp.flare.vpn.VpnRuntime
import com.neo.mualiy.larp.flare.vpn.ProxyTcpTester
import kotlinx.coroutines.CancellationException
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
    val favoriteProxyIds: Set<String> = emptySet(),
    val speedTestBusy: Boolean = false,
    val speedTestResult: String = "",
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
        proxies = SubscriptionStore.savedProxies(),
        selectedProxy = SubscriptionStore.selectedProxy(),
        favoriteProxyIds = SubscriptionStore.favorites().map { it.stableId }.toSet(),
    )

    init {
        // Kalıcı seçim UI'da görünse de VPN kontrolörü process başında boş kalırdı.
        VpnController.selectProxy(_ui.value.selectedProxy)
    }

    fun reload() { _ui.update { it.copy(profiles = ProfileStore.all(),
        subscriptions = SubscriptionStore.all(), selectedProxy = SubscriptionStore.selectedProxy(),
        favoriteProxyIds = SubscriptionStore.favorites().map { it.stableId }.toSet()) } }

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
                val entries = SubscriptionStore.mergeSaved(fetched ?: _ui.value.proxies).distinctBy {
                    Triple(it.scheme, "${it.host}:${it.port}", it.uuid.ifBlank { it.password })
                }
                _ui.update { it.copy(proxies = entries,
                    progress = "${entries.size} proxy · ülkeler belirleniyor…") }
                reload()

                val remainingMs = ((deadline - System.nanoTime()) / 1_000_000L).toInt()
                val located = if (remainingMs > 3_000) withContext(Dispatchers.IO) {
                    SubParser.locateMissing(entries, timeoutMs = minOf(10_000, remainingMs / 3))
                } else 0
                _ui.update { it.copy(proxies = entries.toList(), message =
                    "${entries.size} proxy yüklendi" +
                    (if (located > 0) " · $located ülke IP'den çözüldü" else "") +
                    (if (failures.get() > 0) " · ${failures.get()} abonelik hatası" else "") +
                    " · TCP testi için Proxy'ler sekmesindeki düğmeye dokun") }
            } catch (e: Exception) {
                _ui.update { it.copy(message = "Abonelik işlemi başarısız: ${e.message ?: "ağ hatası"}") }
            } finally {
                _ui.update { it.copy(loadingProxies = false, progress = "") }
            }
        }
    }

    fun testProxies() {
        if (_ui.value.loadingProxies) return
        if (VpnRuntime.status.value.state == VpnState.CONNECTED ||
            VpnRuntime.status.value.state == VpnState.CONNECTING) {
            _ui.update { it.copy(message = "Test için önce VPN'yi durdur") }
            return
        }
        val original = _ui.value.proxies
        if (original.isEmpty()) {
            _ui.update { it.copy(message = "Önce aboneliklerden proxy listesi yükle") }
            return
        }
        _ui.update { it.copy(loadingProxies = true,
            progress = "TCP testi çalışıyor…", message = "TCP testi çalışıyor…") }
        viewModelScope.launch {
            try {
                // Test kopyalari arka planda tutulur; UI listesi test bitene kadar
                // degistirilmez. Boylece buyuk liste her ilerlemede yeniden
                // filtrelenip siralanmaz ve ana thread kilitlenmez.
                val entries = withContext(Dispatchers.Default) { original.map { it.copy() } }
                entries.forEach {
                    it.health = ProxyHealth.UNKNOWN
                    it.healthDetail = ""; it.urlLatencyMs = 0.0; it.rttMs = 0.0
                }
                val healthy = ProxyTcpTester.test(entries,
                    System.nanoTime() + 45_000_000_000L) { completed, total, healthyCount ->
                    _ui.update { it.copy(progress = "TCP testi · $completed/$total · " +
                        "$healthyCount açık") }
                }
                withContext(Dispatchers.IO) { SubscriptionStore.saveHealthy(entries) }
                val unhealthy = entries.count { it.health == ProxyHealth.UNHEALTHY }
                val unknown = entries.count { it.health == ProxyHealth.UNKNOWN }
                _ui.update { it.copy(proxies = entries,
                    message = "TCP testi tamamlandı · $healthy açık · $unhealthy kapalı" +
                        (if (unknown > 0) " · $unknown test edilmedi" else "")) }
            } catch (e: CancellationException) {
                throw e
            } catch (e: OutOfMemoryError) {
                _ui.update { it.copy(proxies = original,
                    message = "TCP testi için bellek yetersiz. Daha az proxy içeren bir abonelik seçip tekrar dene.") }
            } catch (e: Exception) {
                _ui.update { it.copy(proxies = original,
                    message = "Proxy testi başarısız: ${e.message ?: "bilinmeyen hata"}") }
            } finally {
                _ui.update { it.copy(loadingProxies = false, progress = "") }
            }
        }
    }

    fun toggleFavorite(proxy: ProxyEntry) {
        val makeFavorite = proxy.stableId !in _ui.value.favoriteProxyIds
        viewModelScope.launch {
            withContext(Dispatchers.IO) { SubscriptionStore.setFavorite(proxy, makeFavorite) }
            reload()
            _ui.update { it.copy(message = if (makeFavorite) "Favorilere eklendi" else "Favorilerden çıkarıldı") }
        }
    }

    fun testUdpRoute() {
        if (VpnRuntime.status.value.state != VpnState.CONNECTED) {
            _ui.update { it.copy(message = "UDP/STUN rota testi için önce VPN'ye bağlan") }
            return
        }
        VpnController.verify(getApplication())
    }

    fun runSpeedTest() {
        if (_ui.value.speedTestBusy) return
        if (VpnRuntime.status.value.state != VpnState.CONNECTED) {
            _ui.update { it.copy(message = "Hız testi için önce VPN'ye bağlan") }
            return
        }
        _ui.update { it.copy(speedTestBusy = true, speedTestResult = "Hız testi çalışıyor…") }
        viewModelScope.launch {
            try {
                val result = withContext(Dispatchers.IO) {
                    val downloadBytes = 2_000_000
                    val started = System.nanoTime()
                    val down = java.net.URL("https://speed.cloudflare.com/__down?bytes=$downloadBytes")
                        .openConnection() as java.net.HttpURLConnection
                    down.connectTimeout = 8_000; down.readTimeout = 12_000; down.useCaches = false
                    val received = down.inputStream.use { input ->
                        val buffer = ByteArray(16 * 1024); var total = 0L
                        while (true) { val n = input.read(buffer); if (n < 0) break; total += n }
                        total
                    }
                    down.disconnect()
                    val downSeconds = ((System.nanoTime() - started) / 1_000_000_000.0).coerceAtLeast(0.001)
                    val payload = ByteArray(250_000)
                    val upStart = System.nanoTime()
                    val up = java.net.URL("https://speed.cloudflare.com/__up").openConnection() as java.net.HttpURLConnection
                    up.connectTimeout = 8_000; up.readTimeout = 12_000; up.requestMethod = "POST"
                    up.doOutput = true; up.setFixedLengthStreamingMode(payload.size)
                    up.outputStream.use { it.write(payload) }
                    val status = up.responseCode
                    require(status in 200..299) { "Yükleme HTTP $status" }
                    (up.inputStream)?.use { it.readBytes() }
                    up.disconnect()
                    val upSeconds = ((System.nanoTime() - upStart) / 1_000_000_000.0).coerceAtLeast(0.001)
                    require(received > 0) { "İndirme yanıtı boş" }
                    "İndir ${(received * 8 / downSeconds / 1_000_000).toInt()} Mbps · " +
                        "Yükle ${(payload.size * 8 / upSeconds / 1_000_000).toInt()} Mbps · yaklaşık sonuç"
                }
                _ui.update { it.copy(speedTestResult = result, message = result) }
            } catch (e: Exception) {
                _ui.update { it.copy(speedTestResult = "Hız testi başarısız: ${e.message ?: "ağ hatası"}",
                    message = "Hız testi başarısız: ${e.message ?: "ağ hatası"}") }
            } finally { _ui.update { it.copy(speedTestBusy = false) } }
        }
    }

    fun selectProxy(proxy: ProxyEntry?) {
        if (VpnRuntime.status.value.state == VpnState.CONNECTED ||
            VpnRuntime.status.value.state == VpnState.CONNECTING) {
            _ui.update { it.copy(message = "Çıkışı değiştirmek için önce VPN'yi durdur") }
            return
        }
        if (proxy != null && proxy.health == ProxyHealth.UNHEALTHY) {
            _ui.update { it.copy(message = "Bu proxy'nin TCP testi başarısız; lütfen başka bir proxy seç") }
            return
        }
        if (proxy != null && !proxy.selectable) {
            val reason = proxy.unsupportedReason.ifBlank {
                "WARP'ın UDP trafiğini taşıyamaz; UDP-capable bir proxy seç"
            }
            _ui.update { it.copy(message = "${proxy.scheme.uppercase()} çıkışı kullanılamıyor: $reason") }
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
            _ui.update { it.copy(message = "Proxy listesi hazır olunca VPN'yi başlat") }
            return
        }
        val selected = _ui.value.selectedProxy?.latestMatching(_ui.value.proxies)
        if (selected != null && !selected.selectable) {
            _ui.update { it.copy(message = "Seçili proxy kullanılamıyor; lütfen başka bir proxy seç") }
            return
        }
        viewModelScope.launch {
            try { VpnController.start(getApplication()) }
            catch (e: Exception) {
                val detail = e.message.orEmpty().ifBlank { "VPN başlatılamadı" }
                VpnRuntime.report(VpnState.ERROR, "START_ERROR · $detail",
                    VpnDiagnostics(failureCode = "START_ERROR", failureDetail = detail))
            }
        }
    }

    fun disconnect() { VpnController.stop(getApplication()) }

    fun retest() { VpnController.verify(getApplication()) }

    fun tick() { VpnController.refreshElapsed() }
}
