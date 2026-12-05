package com.neo.mualiy.larp.flare.vpn

import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.ServiceInfo
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.net.VpnService
import android.os.Build
import android.os.IBinder
import android.os.ParcelFileDescriptor
import android.util.Log
import androidx.core.app.NotificationCompat
import androidx.core.app.ServiceCompat
import com.neo.mualiy.larp.flare.MainActivity
import com.neo.mualiy.larp.flare.R
import com.neo.mualiy.larp.flare.data.ProfileStore
import com.neo.mualiy.larp.flare.data.SubscriptionStore
import com.neo.mualiy.larp.flare.data.VpnDiagnostics
import com.neo.mualiy.larp.flare.data.VpnState
import io.nekohasekai.libbox.CommandServer
import io.nekohasekai.libbox.CommandServerHandler
import io.nekohasekai.libbox.OverrideOptions
import io.nekohasekai.libbox.SystemProxyStatus
import java.io.File
import java.util.concurrent.CancellationException
import java.util.concurrent.Executors
import java.util.concurrent.ScheduledFuture

class FlareVpnService : VpnService(), CommandServerHandler {
    companion object {
        const val ACTION_START = "com.neo.mualiy.larp.flare.START"
        const val ACTION_STOP = "com.neo.mualiy.larp.flare.STOP"
        const val ACTION_VERIFY = "com.neo.mualiy.larp.flare.VERIFY"
        const val EXTRA_CONFIG = "config"
        const val EXTRA_UOT_CONFIG = "uot_config"
        const val EXTRA_PROBE_PORT = "probe_port"
        private const val CHANNEL = "flare-vpn"
        private const val NOTIFICATION_ID = 41
    }

    @Volatile private var server: CommandServer? = null
    var tunDescriptor: ParcelFileDescriptor? = null
    @Volatile var currentNetwork: Network? = null
    private val worker = Executors.newSingleThreadExecutor { runnable ->
        Thread(runnable, "flare-vpn-start").apply { isDaemon = true }
    }
    private val verificationExecutor = Executors.newSingleThreadScheduledExecutor { runnable ->
        Thread(runnable, "flare-vpn-verify").apply { isDaemon = true }
    }
    private val platform by lazy { FlarePlatform(service = this) }
    private val verifier = ConnectionVerifier()
    private val physicalNetworks = mutableSetOf<Network>()
    @Volatile private var epoch = 0L
    @Volatile private var serviceReady = false
    @Volatile private var verificationTask: ScheduledFuture<*>? = null
    @Volatile private var startupTask: ScheduledFuture<*>? = null
    private var probePort = 0
    private var uotConfigPath = ""
    private var usingUot = false
    private var previousUdpFailure = ""
    private var lastDiagnostics = VpnDiagnostics()
    @Volatile private var nativeFailureCode: String? = null

    private val networkCallback = object : ConnectivityManager.NetworkCallback() {
        override fun onAvailable(network: Network) {
            if (isPhysicalInternetNetwork(network)) {
                synchronized(physicalNetworks) { physicalNetworks += network }
                updateCurrentNetwork()
            }
        }
        override fun onLost(network: Network) {
            synchronized(physicalNetworks) { physicalNetworks -= network }
            updateCurrentNetwork()
        }
        override fun onCapabilitiesChanged(network: Network, capabilities: NetworkCapabilities) {
            val physical = !capabilities.hasTransport(NetworkCapabilities.TRANSPORT_VPN) &&
                capabilities.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
            synchronized(physicalNetworks) {
                if (physical) physicalNetworks += network else physicalNetworks -= network
            }
            updateCurrentNetwork()
        }
    }
    private val stopReceiver = object : BroadcastReceiver() {
        override fun onReceive(context: Context?, intent: Intent?) { shutdown() }
    }

    override fun onCreate() {
        super.onCreate()
        DiagnosticLog.init(this)
        val filter = IntentFilter(ACTION_STOP)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU)
            registerReceiver(stopReceiver, filter, Context.RECEIVER_NOT_EXPORTED)
        else registerReceiver(stopReceiver, filter)
        val cm = getSystemService(ConnectivityManager::class.java)
        val request = NetworkRequest.Builder()
            .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET).build()
        // requestNetwork yerine registerNetworkCallback kullan: uygulamanın
        // varsayılan ağını değiştirmeden fiziksel uplink'leri takip eder ve VPN
        // kendi ağı olarak göründüğünde onu yok sayar.
        runCatching {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                cm.registerNetworkCallback(request, networkCallback)
            } else {
                cm.registerDefaultNetworkCallback(networkCallback)
            }
        }.onFailure {
            Log.e("FlareVPN", "network callback registration failed", it)
            DiagnosticLog.log("network-callback-failed", it.message.orEmpty())
        }
        val existing = cm.allNetworks.filter { isPhysicalInternetNetwork(it) }
        synchronized(physicalNetworks) { physicalNetworks += existing }
        updateCurrentNetwork()
    }

    private fun isPhysicalInternetNetwork(network: Network): Boolean {
        val cm = getSystemService(ConnectivityManager::class.java)
        val capabilities = cm.getNetworkCapabilities(network) ?: return false
        return capabilities.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET) &&
            !capabilities.hasTransport(NetworkCapabilities.TRANSPORT_VPN)
    }

    private fun updateCurrentNetwork() {
        val cm = getSystemService(ConnectivityManager::class.java)
        val active = cm.activeNetwork
        val next = synchronized(physicalNetworks) {
            when {
                active != null && active in physicalNetworks -> active
                physicalNetworks.isNotEmpty() -> physicalNetworks.first()
                else -> null
            }
        }
        if (next != currentNetwork) {
            val previous = currentNetwork
            currentNetwork = next
            Log.i("FlareVPN", "underlying network changed: ${previous?.networkHandle ?: -1} -> ${next?.networkHandle ?: -1}")
            DiagnosticLog.log("network-changed",
                "from=${previous?.networkHandle ?: -1} to=${next?.networkHandle ?: -1}")
            platform.onNetworkChanged()
            if (serviceReady) beginVerification("network-change")
        }
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == ACTION_STOP) { shutdown(); return START_NOT_STICKY }
        startAsForeground()
        if (intent?.action == ACTION_VERIFY) {
            if (server != null) beginVerification("manual") else stopSelf()
            return START_NOT_STICKY
        }
        if (server != null) return START_NOT_STICKY
        val path = intent?.getStringExtra(EXTRA_CONFIG)
        if (path.isNullOrBlank()) {
            failConnection(nextEpoch(), "CONFIG_MISSING", "Başlangıç yapılandırması bulunamadı", lastDiagnostics)
            return START_NOT_STICKY
        }
        probePort = intent.getIntExtra(EXTRA_PROBE_PORT, 0)
        uotConfigPath = intent.getStringExtra(EXTRA_UOT_CONFIG).orEmpty()
        usingUot = false
        previousUdpFailure = ""
        nativeFailureCode = null
        lastDiagnostics = VpnDiagnostics()
        val startEpoch = nextEpoch()
        startupTask?.cancel(true)
        startupTask = verificationExecutor.schedule({
            if (isCurrent(startEpoch) && !serviceReady) {
                failConnection(startEpoch, "PROXY_START_TIMEOUT",
                    "Tünel 25 saniye içinde başlatılamadı. Proxy sunucusu yavaş, erişilemiyor " +
                        "veya UDP taşımasını kabul etmiyor; başka bir çıkış proxy'si dene.",
                    lastDiagnostics)
            }
        }, 25, java.util.concurrent.TimeUnit.SECONDS)
        worker.execute { startLibbox(startEpoch, path) }
        return START_NOT_STICKY
    }

    private fun startLibbox(startEpoch: Long, path: String) {
        var created: CommandServer? = null
        try {
            DiagnosticLog.startSession(
                ProfileLabel.currentProfileName(),
                ProfileLabel.currentProxyLabel(),
            )
            LibboxRuntime.ensure(this)
            created = CommandServer(this, platform)
            created.start()
            server = created
            val config = File(path).readText()
            DiagnosticLog.log("libbox-start",
                "configBytes=${config.length} underlying=${currentNetwork?.networkHandle ?: -1} probePort=$probePort")
            Log.i("FlareVPN", "starting libbox: configBytes=${config.length} " +
                "underlying=${currentNetwork?.networkHandle ?: -1} probePort=$probePort")
            created.startOrReloadService(config, OverrideOptions())
            if (!isCurrent(startEpoch)) return
            serviceReady = true
            startupTask?.cancel(true)
            startupTask = null
            DiagnosticLog.log("libbox-started", "TUN açıldı; bağlantı henüz doğrulanmadı")
            beginVerification("startup", startEpoch)
        } catch (cancelled: CancellationException) {
            throw cancelled
        } catch (error: Throwable) {
            if (!isCurrent(startEpoch)) return
            val code = if (error is java.io.IOException) "CONFIG_OR_TUN_START_FAILED" else "LIBBOX_START_FAILED"
            val detail = "${error.javaClass.simpleName}: ${error.message ?: "Bilinmeyen başlangıç hatası"}"
            DiagnosticLog.log("libbox-start-failed", "$code: $detail")
            failConnection(startEpoch, code, detail, lastDiagnostics)
        }
    }

    private fun beginVerification(reason: String, inheritedEpoch: Long? = null) {
        val verificationEpoch = synchronized(this) {
            inheritedEpoch ?: nextEpoch()
        }
        if (!isCurrent(verificationEpoch) || !serviceReady) return
        verificationTask?.cancel(true)
        // Önceki denemenin native hata kodu yeni denemeyi zehirlemesin;
        // libbox logları bu denemede yeniden işaretlenecek.
        nativeFailureCode = null
        lastDiagnostics = VpnDiagnostics()
        val message = when (reason) {
            "network-change" -> "Ağ değişti; bağlantı yeniden doğrulanıyor…"
            "manual" -> "Bağlantı yeniden doğrulanıyor…"
            "udp-over-tcp" -> "UDP-over-TCP ile bağlantı yeniden doğrulanıyor…"
            else -> "WARP/proxy tüneli doğrulanıyor…"
        }
        VpnRuntime.report(VpnState.CONNECTING, message, lastDiagnostics)
        updateNotification(message)
        DiagnosticLog.log("verify-begin", "reason=$reason epoch=$verificationEpoch")
        verificationTask = verificationExecutor.schedule({
            verify(verificationEpoch, reason)
        }, if (reason == "network-change") 700L else 0L, java.util.concurrent.TimeUnit.MILLISECONDS)
    }

    private fun verify(verificationEpoch: Long, reason: String) {
        verificationTask = null
        if (!isCurrent(verificationEpoch) || !serviceReady) return
        val outcome = try {
            verifier.verify(probePort, currentNetwork != null) { stage, diagnostics ->
                if (isCurrent(verificationEpoch) && serviceReady) {
                    lastDiagnostics = diagnostics
                    VpnRuntime.report(VpnState.CONNECTING, stage, diagnostics)
                    updateNotification(stage)
                }
            }
        } catch (cancelled: CancellationException) {
            return
        } catch (error: Throwable) {
            if (!isCurrent(verificationEpoch)) return
            val detail = "${error.javaClass.simpleName}: ${error.message ?: "Doğrulama hatası"}"
            failConnection(verificationEpoch, "VERIFICATION_ERROR", detail, lastDiagnostics)
            return
        }
        if (!isCurrent(verificationEpoch) || !serviceReady) return
        if (outcome.success) {
            val diagnostics = outcome.diagnostics
            lastDiagnostics = diagnostics
            VpnController.markConnected()
            val message = "Doğrulandı · IP ${diagnostics.exitIp} · HTTP ${diagnostics.httpStatus} · " +
                "UDP ${diagnostics.udpLatencyMs ?: 0} ms"
            VpnRuntime.report(VpnState.CONNECTED, message, diagnostics)
            updateNotification(message)
            DiagnosticLog.log("connected", "reason=$reason exit=${diagnostics.exitIp}")
            return
        }

        val diagnostics = outcome.diagnostics
        lastDiagnostics = diagnostics
        val proxyLabel = ProfileLabel.currentProxyLabel()
        // Alternatif UDP taşıma konfigürasyonu varsa önce onu dene; yalnızca
        // konfigürasyon hatası sayılan native kodlar (530/auth/TLS uyumsuzluğu)
        // yedeği atlayıp doğrudan hata bildirir. Eskiden UDP_REJECTED de
        // yedeği atlıyordu ve SS/SOCKS yedeği zaten bozuk {} ile yazılıyordu.
        val hardNativeFailure = nativeFailureCode in setOf(
            "EXIT_PROXY_HTTP_530", "EXIT_PROXY_AUTH_FAILED",
            "EXIT_PROXY_TLS_NAME_MISMATCH")
        if (!usingUot && !hardNativeFailure &&
            uotConfigPath.isNotBlank() && File(uotConfigPath).isFile &&
            (UdpOverTcpRetryPolicy.shouldRetry(diagnostics.failureCode) ||
                nativeFailureCode in setOf(
                    "EXIT_PROXY_UDP_TIMEOUT", "EXIT_PROXY_UDP_REJECTED"))) {
            retryWithUdpOverTcp(verificationEpoch, diagnostics)
            return
        }
        if (nativeFailureCode in setOf(
                "EXIT_PROXY_HTTP_530", "EXIT_PROXY_AUTH_FAILED",
                "EXIT_PROXY_UDP_REJECTED", "EXIT_PROXY_TLS_NAME_MISMATCH",
            ) && proxyLabel.isNotBlank()) {
            val code = nativeFailureCode!!
            val detail = when (code) {
                "EXIT_PROXY_AUTH_FAILED" ->
                    "Çıkış proxy'si kimlik doğrulamasını reddetti (HTTP 404). Sunucu adresi, " +
                        "parola/UUID ve abonelik güncelliğini kontrol et veya başka bir proxy seç."
                "EXIT_PROXY_HTTP_530" ->
                    "Çıkış proxy'si HTTP 530 döndürdü. Proxy sunucusu veya " +
                        "Cloudflare origin'ı yanıt vermiyor; lütfen başka bir çıkış proxy'si seç."
                "EXIT_PROXY_UDP_REJECTED" ->
                    "Çıkış proxy'si WARP WireGuard taşımasına HTTP 403 ile izin vermedi. " +
                        "Bu proxy UDP/2408 trafiğini engelliyor veya röleyi reddediyor; " +
                        "farklı bir çıkış proxy'si seç. TCP testi tek başına WARP uyumluluğunu doğrulamaz."
                else ->
                    "Çıkış proxy'sinin TLS sertifikası, proxy bağlantısında kullanılan sunucu adıyla " +
                        "eşleşmiyor. Bu VLESS/Trojan düğümü yanlış SNI'lı veya bozuk; başka düğüm seç. " +
                        "Sertifika doğrulamasını kapatma."
            }
            failConnection(verificationEpoch, code, detail,
                diagnostics.copy(failureDetail = detail))
            return
        }
        if (!usingUot && UdpOverTcpRetryPolicy.shouldRetry(diagnostics.failureCode) &&
            uotConfigPath.isNotBlank() && File(uotConfigPath).isFile) {
            retryWithUdpOverTcp(verificationEpoch, diagnostics)
        } else if (nativeFailureCode == "EXIT_PROXY_UDP_TIMEOUT" &&
            ProfileLabel.currentProxyLabel().isNotBlank()) {
            val attempts = if (usingUot && previousUdpFailure.isNotBlank()) {
                "Native UDP ve UDP-over-TCP denemeleri başarısız. " +
                    "${previousUdpFailure} | ${diagnostics.failureDetail}"
            } else diagnostics.failureDetail
            val detail = "WARP WireGuard yanıtı bu çıkış proxy'sinden gelmedi; proxy UDP/2408 " +
                "taşımıyor olabilir veya uzak WARP bağlantısı engelleniyor. UDP rölesi destekleyen " +
                "başka bir proxy seç. TCP port testi bu durumu doğrulamaz. $attempts"
            failConnection(verificationEpoch, "EXIT_PROXY_UDP_TIMEOUT", detail,
                diagnostics.copy(failureCode = "EXIT_PROXY_UDP_TIMEOUT", failureDetail = detail))
        } else {
            val detail = if (usingUot && previousUdpFailure.isNotBlank()) {
                "Native UDP: $previousUdpFailure | UDP-over-TCP: ${diagnostics.failureDetail}"
            } else diagnostics.failureDetail
            failConnection(verificationEpoch, diagnostics.failureCode.ifBlank { "VERIFICATION_FAILED" },
                detail, diagnostics.copy(failureDetail = detail))
        }
    }

    private fun retryWithUdpOverTcp(verificationEpoch: Long, diagnostics: VpnDiagnostics) {
        if (!isCurrent(verificationEpoch)) return
        val current = server ?: return
        usingUot = true
        previousUdpFailure = diagnostics.failureDetail
        val message = "Proxy UDP taşıyamadı; UDP-over-TCP yeniden deneniyor…"
        VpnRuntime.report(VpnState.CONNECTING, message, diagnostics)
        updateNotification(message)
        DiagnosticLog.log("uot-retry", previousUdpFailure)
        try {
            val alternate = File(uotConfigPath).readText()
            current.startOrReloadService(alternate, OverrideOptions())
            if (!isCurrent(verificationEpoch)) return
            DiagnosticLog.log("uot-reloaded", "UDP-over-TCP yapılandırması yüklendi")
            beginVerification("udp-over-tcp", verificationEpoch)
        } catch (error: Throwable) {
            if (!isCurrent(verificationEpoch)) return
            val detail = "UDP-over-TCP yapılandırması yüklenemedi: ${error.message ?: error.javaClass.simpleName}"
            failConnection(verificationEpoch, "UOT_RELOAD_FAILED",
                "$previousUdpFailure | $detail", diagnostics.copy(failureDetail = detail))
        }
    }

    private fun failConnection(failedEpoch: Long, code: String, detail: String, diagnostics: VpnDiagnostics) {
        if (!isCurrent(failedEpoch)) return
        serviceReady = false
        val failed = diagnostics.copy(failureCode = code, failureDetail = detail,
            checkedAt = System.currentTimeMillis())
        lastDiagnostics = failed
        DiagnosticLog.log("connection-error", "$code: $detail")
        VpnRuntime.report(VpnState.ERROR, "$code · $detail", failed)
        shutdown(preserveError = true)
    }

    @Synchronized
    private fun nextEpoch(): Long = ++epoch

    private fun isCurrent(candidate: Long): Boolean = candidate == epoch

    override fun onBind(intent: Intent?): IBinder? = super.onBind(intent)
    override fun onRevoke() { shutdown() }
    override fun onDestroy() {
        runCatching { unregisterReceiver(stopReceiver) }
        runCatching { getSystemService(ConnectivityManager::class.java).unregisterNetworkCallback(networkCallback) }
        shutdown()
        worker.shutdownNow()
        verificationExecutor.shutdownNow()
        super.onDestroy()
    }

    private fun startAsForeground() {
        val nm = getSystemService(NotificationManager::class.java)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            nm.createNotificationChannel(NotificationChannel(CHANNEL, "CloudX Flare VPN",
                NotificationManager.IMPORTANCE_LOW))
        }
        val notification = buildNotification("WARP tüneli başlatılıyor")
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE)
            ServiceCompat.startForeground(this, NOTIFICATION_ID, notification,
                ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE)
        else startForeground(NOTIFICATION_ID, notification)
    }

    private fun updateNotification(message: String) {
        runCatching {
            getSystemService(NotificationManager::class.java)
                .notify(NOTIFICATION_ID, buildNotification(message))
        }
    }

    private fun buildNotification(message: String): android.app.Notification {
        val open = PendingIntent.getActivity(this, 0, Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT)
        val stop = PendingIntent.getBroadcast(this, 1,
            Intent(ACTION_STOP).setPackage(packageName), PendingIntent.FLAG_IMMUTABLE)
        return NotificationCompat.Builder(this, CHANNEL)
            .setSmallIcon(R.drawable.ic_stat_flare).setContentTitle("CloudX Flare")
            .setContentText(message).setStyle(NotificationCompat.BigTextStyle().bigText(message))
            .setOngoing(true).setOnlyAlertOnce(true)
            .setContentIntent(open).setCategory(NotificationCompat.CATEGORY_SERVICE)
            .addAction(0, "Durdur", stop).build()
    }

    @Synchronized
    private fun shutdown(preserveError: Boolean = false) {
        nextEpoch()
        serviceReady = false
        verificationTask?.cancel(true)
        startupTask?.cancel(true)
        startupTask = null
        val old = server
        server = null
        tunDescriptor?.close(); tunDescriptor = null
        runCatching { old?.closeService() }
        runCatching { old?.close() }
        // Service örneği yeniden kullanılabilir; executor'ları yalnızca
        // onDestroy() içinde kapat. Aksi halde ikinci bağlantı RejectedExecutionException verir.
        ServiceCompat.stopForeground(this, ServiceCompat.STOP_FOREGROUND_REMOVE)
        stopSelf()
        if (!preserveError && VpnRuntime.status.value.state != VpnState.ERROR)
            VpnRuntime.report(VpnState.DISCONNECTED, "Bağlantı kapalı", lastDiagnostics)
    }

    override fun serviceStop() { shutdown() }
    override fun serviceReload() {}
    override fun getSystemProxyStatus(): SystemProxyStatus = SystemProxyStatus().apply {
        available = false; enabled = false
    }
    override fun setSystemProxyEnabled(isEnabled: Boolean) {}
    override fun triggerNativeCrash() {}
    override fun writeDebugMessage(message: String?) {
        DiagnosticLog.native(message)
        NativeErrorClassifier.classify(message)?.let {
            nativeFailureCode = it
            DiagnosticLog.log("native-failure", it)
        }
        Log.d("FlareVPN", message ?: "")
    }
    override fun connectSSHAgent(): Int = -1
}

private object ProfileLabel {
    fun currentProfileName(): String = ProfileStore.active()?.name.orEmpty()
    fun currentProxyLabel(): String = SubscriptionStore.selectedProxy()?.let {
        "${it.scheme} ${it.host}:${it.port}"
    }.orEmpty()
}
