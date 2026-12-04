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
import com.neo.mualiy.larp.flare.data.VpnState
import io.nekohasekai.libbox.CommandServer
import io.nekohasekai.libbox.CommandServerHandler
import io.nekohasekai.libbox.OverrideOptions
import io.nekohasekai.libbox.SystemProxyStatus
import java.io.File
import java.util.concurrent.Executors

class FlareVpnService : VpnService(), CommandServerHandler {
    companion object {
        const val ACTION_START = "com.neo.mualiy.larp.flare.START"
        const val ACTION_STOP = "com.neo.mualiy.larp.flare.STOP"
        const val EXTRA_CONFIG = "config"
        private const val CHANNEL = "flare-vpn"
        private const val NOTIFICATION_ID = 41
    }

    private var server: CommandServer? = null
    var tunDescriptor: ParcelFileDescriptor? = null
    @Volatile var currentNetwork: Network? = null
    private val worker = Executors.newSingleThreadExecutor()
    private val platform by lazy { FlarePlatform(service = this) }
    private val physicalNetworks = mutableSetOf<Network>()
    private val networkCallback = object : ConnectivityManager.NetworkCallback() {
        override fun onAvailable(network: Network) {
            if (isPhysicalInternetNetwork(network)) {
                synchronized(physicalNetworks) { physicalNetworks += network }
                updateCurrentNetwork()
            }
        }
        override fun onLost(network: Network) {
            synchronized(physicalNetworks) { physicalNetworks -= network }
            if (currentNetwork == network) updateCurrentNetwork()
        }
        override fun onCapabilitiesChanged(network: Network, capabilities: NetworkCapabilities) {
            if (capabilities.hasTransport(NetworkCapabilities.TRANSPORT_VPN) ||
                !capabilities.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)) {
                synchronized(physicalNetworks) { physicalNetworks -= network }
            } else {
                synchronized(physicalNetworks) { physicalNetworks += network }
            }
            updateCurrentNetwork()
        }
    }
    private val stopReceiver = object : BroadcastReceiver() {
        override fun onReceive(context: Context?, intent: Intent?) { shutdown() }
    }

    override fun onCreate() {
        super.onCreate()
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
            currentNetwork = next
            Log.i("FlareVPN", "underlying network changed: ${next?.networkHandle ?: -1}")
            platform.onNetworkChanged()
        }
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == ACTION_STOP) { shutdown(); return START_NOT_STICKY }
        startAsForeground()
        if (server != null) return START_NOT_STICKY
        val path = intent?.getStringExtra(EXTRA_CONFIG)
            ?: "Geçersiz başlangıç isteği"
        worker.execute {
            var created: CommandServer? = null
            try {
                LibboxRuntime.ensure(this)
                created = CommandServer(this, platform)
                created.start()
                server = created
                val config = File(path).readText()
                Log.i("FlareVPN", "starting libbox: configBytes=${config.length} " +
                    "underlying=${currentNetwork?.networkHandle ?: -1}")
                created.startOrReloadService(config, OverrideOptions())
                Log.i("FlareVPN", "libbox started; TUN is active (WARP handshake is asynchronous)")
                VpnRuntime.report(VpnState.CONNECTED, "TUN etkin; WARP/proxy tüneli başlatıldı")
            } catch (e: Throwable) {
                Log.e("FlareVPN", "start failed", e)
                server = null
                runCatching { created?.close() }
                VpnRuntime.report(VpnState.ERROR, e.message ?: "Tünel başlatılamadı")
                stopSelf()
            }
        }
        return START_NOT_STICKY
    }

    override fun onBind(intent: Intent?): IBinder? = super.onBind(intent)
    override fun onRevoke() { shutdown() }
    override fun onDestroy() {
        runCatching { unregisterReceiver(stopReceiver) }
        runCatching { getSystemService(ConnectivityManager::class.java).unregisterNetworkCallback(networkCallback) }
        shutdown()
        worker.shutdown()
        super.onDestroy()
    }

    private fun startAsForeground() {
        val nm = getSystemService(NotificationManager::class.java)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            nm.createNotificationChannel(NotificationChannel(CHANNEL, "CloudX Flare VPN",
                NotificationManager.IMPORTANCE_LOW))
        }
        val open = PendingIntent.getActivity(this, 0, Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT)
        val stop = PendingIntent.getBroadcast(this, 1,
            Intent(ACTION_STOP).setPackage(packageName), PendingIntent.FLAG_IMMUTABLE)
        val notification = NotificationCompat.Builder(this, CHANNEL)
            .setSmallIcon(R.drawable.ic_stat_flare).setContentTitle("CloudX Flare")
            .setContentText("WARP tüneli başlatılıyor").setOngoing(true).setOnlyAlertOnce(true)
            .setContentIntent(open).setCategory(NotificationCompat.CATEGORY_SERVICE)
            .addAction(0, "Durdur", stop).build()
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE)
            ServiceCompat.startForeground(this, NOTIFICATION_ID, notification,
                ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE)
        else startForeground(NOTIFICATION_ID, notification)
    }

    @Synchronized
    private fun shutdown() {
        val old = server
        server = null
        tunDescriptor?.close(); tunDescriptor = null
        runCatching { old?.closeService() }
        runCatching { old?.close() }
        ServiceCompat.stopForeground(this, ServiceCompat.STOP_FOREGROUND_REMOVE)
        stopSelf()
        if (VpnRuntime.status.value.state != VpnState.ERROR)
            VpnRuntime.report(VpnState.DISCONNECTED, "Bağlantı kapalı")
    }

    override fun serviceStop() { shutdown() }
    override fun serviceReload() {}
    override fun getSystemProxyStatus(): SystemProxyStatus = SystemProxyStatus().apply {
        available = false; enabled = false
    }
    override fun setSystemProxyEnabled(isEnabled: Boolean) {}
    override fun triggerNativeCrash() {}
    override fun writeDebugMessage(message: String?) { Log.d("FlareVPN", message ?: "") }
    override fun connectSSHAgent(): Int = -1
}
