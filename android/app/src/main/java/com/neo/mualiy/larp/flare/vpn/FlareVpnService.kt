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
import io.nekohasekai.libbox.Libbox
import io.nekohasekai.libbox.OverrideOptions
import io.nekohasekai.libbox.SetupOptions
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
        @Volatile private var setupDone = false
    }

    private var server: CommandServer? = null
    var tunDescriptor: ParcelFileDescriptor? = null
    var currentNetwork: Network? = null
    private val worker = Executors.newSingleThreadExecutor()
    private val platform by lazy { FlarePlatform(this) }
    private val networkCallback = object : ConnectivityManager.NetworkCallback() {
        override fun onAvailable(network: Network) {
            currentNetwork = network; platform.onNetworkChanged()
        }
        override fun onLost(network: Network) {
            if (currentNetwork == network) { currentNetwork = null; platform.onNetworkChanged() }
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
            .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
            .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_RESTRICTED).build()
        runCatching { cm.requestNetwork(request, networkCallback) }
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
                setupLibbox()
                created = CommandServer(this, platform)
                created.start()
                server = created
                val config = File(path).readText()
                created.startOrReloadService(config, OverrideOptions())
                VpnRuntime.report(VpnState.CONNECTED, "WARP → proxy bağlantısı etkin")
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

    private fun setupLibbox() {
        if (setupDone) return
        synchronized(FlareVpnService::class.java) {
            if (setupDone) return
            Libbox.setup(SetupOptions().apply {
                basePath = filesDir.path; workingPath = filesDir.path; tempPath = cacheDir.path
                fixAndroidStack = false; logMaxLines = 500; crashReportSource = "Flare"
                appVersion = "0.1"; appMarketingVersion = "0.1"
            })
            setupDone = true
        }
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
