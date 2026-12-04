package com.neo.mualiy.larp.flare.vpn

import android.content.Context
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import android.util.Log
import com.neo.mualiy.larp.flare.MainActivity
import com.neo.mualiy.larp.flare.R
import io.nekohasekai.libbox.ConnectionOwner
import io.nekohasekai.libbox.InterfaceUpdateListener
import io.nekohasekai.libbox.Libbox
import io.nekohasekai.libbox.NetworkInterfaceIterator
import io.nekohasekai.libbox.PlatformInterface
import io.nekohasekai.libbox.StringIterator
import io.nekohasekai.libbox.SystemProxyStatus
import io.nekohasekai.libbox.TunOptions
import io.nekohasekai.libbox.WIFIState
import java.net.Inet6Address
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.NetworkInterface

class FlarePlatform(private val service: FlareVpnService) : PlatformInterface {
    private val context: Context get() = service
    private val cm get() = context.getSystemService(ConnectivityManager::class.java)
    private val currentNetwork: Network?
        get() = service.currentNetwork
    @Volatile private var listener: InterfaceUpdateListener? = null

    override fun usePlatformAutoDetectInterfaceControl(): Boolean = true
    override fun autoDetectInterfaceControl(fd: Int) {
        if (!service.protect(fd)) {
            Log.e("FlareVPN", "VPN socket protect failed: fd=$fd")
            error("VPN socket protect failed: fd=$fd")
        }
    }

    override fun openTun(options: TunOptions): Int {
        val vpn = service
        if (VpnService.prepare(context) != null) error("VPN izni verilmedi")
        // Upstream sing-box-for-android Android TUN descriptor'ını varsayılan
        // blocking modda kullanır. Bazı gerçek cihaz çekirdeklerinde Go'nun
        // poller'ı non-blocking TUN fd'sinde EAGAIN döngüsüne takılabildiği için
        // platform varsayılanına dönüyoruz.
        val b = vpn.Builder().setSession("CloudX Flare").setMtu(options.mtu)
            .setBlocking(true)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) b.setMetered(false)
        currentNetwork?.let { network ->
            runCatching { b.setUnderlyingNetworks(arrayOf(network)) }.onFailure {
                Log.w("FlareVPN", "TUN underlying network could not be set", it)
            }
        }
        // Her getter cagrisi yeni bir Go iterator'u donduruyor. Iterator'u
        // bir kez saklamazsan hasNext() sonsuza kadar true kalir ve Builder
        // bellek tuketene kadar adres/rota ekler.
        val inet4Addresses = options.inet4Address
        val addressCount4 = drainTunItems(TUN_MAX_ADDRESSES, "IPv4 adresleri",
            inet4Addresses::hasNext, inet4Addresses::next) { p ->
            b.addAddress(p.address(), p.prefix())
        }
        val inet6Addresses = options.inet6Address
        val addressCount6 = drainTunItems(TUN_MAX_ADDRESSES, "IPv6 adresleri",
            inet6Addresses::hasNext, inet6Addresses::next) { p ->
            b.addAddress(p.address(), p.prefix())
        }
        // Android 13+ icin routeAddress kullanmak yanlis: libbox otomatik
        // rotalari routeRange alanina yazar, routeAddress genellikle bostur.
        // Bos rota listesi TUN kuruldugu halde trafigin disari sizmasina yol
        // aciyordu. routeRange her API seviyesinde etkin rota listesidir.
        val inet4Routes = options.inet4RouteRange
        val routeCount4 = drainTunItems(TUN_MAX_ROUTES, "IPv4 rotalari",
            inet4Routes::hasNext, inet4Routes::next) { p ->
            b.addRoute(p.address(), p.prefix())
        }
        val inet6Routes = options.inet6RouteRange
        val routeCount6 = drainTunItems(TUN_MAX_ROUTES, "IPv6 rotalari",
            inet6Routes::hasNext, inet6Routes::next) { p ->
            b.addRoute(p.address(), p.prefix())
        }
        val dnsServers = options.dnsServerAddress
        val dnsCount = drainTunItems(TUN_MAX_DNS_SERVERS, "DNS sunuculari",
            dnsServers::hasNext, dnsServers::next) { b.addDnsServer(it) }
        Log.i("FlareVPN", "TUN routes: v4=$routeCount4 v6=$routeCount6 " +
            "addresses: v4=$addressCount4 v6=$addressCount6 dns=$dnsCount " +
            "mtu=${options.mtu} autoRoute=${options.autoRoute} " +
            "underlying=${currentNetwork?.networkHandle ?: -1}")
        // Kendi indirme/API isteklerimiz fiziksel ağdan gitsin; diğer uygulamalar TUN'a girsin.
        b.addDisallowedApplication(context.packageName)
        val previous = vpn.tunDescriptor
        val pfd = b.establish() ?: error("TUN açılamadı")
        vpn.tunDescriptor = pfd
        runCatching { previous?.close() }
        return pfd.fd
    }

    override fun findConnectionOwner(
        ipProtocol: Int, sourceAddress: String, sourcePort: Int,
        destinationAddress: String, destinationPort: Int,
    ): ConnectionOwner {
        val owner = ConnectionOwner()
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            val uid = cm.getConnectionOwnerUid(
                ipProtocol, InetSocketAddress(sourceAddress, sourcePort),
                InetSocketAddress(destinationAddress, destinationPort),
            )
            if (uid != android.os.Process.INVALID_UID) owner.userId = uid
            else error("android: connection owner not found")
        } else {
            Libbox.findConnectionOwner(ipProtocol, sourceAddress, sourcePort,
                destinationAddress, destinationPort)
        }
        owner.userName = context.packageManager.getPackagesForUid(owner.userId)?.firstOrNull() ?: ""
        owner.setAndroidPackageNames(strings(context.packageManager
            .getPackagesForUid(owner.userId)?.toList().orEmpty()))
        return owner
    }

    override fun startDefaultInterfaceMonitor(listener: InterfaceUpdateListener) {
        this.listener = listener
        pushNetwork()
    }
    override fun closeDefaultInterfaceMonitor(listener: InterfaceUpdateListener) { this.listener = null }

    override fun getInterfaces(): NetworkInterfaceIterator {
        val result = mutableListOf<io.nekohasekai.libbox.NetworkInterface>()
        val networks = cm.allNetworks
        val byName = runCatching {
            NetworkInterface.getNetworkInterfaces().toList().associateBy { it.name }
        }.getOrDefault(emptyMap())
        for (network in networks) {
            val lp = cm.getLinkProperties(network) ?: continue
            val nc = cm.getNetworkCapabilities(network) ?: continue
            // Kendi VPN ağımız fiziksel uplink değildir. Onu listeye eklemek
            // sing-box'un çıkış arayüzü seçimini bozabilir.
            if (nc.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) continue
            val ni = byName[lp.interfaceName] ?: continue
            val hasInternet = nc.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
            val loopback = ni.isLoopback
            val pointToPoint = ni.isPointToPoint
            val multicast = runCatching { ni.supportsMulticast() }.getOrDefault(false)
            val linkFlags = networkInterfaceFlags(hasInternet, loopback, pointToPoint, multicast)
            Log.d("FlareVPN", "network interface: name=${lp.interfaceName} " +
                "index=${ni.index} flags=$linkFlags internet=$hasInternet")
            result += io.nekohasekai.libbox.NetworkInterface().apply {
                name = lp.interfaceName; index = ni.index
                mtu = ni.mtu; metered = !nc.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_METERED)
                this.flags = linkFlags
                type = when {
                    nc.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) -> Libbox.InterfaceTypeWIFI
                    nc.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) -> Libbox.InterfaceTypeCellular
                    nc.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) -> Libbox.InterfaceTypeEthernet
                    else -> Libbox.InterfaceTypeOther
                }
                addresses = strings(ni.interfaceAddresses.map {
                    val address = if (it.address is Inet6Address)
                        Inet6Address.getByAddress(it.address.address).hostAddress else it.address.hostAddress
                    "$address/${it.networkPrefixLength}"
                })
                dnsServer = strings(lp.dnsServers.mapNotNull { it.hostAddress })
                gateway = strings(lp.routes.filter { it.destination.prefixLength == 0 }
                    .mapNotNull { it.gateway?.hostAddress })
            }
        }
        return object : NetworkInterfaceIterator {
            private val it = result.iterator()
            override fun hasNext(): Boolean = it.hasNext()
            override fun next(): io.nekohasekai.libbox.NetworkInterface = it.next()
        }
    }

    override fun underNetworkExtension(): Boolean = false
    override fun includeAllNetworks(): Boolean = false
    override fun clearDNSCache() {}
    override fun readWIFIState(): WIFIState = WIFIState("", "")
    override fun localDNSTransport(): io.nekohasekai.libbox.LocalDNSTransport? = null
    override fun startNeighborMonitor(listener: io.nekohasekai.libbox.NeighborUpdateListener?) {}
    override fun closeNeighborMonitor(listener: io.nekohasekai.libbox.NeighborUpdateListener?) {}
    override fun registerMyInterface(name: String?) {}
    override fun usePlatformShell(): Boolean = false
    override fun checkPlatformShell() { error("Root gerekmez") }
    override fun openShellSession(
        user: io.nekohasekai.libbox.PlatformUser?, command: String?,
        environ: StringIterator?, term: String?, rows: Int, cols: Int,
    ): io.nekohasekai.libbox.ShellSession = error("Root gerekmez")
    override fun lookupUser(username: String?): io.nekohasekai.libbox.PlatformUser =
        error("Root gerekmez")
    override fun lookupSFTPServer(): String = error("Root gerekmez")
    override fun readSystemSSHHostKey(): String = error("Root gerekmez")
    override fun tailscaleHostname(): String = Build.MANUFACTURER + " " + Build.MODEL
    override fun usePlatformBridge(): Boolean = false
    override fun createBridge(options: io.nekohasekai.libbox.BridgeOptions?):
        io.nekohasekai.libbox.BridgeSession = error("Root gerekmez")

    override fun sendNotification(notification: io.nekohasekai.libbox.Notification) {}
    override fun cancelNotification(identifier: String?, typeID: Int) {}

    fun onNetworkChanged() { pushNetwork() }

    private fun pushNetwork() {
        val l = listener ?: return
        val n = currentNetwork
        val lp = n?.let { cm.getLinkProperties(it) }
        val name = lp?.interfaceName ?: ""
        val index = name.takeIf { it.isNotBlank() }?.let {
            runCatching { NetworkInterface.getByName(it).index }.getOrDefault(-1)
        } ?: -1
        Log.d("FlareVPN", "default interface: name=$name index=$index " +
            "network=${n?.networkHandle ?: -1}")
        l.updateDefaultInterface(name, index, false, false)
    }

    private fun strings(values: List<String>): StringIterator = object : StringIterator {
        private val it = values.iterator()
        override fun len(): Int = values.size
        override fun hasNext(): Boolean = it.hasNext()
        override fun next(): String = it.next()
    }
}

/**
 * libbox NetworkManager yalnızca net.FlagUp ayarlı arayüzleri kullanılabilir
 * sayar. Android tarafında bu bayrakları doldurmazsak fiziksel ağ liste boş
 * kalır ve WARP UDP çıkışı arayüz seçemez.
 */
internal fun networkInterfaceFlags(
    hasInternet: Boolean,
    isLoopback: Boolean,
    isPointToPoint: Boolean,
    supportsMulticast: Boolean,
): Int {
    // Linux/Android IFF_* değerleri kararlı ABI'dır. Sayısal kullanmak bu
    // saf fonksiyonun JVM birim testlerinde de gerçek bayrakları doğrulamasını
    // sağlar (mockable android.jar bazı OsConstants alanlarını sıfırlar).
    var flags = 0
    if (hasInternet) flags = flags or 0x1 or 0x40 // IFF_UP | IFF_RUNNING
    if (isLoopback) flags = flags or 0x8 // IFF_LOOPBACK
    if (isPointToPoint) flags = flags or 0x10 // IFF_POINTOPOINT
    if (supportsMulticast) flags = flags or 0x20 // IFF_MULTICAST
    return flags
}
