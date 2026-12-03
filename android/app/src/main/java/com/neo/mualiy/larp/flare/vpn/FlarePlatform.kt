package com.neo.mualiy.larp.flare.vpn

import android.content.Context
import android.net.ConnectivityManager
import android.net.IpPrefix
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
import io.nekohasekai.libbox.RoutePrefix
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
    private var listener: InterfaceUpdateListener? = null

    override fun usePlatformAutoDetectInterfaceControl(): Boolean = true
    override fun autoDetectInterfaceControl(fd: Int) { service.protect(fd) }

    override fun openTun(options: TunOptions): Int {
        val vpn = service
        if (VpnService.prepare(context) != null) error("VPN izni verilmedi")
        val b = vpn.Builder().setSession("CloudX Flare").setMtu(options.mtu)
            .setBlocking(true)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) b.setMetered(false)
        // Her getter cagrisi yeni bir Go iterator'u donduruyor. Iterator'u
        // bir kez saklamazsan hasNext() sonsuza kadar true kalir ve Builder
        // bellek tuketene kadar adres/rota ekler.
        val inet4Addresses = options.inet4Address
        drainTunItems(TUN_MAX_ADDRESSES, "IPv4 adresleri", inet4Addresses::hasNext,
            inet4Addresses::next) { p -> b.addAddress(p.address(), p.prefix()) }
        val inet6Addresses = options.inet6Address
        drainTunItems(TUN_MAX_ADDRESSES, "IPv6 adresleri", inet6Addresses::hasNext,
            inet6Addresses::next) { p -> b.addAddress(p.address(), p.prefix()) }
        if (options.autoRoute) {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                val inet4Routes = options.inet4RouteAddress
                drainTunItems(TUN_MAX_ROUTES, "IPv4 rotalari", inet4Routes::hasNext,
                    inet4Routes::next) { p -> b.addRoute(p.toIpPrefix()) }
                val inet6Routes = options.inet6RouteAddress
                drainTunItems(TUN_MAX_ROUTES, "IPv6 rotalari", inet6Routes::hasNext,
                    inet6Routes::next) { p -> b.addRoute(p.toIpPrefix()) }
                val inet4Excludes = options.inet4RouteExcludeAddress
                drainTunItems(TUN_MAX_ROUTES, "IPv4 rota haricleri", inet4Excludes::hasNext,
                    inet4Excludes::next) { p -> b.excludeRoute(p.toIpPrefix()) }
                val inet6Excludes = options.inet6RouteExcludeAddress
                drainTunItems(TUN_MAX_ROUTES, "IPv6 rota haricleri", inet6Excludes::hasNext,
                    inet6Excludes::next) { p -> b.excludeRoute(p.toIpPrefix()) }
            } else {
                val inet4Routes = options.inet4RouteRange
                drainTunItems(TUN_MAX_ROUTES, "IPv4 rotalari", inet4Routes::hasNext,
                    inet4Routes::next) { p -> b.addRoute(p.address(), p.prefix()) }
                val inet6Routes = options.inet6RouteRange
                drainTunItems(TUN_MAX_ROUTES, "IPv6 rotalari", inet6Routes::hasNext,
                    inet6Routes::next) { p -> b.addRoute(p.address(), p.prefix()) }
            }
            val dnsServers = options.dnsServerAddress
            drainTunItems(TUN_MAX_DNS_SERVERS, "DNS sunuculari", dnsServers::hasNext,
                dnsServers::next) { b.addDnsServer(it) }
        }
        // Kendi indirme/API isteklerimiz fiziksel ağdan gitsin; diğer uygulamalar TUN'a girsin.
        b.addDisallowedApplication(context.packageName)
        val pfd = b.establish() ?: error("TUN açılamadı")
        vpn.tunDescriptor = pfd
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
        val byName = NetworkInterface.getNetworkInterfaces().toList().associateBy { it.name }
        for (network in networks) {
            val lp = cm.getLinkProperties(network) ?: continue
            val nc = cm.getNetworkCapabilities(network) ?: continue
            val ni = byName[lp.interfaceName] ?: continue
            result += io.nekohasekai.libbox.NetworkInterface().apply {
                name = lp.interfaceName; index = ni.index
                mtu = ni.mtu; metered = !nc.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_METERED)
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
        l.updateDefaultInterface(name, index, false, false)
    }

    private fun strings(values: List<String>): StringIterator = object : StringIterator {
        private val it = values.iterator()
        override fun len(): Int = values.size
        override fun hasNext(): Boolean = it.hasNext()
        override fun next(): String = it.next()
    }
}

private fun RoutePrefix.toIpPrefix(): IpPrefix =
    IpPrefix(InetAddress.getByName(address()), prefix())
