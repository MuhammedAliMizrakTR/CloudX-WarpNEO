package com.neo.mualiy.larp.flare.vpn

import com.neo.mualiy.larp.flare.data.ProxyEntry
import com.neo.mualiy.larp.flare.data.ProxyHealth
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Test
import java.net.InetAddress
import java.net.ServerSocket

class ProxyTcpTesterTest {
    @Test
    fun marksUnsupportedEntriesWithoutNetworkOrWarpProfile() = runBlocking {
        val tcpOnly = ProxyEntry(scheme = "http", name = "http", host = "192.0.2.1", port = 8080)
        val unknown = ProxyEntry(scheme = "unknown", name = "unknown", host = "192.0.2.2", port = 443)
        var batches = 0

        val healthy = ProxyTcpTester.test(listOf(tcpOnly, unknown), System.nanoTime() + 1_000) {
            batches++
        }

        assertEquals(0, healthy)
        assertEquals(ProxyHealth.UNSUPPORTED, tcpOnly.health)
        assertEquals(ProxyHealth.UNSUPPORTED, unknown.health)
        assertEquals(2, batches)
    }

    @Test
    fun rawTcpTestNeedsNoWarpProfile() = runBlocking {
        ServerSocket(0, 1, InetAddress.getByName("127.0.0.1")).use { server ->
            val entry = ProxyEntry(scheme = "vless", name = "local",
                host = "127.0.0.1", port = server.localPort)

            val healthy = ProxyTcpTester.test(listOf(entry), System.nanoTime() + 5_000_000_000L) { }

            assertEquals(1, healthy)
            assertEquals(ProxyHealth.HEALTHY, entry.health)
        }
    }
}
