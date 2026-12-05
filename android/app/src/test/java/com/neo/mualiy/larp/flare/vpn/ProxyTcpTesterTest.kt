package com.neo.mualiy.larp.flare.vpn

import com.neo.mualiy.larp.flare.data.ProxyEntry
import com.neo.mualiy.larp.flare.data.ProxyHealth
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.net.InetAddress
import java.net.ServerSocket

class ProxyTcpTesterTest {
    @Test
    fun marksUnsupportedEntriesWithoutNetworkOrWarpProfile() = runBlocking {
        val tcpOnly = ProxyEntry(scheme = "http", name = "http", host = "192.0.2.1", port = 8080)
        val unknown = ProxyEntry(scheme = "unknown", name = "unknown", host = "192.0.2.2", port = 443)
        var batches = 0

        val healthy = ProxyTcpTester.test(listOf(tcpOnly, unknown), System.nanoTime() + 1_000) { _, _, _ ->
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
                host = "127.0.0.1", port = server.localPort,
                uuid = "11111111-1111-1111-1111-111111111111")

            val healthy = ProxyTcpTester.test(listOf(entry), System.nanoTime() + 5_000_000_000L) { _, _, _ -> }

            assertEquals(1, healthy)
            assertEquals(ProxyHealth.HEALTHY, entry.health)
        }
    }

    @Test
    fun quicEntryUsesUdpProbeNotTcp() = runBlocking {
        // Hysteria2 sunucusu yalnızca UDP dinler; TCP portu kapalı olsaydı
        // eski test bu sağlıklı düğümü eliyordu.
        val udp = java.net.DatagramSocket(0)
        try {
            val entry = ProxyEntry(scheme = "hysteria2", name = "hy2",
                host = "127.0.0.1", port = udp.localPort, password = "pw")

            val healthy = ProxyTcpTester.test(listOf(entry),
                System.nanoTime() + 5_000_000_000L) { _, _, _ -> }

            assertEquals(1, healthy)
            assertEquals(ProxyHealth.HEALTHY, entry.health)
        } finally {
            udp.close()
        }
    }

    @Test
    fun expiredDeadlineCompletesWithoutNetwork() = runBlocking {
        val entries = (1..100).map { index ->
            ProxyEntry(scheme = "vless", name = "expired-$index",
                host = "192.0.2.$index", port = 443,
                uuid = "11111111-1111-1111-1111-111111111111")
        }
        val progress = mutableListOf<Int>()

        val healthy = ProxyTcpTester.test(entries, System.nanoTime() - 1) { completed, total, _ ->
            assertEquals(entries.size, total)
            progress += completed
        }

        assertEquals(0, healthy)
        assertTrue(entries.all { it.health == ProxyHealth.UNKNOWN })
        assertEquals(entries.size, progress.last())
    }
}
