package com.neo.mualiy.larp.flare.vpn

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

class NativeErrorClassifierTest {
    @Test
    fun detectsHttp530FromNativeTransportLog() {
        assertEquals("EXIT_PROXY_HTTP_530", NativeErrorClassifier.classify(
            "endpoint/wireguard[warp-out]: connect to server: unexpected HTTP response status: 530"))
    }

    @Test
    fun ignoresOtherNativeMessages() {
        assertNull(NativeErrorClassifier.classify("peer: handshake did not complete after 5 seconds"))
        assertNull(NativeErrorClassifier.classify(null))
    }
}
