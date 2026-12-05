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
    fun detectsHysteriaAuthentication404FromNativeTransportLog() {
        assertEquals("EXIT_PROXY_AUTH_FAILED", NativeErrorClassifier.classify(
            "endpoint/wireguard[warp-out]: connect to server: authentication failed, status code: 404"))
    }

    @Test
    fun classifiesProxyUdpRejectionAndTlsServerNameMismatch() {
        assertEquals("EXIT_PROXY_UDP_REJECTED", NativeErrorClassifier.classify(
            "endpoint/wireguard[warp-out]: connect to server: unexpected HTTP response status: 403"))
        assertEquals("EXIT_PROXY_TLS_NAME_MISMATCH", NativeErrorClassifier.classify(
            "endpoint/wireguard[warp-out]: connect to server: x509: certificate is valid for *.node.example, not wrong.example"))
        assertEquals("EXIT_PROXY_UDP_TIMEOUT", NativeErrorClassifier.classify(
            "peer: handshake did not complete after 5 seconds, retrying (try 2)"))
    }

    @Test
    fun ignoresOtherNativeMessages() {
        assertNull(NativeErrorClassifier.classify("peer: handshake did not complete after 5 seconds"))
        assertNull(NativeErrorClassifier.classify(null))
    }
}
