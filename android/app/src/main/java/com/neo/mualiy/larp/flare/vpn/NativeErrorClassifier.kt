package com.neo.mualiy.larp.flare.vpn

/** libbox native loglarındaki bilinen taşıma hatalarını kullanıcı koduna çevirir. */
internal object NativeErrorClassifier {
    private val http530 = Regex("unexpected\\s+HTTP\\s+response\\s+status\\s*:\\s*530", RegexOption.IGNORE_CASE)
    private val http403 = Regex("unexpected\\s+HTTP\\s+response\\s+status\\s*:\\s*403", RegexOption.IGNORE_CASE)
    private val auth404 = Regex("authentication\\s+failed,\\s*status\\s+code:\\s*404", RegexOption.IGNORE_CASE)
    private val tlsNameMismatch = Regex(
        "x509: certificate is valid for .+, not .+", RegexOption.IGNORE_CASE,
    )
    private val wireGuardHandshakeTimeout = Regex(
        "handshake did not complete after [0-9]+(?:\\.[0-9]+)? seconds", RegexOption.IGNORE_CASE,
    )

    fun classify(message: String?): String? {
        val text = message?.trim().orEmpty()
        return when {
            http530.containsMatchIn(text) -> "EXIT_PROXY_HTTP_530"
            http403.containsMatchIn(text) -> "EXIT_PROXY_UDP_REJECTED"
            auth404.containsMatchIn(text) -> "EXIT_PROXY_AUTH_FAILED"
            tlsNameMismatch.containsMatchIn(text) -> "EXIT_PROXY_TLS_NAME_MISMATCH"
            wireGuardHandshakeTimeout.containsMatchIn(text) -> "EXIT_PROXY_UDP_TIMEOUT"
            else -> null
        }
    }
}
