package com.neo.mualiy.larp.flare.vpn

/** libbox native loglarındaki bilinen taşıma hatalarını kullanıcı koduna çevirir. */
internal object NativeErrorClassifier {
    private val http530 = Regex("unexpected\\s+HTTP\\s+response\\s+status\\s*:\\s*530", RegexOption.IGNORE_CASE)
    private val auth404 = Regex("authentication\\s+failed,\\s*status\\s+code:\\s*404", RegexOption.IGNORE_CASE)

    fun classify(message: String?): String? {
        val text = message?.trim().orEmpty()
        return when {
            http530.containsMatchIn(text) -> "EXIT_PROXY_HTTP_530"
            auth404.containsMatchIn(text) -> "EXIT_PROXY_AUTH_FAILED"
            else -> null
        }
    }
}
