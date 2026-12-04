package com.neo.mualiy.larp.flare.vpn

import android.content.Context
import android.os.Build
import android.util.Log
import com.neo.mualiy.larp.flare.BuildConfig
import java.io.File
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

/**
 * Küçük, paylaşılabilir ve gizlilik filtreli bir VPN tanılama kaydı.
 * Ham WARP/proxy anahtarları veya abonelik adresleri bu dosyaya yazılmaz.
 */
object DiagnosticLog {
    private const val MAX_BYTES = 768 * 1024
    private const val MAX_NATIVE_LINES = 1_200
    private const val MAX_LINE_CHARS = 2_000

    private lateinit var file: File
    private var nativeLines = 0
    private var droppedNativeLines = 0

    @Synchronized
    fun init(context: Context) {
        if (::file.isInitialized) return
        val directory = File(context.filesDir, "diagnostics").apply { mkdirs() }
        file = File(directory, "flare-vpn.log")
        rotateIfNeeded()
        restrict(file)
    }

    @Synchronized
    fun startSession(profileName: String, proxyLabel: String) {
        if (!::file.isInitialized) return
        rotateIfNeeded()
        nativeLines = 0
        droppedNativeLines = 0
        append(
            "session",
            "version=${BuildConfig.VERSION_NAME} (${BuildConfig.VERSION_CODE}) " +
                "device=${Build.MANUFACTURER} ${Build.MODEL} sdk=${Build.VERSION.SDK_INT} " +
                "profile=${profileName.ifBlank { "none" }} exit=${proxyLabel.ifBlank { "direct-warp" }}",
        )
    }

    @Synchronized
    fun log(event: String, detail: String = "") {
        append(event, detail)
    }

    @Synchronized
    fun native(message: String?) {
        val text = message?.trim().orEmpty()
        if (text.isEmpty()) return
        if (nativeLines >= MAX_NATIVE_LINES) {
            droppedNativeLines++
            return
        }
        nativeLines++
        append("native", text)
    }

    @Synchronized
    fun snapshot(): String {
        if (!::file.isInitialized || !file.exists()) return "Tanılama kaydı henüz oluşturulmadı."
        return runCatching { file.readText() }.getOrElse { "Tanılama kaydı okunamadı." }
    }

    @Synchronized
    fun export(context: Context): File {
        init(context)
        val stamp = SimpleDateFormat("yyyyMMdd-HHmmss", Locale.US).format(Date())
        val exported = File(context.cacheDir, "CloudX-Flare-diagnostics-$stamp.txt")
        exported.writeText(snapshot())
        restrict(exported)
        return exported
    }

    private fun append(event: String, detail: String) {
        if (!::file.isInitialized) return
        runCatching {
            rotateIfNeeded()
            val stamp = SimpleDateFormat("yyyy-MM-dd HH:mm:ss.SSS", Locale.US).format(Date())
            val safeEvent = sanitize(event, 80)
            val safeDetail = sanitize(detail, MAX_LINE_CHARS)
            file.appendText("$stamp [$safeEvent] $safeDetail\n")
            restrict(file)
        }.onFailure {
            Log.w("FlareDiag", "diagnostic log write failed", it)
        }
    }

    private fun rotateIfNeeded() {
        if (!file.exists() || file.length() < MAX_BYTES) return
        val old = File(file.parentFile, "flare-vpn.previous.log")
        runCatching { old.delete() }
        if (runCatching { file.renameTo(old) }.getOrDefault(false)) {
            file.writeText("")
        } else {
            file.writeText("")
        }
        restrict(file)
        runCatching { restrict(old) }
        if (droppedNativeLines > 0) {
            file.appendText("previous session native lines dropped=$droppedNativeLines\n")
            droppedNativeLines = 0
        }
    }

    private fun restrict(target: File) {
        runCatching { target.setReadable(false, false); target.setWritable(false, false) }
        runCatching { target.setReadable(true, true); target.setWritable(true, true) }
    }

    internal fun sanitize(value: String, limit: Int = MAX_LINE_CHARS): String {
        var text = value.replace('\r', ' ').replace('\n', ' ')
        text = Regex("(?i)[\"']?(private[_-]?key|password|passwd|secret|token|uuid|username)[\"']?\\s*[=:]\\s*[\"']?[^\\s,;}]+")
            .replace(text, "${'$'}1=[redacted]")
        text = Regex("(?i)(authorization\\s*[:=]\\s*)(?:bearer\\s+)?[^\\s,;}]+")
            .replace(text, "${'$'}1[redacted]")
        text = Regex("(?i)(https?://)[^/\\s@]+@").replace(text, "${'$'}1[redacted]@")
        text = Regex("(?i)([?&](?:token|key|password|secret|auth)=)[^&\\s]+")
            .replace(text, "${'$'}1[redacted]")
        text = text.replace(Regex("\\s+"), " ").trim()
        return if (text.length <= limit) text else text.take(limit - 3) + "..."
    }
}
