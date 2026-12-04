package com.neo.mualiy.larp.flare.vpn

import android.content.Context
import com.neo.mualiy.larp.flare.BuildConfig
import io.nekohasekai.libbox.Libbox
import io.nekohasekai.libbox.SetupOptions

/** VPN ve bağlantı testlerinin aynı libbox kurulumunu güvenle paylaşması için tek kapı. */
object LibboxRuntime {
    @Volatile private var ready = false

    @Synchronized
    fun ensure(context: Context) {
        if (ready) return
        val app = context.applicationContext
        Libbox.setup(SetupOptions().apply {
            basePath = app.filesDir.path
            workingPath = app.filesDir.path
            tempPath = app.cacheDir.path
            fixAndroidStack = false
            logMaxLines = 2_000
            // Gerçek cihazda WARP el sıkışmasını ve TUN paket akışını görebilmek
            // için libbox debug mesajlari logcat'e de yazilir.
            debug = true
            crashReportSource = "Flare"
            appVersion = BuildConfig.VERSION_CODE.toString()
            appMarketingVersion = BuildConfig.VERSION_NAME
        })
        ready = true
    }
}
