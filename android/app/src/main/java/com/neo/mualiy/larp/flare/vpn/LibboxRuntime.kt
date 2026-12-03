package com.neo.mualiy.larp.flare.vpn

import android.content.Context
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
            logMaxLines = 500
            crashReportSource = "Flare"
            appVersion = "0.1.10"
            appMarketingVersion = "0.1.10"
        })
        ready = true
    }
}
