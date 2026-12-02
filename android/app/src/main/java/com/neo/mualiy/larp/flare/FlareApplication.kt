package com.neo.mualiy.larp.flare

import android.app.Application
import com.neo.mualiy.larp.flare.data.ProfileStore
import com.neo.mualiy.larp.flare.data.SubscriptionStore

class FlareApplication : Application() {
    override fun onCreate() {
        super.onCreate()
        ProfileStore.init(this)
        SubscriptionStore.init(this)
    }
}
