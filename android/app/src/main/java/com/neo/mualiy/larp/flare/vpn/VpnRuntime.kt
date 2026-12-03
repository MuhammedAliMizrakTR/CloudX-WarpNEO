package com.neo.mualiy.larp.flare.vpn

import com.neo.mualiy.larp.flare.data.VpnState
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update

/** Servis/UI arasındaki tek yönlü durum köprüsü. */
object VpnRuntime {
    private val _status = MutableStateFlow(com.neo.mualiy.larp.flare.data.VpnStatus())
    val status = _status.asStateFlow()

    fun report(state: VpnState, message: String = "") {
        _status.update {
            com.neo.mualiy.larp.flare.data.VpnStatus(
                state = state, message = message,
                elapsedSeconds = if (state == VpnState.CONNECTED) it.elapsedSeconds else 0,
            )
        }
    }

    fun updateElapsed(elapsedSeconds: Long) {
        _status.update { it.copy(elapsedSeconds = elapsedSeconds) }
    }
}
