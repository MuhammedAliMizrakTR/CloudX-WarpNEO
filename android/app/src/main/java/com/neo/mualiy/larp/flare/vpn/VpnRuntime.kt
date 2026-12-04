package com.neo.mualiy.larp.flare.vpn

import com.neo.mualiy.larp.flare.data.VpnDiagnostics
import com.neo.mualiy.larp.flare.data.VpnState
import com.neo.mualiy.larp.flare.data.VpnStatus
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update

/** Servis/UI arasındaki tek yönlü durum köprüsü. */
object VpnRuntime {
    private val _status = MutableStateFlow(VpnStatus())
    val status = _status.asStateFlow()

    fun report(
        state: VpnState,
        message: String = "",
        diagnostics: VpnDiagnostics = _status.value.diagnostics,
    ) {
        _status.update {
            it.copy(
                state = state,
                message = message,
                elapsedSeconds = if (state == VpnState.CONNECTED) it.elapsedSeconds else 0,
                diagnostics = diagnostics,
            )
        }
    }

    fun updateElapsed(elapsedSeconds: Long) {
        _status.update { it.copy(elapsedSeconds = elapsedSeconds) }
    }
}
