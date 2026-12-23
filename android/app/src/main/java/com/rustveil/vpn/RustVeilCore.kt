package com.rustveil.vpn

import android.net.VpnService

/**
 * JNI bridge to the Rust engine compiled into `librustveil_client.so`.
 */
object RustVeilCore {
    init {
        System.loadLibrary("rustveil_client")
    }

    external fun startClient(configJson: String, vpnService: VpnService): Boolean
    external fun stopClient()
    external fun getStatsJson(): String
    external fun switchProfile(profileId: String): Boolean
    external fun setKillSwitch(enabled: Boolean)
    external fun setDohEnabled(enabled: Boolean)
}
