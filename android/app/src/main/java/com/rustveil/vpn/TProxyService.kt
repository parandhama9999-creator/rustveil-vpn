package com.rustveil.vpn

/**
 * JNI wrapper for `hev-socks5-tunnel`, compiled with:
 *   APP_CFLAGS="-O3 -DPKGNAME=com/rustveil/vpn -DCLSNAME=TProxyService"
 *
 * Bridges raw Android Layer-3 IP packets from `VpnService` TUN fd into
 * the local Rust SOCKS5 proxy (`127.0.0.1:1080`, both TCP and UDP).
 */
object TProxyService {
    init {
        System.loadLibrary("hev-socks5-tunnel")
    }

    external fun TProxyStartService(configPath: String, fd: Int): Boolean
    external fun TProxyStopService(): Boolean
    external fun TProxyIsRunning(): Boolean
    external fun TProxyGetStats(): LongArray
}
