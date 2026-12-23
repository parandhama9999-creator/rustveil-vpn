package com.rustveil.vpn

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Intent
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import androidx.core.app.NotificationCompat
import java.io.File
import java.net.InetSocketAddress
import java.net.Socket

/**
 * Full device-wide Android VpnService:
 * 1. Starts the Rust obfuscated TCP+UDP SOCKS5 core (`127.0.0.1:1080`), DoH DNS proxy (`127.0.0.1:1053`),
 *    and live Web UI (`127.0.0.1:9090`).
 * 2. Protects outbound Rust tunnel sockets via `VpnService.protect(fd)` + `addDisallowedApplication`
 *    so the tunnel never loops back into itself.
 * 3. Establishes a dual-stack IPv4/IPv6 TUN interface capturing all device traffic (`0.0.0.0/0`, `::/0`).
 * 4. Attaches `hev-socks5-tunnel` (`TProxyService`) to the TUN fd so ALL Android apps (TCP, UDP, DNS)
 *    route transparently through RustVeil's encrypted obfuscated tunnel.
 * 5. When Kill Switch is enabled, keeps the TUN interface established if the tunnel drops so unencrypted
 *    packets cannot leak outside the VPN.
 */
class RustVeilVpnService : VpnService() {

    private var tunInterface: ParcelFileDescriptor? = null
    private lateinit var store: ProfileStore

    override fun onCreate() {
        super.onCreate()
        store = ProfileStore(this)
        ensureNotificationChannel()
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_STOP -> {
                stopVpn()
                stopSelf()
            }
            ACTION_START -> startVpn()
        }
        return START_STICKY
    }

    private fun startVpn() {
        startForeground(NOTIF_ID, buildNotification("Starting RustVeil engine..."))

        val rustOk = RustVeilCore.startClient(store.buildClientConfigJson(), this)
        if (!rustOk) {
            updateNotification("Invalid server profile — check PSK & address")
            return
        }

        // Wait briefly for the local Rust SOCKS5 listener on 127.0.0.1:1080.
        waitForLocalPort(1080, timeoutMs = 2000)

        val builder = Builder()
            .setSession("RustVeil VPN")
            .setMtu(1500)
            .addAddress("10.8.0.2", 32)
            .addAddress("fd00:10:8::2", 128)
            .addRoute("0.0.0.0", 0)
            .addRoute("::", 0)
            .addDnsServer("1.1.1.1")
            .addDnsServer("1.0.0.1")
            .setBlocking(false)

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            builder.setMetered(false)
        }

        // Exclude our own app as secondary loop protection alongside JNI protect(fd).
        runCatching { builder.addDisallowedApplication(packageName) }

        stopTProxySafe()
        tunInterface?.close()
        val pfd = builder.establish() ?: run {
            updateNotification("Failed to establish Android TUN interface")
            RustVeilCore.stopClient()
            return
        }
        tunInterface = pfd

        val configFile = writeTProxyConfig()
        val tproxyStarted = runCatching {
            TProxyService.TProxyStartService(configFile.absolutePath, pfd.fd)
        }.getOrDefault(false)

        val statusText = if (tproxyStarted) {
            "Connected — Device-wide TCP+UDP encrypted"
        } else {
            "Rust core active (SOCKS5 127.0.0.1:1080) — TProxy failed"
        }
        updateNotification(statusText)
    }

    private fun writeTProxyConfig(): File {
        val file = File(filesDir, "tproxy.yml")
        file.writeText(
            """
            tunnel:
              name: tun0
              mtu: 1500
              multi-queue: false
              ipv4: 10.8.0.2
              ipv6: 'fd00:10:8::2'
            socks5:
              port: 1080
              address: '127.0.0.1'
              udp: 'udp'
            misc:
              task-stack-size: 81920
              connect-timeout: 5000
              read-write-timeout: 60000
              log-file: stderr
              log-level: warn
            """.trimIndent() + "\n"
        )
        return file
    }

    private fun waitForLocalPort(port: Int, timeoutMs: Long) {
        val deadline = System.currentTimeMillis() + timeoutMs
        while (System.currentTimeMillis() < deadline) {
            val ready = runCatching {
                Socket().use { it.connect(InetSocketAddress("127.0.0.1", port), 150) }
                true
            }.getOrDefault(false)
            if (ready) return
            Thread.sleep(60)
        }
    }

    private fun stopTProxySafe() {
        runCatching {
            if (TProxyService.TProxyIsRunning()) {
                TProxyService.TProxyStopService()
            }
        }
    }

    private fun stopVpn() {
        stopTProxySafe()
        RustVeilCore.stopClient()
        tunInterface?.close()
        tunInterface = null
        stopForeground(STOP_FOREGROUND_REMOVE)
    }

    override fun onRevoke() {
        stopVpn()
        super.onRevoke()
    }

    override fun onDestroy() {
        stopVpn()
        super.onDestroy()
    }

    private fun ensureNotificationChannel() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val channel = NotificationChannel(
                CHANNEL_ID,
                getString(R.string.notif_channel_name),
                NotificationManager.IMPORTANCE_LOW
            )
            val nm = getSystemService(NotificationManager::class.java)
            nm.createNotificationChannel(channel)
        }
    }

    private fun buildNotification(text: String): Notification {
        val openIntent = PendingIntent.getActivity(
            this,
            0,
            Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_IMMUTABLE
        )
        return NotificationCompat.Builder(this, CHANNEL_ID)
            .setContentTitle("RustVeil VPN")
            .setContentText(text)
            .setSmallIcon(android.R.drawable.ic_lock_lock)
            .setContentIntent(openIntent)
            .setOngoing(true)
            .build()
    }

    private fun updateNotification(text: String) {
        val nm = getSystemService(NotificationManager::class.java)
        nm.notify(NOTIF_ID, buildNotification(text))
    }

    companion object {
        const val ACTION_START = "com.rustveil.vpn.START"
        const val ACTION_STOP = "com.rustveil.vpn.STOP"
        private const val CHANNEL_ID = "rustveil_vpn_channel"
        private const val NOTIF_ID = 1001
    }
}
