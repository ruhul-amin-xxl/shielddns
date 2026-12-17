package com.ruhulamin.shielddns

import android.content.Intent
import android.net.VpnService
import android.os.ParcelFileDescriptor

/**
 * DNS-only VPN: points the whole phone at an ad-blocking DNS resolver
 * (AdGuard DNS by default, or your own ShieldDNS server on your LAN).
 * No traffic is routed through a tunnel — only DNS answers change,
 * so speed and battery impact are near zero.
 */
class ShieldVpnService : VpnService() {
    private var iface: ParcelFileDescriptor? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == ACTION_STOP) { stop(); return START_NOT_STICKY }
        val dns = intent?.getStringExtra(EXTRA_DNS) ?: DEFAULT_DNS
        stop()
        iface = Builder()
            .setSession("ShieldDNS")
            .addAddress("10.111.222.1", 32)
            .addDnsServer(dns)
            .addDnsServer(SECONDARY_DNS)
            // Route only a dummy address so apps keep using normal network,
            // while Android sends all DNS queries to our resolver.
            .addRoute("10.111.222.2", 32)
            .setBlocking(false)
            .establish()
        running = iface != null
        return START_STICKY
    }

    private fun stop() { try { iface?.close() } catch (_: Exception) {}; iface = null; running = false }
    override fun onDestroy() { stop(); super.onDestroy() }
    override fun onRevoke() { stop(); super.onRevoke() }

    companion object {
        const val ACTION_STOP = "com.ruhulamin.shielddns.STOP"
        const val EXTRA_DNS = "dns"
        const val DEFAULT_DNS = "94.140.14.14"      // AdGuard DNS (ad-blocking)
        const val SECONDARY_DNS = "94.140.15.15"
        @Volatile var running = false
    }
}
