package com.ruhulamin.shielddns

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import java.io.FileInputStream
import java.io.FileOutputStream
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Real DNS VPN Service for ShieldDNS:
 * - Intercepts device DNS lookups routed to virtual resolver 10.111.222.2 (and fd00:111:222::2 when IPv6 is enabled)
 *   without tunneling bulk non-DNS app traffic.
 * - Parses UDP/53 packets from the TUN interface via DnsCodec, filters against blocklists, 38 service blockers,
 *   custom block/allow rules, device policies, and SafeSearch CNAME rewrites, serves sub-ms LRU cache hits,
 *   and forwards allowed queries over encrypted DoH or protected UDP sockets.
 * - Applies per-app split-tunnel exclusions via Builder.addDisallowedApplication.
 * - Runs as a compliant foreground service with live status notification and one-tap Stop action.
 */
class ShieldVpnService : VpnService() {
    private var iface: ParcelFileDescriptor? = null
    private val loopActive = AtomicBoolean(false)
    private var readerThread: Thread? = null
    private var workerPool: ExecutorService? = null

    override fun onCreate() {
        super.onCreate()
        ShieldDnsEngine.init(applicationContext)
        ShieldDnsEngine.socketProtector = { sock -> protect(sock) }
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        ShieldDnsEngine.init(applicationContext)
        if (intent?.action == ACTION_STOP) {
            stopVpn()
            stopSelf()
            return START_NOT_STICKY
        }

        // Preserve compatibility with EXTRA_DNS intent extra if supplied externally
        val extraDns = intent?.getStringExtra(EXTRA_DNS)?.trim()
        if (!extraDns.isNullOrEmpty() && intent.action != ACTION_RELOAD) {
            if (extraDns.startsWith("https://")) {
                ShieldDnsEngine.setCustomDohUpstream(extraDns)
            } else if (extraDns != DEFAULT_DNS) {
                ShieldDnsEngine.setCustomUdpUpstream(extraDns, 53)
            }
        }

        startForegroundWithNotification()
        establishAndRunTunnel()
        return START_STICKY
    }

    private fun establishAndRunTunnel() {
        stopTunnelOnly()

        val st = ShieldDnsEngine.state.value
        val builder = Builder()
            .setSession("ShieldDNS")
            .setMtu(1500)
            .addAddress(VIRTUAL_IPV4_CLIENT, 32)
            .addDnsServer(VIRTUAL_IPV4_DNS)
            .addRoute(VIRTUAL_IPV4_DNS, 32)

        if (st.settings.ipv6Enabled) {
            try {
                builder.addAddress(VIRTUAL_IPV6_CLIENT, 128)
                    .addDnsServer(VIRTUAL_IPV6_DNS)
                    .addRoute(VIRTUAL_IPV6_DNS, 128)
            } catch (_: Exception) {
                // Device kernel without IPv6 support continues cleanly on IPv4
            }
        }

        // Prevent ShieldDNS's own upstream DoH/blocklist HTTPS connections from routing into TUN
        try {
            builder.addDisallowedApplication(packageName)
        } catch (_: Exception) {}

        // Apply Per-App Bypass exclusions
        for (pkg in ShieldDnsEngine.getBypassedPackages()) {
            if (pkg.isNotBlank() && pkg != packageName) {
                try {
                    builder.addDisallowedApplication(pkg)
                } catch (_: Exception) {
                    // Package not installed on this device; safely skip
                }
            }
        }

        val pfd = try {
            builder.setBlocking(true).establish()
        } catch (_: Exception) {
            null
        }

        iface = pfd
        val isUp = pfd != null
        running = isUp
        ShieldDnsEngine.syncVpnRunning(isUp)
        if (!isUp || pfd == null) return

        loopActive.set(true)
        val pool = Executors.newFixedThreadPool(6)
        workerPool = pool
        val writeLock = Any()

        readerThread = Thread({
            val input = FileInputStream(pfd.fileDescriptor)
            val output = FileOutputStream(pfd.fileDescriptor)
            val packetBuf = ByteArray(4096)

            while (loopActive.get()) {
                try {
                    val readLen = input.read(packetBuf)
                    if (readLen <= 0) continue
                    val tunReq = DnsCodec.extractUdpDnsPacket(packetBuf, readLen) ?: continue
                    pool.execute {
                        try {
                            val dnsReply = ShieldDnsEngine.processDnsQueryWire(tunReq.dnsPayload)
                            val ipUdpReply = DnsCodec.wrapDnsInIpUdpReply(tunReq, dnsReply)
                            synchronized(writeLock) {
                                if (loopActive.get()) {
                                    output.write(ipUdpReply)
                                }
                            }
                        } catch (_: Exception) {}
                    }
                } catch (_: Exception) {
                    if (!loopActive.get()) break
                }
            }
        }, "ShieldDNS-TUN-Reader").apply {
            isDaemon = true
            start()
        }
    }

    private fun startForegroundWithNotification() {
        val nm = getSystemService(NotificationManager::class.java)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O && nm != null) {
            val channel = NotificationChannel(
                CHANNEL_ID,
                "ShieldDNS VPN Protection",
                NotificationManager.IMPORTANCE_LOW
            ).apply {
                description = "Active local DNS filtering status"
                setShowBadge(false)
            }
            nm.createNotificationChannel(channel)
        }

        val openIntent = PendingIntent.getActivity(
            this, 0,
            Intent(this, MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP),
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )
        val stopIntent = PendingIntent.getService(
            this, 1,
            Intent(this, ShieldVpnService::class.java).setAction(ACTION_STOP),
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )

        val st = ShieldDnsEngine.state.value
        val summaryText = if (st.pauseActive) "Filtering temporarily paused"
        else "${ShieldDnsEngine.activeUpstreamSummary()} • ${st.blockedQueries} blocked"

        val notifBuilder = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            Notification.Builder(this, CHANNEL_ID)
        } else {
            @Suppress("DEPRECATION")
            Notification.Builder(this)
        }

        val notification = notifBuilder
            .setContentTitle("ShieldDNS Protection Active")
            .setContentText(summaryText)
            .setSmallIcon(android.R.drawable.ic_secure)
            .setContentIntent(openIntent)
            .setOngoing(true)
            .addAction(
                Notification.Action.Builder(
                    android.R.drawable.ic_media_pause,
                    "Stop",
                    stopIntent
                ).build()
            )
            .build()

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            startForeground(NOTIFICATION_ID, notification, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE)
        } else {
            startForeground(NOTIFICATION_ID, notification)
        }
    }

    private fun stopTunnelOnly() {
        loopActive.set(false)
        try { iface?.close() } catch (_: Exception) {}
        iface = null
        readerThread?.interrupt()
        readerThread = null
        workerPool?.shutdownNow()
        workerPool = null
    }

    private fun stopVpn() {
        stopTunnelOnly()
        running = false
        ShieldDnsEngine.syncVpnRunning(false)
        try {
            stopForeground(STOP_FOREGROUND_REMOVE)
        } catch (_: Exception) {}
    }

    override fun onDestroy() {
        ShieldDnsEngine.socketProtector = null
        stopVpn()
        super.onDestroy()
    }

    override fun onRevoke() {
        stopVpn()
        super.onRevoke()
    }

    companion object {
        const val ACTION_STOP = "com.ruhulamin.shielddns.STOP"
        const val ACTION_RELOAD = "com.ruhulamin.shielddns.RELOAD"
        const val EXTRA_DNS = "dns"
        const val DEFAULT_DNS = "94.140.14.14"      // Preserved AdGuard DNS default constant
        const val SECONDARY_DNS = "94.140.15.15"

        private const val VIRTUAL_IPV4_CLIENT = "10.111.222.1"
        private const val VIRTUAL_IPV4_DNS = "10.111.222.2"
        private const val VIRTUAL_IPV6_CLIENT = "fd00:111:222::1"
        private const val VIRTUAL_IPV6_DNS = "fd00:111:222::2"

        private const val CHANNEL_ID = "shielddns_vpn_status"
        private const val NOTIFICATION_ID = 2101

        @Volatile
        var running: Boolean = false
    }
}
