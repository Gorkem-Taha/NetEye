package com.owog.neteye

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Intent
import android.content.pm.PackageManager
import android.content.pm.ServiceInfo
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import android.util.Log
import androidx.core.app.NotificationCompat
import org.json.JSONArray
import org.json.JSONObject
import java.io.FileInputStream
import java.io.FileOutputStream
import java.io.IOException
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.util.Locale
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong
import java.util.concurrent.atomic.AtomicReference

/**
 * Policy contract exchanged between NetEye's Rust/Tauri layer and Android's VpnService.
 *
 * Matches the cross-platform `AndroidVpnIntentPlan` JSON schema verbatim.
 */
data class AndroidVpnIntentPlan(
    val tunnelIpv4: String = DEFAULT_TUNNEL_IPV4,
    val tunnelIpv6: String = DEFAULT_TUNNEL_IPV6,
    val mtu: Int = DEFAULT_MTU,
    val dnsServers: List<String> = DEFAULT_DNS_SERVERS,
    val upstreamExit: String = EXIT_DIRECT_FILTERED,
    val strictLockdown: Boolean = false,
    val blockAdsTrackers: Boolean = true,
    val blockedPackages: List<String> = emptyList(),
    val allowedPackages: List<String> = emptyList(),
    val disallowedFromVpnPackages: List<String> = emptyList(),
) {
    fun normalizedExitMode(): String {
        return when (upstreamExit.trim().lowercase(Locale.ROOT)) {
            EXIT_WIREGUARD -> EXIT_WIREGUARD
            EXIT_TOR -> EXIT_TOR
            else -> EXIT_DIRECT_FILTERED
        }
    }

    fun sanitizedMtu(): Int = mtu.coerceIn(MIN_MTU, MAX_MTU)

    fun toJson(): JSONObject {
        return JSONObject().apply {
            put("tunnelIpv4", tunnelIpv4)
            put("tunnelIpv6", tunnelIpv6)
            put("mtu", sanitizedMtu())
            put("dnsServers", JSONArray(dnsServers))
            put("upstreamExit", normalizedExitMode())
            put("strictLockdown", strictLockdown)
            put("blockAdsTrackers", blockAdsTrackers)
            put("blockedPackages", JSONArray(blockedPackages))
            put("allowedPackages", JSONArray(allowedPackages))
            put("disallowedFromVpnPackages", JSONArray(disallowedFromVpnPackages))
        }
    }

    companion object {
        const val DEFAULT_TUNNEL_IPV4 = "10.89.0.2/32"
        const val DEFAULT_TUNNEL_IPV6 = "fd89::2/128"
        const val DEFAULT_MTU = 1400
        const val MIN_MTU = 1280
        const val MAX_MTU = 1500
        const val EXIT_DIRECT_FILTERED = "direct_filtered"
        const val EXIT_WIREGUARD = "wireguard"
        const val EXIT_TOR = "tor"

        val DEFAULT_DNS_SERVERS = listOf("9.9.9.9")

        fun fromJson(rawJson: String?): AndroidVpnIntentPlan {
            if (rawJson.isNullOrBlank()) {
                return AndroidVpnIntentPlan()
            }
            val json = JSONObject(rawJson)
            val dnsList = parseStringList(json.optJSONArray("dnsServers"))
                .ifEmpty { DEFAULT_DNS_SERVERS }
            return AndroidVpnIntentPlan(
                tunnelIpv4 = json.optString("tunnelIpv4", DEFAULT_TUNNEL_IPV4)
                    .ifBlank { DEFAULT_TUNNEL_IPV4 },
                tunnelIpv6 = json.optString("tunnelIpv6", DEFAULT_TUNNEL_IPV6),
                mtu = json.optInt("mtu", DEFAULT_MTU).coerceIn(MIN_MTU, MAX_MTU),
                dnsServers = dnsList,
                upstreamExit = json.optString("upstreamExit", EXIT_DIRECT_FILTERED)
                    .ifBlank { EXIT_DIRECT_FILTERED },
                strictLockdown = json.optBoolean("strictLockdown", false),
                blockAdsTrackers = json.optBoolean("blockAdsTrackers", true),
                blockedPackages = parseStringList(json.optJSONArray("blockedPackages")),
                allowedPackages = parseStringList(json.optJSONArray("allowedPackages")),
                disallowedFromVpnPackages = parseStringList(
                    json.optJSONArray("disallowedFromVpnPackages")
                ),
            )
        }

        private fun parseStringList(array: JSONArray?): List<String> {
            if (array == null) return emptyList()
            val result = ArrayList<String>(array.length())
            for (index in 0 until array.length()) {
                val value = array.optString(index, "").trim()
                if (value.isNotEmpty()) {
                    result.add(value)
                }
            }
            return result
        }
    }
}

/**
 * Rootless Android [VpnService] implementing NetEye Shield's unified local tunnel.
 *
 * Architecture highlights:
 * - Single-tunnel unification: combines per-app firewall filtering, offline RFC 1035 DNS
 *   ad/tracker inspection, and WireGuard/Tor upstream exit policies inside one active VPN
 *   slot so Android's single-VPN-at-a-time platform constraint never causes conflicts.
 * - Routing-loop immunity: NetEye's own package is always excluded from the TUN device so
 *   outbound encrypted DNS / WireGuard / Tor sockets bypass the local TUN safely.
 * - Offline-first & zero-GPL: built strictly on Android SDK, AndroidX Core (Apache-2.0),
 *   and org.json standard library primitives.
 */
class NetEyeVpnService : VpnService() {

    private val tunnelLock = Any()
    private var tunInterface: ParcelFileDescriptor? = null
    private var packetExecutor: ExecutorService? = null
    private val loopActive = AtomicBoolean(false)

    @Volatile
    private var currentPlan: AndroidVpnIntentPlan = AndroidVpnIntentPlan()

    override fun onCreate() {
        super.onCreate()
        ensureNotificationChannel()
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        val action = intent?.action ?: ACTION_START
        val rawPolicyJson = intent?.getStringExtra(EXTRA_POLICY_JSON)

        return when (action) {
            ACTION_STOP -> {
                Log.i(TAG, "Received ACTION_STOP; tearing down NetEye Shield tunnel.")
                stopTunnelAndService()
                START_NOT_STICKY
            }

            ACTION_UPDATE_POLICY -> {
                val parsed = parsePlanSafely(rawPolicyJson)
                Log.i(
                    TAG,
                    "Applying hot policy update: exit=${parsed.normalizedExitMode()}, " +
                        "strictLockdown=${parsed.strictLockdown}, blockedApps=${parsed.blockedPackages.size}"
                )
                startOrReloadTunnel(parsed)
                START_STICKY
            }

            ACTION_START -> {
                val parsed = parsePlanSafely(rawPolicyJson)
                Log.i(
                    TAG,
                    "Starting NetEye Shield tunnel: exit=${parsed.normalizedExitMode()}, " +
                        "strictLockdown=${parsed.strictLockdown}, blockedApps=${parsed.blockedPackages.size}"
                )
                startOrReloadTunnel(parsed)
                START_STICKY
            }

            else -> {
                Log.w(TAG, "Ignoring unknown VPN service action: $action")
                if (isRunning.get()) START_STICKY else START_NOT_STICKY
            }
        }
    }

    override fun onRevoke() {
        Log.w(TAG, "VPN permission revoked by system or another VPN app; shutting down cleanly.")
        stopTunnelAndService()
        super.onRevoke()
    }

    override fun onDestroy() {
        teardownTunnelLockedSafe()
        isRunning.set(false)
        super.onDestroy()
    }

    private fun parsePlanSafely(rawPolicyJson: String?): AndroidVpnIntentPlan {
        return try {
            if (!rawPolicyJson.isNullOrBlank()) {
                AndroidVpnIntentPlan.fromJson(rawPolicyJson)
            } else {
                AndroidVpnIntentPlan.fromJson(activePlanJson.get())
            }
        } catch (err: Exception) {
            Log.e(TAG, "Failed to parse AndroidVpnIntentPlan JSON; falling back to defaults.", err)
            AndroidVpnIntentPlan()
        }
    }

    private fun startOrReloadTunnel(plan: AndroidVpnIntentPlan) {
        synchronized(tunnelLock) {
            currentPlan = plan
            activePlanJson.set(plan.toJson().toString())

            promoteToForeground(plan)

            // Tear down any previous TUN descriptor and inspection loop before re-establishing.
            teardownTunnelLocked()

            val established = buildAndEstablishTunnel(plan)
            if (established == null) {
                Log.e(TAG, "VpnService.Builder.establish() returned null; VPN consent may be missing.")
                isRunning.set(false)
                stopForegroundCompat()
                stopSelf()
                return
            }

            tunInterface = established
            isRunning.set(true)
            startPacketInspectionLoopLocked(established, plan)
        }
    }

    private fun buildAndEstablishTunnel(plan: AndroidVpnIntentPlan): ParcelFileDescriptor? {
        val builder = Builder()
            .setSession(VPN_SESSION_NAME)
            .setMtu(plan.sanitizedMtu())
            .setBlocking(true)

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            builder.setMetered(false)
        }

        // Configure local IPv4 address.
        // In direct DNS-filter mode (non-lockdown, non-pure-sinkhole), route only the configured
        // DNS resolver /32 addresses into the TUN so non-DNS TCP/UDP traffic flows natively at
        // full speed without being dropped while NetEye inspects & forwards all DNS queries.
        val (ipv4Addr, ipv4Prefix) = parseCidr(
            plan.tunnelIpv4,
            defaultAddress = "10.89.0.2",
            defaultPrefix = 32,
        )
        builder.addAddress(ipv4Addr, ipv4Prefix)

        val dnsCandidates = plan.dnsServers.ifEmpty { AndroidVpnIntentPlan.DEFAULT_DNS_SERVERS }
        val dnsOnlyRouteMode =
            plan.normalizedExitMode() == AndroidVpnIntentPlan.EXIT_DIRECT_FILTERED &&
                !plan.strictLockdown &&
                plan.blockAdsTrackers

        if (dnsOnlyRouteMode) {
            var addedRoute = false
            for (dns in dnsCandidates) {
                val cleanIp = dns.trim()
                if (cleanIp.contains('.')) {
                    try {
                        builder.addRoute(cleanIp, 32)
                        addedRoute = true
                    } catch (err: IllegalArgumentException) {
                        Log.w(TAG, "Skipping DNS /32 route '$cleanIp': ${err.message}")
                    }
                }
            }
            if (!addedRoute) {
                builder.addRoute("9.9.9.9", 32)
            }
        } else {
            builder.addRoute("0.0.0.0", 0)
        }

        // Configure local IPv6 address (catch-all route only in lockdown/sinkhole modes).
        if (plan.tunnelIpv6.isNotBlank()) {
            val (ipv6Addr, ipv6Prefix) = parseCidr(
                plan.tunnelIpv6,
                defaultAddress = "fd89::2",
                defaultPrefix = 128,
            )
            try {
                builder.addAddress(ipv6Addr, ipv6Prefix)
                if (!dnsOnlyRouteMode) {
                    builder.addRoute("::", 0)
                }
            } catch (err: IllegalArgumentException) {
                Log.w(TAG, "Skipping invalid IPv6 tunnel address '$ipv6Addr/$ipv6Prefix': ${err.message}")
            }
        }

        // Register encrypted/filtered upstream DNS resolvers.
        var addedDnsCount = 0
        for (dns in dnsCandidates) {
            try {
                builder.addDnsServer(dns)
                addedDnsCount++
            } catch (err: IllegalArgumentException) {
                Log.w(TAG, "Ignoring invalid DNS server '$dns': ${err.message}")
            }
        }
        if (addedDnsCount == 0) {
            builder.addDnsServer("1.1.1.1")
        }

        applyAppRoutingPolicy(builder, plan)

        return try {
            builder.establish()
        } catch (err: Exception) {
            Log.e(TAG, "Failed to establish Android VpnService TUN interface.", err)
            null
        }
    }

    /**
     * Configures Android per-app routing while strictly obeying the Android VpnService rule that
     * `addAllowedApplication` and `addDisallowedApplication` are mutually exclusive on one Builder.
     *
     * Routing strategy:
     * 1. Pure per-app sinkhole mode (`direct_filtered`, no DNS filtering, no strict lockdown, and
     *    explicit `blockedPackages`): capture only blocked apps into the local sinkhole TUN while
     *    explicitly never capturing NetEye itself.
     * 2. Unified single-tunnel mode (`wireguard`, `tor`, `strictLockdown`, or `blockAdsTrackers`):
     *    exclude NetEye's own package (`packageName` & `com.owog.neteye`) via
     *    `addDisallowedApplication` to prevent routing loops for upstream exit sockets, and honor
     *    split-tunnel bypasses (`disallowedFromVpnPackages`) unless `strictLockdown` is active or
     *    the package is explicitly blocked.
     */
    private fun applyAppRoutingPolicy(builder: Builder, plan: AndroidVpnIntentPlan) {
        val selfPackages = setOf(packageName, SELF_PACKAGE_NAME)
        val exitMode = plan.normalizedExitMode()
        val blockedSet = plan.blockedPackages
            .map { it.trim() }
            .filter { it.isNotEmpty() && it !in selfPackages }
            .toSet()

        val pureBlockedAppSinkhole =
            exitMode == AndroidVpnIntentPlan.EXIT_DIRECT_FILTERED &&
                !plan.strictLockdown &&
                !plan.blockAdsTrackers &&
                blockedSet.isNotEmpty()

        if (pureBlockedAppSinkhole) {
            var routedCount = 0
            for (pkg in blockedSet) {
                if (tryAllowApplication(builder, pkg)) {
                    routedCount++
                }
            }
            // If none of the configured packages are installed, fall back to excluding self only
            // so the TUN still initializes without capturing NetEye's own sockets.
            if (routedCount > 0) {
                return
            }
        }

        // Unified single-tunnel mode: always exclude NetEye itself to prevent routing loops.
        val disallowed = LinkedHashSet<String>()
        disallowed.addAll(selfPackages)

        if (!plan.strictLockdown) {
            for (pkg in plan.disallowedFromVpnPackages) {
                val trimmed = pkg.trim()
                if (trimmed.isNotEmpty() && trimmed !in blockedSet) {
                    disallowed.add(trimmed)
                }
            }
        }

        for (pkg in disallowed) {
            tryDisallowApplication(builder, pkg)
        }
    }

    private fun tryAllowApplication(builder: Builder, pkg: String): Boolean {
        return try {
            builder.addAllowedApplication(pkg)
            true
        } catch (_: PackageManager.NameNotFoundException) {
            Log.d(TAG, "Skipping addAllowedApplication for uninstalled package: $pkg")
            false
        }
    }

    private fun tryDisallowApplication(builder: Builder, pkg: String) {
        try {
            builder.addDisallowedApplication(pkg)
        } catch (_: PackageManager.NameNotFoundException) {
            Log.d(TAG, "Skipping addDisallowedApplication for uninstalled package: $pkg")
        }
    }

    private fun startPacketInspectionLoopLocked(
        tunFd: ParcelFileDescriptor,
        plan: AndroidVpnIntentPlan,
    ) {
        loopActive.set(true)
        val executor = Executors.newSingleThreadExecutor { runnable ->
            Thread(runnable, "neteye-tun-inspector").apply {
                isDaemon = true
            }
        }
        packetExecutor = executor

        val bufferSize = plan.sanitizedMtu().coerceAtLeast(DEFAULT_PACKET_BUFFER_BYTES)
        executor.execute {
            runPacketInspectionLoop(tunFd, bufferSize)
        }
    }

    /**
     * Reads raw IP packets from the TUN [FileInputStream], inspects IPv4/UDP destination port 53
     * packets for RFC 1035 DNS queries, immediately replies with RFC 1035 NXDOMAIN for blocked
     * domains, and forwards allowed DNS queries upstream through a VPN-protected UDP socket.
     */
    private fun runPacketInspectionLoop(tunFd: ParcelFileDescriptor, bufferSize: Int) {
        val packetBuffer = ByteArray(bufferSize)
        try {
            FileInputStream(tunFd.fileDescriptor).use { inputStream ->
                FileOutputStream(tunFd.fileDescriptor).use { outputStream ->
                    while (loopActive.get() && !Thread.currentThread().isInterrupted) {
                        val bytesRead = inputStream.read(packetBuffer)
                        if (bytesRead < 0) {
                            break
                        }
                        if (bytesRead == 0) {
                            continue
                        }

                        inspectedPacketCount.incrementAndGet()
                        val policy = currentPlan
                        inspectAndHandlePacket(packetBuffer, bytesRead, policy, outputStream)
                    }
                }
            }
        } catch (err: IOException) {
            if (loopActive.get()) {
                Log.w(TAG, "TUN packet inspection loop interrupted by I/O error: ${err.message}")
            }
        } catch (_: InterruptedException) {
            Thread.currentThread().interrupt()
        } finally {
            Log.d(TAG, "TUN packet inspection loop exited cleanly.")
        }
    }

    private fun inspectAndHandlePacket(
        packet: ByteArray,
        length: Int,
        policy: AndroidVpnIntentPlan,
        tunOutput: FileOutputStream,
    ) {
        val queriedDomain = extractIpv4UdpDnsQueryDomain(packet, length)
        if (queriedDomain != null) {
            val ihlBytes = (packet[0].toInt() and 0x0F) * 4
            val dnsOffset = ihlBytes + UDP_HEADER_BYTES
            val dnsLen = length - dnsOffset

            if (policy.blockAdsTrackers && isDomainBlocked(queriedDomain)) {
                blockedDnsQueryCount.incrementAndGet()
                blockedPacketCount.incrementAndGet()
                lastBlockedDomain.set(queriedDomain)
                Log.d(TAG, "Blocked tracker/ad DNS query in TUN: $queriedDomain")
                val nxPayload = buildDnsNxdomainPayload(packet, dnsOffset, dnsLen)
                if (nxPayload != null) {
                    val replyPacket = buildIpv4UdpReplyPacket(packet, ihlBytes, nxPayload)
                    try {
                        tunOutput.write(replyPacket)
                    } catch (err: IOException) {
                        Log.w(TAG, "Failed writing NXDOMAIN reply to TUN: ${err.message}")
                    }
                }
                return
            }

            // Forward allowed DNS query via VpnService-protected UDP socket to upstream resolver.
            if (!policy.strictLockdown) {
                val upstreamIp = policy.dnsServers.firstOrNull { it.contains('.') } ?: "9.9.9.9"
                val dnsQueryBytes = packet.copyOfRange(dnsOffset, length)
                val upstreamReply = forwardDnsQueryProtected(dnsQueryBytes, upstreamIp)
                if (upstreamReply != null) {
                    forwardedDnsQueryCount.incrementAndGet()
                    val replyPacket = buildIpv4UdpReplyPacket(packet, ihlBytes, upstreamReply)
                    try {
                        tunOutput.write(replyPacket)
                    } catch (err: IOException) {
                        Log.w(TAG, "Failed writing forwarded DNS reply to TUN: ${err.message}")
                    }
                }
                return
            }
        }

        // In strict lockdown or per-app sinkhole mode, non-forwarded TUN packets are accounted
        // as sinkholed/blocked rather than leaked onto the raw interface.
        val isPureSinkhole =
            policy.normalizedExitMode() == AndroidVpnIntentPlan.EXIT_DIRECT_FILTERED &&
                !policy.strictLockdown &&
                !policy.blockAdsTrackers &&
                policy.blockedPackages.isNotEmpty()
        if (policy.strictLockdown || isPureSinkhole) {
            blockedPacketCount.incrementAndGet()
        }
    }

    private fun forwardDnsQueryProtected(queryPayload: ByteArray, upstreamIp: String): ByteArray? {
        return try {
            DatagramSocket().use { socket ->
                if (!protect(socket)) {
                    Log.w(TAG, "VpnService.protect() failed for DNS forwarder socket.")
                    return null
                }
                socket.soTimeout = 2000
                val destAddr = InetAddress.getByName(upstreamIp)
                socket.send(DatagramPacket(queryPayload, queryPayload.size, destAddr, DNS_PORT))
                val respBuf = ByteArray(4096)
                val respPacket = DatagramPacket(respBuf, respBuf.size)
                socket.receive(respPacket)
                respBuf.copyOf(respPacket.length)
            }
        } catch (err: Exception) {
            Log.d(TAG, "Protected DNS upstream forward failed ($upstreamIp): ${err.message}")
            null
        }
    }

    private fun stopTunnelAndService() {
        teardownTunnelLockedSafe()
        isRunning.set(false)
        stopForegroundCompat()
        stopSelf()
    }

    private fun teardownTunnelLockedSafe() {
        synchronized(tunnelLock) {
            teardownTunnelLocked()
        }
    }

    private fun teardownTunnelLocked() {
        loopActive.set(false)

        val existingFd = tunInterface
        tunInterface = null
        if (existingFd != null) {
            try {
                existingFd.close()
            } catch (err: IOException) {
                Log.w(TAG, "Error closing TUN ParcelFileDescriptor: ${err.message}")
            }
        }

        val executor = packetExecutor
        packetExecutor = null
        if (executor != null) {
            executor.shutdownNow()
            try {
                executor.awaitTermination(500, TimeUnit.MILLISECONDS)
            } catch (_: InterruptedException) {
                Thread.currentThread().interrupt()
            }
        }
    }

    private fun promoteToForeground(plan: AndroidVpnIntentPlan) {
        ensureNotificationChannel()
        val notification = buildNotification(plan)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            startForeground(
                NOTIFICATION_ID,
                notification,
                ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE,
            )
        } else {
            startForeground(NOTIFICATION_ID, notification)
        }
    }

    private fun stopForegroundCompat() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.N) {
            stopForeground(STOP_FOREGROUND_REMOVE)
        } else {
            @Suppress("DEPRECATION")
            stopForeground(true)
        }
    }

    private fun ensureNotificationChannel() {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.O) {
            return
        }
        val manager = getSystemService(NotificationManager::class.java) ?: return
        val existing = manager.getNotificationChannel(NOTIFICATION_CHANNEL_ID)
        if (existing != null) {
            return
        }
        val channel = NotificationChannel(
            NOTIFICATION_CHANNEL_ID,
            "NetEye Shield VPN",
            NotificationManager.IMPORTANCE_LOW,
        ).apply {
            description = "Displays active NetEye Shield tunnel mode and blocked app counter."
            setShowBadge(false)
        }
        manager.createNotificationChannel(channel)
    }

    private fun buildNotification(plan: AndroidVpnIntentPlan): Notification {
        val modeLabel = formatModeLabel(plan)
        val blockedApps = plan.blockedPackages.size
        val dnsFilterLabel = if (plan.blockAdsTrackers) "DNS filter ON" else "DNS filter OFF"
        val contentText = "Mode: $modeLabel • Blocked apps: $blockedApps • $dnsFilterLabel"

        val stopIntent = Intent(this, NetEyeVpnService::class.java).apply {
            action = ACTION_STOP
        }
        val stopPendingIntent = PendingIntent.getService(
            this,
            0,
            stopIntent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )

        val launchIntent = packageManager.getLaunchIntentForPackage(packageName)
        val contentPendingIntent = if (launchIntent != null) {
            PendingIntent.getActivity(
                this,
                1,
                launchIntent,
                PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
            )
        } else {
            null
        }

        return NotificationCompat.Builder(this, NOTIFICATION_CHANNEL_ID)
            .setSmallIcon(android.R.drawable.ic_lock_lock)
            .setContentTitle("NetEye Shield Active")
            .setContentText(contentText)
            .setStyle(NotificationCompat.BigTextStyle().bigText(contentText))
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .setCategory(NotificationCompat.CATEGORY_SERVICE)
            .setPriority(NotificationCompat.PRIORITY_LOW)
            .apply {
                if (contentPendingIntent != null) {
                    setContentIntent(contentPendingIntent)
                }
            }
            .addAction(android.R.drawable.ic_menu_close_clear_cancel, "Stop Shield", stopPendingIntent)
            .build()
    }

    private fun formatModeLabel(plan: AndroidVpnIntentPlan): String {
        val baseMode = when (plan.normalizedExitMode()) {
            AndroidVpnIntentPlan.EXIT_WIREGUARD -> "WireGuard"
            AndroidVpnIntentPlan.EXIT_TOR -> "Tor"
            else -> "Direct Filtered"
        }
        return if (plan.strictLockdown) {
            if (plan.normalizedExitMode() == AndroidVpnIntentPlan.EXIT_DIRECT_FILTERED) {
                "Strict Lockdown"
            } else {
                "Strict Lockdown ($baseMode)"
            }
        } else {
            baseMode
        }
    }

    companion object {
        private const val TAG = "NetEyeVpnService"
        private const val SELF_PACKAGE_NAME = "com.owog.neteye"
        private const val VPN_SESSION_NAME = "NetEye Shield"
        private const val NOTIFICATION_CHANNEL_ID = "neteye_vpn_channel"
        private const val NOTIFICATION_ID = 4077
        private const val DEFAULT_PACKET_BUFFER_BYTES = 32767

        private const val IP_PROTOCOL_UDP = 17
        private const val DNS_PORT = 53
        private const val UDP_HEADER_BYTES = 8
        private const val DNS_HEADER_BYTES = 12
        private const val MAX_DNS_LABELS = 127

        const val ACTION_START = "com.owog.neteye.vpn.ACTION_START"
        const val ACTION_UPDATE_POLICY = "com.owog.neteye.vpn.ACTION_UPDATE_POLICY"
        const val ACTION_STOP = "com.owog.neteye.vpn.ACTION_STOP"
        const val EXTRA_POLICY_JSON = "com.owog.neteye.vpn.EXTRA_POLICY_JSON"

        /** Thread-safe live state shared with [NetEyeAndroidPlugin]. */
        val isRunning = AtomicBoolean(false)
        val activePlanJson = AtomicReference<String?>(null)
        val blockedPacketCount = AtomicLong(0L)
        val inspectedPacketCount = AtomicLong(0L)
        val blockedDnsQueryCount = AtomicLong(0L)
        val forwardedDnsQueryCount = AtomicLong(0L)
        val lastBlockedDomain = AtomicReference<String?>(null)

        /**
         * Offline curated advertising, analytics, telemetry, and tracking blocklist aligned with
         * `neteye-core`'s offline threat intelligence database.
         */
        val OFFLINE_TRACKER_BLOCKLIST: Set<String> = setOf(
            "doubleclick.net",
            "googlesyndication.com",
            "googleadservices.com",
            "google-analytics.com",
            "googletagmanager.com",
            "pagead2.googlesyndication.com",
            "graph.facebook.com",
            "pixel.facebook.com",
            "connect.facebook.net",
            "telemetry.microsoft.com",
            "vortex.data.microsoft.com",
            "ads.tiktok.com",
            "analytics.tiktok.com",
            "mixpanel.com",
            "segment.io",
            "hotjar.com",
            "scorecardresearch.com",
            "app-measurement.com",
            "crashlytics.com",
            "branch.io",
            "adjust.com",
            "appsflyer.com",
            "adservice.google.com",
            "ads.twitter.com",
            "analytics.twitter.com",
        )

        fun snapshotStatus(): JSONObject {
            return JSONObject().apply {
                put("isRunning", isRunning.get())
                put("blockedPacketCount", blockedPacketCount.get())
                put("inspectedPacketCount", inspectedPacketCount.get())
                put("blockedDnsQueryCount", blockedDnsQueryCount.get())
                put("forwardedDnsQueryCount", forwardedDnsQueryCount.get())
                put("lastBlockedDomain", lastBlockedDomain.get() ?: JSONObject.NULL)
                put("activePlanJson", activePlanJson.get() ?: JSONObject.NULL)
            }
        }

        /**
         * Parses an address with optional CIDR suffix (e.g. `"10.77.0.2/32"` or `"10.77.0.2"`).
         */
        internal fun parseCidr(
            value: String,
            defaultAddress: String,
            defaultPrefix: Int,
        ): Pair<String, Int> {
            val trimmed = value.trim()
            if (trimmed.isEmpty()) {
                return defaultAddress to defaultPrefix
            }
            val slashIndex = trimmed.indexOf('/')
            if (slashIndex <= 0) {
                return trimmed to defaultPrefix
            }
            val address = trimmed.substring(0, slashIndex).trim().ifEmpty { defaultAddress }
            val prefix = trimmed.substring(slashIndex + 1).trim().toIntOrNull() ?: defaultPrefix
            return address to prefix
        }

        /**
         * Parses an RFC 1035 DNS question name (QNAME) from a raw IPv4/UDP packet destined to
         * port 53. Returns `null` for non-IPv4, non-UDP, non-port-53, or malformed packets.
         */
        internal fun extractIpv4UdpDnsQueryDomain(packet: ByteArray, length: Int): String? {
            if (length < 20 + UDP_HEADER_BYTES + DNS_HEADER_BYTES) {
                return null
            }

            val versionAndIhl = packet[0].toInt() and 0xFF
            val ipVersion = versionAndIhl ushr 4
            if (ipVersion != 4) {
                return null
            }

            val ihlBytes = (versionAndIhl and 0x0F) * 4
            if (ihlBytes < 20 || length < ihlBytes + UDP_HEADER_BYTES + DNS_HEADER_BYTES) {
                return null
            }

            val protocol = packet[9].toInt() and 0xFF
            if (protocol != IP_PROTOCOL_UDP) {
                return null
            }

            val dstPort = ((packet[ihlBytes + 2].toInt() and 0xFF) shl 8) or
                (packet[ihlBytes + 3].toInt() and 0xFF)
            if (dstPort != DNS_PORT) {
                return null
            }

            val dnsStart = ihlBytes + UDP_HEADER_BYTES
            // Ensure QR bit (MSB of byte 2 in DNS header) == 0 (standard query) and QDCOUNT >= 1.
            val flagsHigh = packet[dnsStart + 2].toInt() and 0xFF
            if ((flagsHigh and 0x80) != 0) {
                return null
            }
            val qdCount = ((packet[dnsStart + 4].toInt() and 0xFF) shl 8) or
                (packet[dnsStart + 5].toInt() and 0xFF)
            if (qdCount < 1) {
                return null
            }

            var cursor = dnsStart + DNS_HEADER_BYTES
            val domainBuilder = StringBuilder()
            var labelCount = 0

            while (cursor < length && labelCount < MAX_DNS_LABELS) {
                val labelLen = packet[cursor].toInt() and 0xFF
                cursor++

                if (labelLen == 0) {
                    break
                }

                // Reject compression pointers (top two bits set) and invalid RFC 1035 label lengths.
                if ((labelLen and 0xC0) != 0 || labelLen > 63 || cursor + labelLen > length) {
                    return null
                }

                if (domainBuilder.isNotEmpty()) {
                    domainBuilder.append('.')
                }
                for (i in 0 until labelLen) {
                    val ch = (packet[cursor + i].toInt() and 0xFF).toChar()
                    domainBuilder.append(ch.lowercaseChar())
                }
                cursor += labelLen
                labelCount++
            }

            val normalized = domainBuilder.toString().trimEnd('.')
            return normalized.ifEmpty { null }
        }

        /**
         * Builds an RFC 1035 NXDOMAIN (RCODE=3) DNS payload from an incoming DNS query slice.
         */
        internal fun buildDnsNxdomainPayload(
            packet: ByteArray,
            dnsOffset: Int,
            dnsLength: Int,
        ): ByteArray? {
            if (dnsLength < DNS_HEADER_BYTES || dnsOffset + dnsLength > packet.size) {
                return null
            }
            val resp = packet.copyOfRange(dnsOffset, dnsOffset + dnsLength)
            // QR=1 (0x80), preserve OPCODE & RD
            resp[2] = ((resp[2].toInt() and 0x79) or 0x80).toByte()
            // RA=1 (0x80), RCODE=3 (NXDOMAIN)
            resp[3] = 0x83.toByte()
            // ANCOUNT = NSCOUNT = ARCOUNT = 0
            for (i in 6 until 12) {
                resp[i] = 0
            }
            return resp
        }

        /**
         * Wraps a DNS response payload inside a valid IPv4 + UDP reply packet swapping the
         * source/destination IP addresses and UDP ports of the original request packet.
         */
        internal fun buildIpv4UdpReplyPacket(
            requestPacket: ByteArray,
            requestIhlBytes: Int,
            udpPayload: ByteArray,
        ): ByteArray {
            val ipHeaderLen = 20
            val udpLen = UDP_HEADER_BYTES + udpPayload.size
            val totalLen = ipHeaderLen + udpLen
            val reply = ByteArray(totalLen)

            // IPv4 header
            reply[0] = 0x45 // Version 4, IHL 5 (20 bytes)
            reply[1] = 0x00
            reply[2] = ((totalLen ushr 8) and 0xFF).toByte()
            reply[3] = (totalLen and 0xFF).toByte()
            reply[4] = requestPacket[4]
            reply[5] = requestPacket[5]
            reply[6] = 0x40 // Don't Fragment
            reply[7] = 0x00
            reply[8] = 64 // TTL
            reply[9] = IP_PROTOCOL_UDP.toByte()
            reply[10] = 0
            reply[11] = 0
            // Swap src IP (12..15) and dst IP (16..19)
            System.arraycopy(requestPacket, 16, reply, 12, 4)
            System.arraycopy(requestPacket, 12, reply, 16, 4)

            val ipChecksum = computeIpv4Checksum(reply, ipHeaderLen)
            reply[10] = ((ipChecksum ushr 8) and 0xFF).toByte()
            reply[11] = (ipChecksum and 0xFF).toByte()

            // UDP header (swap src/dst ports; checksum 0 is valid in IPv4 UDP)
            reply[ipHeaderLen] = requestPacket[requestIhlBytes + 2]
            reply[ipHeaderLen + 1] = requestPacket[requestIhlBytes + 3]
            reply[ipHeaderLen + 2] = requestPacket[requestIhlBytes]
            reply[ipHeaderLen + 3] = requestPacket[requestIhlBytes + 1]
            reply[ipHeaderLen + 4] = ((udpLen ushr 8) and 0xFF).toByte()
            reply[ipHeaderLen + 5] = (udpLen and 0xFF).toByte()
            reply[ipHeaderLen + 6] = 0
            reply[ipHeaderLen + 7] = 0

            System.arraycopy(udpPayload, 0, reply, ipHeaderLen + UDP_HEADER_BYTES, udpPayload.size)
            return reply
        }

        private fun computeIpv4Checksum(header: ByteArray, length: Int): Int {
            var sum = 0
            var i = 0
            while (i < length) {
                val word = ((header[i].toInt() and 0xFF) shl 8) or (header[i + 1].toInt() and 0xFF)
                sum += word
                while ((sum ushr 16) != 0) {
                    sum = (sum and 0xFFFF) + (sum ushr 16)
                }
                i += 2
            }
            return sum.inv() and 0xFFFF
        }

        /**
         * Matches exact domain names and parent suffixes (e.g. `ad.doubleclick.net` ->
         * `doubleclick.net`) against [OFFLINE_TRACKER_BLOCKLIST].
         */
        internal fun isDomainBlocked(domain: String): Boolean {
            var candidate = domain.trim().lowercase(Locale.ROOT).trimEnd('.')
            while (candidate.isNotEmpty()) {
                if (OFFLINE_TRACKER_BLOCKLIST.contains(candidate)) {
                    return true
                }
                val dotIndex = candidate.indexOf('.')
                if (dotIndex < 0) {
                    break
                }
                candidate = candidate.substring(dotIndex + 1)
            }
            return false
        }
    }
}
