package com.owog.neteye

import android.Manifest
import android.app.Activity
import android.content.Context
import android.content.Intent
import android.content.pm.ApplicationInfo
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.net.VpnService
import android.os.Build
import androidx.activity.result.ActivityResult
import androidx.core.content.ContextCompat
import app.tauri.annotation.ActivityCallback
import app.tauri.annotation.Command
import app.tauri.annotation.TauriPlugin
import app.tauri.plugin.Invoke
import app.tauri.plugin.JSArray
import app.tauri.plugin.JSObject
import app.tauri.plugin.Plugin
import org.json.JSONObject
import java.io.File
import java.net.Inet4Address
import java.net.Inet6Address
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicReference

/**
 * Tauri v2 Android native plugin bridging NetEye's Rust/UI layer to Android networking,
 * installed application inventory, rootless [NetEyeVpnService] management, and opt-in
 * read-only root diagnostics.
 */
@TauriPlugin
class NetEyeAndroidPlugin(private val activity: Activity) : Plugin(activity) {

    private val pendingPolicyJson = AtomicReference<String?>(null)
    private val diagnosticsExecutor = Executors.newSingleThreadExecutor { runnable ->
        Thread(runnable, "neteye-root-diagnostics").apply {
            isDaemon = true
        }
    }

    override fun onDestroy() {
        diagnosticsExecutor.shutdownNow()
        super.onDestroy()
    }

    /**
     * Enumerates installed applications holding `android.permission.INTERNET`.
     */
    @Command
    fun listInstalledApps(invoke: Invoke) {
        try {
            val pm = activity.packageManager
            val packages = getInstalledPackagesWithPermissions(pm)
            val entries = ArrayList<AppEntry>()

            for (pkgInfo in packages) {
                val requested = pkgInfo.requestedPermissions ?: continue
                if (!requested.contains(Manifest.permission.INTERNET)) {
                    continue
                }
                val appInfo = pkgInfo.applicationInfo ?: continue
                val appLabel = try {
                    pm.getApplicationLabel(appInfo)?.toString()?.trim().orEmpty()
                } catch (_: Exception) {
                    ""
                }.ifEmpty { pkgInfo.packageName }

                val isSystem = isSystemApplication(appInfo)
                entries.add(
                    AppEntry(
                        packageName = pkgInfo.packageName,
                        appName = appLabel,
                        uid = appInfo.uid,
                        isSystemApp = isSystem,
                        category = if (isSystem) "system" else "user",
                        hasInternetPermission = true,
                    )
                )
            }

            entries.sortWith(
                compareBy<AppEntry>({ it.isSystemApp }, { it.appName.lowercase() }, { it.packageName })
            )

            val appsArray = JSArray()
            for (entry in entries) {
                val item = JSObject().apply {
                    put("packageName", entry.packageName)
                    put("appName", entry.appName)
                    put("uid", entry.uid)
                    put("category", entry.category)
                    put("isSystemApp", entry.isSystemApp)
                    put("hasInternetPermission", entry.hasInternetPermission)
                }
                appsArray.put(item)
            }

            val result = JSObject().apply {
                put("apps", appsArray)
                put("count", entries.size)
            }
            invoke.resolve(result)
        } catch (err: Exception) {
            invoke.reject("Failed to enumerate installed apps: ${err.message}", err)
        }
    }

    /**
     * Checks Android VPN user consent via [VpnService.prepare]. If consent is required, launches
     * the system VPN consent dialog and completes start inside [onVpnConsentResult]; otherwise
     * immediately starts [NetEyeVpnService] with `ACTION_START`.
     */
    @Command
    fun prepareAndStartVpn(invoke: Invoke) {
        try {
            val policyJson = extractPolicyJson(invoke)
            // Validate JSON contract up front before requesting consent or starting the service.
            val plan = AndroidVpnIntentPlan.fromJson(policyJson)
            val normalizedJson = plan.toJson().toString()

            val consentIntent = VpnService.prepare(activity)
            if (consentIntent != null) {
                pendingPolicyJson.set(normalizedJson)
                startActivityForResult(invoke, consentIntent, "onVpnConsentResult")
                return
            }

            dispatchVpnServiceIntent(NetEyeVpnService.ACTION_START, normalizedJson)

            val response = JSObject().apply {
                put("started", true)
                put("consentGranted", true)
                put("consentPrompted", false)
                put("upstreamExit", plan.normalizedExitMode())
                put("strictLockdown", plan.strictLockdown)
                put("blockedAppCount", plan.blockedPackages.size)
                put("vpnRunning", true)
            }
            invoke.resolve(response)
        } catch (err: Exception) {
            invoke.reject("Failed to prepare or start NetEyeVpnService: ${err.message}", err)
        }
    }

    @ActivityCallback
    private fun onVpnConsentResult(invoke: Invoke, result: ActivityResult) {
        val policyJson = pendingPolicyJson.getAndSet(null)
        if (result.resultCode != Activity.RESULT_OK) {
            val denied = JSObject().apply {
                put("started", false)
                put("consentGranted", false)
                put("consentPrompted", true)
                put("vpnRunning", NetEyeVpnService.isRunning.get())
                put("reason", "Android VPN consent was denied or cancelled by the user.")
            }
            invoke.resolve(denied)
            return
        }

        try {
            val plan = AndroidVpnIntentPlan.fromJson(policyJson)
            val normalizedJson = plan.toJson().toString()
            dispatchVpnServiceIntent(NetEyeVpnService.ACTION_START, normalizedJson)

            val response = JSObject().apply {
                put("started", true)
                put("consentGranted", true)
                put("consentPrompted", true)
                put("upstreamExit", plan.normalizedExitMode())
                put("strictLockdown", plan.strictLockdown)
                put("blockedAppCount", plan.blockedPackages.size)
                put("vpnRunning", true)
            }
            invoke.resolve(response)
        } catch (err: Exception) {
            invoke.reject("Failed to start NetEyeVpnService after consent: ${err.message}", err)
        }
    }

    /**
     * Stops [NetEyeVpnService] via `ACTION_STOP`.
     */
    @Command
    fun stopVpn(invoke: Invoke) {
        try {
            val stopIntent = Intent(activity, NetEyeVpnService::class.java).apply {
                action = NetEyeVpnService.ACTION_STOP
            }
            activity.startService(stopIntent)

            val response = JSObject().apply {
                put("stopped", true)
                put("vpnRunning", false)
                put("blockedPacketCount", NetEyeVpnService.blockedPacketCount.get())
                put("blockedDnsQueryCount", NetEyeVpnService.blockedDnsQueryCount.get())
            }
            invoke.resolve(response)
        } catch (err: Exception) {
            invoke.reject("Failed to stop NetEyeVpnService: ${err.message}", err)
        }
    }

    /**
     * Hot-updates [NetEyeVpnService] policy without requiring a fresh VPN consent prompt.
     */
    @Command
    fun syncVpnPolicy(invoke: Invoke) {
        try {
            val policyJson = extractPolicyJson(invoke)
            val plan = AndroidVpnIntentPlan.fromJson(policyJson)
            val normalizedJson = plan.toJson().toString()

            val consentNeeded = VpnService.prepare(activity) != null
            if (consentNeeded) {
                val response = JSObject().apply {
                    put("synced", false)
                    put("consentRequired", true)
                    put("vpnRunning", NetEyeVpnService.isRunning.get())
                    put("reason", "Android VPN consent has not been granted yet; call prepareAndStartVpn first.")
                }
                invoke.resolve(response)
                return
            }

            dispatchVpnServiceIntent(NetEyeVpnService.ACTION_UPDATE_POLICY, normalizedJson)

            val response = JSObject().apply {
                put("synced", true)
                put("consentRequired", false)
                put("vpnRunning", true)
                put("upstreamExit", plan.normalizedExitMode())
                put("strictLockdown", plan.strictLockdown)
                put("blockAdsTrackers", plan.blockAdsTrackers)
                put("blockedAppCount", plan.blockedPackages.size)
            }
            invoke.resolve(response)
        } catch (err: Exception) {
            invoke.reject("Failed to sync VPN policy: ${err.message}", err)
        }
    }

    /**
     * Collects rootless Android network state via [ConnectivityManager], [NetworkCapabilities],
     * and [android.net.LinkProperties].
     */
    @Command
    fun getAndroidNetworkInfo(invoke: Invoke) {
        try {
            val cm = activity.getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
            if (cm == null) {
                invoke.reject("ConnectivityManager is unavailable on this device.")
                return
            }

            val activeNetwork = cm.activeNetwork
            val capabilities = activeNetwork?.let { cm.getNetworkCapabilities(it) }
            val linkProperties = activeNetwork?.let { cm.getLinkProperties(it) }

            val transports = JSArray()
            var isWifi = false
            var isCellular = false
            var isEthernet = false
            var isVpnTransport = false
            var isMetered = true
            var isValidated = false
            var hasInternet = false
            var downstreamKbps = 0
            var upstreamKbps = 0

            if (capabilities != null) {
                if (capabilities.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)) {
                    isWifi = true
                    transports.put("wifi")
                }
                if (capabilities.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR)) {
                    isCellular = true
                    transports.put("cellular")
                }
                if (capabilities.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET)) {
                    isEthernet = true
                    transports.put("ethernet")
                }
                if (capabilities.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) {
                    isVpnTransport = true
                    transports.put("vpn")
                }
                if (capabilities.hasTransport(NetworkCapabilities.TRANSPORT_BLUETOOTH)) {
                    transports.put("bluetooth")
                }

                hasInternet = capabilities.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                isValidated = capabilities.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED)
                isMetered = !capabilities.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_METERED)
                downstreamKbps = capabilities.linkDownstreamBandwidthKbps
                upstreamKbps = capabilities.linkUpstreamBandwidthKbps
            }

            val ipv4Addresses = JSArray()
            val ipv6Addresses = JSArray()
            val dnsServers = JSArray()
            val routes = JSArray()
            var interfaceName: String? = null
            var domains: String? = null
            var mtu: Int? = null

            if (linkProperties != null) {
                interfaceName = linkProperties.interfaceName
                domains = linkProperties.domains
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q && linkProperties.mtu > 0) {
                    mtu = linkProperties.mtu
                }

                for (linkAddress in linkProperties.linkAddresses) {
                    val hostAddress = linkAddress.address?.hostAddress ?: continue
                    val cidr = "$hostAddress/${linkAddress.prefixLength}"
                    when (linkAddress.address) {
                        is Inet4Address -> ipv4Addresses.put(cidr)
                        is Inet6Address -> ipv6Addresses.put(cidr)
                    }
                }

                for (dns in linkProperties.dnsServers) {
                    dns.hostAddress?.let { dnsServers.put(it) }
                }

                for (route in linkProperties.routes) {
                    val routeObj = JSObject().apply {
                        put("destination", route.destination?.toString() ?: "")
                        put("gateway", route.gateway?.hostAddress ?: JSONObject.NULL)
                        put("interfaceName", route.`interface` ?: JSONObject.NULL)
                        put("isDefaultRoute", route.isDefaultRoute)
                    }
                    routes.put(routeObj)
                }
            }

            val capabilitiesObj = JSObject().apply {
                put("transports", transports)
                put("wifi", isWifi)
                put("cellular", isCellular)
                put("ethernet", isEthernet)
                put("vpn", isVpnTransport || NetEyeVpnService.isRunning.get())
                put("metered", isMetered)
                put("validated", isValidated)
                put("hasInternet", hasInternet)
                put("downstreamBandwidthKbps", downstreamKbps)
                put("upstreamBandwidthKbps", upstreamKbps)
            }

            val linkObj = JSObject().apply {
                put("interfaceName", interfaceName ?: JSONObject.NULL)
                put("ipv4Addresses", ipv4Addresses)
                put("ipv6Addresses", ipv6Addresses)
                put("dnsServers", dnsServers)
                put("domains", domains ?: JSONObject.NULL)
                put("routes", routes)
                put("mtu", mtu ?: JSONObject.NULL)
            }

            val vpnStatus = JSObject(NetEyeVpnService.snapshotStatus().toString())

            val response = JSObject().apply {
                put("connected", activeNetwork != null && hasInternet)
                put("capabilities", capabilitiesObj)
                put("linkProperties", linkObj)
                put("vpnService", vpnStatus)
                put("rootRequired", false)
            }
            invoke.resolve(response)
        } catch (err: Exception) {
            invoke.reject("Failed to read Android network information: ${err.message}", err)
        }
    }

    /**
     * Non-invasively checks standard filesystem locations for an `su` binary without executing
     * `su` or triggering any root-manager prompt.
     */
    @Command
    fun detectRootAccess(invoke: Invoke) {
        try {
            val foundPaths = findSuBinaryPaths()
            val suPathsArray = JSArray()
            for (path in foundPaths) {
                suPathsArray.put(path)
            }

            val buildTags = Build.TAGS.orEmpty()
            val response = JSObject().apply {
                put("rootAvailable", foundPaths.isNotEmpty())
                put("rootDetected", foundPaths.isNotEmpty())
                put("suBinaryPath", foundPaths.firstOrNull() ?: JSONObject.NULL)
                put("suPathsFound", suPathsArray)
                put("buildTags", buildTags)
                put("testKeysDetected", buildTags.contains("test-keys"))
                put("nonInvasive", true)
            }
            invoke.resolve(response)
        } catch (err: Exception) {
            invoke.reject("Failed to perform non-invasive root detection: ${err.message}", err)
        }
    }

    /**
     * Executes strictly allowlisted, read-only root diagnostic commands ONLY when the caller
     * passes explicit `consented == true`.
     */
    @Command
    fun collectRootDiagnostics(invoke: Invoke) {
        val args = try {
            invoke.getArgs()
        } catch (_: Exception) {
            JSObject()
        }

        val consented = args.getBoolean("consented", false)
        if (!consented) {
            invoke.reject(
                "Explicit user consent (consented=true) is required before executing root diagnostics.",
                "CONSENT_REQUIRED",
            )
            return
        }

        val suPaths = findSuBinaryPaths()
        if (suPaths.isEmpty()) {
            val unavailable = JSObject().apply {
                put("consented", true)
                put("rootAvailable", false)
                put("executed", false)
                put("reason", "No su binary detected on this device.")
            }
            invoke.resolve(unavailable)
            return
        }

        val suBinary = suPaths.first()
        diagnosticsExecutor.execute {
            try {
                val selinux = runReadOnlySuCommand(suBinary, "getenforce")
                val kernel = runReadOnlySuCommand(suBinary, "uname -r")
                val procNetTcp = runReadOnlySuCommand(suBinary, "wc -l /proc/net/tcp")
                val netfilterTools = runReadOnlySuCommand(suBinary, "which iptables nft")

                val procNetTcpLines = procNetTcp.stdout
                    .trim()
                    .split(Regex("\\s+"))
                    .firstOrNull()
                    ?.toIntOrNull()

                val toolLines = netfilterTools.stdout
                    .lines()
                    .map { it.trim() }
                    .filter { it.isNotEmpty() }
                val iptablesPath = toolLines.firstOrNull { it.endsWith("/iptables") || it == "iptables" }
                val nftPath = toolLines.firstOrNull { it.endsWith("/nft") || it == "nft" }

                val commandsObj = JSObject().apply {
                    put("getenforce", selinux.toJsObject())
                    put("uname", kernel.toJsObject())
                    put("procNetTcp", procNetTcp.toJsObject())
                    put("netfilterTools", netfilterTools.toJsObject())
                }

                val summaryObj = JSObject().apply {
                    put("selinuxMode", selinux.stdout.trim().ifEmpty { "unknown" })
                    put("kernelRelease", kernel.stdout.trim().ifEmpty { "unknown" })
                    put("kernelVersion", kernel.stdout.trim().ifEmpty { "unknown" })
                    put("procNetTcpLines", procNetTcpLines ?: JSONObject.NULL)
                    put("socketCount", procNetTcpLines ?: JSONObject.NULL)
                    put("iptablesPath", iptablesPath ?: JSONObject.NULL)
                    put("nftPath", nftPath ?: JSONObject.NULL)
                    put("iptablesAvailable", iptablesPath != null)
                    put("nftAvailable", nftPath != null)
                }

                val response = JSObject().apply {
                    put("consented", true)
                    put("rootModeConsented", true)
                    put("rootAvailable", true)
                    put("rootDetected", true)
                    put("executed", true)
                    put("suBinaryUsed", suBinary)
                    put("suBinaryPath", suBinary)
                    put("selinuxMode", selinux.stdout.trim().ifEmpty { "unknown" })
                    put("kernelVersion", kernel.stdout.trim().ifEmpty { "unknown" })
                    put("iptablesAvailable", iptablesPath != null)
                    put("nftAvailable", nftPath != null)
                    put("socketCount", procNetTcpLines ?: JSONObject.NULL)
                    put("summary", summaryObj)
                    put("commands", commandsObj)
                }
                invoke.resolve(response)
            } catch (err: Exception) {
                invoke.reject("Failed to collect opt-in root diagnostics: ${err.message}", err)
            }
        }
    }

    private fun dispatchVpnServiceIntent(action: String, policyJson: String) {
        val intent = Intent(activity, NetEyeVpnService::class.java).apply {
            this.action = action
            putExtra(NetEyeVpnService.EXTRA_POLICY_JSON, policyJson)
        }
        ContextCompat.startForegroundService(activity, intent)
    }

    /**
     * Accepts policy payload in any of three ergonomic shapes:
     * 1. `{ "policyJson": "{...}" }`
     * 2. `{ "plan": { ... } }`
     * 3. Direct `AndroidVpnIntentPlan` JSON object fields at the root.
     */
    private fun extractPolicyJson(invoke: Invoke): String {
        val raw = invoke.getRawArgs().trim()
        if (raw.isEmpty() || raw == "null") {
            return AndroidVpnIntentPlan().toJson().toString()
        }
        val root = JSONObject(raw)
        if (root.has("policyJson") && !root.isNull("policyJson")) {
            val nested = root.optString("policyJson", "").trim()
            if (nested.isNotEmpty()) {
                return nested
            }
        }
        val nestedPlan = root.optJSONObject("plan")
        if (nestedPlan != null) {
            return nestedPlan.toString()
        }
        return root.toString()
    }

    private fun getInstalledPackagesWithPermissions(pm: PackageManager): List<PackageInfo> {
        return if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            pm.getInstalledPackages(
                PackageManager.PackageInfoFlags.of(PackageManager.GET_PERMISSIONS.toLong())
            )
        } else {
            @Suppress("DEPRECATION")
            pm.getInstalledPackages(PackageManager.GET_PERMISSIONS)
        }
    }

    private fun isSystemApplication(appInfo: ApplicationInfo): Boolean {
        val isFlagSystem = (appInfo.flags and ApplicationInfo.FLAG_SYSTEM) != 0
        val isUpdatedSystem = (appInfo.flags and ApplicationInfo.FLAG_UPDATED_SYSTEM_APP) != 0
        return isFlagSystem || isUpdatedSystem
    }

    private fun findSuBinaryPaths(): List<String> {
        return STANDARD_SU_PATHS.filter { path ->
            try {
                val file = File(path)
                file.exists() && file.isFile
            } catch (_: SecurityException) {
                false
            }
        }
    }

    private fun runReadOnlySuCommand(suBinary: String, command: String): CommandExecutionResult {
        val process = ProcessBuilder(suBinary, "-c", command).start()
        return try {
            val finished = process.waitFor(ROOT_DIAGNOSTIC_TIMEOUT_MS, TimeUnit.MILLISECONDS)
            if (!finished) {
                process.destroyForcibly()
                return CommandExecutionResult(
                    command = command,
                    exitCode = -1,
                    stdout = "",
                    stderr = "Command timed out after ${ROOT_DIAGNOSTIC_TIMEOUT_MS}ms",
                    timedOut = true,
                )
            }
            val stdout = process.inputStream.bufferedReader().use { it.readText() }.take(MAX_OUTPUT_CHARS)
            val stderr = process.errorStream.bufferedReader().use { it.readText() }.take(MAX_OUTPUT_CHARS)
            CommandExecutionResult(
                command = command,
                exitCode = process.exitValue(),
                stdout = stdout,
                stderr = stderr,
                timedOut = false,
            )
        } finally {
            process.destroy()
        }
    }

    private data class AppEntry(
        val packageName: String,
        val appName: String,
        val uid: Int,
        val isSystemApp: Boolean,
        val category: String,
        val hasInternetPermission: Boolean,
    )

    private data class CommandExecutionResult(
        val command: String,
        val exitCode: Int,
        val stdout: String,
        val stderr: String,
        val timedOut: Boolean,
    ) {
        fun toJsObject(): JSObject {
            return JSObject().apply {
                put("command", command)
                put("exitCode", exitCode)
                put("stdout", stdout)
                put("stderr", stderr)
                put("timedOut", timedOut)
            }
        }
    }

    companion object {
        private const val ROOT_DIAGNOSTIC_TIMEOUT_MS = 2500L
        private const val MAX_OUTPUT_CHARS = 4096

        private val STANDARD_SU_PATHS = listOf(
            "/system/bin/su",
            "/system/xbin/su",
            "/sbin/su",
            "/su/bin/su",
            "/vendor/bin/su",
            "/data/local/su",
            "/data/local/bin/su",
            "/data/local/xbin/su",
            "/system/sd/xbin/su",
            "/system/bin/failsafe/su",
            "/magisk/.core/bin/su",
            "/debug_ramdisk/su",
        )
    }
}
