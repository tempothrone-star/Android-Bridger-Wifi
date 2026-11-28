package bridger.wifi.android

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.wifi.SupplicantState
import android.net.wifi.WifiConfiguration
import android.net.wifi.WifiInfo
import android.net.wifi.WifiManager
import android.net.wifi.WifiNetworkSuggestion
import android.os.Build
import bridger.wifi.core.*
import java.net.Inet4Address
import java.net.NetworkInterface
import java.util.concurrent.CopyOnWriteArrayList

/**
 * Android bridge over the framework WiFi APIs (WifiManager / ConnectivityManager).
 *
 * Platform realities are modelled honestly:
 *  - **Scanning** is throttled (4 scans / 2 min foreground on API 28+) and
 *    requires location (≤ API 32) or NEARBY_WIFI_DEVICES (API 33+) permission.
 *    Cached results are always returned when a fresh scan is throttled.
 *  - **Connecting** uses WifiNetworkSuggestions on API 29+ (the user approves
 *    the first association) and the legacy WifiConfiguration path below 29.
 *  - **Radio toggle** is restricted on API 29+; use [AndroidPermissions.wifiPanelIntent].
 *  - **Disconnect** has no public force-disconnect API; removing the app's
 *    suggestions is the supported best effort.
 *
 * Compile-verified against android-34 (Android 14) SDK stubs; runs on API 24+.
 */
class AndroidWifiAdapter(context: Context) : BaseWifiToolAdapter() {

    private val appContext: Context = context.applicationContext
    private val wifiManager: WifiManager =
        appContext.getSystemService(Context.WIFI_SERVICE) as WifiManager
    private val connectivityManager: ConnectivityManager =
        appContext.getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager

    override val descriptor = ToolDescriptor(
        id = "android-wifimanager",
        displayName = "Android WifiManager",
        family = "Android framework",
        platforms = setOf(Platform.ANDROID),
        capabilities = setOf(
            Capability.SCAN, Capability.CONNECT, Capability.DISCONNECT, Capability.STATUS,
            Capability.INTERFACES, Capability.SIGNAL, Capability.RADIO,
            Capability.SAVED_NETWORKS, Capability.FORGET_NETWORK
        ),
        executable = null,
        priority = 100,
        notes = "Framework APIs; scans throttled, suggestions need user approval, radio toggle restricted on 10+."
    )

    private val listeners = CopyOnWriteArrayList<WifiEventListener>()
    private val suggestions = LinkedHashMap<String, WifiNetworkSuggestion>()
    @Volatile private var eventsRegistered = false

    override fun probe(): ToolAvailability = ToolAvailability(
        descriptor,
        available = true,
        version = "API ${Build.VERSION.SDK_INT}",
        resolvedPath = null,
        reason = null
    )

    // ------------------------------------------------------------------- scan

    override fun scan(request: ScanRequest): BridgeResult<ScanOutcome> {
        val t0 = System.nanoTime()
        if (!wifiManager.isWifiEnabled) {
            return bridgeFailure(BridgeErrorCode.IO_ERROR, "WiFi radio is disabled")
        }
        if (request.rescan) {
            // startScan is deprecated and throttled; false just means "use cache".
            @Suppress("DEPRECATION")
            wifiManager.startScan()
        }
        @Suppress("DEPRECATION")
        val results = wifiManager.scanResults
        if (results.isNullOrEmpty()) {
            return bridgeFailure(
                BridgeErrorCode.IO_ERROR,
                "no scan results available",
                "check location/NEARBY_WIFI_DEVICES permission and scan throttling"
            )
        }
        val currentBssid = currentWifiInfo()?.bssid
        val networks = results.map { r ->
            WifiNetwork(
                ssid = Identifiers.unquote(r.SSID) ?: "",
                bssid = Identifiers.normalizeMac(r.BSSID),
                security = SecurityClassifier.fromCapabilities(r.capabilities),
                frequencyMhz = r.frequency,
                signal = SignalQuality(rssiDbm = r.level),
                capabilities = listOf(r.capabilities),
                inUse = currentBssid != null && r.BSSID.equals(currentBssid, true),
                sourceTool = descriptor.id
            )
        }.sortedByDescending { it.signal?.effectivePercent ?: 0 }
        return ScanOutcome(
            networks = networks,
            sourceTools = listOf(descriptor.id),
            durationMs = (System.nanoTime() - t0) / 1_000_000,
            partial = true // Android scans are always best-effort due to throttling
        ).asSuccess()
    }

    // ---------------------------------------------------------------- connect

    override fun connect(request: ConnectionRequest): BridgeResult<ConnectionInfo> {
        return if (Build.VERSION.SDK_INT >= 29) connectWithSuggestion(request)
        else connectLegacy(request)
    }

    private fun connectWithSuggestion(request: ConnectionRequest): BridgeResult<ConnectionInfo> {
        val builder = WifiNetworkSuggestion.Builder().setSsid(request.ssid)
        val passphrase = request.passphrase
        if (!passphrase.isNullOrEmpty()) {
            if (request.security == SecurityType.WPA3_SAE) builder.setWpa3Passphrase(passphrase)
            else builder.setWpa2Passphrase(passphrase)
        }
        if (request.hidden) builder.setIsHiddenSsid(true)
        val suggestion = builder.build()
        val status = wifiManager.addNetworkSuggestions(listOf(suggestion))
        if (status != WifiManager.STATUS_NETWORK_SUGGESTIONS_SUCCESS &&
            status != WifiManager.STATUS_NETWORK_SUGGESTIONS_ERROR_ADD_DUPLICATE
        ) {
            return bridgeFailure(
                BridgeErrorCode.IO_ERROR,
                "addNetworkSuggestions failed (status $status)",
                suggestionStatusMessage(status)
            )
        }
        synchronized(suggestions) { suggestions[request.ssid] = suggestion }
        // Association is asynchronous and may need user approval; report the
        // live state if we are already associated with the requested SSID.
        val live = connection(request.interfaceName)
        val info = (live as? BridgeResult.Success)?.value
        return if (info != null && info.ssid == request.ssid && info.connected) info.asSuccess()
        else ConnectionInfo(
            interfaceName = "wlan0",
            ssid = request.ssid,
            connected = false,
            security = request.security,
            sourceTool = descriptor.id
        ).asSuccess()
    }

    private fun suggestionStatusMessage(status: Int): String = when (status) {
        WifiManager.STATUS_NETWORK_SUGGESTIONS_ERROR_ADD_EXCEEDS_MAX_PER_APP -> "too many suggestions from this app"
        WifiManager.STATUS_NETWORK_SUGGESTIONS_ERROR_ADD_NOT_ALLOWED -> "user disallowed suggestions from this app"
        WifiManager.STATUS_NETWORK_SUGGESTIONS_ERROR_APP_DISALLOWED -> "app is disallowed"
        WifiManager.STATUS_NETWORK_SUGGESTIONS_ERROR_INTERNAL -> "internal framework error"
        else -> "see WifiManager.STATUS_NETWORK_SUGGESTIONS_* documentation"
    }

    @Suppress("DEPRECATION")
    private fun connectLegacy(request: ConnectionRequest): BridgeResult<ConnectionInfo> {
        val config = WifiConfiguration()
        config.SSID = "\"${request.ssid}\""
        config.hiddenSSID = request.hidden
        val passphrase = request.passphrase
        when {
            passphrase.isNullOrEmpty() -> config.allowedKeyManagement.set(WifiConfiguration.KeyMgmt.NONE)
            request.security == SecurityType.WPA3_SAE -> {
                config.allowedKeyManagement.set(WifiConfiguration.KeyMgmt.SAE)
                config.preSharedKey = "\"$passphrase\""
            }
            else -> {
                config.allowedKeyManagement.set(WifiConfiguration.KeyMgmt.WPA_PSK)
                config.preSharedKey = "\"$passphrase\""
            }
        }
        val netId = wifiManager.addNetwork(config)
        if (netId == -1) return bridgeFailure(BridgeErrorCode.IO_ERROR, "addNetwork failed")
        wifiManager.disconnect()
        val enabled = wifiManager.enableNetwork(netId, true)
        if (!enabled) return bridgeFailure(BridgeErrorCode.IO_ERROR, "enableNetwork failed")
        wifiManager.reconnect()
        val live = connection(request.interfaceName)
        val info = (live as? BridgeResult.Success)?.value
        return (info ?: ConnectionInfo(interfaceName = "wlan0", ssid = request.ssid, connected = false, sourceTool = descriptor.id)).asSuccess()
    }

    override fun disconnect(interfaceName: String?): BridgeResult<Unit> {
        val tracked = synchronized(suggestions) { suggestions.values.toList() }
        if (tracked.isEmpty()) {
            return bridgeFailure(
                BridgeErrorCode.UNSUPPORTED,
                "Android has no public force-disconnect API",
                "remove the network in Settings, or disconnect a network this app suggested"
            )
        }
        val status = wifiManager.removeNetworkSuggestions(tracked)
        synchronized(suggestions) { suggestions.clear() }
        return if (status == WifiManager.STATUS_NETWORK_SUGGESTIONS_SUCCESS) Unit.asSuccess()
        else bridgeFailure(BridgeErrorCode.IO_ERROR, "removeNetworkSuggestions failed (status $status)")
    }

    // ----------------------------------------------------------------- status

    override fun connection(interfaceName: String?): BridgeResult<ConnectionInfo?> {
        val info = currentWifiInfo()
            ?: return ConnectionInfo(interfaceName = "wlan0", connected = false, sourceTool = descriptor.id).asSuccess()
        val ssid = Identifiers.unquote(info.ssid)
        val connected = ssid != null &&
            (Build.VERSION.SDK_INT >= 31 || info.supplicantState == SupplicantState.COMPLETED)
        var ipv4: String? = null
        var gateway: String? = null
        if (Build.VERSION.SDK_INT >= 23) {
            val network = connectivityManager.activeNetwork
            if (network != null) {
                val lp = connectivityManager.getLinkProperties(network)
                if (lp != null) {
                    ipv4 = lp.linkAddresses.firstOrNull { it.address is Inet4Address }?.address?.hostAddress
                    gateway = lp.routes.firstOrNull { it.gateway != null }?.gateway?.hostAddress
                }
            }
        }
        return ConnectionInfo(
            interfaceName = interfaceName ?: "wlan0",
            ssid = ssid,
            bssid = Identifiers.normalizeMac(info.bssid),
            frequencyMhz = info.frequency.takeIf { it > 0 },
            signal = SignalQuality(
                rssiDbm = info.rssi.takeIf { it != -127 && it != 0 },
                linkSpeedMbps = info.linkSpeed.takeIf { it > 0 }
            ),
            ipv4 = ipv4,
            gateway = gateway,
            connected = connected,
            sourceTool = descriptor.id
        ).asSuccess()
    }

    /** WifiInfo via NetworkCapabilities on API 31+, legacy getConnectionInfo below. */
    private fun currentWifiInfo(): WifiInfo? {
        return if (Build.VERSION.SDK_INT >= 31) {
            val network = connectivityManager.activeNetwork ?: return null
            val caps = connectivityManager.getNetworkCapabilities(network) ?: return null
            if (!caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)) return null
            caps.transportInfo as? WifiInfo
        } else {
            @Suppress("DEPRECATION")
            val info = wifiManager.connectionInfo ?: return null
            @Suppress("DEPRECATION")
            if (info.supplicantState != SupplicantState.COMPLETED) null else info
        }
    }

    override fun signal(interfaceName: String?): BridgeResult<SignalQuality?> {
        val conn = connection(interfaceName)
        return when (conn) {
            is BridgeResult.Success -> conn.value?.signal.asSuccess()
            is BridgeResult.Failure -> conn
        }
    }

    // ------------------------------------------------------------- interfaces

    override fun interfaces(): BridgeResult<List<WifiInterface>> {
        val ifaces = ArrayList<WifiInterface>()
        try {
            val enumeration = NetworkInterface.getNetworkInterfaces() ?: return emptyList<WifiInterface>().asSuccess()
            for (nif in enumeration) {
                if (!nif.name.startsWith("wlan")) continue
                val mac = try {
                    nif.hardwareAddress?.joinToString(":") { (it.toInt() and 0xFF).toString(16).padStart(2, '0') }?.uppercase()
                } catch (e: Exception) { null }
                ifaces.add(
                    WifiInterface(
                        name = nif.name,
                        mac = Identifiers.normalizeMac(mac),
                        type = InterfaceType.STATION,
                        state = if (nif.isUp) InterfaceState.UP else InterfaceState.DOWN,
                        sourceTool = descriptor.id
                    )
                )
            }
        } catch (e: Exception) {
            return bridgeFailure(BridgeErrorCode.IO_ERROR, "interface enumeration failed", e.message)
        }
        if (ifaces.isEmpty()) {
            // Conceptual interface — Android does not guarantee wlan0 naming.
            ifaces.add(WifiInterface(name = "wlan0", type = InterfaceType.STATION, sourceTool = descriptor.id))
        }
        return ifaces.asSuccess()
    }

    // ------------------------------------------------------------------ radio

    override fun radioState(): BridgeResult<RadioState> =
        (if (wifiManager.isWifiEnabled) RadioState.ENABLED else RadioState.DISABLED).asSuccess()

    override fun setRadio(enabled: Boolean): BridgeResult<RadioState> {
        if (Build.VERSION.SDK_INT >= 29) {
            return bridgeFailure(
                BridgeErrorCode.UNSUPPORTED,
                "Android 10+ does not allow apps to toggle the WiFi radio",
                "launch Settings.Panel.ACTION_WIFI (see AndroidPermissions.wifiPanelIntent)"
            )
        }
        @Suppress("DEPRECATION")
        val ok = wifiManager.setWifiEnabled(enabled)
        return if (ok) radioState()
        else bridgeFailure(BridgeErrorCode.IO_ERROR, "setWifiEnabled failed")
    }

    // ---------------------------------------------------------- saved networks

    override fun savedNetworks(): BridgeResult<List<SavedNetwork>> {
        return if (Build.VERSION.SDK_INT >= 29) {
            val list = wifiManager.networkSuggestions.mapNotNull { s ->
                val ssid = s.ssid ?: return@mapNotNull null
                SavedNetwork(id = ssid, ssid = ssid, sourceTool = descriptor.id)
            }
            list.asSuccess()
        } else {
            @Suppress("DEPRECATION")
            val configs = wifiManager.configuredNetworks ?: emptyList()
            @Suppress("DEPRECATION")
            configs.map { c ->
                SavedNetwork(
                    id = c.networkId.toString(),
                    ssid = Identifiers.unquote(c.SSID) ?: "",
                    sourceTool = descriptor.id
                )
            }.asSuccess()
        }
    }

    override fun forgetNetwork(ssid: String): BridgeResult<Unit> {
        return if (Build.VERSION.SDK_INT >= 29) {
            val match = synchronized(suggestions) { suggestions[ssid] }
                ?: wifiManager.networkSuggestions.firstOrNull { it.ssid == ssid }
                ?: return bridgeFailure(BridgeErrorCode.NOT_FOUND, "no suggested network '$ssid'")
            val status = wifiManager.removeNetworkSuggestions(listOf(match))
            synchronized(suggestions) { suggestions.remove(ssid) }
            if (status == WifiManager.STATUS_NETWORK_SUGGESTIONS_SUCCESS) Unit.asSuccess()
            else bridgeFailure(BridgeErrorCode.IO_ERROR, "removeNetworkSuggestions failed (status $status)")
        } else {
            @Suppress("DEPRECATION")
            val configs = wifiManager.configuredNetworks ?: emptyList()
            @Suppress("DEPRECATION")
            val match = configs.firstOrNull { Identifiers.unquote(it.SSID) == ssid }
                ?: return bridgeFailure(BridgeErrorCode.NOT_FOUND, "no configured network '$ssid'")
            @Suppress("DEPRECATION")
            val ok = wifiManager.removeNetwork(match.networkId)
            if (ok) Unit.asSuccess() else bridgeFailure(BridgeErrorCode.IO_ERROR, "removeNetwork failed")
        }
    }

    // ----------------------------------------------------------------- events

    private val receiver = object : BroadcastReceiver() {
        override fun onReceive(context: Context, intent: Intent) {
            when (intent.action) {
                WifiManager.SCAN_RESULTS_AVAILABLE_ACTION -> {
                    @Suppress("DEPRECATION")
                    val count = wifiManager.scanResults?.size ?: 0
                    emit(WifiEvent.ScanCompleted(System.currentTimeMillis(), descriptor.id, count, 0))
                }
                WifiManager.WIFI_STATE_CHANGED_ACTION -> {
                    val state = intent.getIntExtra(WifiManager.EXTRA_WIFI_STATE, -1)
                    val radio = when (state) {
                        WifiManager.WIFI_STATE_ENABLED -> RadioState.ENABLED
                        WifiManager.WIFI_STATE_DISABLED -> RadioState.DISABLED
                        else -> RadioState.UNKNOWN
                    }
                    emit(WifiEvent.RadioChanged(System.currentTimeMillis(), descriptor.id, radio))
                }
            }
        }
    }

    private val networkCallback = object : ConnectivityManager.NetworkCallback() {
        override fun onCapabilitiesChanged(network: Network, caps: NetworkCapabilities) {
            if (!caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)) return
            val info = if (Build.VERSION.SDK_INT >= 31) caps.transportInfo as? WifiInfo else null
            val ssid = info?.let { Identifiers.unquote(it.ssid) }
            emit(WifiEvent.ConnectionChanged(System.currentTimeMillis(), descriptor.id, ssid != null, ssid, info?.bssid))
            if (info != null) {
                emit(WifiEvent.SignalChanged(
                    System.currentTimeMillis(), descriptor.id,
                    SignalQuality(rssiDbm = info.rssi, linkSpeedMbps = info.linkSpeed.takeIf { it > 0 })
                ))
            }
        }

        override fun onLost(network: Network) {
            emit(WifiEvent.ConnectionChanged(System.currentTimeMillis(), descriptor.id, false, null, null))
        }
    }

    override fun addEventListener(listener: WifiEventListener): AutoCloseable {
        listeners.add(listener)
        registerEventsIfNeeded()
        return AutoCloseable {
            listeners.remove(listener)
            if (listeners.isEmpty()) unregisterEvents()
        }
    }

    private fun registerEventsIfNeeded() {
        if (eventsRegistered) return
        eventsRegistered = true
        val filter = IntentFilter().apply {
            addAction(WifiManager.SCAN_RESULTS_AVAILABLE_ACTION)
            addAction(WifiManager.WIFI_STATE_CHANGED_ACTION)
        }
        // System broadcasts are exempt from the API 34 export-flag requirement.
        appContext.registerReceiver(receiver, filter)
        connectivityManager.registerDefaultNetworkCallback(networkCallback)
    }

    private fun unregisterEvents() {
        if (!eventsRegistered) return
        eventsRegistered = false
        try { appContext.unregisterReceiver(receiver) } catch (e: Exception) {}
        try { connectivityManager.unregisterNetworkCallback(networkCallback) } catch (e: Exception) {}
    }

    private fun emit(event: WifiEvent) {
        for (l in listeners) try { l.onEvent(event) } catch (e: Exception) {}
    }
}
