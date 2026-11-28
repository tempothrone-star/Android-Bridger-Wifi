package bridger.wifi.universal

import bridger.wifi.core.*
import java.util.concurrent.CopyOnWriteArrayList
import kotlin.random.Random

/**
 * Deterministic simulated WiFi backend.
 *
 * Powers the web dashboard's demo mode and CI environments without WiFi
 * hardware. Clearly labelled as a simulator everywhere it surfaces — it never
 * touches real radios. A fixed seed keeps scans reproducible while still
 * jittering signal strength like a real environment.
 */
class SimulatedWifiAdapter(
    seed: Long = 42,
    private val latencyMs: Long = 120
) : BaseWifiToolAdapter() {

    override val descriptor = ToolDescriptor(
        id = "simulator",
        displayName = "Simulated WiFi (demo)",
        family = "simulation",
        platforms = setOf(Platform.LINUX, Platform.ANDROID, Platform.WINDOWS, Platform.MACOS),
        capabilities = setOf(
            Capability.SCAN, Capability.CONNECT, Capability.DISCONNECT, Capability.STATUS,
            Capability.INTERFACES, Capability.SIGNAL, Capability.RADIO,
            Capability.SAVED_NETWORKS, Capability.FORGET_NETWORK
        ),
        executable = null,
        priority = 5,
        notes = "Demo/CI backend — simulated data, no real radio access."
    )

    private val random = Random(seed)
    private val listeners = CopyOnWriteArrayList<WifiEventListener>()

    private data class SimNetwork(
        val ssid: String,
        val bssid: String,
        val security: SecurityType,
        val freq: Int,
        val baseRssi: Int
    )

    private val catalog = listOf(
        SimNetwork("HomeNetwork", "A0:B1:C2:D3:E4:F5", SecurityType.WPA2_PSK, 2437, -52),
        SimNetwork("HomeNetwork-5G", "A0:B1:C2:D3:E4:F6", SecurityType.WPA3_SAE, 5180, -47),
        SimNetwork("CoffeeShop Guest", "11:22:33:44:55:66", SecurityType.WPA2_PSK, 2462, -66),
        SimNetwork("FreeWiFi", "AA:BB:CC:DD:EE:01", SecurityType.OPEN, 2412, -73),
        SimNetwork("Office-5G", "AA:BB:CC:DD:EE:02", SecurityType.WPA3_SAE, 5745, -58),
        SimNetwork("CorpNet", "AA:BB:CC:DD:EE:03", SecurityType.WPA2_EAP, 5220, -63),
        SimNetwork("LegacyAP", "AA:BB:CC:DD:EE:04", SecurityType.WEP, 2452, -81),
        SimNetwork("IoT-Hub", "AA:BB:CC:DD:EE:05", SecurityType.OWE, 2412, -69),
        SimNetwork("Neighbor-2.4", "AA:BB:CC:DD:EE:06", SecurityType.WPA2_PSK, 2437, -84)
    )

    @Volatile private var connectedSsid: String? = "HomeNetwork"
    @Volatile private var radioEnabled = true
    private val saved = LinkedHashMap<String, SavedNetwork>().apply {
        put("HomeNetwork", SavedNetwork("HomeNetwork", "HomeNetwork", SecurityType.WPA2_PSK, true, "simulator"))
        put("CoffeeShop Guest", SavedNetwork("CoffeeShop Guest", "CoffeeShop Guest", SecurityType.WPA2_PSK, true, "simulator"))
        put("Office-5G", SavedNetwork("Office-5G", "Office-5G", SecurityType.WPA3_SAE, false, "simulator"))
    }

    override fun probe(): ToolAvailability =
        ToolAvailability(descriptor, true, version = "sim-1.0", resolvedPath = null, reason = null)

    override fun scan(request: ScanRequest): BridgeResult<ScanOutcome> {
        simulateLatency()
        if (!radioEnabled) return bridgeFailure(BridgeErrorCode.IO_ERROR, "radio is disabled (simulated)")
        val networks = catalog.map { n ->
            val rssi = (n.baseRssi + random.nextInt(-4, 5)).coerceIn(-95, -35)
            WifiNetwork(
                ssid = n.ssid,
                bssid = n.bssid,
                security = n.security,
                frequencyMhz = n.freq,
                signal = SignalQuality(rssiDbm = rssi, linkSpeedMbps = if (n.freq > 5000) 866 else 270),
                capabilities = listOf(SecurityClassifier.label(n.security)),
                inUse = n.ssid == connectedSsid,
                sourceTool = descriptor.id
            )
        }.sortedByDescending { it.signal?.effectivePercent ?: 0 }
        return ScanOutcome(networks, listOf(descriptor.id), durationMs = latencyMs).asSuccess()
    }

    override fun connect(request: ConnectionRequest): BridgeResult<ConnectionInfo> {
        simulateLatency()
        if (!radioEnabled) return bridgeFailure(BridgeErrorCode.IO_ERROR, "radio is disabled (simulated)")
        val target = catalog.firstOrNull { it.ssid == request.ssid }
            ?: return bridgeFailure(BridgeErrorCode.NOT_FOUND, "no simulated network '${request.ssid}'")
        if (!target.security.isOpen && request.passphrase.isNullOrEmpty()) {
            return bridgeFailure(BridgeErrorCode.INVALID_REQUEST, "'${request.ssid}' requires a passphrase")
        }
        connectedSsid = target.ssid
        saved.getOrPut(target.ssid) {
            SavedNetwork(target.ssid, target.ssid, target.security, true, descriptor.id)
        }
        val info = connectionInfo(target)
        emit(WifiEvent.ConnectionChanged(System.currentTimeMillis(), descriptor.id, true, info.ssid, info.bssid))
        return info.asSuccess()
    }

    override fun disconnect(interfaceName: String?): BridgeResult<Unit> {
        simulateLatency()
        connectedSsid = null
        emit(WifiEvent.ConnectionChanged(System.currentTimeMillis(), descriptor.id, false, null, null))
        return Unit.asSuccess()
    }

    override fun connection(interfaceName: String?): BridgeResult<ConnectionInfo?> {
        val target = catalog.firstOrNull { it.ssid == connectedSsid }
            ?: return ConnectionInfo(interfaceName = "wlan0", connected = false, sourceTool = descriptor.id).asSuccess()
        return connectionInfo(target).asSuccess()
    }

    private fun connectionInfo(target: SimNetwork): ConnectionInfo {
        val rssi = target.baseRssi + random.nextInt(-3, 4)
        return ConnectionInfo(
            interfaceName = "wlan0",
            ssid = target.ssid,
            bssid = target.bssid,
            frequencyMhz = target.freq,
            signal = SignalQuality(rssiDbm = rssi, linkSpeedMbps = if (target.freq > 5000) 866 else 270),
            ipv4 = "192.168.1.42",
            gateway = "192.168.1.1",
            security = target.security,
            connected = true,
            sourceTool = descriptor.id
        )
    }

    override fun interfaces(): BridgeResult<List<WifiInterface>> = listOf(
        WifiInterface(
            name = "wlan0",
            mac = "A0:B1:C2:D3:E4:F5",
            type = InterfaceType.STATION,
            state = if (radioEnabled) InterfaceState.UP else InterfaceState.DOWN,
            driver = "simulated",
            ipv4 = if (connectedSsid != null) "192.168.1.42" else null,
            sourceTool = descriptor.id
        )
    ).asSuccess()

    override fun signal(interfaceName: String?): BridgeResult<SignalQuality?> {
        val conn = connection(interfaceName)
        return when (conn) {
            is BridgeResult.Success -> conn.value?.signal.asSuccess()
            is BridgeResult.Failure -> conn
        }
    }

    override fun radioState(): BridgeResult<RadioState> =
        (if (radioEnabled) RadioState.ENABLED else RadioState.DISABLED).asSuccess()

    override fun setRadio(enabled: Boolean): BridgeResult<RadioState> {
        simulateLatency()
        radioEnabled = enabled
        if (!enabled) connectedSsid = null
        emit(WifiEvent.RadioChanged(System.currentTimeMillis(), descriptor.id, if (enabled) RadioState.ENABLED else RadioState.DISABLED))
        return radioState()
    }

    override fun savedNetworks(): BridgeResult<List<SavedNetwork>> = saved.values.toList().asSuccess()

    override fun forgetNetwork(ssid: String): BridgeResult<Unit> {
        saved.remove(ssid) ?: return bridgeFailure(BridgeErrorCode.NOT_FOUND, "no saved simulated network '$ssid'")
        if (connectedSsid == ssid) connectedSsid = null
        return Unit.asSuccess()
    }

    override fun addEventListener(listener: WifiEventListener): AutoCloseable {
        listeners.add(listener)
        return AutoCloseable { listeners.remove(listener) }
    }

    private fun emit(event: WifiEvent) {
        for (l in listeners) try { l.onEvent(event) } catch (e: Exception) {}
    }

    private fun simulateLatency() {
        if (latencyMs > 0) Thread.sleep(latencyMs)
    }
}
