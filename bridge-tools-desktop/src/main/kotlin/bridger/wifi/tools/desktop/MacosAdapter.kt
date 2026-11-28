package bridger.wifi.tools.desktop

import bridger.wifi.core.*
import bridger.wifi.exec.ProcessRunner

/**
 * macOS WiFi bridge via `networksetup` (association, power, preferred
 * networks) and the classic `airport` utility for scanning.
 *
 * Scanning caveat: Apple removed `airport -s` scanning in macOS Sonoma (14);
 * on those systems the adapter still provides status/power/profiles and the
 * dispatcher falls back to other sources for scans. `wdutil info` requires
 * sudo and is intentionally not used.
 */
class MacosAdapter(
    private val runner: ProcessRunner = ProcessRunner(),
    private val airportPath: String =
        "/System/Library/PrivateFrameworks/Apple80211.framework/Versions/Current/Resources/airport",
    private val defaultInterface: String? = null
) : BaseWifiToolAdapter() {

    override val descriptor = ToolDescriptor(
        id = "networksetup",
        displayName = "macOS (networksetup/airport)",
        family = "macOS",
        platforms = setOf(Platform.MACOS),
        capabilities = setOf(
            Capability.SCAN, Capability.CONNECT, Capability.STATUS,
            Capability.INTERFACES, Capability.SIGNAL, Capability.RADIO,
            Capability.SAVED_NETWORKS, Capability.FORGET_NETWORK
        ),
        executable = "networksetup",
        priority = 100,
        notes = "airport scanning unavailable on macOS 14+; management APIs remain."
    )

    private fun isMac(): Boolean =
        System.getProperty("os.name", "").lowercase().contains("mac")

    override fun probe(): ToolAvailability {
        val t0 = System.nanoTime()
        if (!isMac()) {
            return ToolAvailability(descriptor, false, reason = "not running on macOS",
                probeDurationMs = (System.nanoTime() - t0) / 1_000_000)
        }
        val path = runner.which("networksetup")
            ?: return ToolAvailability(descriptor, false, reason = "networksetup not found",
                probeDurationMs = (System.nanoTime() - t0) / 1_000_000)
        val result = runner.run(listOf("networksetup", "-listallhardwareports"), timeoutMs = 8_000)
        return ToolAvailability(
            descriptor, result.ok, null, path,
            reason = if (result.ok) null else "networksetup not usable",
            probeDurationMs = (System.nanoTime() - t0) / 1_000_000
        )
    }

    private fun wifiInterface(): String? {
        if (defaultInterface != null) return defaultInterface
        val result = runner.run(listOf("networksetup", "-listallhardwareports"), timeoutMs = 8_000)
        if (!result.ok) return null
        return MacosParser.parseHardwarePorts(result.stdout).firstOrNull()?.name
    }

    private fun airportAvailable(): Boolean = runner.exists(airportPath)

    override fun scan(request: ScanRequest): BridgeResult<ScanOutcome> {
        val t0 = System.nanoTime()
        if (!airportAvailable()) {
            return bridgeFailure(
                BridgeErrorCode.UNSUPPORTED,
                "airport scanning is not available on this macOS version",
                "macOS 14+ removed airport -s; use the UI or a CoreWLAN client"
            )
        }
        val result = runner.run(listOf(airportPath, "-s"), timeoutMs = request.timeoutMs)
        if (!result.ok) return bridgeFailure(BridgeErrorCode.IO_ERROR, "airport scan failed", result.stderr.trim())
        return ScanOutcome(
            networks = MacosParser.parseAirportScan(result.stdout, descriptor.id),
            sourceTools = listOf(descriptor.id),
            durationMs = (System.nanoTime() - t0) / 1_000_000
        ).asSuccess()
    }

    override fun connect(request: ConnectionRequest): BridgeResult<ConnectionInfo> {
        val iface = request.interfaceName ?: wifiInterface()
            ?: return bridgeFailure(BridgeErrorCode.NOT_FOUND, "no WiFi interface found")
        val cmd = mutableListOf("networksetup", "-setairportnetwork", iface, request.ssid)
        val passphrase = request.passphrase
        if (!passphrase.isNullOrEmpty()) cmd += passphrase
        val result = runner.run(cmd, timeoutMs = request.timeoutMs)
        if (!result.ok) return bridgeFailure(BridgeErrorCode.IO_ERROR, "networksetup connect failed", result.stderr.trim())
        val status = connection(iface)
        return when (status) {
            is BridgeResult.Success -> (status.value ?: ConnectionInfo(interfaceName = iface, ssid = request.ssid, connected = true, sourceTool = descriptor.id)).asSuccess()
            is BridgeResult.Failure -> status
        }
    }

    override fun disconnect(interfaceName: String?): BridgeResult<Unit> {
        if (!airportAvailable()) {
            return bridgeFailure(
                BridgeErrorCode.UNSUPPORTED,
                "CLI disassociation requires the airport utility on macOS",
                "toggle Wi-Fi power or use the macOS menu"
            )
        }
        val result = runner.run(listOf(airportPath, "-z"))
        return if (result.ok) Unit.asSuccess()
        else bridgeFailure(BridgeErrorCode.IO_ERROR, "airport disconnect failed", result.stderr.trim())
    }

    override fun connection(interfaceName: String?): BridgeResult<ConnectionInfo?> {
        val iface = interfaceName ?: wifiInterface()
            ?: return bridgeFailure(BridgeErrorCode.NOT_FOUND, "no WiFi interface found")
        val result = runner.run(listOf("networksetup", "-getairportnetwork", iface), timeoutMs = 8_000)
        if (!result.ok) return bridgeFailure(BridgeErrorCode.IO_ERROR, "networksetup getairportnetwork failed", result.stderr.trim())
        return MacosParser.parseAirportNetwork(result.stdout, iface, descriptor.id).asSuccess()
    }

    override fun interfaces(): BridgeResult<List<WifiInterface>> {
        val result = runner.run(listOf("networksetup", "-listallhardwareports"), timeoutMs = 8_000)
        if (!result.ok) return bridgeFailure(BridgeErrorCode.IO_ERROR, "networksetup listallhardwareports failed", result.stderr.trim())
        return MacosParser.parseHardwarePorts(result.stdout, descriptor.id).asSuccess()
    }

    override fun signal(interfaceName: String?): BridgeResult<SignalQuality?> {
        // networksetup does not expose RSSI; airport -I does when available.
        if (airportAvailable()) {
            val result = runner.run(listOf(airportPath, "-I"), timeoutMs = 8_000)
            if (result.ok) {
                val rssi = Regex("agrCtlRSSI: (-?\\d+)").find(result.stdout)?.groupValues?.get(1)?.toIntOrNull()
                val noise = Regex("agrCtlNoise: (-?\\d+)").find(result.stdout)?.groupValues?.get(1)?.toIntOrNull()
                val rate = Regex("lastTxRate: (\\d+)").find(result.stdout)?.groupValues?.get(1)?.toIntOrNull()
                if (rssi != null) return SignalQuality(rssiDbm = rssi, noiseDbm = noise, linkSpeedMbps = rate).asSuccess()
            }
        }
        return null.asSuccess()
    }

    override fun radioState(): BridgeResult<RadioState> {
        val iface = wifiInterface()
            ?: return bridgeFailure(BridgeErrorCode.NOT_FOUND, "no WiFi interface found")
        val result = runner.run(listOf("networksetup", "-getairportpower", iface), timeoutMs = 8_000)
        if (!result.ok) return bridgeFailure(BridgeErrorCode.IO_ERROR, "networksetup getairportpower failed", result.stderr.trim())
        return MacosParser.parseAirportPower(result.stdout).asSuccess()
    }

    override fun setRadio(enabled: Boolean): BridgeResult<RadioState> {
        val iface = wifiInterface()
            ?: return bridgeFailure(BridgeErrorCode.NOT_FOUND, "no WiFi interface found")
        val result = runner.run(listOf("networksetup", "-setairportpower", iface, if (enabled) "on" else "off"))
        if (!result.ok) return bridgeFailure(BridgeErrorCode.IO_ERROR, "networksetup setairportpower failed", result.stderr.trim())
        return radioState()
    }

    override fun savedNetworks(): BridgeResult<List<SavedNetwork>> {
        val iface = wifiInterface()
            ?: return bridgeFailure(BridgeErrorCode.NOT_FOUND, "no WiFi interface found")
        val result = runner.run(listOf("networksetup", "-listpreferredwirelessnetworks", iface), timeoutMs = 8_000)
        if (!result.ok) return bridgeFailure(BridgeErrorCode.IO_ERROR, "networksetup preferred networks failed", result.stderr.trim())
        return MacosParser.parsePreferredNetworks(result.stdout, descriptor.id).asSuccess()
    }

    override fun forgetNetwork(ssid: String): BridgeResult<Unit> {
        val iface = wifiInterface()
            ?: return bridgeFailure(BridgeErrorCode.NOT_FOUND, "no WiFi interface found")
        val result = runner.run(listOf("networksetup", "-removepreferredwirelessnetwork", iface, ssid))
        return if (result.ok) Unit.asSuccess()
        else bridgeFailure(BridgeErrorCode.IO_ERROR, "networksetup removepreferredwirelessnetwork failed", result.stderr.trim())
    }
}

/** Pure macOS parsers. */
object MacosParser {

    fun parseHardwarePorts(output: String, sourceTool: String = "networksetup"): List<WifiInterface> {
        val interfaces = ArrayList<WifiInterface>()
        var port: String? = null
        var device: String? = null
        var mac: String? = null
        fun flush() {
            val d = device ?: return
            if (port?.contains("Wi-Fi", true) == true || port?.contains("AirPort", true) == true) {
                interfaces.add(
                    WifiInterface(
                        name = d,
                        mac = Identifiers.normalizeMac(mac),
                        type = InterfaceType.STATION,
                        state = InterfaceState.UNKNOWN,
                        sourceTool = sourceTool
                    )
                )
            }
            port = null; device = null; mac = null
        }
        for (line in output.lineSequence()) {
            val trimmed = line.trim()
            when {
                trimmed.startsWith("Hardware Port:") -> { flush(); port = trimmed.substringAfter(':').trim() }
                trimmed.startsWith("Device:") -> device = trimmed.substringAfter(':').trim()
                trimmed.startsWith("Ethernet Address:") -> mac = trimmed.substringAfter(':').trim()
            }
        }
        flush()
        return interfaces
    }

    fun parseAirportNetwork(output: String, iface: String, sourceTool: String = "networksetup"): ConnectionInfo? {
        val trimmed = output.trim()
        if (trimmed.contains("not associated", true)) {
            return ConnectionInfo(interfaceName = iface, connected = false, sourceTool = sourceTool)
        }
        val ssid = Regex("Current Wi-Fi Network: (.+)").find(trimmed)?.groupValues?.get(1)?.trim()
            ?: return null
        return ConnectionInfo(interfaceName = iface, ssid = ssid, connected = true, sourceTool = sourceTool)
    }

    fun parseAirportPower(output: String): RadioState {
        val trimmed = output.trim()
        return when {
            trimmed.endsWith(": On", true) -> RadioState.ENABLED
            trimmed.endsWith(": Off", true) -> RadioState.DISABLED
            else -> RadioState.UNKNOWN
        }
    }

    fun parseAirportScan(output: String, sourceTool: String = "networksetup"): List<WifiNetwork> {
        val networks = ArrayList<WifiNetwork>()
        for (line in output.lineSequence()) {
            if (line.isBlank() || line.trim().startsWith("SSID")) continue
            // Fixed-width-ish columns: SSID BSSID RSSI CHANNEL HT CC SECURITY
            val match = Regex("^\\s*(.*?)\\s+([0-9a-fA-F:]{17})\\s+(-?\\d+)\\s+(\\d+)\\s+(\\S+)\\s+(\\S+)\\s+(.*)$")
                .find(line) ?: continue
            val ssid = match.groupValues[1].trim()
            val bssid = match.groupValues[2]
            val rssi = match.groupValues[3].toIntOrNull()
            val channel = match.groupValues[4].toIntOrNull()
            val securityRaw = match.groupValues[7].trim()
            networks.add(
                WifiNetwork(
                    ssid = ssid,
                    bssid = Identifiers.normalizeMac(bssid),
                    security = SecurityClassifier.fromAirport(securityRaw),
                    frequencyMhz = channel?.let { channelToFreq(it) },
                    signal = SignalQuality(rssiDbm = rssi),
                    capabilities = listOf(securityRaw),
                    sourceTool = sourceTool
                )
            )
        }
        return networks
    }

    fun parsePreferredNetworks(output: String, sourceTool: String = "networksetup"): List<SavedNetwork> {
        val saved = ArrayList<SavedNetwork>()
        for (line in output.lineSequence()) {
            val trimmed = line.trim()
            if (trimmed.isEmpty() || trimmed.startsWith("Preferred networks", true)) continue
            saved.add(SavedNetwork(id = trimmed, ssid = trimmed, sourceTool = sourceTool))
        }
        return saved
    }

    private fun channelToFreq(channel: Int): Int? = when (channel) {
        in 1..13 -> 2407 + channel * 5
        14 -> 2484
        in 32..177 -> 5000 + channel * 5
        else -> null
    }
}
