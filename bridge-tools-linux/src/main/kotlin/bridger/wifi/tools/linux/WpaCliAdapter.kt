package bridger.wifi.tools.linux

import bridger.wifi.core.*
import bridger.wifi.exec.*

/**
 * wpa_supplicant bridge via `wpa_cli` — the universal Linux supplicant.
 * Works with any driver and supports open, WEP, WPA/WPA2-PSK and (via
 * pre-configured profiles) enterprise networks.
 */
class WpaCliAdapter(
    private val runner: ProcessRunner = ProcessRunner(useSudo = true),
    private val defaultInterface: String = "wlan0",
    private val controlInterfaceDir: String? = null
) : BaseWifiToolAdapter() {

    override val descriptor = ToolDescriptor(
        id = "wpa_cli",
        displayName = "wpa_supplicant (wpa_cli)",
        family = "wpa_supplicant",
        platforms = setOf(Platform.LINUX),
        capabilities = setOf(
            Capability.SCAN, Capability.CONNECT, Capability.DISCONNECT, Capability.STATUS,
            Capability.INTERFACES, Capability.SIGNAL, Capability.SAVED_NETWORKS, Capability.FORGET_NETWORK
        ),
        executable = "wpa_cli",
        priority = 70,
        notes = "Driver-agnostic supplicant control; needs access to the control socket."
    )

    private fun baseCmd(iface: String?): List<String> {
        val cmd = mutableListOf("wpa_cli")
        if (controlInterfaceDir != null) cmd += listOf("-p", controlInterfaceDir)
        cmd += listOf("-i", iface ?: defaultInterface)
        return cmd
    }

    override fun probe(): ToolAvailability {
        val t0 = System.nanoTime()
        val path = runner.which("wpa_cli")
            ?: return ToolAvailability(descriptor, false, reason = "wpa_cli not found on PATH",
                probeDurationMs = (System.nanoTime() - t0) / 1_000_000)
        val version = runner.run(listOf("wpa_cli", "-v"), timeoutMs = 5_000)
        val versionString = if (version.ok) Regex("v([\\d.]+)").find(version.stdout)?.groupValues?.get(1) else null
        val status = runner.run(baseCmd(null) + "status", timeoutMs = 5_000)
        val available = version.ok && status.ok
        return ToolAvailability(
            descriptor, available, versionString, path,
            reason = if (available) null else "wpa_cli present but supplicant not reachable on ${defaultInterface}",
            probeDurationMs = (System.nanoTime() - t0) / 1_000_000
        )
    }

    override fun scan(request: ScanRequest): BridgeResult<ScanOutcome> {
        val t0 = System.nanoTime()
        val iface = request.interfaceName ?: defaultInterface
        if (request.rescan) {
            val scan = runner.run(baseCmd(iface) + "scan", timeoutMs = request.timeoutMs)
            if (!scan.ok) return bridgeFailure(BridgeErrorCode.IO_ERROR, "wpa_cli scan trigger failed", scan.stderr.trim())
            // The supplicant scans asynchronously; poll for results.
            val deadline = System.currentTimeMillis() + minOf(request.timeoutMs, 12_000)
            while (System.currentTimeMillis() < deadline) {
                val results = runner.run(baseCmd(iface) + "scan_results", timeoutMs = 8_000)
                if (results.ok && results.stdout.lineSequence().count { it.isNotBlank() } > 1) break
                Thread.sleep(400)
            }
        }
        val results = runner.run(baseCmd(iface) + "scan_results", timeoutMs = 8_000)
        if (!results.ok) return bridgeFailure(BridgeErrorCode.IO_ERROR, "wpa_cli scan_results failed", results.stderr.trim())
        return ScanOutcome(
            networks = WpaCliParser.parseScanResults(results.stdout, descriptor.id),
            sourceTools = listOf(descriptor.id),
            durationMs = (System.nanoTime() - t0) / 1_000_000
        ).asSuccess()
    }

    override fun connect(request: ConnectionRequest): BridgeResult<ConnectionInfo> {
        val iface = request.interfaceName ?: defaultInterface
        val base = baseCmd(iface)
        // Reuse an existing profile when present.
        val existing = runner.run(base + "list_networks", timeoutMs = 8_000)
        val existingId = if (existing.ok) WpaCliParser.findNetworkId(existing.stdout, request.ssid) else null
        val networkId: String = if (existingId != null) {
            existingId
        } else {
            val add = runner.run(base + "add_network", timeoutMs = 8_000)
            if (!add.ok) return bridgeFailure(BridgeErrorCode.IO_ERROR, "wpa_cli add_network failed", add.stderr.trim())
            val id = add.stdout.trim().lineSequence().lastOrNull()?.trim()
                ?: return bridgeFailure(BridgeErrorCode.PARSE_ERROR, "wpa_cli add_network returned no id")
            val ssidResult = runner.run(base + listOf("set_network", id, "ssid", "\"${request.ssid}\""))
            if (!ssidResult.ok) return bridgeFailure(BridgeErrorCode.IO_ERROR, "wpa_cli set ssid failed", ssidResult.stderr.trim())
            if (!request.passphrase.isNullOrEmpty()) {
                val pskResult = runner.run(base + listOf("set_network", id, "psk", "\"${request.passphrase}\""))
                if (!pskResult.ok) return bridgeFailure(BridgeErrorCode.IO_ERROR, "wpa_cli set psk failed", pskResult.stderr.trim())
            } else {
                val openResult = runner.run(base + listOf("set_network", id, "key_mgmt", "NONE"))
                if (!openResult.ok) return bridgeFailure(BridgeErrorCode.IO_ERROR, "wpa_cli set key_mgmt failed", openResult.stderr.trim())
            }
            if (request.hidden) runner.run(base + listOf("set_network", id, "scan_ssid", "1"))
            runner.run(base + listOf("enable_network", id))
            id
        }
        val select = runner.run(base + listOf("select_network", networkId), timeoutMs = request.timeoutMs)
        if (!select.ok) return bridgeFailure(BridgeErrorCode.IO_ERROR, "wpa_cli select_network failed", select.stderr.trim())
        runner.run(base + "save_config")
        // Wait for association.
        val deadline = System.currentTimeMillis() + minOf(request.timeoutMs, 20_000)
        while (System.currentTimeMillis() < deadline) {
            val status = runner.run(base + "status", timeoutMs = 8_000)
            val info = if (status.ok) WpaCliParser.parseStatus(status.stdout, iface, descriptor.id) else null
            if (info?.connected == true && (info.ssid == null || info.ssid == request.ssid)) {
                return info.asSuccess()
            }
            Thread.sleep(500)
        }
        return bridgeFailure(BridgeErrorCode.TIMEOUT, "association with '${request.ssid}' did not complete in time")
    }

    override fun disconnect(interfaceName: String?): BridgeResult<Unit> {
        val result = runner.run(baseCmd(interfaceName) + "disconnect")
        return if (result.ok) Unit.asSuccess()
        else bridgeFailure(BridgeErrorCode.IO_ERROR, "wpa_cli disconnect failed", result.stderr.trim())
    }

    override fun connection(interfaceName: String?): BridgeResult<ConnectionInfo?> {
        val iface = interfaceName ?: defaultInterface
        val result = runner.run(baseCmd(iface) + "status", timeoutMs = 8_000)
        if (!result.ok) return bridgeFailure(BridgeErrorCode.IO_ERROR, "wpa_cli status failed", result.stderr.trim())
        return WpaCliParser.parseStatus(result.stdout, iface, descriptor.id).asSuccess()
    }

    override fun interfaces(): BridgeResult<List<WifiInterface>> {
        val result = runner.run(listOf("wpa_cli", "interface"), timeoutMs = 8_000)
        if (!result.ok) return bridgeFailure(BridgeErrorCode.IO_ERROR, "wpa_cli interface failed", result.stderr.trim())
        val names = result.stdout.lineSequence()
            .map { it.trim() }
            .filter { it.isNotEmpty() && !it.startsWith("Available interfaces") && !it.startsWith("Selected interface") }
            .map { WifiInterface(name = it, type = InterfaceType.STATION, sourceTool = descriptor.id) }
            .toList()
        return names.asSuccess()
    }

    override fun signal(interfaceName: String?): BridgeResult<SignalQuality?> {
        val conn = connection(interfaceName)
        return when (conn) {
            is BridgeResult.Success -> conn.value?.signal.asSuccess()
            is BridgeResult.Failure -> conn
        }
    }

    override fun savedNetworks(): BridgeResult<List<SavedNetwork>> {
        val result = runner.run(baseCmd(null) + "list_networks", timeoutMs = 8_000)
        if (!result.ok) return bridgeFailure(BridgeErrorCode.IO_ERROR, "wpa_cli list_networks failed", result.stderr.trim())
        return WpaCliParser.parseNetworks(result.stdout, descriptor.id).asSuccess()
    }

    override fun forgetNetwork(ssid: String): BridgeResult<Unit> {
        val base = baseCmd(null)
        val list = runner.run(base + "list_networks", timeoutMs = 8_000)
        val id = (if (list.ok) WpaCliParser.findNetworkId(list.stdout, ssid) else null)
            ?: return bridgeFailure(BridgeErrorCode.NOT_FOUND, "no saved network '$ssid'")
        val result = runner.run(base + listOf("remove_network", id))
        if (!result.ok) return bridgeFailure(BridgeErrorCode.IO_ERROR, "wpa_cli remove_network failed", result.stderr.trim())
        runner.run(base + "save_config")
        return Unit.asSuccess()
    }
}

/** Pure wpa_cli parsers. */
object WpaCliParser {

    fun parseStatus(output: String, iface: String, sourceTool: String = "wpa_cli"): ConnectionInfo {
        val props = HashMap<String, String>()
        for (line in output.lineSequence()) {
            val idx = line.indexOf('=')
            if (idx > 0) props[line.substring(0, idx).trim()] = line.substring(idx + 1).trim()
        }
        val state = props["wpa_state"] ?: "DISCONNECTED"
        val connected = state == "COMPLETED"
        val keyMgmt = props["key_mgmt"] ?: ""
        return ConnectionInfo(
            interfaceName = iface,
            ssid = props["ssid"],
            bssid = Identifiers.normalizeMac(props["bssid"]),
            frequencyMhz = props["freq"]?.toIntOrNull(),
            signal = SignalQuality(linkSpeedMbps = null),
            ipv4 = props["ip_address"],
            security = SecurityClassifier.fromCapabilities(keyMgmt),
            connected = connected,
            sourceTool = sourceTool
        )
    }

    fun parseScanResults(output: String, sourceTool: String = "wpa_cli"): List<WifiNetwork> {
        val networks = ArrayList<WifiNetwork>()
        for (line in output.lineSequence()) {
            if (line.isBlank() || line.startsWith("bssid /")) continue
            val f = line.split('\t')
            if (f.size < 5) continue
            val bssid = Identifiers.normalizeMac(f[0])
            val freq = f[1].trim().toIntOrNull()
            val level = f[2].trim().toIntOrNull()
            val flags = f[3].trim()
            val ssid = Identifiers.unescapeSsid(f[4].trim())
            networks.add(
                WifiNetwork(
                    ssid = ssid,
                    bssid = bssid,
                    security = SecurityClassifier.fromCapabilities(flags),
                    frequencyMhz = freq,
                    signal = SignalQuality(rssiDbm = level),
                    capabilities = listOf(flags),
                    inUse = "[CURRENT]" in flags,
                    sourceTool = sourceTool
                )
            )
        }
        return networks
    }

    fun parseNetworks(output: String, sourceTool: String = "wpa_cli"): List<SavedNetwork> {
        val saved = ArrayList<SavedNetwork>()
        for (line in output.lineSequence()) {
            if (line.isBlank() || line.startsWith("network id")) continue
            val f = line.split('\t')
            if (f.size < 2) continue
            val id = f[0].trim()
            val ssid = f[1].trim()
            val flags = f.getOrNull(3)?.trim() ?: ""
            saved.add(
                SavedNetwork(
                    id = id,
                    ssid = ssid,
                    security = if ("[DISABLED]" in flags) SecurityType.UNKNOWN else SecurityType.WPA2_PSK,
                    autoConnect = "[DISABLED]" !in flags,
                    sourceTool = sourceTool
                )
            )
        }
        return saved
    }

    fun findNetworkId(listOutput: String, ssid: String): String? {
        for (line in listOutput.lineSequence()) {
            if (line.isBlank() || line.startsWith("network id")) continue
            val f = line.split('\t')
            if (f.size >= 2 && f[1].trim() == ssid) return f[0].trim()
        }
        return null
    }
}
