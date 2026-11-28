package bridger.wifi.tools.linux

import bridger.wifi.core.*
import bridger.wifi.exec.*

/**
 * NetworkManager bridge via `nmcli` — the richest Linux backend: scanning,
 * connecting (PSK/EAP profiles), radio control and saved profiles.
 *
 * All parsing lives in [NmcliParser] (pure functions) so it is unit-tested
 * against captured tool output without needing NetworkManager installed.
 */
class NmcliAdapter(
    private val runner: ProcessRunner = ProcessRunner(),
    private val defaultInterface: String? = null
) : BaseWifiToolAdapter() {

    override val descriptor = ToolDescriptor(
        id = "nmcli",
        displayName = "NetworkManager (nmcli)",
        family = "NetworkManager",
        platforms = setOf(Platform.LINUX),
        capabilities = setOf(
            Capability.SCAN, Capability.CONNECT, Capability.DISCONNECT, Capability.STATUS,
            Capability.INTERFACES, Capability.SIGNAL, Capability.RADIO,
            Capability.SAVED_NETWORKS, Capability.FORGET_NETWORK
        ),
        executable = "nmcli",
        priority = 100,
        notes = "Preferred Linux backend when NetworkManager is running."
    )

    override fun probe(): ToolAvailability {
        val t0 = System.nanoTime()
        val path = runner.which("nmcli")
            ?: return ToolAvailability(descriptor, false, reason = "nmcli not found on PATH",
                probeDurationMs = (System.nanoTime() - t0) / 1_000_000)
        val version = runner.run(listOf("nmcli", "--version"), timeoutMs = 5_000)
        val versionString = if (version.ok) Regex("version\\s+([\\w.]+)").find(version.stdout)?.groupValues?.get(1) else null
        val available = version.ok
        return ToolAvailability(
            descriptor, available, versionString, path,
            reason = if (available) null else "nmcli present but not usable: ${version.stderr.trim().ifEmpty { "exit ${version.exitCode}" }}",
            probeDurationMs = (System.nanoTime() - t0) / 1_000_000
        )
    }

    override fun scan(request: ScanRequest): BridgeResult<ScanOutcome> {
        val t0 = System.nanoTime()
        val cmd = mutableListOf("nmcli", "-t", "-f",
            "IN-USE,BSSID,SSID,MODE,CHAN,FREQ,RATE,SIGNAL,BARS,SECURITY", "device", "wifi", "list")
        val scanIface = request.interfaceName
        if (scanIface != null) cmd += listOf("ifname", scanIface)
        cmd += listOf("--rescan", if (request.rescan) "yes" else "no")
        val result = runner.run(cmd, timeoutMs = request.timeoutMs)
        if (!result.ok) return commandFailure(result, "wifi scan")
        val networks = NmcliParser.parseWifiList(result.stdout, descriptor.id)
        return ScanOutcome(
            networks = networks,
            sourceTools = listOf(descriptor.id),
            durationMs = (System.nanoTime() - t0) / 1_000_000
        ).asSuccess()
    }

    override fun connect(request: ConnectionRequest): BridgeResult<ConnectionInfo> {
        val cmd = mutableListOf("nmcli", "device", "wifi", "connect", request.ssid)
        val passphrase = request.passphrase
        if (!passphrase.isNullOrEmpty()) cmd += listOf("password", passphrase)
        val iface = request.interfaceName ?: defaultInterface
        if (iface != null) cmd += listOf("ifname", iface)
        if (request.hidden) cmd += listOf("hidden", "yes")
        val bssid = request.bssid
        if (bssid != null) cmd += listOf("bssid", bssid)
        val result = runner.run(cmd, timeoutMs = request.timeoutMs)
        if (!result.ok) return commandFailure(result, "connect to '${request.ssid}'")
        val status = connection(iface)
        return when (status) {
            is BridgeResult.Success -> (status.value ?: ConnectionInfo(
                interfaceName = iface, ssid = request.ssid, connected = true, sourceTool = descriptor.id
            )).asSuccess()
            is BridgeResult.Failure -> status
        }
    }

    override fun disconnect(interfaceName: String?): BridgeResult<Unit> {
        val iface = interfaceName ?: defaultInterface ?: NmcliParser.firstWifiDevice(runner)
            ?: return bridgeFailure(BridgeErrorCode.NOT_FOUND, "no WiFi device found to disconnect")
        val result = runner.run(listOf("nmcli", "device", "disconnect", iface))
        return if (result.ok) Unit.asSuccess() else commandFailure(result, "disconnect $iface")
    }

    override fun connection(interfaceName: String?): BridgeResult<ConnectionInfo?> {
        val cmd = mutableListOf("nmcli", "-t", "-f",
            "IN-USE,BSSID,SSID,MODE,CHAN,FREQ,RATE,SIGNAL,BARS,SECURITY", "device", "wifi", "list")
        if (interfaceName != null) cmd += listOf("ifname", interfaceName)
        val result = runner.run(cmd + listOf("--rescan", "no"), timeoutMs = 10_000)
        if (!result.ok) return commandFailure(result, "connection status")
        val active = NmcliParser.parseWifiList(result.stdout, descriptor.id).firstOrNull { it.inUse }
            ?: return null.asSuccess()
        val iface = interfaceName ?: NmcliParser.firstWifiDevice(runner)
        val ipInfo = iface?.let { queryIpInfo(it) }
        return ConnectionInfo(
            interfaceName = iface,
            ssid = active.ssid,
            bssid = active.bssid,
            frequencyMhz = active.frequencyMhz,
            signal = active.signal,
            ipv4 = ipInfo?.first,
            gateway = ipInfo?.second,
            security = active.security,
            connected = true,
            sourceTool = descriptor.id
        ).asSuccess()
    }

    private fun queryIpInfo(iface: String): Pair<String?, String?>? {
        val result = runner.run(listOf("nmcli", "-t", "-f", "IP4.ADDRESS,IP4.GATEWAY", "device", "show", iface), timeoutMs = 8_000)
        if (!result.ok) return null
        return NmcliParser.parseIpInfo(result.stdout)
    }

    override fun interfaces(): BridgeResult<List<WifiInterface>> {
        val result = runner.run(listOf("nmcli", "-t", "-f", "DEVICE,TYPE,STATE,CONNECTION", "device", "status"))
        if (!result.ok) return commandFailure(result, "device status")
        return NmcliParser.parseDeviceStatus(result.stdout, descriptor.id).asSuccess()
    }

    override fun signal(interfaceName: String?): BridgeResult<SignalQuality?> {
        val conn = connection(interfaceName)
        return when (conn) {
            is BridgeResult.Success -> conn.value?.signal.asSuccess()
            is BridgeResult.Failure -> conn
        }
    }

    override fun radioState(): BridgeResult<RadioState> {
        val result = runner.run(listOf("nmcli", "radio", "wifi"), timeoutMs = 8_000)
        if (!result.ok) return commandFailure(result, "radio state")
        return NmcliParser.parseRadioState(result.stdout).asSuccess()
    }

    override fun setRadio(enabled: Boolean): BridgeResult<RadioState> {
        val result = runner.run(listOf("nmcli", "radio", "wifi", if (enabled) "on" else "off"))
        if (!result.ok) return commandFailure(result, "radio control")
        return radioState()
    }

    override fun savedNetworks(): BridgeResult<List<SavedNetwork>> {
        val result = runner.run(listOf("nmcli", "-t", "-f", "NAME,TYPE", "connection", "show"))
        if (!result.ok) return commandFailure(result, "saved networks")
        return NmcliParser.parseConnections(result.stdout, descriptor.id).asSuccess()
    }

    override fun forgetNetwork(ssid: String): BridgeResult<Unit> {
        val result = runner.run(listOf("nmcli", "connection", "delete", "id", ssid))
        return if (result.ok) Unit.asSuccess() else commandFailure(result, "forget '$ssid'")
    }

    private fun <T> commandFailure(result: ExecResult, operation: String): BridgeResult<T> {
        val detail = result.stderr.trim().ifEmpty { result.stdout.trim() }
        val code = when {
            result.timedOut -> BridgeErrorCode.TIMEOUT
            "not authorized" in detail.lowercase() || "permission" in detail.lowercase() -> BridgeErrorCode.PERMISSION_DENIED
            "no network with ssid" in detail.lowercase() || "could not find" in detail.lowercase() -> BridgeErrorCode.NOT_FOUND
            else -> BridgeErrorCode.IO_ERROR
        }
        return bridgeFailure(code, "nmcli $operation failed", detail.ifEmpty { "exit ${result.exitCode}" })
    }
}

/** Pure nmcli output parsers — exercised by fixture-based unit tests. */
object NmcliParser {

    fun parseWifiList(output: String, sourceTool: String = "nmcli"): List<WifiNetwork> {
        val networks = ArrayList<WifiNetwork>()
        for (line in output.lineSequence()) {
            if (line.isBlank()) continue
            val f = TextParse.splitTerse(line)
            if (f.size < 10) continue
            val inUse = f[0].trim() == "*"
            val bssid = Identifiers.normalizeMac(Identifiers.unescapeSsid(f[1]))
            val ssid = Identifiers.unescapeSsid(f[2])
            if (ssid.isEmpty() && bssid == null) continue
            val freq = f[5].trim().toIntOrNull() ?: channelToFreq(f[4].trim().toIntOrNull())
            val rate = TextParse.firstInt(f[6])
            val signalPercent = f[7].trim().toIntOrNull()
            networks.add(
                WifiNetwork(
                    ssid = ssid,
                    bssid = bssid,
                    security = SecurityClassifier.fromNmcli(f[9]),
                    frequencyMhz = freq,
                    signal = SignalQuality(
                        qualityPercent = signalPercent,
                        linkSpeedMbps = rate
                    ),
                    capabilities = listOf(f[9].trim()),
                    inUse = inUse,
                    sourceTool = sourceTool
                )
            )
        }
        return networks
    }

    fun parseDeviceStatus(output: String, sourceTool: String = "nmcli"): List<WifiInterface> {
        val interfaces = ArrayList<WifiInterface>()
        for (line in output.lineSequence()) {
            if (line.isBlank()) continue
            val f = TextParse.splitTerse(line)
            if (f.size < 3) continue
            if (f[1].trim() != "wifi") continue
            interfaces.add(
                WifiInterface(
                    name = f[0].trim(),
                    state = when (f[2].trim()) {
                        "connected" -> InterfaceState.UP
                        "disconnected" -> InterfaceState.DOWN
                        "unavailable" -> InterfaceState.DOWN
                        else -> InterfaceState.UNKNOWN
                    },
                    type = InterfaceType.STATION,
                    sourceTool = sourceTool
                )
            )
        }
        return interfaces
    }

    fun parseIpInfo(output: String): Pair<String?, String?> {
        var address: String? = null
        var gateway: String? = null
        for (line in output.lineSequence()) {
            val idx = line.indexOf(':')
            if (idx <= 0) continue
            val key = line.substring(0, idx)
            val value = line.substring(idx + 1).trim()
            when {
                key.startsWith("IP4.ADDRESS") && address == null -> address = value.substringBefore('/')
                key == "IP4.GATEWAY" -> gateway = value
            }
        }
        return address to gateway
    }

    fun parseRadioState(output: String): RadioState =
        when (output.trim().lowercase()) {
            "enabled" -> RadioState.ENABLED
            "disabled" -> RadioState.DISABLED
            else -> RadioState.UNKNOWN
        }

    fun parseConnections(output: String, sourceTool: String = "nmcli"): List<SavedNetwork> {
        val saved = ArrayList<SavedNetwork>()
        for (line in output.lineSequence()) {
            if (line.isBlank()) continue
            val f = TextParse.splitTerse(line)
            if (f.size < 2) continue
            if (f[1].trim() != "802-11-wireless") continue
            val name = Identifiers.unescapeSsid(f[0])
            saved.add(SavedNetwork(id = name, ssid = name, sourceTool = sourceTool))
        }
        return saved
    }

    fun firstWifiDevice(runner: ProcessRunner): String? {
        val result = runner.run(listOf("nmcli", "-t", "-f", "DEVICE,TYPE", "device", "status"), timeoutMs = 8_000)
        if (!result.ok) return null
        for (line in result.stdout.lineSequence()) {
            val f = TextParse.splitTerse(line)
            if (f.size >= 2 && f[1].trim() == "wifi") return f[0].trim()
        }
        return null
    }

    private fun channelToFreq(channel: Int?): Int? = when (channel) {
        null -> null
        in 1..13 -> 2407 + channel * 5
        14 -> 2484
        in 32..177 -> 5000 + channel * 5
        else -> null
    }
}
