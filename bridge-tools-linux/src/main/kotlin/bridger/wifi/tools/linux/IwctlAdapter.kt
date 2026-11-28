package bridger.wifi.tools.linux

import bridger.wifi.core.*
import bridger.wifi.exec.*

/**
 * iwd bridge via `iwctl` — the modern alternative to wpa_supplicant used by
 * several distributions. Full scan/connect/known-network support.
 */
class IwctlAdapter(
    private val runner: ProcessRunner = ProcessRunner(),
    private val defaultInterface: String? = null
) : BaseWifiToolAdapter() {

    override val descriptor = ToolDescriptor(
        id = "iwctl",
        displayName = "iwd (iwctl)",
        family = "iwd",
        platforms = setOf(Platform.LINUX),
        capabilities = setOf(
            Capability.SCAN, Capability.CONNECT, Capability.DISCONNECT, Capability.STATUS,
            Capability.INTERFACES, Capability.SIGNAL, Capability.SAVED_NETWORKS, Capability.FORGET_NETWORK
        ),
        executable = "iwctl",
        priority = 90,
        notes = "Full-featured when iwd is the WiFi daemon."
    )

    override fun probe(): ToolAvailability {
        val t0 = System.nanoTime()
        val path = runner.which("iwctl")
            ?: return ToolAvailability(descriptor, false, reason = "iwctl not found on PATH",
                probeDurationMs = (System.nanoTime() - t0) / 1_000_000)
        val version = runner.run(listOf("iwctl", "--version"), timeoutMs = 5_000)
        val versionString = if (version.ok) Regex("([\\d.]+)").find(version.stdout)?.value else null
        // iwctl exists but iwd may not be running — check device list.
        val devices = runner.run(listOf("iwctl", "device", "list"), timeoutMs = 5_000)
        val available = version.ok && devices.ok
        return ToolAvailability(
            descriptor, available, versionString, path,
            reason = if (available) null else "iwctl present but iwd not reachable",
            probeDurationMs = (System.nanoTime() - t0) / 1_000_000
        )
    }

    private fun resolveInterface(requested: String?): String? =
        requested ?: defaultInterface ?: interfaces().let { r ->
            (r as? BridgeResult.Success)?.value?.firstOrNull()?.name
        }

    override fun scan(request: ScanRequest): BridgeResult<ScanOutcome> {
        val t0 = System.nanoTime()
        val iface = resolveInterface(request.interfaceName)
            ?: return bridgeFailure(BridgeErrorCode.NOT_FOUND, "no station found for iwctl")
        if (request.rescan) {
            val scan = runner.run(listOf("iwctl", "station", iface, "scan"), timeoutMs = request.timeoutMs)
            if (!scan.ok && !scan.stderr.contains("already", true)) {
                return bridgeFailure(BridgeErrorCode.IO_ERROR, "iwctl scan failed", scan.stderr.trim())
            }
        }
        val result = runner.run(listOf("iwctl", "station", iface, "get-networks"), timeoutMs = request.timeoutMs)
        if (!result.ok) return bridgeFailure(BridgeErrorCode.IO_ERROR, "iwctl get-networks failed", result.stderr.trim())
        return ScanOutcome(
            networks = IwctlParser.parseNetworks(result.stdout, descriptor.id),
            sourceTools = listOf(descriptor.id),
            durationMs = (System.nanoTime() - t0) / 1_000_000
        ).asSuccess()
    }

    override fun connect(request: ConnectionRequest): BridgeResult<ConnectionInfo> {
        val iface = resolveInterface(request.interfaceName)
            ?: return bridgeFailure(BridgeErrorCode.NOT_FOUND, "no station found for iwctl")
        val cmd = mutableListOf<String>()
        val passphrase = request.passphrase
        if (!passphrase.isNullOrEmpty()) cmd += listOf("--passphrase", passphrase)
        cmd += listOf("station", iface, "connect", request.ssid)
        val result = runner.run(listOf("iwctl") + cmd, timeoutMs = request.timeoutMs)
        if (!result.ok) return bridgeFailure(BridgeErrorCode.IO_ERROR, "iwctl connect failed", result.stderr.trim())
        val conn = connection(iface)
        return when (conn) {
            is BridgeResult.Success -> (conn.value ?: ConnectionInfo(interfaceName = iface, ssid = request.ssid, connected = true, sourceTool = descriptor.id)).asSuccess()
            is BridgeResult.Failure -> conn
        }
    }

    override fun disconnect(interfaceName: String?): BridgeResult<Unit> {
        val iface = resolveInterface(interfaceName)
            ?: return bridgeFailure(BridgeErrorCode.NOT_FOUND, "no station found for iwctl")
        val result = runner.run(listOf("iwctl", "station", iface, "disconnect"))
        return if (result.ok) Unit.asSuccess()
        else bridgeFailure(BridgeErrorCode.IO_ERROR, "iwctl disconnect failed", result.stderr.trim())
    }

    override fun connection(interfaceName: String?): BridgeResult<ConnectionInfo?> {
        val iface = resolveInterface(interfaceName)
            ?: return bridgeFailure(BridgeErrorCode.NOT_FOUND, "no station found for iwctl")
        val result = runner.run(listOf("iwctl", "station", iface, "show"), timeoutMs = 8_000)
        if (!result.ok) return bridgeFailure(BridgeErrorCode.IO_ERROR, "iwctl station show failed", result.stderr.trim())
        return IwctlParser.parseStationShow(result.stdout, iface, descriptor.id).asSuccess()
    }

    override fun interfaces(): BridgeResult<List<WifiInterface>> {
        val result = runner.run(listOf("iwctl", "device", "list"), timeoutMs = 8_000)
        if (!result.ok) return bridgeFailure(BridgeErrorCode.IO_ERROR, "iwctl device list failed", result.stderr.trim())
        return IwctlParser.parseDeviceList(result.stdout, descriptor.id).asSuccess()
    }

    override fun signal(interfaceName: String?): BridgeResult<SignalQuality?> {
        val conn = connection(interfaceName)
        return when (conn) {
            is BridgeResult.Success -> conn.value?.signal.asSuccess()
            is BridgeResult.Failure -> conn
        }
    }

    override fun savedNetworks(): BridgeResult<List<SavedNetwork>> {
        val result = runner.run(listOf("iwctl", "known-networks", "list"), timeoutMs = 8_000)
        if (!result.ok) return bridgeFailure(BridgeErrorCode.IO_ERROR, "iwctl known-networks failed", result.stderr.trim())
        return IwctlParser.parseKnownNetworks(result.stdout, descriptor.id).asSuccess()
    }

    override fun forgetNetwork(ssid: String): BridgeResult<Unit> {
        val result = runner.run(listOf("iwctl", "known-networks", ssid, "forget"))
        return if (result.ok) Unit.asSuccess()
        else bridgeFailure(BridgeErrorCode.IO_ERROR, "iwctl forget failed", result.stderr.trim())
    }
}

/** Pure iwctl parsers (ANSI-stripped, column-aware). */
object IwctlParser {

    fun parseDeviceList(output: String, sourceTool: String = "iwctl"): List<WifiInterface> {
        val interfaces = ArrayList<WifiInterface>()
        for (raw in TextParse.stripAnsi(output).lineSequence()) {
            val line = raw.trim()
            if (line.isEmpty() || line.startsWith("Name") || line.startsWith("Devices") || line.startsWith("----")) continue
            val parts = line.split(Regex("\\s{2,}")).filter { it.isNotBlank() }
            if (parts.size < 2) continue
            val name = parts[0]
            if (!name.matches(Regex("^[a-zA-Z0-9._-]+$"))) continue
            val mac = Identifiers.normalizeMac(parts[1])
            val powered = parts.getOrNull(2)?.equals("on", true) ?: false
            val mode = parts.getOrNull(4)
            interfaces.add(
                WifiInterface(
                    name = name,
                    mac = mac,
                    type = when (mode) {
                        "station" -> InterfaceType.STATION
                        "ap" -> InterfaceType.AP
                        "ad-hoc" -> InterfaceType.MESH
                        else -> InterfaceType.UNKNOWN
                    },
                    state = if (powered) InterfaceState.UP else InterfaceState.DOWN,
                    sourceTool = sourceTool
                )
            )
        }
        return interfaces
    }

    fun parseNetworks(output: String, sourceTool: String = "iwctl"): List<WifiNetwork> {
        val networks = ArrayList<WifiNetwork>()
        val clean = TextParse.stripAnsi(output)
        var inTable = false
        for (raw in clean.lineSequence()) {
            val line = raw.trimEnd()
            val trimmed = line.trim()
            if (trimmed.startsWith("Network name")) { inTable = true; continue }
            if (!inTable || trimmed.isEmpty()) continue
            if (trimmed.startsWith("Available networks") || trimmed.startsWith("----")) continue
            // Columns: name (may contain spaces) / security / signal stars.
            val parts = line.trim().split(Regex("\\s{2,}")).filter { it.isNotBlank() }
            if (parts.size < 2) continue
            val signalStars = parts.last()
            val securityRaw = parts[parts.size - 2]
            val ssid = parts.dropLast(2).joinToString("  ").ifEmpty { parts.first() }
            val stars = signalStars.count { it == '*' }
            val connected = trimmed.startsWith(">") || "*" in trimmed.substringBefore(securityRaw)
            networks.add(
                WifiNetwork(
                    ssid = ssid.removePrefix(">").trim(),
                    security = when (securityRaw.lowercase()) {
                        "open" -> SecurityType.OPEN
                        "psk" -> SecurityType.WPA2_PSK
                        "8021x", "802.1x" -> SecurityType.WPA2_EAP
                        "owe" -> SecurityType.OWE
                        "wep" -> SecurityType.WEP
                        else -> SecurityType.UNKNOWN
                    },
                    signal = if (stars > 0) SignalQuality(rssiDbm = starsToRssi(stars)) else null,
                    capabilities = listOf(securityRaw),
                    inUse = connected,
                    sourceTool = sourceTool
                )
            )
        }
        return networks
    }

    fun parseStationShow(output: String, iface: String, sourceTool: String = "iwctl"): ConnectionInfo? {
        val props = HashMap<String, String>()
        for (raw in TextParse.stripAnsi(output).lineSequence()) {
            val line = raw.trim()
            if (line.isEmpty() || line.startsWith("Station:") || line.startsWith("Settable")) continue
            val parts = line.split(Regex("\\s{2,}")).filter { it.isNotBlank() }
            if (parts.size >= 2) {
                val key = parts.dropLast(1).joinToString(" ")
                props[key] = parts.last()
            }
        }
        val state = props["State"] ?: return null
        val connected = state == "connected"
        if (!connected) return ConnectionInfo(interfaceName = iface, connected = false, sourceTool = sourceTool)
        val ssid = props["Connected network"]
        val ipv4 = props["IPv4 address"]
        val rssi = props["RSSI"]?.toIntOrNull()
        return ConnectionInfo(
            interfaceName = iface,
            ssid = ssid,
            signal = rssi?.let { SignalQuality(rssiDbm = it) },
            ipv4 = ipv4,
            connected = true,
            sourceTool = sourceTool
        )
    }

    fun parseKnownNetworks(output: String, sourceTool: String = "iwctl"): List<SavedNetwork> {
        val saved = ArrayList<SavedNetwork>()
        var inTable = false
        for (raw in TextParse.stripAnsi(output).lineSequence()) {
            val trimmed = raw.trim()
            if (trimmed.startsWith("Name")) { inTable = true; continue }
            if (!inTable || trimmed.isEmpty() || trimmed.startsWith("Known networks") || trimmed.startsWith("----")) continue
            val parts = trimmed.split(Regex("\\s{2,}")).filter { it.isNotBlank() }
            if (parts.size < 2) continue
            val ssid = parts[0]
            val security = when (parts[1].lowercase()) {
                "open" -> SecurityType.OPEN
                "psk" -> SecurityType.WPA2_PSK
                "8021x", "802.1x" -> SecurityType.WPA2_EAP
                else -> SecurityType.UNKNOWN
            }
            val auto = parts.last().equals("yes", true) || parts.getOrNull(3)?.equals("yes", true) ?: true
            saved.add(SavedNetwork(id = ssid, ssid = ssid, security = security, autoConnect = auto, sourceTool = sourceTool))
        }
        return saved
    }

    private fun starsToRssi(stars: Int): Int = when (stars) {
        4 -> -50
        3 -> -65
        2 -> -75
        else -> -85
    }
}
