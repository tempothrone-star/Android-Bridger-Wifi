package bridger.wifi.tools.linux

import bridger.wifi.core.*
import bridger.wifi.exec.*

/**
 * ConnMan bridge via `connmanctl` — used on embedded Linux, automotive and
 * some desktops. Service identifiers embed hex-encoded SSIDs which we decode.
 * New secured networks need ConnMan's interactive agent for passphrases, so
 * connect is offered for open and already-known services.
 */
class ConnmanctlAdapter(
    private val runner: ProcessRunner = ProcessRunner()
) : BaseWifiToolAdapter() {

    override val descriptor = ToolDescriptor(
        id = "connmanctl",
        displayName = "ConnMan (connmanctl)",
        family = "ConnMan",
        platforms = setOf(Platform.LINUX),
        capabilities = setOf(
            Capability.SCAN, Capability.CONNECT, Capability.DISCONNECT, Capability.STATUS,
            Capability.INTERFACES, Capability.RADIO, Capability.SAVED_NETWORKS
        ),
        executable = "connmanctl",
        priority = 60,
        notes = "Connect works for open/known services; new secured networks need the ConnMan agent."
    )

    override fun probe(): ToolAvailability {
        val t0 = System.nanoTime()
        val path = runner.which("connmanctl")
            ?: return ToolAvailability(descriptor, false, reason = "connmanctl not found on PATH",
                probeDurationMs = (System.nanoTime() - t0) / 1_000_000)
        val services = runner.run(listOf("connmanctl", "services"), timeoutMs = 6_000)
        return ToolAvailability(
            descriptor, services.ok, null, path,
            reason = if (services.ok) null else "connman daemon not reachable",
            probeDurationMs = (System.nanoTime() - t0) / 1_000_000
        )
    }

    override fun scan(request: ScanRequest): BridgeResult<ScanOutcome> {
        val t0 = System.nanoTime()
        if (request.rescan) {
            val scan = runner.run(listOf("connmanctl", "scan", "wifi"), timeoutMs = request.timeoutMs)
            if (!scan.ok) return bridgeFailure(BridgeErrorCode.IO_ERROR, "connmanctl scan failed", scan.stderr.trim())
        }
        val services = runner.run(listOf("connmanctl", "services"), timeoutMs = 8_000)
        if (!services.ok) return bridgeFailure(BridgeErrorCode.IO_ERROR, "connmanctl services failed", services.stderr.trim())
        return ScanOutcome(
            networks = ConnmanctlParser.parseServices(services.stdout, descriptor.id),
            sourceTools = listOf(descriptor.id),
            durationMs = (System.nanoTime() - t0) / 1_000_000
        ).asSuccess()
    }

    override fun connect(request: ConnectionRequest): BridgeResult<ConnectionInfo> {
        if (!request.passphrase.isNullOrEmpty()) {
            return bridgeFailure(
                BridgeErrorCode.UNSUPPORTED,
                "connmanctl needs its interactive agent for new passphrase-protected networks",
                "use nmcli/iwctl/wpa_cli, or pre-provision the service in ConnMan"
            )
        }
        val services = runner.run(listOf("connmanctl", "services"), timeoutMs = 8_000)
        if (!services.ok) return bridgeFailure(BridgeErrorCode.IO_ERROR, "connmanctl services failed", services.stderr.trim())
        val serviceId = ConnmanctlParser.findServiceId(services.stdout, request.ssid)
            ?: return bridgeFailure(BridgeErrorCode.NOT_FOUND, "no ConnMan service for '${request.ssid}'")
        val result = runner.run(listOf("connmanctl", "connect", serviceId), timeoutMs = request.timeoutMs)
        if (!result.ok) return bridgeFailure(BridgeErrorCode.IO_ERROR, "connmanctl connect failed", result.stderr.trim())
        val status = connection(null)
        return when (status) {
            is BridgeResult.Success -> (status.value ?: ConnectionInfo(ssid = request.ssid, connected = true, sourceTool = descriptor.id)).asSuccess()
            is BridgeResult.Failure -> status
        }
    }

    override fun disconnect(interfaceName: String?): BridgeResult<Unit> {
        val services = runner.run(listOf("connmanctl", "services"), timeoutMs = 8_000)
        val serviceId = (if (services.ok) ConnmanctlParser.connectedServiceId(services.stdout) else null)
            ?: return bridgeFailure(BridgeErrorCode.NOT_FOUND, "no connected WiFi service")
        val result = runner.run(listOf("connmanctl", "disconnect", serviceId))
        return if (result.ok) Unit.asSuccess()
        else bridgeFailure(BridgeErrorCode.IO_ERROR, "connmanctl disconnect failed", result.stderr.trim())
    }

    override fun connection(interfaceName: String?): BridgeResult<ConnectionInfo?> {
        val services = runner.run(listOf("connmanctl", "services"), timeoutMs = 8_000)
        if (!services.ok) return bridgeFailure(BridgeErrorCode.IO_ERROR, "connmanctl services failed", services.stderr.trim())
        val info = ConnmanctlParser.connectedNetwork(services.stdout, descriptor.id)
            ?: return ConnectionInfo(connected = false, sourceTool = descriptor.id).asSuccess()
        val serviceId = ConnmanctlParser.connectedServiceId(services.stdout)
        if (serviceId != null) {
            val props = runner.run(listOf("connmanctl", "services", serviceId), timeoutMs = 8_000)
            if (props.ok) {
                val ipv4 = ConnmanctlParser.serviceProperty(props.stdout, "IPv4.Address")
                val gateway = ConnmanctlParser.serviceProperty(props.stdout, "IPv4.Gateway")
                return info.copy(ipv4 = ipv4, gateway = gateway).asSuccess()
            }
        }
        return info.asSuccess()
    }

    override fun interfaces(): BridgeResult<List<WifiInterface>> {
        val result = runner.run(listOf("connmanctl", "technologies"), timeoutMs = 8_000)
        if (!result.ok) return bridgeFailure(BridgeErrorCode.IO_ERROR, "connmanctl technologies failed", result.stderr.trim())
        return ConnmanctlParser.parseTechnologies(result.stdout, descriptor.id).asSuccess()
    }

    override fun radioState(): BridgeResult<RadioState> {
        val result = runner.run(listOf("connmanctl", "technologies"), timeoutMs = 8_000)
        if (!result.ok) return bridgeFailure(BridgeErrorCode.IO_ERROR, "connmanctl technologies failed", result.stderr.trim())
        return ConnmanctlParser.wifiPowered(result.stdout).asSuccess()
    }

    override fun setRadio(enabled: Boolean): BridgeResult<RadioState> {
        val result = runner.run(listOf("connmanctl", if (enabled) "enable" else "disable", "wifi"))
        if (!result.ok) return bridgeFailure(BridgeErrorCode.IO_ERROR, "connmanctl radio control failed", result.stderr.trim())
        return radioState()
    }

    override fun savedNetworks(): BridgeResult<List<SavedNetwork>> {
        val services = runner.run(listOf("connmanctl", "services"), timeoutMs = 8_000)
        if (!services.ok) return bridgeFailure(BridgeErrorCode.IO_ERROR, "connmanctl services failed", services.stderr.trim())
        return ConnmanctlParser.parseServices(services.stdout, descriptor.id)
            .filter { it.capabilities.contains("favorite") }
            .map { SavedNetwork(id = it.bssid ?: it.ssid, ssid = it.ssid, security = it.security, sourceTool = descriptor.id) }
            .asSuccess()
    }
}

/** Pure connmanctl parsers. */
object ConnmanctlParser {

    private val SERVICE_LINE = Regex("^([* ]?[A-Z ]{0,3})\\s+(.+?)\\s+(wifi_[0-9a-f_]+managed_\\w+|ethernet_\\w+)$")

    fun parseServices(output: String, sourceTool: String = "connmanctl"): List<WifiNetwork> {
        val networks = ArrayList<WifiNetwork>()
        for (raw in output.lineSequence()) {
            val line = raw.trimEnd()
            if (!line.contains("wifi_")) continue
            // Match against the untrimmed line: leading spaces are the
            // "no flags" prefix for non-connected services.
            val match = SERVICE_LINE.find(line) ?: continue
            val flags = match.groupValues[1]
            val name = match.groupValues[2].trim()
            val serviceId = match.groupValues[3]
            val decoded = decodeServiceId(serviceId)
            val security = when {
                serviceId.endsWith("_managed_psk") -> SecurityType.WPA2_PSK
                serviceId.endsWith("_managed_none") -> SecurityType.OPEN
                serviceId.endsWith("_managed_ieee8021x") -> SecurityType.WPA2_EAP
                serviceId.endsWith("_managed_wep") -> SecurityType.WEP
                else -> SecurityType.UNKNOWN
            }
            val connected = flags.startsWith("*") || "O" in flags || "R" in flags
            networks.add(
                WifiNetwork(
                    ssid = decoded?.second ?: name,
                    bssid = decoded?.first,
                    security = security,
                    capabilities = buildList {
                        add(serviceId.substringAfterLast("_managed_"))
                        if ("A" in flags) add("autoconnect")
                        if (flags.startsWith("*")) add("favorite")
                    },
                    inUse = connected,
                    sourceTool = sourceTool
                )
            )
        }
        return networks
    }

    /** wifi_<hex mac>_<hex ssid>_managed_<security> → (mac, ssid). */
    fun decodeServiceId(serviceId: String): Pair<String?, String?>? {
        val parts = serviceId.split('_')
        if (parts.size < 4 || parts[0] != "wifi") return null
        val macHex = parts[1]
        val ssidHex = parts[2]
        val mac = if (macHex.length == 12) {
            macHex.chunked(2).joinToString(":").uppercase()
        } else null
        val ssid = try {
            ssidHex.chunked(2).map { it.toInt(16).toByte() }.toByteArray().toString(Charsets.UTF_8)
        } catch (e: Exception) { null }
        return mac to ssid
    }

    fun findServiceId(output: String, ssid: String): String? {
        for (raw in output.lineSequence()) {
            val line = raw.trim()
            val id = line.split(Regex("\\s+")).lastOrNull { it.startsWith("wifi_") } ?: continue
            val decoded = decodeServiceId(id)
            if (decoded?.second == ssid) return id
        }
        return null
    }

    fun connectedServiceId(output: String): String? {
        for (raw in output.lineSequence()) {
            val line = raw.trim()
            if (!line.startsWith("*") || !line.contains("wifi_")) continue
            return line.split(Regex("\\s+")).lastOrNull { it.startsWith("wifi_") }
        }
        return null
    }

    fun connectedNetwork(output: String, sourceTool: String = "connmanctl"): ConnectionInfo? {
        val id = connectedServiceId(output) ?: return null
        val decoded = decodeServiceId(id)
        val security = when {
            id.endsWith("_managed_psk") -> SecurityType.WPA2_PSK
            id.endsWith("_managed_none") -> SecurityType.OPEN
            id.endsWith("_managed_ieee8021x") -> SecurityType.WPA2_EAP
            else -> SecurityType.UNKNOWN
        }
        return ConnectionInfo(
            ssid = decoded?.second,
            bssid = decoded?.first,
            security = security,
            connected = true,
            sourceTool = sourceTool
        )
    }

    fun parseTechnologies(output: String, sourceTool: String = "connmanctl"): List<WifiInterface> {
        val interfaces = ArrayList<WifiInterface>()
        var current: MutableMap<String, String>? = null
        var path: String? = null
        fun flush() {
            val m = current ?: return
            if (m["Type"] != "wifi") return
            interfaces.add(
                WifiInterface(
                    name = path?.substringAfterLast('/') ?: "wifi",
                    type = InterfaceType.STATION,
                    state = if (m["Powered"] == "True") InterfaceState.UP else InterfaceState.DOWN,
                    sourceTool = sourceTool
                )
            )
        }
        for (raw in output.lineSequence()) {
            val line = raw.trim()
            when {
                line.startsWith("/net/connman/technology/") -> {
                    flush()
                    path = line
                    current = HashMap()
                }
                '=' in line && current != null -> {
                    current!![line.substringBefore('=').trim()] = line.substringAfter('=').trim()
                }
            }
        }
        flush()
        return interfaces
    }

    fun serviceProperty(output: String, key: String): String? {
        for (raw in output.lineSequence()) {
            val line = raw.trim()
            if (line.startsWith("$key =")) return line.substringAfter('=').trim()
        }
        return null
    }

    fun wifiPowered(output: String): RadioState {
        var inWifi = false
        for (raw in output.lineSequence()) {
            val line = raw.trim()
            if (line.startsWith("/net/connman/technology/")) {
                inWifi = line.endsWith("/wifi")
                continue
            }
            if (inWifi && line.startsWith("Powered")) {
                return if (line.substringAfter('=').trim() == "True") RadioState.ENABLED else RadioState.DISABLED
            }
        }
        return RadioState.UNKNOWN
    }
}
