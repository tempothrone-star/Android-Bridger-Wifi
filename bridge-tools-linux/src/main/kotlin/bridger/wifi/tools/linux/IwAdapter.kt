package bridger.wifi.tools.linux

import bridger.wifi.core.*
import bridger.wifi.exec.*

/**
 * nl80211 bridge via `iw` — authoritative scanning, association details and
 * interface inventory on modern Linux kernels. Connection support is limited
 * to open/WEP networks (WPA requires a supplicant); the dispatcher routes
 * secured connections to nmcli/iwctl/wpa_cli instead.
 */
class IwAdapter(
    private val runner: ProcessRunner = ProcessRunner(useSudo = true),
    private val defaultInterface: String? = null
) : BaseWifiToolAdapter() {

    override val descriptor = ToolDescriptor(
        id = "iw",
        displayName = "iw (nl80211)",
        family = "nl80211",
        platforms = setOf(Platform.LINUX),
        capabilities = setOf(
            Capability.SCAN, Capability.CONNECT, Capability.DISCONNECT,
            Capability.STATUS, Capability.INTERFACES, Capability.SIGNAL
        ),
        executable = "iw",
        priority = 80,
        notes = "Kernel-level scanning; connecting is limited to open/WEP networks."
    )

    override fun probe(): ToolAvailability {
        val t0 = System.nanoTime()
        val path = runner.which("iw")
            ?: return ToolAvailability(descriptor, false, reason = "iw not found on PATH",
                probeDurationMs = (System.nanoTime() - t0) / 1_000_000)
        val version = runner.run(listOf("iw", "--version"), timeoutMs = 5_000)
        val versionString = if (version.ok) Regex("iw version\\s+([\\w.]+)").find(version.stdout)?.groupValues?.get(1) else null
        return ToolAvailability(
            descriptor, version.ok, versionString, path,
            reason = if (version.ok) null else "iw not usable",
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
            ?: return bridgeFailure(BridgeErrorCode.NOT_FOUND, "no WiFi interface found for iw scan")
        val result = runner.run(listOf("iw", "dev", iface, "scan"), timeoutMs = request.timeoutMs)
        if (!result.ok) {
            val detail = result.stderr.trim()
            val code = when {
                result.timedOut -> BridgeErrorCode.TIMEOUT
                "operation not permitted" in detail.lowercase() -> BridgeErrorCode.PERMISSION_DENIED
                "network is down" in detail.lowercase() -> BridgeErrorCode.IO_ERROR
                else -> BridgeErrorCode.IO_ERROR
            }
            return bridgeFailure(code, "iw scan failed on $iface", detail.ifEmpty { "exit ${result.exitCode}" })
        }
        return ScanOutcome(
            networks = IwParser.parseScan(result.stdout, iface, descriptor.id),
            sourceTools = listOf(descriptor.id),
            durationMs = (System.nanoTime() - t0) / 1_000_000
        ).asSuccess()
    }

    override fun connect(request: ConnectionRequest): BridgeResult<ConnectionInfo> {
        if (request.security != SecurityType.OPEN && request.security != SecurityType.UNKNOWN && request.passphrase != null) {
            return bridgeFailure(
                BridgeErrorCode.UNSUPPORTED,
                "iw cannot join WPA/WPA2/WPA3 networks directly",
                "use nmcli, iwctl or wpa_cli for secured networks"
            )
        }
        val iface = resolveInterface(request.interfaceName)
            ?: return bridgeFailure(BridgeErrorCode.NOT_FOUND, "no WiFi interface found")
        val cmd = mutableListOf("iw", "dev", iface, "connect", request.ssid)
        val bssid = request.bssid
        if (bssid != null) cmd += bssid
        val result = runner.run(cmd, timeoutMs = request.timeoutMs)
        if (!result.ok) return bridgeFailure(BridgeErrorCode.IO_ERROR, "iw connect failed", result.stderr.trim())
        val conn = connection(iface)
        return when (conn) {
            is BridgeResult.Success -> (conn.value ?: ConnectionInfo(interfaceName = iface, ssid = request.ssid, connected = true, sourceTool = descriptor.id)).asSuccess()
            is BridgeResult.Failure -> conn
        }
    }

    override fun disconnect(interfaceName: String?): BridgeResult<Unit> {
        val iface = resolveInterface(interfaceName)
            ?: return bridgeFailure(BridgeErrorCode.NOT_FOUND, "no WiFi interface found")
        val result = runner.run(listOf("iw", "dev", iface, "disconnect"))
        return if (result.ok) Unit.asSuccess()
        else bridgeFailure(BridgeErrorCode.IO_ERROR, "iw disconnect failed", result.stderr.trim())
    }

    override fun connection(interfaceName: String?): BridgeResult<ConnectionInfo?> {
        val iface = resolveInterface(interfaceName)
            ?: return bridgeFailure(BridgeErrorCode.NOT_FOUND, "no WiFi interface found")
        val result = runner.run(listOf("iw", "dev", iface, "link"), timeoutMs = 8_000)
        if (!result.ok) return bridgeFailure(BridgeErrorCode.IO_ERROR, "iw link failed", result.stderr.trim())
        return IwParser.parseLink(result.stdout, iface, descriptor.id).asSuccess()
    }

    override fun interfaces(): BridgeResult<List<WifiInterface>> {
        val result = runner.run(listOf("iw", "dev"), timeoutMs = 8_000)
        if (!result.ok) return bridgeFailure(BridgeErrorCode.IO_ERROR, "iw dev failed", result.stderr.trim())
        return IwParser.parseDev(result.stdout, descriptor.id).asSuccess()
    }

    override fun signal(interfaceName: String?): BridgeResult<SignalQuality?> {
        val conn = connection(interfaceName)
        return when (conn) {
            is BridgeResult.Success -> conn.value?.signal.asSuccess()
            is BridgeResult.Failure -> conn
        }
    }
}

/** Pure `iw` output parsers. */
object IwParser {

    fun parseDev(output: String, sourceTool: String = "iw"): List<WifiInterface> {
        val interfaces = ArrayList<WifiInterface>()
        var current: MutableMap<String, String>? = null
        var name: String? = null
        fun flush() {
            val n = name ?: return
            val m = current ?: return
            interfaces.add(
                WifiInterface(
                    name = n,
                    mac = Identifiers.normalizeMac(m["addr"]),
                    type = when (m["type"]) {
                        "managed" -> InterfaceType.STATION
                        "AP" -> InterfaceType.AP
                        "monitor" -> InterfaceType.MONITOR
                        "mesh" -> InterfaceType.MESH
                        "P2P-client", "P2P-GO" -> InterfaceType.P2P
                        else -> InterfaceType.UNKNOWN
                    },
                    state = InterfaceState.UNKNOWN,
                    sourceTool = sourceTool
                )
            )
        }
        for (raw in output.lineSequence()) {
            val line = raw.trim()
            when {
                line.startsWith("Interface ") -> {
                    flush()
                    name = line.removePrefix("Interface ").trim()
                    current = HashMap()
                }
                line.startsWith("phy#") -> { /* phy header */ }
                current != null && line.startsWith("addr ") -> current!!["addr"] = line.removePrefix("addr ").trim()
                current != null && line.startsWith("type ") -> current!!["type"] = line.removePrefix("type ").trim()
                current != null && line.startsWith("ssid ") -> current!!["ssid"] = line.removePrefix("ssid ").trim()
                current != null && ':' in line -> {
                    val key = line.substringBefore(':').trim()
                    val value = line.substringAfter(':').trim()
                    current!![key] = value
                }
            }
        }
        flush()
        return interfaces
    }

    fun parseLink(output: String, iface: String, sourceTool: String = "iw"): ConnectionInfo? {
        if (output.trim().startsWith("Not connected")) return null
        val bssid = Regex("Connected to ([0-9a-fA-F:]{17})").find(output)?.groupValues?.get(1)
        var ssid: String? = null
        var freq: Int? = null
        var rssi: Int? = null
        var rxRate: Double? = null
        var txRate: Double? = null
        for (raw in output.lineSequence()) {
            val line = raw.trim()
            when {
                line.startsWith("SSID:") -> ssid = line.removePrefix("SSID:").trim()
                line.startsWith("freq:") -> freq = line.removePrefix("freq:").trim().toIntOrNull()
                line.startsWith("signal:") -> rssi = TextParse.firstInt(line)
                line.startsWith("rx bitrate:") -> rxRate = TextParse.firstDouble(line)
                line.startsWith("tx bitrate:") -> txRate = TextParse.firstDouble(line)
            }
        }
        if (bssid == null && ssid == null) return null
        return ConnectionInfo(
            interfaceName = iface,
            ssid = ssid,
            bssid = Identifiers.normalizeMac(bssid),
            frequencyMhz = freq,
            signal = SignalQuality(rssiDbm = rssi, rxBitrateMbps = rxRate, txBitrateMbps = txRate),
            connected = true,
            sourceTool = sourceTool
        )
    }

    fun parseScan(output: String, iface: String, sourceTool: String = "iw"): List<WifiNetwork> {
        val networks = ArrayList<WifiNetwork>()
        // Split into BSS blocks.
        val blocks = ArrayList<String>()
        val current = StringBuilder()
        for (line in output.lineSequence()) {
            if (line.startsWith("BSS ")) {
                if (current.isNotEmpty()) blocks.add(current.toString())
                current.setLength(0)
            }
            current.appendLine(line)
        }
        if (current.isNotEmpty()) blocks.add(current.toString())

        for (block in blocks) {
            val header = block.lineSequence().firstOrNull { it.startsWith("BSS ") } ?: continue
            val bssid = Identifiers.normalizeMac(header.removePrefix("BSS ").substringBefore('(').trim())
            var ssid: String? = null
            var freq: Int? = null
            var rssi: Double? = null
            var hasRsn = false
            var hasWpa = false
            var rsnAuth = ""
            var wpaAuth = ""
            var privacy = false
            var inRsn = false
            var inWpa = false
            for (raw in block.lineSequence()) {
                val line = raw.trim()
                when {
                    line.startsWith("SSID:") -> ssid = Identifiers.unescapeSsid(line.removePrefix("SSID:").trim())
                    line.startsWith("freq:") -> freq = line.removePrefix("freq:").trim().toIntOrNull()
                    line.startsWith("signal:") -> rssi = TextParse.firstDouble(line)
                    line.startsWith("capability:") -> privacy = "Privacy" in line
                    line.startsWith("RSN:") -> { hasRsn = true; inRsn = true; inWpa = false }
                    line.startsWith("WPA:") -> { hasWpa = true; inWpa = true; inRsn = false }
                    line.startsWith("* Authentication suites:") -> {
                        val suites = line.substringAfter(':').trim()
                        if (inRsn) rsnAuth = suites
                        if (inWpa) wpaAuth = suites
                    }
                }
            }
            val security = classifyIwSecurity(hasRsn, hasWpa, rsnAuth, wpaAuth, privacy)
            val caps = buildList {
                if (hasRsn) add("RSN")
                if (hasWpa) add("WPA")
                if (privacy) add("Privacy")
            }
            networks.add(
                WifiNetwork(
                    ssid = ssid ?: "",
                    bssid = bssid,
                    security = security,
                    frequencyMhz = freq,
                    signal = SignalQuality(rssiDbm = rssi?.toInt()),
                    capabilities = caps,
                    sourceTool = sourceTool
                )
            )
        }
        return networks
    }

    private fun classifyIwSecurity(rsn: Boolean, wpa: Boolean, rsnAuth: String, wpaAuth: String, privacy: Boolean): SecurityType {
        val auth = (rsnAuth + " " + wpaAuth).uppercase()
        val enterprise = "EAP" in auth || "802.1X" in auth
        return when {
            "SAE" in auth -> SecurityType.WPA3_SAE
            enterprise && rsn -> SecurityType.WPA2_EAP
            enterprise -> SecurityType.WPA_EAP
            rsn -> SecurityType.WPA2_PSK
            wpa -> SecurityType.WPA_PSK
            privacy -> SecurityType.WEP
            else -> SecurityType.OPEN
        }
    }
}
