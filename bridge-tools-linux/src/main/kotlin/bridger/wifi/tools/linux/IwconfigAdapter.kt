package bridger.wifi.tools.linux

import bridger.wifi.core.*
import bridger.wifi.exec.*

/**
 * Legacy wireless-tools bridge (`iwconfig` + `iwlist`). Still the only option
 * on older kernels/drivers without nl80211 support. Connecting is limited to
 * open/WEP; WPA needs a supplicant.
 */
class IwconfigAdapter(
    private val runner: ProcessRunner = ProcessRunner(useSudo = true),
    private val defaultInterface: String? = null
) : BaseWifiToolAdapter() {

    override val descriptor = ToolDescriptor(
        id = "iwconfig",
        displayName = "wireless-tools (iwconfig/iwlist)",
        family = "wireless-tools",
        platforms = setOf(Platform.LINUX),
        capabilities = setOf(
            Capability.SCAN, Capability.CONNECT, Capability.DISCONNECT,
            Capability.STATUS, Capability.INTERFACES, Capability.SIGNAL
        ),
        executable = "iwconfig",
        priority = 40,
        notes = "Legacy fallback for pre-nl80211 drivers; WPA joining requires wpa_supplicant."
    )

    override fun probe(): ToolAvailability {
        val t0 = System.nanoTime()
        val path = runner.which("iwconfig")
            ?: return ToolAvailability(descriptor, false, reason = "iwconfig not found on PATH",
                probeDurationMs = (System.nanoTime() - t0) / 1_000_000)
        val version = runner.run(listOf("iwconfig", "--version"), timeoutMs = 5_000)
        val versionString = if (version.ok) Regex("version\\s+(\\d+)").find(version.stdout)?.groupValues?.get(1) else null
        return ToolAvailability(
            descriptor, version.ok, versionString, path,
            reason = if (version.ok) null else "iwconfig not usable",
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
            ?: return bridgeFailure(BridgeErrorCode.NOT_FOUND, "no wireless interface for iwlist")
        val iwlist = runner.which("iwlist")
            ?: return bridgeFailure(BridgeErrorCode.TOOL_MISSING, "iwlist not found (wireless-tools incomplete)")
        val result = runner.run(listOf(iwlist, iface, "scan"), timeoutMs = request.timeoutMs)
        if (!result.ok) {
            val code = if ("operation not permitted" in result.stderr.lowercase())
                BridgeErrorCode.PERMISSION_DENIED else BridgeErrorCode.IO_ERROR
            return bridgeFailure(code, "iwlist scan failed", result.stderr.trim())
        }
        return ScanOutcome(
            networks = IwlistParser.parseScan(result.stdout, descriptor.id),
            sourceTools = listOf(descriptor.id),
            durationMs = (System.nanoTime() - t0) / 1_000_000
        ).asSuccess()
    }

    override fun connect(request: ConnectionRequest): BridgeResult<ConnectionInfo> {
        if (!request.passphrase.isNullOrEmpty() && request.security != SecurityType.WEP) {
            return bridgeFailure(
                BridgeErrorCode.UNSUPPORTED,
                "iwconfig cannot join WPA networks",
                "use wpa_cli, nmcli or iwctl"
            )
        }
        val iface = resolveInterface(request.interfaceName)
            ?: return bridgeFailure(BridgeErrorCode.NOT_FOUND, "no wireless interface")
        val cmd = mutableListOf("iwconfig", iface, "essid", request.ssid)
        val passphrase = request.passphrase
        if (request.security == SecurityType.WEP && !passphrase.isNullOrEmpty()) {
            cmd += listOf("key", passphrase)
        }
        val result = runner.run(cmd, timeoutMs = request.timeoutMs)
        if (!result.ok) return bridgeFailure(BridgeErrorCode.IO_ERROR, "iwconfig connect failed", result.stderr.trim())
        val conn = connection(iface)
        return when (conn) {
            is BridgeResult.Success -> (conn.value ?: ConnectionInfo(interfaceName = iface, ssid = request.ssid, connected = true, sourceTool = descriptor.id)).asSuccess()
            is BridgeResult.Failure -> conn
        }
    }

    override fun disconnect(interfaceName: String?): BridgeResult<Unit> {
        val iface = resolveInterface(interfaceName)
            ?: return bridgeFailure(BridgeErrorCode.NOT_FOUND, "no wireless interface")
        val result = runner.run(listOf("iwconfig", iface, "essid", "off"))
        return if (result.ok) Unit.asSuccess()
        else bridgeFailure(BridgeErrorCode.IO_ERROR, "iwconfig disconnect failed", result.stderr.trim())
    }

    override fun connection(interfaceName: String?): BridgeResult<ConnectionInfo?> {
        val result = runner.run(listOf("iwconfig"), timeoutMs = 8_000)
        if (!result.ok) return bridgeFailure(BridgeErrorCode.IO_ERROR, "iwconfig failed", result.stderr.trim())
        val blocks = IwconfigParser.parseBlocks(result.stdout, descriptor.id)
        val block = blocks.firstOrNull { interfaceName == null || it.interfaceName == interfaceName }
            ?: return null.asSuccess()
        return block.asSuccess()
    }

    override fun interfaces(): BridgeResult<List<WifiInterface>> {
        val result = runner.run(listOf("iwconfig"), timeoutMs = 8_000)
        if (!result.ok) return bridgeFailure(BridgeErrorCode.IO_ERROR, "iwconfig failed", result.stderr.trim())
        val ifaces = IwconfigParser.parseBlocks(result.stdout, descriptor.id).map {
            WifiInterface(
                name = it.interfaceName ?: "wlan0",
                mac = it.bssid, // AP mac is not the local mac; leave local mac null
                type = InterfaceType.STATION,
                state = if (it.connected) InterfaceState.UP else InterfaceState.DOWN,
                sourceTool = descriptor.id
            ).copy(mac = null)
        }
        return ifaces.asSuccess()
    }

    override fun signal(interfaceName: String?): BridgeResult<SignalQuality?> {
        val conn = connection(interfaceName)
        return when (conn) {
            is BridgeResult.Success -> conn.value?.signal.asSuccess()
            is BridgeResult.Failure -> conn
        }
    }
}

/** Pure iwconfig parsers. */
object IwconfigParser {

    fun parseBlocks(output: String, sourceTool: String = "iwconfig"): List<ConnectionInfo> {
        val blocks = ArrayList<ConnectionInfo>()
        val current = StringBuilder()
        var name: String? = null
        fun flush() {
            val n = name ?: return
            val text = current.toString()
            if ("no wireless extensions" in text) return
            blocks.add(parseBlock(n, text, sourceTool))
        }
        for (line in output.lineSequence()) {
            if (!line.startsWith(" ") && !line.startsWith("\t") && line.isNotBlank()) {
                flush()
                name = line.trim().split(Regex("\\s+")).firstOrNull()
                current.setLength(0)
            }
            current.appendLine(line)
        }
        flush()
        return blocks
    }

    private fun parseBlock(name: String, text: String, sourceTool: String): ConnectionInfo {
        val essid = Regex("ESSID:\"([^\"]*)\"").find(text)?.groupValues?.get(1)
            ?: Regex("ESSID:(\\S+)").find(text)?.groupValues?.get(1)?.takeIf { it != "off/any" }
        val ap = Regex("Access Point: ([0-9A-Fa-f:]{17})").find(text)?.groupValues?.get(1)
        val freqGhz = Regex("Frequency:([\\d.]+) GHz").find(text)?.groupValues?.get(1)?.toDoubleOrNull()
        val quality = Regex("Link Quality=(\\d+/\\d+)").find(text)?.groupValues?.get(1)
        val signal = Regex("Signal level=(-?\\d+) dBm").find(text)?.groupValues?.get(1)?.toIntOrNull()
        val bitrate = Regex("Bit Rate=([\\d.]+) Mb/s").find(text)?.groupValues?.get(1)?.toDoubleOrNull()
        val mode = Regex("Mode:(\\w+)").find(text)?.groupValues?.get(1)
        val connected = essid != null && essid.isNotEmpty() && ap != null &&
            !ap.equals("Not-Associated", true)
        return ConnectionInfo(
            interfaceName = name,
            ssid = essid?.takeIf { it.isNotEmpty() },
            bssid = Identifiers.normalizeMac(ap),
            frequencyMhz = freqGhz?.let { (it * 1000).toInt() },
            signal = SignalQuality(
                rssiDbm = signal,
                qualityPercent = TextParse.qualityToPercent(quality),
                linkSpeedMbps = bitrate?.toInt()
            ),
            connected = connected,
            sourceTool = sourceTool
        )
    }
}

/** Pure iwlist scan parsers. */
object IwlistParser {

    fun parseScan(output: String, sourceTool: String = "iwconfig"): List<WifiNetwork> {
        val networks = ArrayList<WifiNetwork>()
        val cells = ArrayList<String>()
        val current = StringBuilder()
        for (line in output.lineSequence()) {
            if (Regex("^\\s*Cell \\d+ - Address:").containsMatchIn(line)) {
                if (current.isNotEmpty()) cells.add(current.toString())
                current.setLength(0)
            }
            current.appendLine(line)
        }
        if (current.isNotEmpty()) cells.add(current.toString())

        for (cell in cells) {
            // Skip the "wlan0 Scan completed :" header block.
            if (!Regex("Cell \\d+ - Address:").containsMatchIn(cell)) continue
            val bssid = Regex("Address: ([0-9A-Fa-f:]{17})").find(cell)?.groupValues?.get(1)
            val ssid = Regex("ESSID:\"([^\"]*)\"").find(cell)?.groupValues?.get(1) ?: ""
            val channel = Regex("Channel:(\\d+)").find(cell)?.groupValues?.get(1)?.toIntOrNull()
            val freqGhz = Regex("Frequency:([\\d.]+) GHz").find(cell)?.groupValues?.get(1)?.toDoubleOrNull()
            val quality = Regex("Quality=(\\d+/\\d+)").find(cell)?.groupValues?.get(1)
            val signal = Regex("Signal level=(-?\\d+) dBm").find(cell)?.groupValues?.get(1)?.toIntOrNull()
            val encryption = Regex("Encryption key:(on|off)").find(cell)?.groupValues?.get(1) == "on"
            val wpa2 = "IEEE 802.11i/WPA2" in cell
            val wpa = Regex("IE: WPA Version").containsMatchIn(cell)
            val eap = "EAP" in cell
            val security = when {
                wpa2 && eap -> SecurityType.WPA2_EAP
                wpa2 -> SecurityType.WPA2_PSK
                wpa && eap -> SecurityType.WPA_EAP
                wpa -> SecurityType.WPA_PSK
                encryption -> SecurityType.WEP
                else -> SecurityType.OPEN
            }
            networks.add(
                WifiNetwork(
                    ssid = ssid,
                    bssid = Identifiers.normalizeMac(bssid),
                    security = security,
                    frequencyMhz = freqGhz?.let { (it * 1000).toInt() }
                        ?: channel?.let { if (it <= 14) 2407 + it * 5 else 5000 + it * 5 },
                    signal = SignalQuality(
                        rssiDbm = signal,
                        qualityPercent = TextParse.qualityToPercent(quality)
                    ),
                    capabilities = buildList {
                        if (wpa2) add("WPA2")
                        if (wpa) add("WPA")
                        if (encryption) add("encrypted")
                    },
                    sourceTool = sourceTool
                )
            )
        }
        return networks
    }
}
