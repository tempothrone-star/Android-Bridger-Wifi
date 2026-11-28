package bridger.wifi.tools.desktop

import bridger.wifi.core.*
import bridger.wifi.exec.*
import java.io.File

/**
 * Windows WiFi bridge via `netsh wlan`. Supports scanning, profile-based
 * connecting (profiles are provisioned as XML when a passphrase is given),
 * disconnecting, radio control and profile management.
 *
 * Note: netsh output is localised on non-English Windows; the parsers expect
 * English column labels (documented limitation, same as most netsh wrappers).
 */
class NetshAdapter(
    private val runner: ProcessRunner = ProcessRunner()
) : BaseWifiToolAdapter() {

    override val descriptor = ToolDescriptor(
        id = "netsh",
        displayName = "Windows WLAN (netsh)",
        family = "netsh",
        platforms = setOf(Platform.WINDOWS),
        capabilities = setOf(
            Capability.SCAN, Capability.CONNECT, Capability.DISCONNECT, Capability.STATUS,
            Capability.INTERFACES, Capability.SIGNAL, Capability.RADIO,
            Capability.SAVED_NETWORKS, Capability.FORGET_NETWORK
        ),
        executable = "netsh",
        priority = 100,
        notes = "Native Windows WLAN API surface; profile XML provisioning for new networks."
    )

    private fun isWindows(): Boolean =
        System.getProperty("os.name", "").lowercase().contains("win")

    override fun probe(): ToolAvailability {
        val t0 = System.nanoTime()
        if (!isWindows()) {
            return ToolAvailability(descriptor, false, reason = "not running on Windows",
                probeDurationMs = (System.nanoTime() - t0) / 1_000_000)
        }
        val path = runner.which("netsh")
            ?: return ToolAvailability(descriptor, false, reason = "netsh not found",
                probeDurationMs = (System.nanoTime() - t0) / 1_000_000)
        val result = runner.run(listOf("netsh", "wlan", "show", "interfaces"), timeoutMs = 8_000)
        return ToolAvailability(
            descriptor, result.ok, null, path,
            reason = if (result.ok) null else "WLAN AutoConfig service not available",
            probeDurationMs = (System.nanoTime() - t0) / 1_000_000
        )
    }

    override fun scan(request: ScanRequest): BridgeResult<ScanOutcome> {
        val t0 = System.nanoTime()
        val result = runner.run(listOf("netsh", "wlan", "show", "networks", "mode=bssid"), timeoutMs = request.timeoutMs)
        if (!result.ok) return bridgeFailure(BridgeErrorCode.IO_ERROR, "netsh scan failed", result.stderr.trim())
        return ScanOutcome(
            networks = NetshParser.parseNetworks(result.stdout, descriptor.id),
            sourceTools = listOf(descriptor.id),
            durationMs = (System.nanoTime() - t0) / 1_000_000
        ).asSuccess()
    }

    override fun connect(request: ConnectionRequest): BridgeResult<ConnectionInfo> {
        val iface = request.interfaceName
        // Provision a profile when a passphrase is supplied.
        val passphrase = request.passphrase
        if (!passphrase.isNullOrEmpty()) {
            val xml = NetshParser.profileXml(request.ssid, passphrase, request.security)
            val temp = File.createTempFile("wifi-bridge-", ".xml")
            try {
                temp.writeText(xml)
                val add = runner.run(listOf("netsh", "wlan", "add", "profile", "filename=${temp.absolutePath}"))
                if (!add.ok) return bridgeFailure(BridgeErrorCode.IO_ERROR, "netsh add profile failed", add.stderr.trim())
            } finally {
                temp.delete() // never leave key material on disk
            }
        }
        val cmd = mutableListOf("netsh", "wlan", "connect", "name=${request.ssid}")
        if (iface != null) cmd += "interface=$iface"
        val result = runner.run(cmd, timeoutMs = request.timeoutMs)
        if (!result.ok) return bridgeFailure(BridgeErrorCode.IO_ERROR, "netsh connect failed", result.stderr.trim())
        val status = connection(iface)
        return when (status) {
            is BridgeResult.Success -> (status.value ?: ConnectionInfo(ssid = request.ssid, connected = true, sourceTool = descriptor.id)).asSuccess()
            is BridgeResult.Failure -> status
        }
    }

    override fun disconnect(interfaceName: String?): BridgeResult<Unit> {
        val cmd = mutableListOf("netsh", "wlan", "disconnect")
        if (interfaceName != null) cmd += "interface=$interfaceName"
        val result = runner.run(cmd)
        return if (result.ok) Unit.asSuccess()
        else bridgeFailure(BridgeErrorCode.IO_ERROR, "netsh disconnect failed", result.stderr.trim())
    }

    override fun connection(interfaceName: String?): BridgeResult<ConnectionInfo?> {
        val result = runner.run(listOf("netsh", "wlan", "show", "interfaces"), timeoutMs = 8_000)
        if (!result.ok) return bridgeFailure(BridgeErrorCode.IO_ERROR, "netsh show interfaces failed", result.stderr.trim())
        return NetshParser.parseInterfaces(result.stdout, descriptor.id)
            .firstOrNull { interfaceName == null || it.interfaceName == interfaceName }
            .asSuccess()
    }

    override fun interfaces(): BridgeResult<List<WifiInterface>> {
        val result = runner.run(listOf("netsh", "wlan", "show", "interfaces"), timeoutMs = 8_000)
        if (!result.ok) return bridgeFailure(BridgeErrorCode.IO_ERROR, "netsh show interfaces failed", result.stderr.trim())
        return NetshParser.parseInterfaces(result.stdout, descriptor.id).map {
            WifiInterface(
                name = it.interfaceName ?: "Wi-Fi",
                mac = it.bssid, // adapter MAC is not exposed by netsh wlan; BSSID kept for reference
                type = InterfaceType.STATION,
                state = if (it.connected) InterfaceState.UP else InterfaceState.DOWN,
                sourceTool = descriptor.id
            )
        }.asSuccess()
    }

    override fun signal(interfaceName: String?): BridgeResult<SignalQuality?> {
        val conn = connection(interfaceName)
        return when (conn) {
            is BridgeResult.Success -> conn.value?.signal.asSuccess()
            is BridgeResult.Failure -> conn
        }
    }

    override fun radioState(): BridgeResult<RadioState> {
        val result = runner.run(listOf("netsh", "interface", "show", "interface"), timeoutMs = 8_000)
        if (!result.ok) return bridgeFailure(BridgeErrorCode.IO_ERROR, "netsh interface show failed", result.stderr.trim())
        return NetshParser.parseRadioState(result.stdout).asSuccess()
    }

    override fun setRadio(enabled: Boolean): BridgeResult<RadioState> {
        val iface = wifiInterfaceName() ?: "Wi-Fi"
        val result = runner.run(listOf("netsh", "interface", "set", "interface", iface, if (enabled) "enable" else "disable"))
        if (!result.ok) return bridgeFailure(BridgeErrorCode.PERMISSION_DENIED, "netsh radio control failed (admin required)", result.stderr.trim())
        return radioState()
    }

    override fun savedNetworks(): BridgeResult<List<SavedNetwork>> {
        val result = runner.run(listOf("netsh", "wlan", "show", "profiles"), timeoutMs = 8_000)
        if (!result.ok) return bridgeFailure(BridgeErrorCode.IO_ERROR, "netsh show profiles failed", result.stderr.trim())
        return NetshParser.parseProfiles(result.stdout, descriptor.id).asSuccess()
    }

    override fun forgetNetwork(ssid: String): BridgeResult<Unit> {
        val result = runner.run(listOf("netsh", "wlan", "delete", "profile", "name=$ssid"))
        return if (result.ok) Unit.asSuccess()
        else bridgeFailure(BridgeErrorCode.IO_ERROR, "netsh delete profile failed", result.stderr.trim())
    }

    private fun wifiInterfaceName(): String? {
        val result = runner.run(listOf("netsh", "wlan", "show", "interfaces"), timeoutMs = 8_000)
        if (!result.ok) return null
        return NetshParser.parseInterfaces(result.stdout, descriptor.id).firstOrNull()?.interfaceName
    }
}

/** Pure netsh parsers. */
object NetshParser {

    private fun keyValue(line: String): Pair<String, String>? {
        val idx = line.indexOf(':')
        if (idx <= 0) return null
        return line.substring(0, idx).trim() to line.substring(idx + 1).trim()
    }

    fun parseInterfaces(output: String, sourceTool: String = "netsh"): List<ConnectionInfo> {
        val connections = ArrayList<ConnectionInfo>()
        var props = HashMap<String, String>()
        fun flush() {
            // Only real interface blocks carry a Name; skip headers/footers.
            if (props["Name"] == null) { props = HashMap(); return }
            val state = props["State"] ?: ""
            val signalPercent = props["Signal"]?.removeSuffix("%")?.trim()?.toIntOrNull()
            connections.add(
                ConnectionInfo(
                    interfaceName = props["Name"],
                    ssid = props["SSID"],
                    bssid = Identifiers.normalizeMac(props["BSSID"]),
                    frequencyMhz = props["Channel"]?.toIntOrNull()?.let { channelToFreq(it) },
                    signal = SignalQuality(
                        qualityPercent = signalPercent,
                        linkSpeedMbps = props["Receive rate (Mbps)"]?.toDoubleOrNull()?.toInt()
                    ),
                    security = SecurityClassifier.fromNetsh(props["Authentication"]),
                    connected = state.equals("connected", true),
                    sourceTool = sourceTool
                )
            )
            props = HashMap()
        }
        for (line in output.lineSequence()) {
            if (line.isBlank()) { flush(); continue }
            val kv = keyValue(line) ?: continue
            if (kv.first == "Name" && props.isNotEmpty()) flush()
            props[kv.first] = kv.second
        }
        flush()
        return connections
    }

    fun parseNetworks(output: String, sourceTool: String = "netsh"): List<WifiNetwork> {
        val networks = ArrayList<WifiNetwork>()
        var ssid: String? = null
        var auth: String? = null
        var bssid: String? = null
        var signal: Int? = null
        var channel: Int? = null
        var radioType: String? = null
        fun flushBss() {
            val s = ssid ?: return
            val b = bssid ?: return
            networks.add(
                WifiNetwork(
                    ssid = s,
                    bssid = Identifiers.normalizeMac(b),
                    security = SecurityClassifier.fromNetsh(auth),
                    frequencyMhz = channel?.let { channelToFreq(it) },
                    signal = SignalQuality(qualityPercent = signal),
                    capabilities = buildList {
                        auth?.let { add(it) }
                        radioType?.let { add(it) }
                    },
                    sourceTool = sourceTool
                )
            )
            bssid = null; signal = null; channel = null
        }
        for (line in output.lineSequence()) {
            val trimmed = line.trim()
            when {
                trimmed.startsWith("SSID ") && "BSSID" !in trimmed -> {
                    flushBss()
                    ssid = trimmed.substringAfter(':').trim()
                    auth = null
                }
                trimmed.startsWith("Authentication") -> auth = trimmed.substringAfter(':').trim()
                trimmed.startsWith("BSSID ") -> {
                    flushBss()
                    bssid = trimmed.substringAfter(':').trim()
                }
                trimmed.startsWith("Signal") -> signal = trimmed.substringAfter(':').removeSuffix("%").trim().toIntOrNull()
                trimmed.startsWith("Channel") -> channel = trimmed.substringAfter(':').trim().toIntOrNull()
                trimmed.startsWith("Radio type") -> radioType = trimmed.substringAfter(':').trim()
            }
        }
        flushBss()
        return networks
    }

    fun parseProfiles(output: String, sourceTool: String = "netsh"): List<SavedNetwork> {
        val profiles = ArrayList<SavedNetwork>()
        for (line in output.lineSequence()) {
            val trimmed = line.trim()
            if (!trimmed.contains("Profile") || !trimmed.contains(':')) continue
            if (trimmed.startsWith("Group policy", true)) continue
            val name = trimmed.substringAfter(':').trim()
            if (name.isNotEmpty() && !name.startsWith("<")) {
                profiles.add(SavedNetwork(id = name, ssid = name, sourceTool = sourceTool))
            }
        }
        return profiles
    }

    fun parseRadioState(output: String): RadioState {
        for (line in output.lineSequence()) {
            val parts = line.trim().split(Regex("\\s+"))
            if (parts.size >= 4 && (parts.last().equals("Wi-Fi", true) || parts.last().equals("Wireless", true) || parts.last().contains("Wi-Fi", true))) {
                return if (parts[0].equals("Enabled", true)) RadioState.ENABLED else RadioState.DISABLED
            }
        }
        // Fallback: any enabled dedicated interface.
        for (line in output.lineSequence()) {
            val parts = line.trim().split(Regex("\\s+"))
            if (parts.size >= 4 && parts[0].equals("Enabled", true)) return RadioState.ENABLED
        }
        return RadioState.UNKNOWN
    }

    fun channelToFreq(channel: Int): Int? = when (channel) {
        in 1..13 -> 2407 + channel * 5
        14 -> 2484
        in 32..177 -> 5000 + channel * 5
        else -> null
    }

    /** WLAN profile XML for passphrase networks (WPA2/WPA3-PSK). */
    fun profileXml(ssid: String, passphrase: String, security: SecurityType): String {
        val auth = when (security) {
            SecurityType.WPA3_SAE -> "WPA3SAE"
            SecurityType.WPA_PSK -> "WPAPSK"
            else -> "WPA2PSK"
        }
        val encryption = if (security == SecurityType.WPA_PSK) "TKIP" else "AES"
        val escapedSsid = escapeXml(ssid)
        val escapedKey = escapeXml(passphrase)
        return """<?xml version="1.0"?>
<WLANProfile xmlns="http://www.microsoft.com/networking/WLAN/profile/v1">
    <name>$escapedSsid</name>
    <SSIDConfig>
        <SSID>
            <name>$escapedSsid</name>
        </SSID>
    </SSIDConfig>
    <connectionType>ESS</connectionType>
    <connectionMode>auto</connectionMode>
    <MSM>
        <security>
            <authEncryption>
                <authentication>$auth</authentication>
                <encryption>$encryption</encryption>
                <useOneX>false</useOneX>
            </authEncryption>
            <sharedKey>
                <keyType>passPhrase</keyType>
                <protected>false</protected>
                <keyMaterial>$escapedKey</keyMaterial>
            </sharedKey>
        </security>
    </MSM>
</WLANProfile>
"""
    }

    private fun escapeXml(s: String): String = s
        .replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
        .replace("\"", "&quot;")
        .replace("'", "&apos;")
}
