package bridger.wifi.core

/**
 * Android-Bridger-Wifi — unified cross-platform WiFi bridge.
 *
 * Core model types shared by every platform adapter (Linux CLI tools, Android
 * framework APIs, Windows netsh, macOS networksetup). This module deliberately
 * depends only on the Kotlin standard library so it can be lifted into a
 * Kotlin Multiplatform `commonMain` source set unchanged.
 */

/** Operating systems the bridge can target. */
enum class Platform {
    LINUX, ANDROID, WINDOWS, MACOS, UNKNOWN;

    val isMobile: Boolean get() = this == ANDROID
}

/** What a bridged tool is able to do. Adapters declare capabilities honestly. */
enum class Capability {
    SCAN,
    CONNECT,
    DISCONNECT,
    STATUS,
    INTERFACES,
    SIGNAL,
    RADIO,
    SAVED_NETWORKS,
    FORGET_NETWORK
}

/** Logical WiFi interface kind. */
enum class InterfaceType { STATION, AP, MONITOR, MESH, P2P, UNKNOWN }

/** Administrative / operational interface state. */
enum class InterfaceState { UP, DOWN, DORMANT, UNKNOWN }

/** Layer-2 security classification, normalised across every tool. */
enum class SecurityType {
    OPEN, OWE, WEP, WPA_PSK, WPA2_PSK, WPA3_SAE, WPA_EAP, WPA2_EAP, WPA3_EAP, UNKNOWN;

    val isOpen: Boolean get() = this == OPEN || this == OWE
    val isEnterprise: Boolean get() = this == WPA_EAP || this == WPA2_EAP || this == WPA3_EAP
}

/** Radio (rfkill / WifiManager / netsh / airport power) state. */
enum class RadioState { ENABLED, DISABLED, BLOCKED_SOFT, BLOCKED_HARD, UNKNOWN }

/** Normalised signal metrics. All fields optional — tools report subsets. */
data class SignalQuality(
    val rssiDbm: Int? = null,
    val qualityPercent: Int? = null,
    val noiseDbm: Int? = null,
    val linkSpeedMbps: Int? = null,
    val txBitrateMbps: Double? = null,
    val rxBitrateMbps: Double? = null
) {
    /** Best-effort 0..100 quality derived from whatever the tool reported. */
    val effectivePercent: Int?
        get() = qualityPercent ?: rssiDbm?.let { SignalMath.rssiToPercent(it) }
}

/** A network observed during a scan. */
data class WifiNetwork(
    val ssid: String,
    val bssid: String? = null,
    val security: SecurityType = SecurityType.UNKNOWN,
    val frequencyMhz: Int? = null,
    val signal: SignalQuality? = null,
    val capabilities: List<String> = emptyList(),
    val inUse: Boolean = false,
    val sourceTool: String? = null
) {
    val channel: Int? get() = frequencyMhz?.let { SignalMath.frequencyToChannel(it) }
    val band: String?
        get() = frequencyMhz?.let {
            when {
                it in 2401..2495 -> "2.4 GHz"
                it in 5150..5895 -> "5 GHz"
                it in 5925..7125 -> "6 GHz"
                else -> null
            }
        }

    /** Identity used when merging scan results from several tools. */
    val mergeKey: String get() = (bssid ?: ssid).lowercase()
}

/** A local WiFi interface. */
data class WifiInterface(
    val name: String,
    val mac: String? = null,
    val type: InterfaceType = InterfaceType.UNKNOWN,
    val state: InterfaceState = InterfaceState.UNKNOWN,
    val driver: String? = null,
    val ipv4: String? = null,
    val ipv6: String? = null,
    val sourceTool: String? = null
)

/** Live association / connection details. */
data class ConnectionInfo(
    val interfaceName: String? = null,
    val ssid: String? = null,
    val bssid: String? = null,
    val frequencyMhz: Int? = null,
    val signal: SignalQuality? = null,
    val ipv4: String? = null,
    val ipv6: String? = null,
    val gateway: String? = null,
    val security: SecurityType = SecurityType.UNKNOWN,
    val connected: Boolean = false,
    val sourceTool: String? = null
) {
    val channel: Int? get() = frequencyMhz?.let { SignalMath.frequencyToChannel(it) }
}

/** A stored / remembered network profile. */
data class SavedNetwork(
    val id: String,
    val ssid: String,
    val security: SecurityType = SecurityType.UNKNOWN,
    val autoConnect: Boolean = true,
    val sourceTool: String? = null
)

/** Parameters for a connection attempt. */
data class ConnectionRequest(
    val ssid: String,
    val passphrase: String? = null,
    val interfaceName: String? = null,
    val bssid: String? = null,
    val hidden: Boolean = false,
    val security: SecurityType = SecurityType.UNKNOWN,
    val timeoutMs: Long = 30_000
) {
    init {
        require(ssid.isNotBlank()) { "SSID must not be blank" }
        require(passphrase == null || passphrase.length in 8..63 || passphrase.isEmpty()) {
            "WPA passphrases must be 8..63 characters"
        }
    }

    companion object
}

/** Scan tuning knobs. */
data class ScanRequest(
    val interfaceName: String? = null,
    val rescan: Boolean = true,
    val timeoutMs: Long = 20_000
) {
    companion object
}

/** Result of a scan, possibly merged from several tools. */
data class ScanOutcome(
    val networks: List<WifiNetwork>,
    val sourceTools: List<String>,
    val durationMs: Long = 0,
    val partial: Boolean = false
)

/** Machine-readable failure codes used across every module and the wire API. */
enum class BridgeErrorCode {
    UNSUPPORTED,
    TOOL_MISSING,
    PERMISSION_DENIED,
    TIMEOUT,
    PARSE_ERROR,
    NOT_FOUND,
    INVALID_REQUEST,
    BUSY,
    IO_ERROR,
    AUTH_FAILED,
    REPLAY_DETECTED,
    INTERNAL;

    val retryable: Boolean
        get() = this == TIMEOUT || this == BUSY || this == IO_ERROR
}

/** Uniform result type — the dispatcher uses failures to drive fallback chains. */
sealed interface BridgeResult<out T> {
    data class Success<T>(val value: T) : BridgeResult<T>
    data class Failure(
        val error: BridgeErrorCode,
        val message: String,
        val detail: String? = null
    ) : BridgeResult<Nothing>

    val isSuccess: Boolean get() = this is Success
}

fun <T> T.asSuccess(): BridgeResult<T> = BridgeResult.Success(this)

fun bridgeFailure(
    error: BridgeErrorCode,
    message: String,
    detail: String? = null
): BridgeResult<Nothing> = BridgeResult.Failure(error, message, detail)

/** Static description of a bridged tool. */
data class ToolDescriptor(
    val id: String,
    val displayName: String,
    val family: String,
    val platforms: Set<Platform>,
    val capabilities: Set<Capability>,
    val executable: String? = null,
    val priority: Int = 0,
    val notes: String = ""
)

/** Runtime probe result for a tool on the current machine. */
data class ToolAvailability(
    val descriptor: ToolDescriptor,
    val available: Boolean,
    val version: String? = null,
    val resolvedPath: String? = null,
    val reason: String? = null,
    val probeDurationMs: Long = 0
)

/** Events emitted by adapters, the dispatcher, the bus and the secure link. */
sealed interface WifiEvent {
    val timestampMs: Long
    val source: String

    data class ScanCompleted(
        override val timestampMs: Long,
        override val source: String,
        val networkCount: Int,
        val durationMs: Long
    ) : WifiEvent

    data class ConnectionChanged(
        override val timestampMs: Long,
        override val source: String,
        val connected: Boolean,
        val ssid: String?,
        val bssid: String?
    ) : WifiEvent

    data class SignalChanged(
        override val timestampMs: Long,
        override val source: String,
        val signal: SignalQuality
    ) : WifiEvent

    data class InterfaceChanged(
        override val timestampMs: Long,
        override val source: String,
        val interfaceName: String,
        val state: InterfaceState
    ) : WifiEvent

    data class RadioChanged(
        override val timestampMs: Long,
        override val source: String,
        val state: RadioState
    ) : WifiEvent

    data class ToolStatusChanged(
        override val timestampMs: Long,
        override val source: String,
        val toolId: String,
        val available: Boolean
    ) : WifiEvent

    data class LinkLatency(
        override val timestampMs: Long,
        override val source: String,
        val peer: String,
        val rttMicros: Long
    ) : WifiEvent

    data class Error(
        override val timestampMs: Long,
        override val source: String,
        val code: BridgeErrorCode,
        val message: String
    ) : WifiEvent
}

/** Listener for bridge events. Implementations must be fast and non-blocking. */
fun interface WifiEventListener {
    fun onEvent(event: WifiEvent)
}
