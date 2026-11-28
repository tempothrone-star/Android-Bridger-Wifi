package bridger.wifi.core

/**
 * Contract implemented by every bridged WiFi tool.
 *
 * Implementations wrap exactly one underlying tool (nmcli, iw, iwctl, wpa_cli,
 * connmanctl, iwconfig/iwlist, ip, rfkill, Android WifiManager, netsh,
 * networksetup/airport, …). All operations are synchronous and bounded by the
 * tool's own timeout; the universal dispatcher adds async execution, fallback
 * chains and result merging on top.
 *
 * Every operation returns [BridgeResult] instead of throwing so the dispatcher
 * can transparently fall back to the next tool in the chain.
 */
interface WifiToolAdapter {

    /** Static identity + declared capabilities of the wrapped tool. */
    val descriptor: ToolDescriptor

    /** Cheap, side-effect-free availability probe (executable lookup, version). */
    fun probe(): ToolAvailability

    /** Scan for nearby networks. */
    fun scan(request: ScanRequest = ScanRequest()): BridgeResult<ScanOutcome>

    /** Associate with a network. */
    fun connect(request: ConnectionRequest): BridgeResult<ConnectionInfo>

    /** Disassociate the current network. */
    fun disconnect(interfaceName: String? = null): BridgeResult<Unit>

    /** Current association details, or null when not connected. */
    fun connection(interfaceName: String? = null): BridgeResult<ConnectionInfo?>

    /** Local WiFi interfaces. */
    fun interfaces(): BridgeResult<List<WifiInterface>>

    /** Live signal metrics for the current association. */
    fun signal(interfaceName: String? = null): BridgeResult<SignalQuality?>

    /** Current radio state. */
    fun radioState(): BridgeResult<RadioState>

    /** Enable / disable the WiFi radio. */
    fun setRadio(enabled: Boolean): BridgeResult<RadioState>

    /** Stored network profiles. */
    fun savedNetworks(): BridgeResult<List<SavedNetwork>>

    /** Remove a stored profile. */
    fun forgetNetwork(ssid: String): BridgeResult<Unit>

    /** Subscribe to tool-native events (optional). Returns a removal handle. */
    fun addEventListener(listener: WifiEventListener): AutoCloseable? = null
}

/**
 * Base class providing honest "unsupported" defaults so adapters only override
 * what their tool can actually do.
 */
abstract class BaseWifiToolAdapter : WifiToolAdapter {

    protected fun unsupported(operation: String): BridgeResult<Nothing> =
        bridgeFailure(
            BridgeErrorCode.UNSUPPORTED,
            "${descriptor.displayName} does not support $operation",
            "tool=${descriptor.id}"
        )

    override fun scan(request: ScanRequest): BridgeResult<ScanOutcome> = unsupported("scanning")
    override fun connect(request: ConnectionRequest): BridgeResult<ConnectionInfo> = unsupported("connecting")
    override fun disconnect(interfaceName: String?): BridgeResult<Unit> = unsupported("disconnecting")
    override fun connection(interfaceName: String?): BridgeResult<ConnectionInfo?> = unsupported("connection status")
    override fun interfaces(): BridgeResult<List<WifiInterface>> = unsupported("interface listing")
    override fun signal(interfaceName: String?): BridgeResult<SignalQuality?> = unsupported("signal metrics")
    override fun radioState(): BridgeResult<RadioState> = unsupported("radio state")
    override fun setRadio(enabled: Boolean): BridgeResult<RadioState> = unsupported("radio control")
    override fun savedNetworks(): BridgeResult<List<SavedNetwork>> = unsupported("saved networks")
    override fun forgetNetwork(ssid: String): BridgeResult<Unit> = unsupported("forgetting networks")
}

/**
 * The unified, tool-agnostic facade consumers program against.
 * [bridger.wifi.universal.UniversalWifiBridge] implements it by routing each
 * call to the best available adapter with automatic fallback.
 */
interface WifiBridge {
    fun tools(): List<ToolAvailability>
    fun scan(request: ScanRequest = ScanRequest()): BridgeResult<ScanOutcome>
    fun connect(request: ConnectionRequest): BridgeResult<ConnectionInfo>
    fun disconnect(interfaceName: String? = null): BridgeResult<Unit>
    fun status(interfaceName: String? = null): BridgeResult<ConnectionInfo?>
    fun interfaces(): BridgeResult<List<WifiInterface>>
    fun signal(interfaceName: String? = null): BridgeResult<SignalQuality?>
    fun radioState(): BridgeResult<RadioState>
    fun setRadio(enabled: Boolean): BridgeResult<RadioState>
    fun savedNetworks(): BridgeResult<List<SavedNetwork>>
    fun forgetNetwork(ssid: String): BridgeResult<Unit>
    fun addEventListener(listener: WifiEventListener): AutoCloseable
}
