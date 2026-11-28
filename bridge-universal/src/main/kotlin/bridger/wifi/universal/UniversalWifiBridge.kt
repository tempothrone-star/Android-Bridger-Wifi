package bridger.wifi.universal

import bridger.wifi.core.*
import bridger.wifi.exec.ProcessRunner
import bridger.wifi.tools.aircrack.AirodumpAdapter
import bridger.wifi.tools.desktop.MacosAdapter
import bridger.wifi.tools.desktop.NetshAdapter
import bridger.wifi.tools.linux.LinuxToolCatalog
import bridger.wifi.transport.ModuleBus
import java.util.concurrent.CompletableFuture
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors

/**
 * The unified WiFi API. One facade over every bridged tool on the platform:
 *
 *  - **Routing** — each operation goes to the highest-priority available tool
 *    that declares the capability; failures fall through the chain.
 *  - **Merging** — scans can be aggregated across tools, deduplicated by
 *    BSSID/SSID with the strongest signal winning.
 *  - **Events** — tool-native events plus dispatcher events fan out to local
 *    listeners and the in-process [ModuleBus] (which the secure link and the
 *    web dashboard subscribe to).
 *  - **Async** — [async] exposes CompletableFuture variants for UI threads.
 *
 * On Android, construct with an explicit adapter list containing
 * `AndroidWifiAdapter(context)`; on desktop/server the [create] factory
 * auto-detects the platform and wires the native tool set.
 */
class UniversalWifiBridge(
    adapters: List<WifiToolAdapter>,
    val config: BridgeConfig = BridgeConfig(),
    val bus: ModuleBus = ModuleBus("wifi-bridge")
) : WifiBridge {

    val registry = ToolRegistry(adapters, config.preferredTools)
    private val listeners = CopyOnWriteArrayList<WifiEventListener>()
    private val nativeSubscriptions = CopyOnWriteArrayList<AutoCloseable>()
    private val worker: ExecutorService = Executors.newFixedThreadPool(2) { r ->
        Thread(r, "wifi-bridge-worker").apply { isDaemon = true }
    }

    init {
        // Forward tool-native events into the unified stream.
        for (adapter in adapters) {
            val sub = adapter.addEventListener(WifiEventListener { event -> emit(event) })
            if (sub != null) nativeSubscriptions.add(sub)
        }
    }

    // ------------------------------------------------------------------ tools

    override fun tools(): List<ToolAvailability> = registry.availability()

    fun refreshTools(): List<ToolAvailability> = registry.refresh()

    // -------------------------------------------------------------- operations

    override fun scan(request: ScanRequest): BridgeResult<ScanOutcome> {
        val candidates = registry.routeFor(Capability.SCAN)
        if (candidates.isEmpty()) return noTool(Capability.SCAN)
        val t0 = System.nanoTime()
        if (config.mergeScans) {
            val collected = ArrayList<WifiNetwork>()
            val sources = ArrayList<String>()
            var partial = false
            var lastError: BridgeResult.Failure? = null
            for (adapter in candidates) {
                when (val result = adapter.scan(request)) {
                    is BridgeResult.Success -> {
                        collected.addAll(result.value.networks)
                        sources.add(adapter.descriptor.id)
                        partial = partial || result.value.partial
                    }
                    is BridgeResult.Failure -> lastError = result
                }
            }
            if (sources.isEmpty()) return lastError ?: noTool(Capability.SCAN)
            val outcome = ScanOutcome(
                networks = mergeNetworks(collected),
                sourceTools = sources,
                durationMs = (System.nanoTime() - t0) / 1_000_000,
                partial = partial
            )
            emitScanEvent(outcome)
            return outcome.asSuccess()
        }
        return route(Capability.SCAN, "scan") { it.scan(request) }.also { result ->
            if (result is BridgeResult.Success) emitScanEvent(result.value)
        }
    }

    override fun connect(request: ConnectionRequest): BridgeResult<ConnectionInfo> =
        route(Capability.CONNECT, "connect") { it.connect(request) }.also { result ->
            if (result is BridgeResult.Success) {
                emit(WifiEvent.ConnectionChanged(now(), "bridge", true, result.value.ssid, result.value.bssid))
            }
        }

    override fun disconnect(interfaceName: String?): BridgeResult<Unit> =
        route(Capability.DISCONNECT, "disconnect") { it.disconnect(interfaceName) }.also { result ->
            if (result.isSuccess) emit(WifiEvent.ConnectionChanged(now(), "bridge", false, null, null))
        }

    override fun status(interfaceName: String?): BridgeResult<ConnectionInfo?> =
        route(Capability.STATUS, "status") { it.connection(interfaceName) }

    override fun interfaces(): BridgeResult<List<WifiInterface>> {
        val candidates = registry.routeFor(Capability.INTERFACES)
        if (candidates.isEmpty()) return noTool(Capability.INTERFACES)
        // Merge interface inventories: different tools see different subsets.
        val merged = LinkedHashMap<String, WifiInterface>()
        var lastError: BridgeResult.Failure? = null
        for (adapter in candidates) {
            when (val result = adapter.interfaces()) {
                is BridgeResult.Success -> for (iface in result.value) {
                    val existing = merged[iface.name]
                    merged[iface.name] = if (existing == null) iface else WifiInterface(
                        name = iface.name,
                        mac = existing.mac ?: iface.mac,
                        type = if (existing.type != InterfaceType.UNKNOWN) existing.type else iface.type,
                        state = if (existing.state != InterfaceState.UNKNOWN) existing.state else iface.state,
                        driver = existing.driver ?: iface.driver,
                        ipv4 = existing.ipv4 ?: iface.ipv4,
                        ipv6 = existing.ipv6 ?: iface.ipv6,
                        sourceTool = existing.sourceTool
                    )
                }
                is BridgeResult.Failure -> lastError = result
            }
        }
        if (merged.isEmpty()) return lastError ?: noTool(Capability.INTERFACES)
        return merged.values.toList().asSuccess()
    }

    override fun signal(interfaceName: String?): BridgeResult<SignalQuality?> =
        route(Capability.SIGNAL, "signal") { it.signal(interfaceName) }

    override fun radioState(): BridgeResult<RadioState> =
        route(Capability.RADIO, "radio state") { it.radioState() }

    override fun setRadio(enabled: Boolean): BridgeResult<RadioState> =
        route(Capability.RADIO, "radio control") { it.setRadio(enabled) }.also { result ->
            if (result is BridgeResult.Success) emit(WifiEvent.RadioChanged(now(), "bridge", result.value))
        }

    override fun savedNetworks(): BridgeResult<List<SavedNetwork>> =
        route(Capability.SAVED_NETWORKS, "saved networks") { it.savedNetworks() }

    override fun forgetNetwork(ssid: String): BridgeResult<Unit> =
        route(Capability.FORGET_NETWORK, "forget network") { it.forgetNetwork(ssid) }

    // ----------------------------------------------------------------- events

    override fun addEventListener(listener: WifiEventListener): AutoCloseable {
        listeners.add(listener)
        return AutoCloseable { listeners.remove(listener) }
    }

    private fun emit(event: WifiEvent) {
        for (listener in listeners) {
            try { listener.onEvent(event) } catch (e: Exception) { /* isolate */ }
        }
        bus.publish("wifi.event", event.source, event.toJson())
    }

    private fun emitScanEvent(outcome: ScanOutcome) {
        emit(WifiEvent.ScanCompleted(now(), "bridge", outcome.networks.size, outcome.durationMs))
    }

    // ---------------------------------------------------------------- routing

    private fun <T> route(
        capability: Capability,
        operation: String,
        block: (WifiToolAdapter) -> BridgeResult<T>
    ): BridgeResult<T> {
        val candidates = registry.routeFor(capability)
        if (candidates.isEmpty()) return noTool(capability)
        val failures = ArrayList<BridgeResult.Failure>()
        for (adapter in candidates) {
            val result = try {
                block(adapter)
            } catch (e: Exception) {
                BridgeResult.Failure(BridgeErrorCode.INTERNAL, "${adapter.descriptor.id} threw during $operation", e.message)
            }
            when (result) {
                is BridgeResult.Success -> return result
                is BridgeResult.Failure -> {
                    failures.add(result.copy(message = "${adapter.descriptor.id}: ${result.message}"))
                    // Unsupported capabilities fall through silently; real
                    // errors are logged as events for observability.
                    if (result.error != BridgeErrorCode.UNSUPPORTED) {
                        emit(WifiEvent.Error(now(), adapter.descriptor.id, result.error, result.message))
                    }
                }
            }
        }
        // Preserve the most specific error code (first non-UNSUPPORTED failure).
        val primary = failures.firstOrNull { it.error != BridgeErrorCode.UNSUPPORTED } ?: failures.first()
        return BridgeResult.Failure(
            primary.error,
            "all ${candidates.size} tool(s) failed for $operation",
            failures.joinToString("; ") { it.message }
        )
    }

    private fun noTool(capability: Capability): BridgeResult<Nothing> = bridgeFailure(
        BridgeErrorCode.TOOL_MISSING,
        "no available tool supports ${capability.name.lowercase()}",
        "install NetworkManager/iwd/wpa_supplicant (Linux), or enable demo mode"
    )

    /** Merge scan results, deduplicating by BSSID/SSID, strongest signal wins. */
    private fun mergeNetworks(networks: List<WifiNetwork>): List<WifiNetwork> {
        val merged = LinkedHashMap<String, WifiNetwork>()
        for (network in networks) {
            val existing = merged[network.mergeKey]
            if (existing == null) {
                merged[network.mergeKey] = network
            } else {
                val existingStrength = existing.signal?.effectivePercent ?: -1
                val newStrength = network.signal?.effectivePercent ?: -1
                val winner = if (newStrength > existingStrength) network else existing
                merged[network.mergeKey] = winner.copy(
                    ssid = winner.ssid.ifEmpty { existing.ssid },
                    bssid = winner.bssid ?: existing.bssid,
                    frequencyMhz = winner.frequencyMhz ?: existing.frequencyMhz,
                    capabilities = (existing.capabilities + network.capabilities).distinct(),
                    inUse = existing.inUse || network.inUse,
                    sourceTool = listOfNotNull(existing.sourceTool, network.sourceTool).distinct().joinToString("+")
                )
            }
        }
        return merged.values.sortedByDescending { it.signal?.effectivePercent ?: -1 }
    }

    // ------------------------------------------------------------------ async

    /** CompletableFuture facade for UI/mobile callers. */
    fun async(): AsyncWifiBridge = AsyncWifiBridge(this, worker)

    fun close() {
        for (sub in nativeSubscriptions) try { sub.close() } catch (e: Exception) {}
        listeners.clear()
        worker.shutdownNow()
        bus.close()
    }

    companion object {
        private fun now() = System.currentTimeMillis()

        /**
         * Auto-detect the platform and assemble the native tool set.
         * Android apps should instead pass `listOf(AndroidWifiAdapter(context))`.
         */
        fun create(config: BridgeConfig = BridgeConfig()): UniversalWifiBridge {
            val runner = ProcessRunner(
                defaultTimeoutMs = config.commandTimeoutMs,
                useSudo = config.useSudo
            )
            val adapters = ArrayList<WifiToolAdapter>()
            when (PlatformDetector.current()) {
                Platform.LINUX -> {
                    adapters.addAll(LinuxToolCatalog.all(runner, config.defaultInterface))
                    // Passive aircrack-ng scanner (monitor-mode specialist, low priority).
                    adapters.add(AirodumpAdapter(runner, defaultMonitorInterface = config.defaultInterface))
                }
                Platform.WINDOWS -> adapters.add(NetshAdapter(runner))
                Platform.MACOS -> {
                    adapters.add(MacosAdapter(runner, defaultInterface = config.defaultInterface))
                    adapters.add(AirodumpAdapter(runner, defaultMonitorInterface = config.defaultInterface))
                }
                Platform.ANDROID -> { /* app supplies AndroidWifiAdapter(context) */ }
                Platform.UNKNOWN -> {}
            }
            if (config.includeSimulator) adapters.add(SimulatedWifiAdapter())
            return UniversalWifiBridge(adapters, config)
        }
    }
}

/** Non-blocking facade — every unified operation as a CompletableFuture. */
class AsyncWifiBridge(
    private val bridge: UniversalWifiBridge,
    private val executor: ExecutorService
) {
    private fun <T> supply(block: () -> BridgeResult<T>): CompletableFuture<BridgeResult<T>> =
        CompletableFuture.supplyAsync({ block() }, executor)

    fun scan(request: ScanRequest = ScanRequest()) = supply { bridge.scan(request) }
    fun connect(request: ConnectionRequest) = supply { bridge.connect(request) }
    fun disconnect(interfaceName: String? = null) = supply { bridge.disconnect(interfaceName) }
    fun status(interfaceName: String? = null) = supply { bridge.status(interfaceName) }
    fun interfaces() = supply { bridge.interfaces() }
    fun signal(interfaceName: String? = null) = supply { bridge.signal(interfaceName) }
    fun radioState() = supply { bridge.radioState() }
    fun setRadio(enabled: Boolean) = supply { bridge.setRadio(enabled) }
    fun savedNetworks() = supply { bridge.savedNetworks() }
    fun forgetNetwork(ssid: String) = supply { bridge.forgetNetwork(ssid) }
    fun tools() = supply { bridge.tools().asSuccess() }
}
