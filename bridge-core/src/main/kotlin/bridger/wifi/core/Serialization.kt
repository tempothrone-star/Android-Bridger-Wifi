package bridger.wifi.core

/**
 * Canonical JSON shapes for the unified API — shared by the REST daemon, the
 * secure module link and the CLI so every surface speaks the same dialect.
 */

fun SignalQuality.toJson(): JsonValue.Obj = jsonObject(
    "rssiDbm" to rssiDbm,
    "qualityPercent" to effectivePercent,
    "noiseDbm" to noiseDbm,
    "linkSpeedMbps" to linkSpeedMbps,
    "txBitrateMbps" to txBitrateMbps,
    "rxBitrateMbps" to rxBitrateMbps
)

fun WifiNetwork.toJson(): JsonValue.Obj = jsonObject(
    "ssid" to ssid,
    "bssid" to bssid,
    "security" to security.name,
    "securityLabel" to SecurityClassifier.label(security),
    "frequencyMhz" to frequencyMhz,
    "channel" to channel,
    "band" to band,
    "signal" to signal?.toJson(),
    "capabilities" to capabilities,
    "inUse" to inUse,
    "sourceTool" to sourceTool
)

fun WifiInterface.toJson(): JsonValue.Obj = jsonObject(
    "name" to name,
    "mac" to mac,
    "type" to type.name,
    "state" to state.name,
    "driver" to driver,
    "ipv4" to ipv4,
    "ipv6" to ipv6,
    "sourceTool" to sourceTool
)

fun ConnectionInfo.toJson(): JsonValue.Obj = jsonObject(
    "interfaceName" to interfaceName,
    "ssid" to ssid,
    "bssid" to bssid,
    "frequencyMhz" to frequencyMhz,
    "channel" to channel,
    "signal" to signal?.toJson(),
    "ipv4" to ipv4,
    "ipv6" to ipv6,
    "gateway" to gateway,
    "security" to security.name,
    "connected" to connected,
    "sourceTool" to sourceTool
)

fun SavedNetwork.toJson(): JsonValue.Obj = jsonObject(
    "id" to id,
    "ssid" to ssid,
    "security" to security.name,
    "autoConnect" to autoConnect,
    "sourceTool" to sourceTool
)

fun ScanOutcome.toJson(): JsonValue.Obj = jsonObject(
    "networks" to networks.map { it.toJson() },
    "sourceTools" to sourceTools,
    "durationMs" to durationMs,
    "partial" to partial
)

fun ToolAvailability.toJson(): JsonValue.Obj = jsonObject(
    "id" to descriptor.id,
    "displayName" to descriptor.displayName,
    "family" to descriptor.family,
    "platforms" to descriptor.platforms.map { it.name },
    "capabilities" to descriptor.capabilities.map { it.name },
    "executable" to descriptor.executable,
    "priority" to descriptor.priority,
    "notes" to descriptor.notes,
    "available" to available,
    "version" to version,
    "resolvedPath" to resolvedPath,
    "reason" to reason,
    "probeDurationMs" to probeDurationMs
)

fun RadioState.toJson(): JsonValue.Obj = jsonObject("state" to name)

fun WifiEvent.toJson(): JsonValue.Obj = when (this) {
    is WifiEvent.ScanCompleted -> jsonObject(
        "type" to "scanCompleted", "timestampMs" to timestampMs, "source" to source,
        "networkCount" to networkCount, "durationMs" to durationMs
    )
    is WifiEvent.ConnectionChanged -> jsonObject(
        "type" to "connectionChanged", "timestampMs" to timestampMs, "source" to source,
        "connected" to connected, "ssid" to ssid, "bssid" to bssid
    )
    is WifiEvent.SignalChanged -> jsonObject(
        "type" to "signalChanged", "timestampMs" to timestampMs, "source" to source,
        "signal" to signal.toJson()
    )
    is WifiEvent.InterfaceChanged -> jsonObject(
        "type" to "interfaceChanged", "timestampMs" to timestampMs, "source" to source,
        "interfaceName" to interfaceName, "state" to state.name
    )
    is WifiEvent.RadioChanged -> jsonObject(
        "type" to "radioChanged", "timestampMs" to timestampMs, "source" to source,
        "state" to state.name
    )
    is WifiEvent.ToolStatusChanged -> jsonObject(
        "type" to "toolStatusChanged", "timestampMs" to timestampMs, "source" to source,
        "toolId" to toolId, "available" to available
    )
    is WifiEvent.LinkLatency -> jsonObject(
        "type" to "linkLatency", "timestampMs" to timestampMs, "source" to source,
        "peer" to peer, "rttMicros" to rttMicros
    )
    is WifiEvent.Error -> jsonObject(
        "type" to "error", "timestampMs" to timestampMs, "source" to source,
        "code" to code.name, "message" to message
    )
}

fun ConnectionRequest.Companion.fromJson(obj: JsonValue.Obj): ConnectionRequest = ConnectionRequest(
    ssid = obj.string("ssid") ?: throw IllegalArgumentException("missing ssid"),
    passphrase = obj.string("passphrase"),
    interfaceName = obj.string("interfaceName"),
    bssid = obj.string("bssid"),
    hidden = obj.bool("hidden") ?: false,
    security = obj.string("security")?.let { runCatching { SecurityType.valueOf(it) }.getOrNull() }
        ?: SecurityType.UNKNOWN,
    timeoutMs = obj.long("timeoutMs") ?: 30_000
)

fun ScanRequest.Companion.fromJson(obj: JsonValue.Obj): ScanRequest = ScanRequest(
    interfaceName = obj.string("interfaceName"),
    rescan = obj.bool("rescan") ?: true,
    timeoutMs = obj.long("timeoutMs") ?: 20_000
)

/** Envelope used by both the REST API and the secure link for results. */
fun <T> BridgeResult<T>.toJson(valueToJson: (T) -> JsonValue): JsonValue.Obj = when (this) {
    is BridgeResult.Success -> jsonObject("ok" to true, "result" to valueToJson(value))
    is BridgeResult.Failure -> jsonObject(
        "ok" to false, "error" to error.name, "message" to message, "detail" to detail
    )
}

/** Map a successful value to JSON while preserving the result wrapper. */
fun <T> BridgeResult<T>.mapValue(transform: (T) -> JsonValue): BridgeResult<JsonValue> = when (this) {
    is BridgeResult.Success -> BridgeResult.Success(transform(value))
    is BridgeResult.Failure -> this
}
