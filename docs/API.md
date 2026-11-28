# API reference

Three surfaces, one dialect: the Kotlin API, the REST daemon, and the secure-link RPC all speak the same JSON shapes (defined in `bridge-core/Serialization.kt`).

## Kotlin API

### Facade

```kotlin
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
```

`UniversalWifiBridge` implements it with routing/fallback/merging. `bridge.async()` returns an `AsyncWifiBridge` exposing every operation as `CompletableFuture<BridgeResult<T>>`.

### Results

```kotlin
sealed interface BridgeResult<out T> {
    data class Success<T>(val value: T) : BridgeResult<T>
    data class Failure(val error: BridgeErrorCode, val message: String, val detail: String?) : BridgeResult<Nothing>
}
```

`BridgeErrorCode`: `UNSUPPORTED, TOOL_MISSING, PERMISSION_DENIED, TIMEOUT, PARSE_ERROR, NOT_FOUND, INVALID_REQUEST, BUSY, IO_ERROR, AUTH_FAILED, REPLAY_DETECTED, INTERNAL`. `TIMEOUT/BUSY/IO_ERROR` are marked retryable.

### Models (selected)

```kotlin
data class WifiNetwork(
    val ssid: String, val bssid: String?, val security: SecurityType,
    val frequencyMhz: Int?, val signal: SignalQuality?, val capabilities: List<String>,
    val inUse: Boolean, val sourceTool: String?
) { val channel: Int?; val band: String? }

data class ConnectionInfo(
    val interfaceName: String?, val ssid: String?, val bssid: String?,
    val frequencyMhz: Int?, val signal: SignalQuality?, val ipv4: String?, val ipv6: String?,
    val gateway: String?, val security: SecurityType, val connected: Boolean, val sourceTool: String?
)

data class SignalQuality(
    val rssiDbm: Int?, val qualityPercent: Int?, val noiseDbm: Int?,
    val linkSpeedMbps: Int?, val txBitrateMbps: Double?, val rxBitrateMbps: Double?
) { val effectivePercent: Int? }

data class ConnectionRequest(
    val ssid: String, val passphrase: String? = null, val interfaceName: String? = null,
    val bssid: String? = null, val hidden: Boolean = false,
    val security: SecurityType = SecurityType.UNKNOWN, val timeoutMs: Long = 30_000
)
```

`SecurityType`: `OPEN, OWE, WEP, WPA_PSK, WPA2_PSK, WPA3_SAE, WPA_EAP, WPA2_EAP, WPA3_EAP, UNKNOWN`.
`RadioState`: `ENABLED, DISABLED, BLOCKED_SOFT, BLOCKED_HARD, UNKNOWN`.

### Events

`WifiEvent` sealed hierarchy: `ScanCompleted(networkCount, durationMs)`, `ConnectionChanged(connected, ssid, bssid)`, `SignalChanged(signal)`, `InterfaceChanged(interfaceName, state)`, `RadioChanged(state)`, `ToolStatusChanged(toolId, available)`, `LinkLatency(peer, rttMicros)`, `Error(code, message)`. All carry `timestampMs` and `source`.

### Configuration

```kotlin
BridgeConfig(
    useSudo = false, defaultInterface = null, mergeScans = false,
    preferredTools = emptyList(), commandTimeoutMs = 15_000, includeSimulator = false
)
UniversalWifiBridge.create(config)   // auto-detect platform + native tools
UniversalWifiBridge(listOf(AndroidWifiAdapter(context)))  // Android
```

## REST API (daemon)

Base: `http://<host>:<port>`. Auth: none on loopback/demo; `Authorization: Bearer <token>` otherwise (`?token=` accepted for SSE).

| Method | Path | Body / Query | Result |
|---|---|---|---|
| GET | `/api/health` | — | `{ok, name, version, platform, platformDetail, mode, uptimeMs, requests, sseClients, linkEnabled}` |
| GET | `/api/tools` | — | `[ToolAvailability]` |
| POST | `/api/refresh-tools` | — | re-probe, `[ToolAvailability]` |
| GET | `/api/scan` | `?rescan=false&interface=wlan0` | `ScanOutcome` |
| GET | `/api/status` | `?interface=` | `ConnectionInfo` or `null` |
| GET | `/api/interfaces` | — | `[WifiInterface]` |
| GET | `/api/signal` | `?interface=` | `SignalQuality` or `null` |
| GET | `/api/radio` | — | `{state}` |
| POST | `/api/radio` | `{"enabled": true}` | `{state}` |
| POST | `/api/connect` | `ConnectionRequest` JSON | `ConnectionInfo` |
| POST | `/api/disconnect` | `{"interfaceName": …}` | `"disconnected"` |
| GET | `/api/saved` | — | `[SavedNetwork]` |
| POST | `/api/forget` | `{"ssid": …}` | `"forgotten"` |
| GET | `/api/link` | — | link stats (when enabled) |
| GET | `/api/aircrack/tools` | — | 22-tool aircrack-ng inventory (class, purpose, availability) |
| GET | `/api/aircrack/monitor` | — | airmon-ng interface list (read-only) |
| GET | `/api/events` | SSE | `hello`, then `wifi.event` frames + heartbeats |

Aircrack-ng **active operations (capture/crack/injection) are intentionally not
exposed over HTTP or RPC** — they are local CLI/library calls gated by an
explicit authorization policy. See [AIRCRACK.md](AIRCRACK.md).

Result envelope: `{"ok": true, "result": …}` or `{"ok": false, "error": "<BridgeErrorCode>", "message": …, "detail": …}`. HTTP status: 200 success, 400 invalid request, 401 unauthorized, 404 not found, 501 unsupported, 502 tool failure.

### Example

```bash
curl -s localhost:8090/api/scan | jq '.result.networks[] | {ssid, security, pct: .signal.qualityPercent}'
curl -s -X POST localhost:8090/api/connect -d '{"ssid":"HomeNetwork","passphrase":"secret123"}'
curl -N localhost:8090/api/events        # SSE stream
```

## Secure-link RPC

Transport: TCP, PSK handshake + AES-256-GCM records (see [ARCHITECTURE.md](ARCHITECTURE.md)). Methods mirror the facade:

`ping`, `methods`, `tools`, `scan`, `connect`, `disconnect`, `status`, `interfaces`, `signal`, `radioState`, `setRadio`, `savedNetworks`, `forgetNetwork`, `aircrackTools` (read-only suite inventory).

```kotlin
val client = LinkClient(host, port, LinkKey.fromHex(keyHex), clientId = "android-app")
client.connect()
client.startHeartbeat(5_000)
val scan = client.request("scan", jsonObject("rescan" to true)).get(30, TimeUnit.SECONDS)
client.addEventListener { topic, data -> /* wifi.event pushes */ }
```

Request: `{id, method, params}`. Response: `{id, ok, result}` or `{id, ok:false, error, message}`. Events: `{topic:"wifi.event", data: WifiEvent JSON}`.

## CLI

```
wifi-bridge <command> [options]
  tools | scan | status | interfaces | signal | connect | disconnect |
  radio [on|off] | saved | forget | serve | link-server | link-client |
  aircrack <subcommand> | version | help
```

Global: `--json --demo --sudo --iface I --merge-scans --timeout MS`.
Connect: `--ssid S [--password P] [--bssid B] [--hidden] [--security TYPE]`.
Link: `--key-file PATH | --key HEX | --passphrase PW`, `--host H --port P --method M [--params JSON]`.

Aircrack subcommands: `tools`, `monitor list|start|stop|check`, `capture`,
`inspect`, `crack`, `test`, `deauth`, `fakeauth`, `arp`, `decrypt`, `clean`,
`decloak`, `run <tool> [args…]`. CRACKING/ACTIVE operations require
`--authorize`; full reference in [AIRCRACK.md](AIRCRACK.md).

Exit codes: 0 success, 1 operation failure, 2 usage error.

## Android integration

```kotlin
class WifiApp : Application() {
    lateinit var bridge: UniversalWifiBridge
    override fun onCreate() {
        super.onCreate()
        bridge = UniversalWifiBridge(listOf(AndroidWifiAdapter(this)))
    }
}

// Before scanning on API 33+, request NEARBY_WIFI_DEVICES; on 28–32, ACCESS_FINE_LOCATION.
// See AndroidPermissions.requiredFor(Capability.SCAN).
// Radio toggle on 10+: startActivity(AndroidPermissions.wifiPanelIntent())
```

The Android module ships as an AAR via `./gradlew :bridge-android:assembleRelease` (auto-included when an SDK is present). For remote management, run `LinkClient` against a Linux daemon's `link-server` instead of touching the local radio.
