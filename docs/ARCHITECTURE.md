# Architecture

## Design goals

1. **One API, many tools.** Consumers program against `WifiBridge`; the bridge decides which installed tool serves each call.
2. **Honesty over illusion.** Adapters declare real capabilities, probe real availability, and return typed failures (`UNSUPPORTED`, `TOOL_MISSING`, `PERMISSION_DENIED`, …) instead of throwing or faking success.
3. **Zero dependencies.** Only the Kotlin standard library. `bridge-core` avoids `java.*` entirely so it can move to a Kotlin Multiplatform `commonMain` source set unchanged.
4. **Secure by default.** Loopback-only HTTP unless a token is supplied; cross-host module traffic always uses the authenticated encrypted link.
5. **Low latency.** Persistent connections, `TCP_NODELAY`, no per-request handshakes, direct-dispatch event path, bounded queues with drop-oldest backpressure.

## Module graph

```
bridge-core  ◄── bridge-exec ◄── bridge-tools-linux ◄───
     ▲              ▲                                  │
     │              ├────── bridge-tools-desktop ◄─────┤
     │              │                                  │
     │              └────── bridge-tools-aircrack ◄────┤
     │                                                 │
     ├── bridge-transport ◄────────────────────────────┤
     │                                                 │
     ├── bridge-android (framework-only, API 24+)      │
     │                                                 │
     └── bridge-universal ◄────────────────────────────┘
              ▲
              ├── bridge-daemon (HTTP + SSE + dashboard)
              └── bridge-cli
```

- **bridge-core** — `WifiBridge` / `WifiToolAdapter` contracts, models (`WifiNetwork`, `WifiInterface`, `ConnectionInfo`, `SignalQuality`, `SavedNetwork`, `WifiEvent`), `BridgeResult<T>` + `BridgeErrorCode`, capability enum, JSON codec, `SignalMath`, `SecurityClassifier`, canonical JSON serializers.
- **bridge-exec** — `ProcessRunner`: hard timeouts, concurrent stdout/stderr draining (no pipe deadlock), `sudo -n` prefixing, PATH resolution without `which`, deterministic `LC_ALL=C`. `TextParse`: ANSI stripping, nmcli terse splitting, quality math.
- **bridge-transport** — `BridgeCrypto` (HKDF, AES-GCM, HMAC, PBKDF2), `FrameCodec`, `SecureChannel`, `LinkHandshake`, `LinkServer`/`LinkClient`, `ModuleBus`, `LinkStats`.
- **bridge-tools-*** — one adapter + one pure parser object per tool. Parsers are static functions over captured output, which is what the fixture tests exercise. `bridge-tools-aircrack` additionally carries an `AuditPolicy` gate (CRACKING/ACTIVE operations denied by default) and a class-gated generic runner covering all 22 aircrack-ng binaries; its `AirodumpAdapter` joins the universal scan chain at low priority and never enables monitor mode implicitly.
- **bridge-universal** — `PlatformDetector`, `ToolRegistry`, `UniversalWifiBridge` (routing/fallback/merging/events/async), `SimulatedWifiAdapter`, `WifiModuleService`.
- **bridge-daemon** — `com.sun.net.httpserver` based REST + SSE server with token security and the static dashboard. JVM-only by design (Android apps are link clients or embed the bridge directly).
- **bridge-cli** — argument parsing and human/JSON renderers over the same facade.

## Request flow

```
CLI / REST / RPC client
        │
        ▼
UniversalWifiBridge.route(capability)
        │  ToolRegistry.routeFor: available adapters declaring the capability,
        │  ordered by explicit preference then built-in priority
        ▼
adapter #1 ──Failure──► adapter #2 ──Failure──► … ──► aggregated Failure
        │                                                  (most specific code preserved)
        ▼ Success
BridgeResult.Success ──► events (listeners + ModuleBus) ──► SSE / link broadcast
```

Priorities (Linux): `nmcli 100 > iwctl 90 > rfkill 90 (radio) > iw 80 > wpa_cli 70 > connmanctl 60 > ip 50 (interfaces) > iwconfig 40 > simulator 5`. `BridgeConfig.preferredTools` overrides ordering explicitly.

**Scanning** uses the best tool by default (fast path). `mergeScans=true` queries every scan-capable tool and merges: dedupe by BSSID (falling back to SSID), strongest signal wins, capability lists union, `inUse` sticky. **Interfaces** always merge across tools because different tools see different subsets (e.g. `ip` sees addressing, `iw` sees phy modes).

## Wire protocol (secure module link)

### Framing

Every frame is `[4-byte big-endian length][payload]`, capped at 1 MiB.

### Handshake (plaintext JSON frames, mutual PSK proof)

```
C → S  hello      {v:1, cn:<32B hex>, id:<clientId>}
S → C  challenge  {sn:<32B hex>, proof:HMAC(psk,"wifi-bridge/server"||cn||sn)}
C → S  auth       {proof:HMAC(psk,"wifi-bridge/client"||cn||sn)}
S → C  ready      {sid:<8B hex>}
```

Both proofs are compared in constant time. The PSK never crosses the wire. Session keys: `HKDF-SHA256(ikm=psk, salt=cn||sn, info="wifi-bridge/c2s"|"wifi-bridge/s2c", L=32)` — directional, so a reflected record can never decrypt.

### Encrypted records

```
[1-byte type][8-byte BE sequence][12-byte nonce][AES-256-GCM ciphertext+tag]
AAD = type || sequence
```

Types: `REQUEST(1) RESPONSE(2) EVENT(3) PING(4) PONG(5) CLOSE(6)`.

- **Replay protection:** the receiver requires strictly increasing sequences per direction. Sequence assignment happens *under the write lock* so concurrent senders can never reorder the wire (a regression test enforces this).
- **Integrity:** type and sequence are bound into the GCM AAD; flipping either invalidates the tag.
- **Confidentiality:** fresh random 96-bit nonce per record.

### RPC

`REQUEST {id, method, params}` → `RESPONSE {id, ok, result | error, message}`. `PING {ts}` → `PONG {ts}` gives microsecond RTT samples (rolling 64-sample window). Events are `{topic, data}` pushed server→client. The client correlates responses by id, enforces per-request timeouts, and can auto-reconnect with exponential backoff (1 s → 30 s cap).

## Threading model

| Component | Threads | Notes |
|---|---|---|
| `ProcessRunner` | 2 drain threads per command | Prevents pipe deadlock; hard timeout + `destroyForcibly` |
| `ModuleBus` | 1 dispatcher | Bounded queue (4096), drop-oldest overflow counter; `publishDirect` bypasses the queue for the hot path |
| `LinkServer` | acceptor + cached workers | Handshake and request handling off the acceptor; writes serialized per channel |
| `LinkClient` | reader + scheduler | Scheduler owns heartbeats, timeouts, reconnects |
| `BridgeDaemon` | cached HTTP pool + 1 SSE writer per client + poller | Slow SSE clients drop oldest frames, never stall the bus |
| `UniversalWifiBridge` | 2 workers | Backs the `async()` CompletableFuture facade |

All threads are daemons; every component has an explicit `close()`/`stop()`.

## Event system

`WifiEvent` (sealed): `ScanCompleted`, `ConnectionChanged`, `SignalChanged`, `InterfaceChanged`, `RadioChanged`, `ToolStatusChanged`, `LinkLatency`, `Error`. Adapters emit native events (Android broadcasts/network callbacks, simulator state changes); the dispatcher adds operation-level events; the daemon poller adds periodic status/signal deltas. Everything fans out to local listeners, the `ModuleBus` (`wifi.event` topic), SSE clients, and link clients — one event, every surface.

## Build system

Two paths produce the same artifacts from the same sources:

1. **Gradle** (`./gradlew build`) — canonical for end users; Kotlin 2.0.21, JVM toolchain 17, Android module auto-included when an SDK is detected. `runTests` JavaExec runs the same suite as CI.
2. **kotlinc scripts** (`scripts/build.sh`, `scripts/test.sh`) — verified in restricted sandboxes; bootstraps JDK (PyPI `jdk4py`) and Kotlin (npm `kotlin-compiler`) outside the repo, compiles modules in dependency order, compile-checks `bridge-android` against `android-34.jar`, and bundles dashboard resources into the daemon jar.

The Android adapter is compile-verified against real SDK stubs in CI; runtime behaviour follows the documented API-level branches (suggestions on 29+, `NetworkCapabilities.transportInfo` on 31+, legacy `WifiConfiguration` below 29).
