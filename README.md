# Android-Bridger-Wifi

**One Kotlin API over every WiFi tool — from Linux CLI utilities to the Android framework, Windows `netsh` and macOS `networksetup` — with secure, low-latency communication between network modules.**

Android-Bridger-Wifi is a dependency-free Kotlin bridge that unifies the fragmented WiFi management ecosystem behind a single, capability-aware API. It probes what is actually installed on the host, routes each operation to the best available tool, falls back automatically when a tool fails, and merges results across tools — then exposes everything through a CLI, a REST/SSE web dashboard, and an authenticated encrypted module link.

```
┌────────────────────────────────────────────────────────────────────────┐
│                        Unified Kotlin API (WifiBridge)                  │
│   scan · connect · disconnect · status · interfaces · signal · radio   │
├────────────────────────────────────────────────────────────────────────┤
│                     Universal dispatcher + fallback chains              │
├──────────────┬──────────────┬──────────────┬──────────────┬────────────┤
│ Linux tools  │ Android      │ Windows      │ macOS        │ Simulator  │
│ nmcli        │ WifiManager  │ netsh wlan   │ networksetup │ (demo/CI)  │
│ iw           │ Suggestions  │              │ airport      │            │
│ iwctl        │ ConnManager  │              │              │            │
│ wpa_cli      │              │              │              │            │
│ connmanctl   │              │              │              │            │
│ iwconfig     │              │              │              │            │
│ iwlist       │              │              │              │            │
│ ip · rfkill  │              │              │              │            │
├──────────────┴──────────────┴──────────────┴──────────────┴────────────
│   Secure module link: PSK handshake · AES-256-GCM · replay protection   │
│   In-process module bus · CLI · HTTP/SSE daemon · web dashboard         │
└────────────────────────────────────────────────────────────────────────┘
```

## Highlights

- **Universal tool coverage** — 8 Linux tools (`nmcli`, `iw`, `iwctl`, `wpa_cli`, `connmanctl`, `iwconfig`/`iwlist`, `ip`, `rfkill`), the Android framework (`WifiManager` + `ConnectivityManager` + network suggestions), Windows (`netsh wlan`), macOS (`networksetup` + `airport`), and the **full 22-binary aircrack-ng audit suite**. Every adapter declares its capabilities honestly and reports exactly why it is unavailable when it is.
- **Security-audit bridge** — airodump-ng capture, airmon-ng monitor control, aircrack-ng key recovery, aireplay-ng injection and the whole suite long tail behind one typed API. Offensive operations are **denied by default**: cracking/injection need explicit authorization (`--authorize` / `AuditPolicy`), targets can be scoped to your own BSSIDs, infinite deauth is refused, and the daemon/link expose read-only probes only. See [docs/AIRCRACK.md](docs/AIRCRACK.md).
- **One unified API** — `WifiBridge` with typed models (`WifiNetwork`, `ConnectionInfo`, `SignalQuality`, …), uniform `BridgeResult` errors, capability-based routing, automatic fallback, and cross-tool scan merging (dedupe by BSSID, strongest signal wins).
- **Cross-platform mobile** — the Android adapter is compile-verified against the Android 14 (API 34) SDK and runs on API 24+, modelling platform realities honestly: scan throttling, suggestion-based connecting with user approval, restricted radio toggling on Android 10+, and the exact runtime permissions each operation needs.
- **Secure, low-latency module communication** — a binary RPC link with mutual PSK authentication (HMAC-SHA256 challenge/response), HKDF-derived directional AES-256-GCM keys, monotonic sequence numbers bound into the GCM AAD (replay protection), `TCP_NODELAY`, persistent connections, heartbeat RTT measurement, and auto-reconnect with backoff. An in-process `ModuleBus` gives the same event semantics locally with bounded backpressure.
- **Web dashboard** — a polished dark-mode single-page app served by the daemon: live tool matrix, network table with signal bars and security chips, connect/disconnect/radio controls, saved-network management, SSE event stream, and a latency sparkline.
- **Zero third-party dependencies** — only the Kotlin standard library. No coroutines/Maven artifacts required at runtime, which keeps the core portable (it can move to a Kotlin Multiplatform `commonMain` source set unchanged) and trivially embeddable on Android.
- **181 tests, all green** — parser fixtures captured from real tool output (including airodump CSV, airmon/aircrack/aireplay/airdecap output), RFC 5869 HKDF vectors, tamper/replay attack tests, concurrency regression tests, authorization-gate tests, dispatcher fallback/merge tests, and full HTTP/SSE/RPC integration tests.

## Quick start

### 1. Build

Two supported paths:

```bash
# Canonical Gradle build (needs Maven Central access)
./gradlew build          # compiles all JVM modules; Android module auto-included when an SDK is present
./gradlew runTests       # runs the full test suite

# kotlinc-only build (no Gradle/Maven access needed — verified in restricted CI)
scripts/build.sh         # bootstraps JDK + Kotlin compiler if missing, compiles every module
scripts/test.sh          # runs the full test suite
```

The kotlinc path fetches its toolchain from PyPI (`jdk4py`) and npm (`kotlin-compiler`) — see `scripts/setup-toolchain.sh`. Nothing is installed into the repository.

### 2. Run the web dashboard

```bash
# Demo mode — simulated radio, safe to expose, clearly labelled
./wifi-bridge serve --demo --host 0.0.0.0 --port 8090

# Live mode — real tools; loopback is trusted, remote binds require a token
./wifi-bridge serve --port 8090 --sudo
./wifi-bridge serve --host 0.0.0.0 --token <hex-token>
```

Open `http://localhost:8090/`. In demo mode every response is labelled **DEMO · simulated** and no real radio is touched.

### 3. Use the unified CLI

```bash
./wifi-bridge tools                          # probe every bridged tool on this platform
./wifi-bridge scan                           # scan via the best available tool
./wifi-bridge scan --json                    # machine-readable output
./wifi-bridge status                         # current association
./wifi-bridge connect --ssid HomeNetwork --password secret123
./wifi-bridge disconnect
./wifi-bridge radio off                      # rfkill / nmcli / netsh / networksetup
./wifi-bridge saved                          # stored profiles
./wifi-bridge forget --ssid CoffeeShop
./wifi-bridge interfaces
```

### 3b. Aircrack-ng audit suite (authorized networks only)

```bash
./wifi-bridge aircrack tools                          # inventory all 22 suite binaries
./wifi-bridge aircrack monitor start --iface wlan0    # enable monitor mode
./wifi-bridge aircrack capture --iface wlan0mon --seconds 30   # passive capture
./wifi-bridge aircrack inspect --capture audit-01.cap # targets + handshakes
./wifi-bridge aircrack crack --capture audit-01.cap --wordlist words.txt --authorize
./wifi-bridge aircrack deauth --iface wlan0mon --bssid <BSSID> --count 5 --authorize
./wifi-bridge aircrack monitor stop --iface wlan0mon
```

Cracking and injection are denied unless you pass `--authorize`; see
[docs/AIRCRACK.md](docs/AIRCRACK.md) for the full safety model and command set.

### 4. Secure module link (cross-device network management)

```bash
# On the Linux box — serve the unified API over the encrypted link
./wifi-bridge link-server --port 8091 --key-file bridge.psk

# From any module (another machine, an Android app, a script)
./wifi-bridge link-client --host 10.0.0.5 --port 8091 --key-file bridge.psk --method scan
./wifi-bridge link-client --host 10.0.0.5 --port 8091 --key-file bridge.psk \
    --method connect --params '{"ssid":"HomeNetwork","passphrase":"secret123"}'
```

Generate a key with `./wifi-bridge link-server --port 8091 --passphrase "…"`, or let the server generate one and print it. The daemon can also serve the link alongside HTTP: `serve --link-port 8091 --key-file bridge.psk`.

### 5. Embed in Kotlin

```kotlin
// Desktop / server — auto-detects the platform and wires the native tool set
val bridge = UniversalWifiBridge.create(BridgeConfig(useSudo = true))

val scan = bridge.scan()
if (scan is BridgeResult.Success) {
    scan.value.networks.forEach { println("${it.ssid} ${it.signal?.effectivePercent}%") }
}

bridge.connect(ConnectionRequest("HomeNetwork", passphrase = "secret123"))
bridge.addEventListener { event -> println(event) }

// Non-blocking facade for UI threads
val future = bridge.async().scan()
```

```kotlin
// Android — supply the framework adapter explicitly
val bridge = UniversalWifiBridge(listOf(AndroidWifiAdapter(context)))
// Declare permissions per AndroidPermissions.requiredFor(Capability.SCAN)
// and launch AndroidPermissions.wifiPanelIntent() for radio control on 10+.
```

## Repository layout

| Module | Purpose |
|---|---|
| `bridge-core` | Unified API, models, capability registry, JSON codec, signal/security math. Pure Kotlin stdlib — KMP-portable. |
| `bridge-exec` | Bounded, deadlock-free external process execution + shared text parsers. |
| `bridge-transport` | Secure channel (PSK handshake, AES-256-GCM, replay protection), RPC link server/client, in-process module bus, latency stats. |
| `bridge-tools-linux` | Adapters + parsers for nmcli, iw, iwctl, wpa_cli, connmanctl, iwconfig/iwlist, ip, rfkill. |
| `bridge-tools-desktop` | Windows netsh and macOS networksetup/airport adapters + parsers. |
| `bridge-tools-aircrack` | Full aircrack-ng suite bridge (22 tools): typed audit operations, authorization policy, pure parsers, universal scan adapter. |
| `bridge-android` | Android WifiManager/ConnectivityManager adapter (API 24+, compile-verified against API 34). |
| `bridge-universal` | Platform detection, tool registry, dispatcher with fallback/merging, simulator, RPC service surface. |
| `bridge-daemon` | HTTP + SSE daemon, token security, web dashboard assets. |
| `bridge-cli` | Unified command-line interface. |
| `bridge-tests` | Zero-dependency test kit + 181 tests with captured tool-output fixtures. |

## Documentation

- [Architecture](docs/ARCHITECTURE.md) — module design, routing, wire protocol, threading.
- [Security](docs/SECURITY.md) — threat model, crypto design, operational guidance, limitations.
- [Tool matrix](docs/TOOL-MATRIX.md) — every bridged tool, its capabilities and platform caveats.
- [Aircrack-ng suite](docs/AIRCRACK.md) — full audit-suite bridge: safety model, tool matrix, CLI/API usage.
- [API reference](docs/API.md) — Kotlin API, REST endpoints, RPC methods, JSON shapes.

## Platform support

| Platform | Scanning | Connecting | Radio | Notes |
|---|---|---|---|---|
| Linux (NetworkManager) | ✅ | ✅ PSK/EAP profiles | ✅ | Preferred path |
| Linux (iwd) | ✅ | ✅ | — | Full-featured alternative |
| Linux (wpa_supplicant) | ✅ | ✅ | — | Driver-agnostic |
| Linux (ConnMan) | ✅ | open/known services | ✅ | Embedded/automotive |
| Linux (wireless-tools) | ✅ | open/WEP | — | Legacy fallback |
| Linux (ip/rfkill) | inventory | — | ✅ | Interface + kill-switch authority |
| Android 7–14+ | ✅ (throttled) | ✅ suggestions (user approval) | ⚠️ Settings panel on 10+ | Runtime permissions required |
| Windows 10/11 | ✅ | ✅ profile XML | ✅ (admin) | English netsh output |
| macOS | ⚠️ airport removed in 14+ | ✅ | ✅ | Management APIs remain |

## Honest limitations

- **No WiFi hardware in CI?** The simulator backend keeps every surface functional and clearly labelled; real adapters report `TOOL_MISSING` with reasons instead of pretending.
- **macOS 14+** removed `airport -s`; scanning there needs a CoreWLAN client (documented, not faked).
- **Android** cannot force-disconnect or toggle the radio programmatically on 10+; the adapter returns `UNSUPPORTED` with the supported alternative instead of silently failing.
- **netsh** output is localised on non-English Windows; parsers expect English labels.
- **Aircrack-ng** is a security-audit toolkit: offensive operations are denied by default and require explicit authorization. The suite is parser-tested against captured output and API-verified, but not run against real radio hardware in CI (no monitor-mode NIC here). Use only on networks you own or are authorized to test.
- The secure link provides mutual auth + confidentiality + integrity + replay protection, but **not forward secrecy** (PSK-based). Rotate keys periodically; see [SECURITY.md](docs/SECURITY.md).

## License

Apache-2.0. See individual tool documentation for the licenses of the underlying utilities this bridge orchestrates.
