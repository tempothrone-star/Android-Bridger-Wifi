# Aircrack-ng Suite Bridge

`bridge-tools-aircrack` bridges the **full aircrack-ng suite** (22 binaries) behind the
same unified, honestly-probed API as every other tool family in Android-Bridger-Wifi.

> **Authorized use only.** The aircrack-ng suite is a security-audit toolkit.
> Capture, key recovery and frame injection are only lawful on networks you own
> or have explicit written permission to test. The bridge enforces this posture
> in code: offensive operations are denied by default and must be explicitly
> authorized per call (library) or per invocation (CLI `--authorize`).

## Safety model

Every suite binary is classified, and the class drives an authorization gate
(`AuditPolicy`) that runs **before** any process is spawned:

| Class | Meaning | Gate |
|---|---|---|
| `CONFIG` | Local interface configuration (airmon-ng, airserv-ng, OUI update) | none (root still required by the OS) |
| `PASSIVE` | Listening / offline file processing (airodump-ng, airdecap-ng, wpaclean, …) | none |
| `CRACKING` | Key recovery from captures (aircrack-ng) | `allowCracking = true` |
| `ACTIVE` | Frame injection / rogue AP / automated attacks (aireplay-ng, airbase-ng, besside-ng, …) | `allowActiveAttacks = true` |

Additional controls:

- **Target scoping** — `AuditPolicy.authorizedTargets` restricts CRACKING/ACTIVE
  operations to an explicit set of BSSIDs/SSIDs (case-insensitive).
- **No infinite attacks** — `deauth(count = 0)` (aircrack's "infinite" mode) is
  refused; counts are bounded to 1..1024.
- **Bounded execution** — every command has a hard timeout; long-running
  servers (airbase/airserv/besside) run bounded through `run()` or under your
  own supervision.
- **No remote trigger** — the HTTP daemon and the secure link expose
  **read-only probes only** (`/api/aircrack/tools`, `/api/aircrack/monitor`,
  RPC `aircrackTools`). There is deliberately no REST/RPC route for capture,
  cracking or injection; those are local CLI/library operations.
- **Monitor mode is never implicit** — the universal scan adapter refuses to
  scan without an existing monitor interface; it will not silently knock your
  station offline.

## Tool matrix

| Tool | Class | Purpose | Monitor | Root |
|---|---|---|---|---|
| aircrack-ng | CRACKING | WEP/WPA/WPA2-PSK key recovery | – | – |
| airodump-ng | PASSIVE | 802.11 capture + network/client discovery | ✔ | ✔ |
| airmon-ng | CONFIG | Monitor mode on/off, interference check | – | ✔ |
| aireplay-ng | ACTIVE | Deauth, fake auth, ARP replay, injection test | ✔ | ✔ |
| airdecap-ng | PASSIVE | Decrypt captures with a known key | – | – |
| airdecloak-ng | PASSIVE | Remove WEP cloaking frames | – | – |
| airbase-ng | ACTIVE | Software AP for client-side testing | ✔ | ✔ |
| airserv-ng | CONFIG | Serve a wireless card over TCP | ✔ | ✔ |
| airtun-ng | ACTIVE | Virtual 802.11 tunnel interface | ✔ | ✔ |
| besside-ng | ACTIVE | Automated handshake collection + cracking | ✔ | ✔ |
| besside-ng-crawler | PASSIVE | Crawl capture dirs for EAPOL handshakes | – | – |
| easside-ng | ACTIVE | WEP AP communication without the key | ✔ | ✔ |
| wesside-ng | ACTIVE | Automated WEP recovery via injection | ✔ | ✔ |
| tkiptun-ng | ACTIVE | TKIP MIC research tool | ✔ | ✔ |
| airventriloquist-ng | ACTIVE | Encrypted-frame injection research | ✔ | ✔ |
| packetforge-ng | PASSIVE | Craft encrypted frames offline | – | – |
| ivstools | PASSIVE | Convert/merge .ivs files | – | – |
| makeivs-ng | PASSIVE | Generate synthetic IV captures | – | – |
| wpaclean | PASSIVE | Reduce captures to handshakes | – | – |
| buddy-ng | PASSIVE | easside-ng helper server | – | – |
| airodump-ng-oui-update | CONFIG | Refresh IEEE OUI database | – | ✔ |
| airgraph-ng | PASSIVE | Graph client/AP relationships | – | – |

Typed wrappers exist for the high-traffic operations (monitor, capture, crack,
inspect, deauth, fakeauth, arp, injection test, decrypt, clean, decloak); every
other binary is reachable through the class-gated generic `run()`.

## CLI

```bash
# Inventory — what is installed, what each tool does, its risk class
./wifi-bridge aircrack tools [--json]

# Monitor mode (CONFIG — no --authorize needed)
./wifi-bridge aircrack monitor list
./wifi-bridge aircrack monitor check [--kill]
./wifi-bridge aircrack monitor start --iface wlan0 [--channel 6]
./wifi-bridge aircrack monitor stop --iface wlan0mon

# Passive capture (PASSIVE) — bounded, harvests CSV + pcap
./wifi-bridge aircrack capture --iface wlan0mon --seconds 30 [--channel 6] [--bssid B] [--out prefix]

# Capture inspection (PASSIVE)
./wifi-bridge aircrack inspect --capture audit-01.cap

# Key recovery (CRACKING — needs --authorize)
./wifi-bridge aircrack crack --capture audit-01.cap --wordlist words.txt --bssid B --authorize

# Injection family (ACTIVE — needs --authorize)
./wifi-bridge aircrack test --iface wlan0mon --authorize
./wifi-bridge aircrack deauth --iface wlan0mon --bssid B [--client C] [--count 5] --authorize
./wifi-bridge aircrack fakeauth --iface wlan0mon --bssid B [--ssid S] --authorize
./wifi-bridge aircrack arp --iface wlan0mon --bssid B --authorize

# Decryption + hygiene (PASSIVE — you already hold the key)
./wifi-bridge aircrack decrypt --capture audit-01.cap --password PW --ssid HomeNetwork
./wifi-bridge aircrack decrypt --capture wep-01.cap --wep-key 3132333435
./wifi-bridge aircrack clean --capture big.cap --out handshake-only.cap
./wifi-bridge aircrack decloak --capture cloaked.cap --out clean.cap --bssid B

# Any other suite binary, gated by its class
./wifi-bridge aircrack run besside-ng --authorize --timeout 60000 -- wlan0mon
./wifi-bridge aircrack run packetforge-ng -- -0 -a B -h C -w out.cap ...
```

Without `--authorize`, CRACKING/ACTIVE calls fail with `PERMISSION_DENIED`
(exit code 1) before any process is spawned. `--json` works on every
subcommand.

## Kotlin API

```kotlin
import bridger.wifi.tools.aircrack.*
import bridger.wifi.exec.ProcessRunner

// Passive workflow — default policy is enough.
val suite = AircrackSuite(ProcessRunner(useSudo = true))
suite.probeAll()                                   // honest inventory
suite.checkInterference()                          // airmon-ng check
val mon = suite.startMonitor("wlan0", channel = 6) // CONFIG
val cap = suite.capture(mon.monitorInterface!!, seconds = 30)
cap.networks.forEach { println("${it.bssid} ${it.ssid} ${it.security}") }
cap.clients.forEach { println("${it.stationMac} → ${it.bssid ?: "probing"}") }

// Authorized audit — explicit, optionally scoped to your own AP.
val audit = AircrackSuite(
    ProcessRunner(useSudo = true),
    policy = AuditPolicy(
        allowCracking = true,
        allowActiveAttacks = true,
        authorizedTargets = setOf("A0:B1:C2:D3:E4:F5")   // my AP only
    )
)
val crack = audit.crack(cap.captureFiles.first { it.endsWith(".cap") },
                        wordlist = "/usr/share/wordlists/rockyou.txt")
val test = audit.injectionTest(mon.monitorInterface!!)
audit.stopMonitor(mon.monitorInterface!!)
```

### Universal API integration

`AirodumpAdapter` plugs airodump-ng into `UniversalWifiBridge` as a specialist
scanner (priority 30, capabilities `SCAN` + `INTERFACES`). It is registered
automatically on Linux/macOS and reports `missing` when the suite is not
installed. Because monitor capture is disruptive, it only runs when you pass a
monitor interface explicitly:

```kotlin
val bridge = UniversalWifiBridge.create()
bridge.scan(ScanRequest(interfaceName = "wlan0mon"))  // hidden SSIDs + clients
```

## Daemon & secure link (read-only)

| Surface | Route | Behaviour |
|---|---|---|
| HTTP | `GET /api/aircrack/tools` | 22-tool inventory with class/purpose/availability |
| HTTP | `GET /api/aircrack/monitor` | airmon-ng interface list (502 `TOOL_MISSING` if absent) |
| RPC | `aircrackTools` | Same inventory over the encrypted link |
| HTTP/RPC | anything active | **Not exposed** — 404 / unknown method |

## Implementation notes

- **Parsers are pure** (`AircrackParser`): airodump CSV (both sections, comma
  ESSIDs, hidden networks, `(not associated)` clients), airmon-ng modern +
  legacy tables, `airmon-ng start` (mac80211 vif and legacy `mon0` forms),
  aircrack KEY FOUND (WPA passphrase, WEP hex + ASCII), aireplay deauth ACK
  accounting / fake-auth AID / injection test, airdecap summaries. All are
  fixture-tested (44 tests).
- **Capture semantics**: airodump-ng never exits on its own; the bridge runs it
  with `--write-interval 1` and treats the hard timeout as the normal stop
  signal, then harvests `<prefix>-01.csv` / `.cap`.
- **Channel mapping**: CSV channels map to 2.4 GHz (1–14) and 5 GHz (32–177)
  centre frequencies; 6 GHz channel numbers are ambiguous in the CSV format
  and are left unmapped rather than guessed.
- **Honest probing**: availability = executable on PATH; version parsed from
  the suite banner. Nothing is simulated — when the suite is absent every
  entry reports `missing` with an install hint.
