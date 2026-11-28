# Tool matrix

Every tool the bridge wraps, what it can do, and its honest caveats. Capability legend:
**S** scan · **C** connect · **D** disconnect · **T** status · **I** interfaces · **G** signal · **R** radio · **N** saved networks · **F** forget.

## Linux

| Tool | Family | Capabilities | Priority | Caveats |
|---|---|---|---|---|
| `nmcli` | NetworkManager | S C D T I G R N F | 100 | Preferred when NetworkManager runs. Passphrase goes via argv (local `ps` visibility). |
| `iwctl` | iwd | S C D T I G N F | 90 | Full-featured; requires the iwd daemon. Tables are ANSI-stripped. |
| `iw` | nl80211 | S C D T I G | 80 | Kernel-authoritative scans/link. Connecting limited to open/WEP — WPA needs a supplicant, so the dispatcher routes secured connects elsewhere. Scan usually needs root (`sudo -n`). |
| `wpa_cli` | wpa_supplicant | S C D T I G N F | 70 | Driver-agnostic. Needs control-socket access (root or `ctrl_interface` group). Multi-step profile provisioning handled automatically. |
| `connmanctl` | ConnMan | S C D T I R N | 60 | Embedded/automotive. New secured networks need ConnMan's interactive agent; connect works for open/known services. SSIDs hex-decoded from service ids. |
| `iwconfig`/`iwlist` | wireless-tools | S C D T I G | 40 | Legacy pre-nl80211 fallback. WPA joining unsupported (use wpa_cli). |
| `ip` | iproute2 | I | 50 | Interface inventory + addressing. WiFi detection via sysfs (`phy80211`/`wireless`). JSON (`-j`) with text fallback. |
| `rfkill` | util-linux | R | 90 | Kernel kill-switch authority; soft + hard block. Classic and ≥2.38 table formats parsed. |

## Android (framework)

| Surface | Capabilities | Notes |
|---|---|---|
| `WifiManager.scanResults` / `startScan` | S | Throttled (4/2 min foreground, API 28+); cached results always returned; runtime permission required. |
| `WifiNetworkSuggestion` (API 29+) | C N F | User approves first association; WPA2/WPA3 passphrase builders; hidden SSID support. |
| `WifiConfiguration` (API < 29) | C N F | Legacy add/enable/reconnect path. |
| `ConnectivityManager` + `NetworkCapabilities` | T G | `transportInfo as WifiInfo` on API 31+; `LinkProperties` for IPv4/gateway. |
| `NetworkInterface` | I | Real `wlan*` enumeration with MAC/state. |
| `isWifiEnabled` / `setWifiEnabled` | R | Toggle restricted on API 29+ → `UNSUPPORTED` + `Settings.Panel.ACTION_WIFI` intent helper. |
| Disconnect | D | No public force-disconnect; removes the app's suggestions (best effort, documented). |
| Events | — | `SCAN_RESULTS_AVAILABLE_ACTION`, `WIFI_STATE_CHANGED_ACTION`, default network callback. |

Compile-verified against android-34 (Android 14) SDK stubs; minSdk 24.

## Windows

| Tool | Capabilities | Notes |
|---|---|---|
| `netsh wlan show networks mode=bssid` | S | Multiple BSSIDs per SSID preserved. |
| `netsh wlan connect` + profile XML | C | Passphrase networks provisioned via temp profile XML (deleted after use); WPA2/WPA3-PSK auth selection. |
| `netsh wlan disconnect` | D | |
| `netsh wlan show interfaces` | T I G | Signal %, rates, channel, security. |
| `netsh interface set interface` | R | Requires admin. |
| `netsh wlan show/delete profile` | N F | |

Parsers expect English column labels (netsh is localised).

## macOS

| Tool | Capabilities | Notes |
|---|---|---|
| `airport -s` | S | **Removed in macOS 14 (Sonoma)** — adapter returns `UNSUPPORTED` with guidance instead of faking. |
| `networksetup -setairportnetwork` | C | |
| `networksetup -getairportnetwork` | T | |
| `networksetup -listallhardwareports` | I | WiFi ports filtered (Wi-Fi/AirPort). |
| `airport -I` | G | RSSI/noise/txRate when available. |
| `networksetup -get/setairportpower` | R | |
| `networksetup -list/removepreferredwirelessnetworks` | N F | |
| `airport -z` | D | Disassociation when the utility exists. |

## Aircrack-ng suite (security audit — Linux/macOS)

22 binaries bridged with an authorization policy. Passive/CONFIG operations run
freely; CRACKING and ACTIVE need explicit authorization. Full detail in
[AIRCRACK.md](AIRCRACK.md).

| Tool | Class | Capabilities | Notes |
|---|---|---|---|
| `airodump-ng` | PASSIVE | S I | Monitor-mode capture; hidden SSIDs + clients. Universal scan adapter, priority 30. Needs a monitor interface. |
| `airmon-ng` | CONFIG | I | Monitor mode start/stop/check. |
| `aircrack-ng` | CRACKING | — | WEP/WPA-PSK key recovery. Gated. |
| `aireplay-ng` | ACTIVE | — | Deauth/fakeauth/ARP/injection test. Gated; infinite deauth refused. |
| `airdecap-ng` | PASSIVE | — | Decrypt captures with a known key. |
| `airdecloak-ng` | PASSIVE | — | Remove WEP cloaking. |
| `airbase-ng` | ACTIVE | — | Soft AP. Gated. |
| `airserv-ng` | CONFIG | — | Card-over-TCP server. |
| `airtun-ng` | ACTIVE | — | 802.11 tunnel. Gated. |
| `besside-ng` / `wesside-ng` / `easside-ng` / `tkiptun-ng` / `airventriloquist-ng` | ACTIVE | — | Automated attack/research tools. Gated. |
| `packetforge-ng` / `ivstools` / `makeivs-ng` / `wpaclean` / `buddy-ng` / `besside-ng-crawler` / `airgraph-ng` | PASSIVE | — | Offline capture crafting/hygiene. |
| `airodump-ng-oui-update` | CONFIG | — | OUI database refresh. |

`S`=scan `I`=interfaces. The long tail is reachable via the class-gated generic
`AircrackSuite.run(toolId, args)` / `wifi-bridge aircrack run <tool>`.

## Simulator

| Backend | Capabilities | Notes |
|---|---|---|
| `SimulatedWifiAdapter` | S C D T I G R N F | Deterministic seed, plausible jitter, full state machine. Priority 5 so real tools always win. Powers demo mode and hardware-less CI. Clearly labelled everywhere. |

## Routing summary

- **Scan:** best available tool (or merge across all with `--merge-scans`). airodump-ng (priority 30) joins the chain only when a monitor interface is passed explicitly.
- **Connect:** nmcli → iwctl → wpa_cli → connmanctl (open/known) → iw/iwconfig (open/WEP) → Android suggestions / netsh / networksetup.
- **Radio:** rfkill → nmcli → connmanctl → netsh → networksetup (Android: panel intent).
- **Interfaces:** merged across ip + iw + nmcli + iwctl + wpa_cli + platform APIs.
- **Status/signal:** highest-priority tool that reports association.

Explicit ordering: `BridgeConfig(preferredTools = listOf("iwctl", "nmcli"))` or `--iface` to pin an interface.
