# Security

## Threat model

The bridge manages WiFi radios and credentials, so it treats every boundary as hostile:

| Boundary | Threat | Mitigation |
|---|---|---|
| Remote HTTP client | Unauthenticated control of the radio | Live mode binds loopback by default; non-loopback **requires** a bearer token (daemon refuses to start otherwise). Demo mode is simulated-only and labelled. |
| Module link peer | Impersonation, eavesdropping, tampering, replay | Mutual PSK challenge/response, directional AES-256-GCM, AAD-bound monotonic sequences, constant-time proof comparison, 1 MiB frame cap. |
| Hostile tool output | Parser crashes, injection | Parsers are pure functions over bounded text; commands are argv lists (never shell strings); SSIDs are escaped everywhere they render. |
| Local processes | Credential leakage via argv/env | Passphrases are passed to tools that require argv (nmcli/netsh) — documented; netsh profile XML is written to a temp file and deleted immediately; link keys live in 0600 files, never in Git (`.gitignore`). |
| Slow consumers | Memory exhaustion / stall | Bounded bus queue (drop-oldest + counter), bounded SSE queues, frame size cap, request timeouts, hard process timeouts. |

## Cryptographic design (module link)

- **Key material** — 256-bit PSK. Prefer `LinkKey.generate()` (random) shared out-of-band in a key file. `LinkKey.fromPassphrase()` stretches with PBKDF2-HMAC-SHA256 (210,000 iterations; SHA1 fallback only on Android < API 26 where SHA256 is unavailable).
- **Handshake** — both sides prove PSK knowledge with HMAC-SHA256 over role-labelled transcript (`"wifi-bridge/server" || cn || sn` and `"wifi-bridge/client" || cn || sn`). Fresh 32-byte nonces per session. Proofs compared with `constantTimeEquals`. Wrong keys fail closed with `AUTH_FAILED`; failures are counted in `LinkStats.authFailures`.
- **Session keys** — HKDF-SHA256 (RFC 5869, verified against the RFC test vector) with `salt = cn || sn` and distinct `info` labels per direction. Reflection attacks cannot decrypt.
- **Records** — AES-256-GCM, 128-bit tag, fresh random 96-bit nonce per record. AAD binds the message type and the 64-bit sequence. Receivers enforce strictly increasing sequences per direction; sequence assignment is inside the write lock so concurrent senders cannot reorder the wire (covered by a dedicated regression test).
- **Transport** — TCP with `TCP_NODELAY` and keepalive. The link is a binary protocol: stray HTTP probes are rejected as invalid frames, not parsed.

### What the link does NOT provide

- **No forward secrecy.** Compromise of the PSK exposes recorded sessions. Rotate keys periodically; a future revision can add an ephemeral ECDH exchange.
- **No peer identity beyond the PSK.** Anyone with the key is a trusted module. Use one key per trust domain.
- **No authorization granularity.** Any authenticated module can call any method. Put untrusted modules behind a filtering proxy if you need per-method ACLs.

## HTTP daemon

- Default bind `127.0.0.1`; loopback clients are trusted (standard dev-tool practice).
- Non-loopback live mode: bearer token required (`Authorization: Bearer …`, `?token=` for EventSource, or `bridge_token` cookie). Tokens are 24 random bytes hex-encoded; supply your own with `--token` or let the daemon generate and print one.
- `--demo` is the only unauthenticated remote mode. It serves the **simulator exclusively** — no real radio access is possible — and every response carries `mode: "demo"`.
- JSON responses set `Cache-Control: no-store`. Static assets are served from the classpath, never from user-controlled paths.
- The daemon never exposes the link PSK or WiFi passphrases through any endpoint.

## Credential handling

- WiFi passphrases exist only in memory and in the argv of tools that require it (`nmcli`, `netsh`). This is visible to local `ps` — prefer pre-provisioned profiles where your threat model requires it. The netsh adapter writes profile XML to a temp file and deletes it in a `finally` block.
- Link keys: `.gitignore` excludes `*.psk`, `*.key`, `bridge-secret.txt`. Store key files with `0600` permissions.
- The CLI prints generated PSKs once at startup for out-of-band sharing; redirect or clear your terminal history accordingly.

## Platform permission guidance (Android)

`AndroidPermissions` documents the exact runtime permissions per capability:

- API 33+: `NEARBY_WIFI_DEVICES` (declare `neverForLocation` when location is never derived).
- API 28–32: `ACCESS_FINE_LOCATION` (and location services enabled).
- All versions: `ACCESS_WIFI_STATE`, `CHANGE_WIFI_STATE` (install-time).

The library manifest deliberately declares **no** permissions — consuming apps choose their own surface. Radio control on Android 10+ goes through `Settings.Panel.ACTION_WIFI` (user-consented), never a silent toggle.

## Operational checklist

1. Generate a random link key; share it out-of-band; `chmod 600`.
2. Keep live HTTP on loopback, or set a strong `--token`.
3. Use `--demo` for previews/demos — it cannot touch real radios.
4. Rotate PSKs on personnel/module changes.
5. Run `scripts/test.sh` after changes — the suite includes tamper, replay, wrong-key, and concurrency attacks.
6. Review `LinkStats.authFailures` and daemon logs for probing attempts.
