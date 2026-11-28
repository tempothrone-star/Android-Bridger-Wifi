package bridger.wifi.universal

/** Tuning knobs for the universal bridge. */
data class BridgeConfig(
    /** Prefix privileged Linux commands with `sudo -n` (never prompts). */
    val useSudo: Boolean = false,
    /** Optional interface override, e.g. "wlan0" / "en0" / "Wi-Fi". */
    val defaultInterface: String? = null,
    /** Merge scans from every available tool instead of using the best one. */
    val mergeScans: Boolean = false,
    /** Explicit tool preference order (ids), overriding built-in priorities. */
    val preferredTools: List<String> = emptyList(),
    /** Default timeout for external commands. */
    val commandTimeoutMs: Long = 15_000,
    /** Include the simulated backend (demo mode / CI without WiFi hardware). */
    val includeSimulator: Boolean = false
)
