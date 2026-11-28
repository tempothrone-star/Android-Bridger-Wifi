package bridger.wifi.tools.linux

import bridger.wifi.core.*
import bridger.wifi.exec.*

/**
 * rfkill bridge — the kernel radio kill-switch interface. Authoritative for
 * soft/hard block state and radio enable/disable on every Linux system.
 * Handles both the classic block format and the util-linux ≥ 2.38 table.
 */
class RfkillAdapter(
    private val runner: ProcessRunner = ProcessRunner(useSudo = true)
) : BaseWifiToolAdapter() {

    override val descriptor = ToolDescriptor(
        id = "rfkill",
        displayName = "rfkill",
        family = "rfkill",
        platforms = setOf(Platform.LINUX),
        capabilities = setOf(Capability.RADIO),
        executable = "rfkill",
        priority = 90,
        notes = "Kernel-level radio kill switch (soft + hard block)."
    )

    override fun probe(): ToolAvailability {
        val t0 = System.nanoTime()
        val path = runner.which("rfkill")
            ?: return ToolAvailability(descriptor, false, reason = "rfkill not found on PATH",
                probeDurationMs = (System.nanoTime() - t0) / 1_000_000)
        val version = runner.run(listOf("rfkill", "--version"), timeoutMs = 5_000)
        val versionString = if (version.ok) Regex("([\\d.]+)").find(version.stdout)?.value else null
        val list = runner.run(listOf("rfkill", "list", "wifi"), timeoutMs = 5_000)
        val available = version.ok && list.ok
        return ToolAvailability(
            descriptor, available, versionString, path,
            reason = if (available) null else "rfkill not usable",
            probeDurationMs = (System.nanoTime() - t0) / 1_000_000
        )
    }

    override fun radioState(): BridgeResult<RadioState> {
        val result = runner.run(listOf("rfkill", "list", "wifi"), timeoutMs = 8_000)
        if (!result.ok) return bridgeFailure(BridgeErrorCode.IO_ERROR, "rfkill list failed", result.stderr.trim())
        return RfkillParser.parseState(result.stdout).asSuccess()
    }

    override fun setRadio(enabled: Boolean): BridgeResult<RadioState> {
        val result = runner.run(listOf("rfkill", if (enabled) "unblock" else "block", "wifi"))
        if (!result.ok) {
            val code = if ("operation not permitted" in result.stderr.lowercase())
                BridgeErrorCode.PERMISSION_DENIED else BridgeErrorCode.IO_ERROR
            return bridgeFailure(code, "rfkill ${if (enabled) "unblock" else "block"} failed", result.stderr.trim())
        }
        return radioState()
    }
}

/** Pure rfkill parsers — classic and table formats. */
object RfkillParser {

    fun parseState(output: String): RadioState {
        val text = output.trim()
        if (text.isEmpty()) return RadioState.UNKNOWN

        // Table format (util-linux >= 2.38):
        //   ID TYPE DEVICE      SOFT      HARD
        //    0 wlan phy0        unblocked unblocked
        var softBlocked = false
        var hardBlocked = false
        var found = false
        var anyUnblocked = false

        for (raw in text.lineSequence()) {
            val line = raw.trim()
            when {
                line.startsWith("Soft blocked:") -> {
                    found = true
                    if (line.substringAfter(':').trim().equals("yes", true)) softBlocked = true
                }
                line.startsWith("Hard blocked:") -> {
                    found = true
                    if (line.substringAfter(':').trim().equals("yes", true)) hardBlocked = true
                }
                Regex("^\\d+\\s+wlan\\s+").containsMatchIn(line) -> {
                    found = true
                    val parts = line.split(Regex("\\s+"))
                    val soft = parts.getOrNull(3) ?: ""
                    val hard = parts.getOrNull(4) ?: ""
                    if (soft.equals("blocked", true)) softBlocked = true
                    if (hard.equals("blocked", true)) hardBlocked = true
                    if (soft.equals("unblocked", true) && hard.equals("unblocked", true)) anyUnblocked = true
                }
            }
        }
        if (!found) return RadioState.UNKNOWN
        return when {
            hardBlocked -> RadioState.BLOCKED_HARD
            softBlocked -> RadioState.BLOCKED_SOFT
            anyUnblocked || !softBlocked -> RadioState.ENABLED
            else -> RadioState.UNKNOWN
        }
    }
}
