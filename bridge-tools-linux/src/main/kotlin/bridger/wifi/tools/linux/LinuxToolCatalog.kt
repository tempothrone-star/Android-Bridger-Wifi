package bridger.wifi.tools.linux

import bridger.wifi.exec.*
import bridger.wifi.core.WifiToolAdapter

/**
 * Factory for the complete Linux tool set. The universal dispatcher probes
 * each adapter and routes operations to whatever is actually installed and
 * running — from full desktop stacks (NetworkManager) down to embedded
 * systems (ConnMan, bare wpa_supplicant) and legacy drivers (wireless-tools).
 */
object LinuxToolCatalog {

    /**
     * @param useSudo prefix privileged commands with `sudo -n` (iw scan,
     *   wpa_cli, rfkill). Never prompts for a password.
     * @param defaultInterface optional interface override (e.g. "wlan0").
     */
    fun all(
        runner: ProcessRunner = ProcessRunner(useSudo = false),
        defaultInterface: String? = null
    ): List<WifiToolAdapter> {
        val privileged = ProcessRunner(
            defaultTimeoutMs = runner.defaultTimeoutMs,
            useSudo = true,
            extraEnvironment = runner.extraEnvironment
        )
        return listOf(
            NmcliAdapter(runner, defaultInterface),
            IwctlAdapter(runner, defaultInterface),
            IwAdapter(privileged, defaultInterface),
            WpaCliAdapter(privileged, defaultInterface ?: "wlan0"),
            ConnmanctlAdapter(runner),
            IwconfigAdapter(privileged, defaultInterface),
            IpAdapter(runner),
            RfkillAdapter(privileged)
        )
    }
}
