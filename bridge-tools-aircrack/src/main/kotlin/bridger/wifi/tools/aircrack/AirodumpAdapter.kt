package bridger.wifi.tools.aircrack

import bridger.wifi.core.BaseWifiToolAdapter
import bridger.wifi.core.BridgeErrorCode
import bridger.wifi.core.BridgeResult
import bridger.wifi.core.Capability
import bridger.wifi.core.InterfaceType
import bridger.wifi.core.Platform
import bridger.wifi.core.ScanOutcome
import bridger.wifi.core.ScanRequest
import bridger.wifi.core.ToolAvailability
import bridger.wifi.core.ToolDescriptor
import bridger.wifi.core.WifiInterface
import bridger.wifi.core.asSuccess
import bridger.wifi.core.bridgeFailure
import bridger.wifi.exec.ProcessRunner

/**
 * airodump-ng as a universal-API scan adapter.
 *
 * Unlike managed-mode scanners (nmcli/iw/netsh), airodump-ng sees **every**
 * frame on a channel — hidden SSIDs, all clients, probe requests — but it
 * needs a monitor-mode interface. This adapter:
 *
 *  - declares SCAN + INTERFACES only (it cannot connect/manage radios),
 *  - never enables monitor mode implicitly — pass an existing monitor
 *    interface via [ScanRequest.interfaceName] or [defaultMonitorInterface],
 *  - is passive by construction: the offensive suite tools are reachable
 *    only through [AircrackSuite] with an explicit [AuditPolicy].
 *
 * Priority is deliberately low (30): it is a specialist scanner, not the
 * default route for everyday `scan` calls.
 */
class AirodumpAdapter(
    private val runner: ProcessRunner = ProcessRunner(useSudo = true),
    private val defaultMonitorInterface: String? = null,
    private val captureSeconds: Int = 10
) : BaseWifiToolAdapter() {

    private val suite = AircrackSuite(runner)

    override val descriptor = ToolDescriptor(
        id = "airodump-ng",
        displayName = "airodump-ng (monitor capture)",
        family = "aircrack-ng",
        platforms = setOf(Platform.LINUX, Platform.MACOS),
        capabilities = setOf(Capability.SCAN, Capability.INTERFACES),
        executable = "airodump-ng",
        priority = 30,
        notes = "Passive monitor-mode scanner: hidden SSIDs + clients. Requires a monitor interface (airmon-ng start)."
    )

    override fun probe(): ToolAvailability {
        val t0 = System.nanoTime()
        val path = runner.which("airodump-ng")
            ?: return ToolAvailability(descriptor, false,
                reason = "airodump-ng not found on PATH (install the aircrack-ng package)",
                probeDurationMs = (System.nanoTime() - t0) / 1_000_000)
        val help = runner.run(listOf("airodump-ng", "--help"), timeoutMs = 5_000)
        val version = AircrackParser.parseVersion(help.stdout + "\n" + help.stderr)
        return ToolAvailability(descriptor, true, version, path,
            probeDurationMs = (System.nanoTime() - t0) / 1_000_000)
    }

    override fun scan(request: ScanRequest): BridgeResult<ScanOutcome> {
        val iface = request.interfaceName ?: defaultMonitorInterface
            ?: return bridgeFailure(
                BridgeErrorCode.INVALID_REQUEST,
                "airodump-ng needs a monitor-mode interface",
                "enable one with AircrackSuite.startMonitor(\"wlan0\") or `wifi-bridge aircrack monitor start --iface wlan0`, then pass --iface <mon>"
            )
        val t0 = System.nanoTime()
        val seconds = minOf(captureSeconds, maxOf(1, (request.timeoutMs / 1000).toInt()))
        return when (val capture = suite.capture(iface, seconds = seconds)) {
            is BridgeResult.Success -> ScanOutcome(
                networks = capture.value.networks.map { it.toWifiNetwork() },
                sourceTools = listOf("airodump-ng"),
                durationMs = (System.nanoTime() - t0) / 1_000_000,
                partial = false
            ).asSuccess()
            is BridgeResult.Failure -> capture
        }
    }

    override fun interfaces(): BridgeResult<List<WifiInterface>> =
        when (val result = suite.monitorInterfaces()) {
            is BridgeResult.Success -> result.value.map { mon ->
                WifiInterface(
                    name = mon.name,
                    type = if (mon.monitorMode) InterfaceType.MONITOR else InterfaceType.STATION,
                    driver = mon.driver,
                    sourceTool = "airmon-ng"
                )
            }.asSuccess()
            is BridgeResult.Failure -> result
        }
}
