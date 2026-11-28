package bridger.wifi.tools.aircrack

import bridger.wifi.core.BridgeErrorCode
import bridger.wifi.core.BridgeResult
import bridger.wifi.core.SecurityType
import bridger.wifi.core.SignalMath
import bridger.wifi.core.SignalQuality
import bridger.wifi.core.WifiNetwork
import bridger.wifi.core.bridgeFailure

/**
 * Android-Bridger-Wifi — aircrack-ng suite bridge.
 *
 * The aircrack-ng suite is a WiFi **security-audit** toolkit. This module
 * bridges every binary in the suite behind one typed API with honest
 * capability probing, bounded execution and pure parsers — and, because
 * several suite tools transmit frames or recover keys, an explicit
 * authorization policy ([AuditPolicy]) gates the offensive operations.
 *
 * Passive operations (monitor-mode configuration, capture, decryption of
 * your own captures, capture hygiene) run without extra flags. Cracking
 * requires [AuditPolicy.allowCracking]; injection / rogue-AP / automated
 * attack tools require [AuditPolicy.allowActiveAttacks]. Only audit
 * networks you own or have written permission to test.
 */

/** How dangerous a suite operation is — drives [AuditPolicy] gating. */
enum class AuditClass {
    /** Local configuration only (airmon-ng). */
    CONFIG,
    /** Passive listening / file processing (airodump-ng, airdecap-ng, wpaclean…). */
    PASSIVE,
    /** Recovers keys from captures (aircrack-ng). */
    CRACKING,
    /** Transmits frames / impersonates infrastructure (aireplay-ng, airbase-ng, besside-ng…). */
    ACTIVE
}

/**
 * Explicit authorization for audit operations.
 *
 * Defaults deny everything offensive. [authorizedTargets] optionally scopes
 * ACTIVE/CRACKING operations to specific BSSIDs or SSIDs (case-insensitive);
 * empty means "any target the operator chose" once the flags are on.
 */
data class AuditPolicy(
    val allowCracking: Boolean = false,
    val allowActiveAttacks: Boolean = false,
    val authorizedTargets: Set<String> = emptySet()
) {
    /** Gate check for an operation against a target (BSSID or SSID, nullable). */
    fun check(auditClass: AuditClass, tool: String, target: String? = null): BridgeResult.Failure? {
        when (auditClass) {
            AuditClass.CONFIG, AuditClass.PASSIVE -> {}
            AuditClass.CRACKING -> if (!allowCracking) {
                return BridgeResult.Failure(
                    BridgeErrorCode.PERMISSION_DENIED,
                    "$tool requires AuditPolicy.allowCracking (CLI: --authorize)",
                    "key recovery is only permitted on networks you own or are authorized to audit"
                )
            }
            AuditClass.ACTIVE -> if (!allowActiveAttacks) {
                return BridgeResult.Failure(
                    BridgeErrorCode.PERMISSION_DENIED,
                    "$tool requires AuditPolicy.allowActiveAttacks (CLI: --authorize)",
                    "frame injection is only permitted on networks you own or are authorized to audit"
                )
            }
        }
        if (authorizedTargets.isNotEmpty() && auditClass in setOf(AuditClass.ACTIVE, AuditClass.CRACKING)) {
            val t = target?.lowercase()
            if (t == null || authorizedTargets.none { it.lowercase() == t }) {
                return BridgeResult.Failure(
                    BridgeErrorCode.PERMISSION_DENIED,
                    "target '${target ?: "(unspecified)"}' is not in AuditPolicy.authorizedTargets",
                    "allowed: ${authorizedTargets.joinToString(", ")}"
                )
            }
        }
        return null
    }

    companion object {
        /** Convenience for CLI `--authorize`: enables both classes, unscoped. */
        val AUTHORIZED = AuditPolicy(allowCracking = true, allowActiveAttacks = true)
    }
}

/** A wireless interface as reported by airmon-ng. */
data class MonitorInterface(
    val name: String,
    val phy: String? = null,
    val driver: String? = null,
    val chipset: String? = null,
    val monitorMode: Boolean = false
)

/** Result of `airmon-ng start`. */
data class MonitorStartResult(
    val requestedInterface: String,
    val monitorInterface: String?,
    val alreadyEnabled: Boolean,
    val messages: List<String> = emptyList()
)

/** A process that interferes with monitor mode (airmon-ng check). */
data class InterferingProcess(val pid: Int, val name: String)

/** A network observed by airodump-ng — richer than a plain scan entry. */
data class AircrackNetwork(
    val bssid: String,
    val ssid: String,
    val channel: Int?,
    val speedMbps: Int?,
    val privacy: String,
    val cipher: String,
    val authentication: String,
    val powerDbm: Int?,
    val beacons: Long,
    val ivs: Long,
    val lanIp: String?,
    val firstSeen: String?,
    val lastSeen: String?
) {
    val hidden: Boolean get() = ssid.isEmpty()

    /** Normalised security from the Privacy/Cipher/Auth triple. */
    val security: SecurityType get() = AircrackParser.securityFrom(privacy, cipher, authentication)

    val frequencyMhz: Int? get() = channel?.let { AircrackParser.channelToFrequency(it) }

    /** Project into the universal scan model. */
    fun toWifiNetwork(): WifiNetwork = WifiNetwork(
        ssid = ssid,
        bssid = bssid,
        security = security,
        frequencyMhz = frequencyMhz,
        signal = powerDbm?.let { SignalQuality(rssiDbm = it, qualityPercent = SignalMath.rssiToPercent(it)) },
        capabilities = listOfNotNull(
            privacy.trim().ifEmpty { null },
            cipher.trim().ifEmpty { null },
            authentication.trim().ifEmpty { null }
        ),
        sourceTool = "airodump-ng"
    )
}

/** A client (station) observed by airodump-ng. */
data class AircrackClient(
    val stationMac: String,
    val powerDbm: Int?,
    val packets: Long,
    val bssid: String?,
    val probedEssids: List<String>,
    val firstSeen: String?,
    val lastSeen: String?
) {
    val associated: Boolean get() = bssid != null
}

/** Outcome of a bounded airodump-ng capture. */
data class CaptureResult(
    val interfaceName: String,
    val networks: List<AircrackNetwork>,
    val clients: List<AircrackClient>,
    val captureFiles: List<String>,
    val durationMs: Long
)

/** Outcome of aircrack-ng key recovery. */
data class CrackResult(
    val keyFound: Boolean,
    val key: String?,
    val asciiKey: String?,
    val bssid: String?,
    val ssid: String?,
    val encryption: String?,
    val packetsRead: Long?,
    val durationMs: Long,
    val outputTail: String
)

/** Outcome of an aireplay-ng injection operation. */
data class InjectionResult(
    val operation: String,
    val success: Boolean,
    val sent: Int?,
    val acks: Int?,
    val associationId: Int?,
    val outputTail: String
)

/** Outcome of airdecap-ng decryption. */
data class DecryptResult(
    val packetsRead: Long?,
    val decryptedWep: Long?,
    val decryptedWpa: Long?,
    val outputFile: String?,
    val outputTail: String
)

/** Outcome of a generic (catalog-classified) suite tool run. */
data class SuiteRunResult(
    val tool: String,
    val exitCode: Int,
    val timedOut: Boolean,
    val stdout: String,
    val stderr: String,
    val durationMs: Long
) {
    val ok: Boolean get() = exitCode == 0 && !timedOut
}

/** Static description of one aircrack-ng suite binary. */
data class SuiteToolDescriptor(
    val id: String,
    val displayName: String,
    val executable: String,
    val auditClass: AuditClass,
    val purpose: String,
    /** Needs a monitor-mode interface to do anything useful. */
    val needsMonitor: Boolean = false,
    /** Needs root / CAP_NET_RAW+CAP_NET_ADMIN. */
    val needsRoot: Boolean = false
)

/** Runtime availability of one suite binary. */
data class SuiteToolAvailability(
    val descriptor: SuiteToolDescriptor,
    val available: Boolean,
    val version: String?,
    val resolvedPath: String?,
    val reason: String?
)
