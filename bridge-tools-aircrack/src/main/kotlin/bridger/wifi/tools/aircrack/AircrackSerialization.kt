package bridger.wifi.tools.aircrack

import bridger.wifi.core.JsonValue
import bridger.wifi.core.jsonArray
import bridger.wifi.core.jsonObject

/** JSON projections for the aircrack-ng bridge models (CLI --json, daemon). */

fun MonitorInterface.toJson(): JsonValue.Obj = jsonObject(
    "name" to name,
    "phy" to phy,
    "driver" to driver,
    "chipset" to chipset,
    "monitorMode" to monitorMode
)

fun MonitorStartResult.toJson(): JsonValue.Obj = jsonObject(
    "requestedInterface" to requestedInterface,
    "monitorInterface" to monitorInterface,
    "alreadyEnabled" to alreadyEnabled,
    "messages" to jsonArray(messages)
)

fun InterferingProcess.toJson(): JsonValue.Obj = jsonObject("pid" to pid, "name" to name)

fun AircrackNetwork.toJson(): JsonValue.Obj = jsonObject(
    "bssid" to bssid,
    "ssid" to ssid,
    "hidden" to hidden,
    "channel" to channel,
    "frequencyMhz" to frequencyMhz,
    "speedMbps" to speedMbps,
    "privacy" to privacy,
    "cipher" to cipher,
    "authentication" to authentication,
    "security" to security.name,
    "powerDbm" to powerDbm,
    "beacons" to beacons,
    "ivs" to ivs,
    "lanIp" to lanIp,
    "firstSeen" to firstSeen,
    "lastSeen" to lastSeen
)

fun AircrackClient.toJson(): JsonValue.Obj = jsonObject(
    "stationMac" to stationMac,
    "powerDbm" to powerDbm,
    "packets" to packets,
    "bssid" to bssid,
    "associated" to associated,
    "probedEssids" to jsonArray(probedEssids),
    "firstSeen" to firstSeen,
    "lastSeen" to lastSeen
)

fun CaptureResult.toJson(): JsonValue.Obj = jsonObject(
    "interface" to interfaceName,
    "networks" to jsonArray(networks.map { it.toJson() }),
    "clients" to jsonArray(clients.map { it.toJson() }),
    "captureFiles" to jsonArray(captureFiles),
    "durationMs" to durationMs
)

fun CrackResult.toJson(): JsonValue.Obj = jsonObject(
    "keyFound" to keyFound,
    "key" to key,
    "asciiKey" to asciiKey,
    "bssid" to bssid,
    "ssid" to ssid,
    "encryption" to encryption,
    "packetsRead" to packetsRead,
    "durationMs" to durationMs
)

fun InjectionResult.toJson(): JsonValue.Obj = jsonObject(
    "operation" to operation,
    "success" to success,
    "sent" to sent,
    "acks" to acks,
    "associationId" to associationId
)

fun DecryptResult.toJson(): JsonValue.Obj = jsonObject(
    "packetsRead" to packetsRead,
    "decryptedWep" to decryptedWep,
    "decryptedWpa" to decryptedWpa,
    "outputFile" to outputFile
)

fun SuiteToolAvailability.toJson(): JsonValue.Obj = jsonObject(
    "id" to descriptor.id,
    "name" to descriptor.displayName,
    "executable" to descriptor.executable,
    "auditClass" to descriptor.auditClass.name,
    "purpose" to descriptor.purpose,
    "needsMonitor" to descriptor.needsMonitor,
    "needsRoot" to descriptor.needsRoot,
    "available" to available,
    "version" to version,
    "path" to resolvedPath,
    "reason" to reason
)

fun SuiteRunResult.toJson(): JsonValue.Obj = jsonObject(
    "tool" to tool,
    "ok" to ok,
    "exitCode" to exitCode,
    "timedOut" to timedOut,
    "stdout" to stdout,
    "stderr" to stderr,
    "durationMs" to durationMs
)
