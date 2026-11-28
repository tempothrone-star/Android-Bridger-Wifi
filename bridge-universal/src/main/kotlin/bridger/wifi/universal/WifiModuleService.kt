package bridger.wifi.universal

import bridger.wifi.core.*
import bridger.wifi.exec.ProcessRunner
import bridger.wifi.tools.aircrack.AircrackSuite
import bridger.wifi.tools.aircrack.toJson
import bridger.wifi.transport.ModuleService

/**
 * Exposes the unified bridge as a secure-link module service. This is the
 * RPC surface remote modules (e.g. an Android app talking to a Linux daemon)
 * consume over the authenticated, encrypted [bridger.wifi.transport.LinkServer].
 */
class WifiModuleService(private val bridge: WifiBridge) : ModuleService {

    override fun methods(): List<String> = listOf(
        "ping", "methods", "tools", "scan", "connect", "disconnect", "status",
        "interfaces", "signal", "radioState", "setRadio", "savedNetworks", "forgetNetwork",
        "aircrackTools"
    )

    /** Read-only aircrack-ng suite probe. Active audit ops are local-only by design. */
    private val auditSuite by lazy { AircrackSuite(ProcessRunner(useSudo = false)) }

    override fun handle(method: String, params: JsonValue.Obj): BridgeResult<JsonValue> = try {
        when (method) {
            "ping" -> jsonObject("pong" to true, "time" to System.currentTimeMillis()).asSuccess()
            "methods" -> jsonArray(methods()).asSuccess()
            "tools" -> jsonArray(bridge.tools().map { it.toJson() }).asSuccess()
            "scan" -> bridge.scan(ScanRequest.fromJson(params)).mapValue { it.toJson() }
            "connect" -> bridge.connect(ConnectionRequest.fromJson(params)).mapValue { it.toJson() }
            "disconnect" -> bridge.disconnect(params.string("interfaceName")).mapValue { JsonValue.Str("disconnected") }
            "status" -> bridge.status(params.string("interfaceName")).mapValue { it?.toJson() ?: JsonValue.Null }
            "interfaces" -> bridge.interfaces().mapValue { arr -> jsonArray(arr.map { it.toJson() }) }
            "signal" -> bridge.signal(params.string("interfaceName")).mapValue { it?.toJson() ?: JsonValue.Null }
            "radioState" -> bridge.radioState().mapValue { it.toJson() }
            "setRadio" -> {
                val enabled = params.bool("enabled")
                    ?: return bridgeFailure(BridgeErrorCode.INVALID_REQUEST, "missing 'enabled' boolean")
                bridge.setRadio(enabled).mapValue { it.toJson() }
            }
            "savedNetworks" -> bridge.savedNetworks().mapValue { arr -> jsonArray(arr.map { it.toJson() }) }
            "forgetNetwork" -> {
                val ssid = params.string("ssid")
                    ?: return bridgeFailure(BridgeErrorCode.INVALID_REQUEST, "missing 'ssid'")
                bridge.forgetNetwork(ssid).mapValue { JsonValue.Str("forgotten") }
            }
            "aircrackTools" -> jsonArray(auditSuite.probeAll().map { it.toJson() }).asSuccess()
            else -> bridgeFailure(BridgeErrorCode.UNSUPPORTED, "unknown method '$method'")
        }
    } catch (e: IllegalArgumentException) {
        bridgeFailure(BridgeErrorCode.INVALID_REQUEST, e.message ?: "invalid request")
    } catch (e: Exception) {
        bridgeFailure(BridgeErrorCode.INTERNAL, e.message ?: "internal error")
    }
}
