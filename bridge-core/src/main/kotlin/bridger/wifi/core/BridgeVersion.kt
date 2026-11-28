package bridger.wifi.core

/** Library identity, surfaced by the CLI, daemon and wire protocol. */
object BridgeVersion {
    const val NAME = "Android-Bridger-Wifi"
    const val VERSION = "1.0.0"
    const val WIRE_PROTOCOL_VERSION = 1
    const val USER_AGENT = "$NAME/$VERSION"
}
