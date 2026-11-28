package bridger.wifi.android

import android.content.Intent
import android.os.Build
import android.provider.Settings
import bridger.wifi.core.Capability

/**
 * Permission guidance for the Android bridge. Declare these in the *app*
 * manifest (the library intentionally does not force permissions on consumers)
 * and request the runtime ones before calling the matching operations.
 */
object AndroidPermissions {

    const val ACCESS_WIFI_STATE = "android.permission.ACCESS_WIFI_STATE"
    const val CHANGE_WIFI_STATE = "android.permission.CHANGE_WIFI_STATE"
    const val ACCESS_FINE_LOCATION = "android.permission.ACCESS_FINE_LOCATION"
    const val NEARBY_WIFI_DEVICES = "android.permission.NEARBY_WIFI_DEVICES"

    /** Normal (install-time) permissions every consumer needs. */
    val baseline: List<String> = listOf(ACCESS_WIFI_STATE, CHANGE_WIFI_STATE)

    /**
     * Runtime permissions for scanning / reading SSIDs:
     *  - API 33+: NEARBY_WIFI_DEVICES (declare with `neverForLocation` when the
     *    app never derives physical location).
     *  - API 28..32: ACCESS_FINE_LOCATION (location must also be enabled).
     */
    fun scanPermissions(sdkInt: Int = Build.VERSION.SDK_INT): List<String> = when {
        sdkInt >= 33 -> listOf(NEARBY_WIFI_DEVICES)
        sdkInt >= 28 -> listOf(ACCESS_FINE_LOCATION)
        else -> emptyList()
    }

    /** Permissions required for a capability, for pre-flight checks in UIs. */
    fun requiredFor(capability: Capability, sdkInt: Int = Build.VERSION.SDK_INT): List<String> =
        when (capability) {
            Capability.SCAN, Capability.STATUS, Capability.SIGNAL -> baseline + scanPermissions(sdkInt)
            Capability.CONNECT, Capability.DISCONNECT, Capability.SAVED_NETWORKS,
            Capability.FORGET_NETWORK -> baseline + scanPermissions(sdkInt)
            Capability.RADIO -> baseline
            Capability.INTERFACES -> baseline
        }

    /**
     * The supported way to let users toggle WiFi on Android 10+ — launch the
     * system WiFi panel. Returns null below API 29 (use setWifiEnabled there).
     */
    fun wifiPanelIntent(): Intent? =
        if (Build.VERSION.SDK_INT >= 29) Intent(Settings.Panel.ACTION_WIFI) else null
}
