package bridger.wifi.universal

import bridger.wifi.core.Platform

/** Detects the host platform, including Android JVMs. */
object PlatformDetector {

    fun current(): Platform {
        val vendor = (System.getProperty("java.vendor", "") + " " +
            System.getProperty("java.vm.vendor", "") + " " +
            System.getProperty("java.runtime.name", "")).lowercase()
        if ("android" in vendor) return Platform.ANDROID
        val os = System.getProperty("os.name", "").lowercase()
        return when {
            "linux" in os -> Platform.LINUX
            "windows" in os -> Platform.WINDOWS
            "mac" in os || "darwin" in os -> Platform.MACOS
            else -> Platform.UNKNOWN
        }
    }

    fun description(): String =
        "${System.getProperty("os.name")} ${System.getProperty("os.version")} " +
            "(${System.getProperty("os.arch")}), JVM ${System.getProperty("java.version")}"
}
