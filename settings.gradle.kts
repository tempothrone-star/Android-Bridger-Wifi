pluginManagement {
    repositories {
        gradlePluginPortal()
        mavenCentral()
        google()
    }
}

dependencyResolutionManagement {
    repositories {
        mavenCentral()
        google()
    }
}

rootProject.name = "Android-Bridger-Wifi"

include(
    ":bridge-core",
    ":bridge-exec",
    ":bridge-transport",
    ":bridge-tools-linux",
    ":bridge-tools-desktop",
    ":bridge-tools-aircrack",
    ":bridge-universal",
    ":bridge-daemon",
    ":bridge-cli",
    ":bridge-tests"
)

// The Android library module is included when an Android SDK is available
// (ANDROID_HOME / ANDROID_SDK_ROOT / local.properties) or explicitly requested
// with -PincludeAndroid=true. This keeps `./gradlew build` green on machines
// without the SDK (CI, servers) while Android Studio picks it up automatically.
val hasAndroidSdk = System.getenv("ANDROID_HOME") != null ||
    System.getenv("ANDROID_SDK_ROOT") != null ||
    file("local.properties").exists()
val includeAndroid = providers.gradleProperty("includeAndroid").orNull == "true" || hasAndroidSdk
if (includeAndroid) {
    include(":bridge-android")
}
