// Android-Bridger-Wifi — universal Kotlin WiFi bridge.
//
// Two supported build paths:
//   1. ./gradlew build            (canonical; needs Maven Central access)
//   2. scripts/build.sh           (kotlinc-only; verified in restricted CI)
//
// The library is deliberately dependency-free: only the Kotlin standard
// library is required at runtime, on every platform (JVM 17+, Android API 24+).

plugins {
    kotlin("jvm") version "2.0.21" apply false
    kotlin("android") version "2.0.21" apply false
    id("com.android.library") version "8.5.2" apply false
}

allprojects {
    group = "dev.bridger.wifi"
    version = "1.0.0"
}
