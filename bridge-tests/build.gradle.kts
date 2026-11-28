plugins {
    kotlin("jvm")
}

kotlin {
    jvmToolchain(17)
}

dependencies {
    testImplementation(project(":bridge-core"))
    testImplementation(project(":bridge-exec"))
    testImplementation(project(":bridge-transport"))
    testImplementation(project(":bridge-tools-linux"))
    testImplementation(project(":bridge-tools-desktop"))
    testImplementation(project(":bridge-tools-aircrack"))
    testImplementation(project(":bridge-universal"))
    testImplementation(project(":bridge-daemon"))
    testImplementation(project(":bridge-cli"))
}

// Zero-dependency test suite — the same entry point scripts/test.sh runs.
val runTests by tasks.registering(JavaExec::class) {
    group = "verification"
    description = "Runs the Android-Bridger-Wifi test suite (no JUnit required)."
    mainClass.set("bridger.wifi.tests.TestMainKt")
    classpath = sourceSets["test"].runtimeClasspath
}

tasks.check {
    dependsOn(runTests)
}
