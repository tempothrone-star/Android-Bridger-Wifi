plugins {
    kotlin("jvm")
}

kotlin {
    jvmToolchain(17)
}

dependencies {
    api(project(":bridge-core"))
    api(project(":bridge-exec"))
    api(project(":bridge-transport"))
    api(project(":bridge-tools-linux"))
    api(project(":bridge-tools-desktop"))
    api(project(":bridge-tools-aircrack"))
}
