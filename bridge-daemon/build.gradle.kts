plugins {
    kotlin("jvm")
}

kotlin {
    jvmToolchain(17)
}

dependencies {
    api(project(":bridge-core"))
    api(project(":bridge-transport"))
    api(project(":bridge-universal"))
}
