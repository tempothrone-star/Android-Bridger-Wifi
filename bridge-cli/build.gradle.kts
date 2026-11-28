plugins {
    kotlin("jvm")
}

kotlin {
    jvmToolchain(17)
}

dependencies {
    implementation(project(":bridge-core"))
    implementation(project(":bridge-transport"))
    implementation(project(":bridge-universal"))
    implementation(project(":bridge-daemon"))
}

// Fat runnable jar: java -jar bridge-cli/build/libs/bridge-cli-all.jar tools
tasks.register<Jar>("fatJar") {
    archiveClassifier.set("all")
    manifest { attributes["Main-Class"] = "bridger.wifi.cli.MainKt" }
    duplicatesStrategy = DuplicatesStrategy.EXCLUDE
    from(sourceSets.main.get().output)
    dependsOn(configurations.runtimeClasspath)
    from({ configurations.runtimeClasspath.get().filter { it.name.endsWith(".jar") }.map { zipTree(it) } })
}
