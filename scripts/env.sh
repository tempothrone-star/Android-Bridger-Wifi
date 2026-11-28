#!/usr/bin/env bash
# Shared environment for the kotlinc-based build (no Gradle/Maven required).
# Source this file, or let build.sh / test.sh source it automatically.

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TOOLCHAIN_DIR="${WIFI_BRIDGE_TOOLCHAIN:-$HOME/.wifi-bridge-toolchain}"

if [ ! -x "$TOOLCHAIN_DIR/java-runtime/bin/java" ] || [ ! -x "$TOOLCHAIN_DIR/kotlinc/bin/kotlinc" ]; then
  echo ">> Toolchain missing — bootstrapping (scripts/setup-toolchain.sh)…"
  bash "$REPO_ROOT/scripts/setup-toolchain.sh" >&2
fi

export JAVA_HOME="$TOOLCHAIN_DIR/java-runtime"
export PATH="$JAVA_HOME/bin:$TOOLCHAIN_DIR/kotlinc/bin:$PATH"
export KOTLINC="$TOOLCHAIN_DIR/kotlinc/bin/kotlinc"
export KOTLIN_STDLIB="$TOOLCHAIN_DIR/kotlinc/lib/kotlin-stdlib.jar"
export ANDROID_JAR="$TOOLCHAIN_DIR/android-34.jar"

# Keep the compiler lean on small CI machines.
export JAVA_OPTS="${JAVA_OPTS:--Xmx1g -XX:+UseSerialGC}"
export KOTLIN_DAEMON_JVM_OPTIONS="${KOTLIN_DAEMON_JVM_OPTIONS:--Xmx1g}"
