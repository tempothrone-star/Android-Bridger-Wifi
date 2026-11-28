#!/usr/bin/env bash
# ---------------------------------------------------------------------------
# Android-Bridger-Wifi — sandbox toolchain bootstrap
#
# Fetches a JDK and the Kotlin compiler from hosts that are reachable from
# restricted CI sandboxes (PyPI + npm registry). No Maven Central / Gradle
# distribution access is required.
#
#   JDK:     jdk4py wheel (jlink-ed OpenJDK runtime, includes jdk.httpserver)
#   Kotlin:  kotlin-compiler npm tarball (full kotlinc distribution)
#   Android: android-34.jar from Sable/android-platforms (compile-only stubs)
#
# Everything is installed OUTSIDE the repository so no binaries enter Git.
# ---------------------------------------------------------------------------
set -euo pipefail

TOOLCHAIN_DIR="${WIFI_BRIDGE_TOOLCHAIN:-$HOME/.wifi-bridge-toolchain}"
KOTLIN_VERSION="${KOTLIN_VERSION:-2.4.21}"
JDK4PY_WHEEL_URL="${JDK4PY_WHEEL_URL:-https://files.pythonhosted.org/packages/6b/7f/6647eb46d22167085af910f11776630f3027f67447104b857054bfb769b4/jdk4py-25.0.5.1-py3-none-manylinux_2_17_x86_64.whl}"
ANDROID_JAR_URL="${ANDROID_JAR_URL:-https://api.github.com/repos/Sable/android-platforms/contents/android-34/android.jar?ref=master}"

mkdir -p "$TOOLCHAIN_DIR"
cd "$TOOLCHAIN_DIR"

if [ ! -x "$TOOLCHAIN_DIR/java-runtime/bin/java" ]; then
  echo ">> Fetching JDK (jdk4py wheel)…"
  curl -fsSL --retry 3 -o jdk4py.whl "$JDK4PY_WHEEL_URL"
  unzip -q -o jdk4py.whl 'jdk4py/java-runtime/*'
  rm -rf java-runtime
  mv jdk4py/java-runtime java-runtime
  rm -rf jdk4py jdk4py.whl
  chmod +x java-runtime/bin/*
fi

if [ ! -x "$TOOLCHAIN_DIR/kotlinc/bin/kotlinc" ]; then
  echo ">> Fetching Kotlin compiler $KOTLIN_VERSION (npm tarball)…"
  curl -fsSL --retry 3 -o kotlin-compiler.tgz \
    "https://registry.npmjs.org/kotlin-compiler/-/kotlin-compiler-${KOTLIN_VERSION}.tgz"
  rm -rf kotlinc package
  tar xzf kotlin-compiler.tgz
  mv package kotlinc
  rm -f kotlin-compiler.tgz
  chmod +x kotlinc/bin/*
fi

if [ ! -f "$TOOLCHAIN_DIR/android-34.jar" ]; then
  echo ">> Fetching android-34.jar (compile-only Android SDK stubs)…"
  curl -fsSL --retry 3 -H 'Accept: application/vnd.github.raw' \
    -o android-34.jar "$ANDROID_JAR_URL"
fi

export JAVA_HOME="$TOOLCHAIN_DIR/java-runtime"
export PATH="$JAVA_HOME/bin:$TOOLCHAIN_DIR/kotlinc/bin:$PATH"
echo ">> Toolchain ready:"
java -version 2>&1 | head -1
kotlinc -version 2>&1 | head -1
echo ">> JAVA_HOME=$JAVA_HOME"
