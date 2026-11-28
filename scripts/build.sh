#!/usr/bin/env bash
# ---------------------------------------------------------------------------
# Android-Bridger-Wifi — verified kotlinc build.
#
# Compiles every module with the Kotlin compiler directly (no Gradle/Maven
# access needed). The canonical Gradle build is also provided for end users;
# this script is the path exercised in restricted sandboxes and CI.
#
# Usage:
#   scripts/build.sh                 # build all modules
#   MODULES="bridge-core bridge-transport" scripts/build.sh   # subset
#   SKIP_ANDROID=1 scripts/build.sh  # skip the Android compile check
# ---------------------------------------------------------------------------
set -euo pipefail
source "$(dirname "$0")/env.sh"
cd "$REPO_ROOT"

BUILD_DIR="$REPO_ROOT/build"
LIBS="$BUILD_DIR/libs"
mkdir -p "$LIBS"

# Dependency-ordered JVM modules.
JVM_MODULES=(
  bridge-core
  bridge-exec
  bridge-transport
  bridge-tools-linux
  bridge-tools-desktop
  bridge-tools-aircrack
  bridge-universal
  bridge-daemon
  bridge-cli
)

declare -A DEPS=(
  [bridge-core]=""
  [bridge-exec]=""
  [bridge-transport]="bridge-core"
  [bridge-tools-linux]="bridge-core bridge-exec"
  [bridge-tools-desktop]="bridge-core bridge-exec"
  [bridge-tools-aircrack]="bridge-core bridge-exec"
  [bridge-universal]="bridge-core bridge-exec bridge-transport bridge-tools-linux bridge-tools-desktop bridge-tools-aircrack"
  [bridge-daemon]="bridge-core bridge-exec bridge-transport bridge-tools-aircrack bridge-universal"
  [bridge-cli]="bridge-core bridge-exec bridge-transport bridge-tools-aircrack bridge-universal bridge-daemon"
)

REQUESTED="${MODULES:-${JVM_MODULES[*]}}"
START_NS=$(date +%s%N)

classpath_for() {
  local cp="$KOTLIN_STDLIB"
  for dep in ${DEPS[$1]:-}; do
    [ -f "$LIBS/$dep.jar" ] && cp="$cp:$LIBS/$dep.jar"
  done
  echo "$cp"
}

for module in $REQUESTED; do
  src="$REPO_ROOT/$module/src/main/kotlin"
  if [ ! -d "$src" ]; then
    echo ">> skipping $module (no sources yet)"
    continue
  fi
  cp="$(classpath_for "$module")"
  echo ">> compiling $module"
  "$KOTLINC" -nowarn -jvm-target 17 -classpath "$cp" -d "$LIBS/$module.jar" "$src"
  # Bundle resources (dashboard assets) into the module jar — a jar is a zip.
  res="$REPO_ROOT/$module/src/main/resources"
  if [ -d "$res" ]; then
    (cd "$res" && zip -qur "$LIBS/$module.jar" .)
  fi
done

# Android adapter: compile-verified against SDK stubs when the jar is present.
if [ "${SKIP_ANDROID:-0}" != "1" ] && [ -f "$ANDROID_JAR" ] && [ -d "$REPO_ROOT/bridge-android/src/main/kotlin" ]; then
  echo ">> compiling bridge-android (against android-34.jar)"
  "$KOTLINC" -nowarn -jvm-target 17 \
    -classpath "$KOTLIN_STDLIB:$LIBS/bridge-core.jar:$ANDROID_JAR" \
    -d "$LIBS/bridge-android.jar" "$REPO_ROOT/bridge-android/src/main/kotlin"
fi

# Runtime classpath (JVM modules only — Android jar is compile-only).
CP="$KOTLIN_STDLIB"
for module in "${JVM_MODULES[@]}"; do
  [ -f "$LIBS/$module.jar" ] && CP="$CP:$LIBS/$module.jar"
done
echo "$CP" > "$BUILD_DIR/classpath.txt"

END_NS=$(date +%s%N)
echo ">> build OK ($(( (END_NS - START_NS) / 1000000 )) ms)"
echo ">> jars: $LIBS"
echo ">> run:  scripts/run.sh <main-class> [args…]"
