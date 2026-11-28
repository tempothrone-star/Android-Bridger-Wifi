#!/usr/bin/env bash
# Compile and run the full bridge test suite (zero-dependency test kit).
set -euo pipefail
source "$(dirname "$0")/env.sh"
cd "$REPO_ROOT"

# Ensure main modules are built.
bash "$REPO_ROOT/scripts/build.sh"

LIBS="$REPO_ROOT/build/libs"
CP="$KOTLIN_STDLIB"
for jar in "$LIBS"/bridge-core.jar "$LIBS"/bridge-exec.jar "$LIBS"/bridge-transport.jar "$LIBS"/bridge-tools-linux.jar \
           "$LIBS"/bridge-tools-desktop.jar "$LIBS"/bridge-tools-aircrack.jar "$LIBS"/bridge-universal.jar "$LIBS"/bridge-daemon.jar \
           "$LIBS"/bridge-cli.jar; do
  [ -f "$jar" ] && CP="$CP:$jar"
done

echo ">> compiling bridge-tests"
"$KOTLINC" -nowarn -jvm-target 17 -classpath "$CP" \
  -d "$REPO_ROOT/build/tests.jar" "$REPO_ROOT/bridge-tests/src/test/kotlin"

echo ">> running tests"
exec "$JAVA_HOME/bin/java" -cp "$CP:$REPO_ROOT/build/tests.jar:$REPO_ROOT/bridge-tests/src/test/resources" \
  bridger.wifi.tests.TestMainKt "$@"
