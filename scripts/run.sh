#!/usr/bin/env bash
# Run a compiled bridge entry point, e.g.:
#   scripts/run.sh bridger.wifi.cli.MainKt tools
#   scripts/run.sh bridger.wifi.daemon.DaemonMainKt --demo --host 0.0.0.0 --port 8090
set -euo pipefail
source "$(dirname "$0")/env.sh"
cd "$REPO_ROOT"
CP="$(cat "$REPO_ROOT/build/classpath.txt")"
exec "$JAVA_HOME/bin/java" -cp "$CP" "$@"
