#!/usr/bin/env bash
set -euo pipefail

VERSION="${ERGO_REDTEAM_VERSION:-0.5.0}"
CACHE_DIR="${XDG_CACHE_HOME:-$HOME/.cache}/ergo-redteam-lab"
JAR_PATH="${CACHE_DIR}/ergo-redteam-lab-${VERSION}.jar"

if [ ! -f "$JAR_PATH" ]; then
  mkdir -p "$CACHE_DIR"
  echo "[ergo-redteam pre-commit] Downloading ergo-redteam-lab v${VERSION}..."
  curl -fsSL -o "$JAR_PATH" \
    "https://github.com/a-shannon/ergo-redteam-lab/releases/download/v${VERSION}/ergo-redteam-lab-${VERSION}.jar"
fi

STATUS=0
for f in "$@"; do
  echo "[ergo-redteam pre-commit] Auditing $f"
  if ! java -jar "$JAR_PATH" audit-file "$f" --fail-on-error; then
    STATUS=1
  fi
done
exit "$STATUS"
