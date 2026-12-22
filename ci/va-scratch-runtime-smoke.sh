#!/bin/sh
set -eu

: "${VA_CONFIG_FILE:?set VA_CONFIG_FILE to a rendered VA configuration}"
IMAGE="${IMAGE:-lamassu-va-scratch-poc:local}"
CONFIG_MOUNT="/etc/lamassuiot/config.yml"
TMP_DIR="$(mktemp -d)"
LOG_FILE="$TMP_DIR/va.log"
trap 'rm -rf "$TMP_DIR"' EXIT HUP INT TERM

if [ ! -f "$VA_CONFIG_FILE" ]; then
  echo "configuration file does not exist: $VA_CONFIG_FILE" >&2
  exit 1
fi

set +e
timeout 15s docker run --rm \
  --read-only \
  --user 65532:65532 \
  --tmpfs /tmp:rw,noexec,nosuid \
  --tmpfs /data:rw,noexec,nosuid \
  --env TMPDIR=/tmp \
  --mount "type=bind,src=$VA_CONFIG_FILE,dst=$CONFIG_MOUNT,readonly" \
  "$IMAGE" >"$LOG_FILE" 2>&1
status=$?
set -e

case "$status" in
  124)
    echo "VA remained running for the smoke-test window"
    ;;
  0)
    ;;
  *)
    cat "$LOG_FILE" >&2
    echo "VA exited during startup with status $status" >&2
    exit "$status"
    ;;
esac

if grep -Eiq 'exec format error|no such file or directory|permission denied' "$LOG_FILE"; then
  cat "$LOG_FILE" >&2
  echo "runtime dependency failure detected" >&2
  exit 1
fi

echo "VA scratch startup completed without binary, loader, or permission errors"
