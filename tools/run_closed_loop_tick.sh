#!/usr/bin/env bash
# LaunchAgent wrapper for com.risconlabs.testied-closed-loop.
# Prevents macOS TCC Removable-Volume spawn failure (exit 78 / EX_CONFIG)
# by running from internal disk and falling back cleanly if /Volumes/Dionyas is unavailable to launchd.
set -euo pipefail
umask 077

export PATH="/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin"
export HOME="${HOME:-/Users/byungchullee}"

PYTHON_BIN="/opt/homebrew/bin/python3"
if [[ ! -x "$PYTHON_BIN" ]]; then
  PYTHON_BIN="/usr/bin/python3"
fi

LOCAL_DIR="$HOME/.local/share/testied-closed-loop"
EXT_SCRIPT="/Volumes/Dionyas/RE/testied-site/tools/closed_loop_orchestrator.py"
EXT_STATE="/Volumes/Dionyas/RE/testied-site/handoff/closed-loop"
LOCAL_SCRIPT="$LOCAL_DIR/closed_loop_orchestrator.py"
LOCAL_STATE="$LOCAL_DIR/state"

mkdir -p "$LOCAL_STATE"

if [[ -r "$EXT_SCRIPT" && -w "$EXT_STATE" ]]; then
  SCRIPT_PATH="$EXT_SCRIPT"
  STATE_DIR="$EXT_STATE"
else
  SCRIPT_PATH="$LOCAL_SCRIPT"
  STATE_DIR="$LOCAL_STATE"
fi

if [[ ! -r "$SCRIPT_PATH" ]]; then
  echo "ERROR: orchestrator script unreadable at $SCRIPT_PATH" >&2
  exit 66
fi

SECRET="$(security find-generic-password -s testied-closed-loop -a TESTIED_LOOP_SECRET -w 2>/dev/null || true)"
if [[ ${#SECRET} -lt 32 ]]; then
  echo "ERROR: TESTIED_LOOP_SECRET missing or <32 chars in macOS Keychain" >&2
  exit 2
fi
export TESTIED_LOOP_SECRET="$SECRET"
unset SECRET

exec "$PYTHON_BIN" -I "$SCRIPT_PATH" tick \
  --base-url "https://testied.risconlabs.com" \
  --state-dir "$STATE_DIR" \
  --allow-dispatch
