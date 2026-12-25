#!/usr/bin/env bash
set -euo pipefail

# Generic shell wrapper / post-command ingestion script for any CLI agent or terminal.
# Usage: cortex-generic-hook.sh <session_id> <cmd...>
SESSION_ID="${1:-shell-default}"
if [ "$#" -gt 0 ]; then
  shift
fi

if [ "$#" -eq 0 ]; then
  # Read stdin directly when piped.
  cortex ingest \
    --harness generic \
    --session "$SESSION_ID" \
    --workspace "$PWD" \
    --role tool \
    --stdin >/dev/null 2>&1 || true
  exit 0
fi

TMP_OUT="$(mktemp)"
trap 'rm -f "$TMP_OUT"' EXIT

set +e
"$@" 2>&1 | tee "$TMP_OUT"
STATUS="${PIPESTATUS[0]}"
set -e

cortex ingest \
  --harness generic \
  --session "$SESSION_ID" \
  --workspace "$PWD" \
  --role tool \
  --tool "$1" \
  --exit-code "$STATUS" \
  --stdin <"$TMP_OUT" >/dev/null 2>&1 || true

exit "$STATUS"
