#!/usr/bin/env bash
set -euo pipefail

# Generic shell wrapper / post-command ingestion script for any CLI agent or terminal.
# Usage: cortex-generic-hook.sh <session_id> <cmd...>
SESSION_ID="${1:-shell-default}"
if [ "$#" -gt 0 ]; then
  shift
fi

run_ingest() {
  if [ "${CORTEX_HOOK_DEBUG:-0}" = "1" ]; then
    cortex ingest "$@"
  else
    cortex ingest "$@" >/dev/null 2>&1 || true
  fi
}

if [ "$#" -eq 0 ]; then
  run_ingest \
    --harness generic \
    --session "$SESSION_ID" \
    --workspace "$PWD" \
    --role tool \
    --stdin
  exit 0
fi

TMP_OUT="$(mktemp)"
TMP_ERR="$(mktemp)"
trap 'rm -f "$TMP_OUT" "$TMP_ERR"' EXIT

# Preserve separate stdout and stderr streams while capturing output for ingestion.
set +e
"$@" > >(tee "$TMP_OUT") 2> >(tee "$TMP_ERR" >&2)
STATUS=$?
set -e

if [ -s "$TMP_OUT" ]; then
  run_ingest \
    --harness generic \
    --session "$SESSION_ID" \
    --workspace "$PWD" \
    --role tool \
    --tool "$1" \
    --exit-code "$STATUS" \
    --stdin <"$TMP_OUT"
fi
if [ -s "$TMP_ERR" ]; then
  run_ingest \
    --harness generic \
    --session "$SESSION_ID" \
    --workspace "$PWD" \
    --role tool \
    --tool "$1" \
    --exit-code "$STATUS" \
    --stdin <"$TMP_ERR"
fi

exit "$STATUS"
