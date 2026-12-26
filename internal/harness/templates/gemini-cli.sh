#!/usr/bin/env bash
set -euo pipefail

# Post-turn hook for Gemini CLI.
# Reads hook JSON payload from stdin and ingests into agent-cortex staging.db.
PAYLOAD="$(cat)"
[ -n "$PAYLOAD" ] || exit 0

SESSION_ID="${GEMINI_SESSION_ID:-gemini-default}"
WORKSPACE="${GEMINI_WORKSPACE:-$PWD}"

if [ "${CORTEX_HOOK_DEBUG:-0}" = "1" ]; then
  printf '%s' "$PAYLOAD" | cortex ingest \
    --harness gemini-cli \
    --session "$SESSION_ID" \
    --workspace "$WORKSPACE" \
    --role assistant \
    --stdin
else
  printf '%s' "$PAYLOAD" | cortex ingest \
    --harness gemini-cli \
    --session "$SESSION_ID" \
    --workspace "$WORKSPACE" \
    --role assistant \
    --stdin >/dev/null 2>&1 || true
fi
