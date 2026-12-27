#!/usr/bin/env bash
set -euo pipefail

# Notify / post-turn hook for OpenAI Codex CLI.
# Accepts JSON payload as $1 or stdin and ingests into agent-cortex staging.db.
PAYLOAD="${1:-}"
if [ -z "$PAYLOAD" ] && [ ! -t 0 ]; then
  PAYLOAD="$(cat)"
fi
[ -n "$PAYLOAD" ] || exit 0

SESSION_ID="${CODEX_SESSION_ID:-codex-default}"
WORKSPACE="${CODEX_WORKSPACE:-}"

if [ "${CORTEX_HOOK_DEBUG:-0}" = "1" ]; then
  printf '%s' "$PAYLOAD" | cortex ingest \
    --harness codex \
    --session "$SESSION_ID" \
    --workspace "$WORKSPACE" \
    --role assistant \
    --stdin
else
  printf '%s' "$PAYLOAD" | cortex ingest \
    --harness codex \
    --session "$SESSION_ID" \
    --workspace "$WORKSPACE" \
    --role assistant \
    --stdin >/dev/null 2>&1 || true
fi
