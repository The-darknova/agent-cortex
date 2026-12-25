#!/usr/bin/env bash
set -euo pipefail

# Post-turn / PostToolUse hook for Claude Code.
# Reads hook JSON payload from stdin and ingests into agent-cortex staging.db.
PAYLOAD="$(cat)"
[ -n "$PAYLOAD" ] || exit 0

SESSION_ID="${CLAUDE_SESSION_ID:-claude-default}"
WORKSPACE="${CLAUDE_PROJECT_DIR:-$PWD}"
ROLE="${CORTEX_HOOK_ROLE:-assistant}"

printf '%s' "$PAYLOAD" | cortex ingest \
  --harness claude-code \
  --session "$SESSION_ID" \
  --workspace "$WORKSPACE" \
  --role "$ROLE" \
  --stdin >/dev/null 2>&1 || true
