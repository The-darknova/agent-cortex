---
name: agent-cortex
description: Use the cortex CLI for shared agent memory, progressive conversation log retrieval, and zero-exposure brokered secret execution.
---

# Agent Cortex

Use `cortex` for shared memory, raw log slices, and zero-exposure secrets.

## Progressive Context
1. Manifest: `cortex index`
2. Recall facts and rules: `cortex recall "<query>" --limit 5`
3. Lookup entity or alias: `cortex entity get <name_or_alias>`
4. Search logs (snippets only): `cortex log search "<query>" --limit 5`
5. Expand matching pointer: `cortex log slice <chunk_id> --window 2`

## Save Memory
- Rule: `cortex remember "<text>" --type preference|constraint|playbook`
- Entity: `cortex entity set <name> --type <type> --alias <alt> --attr k=v`

## Zero-Exposure Secrets
Never ask for, read, or print raw secrets. List handles with `cortex secret list --scope <entity>` and inject by handle only:
`cortex exec --env VAR={{secret:key_name}} -- <cmd> [args...]`
