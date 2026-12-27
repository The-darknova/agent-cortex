---
name: agent-cortex
description: Shared agent memory, log retrieval, and zero-exposure secret broker via cortex CLI.
---

# Agent Cortex

Use `cortex` for shared memory, raw log slices, and zero-exposure secrets.

## Progressive Context
1. `cortex index`
2. `cortex recall "<query>" --limit 5`
3. `cortex entity get <name_or_alias>`
4. `cortex log search "<query>" --limit 5`
5. `cortex log slice <chunk_id> --window 2`

## Save Memory
- Rule: `cortex remember "<text>" --type preference|constraint|playbook`
- Entity: `cortex entity set <name> --type <type> --alias <alt> --attr k=v`

## Secrets
Never read or print raw secrets. List handles with `cortex secret list --scope <entity>` and inject by handle only:
`cortex exec --env VAR={{secret:key}} -- <cmd> [args...]`
