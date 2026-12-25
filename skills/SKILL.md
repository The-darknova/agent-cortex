# Agent Cortex CLI Skill

Use `cortex` for shared memory, raw log slices, and zero-exposure secrets.

## Progressive Context
1. Manifest: `cortex index`
2. Recall facts/rules: `cortex recall "<query>" --limit 5`
3. Search logs (snippets only): `cortex log search "<query>" --limit 5`
4. Expand matching pointer: `cortex log slice <chunk_id> --window 2`

## Save Memory
- Rule: `cortex remember "<text>" --type preference|constraint|playbook`
- Entity: `cortex entity set <name> --type <type> --alias <alt> --attr k=v`

## Zero-Exposure Secrets
Never read or print raw secrets. Inject by handle only:
`cortex exec --env VAR={{secret:key_name}} -- <cmd> [args...]`
