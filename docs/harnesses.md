# Configuration & Harnesses

## Configuration Overview (`config.toml`)

Config path precedence: `--config <path>` > `CORTEX_CONFIG` > `$XDG_CONFIG_HOME/cortex/config.toml` > `~/.config/cortex/config.toml`.

Run `cortex init` to generate defaults, `cortex config show` to inspect effective settings, and `cortex config validate` after editing.

| Section | Controls | Reference |
| :--- | :--- | :--- |
| `[core]` | `data_dir` (default `~/.local/share/cortex`), `output_default` (`compact` or `json`) | `cortex config show` |
| `[harnesses]` | `enabled`, `auto_ingest`, `capture_mode` (`post_turn_hook` or `log_watcher`), `watch_dirs`, `watch_poll_seconds` | This guide |
| `[pipeline]` | Digest schedule, staging TTL, worker provider/model/harness, confidence gating, scheduler backend | [worker.md](worker.md) |
| `[secrets]` | `unlock_method` (`os_keyring` or `passphrase`), `scrub_encodings`, `audit_log` | [security.md](security.md) |
| `[sync]` | `backend` (`none`, `local`, `turso`, `s3`, `ssh`), `encrypt_remote_db`, `auto_sync_on_digest`, backend targets | [sync.md](sync.md) |

> **Important:** `harnesses.enabled` and `harnesses.auto_ingest` are declarative metadata in `config.toml`. Changing them alone does **not** install hooks or start watching files; follow the setup steps below to capture turns automatically.

## Global Agent Skill (`SKILL.md`)

`skills/SKILL.md` (mirrored at `.agents/skills/agent-cortex/SKILL.md`, strictly under 200 tokens) teaches any shell-capable agent the progressive context flow and zero-exposure secret syntax.

- If you installed via `make install`, `~/.agents/skills/agent-cortex` is already symlinked.
- Otherwise, symlink `.agents/skills/agent-cortex` (or copy `SKILL.md`) into your harness skills directory (`~/.agents/skills/agent-cortex/`).

## Post-Turn Hooks (Recommended)

### Built-In Templates (`claude-code`, `gemini-cli`, `codex`, `generic`)

```bash
cortex harness list
cortex harness print claude-code
cortex harness install claude-code   # or gemini-cli, codex, generic
```

`cortex harness install` writes an executable script (`0755`) and an example config snippet into `~/.config/cortex/hooks/<name>/`. Merge that snippet into your harness config to activate it:

- **Claude Code**: `~/.claude/settings.json` (`Stop` hook)
- **Gemini CLI**: `~/.gemini/settings.json` (`AfterAgent` hook)
- **Codex CLI**: `~/.codex/config.toml` (`notify` hook)
- **Generic shell wrapper**: `~/.config/cortex/hooks/generic/cortex-generic-hook.sh <session_id> <cmd...>`

### Antigravity (`agy`)

`cortex harness install` does not ship a built-in `agy` template yet. To capture Antigravity turns automatically, register a `Stop` hook in `~/.gemini/config/hooks.json`:

```json
{
  "agent-cortex": {
    "enabled": true,
    "Stop": [
      {
        "type": "command",
        "command": "/home/<user>/.config/cortex/hooks/agy/cortex-agy-hook.py",
        "timeout": 10
      }
    ]
  }
}
```

Requirements for your hook script:
1. Exit immediately with `{"decision": "allow"}` when `CORTEX_DIGEST_SUBPROCESS=1` (prevents recursive loops when `agy` runs as the digest worker).
2. Read `conversationId`, `transcriptPath`, and `cwd` (or `workspacePaths[0]`) from stdin JSON.
3. Track a per-conversation `last_step_index` cursor so each turn is ingested once, extracting `USER_INPUT` (inside `<USER_REQUEST>`), `PLANNER_RESPONSE`, and non-zero `exit_code` `GENERIC` steps.
4. Pipe JSONL records to `cortex ingest --harness agy --session <id> --workspace <cwd> --stdin`.
5. **Always** print exactly `{"decision": "allow"}` on stdout and exit `0` so hook errors never block a turn.

> **Why not `log_watcher` for `agy`?** Antigravity writes transcripts under `.system_generated/logs/transcript.jsonl`, and `cortex harness watch` skips hidden dot-directories. Use the `Stop` hook above instead.

## Log Watcher Mode (`cortex harness watch`)

For tools that write plain `.jsonl`, `.ndjson`, `.log`, or `.txt` files without hook support, configure `log_watcher`:

```toml
[harnesses]
enabled = ["claude-code"]
auto_ingest = true
capture_mode = "log_watcher"
watch_dirs = ["claude-code:~/.claude/projects", "~/.local/share/agent-logs"]
watch_poll_seconds = 2
```

Run a one-shot scan or poll continuously (byte-offset cursors persist in `<data_dir>/watcher_state.json`):

```bash
cortex harness watch --once
cortex harness watch --dir claude-code:~/.claude/projects --poll 2s
```

`watch_dirs` accepts `<harness>:<path>` or plain `<path>` (defaults to `generic`). Hidden dot-directories and `.tmp`/`.db`/`.enc` files are skipped automatically.

## Verify Capture

```bash
cortex config validate
cortex index
cortex log search "<word from a recent turn>" --limit 5
```

`staging=<unprocessed>/<total>` in `cortex index` increases as turns are captured.
