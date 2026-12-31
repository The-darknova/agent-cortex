# Consolidation & Worker LLMs

`cortex digest` runs a 4-stage pipeline that deduplicates local `staging.db` chunks, calls a Stage 2 worker to extract `entities_upsert`, `rules_upsert`, `lessons_learned`, and `refinements`, merges high-confidence items into `cortex.db`, and queues uncertain/conflicting items for `cortex review`.

Supported Stage 2 workers: local AI CLI subscription delegation (`harness`) or HTTP LLMs (`gemini`, `openai`, `ollama`). API keys are **never** stored in `config.toml`; they are read from environment variables only.

## Choose a Provider

| `worker_provider` | Auth / Cost | Best For |
| :--- | :--- | :--- |
| **`harness`** | Uses existing CLI login (no API key) | Antigravity, Claude Code, Codex, or Gemini CLI subscribers |
| **`gemini`** (default) | `CORTEX_LLM_KEY` env var | Fast metered API (`gemini-2.5-flash`) |
| **`openai`** | `CORTEX_LLM_KEY` env var | OpenAI, OpenRouter, LiteLLM, Groq, vLLM (`/v1/chat/completions`) |
| **`ollama`** | None (local) | Fully offline self-hosted models (`http://localhost:11434`) |

Non-loopback `worker_base_url` values for `gemini` and `openai` must use `https://`.

## Provider Configuration (`[pipeline]`)

### Option 1: Harness Delegation (`worker_provider = "harness"`)

Delegates consolidation to a locally installed AI CLI using your existing subscription. No `CORTEX_LLM_KEY` is required.

| `worker_harness` (exact value) | Alias | Invoked Command |
| :--- | :--- | :--- |
| `"agy"` *(not `"antigravity"`)* | - | `agy --output-format text --disable-slash-commands --sandbox --print=<prompt>` |
| `"claude-code"` | `"claude"` | `claude --print --output-format text --no-session-persistence --tools ""` |
| `"codex"` | - | `codex exec --sandbox read-only --skip-git-repo-check --ephemeral --color never -o <tmpfile> -` |
| `"gemini-cli"` | `"gemini"` | `gemini -p "" --output-format text` |

```toml
[pipeline]
worker_provider = "harness"
worker_harness = "agy"         # agy | claude-code | codex | gemini-cli
worker_model = ""              # optional: "" uses harness default (or e.g. "gemini-helium-low")
worker_api_key_env = ""        # unused for harness provider
worker_harness_bin = ""        # optional: custom path if binary is not on PATH
worker_harness_args = []       # optional: extra flags passed without shell interpolation
```

Security and loop-prevention guarantees:
- Runs inside an isolated `0700` temp directory (deleted on exit) with read-only or tool-disabled flags.
- Strips `CORTEX_PASSPHRASE`, `CORTEX_LLM_KEY`, `CORTEX_S3_*`, `CORTEX_TURSO_TOKEN`, and `CORTEX_SSH_KEY_PASSPHRASE` from the child environment.
- Sets `CORTEX_DIGEST_SUBPROCESS=1` so `cortex ingest` hooks exit `0` immediately without recursing.
- For `agy`, prompts larger than 100 KiB are written to `prompt.txt` inside the isolated temp dir.

### Option 2: Gemini (Default)

```bash
export CORTEX_LLM_KEY="<your-gemini-api-key>"
```

```toml
[pipeline]
worker_provider = "gemini"
worker_model = "gemini-2.5-flash"
worker_api_key_env = "CORTEX_LLM_KEY"
worker_base_url = "" # defaults to https://generativelanguage.googleapis.com
```

### Option 3: OpenAI & OpenAI-Compatible APIs

```bash
export CORTEX_LLM_KEY="<your-api-key>"
```

```toml
[pipeline]
worker_provider = "openai"
worker_model = "gpt-4o-mini"
worker_api_key_env = "CORTEX_LLM_KEY"
worker_base_url = "" # defaults to https://api.openai.com (or set https://your-gateway)
```

### Option 4: Ollama (Local)

```toml
[pipeline]
worker_provider = "ollama"
worker_model = "qwen2.5:14b"
worker_api_key_env = ""
worker_base_url = "http://localhost:11434"
```

If `worker_api_key_env` resolves to a non-empty value, `Authorization: Bearer <key>` is sent for authenticated proxies.

## Pipeline Tuning Knobs

| Key | Default | Purpose |
| :--- | :--- | :--- |
| `auto_merge_confidence` | `0.85` | Items below this (or conflicting with `user_direct` rows) go to `cortex review`. |
| `self_improve` | `true` | Extracts lessons from error-to-recovery turn pairs. |
| `max_chunks_per_digest` | `200` | Max unprocessed staging chunks per digest run. |
| `schedule` | `"0 */6 * * *"` | 5-field cron expression used by `cortex schedule install`. |
| `staging_ttl_hours` | `72` | Age after which staging chunks are purged during Stage 4. |
| `purge_only_processed` | `false` | When `true`, keeps unprocessed chunks past `staging_ttl_hours`. |

## Running, Reviewing & Scheduling

```bash
cortex config validate
cortex doctor --check-remote
cortex digest --dry-run      # Preview merges without mutating cortex.db or staging.db
cortex digest --now          # Run consolidation now
cortex review --list         # Or run `cortex review` interactively (--approve/--edit/--reject)
cortex schedule install      # Install systemd --user timer / cron / launchd job
cortex schedule status
```

For `systemd --user` timers using API keys or non-interactive sync, store env vars in `~/.config/cortex/env` (`chmod 600 ~/.config/cortex/env`). The generated unit loads it via `EnvironmentFile=-`.

## Adding a Native HTTP Provider (Contributors)

Implement `WorkerClient` (`Consolidate`) using `doHTTP` and `decodeDigestResponse` in `internal/pipeline/worker.go`, register it in `NewWorkerClient`, and add the name to the `worker_provider` allowlist in `internal/config/config.go`.
