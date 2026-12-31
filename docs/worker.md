# Agent Cortex Worker LLM Guide

`cortex digest` runs a 4-stage consolidation pipeline. In **Stage 2**, it sends deduplicated, ANSI-stripped staging chunks and error-to-recovery hints to an HTTP worker LLM (`gemini`, `openai`, or `ollama`) requesting strict JSON output (`entities_upsert`, `rules_upsert`, `lessons_learned`, `refinements`).

API keys are always read from environment variables and are **never** stored inside `config.toml`. Non-loopback `worker_base_url` values for `gemini` and `openai` must use `https://`.

## Provider Configuration

Configure the worker under `[pipeline]` in `~/.config/cortex/config.toml` (overrideable via `CORTEX_CONFIG` or `--config`).

### Gemini (Default)

1. Export your API key:
   ```bash
   export CORTEX_LLM_KEY="<your-gemini-api-key>"
   ```
2. Configure `[pipeline]`:
   ```toml
   [pipeline]
   worker_provider = "gemini"
   worker_model = "gemini-2.5-flash"
   worker_api_key_env = "CORTEX_LLM_KEY"
   worker_base_url = "" # defaults to https://generativelanguage.googleapis.com
   ```

`GeminiClient` sends `POST <worker_base_url>/v1beta/models/<worker_model>:generateContent` with the `x-goog-api-key` header, `systemInstruction` separated from chunk data, and `responseMimeType: "application/json"`.

### OpenAI & OpenAI-Compatible APIs

Works with OpenAI, OpenRouter, LiteLLM, Groq, vLLM, and any other `/v1/chat/completions`-compatible gateway.

1. Export your API key:
   ```bash
   export CORTEX_LLM_KEY="<your-api-key>"
   ```
2. Configure `[pipeline]`:
   ```toml
   [pipeline]
   worker_provider = "openai"
   worker_model = "gpt-4o-mini"
   worker_api_key_env = "CORTEX_LLM_KEY"
   worker_base_url = "" # defaults to https://api.openai.com (or set https://your-gateway)
   ```

`OpenAIClient` sends `POST <worker_base_url>/v1/chat/completions` with `Authorization: Bearer <key>` and `response_format: {"type": "json_object"}`.

### Ollama (Local / Self-Hosted)

No API key is required for local Ollama instances.

```toml
[pipeline]
worker_provider = "ollama"
worker_model = "qwen2.5:14b"
worker_api_key_env = ""
worker_base_url = "http://localhost:11434" # default
```

`OllamaClient` sends `POST <worker_base_url>/api/chat` with `format: "json"` and `stream: false`. If `worker_api_key_env` resolves to a non-empty value, it also attaches `Authorization: Bearer <key>` for authenticated proxies.

### Harness Delegation (AI Subscriptions: `agy`, `claude-code`, `codex`, `gemini-cli`)

If you already pay for an AI CLI subscription, set `worker_provider = "harness"` so Cortex delegates Stage 2 consolidation to your local harness binary instead of calling a metered REST API. No `CORTEX_LLM_KEY` is required.

Supported `worker_harness` values (and aliases):
- `"agy"` (invokes `agy --print --output-format text --disable-slash-commands --mode plan`)
- `"claude-code"` or `"claude"` (invokes `claude --print --output-format text --no-session-persistence --tools ""`)
- `"codex"` (invokes `codex exec --sandbox read-only --skip-git-repo-check --ephemeral --color never -o <tmpfile> -`)
- `"gemini-cli"` or `"gemini"` (invokes `gemini -p "" --output-format text`)

Example configurations:

```toml
# Antigravity (agy)
[pipeline]
worker_provider = "harness"
worker_harness = "agy"
worker_model = "" # optional: omit or leave "" to use your harness default
```

```toml
# Claude Code
[pipeline]
worker_provider = "harness"
worker_harness = "claude-code"
worker_model = "sonnet" # optional
```

```toml
# Codex CLI
[pipeline]
worker_provider = "harness"
worker_harness = "codex"
worker_model = "" # optional
```

```toml
# Gemini CLI
[pipeline]
worker_provider = "harness"
worker_harness = "gemini-cli"
worker_model = "" # optional
```

Optional overrides:
- `worker_harness_bin`: custom binary path (supports `~`) if the CLI is not on `PATH`.
- `worker_harness_args`: extra CLI flags appended safely without shell interpolation.

Security and loop-prevention guarantees:
- Runs inside an isolated `0700` temporary working directory (deleted on exit) with read-only or tool-disabled flags.
- Strips `CORTEX_PASSPHRASE`, `CORTEX_LLM_KEY`, `CORTEX_S3_*`, `CORTEX_TURSO_TOKEN`, and `CORTEX_SSH_KEY_PASSPHRASE` from the child environment while preserving your harness subscription login.
- Sets `CORTEX_DIGEST_SUBPROCESS=1` so `cortex ingest` hooks fired by the harness subprocess exit `0` immediately without creating a recursive feedback loop.

## Pipeline Tuning Knobs

| Key | Default | Purpose |
| :--- | :--- | :--- |
| `auto_merge_confidence` | `0.85` | Items below this threshold (or conflicting with `user_direct` records) are queued for `cortex review`. |
| `self_improve` | `true` | Extracts `lessons_learned` from error-to-recovery turn pairs. |
| `max_chunks_per_digest` | `200` | Maximum unprocessed staging chunks sent per digest batch. |
| `schedule` | `"0 */6 * * *"` | 5-field cron expression used by `cortex schedule install`. |
| `staging_ttl_hours` | `72` | Age after which staging chunks are purged during Stage 4. |
| `purge_only_processed` | `false` | When `true`, preserves unprocessed chunks past `staging_ttl_hours`. |

## Scheduled Runs

For `systemd --user` timers installed via `cortex schedule install`, place your environment variables in `~/.config/cortex/env` (`chmod 600 ~/.config/cortex/env`). The generated unit loads it via `EnvironmentFile=-`:

```bash
CORTEX_LLM_KEY=<your-api-key>
```

## Verification

```bash
cortex config validate
cortex doctor --check-remote
cortex digest --dry-run
```

## Adding a New Native Provider (In Code)

If a provider is not OpenAI-compatible (for example, a custom native REST API), only 2 files need changes:

1. **`internal/pipeline/worker.go`**:
   - Implement the `WorkerClient` interface:
     ```go
     Consolidate(ctx context.Context, req DigestRequest) (*DigestResponse, error)
     ```
     Send the request using `doHTTP` (enforces timeouts, disables redirects, caps body size, and sanitizes errors) and parse the response with `decodeDigestResponse`.
   - Register the provider name in `switch cfg.WorkerProvider` inside `NewWorkerClient`.
2. **`internal/config/config.go`**:
   - Add the provider name to the `worker_provider` allowlist in `Config.Validate()`.
