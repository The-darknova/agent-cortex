# Architecture

`agent-cortex` (`cortex`) is a pure-CLI, local-first shared knowledge factory, zero-exposure secrets broker, and multi-PC sync tool written in Go (`CGO_ENABLED=0`, no MCP server).

## Data Flow

```text
AI Agents / Hooks / log_watcher
   |
   +--> cortex ingest -----> staging.db (local-only, auto-purged)
   |                             |
   |                       cortex digest
   |                     (Stage 1..4 + worker)
   |                             v
   +--> cortex recall <----- cortex.db <----> cortex sync (local | turso | s3 | ssh)
   |
   +--> cortex exec <------- vault.enc (CRTXV1, ciphertext-only sync)
```

## Core Design

1. **Pure CLI Only (No MCP)**: Every user and agent action runs through `cortex` with global flags `--compact` (default), `--json`, and `--config <path>`.
2. **Two-Tier SQLite Storage** (pure-Go `modernc.org/sqlite`, `WAL`, `foreign_keys=ON`, `busy_timeout=5000`, `synchronous=NORMAL`, FTS5):
   - **`cortex.db`**: Curated `entities`, `entity_aliases`, `relations`, `rules`, `cortex_fts`, and `sync_meta`. Written only by explicit user directives (`remember`, `entity set`, `rule add`) and distilled consolidation outputs (`digest` / `review`).
   - **`staging.db`**: Local-only raw turns (`sessions`, `chunks`, `chunks_fts`). Never synced and auto-purged after `pipeline.staging_ttl_hours`.
3. **Progressive Context Injection** (Pointer -> Preview -> Slice):
   - `cortex index`: compact manifest strictly under 200 tokens.
   - `cortex recall`: ranked entities/rules (exact alias boost `1000.0` + FTS5 BM25).
   - `cortex log search`: chunk pointers with `<= 20`-word snippets only.
   - `cortex log slice <chunk_id> --window N`: exact turn window around a pointer.
4. **4-Stage Consolidation Pipeline (`cortex digest`)**:
   - **Stage 1**: Fetches up to `pipeline.max_chunks_per_digest` unprocessed chunks, deduplicates by `content_hash`, strips ANSI escapes, and pairs error-to-recovery turns (`exit_code != 0` followed by `exit_code == 0`).
   - **Stage 2**: Calls the configured worker (`harness`: `agy`, `claude-code`, `codex`, `gemini-cli`; or HTTP: `gemini`, `openai`, `ollama`) for strict JSON output. Aborts cleanly before Stage 4 on any error.
   - **Stage 3**: Applies confidence-gated merges into `cortex.db`; low-confidence items or conflicts with `user_direct` rows go to `pending_review` for `cortex review`.
   - **Stage 4**: Marks processed chunks, purges expired staging rows, optimizes FTS5 indexes, records `last_digest_at`, and optionally triggers non-fatal auto-sync.

For deeper specs and rationale, see [SPEC.md](SPEC.md), [ROADMAP.md](ROADMAP.md), and [ADR 0001](adr/0001-initial-architecture.md).
