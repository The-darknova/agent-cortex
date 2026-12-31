# Agent Cortex Architecture

`agent-cortex` (`cortex`) is a pure-CLI, local-first shared knowledge factory, zero-exposure secrets broker, and multi-PC sync tool written in Go and compiled into a single CGO-free static binary (`CGO_ENABLED=0`).

## Core Principles

1. **Pure CLI Only (No MCP)**: Every agent and user interaction runs through `cortex` with global flags `--compact` (default), `--json`, and `--config <path>`.
2. **Two-Tier SQLite Storage** (pure-Go `modernc.org/sqlite` with `WAL`, `foreign_keys=ON`, `busy_timeout=5000`, `synchronous=NORMAL`, and FTS5):
   - `cortex.db`: Permanent curated knowledge (`entities`, `entity_aliases`, `relations`, `rules`, `cortex_fts`, `sync_meta`). Written only by explicit user directives (`remember`, `entity set`, `rule add`) and distilled consolidation outputs (`digest` / `review`).
   - `staging.db`: Local-only raw conversation turns and command outcomes (`sessions`, `chunks`, `chunks_fts`). Never synced and automatically purged after `pipeline.staging_ttl_hours`.
3. **Progressive Context Injection**:
   - **Pointer**: `cortex index` outputs a compact manifest strictly under 200 tokens.
   - **Preview**: `cortex recall` returns ranked entities/rules (exact alias boost `1000.0` + FTS5 BM25); `cortex log search` returns chunk pointers with `<= 20`-word snippets only.
   - **Slice**: `cortex log slice <chunk_id> --window N` fetches only the exact turn window around a pointer.
4. **4-Stage Consolidation Pipeline (`cortex digest`)**:
   - **Stage 1**: Fetches up to `pipeline.max_chunks_per_digest` unprocessed chunks, deduplicates by `content_hash`, strips ANSI escapes, and pairs error-to-recovery turns (`exit_code != 0` followed by `exit_code == 0`).
   - **Stage 2**: Calls configured `WorkerClient` (HTTP: `gemini`, `openai`, `ollama`; or local subscription harness delegation: `harness` with `agy`, `claude-code`, `codex`, `gemini-cli`) requesting strict JSON (`entities_upsert`, `rules_upsert`, `lessons_learned`, `refinements`). Aborts atomically before Stage 4 on any error.
   - **Stage 3**: Applies confidence-gated merges into `cortex.db`. Items below `pipeline.auto_merge_confidence` or conflicting with `user_direct` records are queued under `pending_review` (`entity_review`, `refinement_review`, or rule rows) for `cortex review`.
   - **Stage 4**: Marks batch chunks `processed = 1`, purges expired staging chunks older than `staging_ttl_hours`, optimizes FTS5 indexes, records `last_digest_at`, and optionally triggers non-fatal auto-sync.
