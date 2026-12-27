# ADR 0001: Initial Architecture

- **Status**: Accepted
- **Date**: 2026-12-25

## Context

AI coding agents operating across multiple harnesses (`claude-code`, `gemini-cli`, `codex`, etc.) and multiple workstations need shared persistent memory, selective recall of past session turns, and safe credential execution without:

- Paying context-token overhead for heavyweight MCP servers or full transcript dumps.
- Exposing plaintext secrets to LLM context windows, CLI arguments, shell history, or tool output.
- Losing cross-platform portability due to CGO SQLite toolchains.
- Losing offline edits or deletions when syncing across machines.

## Decision

1. **Pure CLI Single Static Binary**: Build `cortex` in Go (`CGO_ENABLED=0`) using `github.com/spf13/cobra` with compact default output (`--compact`), scriptable `--json` output, and no MCP server layer.
2. **Two-Tier Pure-Go SQLite (`modernc.org/sqlite`)**: Separate durable curated memory (`cortex.db`, synced) from ephemeral local session logs (`staging.db`, never synced, TTL-purged), enabling WAL mode, `foreign_keys=ON`, `busy_timeout=5000`, and FTS5 (`unicode61`) with progressive `index -> recall/search -> slice` retrieval.
3. **Zero-Exposure Vault & Execution Broker**: Encrypt secrets in `vault.enc` using `CRTXV1` (Argon2id `time=3, memory=64 MiB, threads=4` + AES-256-GCM with header AAD). Forbid plaintext export commands, enforce canonical `allowed_bins`, and stream child `stdout`/`stderr` through a multi-encoding scrubber (`raw`, `base64`, `hex`, `url`).
4. **Direct HTTP Consolidation Pipeline**: Run a 4-stage `digest` pipeline with deterministic `content_hash` deduplication, direct HTTP clients for `gemini`/`openai`/`ollama`, confidence/conflict gating into `active` vs `pending_review`, and staging TTL pruning.
5. **Pluggable LWW Multi-PC Sync**: Implement `SyncBackend` in pure Go for `ssh`/SFTP, `s3` (AWS SigV4), and `turso` (libSQL Hrana HTTP), resolving conflicts deterministically via `(id, updated_at, device_id)` Last-Write-Wins with `deleted_at` tombstones and transferring `vault.enc` strictly as ciphertext.

## Consequences

- **Positive**: Produces a single portable static binary with zero runtime dependencies, keeps agent token budgets minimal (`skills/SKILL.md` and `cortex index` stay under 200 tokens), prevents accidental secret leakage across common encodings, and merges offline multi-PC changes deterministically.
- **Tradeoffs**: Pure-Go protocol clients (SSH/SFTP, S3 SigV4, Turso Hrana) and manual SQLite schema migrations carry more maintenance responsibility than SDK-backed or CGO libraries, and `modernc.org/sqlite` trades a small binary size increase (~14 MB static) for CGO-free cross-compilation.
- **Follow-up**: Keep `docs/SPEC.md` and `docs/{architecture,security,sync}.md` synchronized as new harness integrations or sync backends are added; add new ADRs under `docs/adr/` for breaking format or security-model changes.
