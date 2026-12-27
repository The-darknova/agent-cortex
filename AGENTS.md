# agent-cortex - Agent Instructions

`agent-cortex` (`cortex`) is a pure-CLI, local-first shared knowledge factory, zero-exposure secrets broker, and multi-PC sync tool for AI agents, written in Go and compiled into a single CGO-free static binary (`CGO_ENABLED=0`).

This file is the **cross-tool source of truth**. Tool-specific bridges (`GEMINI.md`, `CLAUDE.md`) stay thin and must not duplicate rules.

## Repository Map

| Path | Purpose |
| :--- | :--- |
| `cmd/cortex/` | CLI binary entrypoint (`cortex`) |
| `internal/cli/` | Cobra commands, `--compact`/`--json` formatters, and acceptance tests |
| `internal/config/` | TOML config schema (`~/.config/cortex/config.toml`), defaults, and validation |
| `internal/store/` | Pure-Go SQLite (`modernc.org/sqlite`) layers for `cortex.db` and `staging.db`, migrations, and FTS5 |
| `internal/vault/` | `CRTXV1` Argon2id + AES-256-GCM vault, keyring/TTY/clipboard handling |
| `internal/execproxy/` | Brokered child-process runner (`cortex exec`), canonical `allowed_bins`, and streaming multi-encoding scrubber |
| `internal/pipeline/` | 4-stage consolidation (`digest`), `gemini`/`openai`/`ollama` HTTP workers, review queue, and scheduler |
| `internal/sync/` | `SyncBackend` (`ssh`, `s3`, `turso`), encrypted remote DB transport, vault LWW merge (`vault_merge.go`), and row-level LWW merge with tombstones |
| `internal/harness/` | Post-turn hook generators and installers (`claude-code`, `gemini-cli`, `codex`, `generic`), plus `watcher.go` (`log_watcher`) |
| `skills/SKILL.md` | Universal agent shim (must stay strictly under 200 tokens) |
| `.agents/` | Project-local agent rules (`.agents/rules/`) and installable skill (`.agents/skills/agent-cortex/`) |
| `docs/` | Engineering specification (`SPEC.md`), roadmap (`ROADMAP.md`), and ADRs (`docs/adr/`) |
| `doc/` | Deep-dive technical references (`architecture.md`, `security.md`, `sync.md`) verified by acceptance tests |
| `.github/workflows/` | GitHub Actions CI and cross-platform static release workflows |
| `packaging/` | AUR (`PKGBUILD`, `.SRCINFO`) and Homebrew formula definitions |
| `Makefile` | Unified build, lint, test, static-check, and install entrypoints |

## Toolchain & Commands

- **Go**: Go 1.26+ (`go.mod` targets `go 1.26.0`) with pure-Go SQLite (`modernc.org/sqlite`). Always keep builds CGO-free (`CGO_ENABLED=0`).
- **Build & Verify**:
  - `make check` - Run lint (`go vet`), race tests, static tests, and static build
  - `make build` - Compile static `bin/cortex` (`CGO_ENABLED=0 -trimpath -ldflags="-s -w"`)
  - `make test` - Run `go test -race -count=1 ./...`
  - `make test-static` - Run `CGO_ENABLED=0 go test -count=1 ./...`
  - `make lint` - Run `go vet ./...`
  - `make install` - Symlink `bin/cortex` to `~/.local/bin/cortex` and `.agents/skills/agent-cortex` to `~/.agents/skills/agent-cortex`
  - `make clean` - Remove `bin`, `cortex`, and `coverage.out`

## Core Invariants & Conventions

- **Pure CLI Only (No MCP)**: Do not introduce an MCP server or protocol layer. All interactions go through `cortex` with `--compact` (default), `--json`, and `--config <path>`.
- **Strict Two-Tier Storage**: `staging.db` is local-only and auto-purged after `pipeline.staging_ttl_hours`; it is never synced. `cortex.db` is written only by explicit user directives (`remember`, `entity set`, `rule add`) or distilled consolidation/review outputs.
- **Progressive Context Injection**: Keep `skills/SKILL.md` and `cortex index` output strictly under 200 tokens. Never dump full databases or raw conversation logs into agent context.
- **Zero-Exposure Secrets**: Never add any command or flag that prints plaintext secrets. Reject secret values passed as positional arguments (exit code `2`) and keep canonical `allowed_bins` enforcement and streaming multi-encoding scrubbing intact.
- **Multi-PC Sync Integrity**: Preserve monotonic ULID IDs, fixed-width UTC timestamps, soft-delete tombstones (`deleted_at`), 5-step FK-safe LWW merges, and ciphertext-only `vault.enc` transport.
- **Documentation & Hygiene**: Keep `docs/` and `doc/` updated when architecture or public interfaces change (note `internal/cli/phase5_acceptance_test.go` asserts `doc/{architecture,security,sync}.md`). Record significant decisions as ADRs in `docs/adr/`. Never commit secrets or `.env` files; update `.env.example` when adding environment variables. Never use em-dashes in prose, docs, or commit messages.
