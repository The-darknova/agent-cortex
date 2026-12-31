# agent-cortex (`cortex`)

Local-first, harness-agnostic shared knowledge factory, zero-exposure secrets broker, and multi-PC sync CLI for AI coding agents.

## Features

- **Single Static CLI Binary (`cortex`)**: Pure Go (`CGO_ENABLED=0`), no MCP server, with `--compact` (default), `--json`, and `--config <path>` flags.
- **Two-Tier Embedded SQLite (`modernc.org/sqlite`)**:
  - `cortex.db`: Curated entities, aliases, relations, rules, and FTS5 index (`cortex_fts`).
  - `staging.db`: Local-only raw session turns (`sessions`, `chunks`, `chunks_fts`) purged automatically after `pipeline.staging_ttl_hours`.
- **Progressive Context Injection**: `cortex index` (<200 tokens) -> `cortex recall` / `cortex log search` (pointers + <=20-word snippets) -> `cortex log slice`.
- **Zero-Exposure Secrets & Execution Broker**: `CRTXV1` Argon2id + AES-256-GCM encrypted `vault.enc`, no plaintext export commands, canonical `allowed_bins` checks, and streaming multi-encoding output scrubbing (`raw`, `base64`, `hex`, `url`) in `cortex exec`.
- **4-Stage Consolidation & Self-Improvement**: Deduplicates staging chunks, extracts error-to-recovery lessons (`gemini`, `openai`, `ollama`, or `harness` delegation via `agy`/`claude-code`/`codex`/`gemini-cli`), gates merges by confidence/conflicts, and manages interactive/non-interactive `cortex review` and `cortex schedule` (`systemd --user` / `cron`).
- **Multi-PC Sync**: Deterministic row-level LWW merge across `ssh` (SFTP), `s3` (S3/R2/MinIO SigV4), and `turso` (libSQL HTTP) with optional `CRTXV1` remote DB encryption and ciphertext-only `vault.enc` transfer.

## Build & Install

For pre-built GitHub Release binaries, `go install`, Arch `PKGBUILD`, Homebrew, and post-install verification, see [docs/install.md](docs/install.md).

Requires **Go 1.26+** (`go.mod` dependencies including `modernc.org/sqlite v1.64.0` and `golang.org/x/*` require Go 1.26.0).

```bash
make check    # Run go vet, -race tests, CGO_ENABLED=0 tests, and static build
make build    # Compile static bin/cortex (CGO_ENABLED=0 -trimpath -ldflags="-s -w")
make install  # Symlink bin/cortex to ~/.local/bin and .agents/skills/agent-cortex to ~/.agents/skills
```

Or build directly with Go:

```bash
CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o cortex ./cmd/cortex
install -m 0755 cortex ~/.local/bin/cortex
```

## Quickstart

```bash
# 1. Initialize config (~/.config/cortex/config.toml) and SQLite stores (~/.local/share/cortex)
cortex init
cortex config validate

# 2. Store entities, aliases, and rules
cortex entity set jena --type host --summary "Homelab GPU node" --attr os=arch --alias 10.45.0.21
cortex remember "Never use em-dashes in prose or commits" --type constraint --scope global

# 3. Progressive context retrieval
cortex index
cortex recall "10.45.0.21"

# 4. Ingest logs and retrieve snippet pointers + exact turn slices
cortex ingest --harness claude-code --session sess-1 --file turns.jsonl
cortex log search "connection refused" --limit 5
cortex log slice <chunk_id> --window 2

# 5. Zero-exposure secrets and brokered execution
cortex secret set api_token --scope prod --allow-bin curl --stdin < token.txt
cortex exec --target jena --env API_TOKEN={{secret:api_token}} -- curl -H "Authorization: Bearer $API_TOKEN" https://example.com

# 6. Consolidate, review, schedule, and sync
cortex digest --now
cortex review
cortex schedule install
cortex sync push
cortex sync pull
```

For step-by-step remote backend setup (Turso, S3/R2/MinIO, or SSH/SFTP), see [docs/sync.md](docs/sync.md).

## Harness Integration & Universal Skill

- Universal agent skill (<200 tokens): `skills/SKILL.md`
- Install post-turn ingestion hooks for `claude-code`, `gemini-cli`, `codex`, or `generic`:

```bash
cortex harness list
cortex harness print claude-code
cortex harness install claude-code
```

`cortex harness install` copies the executable hook script and an example configuration snippet into `~/.config/cortex/hooks/<name>/`; merge the snippet into your harness settings file (`~/.claude/settings.json`, `~/.gemini/settings.json`, or `~/.codex/config.toml`) to enable automatic invocation.

- Or poll local log files/directories incrementally into `staging.db` (configured via `harnesses.capture_mode = "log_watcher"` and `harnesses.watch_dirs`):

```bash
cortex harness watch --dir claude-code:~/.claude/projects --once
cortex harness watch --dir ~/.local/share/agent-logs --poll 2s
```

## Shell Completions, Version & Packaging

```bash
cortex version
cortex version --json
source <(cortex completion bash)
cortex completion zsh > "${fpath[1]}/_cortex"
cortex completion fish | source
```

CI/release workflows and package recipes live under `.github/workflows/` (`ci.yml`, `release.yml`) and `packaging/` (`aur/PKGBUILD`, `homebrew/agent-cortex.rb`).

## Documentation

Engineering specs, roadmap, ADRs, and reference docs live under `docs/`:

- [Agent Instructions](AGENTS.md)
- [Engineering Specification](docs/SPEC.md)
- [Roadmap](docs/ROADMAP.md)
- [ADR 0001: Initial Architecture](docs/adr/0001-initial-architecture.md)
- [Architecture](docs/architecture.md)
- [Worker LLM Guide](docs/worker.md)
- [Security Model](docs/security.md)
- [Installation Guide](docs/install.md)
- [Multi-PC Sync & Setup Guide](docs/sync.md)
