# agent-cortex (`cortex`)

Local-first shared memory, zero-exposure secrets broker, and multi-PC sync CLI for AI coding agents. Compiles to a single CGO-free static binary (`CGO_ENABLED=0`) with no MCP server and no background daemon.

## How It Fits Together

- **Two-Tier SQLite Memory** (`modernc.org/sqlite`): `cortex.db` stores permanent, curated entities, aliases, relations, and rules (synced). `staging.db` stores raw local turns and command output (never synced, auto-purged after `pipeline.staging_ttl_hours`).
- **Zero-Exposure Secrets** (`vault.enc` + `cortex exec`): Secrets are encrypted with `CRTXV1` (Argon2id + AES-256-GCM), never printed as plaintext, and injected into child commands by handle (`{{secret:key}}`) with streaming multi-encoding output scrubbing.
- **Optional Consolidation & Sync**: `cortex digest` distills staging turns into `cortex.db` using your AI subscription CLI (`harness`: `agy`, `claude-code`, `codex`, `gemini-cli`) or HTTP LLM (`gemini`, `openai`, `ollama`). `cortex sync` merges `cortex.db` and ciphertext `vault.enc` across PCs via `local`, `turso`, `s3`, or `ssh`.

## Install

Requires **Go 1.26+** if building from source; pre-built static binaries have no runtime dependencies.

```bash
# From source (builds static bin/cortex + symlinks ~/.local/bin/cortex and ~/.agents/skills/agent-cortex)
git clone https://github.com/The-darknova/agent-cortex.git && cd agent-cortex
make install
```

For GitHub Release binaries, Arch Linux (`PKGBUILD`), Homebrew, and `go install`, see [docs/install.md](docs/install.md).

## Quickstart (Works Out of the Box)

```bash
# 1. Initialize config (~/.config/cortex/config.toml) and SQLite stores (~/.local/share/cortex)
cortex init
cortex config validate
cortex doctor

# 2. Save and recall curated memory
cortex entity set jena --type host --summary "Homelab GPU node" --attr os=arch --alias 10.45.0.21
cortex remember "Never use em-dashes in prose or commits" --type constraint --scope global
cortex index
cortex recall "10.45.0.21"

# 3. Ingest and search local logs (pointer -> preview -> slice)
cortex ingest --harness claude-code --session sess-1 --file turns.jsonl
cortex log search "connection refused" --limit 5
cortex log slice <chunk_id> --window 2

# 4. Store and inject a secret (vault.enc is created automatically on first secret)
cortex secret set api_token --scope prod --allow-bin curl --stdin < token.txt
cortex exec --target jena --env API_TOKEN={{secret:api_token}} -- curl -H "Authorization: Bearer $API_TOKEN" https://example.com
```

> **Note:** On first run, `cortex doctor` warns about `llm_worker` because the default provider (`gemini`) expects `CORTEX_LLM_KEY`. You can ignore it until you configure `cortex digest` (or switch to a local harness/Ollama worker).

## Optional Next Steps

- **Auto-capture agent turns & install the global skill**: [docs/harnesses.md](docs/harnesses.md)
- **Run periodic consolidation (`cortex digest`, `cortex review`, `cortex schedule install`)**: [docs/worker.md](docs/worker.md)
- **Sync curated memory and encrypted secrets across PCs**: [docs/sync.md](docs/sync.md)

## Documentation

**User Guides**
- [Install Guide](docs/install.md): release binaries, Arch, Homebrew, `go install`, source, and shell completions
- [Config & Harnesses](docs/harnesses.md): `config.toml` map, `SKILL.md`, post-turn hooks (including `agy`), and `log_watcher`
- [Consolidation & Worker LLMs](docs/worker.md): `harness`, `gemini`, `openai`, `ollama`, review queue, and scheduling
- [Secrets & Security](docs/security.md): `vault.enc`, passphrase resolution, `cortex exec`, and scrubbing
- [Multi-PC Sync](docs/sync.md): Turso, S3/R2/MinIO, and SSH/SFTP setup plus LWW merge internals
- [Architecture](docs/architecture.md): data flow, two-tier SQLite, progressive context, and 4-stage digest

**Engineering Specs**
- [Agent Instructions](AGENTS.md)
- [Engineering Specification](docs/SPEC.md)
- [Roadmap](docs/ROADMAP.md)
- [ADR 0001: Initial Architecture](docs/adr/0001-initial-architecture.md)
