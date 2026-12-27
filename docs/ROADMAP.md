# Roadmap

## Phase 1: Foundation, Config & Two-Tier Store
- [x] Config loader (`~/.config/cortex/config.toml`), validation, and `cortex init` (`1b3f191`)
- [x] Pure-Go SQLite migrations (`cortex.db` + `staging.db`) with WAL, `foreign_keys=ON`, `busy_timeout=5000`, and FTS5 (`1b3f191`)
- [x] `index`, `recall`, `remember`, `entity`, `rule`, `ingest`, and `log search|slice` commands (`1b3f191`)

## Phase 2: Zero-Exposure Vault & Exec Broker
- [x] `CRTXV1` Argon2id + AES-256-GCM `vault.enc`, keyring/TTY/clipboard input, atomic `.env` import, and no plaintext export commands (`53fb6e7`)
- [x] `cortex exec` with canonical `allowed_bins`, inherited env scrubbing, and streaming multi-encoding output scrubbing (`53fb6e7`)

## Phase 3: Consolidation Pipeline, Review Queue & Scheduler
- [x] 4-stage `cortex digest` pipeline with `content_hash` dedupe, error-to-recovery pairing, confidence/conflict gating, and TTL purge (`1aabc5e`)
- [x] Real HTTP `WorkerClient` implementations for `gemini`, `openai`, and `ollama` (`1aabc5e`)
- [x] `cortex review` queue and `cortex schedule` (`systemd --user` and `cron`) (`1aabc5e`)

## Phase 4: Multi-PC Remote Sync
- [x] `SyncBackend` implementations for `ssh` (SFTP + `known_hosts`), `s3` (AWS SigV4), and `turso` (libSQL Hrana HTTP) (`06c3be4`)
- [x] Deterministic row-level LWW merge with `deleted_at` tombstones, 5-step FK-safe apply, and ciphertext-only `vault.enc` sync (`06c3be4`)

## Phase 5: Universal Skill, Harness Integration & Hardening
- [x] `skills/SKILL.md` (<200 tokens), post-turn harness hooks (`claude-code`, `gemini-cli`, `codex`, `generic`), `docs/{architecture,security,sync}.md`, and `README.md` (`023d71c`)
- [x] Independent Gate 1 and Gate 2 verification (`go test -race`, `CGO_ENABLED=0`, static binary build) (`023d71c`)

## Phase 6: Standard Agent Scaffolding, Specs & Tooling
- [x] Add `AGENTS.md`, thin `CLAUDE.md`/`GEMINI.md` bridges, `.editorconfig`, `.env.example`, `Makefile`, and `.agents/` rules/skill
- [x] Add `docs/SPEC.md`, `docs/ROADMAP.md`, and `docs/adr/0001-initial-architecture.md`

## Phase 7: Log Watcher, Shell Completions & Release Packaging
- [x] Local `log_watcher` mode (`internal/harness/watcher.go`, `harnesses.capture_mode`, `harnesses.watch_dirs`, `harnesses.watch_poll_seconds`, and `cortex harness watch`)
- [x] Cobra shell completions (`cortex completion bash|zsh|fish`) and build-time version metadata (`cortex version`)
- [x] Release packaging (`.github/workflows/ci.yml`, `.github/workflows/release.yml`, `packaging/aur/PKGBUILD`, `packaging/aur/.SRCINFO`, `packaging/homebrew/agent-cortex.rb`)
