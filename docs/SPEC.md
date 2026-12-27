# agent-cortex Engineering Specification

- **Status**: Implemented baseline (v1)
- **Date**: 2026-12-25
- **Binary**: `cortex` (single static pure-Go CLI binary, `CGO_ENABLED=0`)

## 1. Core Design Invariants

1. **Pure CLI Only (No MCP)**: No MCP server or protocol listener. Every operation runs through `cortex` with global flags `--compact` (default), `--json`, and `--config <path>`.
2. **Harness & Agent Agnostic**: Works out of the box for any shell-capable agent via `skills/SKILL.md` (<200 tokens), `.agents/skills/agent-cortex/SKILL.md`, and post-turn ingestion hooks.
3. **Strict Two-Tier Storage**: Stored under `core.data_dir` (default `~/.local/share/cortex/`) using pure-Go SQLite (`modernc.org/sqlite`) with `PRAGMA journal_mode=WAL;`, `PRAGMA foreign_keys=ON;`, `PRAGMA busy_timeout=5000;`, and FTS5 enabled:
   - `cortex.db` (permanent, curated, synced): Written only by explicit user directives (`remember`, `entity set`, `rule add`) and distilled consolidation/review outputs.
   - `staging.db` (temporary, local-only, never synced): Raw conversation turns and command outcomes, automatically purged after `pipeline.staging_ttl_hours`.
4. **Progressive Context Injection (Pointer -> Preview -> Slice)**: Agents inspect a compact manifest (`cortex index`, <200 tokens), search selectively (`cortex recall` and snippet-only `cortex log search`), and expand only matching turn windows (`cortex log slice`).
5. **Zero-Exposure Secrets**: Plaintext secrets never enter LLM context, CLI positional arguments, shell history, or agent stdout/stderr. Agents reference opaque handles (`{{secret:key_name}}`) through `cortex exec` with canonical `allowed_bins` checks and streaming multi-encoding scrubbing.
6. **Multi-PC Continuity**: Curated `cortex.db` records and ciphertext `vault.enc` sync across machines using monotonic ULIDs (`github.com/oklog/ulid/v2`) and fixed-width UTC timestamps (`2006-01-02T15:04:05.000000Z`).

## 2. Tech Stack & Layout

| Component | Package / Technology |
| :--- | :--- |
| Language & Build | Go 1.26+ (module targets `go 1.26.0`), `CGO_ENABLED=0` static binary |
| CLI Framework | `github.com/spf13/cobra` |
| Config Parsing | `github.com/BurntSushi/toml` (`~/.config/cortex/config.toml`) |
| Embedded SQLite | `modernc.org/sqlite` (WAL + FTS5, CGO-free) |
| Identifiers | `github.com/oklog/ulid/v2` |
| Vault Crypto | Argon2id (`golang.org/x/crypto/argon2`) + AES-256-GCM |
| OS Keyring & TTY | `github.com/zalando/go-keyring`, `golang.org/x/term` |
| Remote Sync | Pure-Go SSH/SFTP (`golang.org/x/crypto/ssh`, `github.com/pkg/sftp`), S3 SigV4 HTTP, Turso libSQL Hrana HTTP |

See [AGENTS.md](../AGENTS.md) for the full repository layout map.

## 3. Data Architecture

### 3.1 `cortex.db` (Permanent, Curated, Synced)

```sql
CREATE TABLE IF NOT EXISTS entities (
    id TEXT PRIMARY KEY,
    canonical_name TEXT NOT NULL UNIQUE,
    type TEXT NOT NULL,
    summary TEXT NOT NULL DEFAULT '',
    attributes TEXT NOT NULL DEFAULT '{}',
    confidence REAL NOT NULL DEFAULT 1.0,
    source TEXT NOT NULL DEFAULT 'user_direct',
    device_id TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    deleted_at TEXT
);

CREATE TABLE IF NOT EXISTS entity_aliases (
    alias TEXT PRIMARY KEY,
    entity_id TEXT NOT NULL REFERENCES entities(id) ON DELETE CASCADE,
    updated_at TEXT NOT NULL,
    device_id TEXT NOT NULL,
    deleted_at TEXT
);

CREATE TABLE IF NOT EXISTS relations (
    id TEXT PRIMARY KEY,
    from_entity_id TEXT NOT NULL REFERENCES entities(id) ON DELETE CASCADE,
    relation_type TEXT NOT NULL,
    to_entity_id TEXT NOT NULL REFERENCES entities(id) ON DELETE CASCADE,
    metadata TEXT NOT NULL DEFAULT '{}',
    device_id TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    deleted_at TEXT
);

CREATE TABLE IF NOT EXISTS rules (
    id TEXT PRIMARY KEY,
    category TEXT NOT NULL,
    title TEXT NOT NULL,
    content TEXT NOT NULL,
    scope TEXT NOT NULL DEFAULT 'global',
    confidence REAL NOT NULL DEFAULT 1.0,
    source TEXT NOT NULL DEFAULT 'user_direct',
    status TEXT NOT NULL DEFAULT 'active',
    device_id TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    deleted_at TEXT
);

CREATE VIRTUAL TABLE IF NOT EXISTS cortex_fts USING fts5(
    record_id UNINDEXED,
    record_type UNINDEXED,
    title,
    body,
    tags,
    tokenize='unicode61'
);

CREATE TABLE IF NOT EXISTS sync_meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
```

### 3.2 `staging.db` (Temporary, Local-Only, Auto-Purged)

```sql
CREATE TABLE IF NOT EXISTS sessions (
    id TEXT PRIMARY KEY,
    harness TEXT NOT NULL,
    workspace TEXT NOT NULL DEFAULT '',
    started_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS chunks (
    id TEXT PRIMARY KEY,
    session_id TEXT NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
    turn_index INTEGER NOT NULL,
    role TEXT NOT NULL,
    content TEXT NOT NULL,
    tool_name TEXT NOT NULL DEFAULT '',
    exit_code INTEGER,
    content_hash TEXT NOT NULL,
    processed INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_chunks_session_turn ON chunks(session_id, turn_index);
CREATE INDEX IF NOT EXISTS idx_chunks_content_hash ON chunks(content_hash);
CREATE INDEX IF NOT EXISTS idx_chunks_processed_created ON chunks(processed, created_at);

CREATE VIRTUAL TABLE IF NOT EXISTS chunks_fts USING fts5(
    chunk_id UNINDEXED,
    session_id UNINDEXED,
    harness UNINDEXED,
    content,
    tokenize='unicode61'
);
```

### 3.3 `vault.enc` (Encrypted Secrets File, Synced as Ciphertext)

- Binary header format (`CRTXV1`):
  - Bytes `0..5`: Magic header `CRTXV1`
  - Bytes `6..37`: 32-byte CSPRNG salt
  - Bytes `38..49`: 12-byte AES-256-GCM nonce
  - Bytes `50..end`: AES-256-GCM ciphertext + tag authenticated with 38-byte AAD (`magic || salt`)
- KDF: Argon2id (`time=3`, `memory=64 MiB`, `threads=4`, `keyLen=32`).
- Secret key validation pattern: `^[A-Za-z0-9_.-]+$`.
- Decrypted JSON payload (held in memory only, zeroed via `clear(...)` on `Vault.Close()`):

```json
{
  "version": 1,
  "entries": {
    "jena_pg_pass": {
      "value": "<secret>",
      "scope": "jena",
      "description": "Postgres app user password",
      "allowed_bins": ["ssh", "psql"],
      "updated_at": "2026-12-25T00:00:00.000000Z",
      "device_id": "01J...",
      "deleted_at": ""
    }
  }
}
```

## 4. Configuration (`config.toml`)

Config path resolution precedence:
`--config` flag > `CORTEX_CONFIG` > `$XDG_CONFIG_HOME/cortex/config.toml` > `~/.config/cortex/config.toml`.

Defaults implemented in `internal/config/config.go`:

```toml
[core]
data_dir = "~/.local/share/cortex"
output_default = "compact"

[harnesses]
enabled = []
auto_ingest = false
capture_mode = "post_turn_hook"
watch_dirs = []
watch_poll_seconds = 2

[pipeline]
schedule = "0 */6 * * *"
staging_ttl_hours = 72
purge_only_processed = false
worker_provider = "gemini"
worker_model = "gemini-2.5-flash"
worker_api_key_env = "CORTEX_LLM_KEY"
worker_base_url = ""
auto_merge_confidence = 0.85
self_improve = true
max_chunks_per_digest = 200
scheduler_backend = "auto" # auto, systemd, cron, launchd

[secrets]
unlock_method = "os_keyring"
scrub_encodings = ["raw", "base64", "hex", "url"]

[sync]
backend = "none"
auto_sync_on_digest = false
encrypt_remote_db = true
ssh_host = ""
ssh_port = 22
ssh_user = ""
ssh_key_path = ""
ssh_remote_dir = "~/.local/share/cortex-sync"
ssh_known_hosts_path = "~/.ssh/known_hosts"
s3_endpoint = ""
s3_region = "auto"
s3_bucket = ""
s3_prefix = "cortex/"
s3_access_key_env = "CORTEX_S3_ACCESS_KEY"
s3_secret_key_env = "CORTEX_S3_SECRET_KEY"
s3_use_path_style = true
turso_url = ""
turso_auth_token_env = "CORTEX_TURSO_TOKEN"
```

## 5. CLI Command Specification

Global flags: `--compact` (default), `--json`, `--config <path>` (`--compact` and `--json` are mutually exclusive).
Exit codes: `0` success, `1` runtime/I/O error, `2` usage/validation/security-arg error, `3` policy denial (such as disallowed `allowed_bins`).

- **Setup & Config**: `cortex init`, `cortex config show`, `cortex config validate`, `cortex doctor [--check-remote]`, `cortex version`, `cortex completion bash|zsh|fish`
- **Recall & Memory**: `cortex index`, `cortex recall <query>`, `cortex remember <statement>`, `cortex entity get|set|list|delete`, `cortex rule list|add|delete`
- **Staging & Logs**: `cortex ingest`, `cortex log search <query>`, `cortex log slice <chunk_id>`
- **Secrets & Exec Broker** (no plaintext export command exists): `cortex secret set <key>`, `cortex secret import <file.env>`, `cortex secret list`, `cortex secret delete <key>`, `cortex secret rotate-passphrase`, `cortex exec [--target <entity>] [--env VAR={{secret:key}}]... [--stdin-secret <key>] -- <cmd> [args...]`
- **Consolidation & Scheduling**: `cortex digest`, `cortex review [--list|--approve <id>|--edit <id> --content <text>|--reject <id>]`, `cortex schedule install|uninstall|status`
- **Multi-PC Sync**: `cortex sync push|pull|status`
- **Harness Integration**: `cortex harness list`, `cortex harness print <name>`, `cortex harness install <name>`, `cortex harness watch` (`harnesses.capture_mode = "log_watcher"` polls `harnesses.watch_dirs` every `harnesses.watch_poll_seconds`)

## 6. Pipeline & Sync Behavior

- **Consolidation (`cortex digest`)**: (1) Fetch unprocessed chunks up to `max_chunks_per_digest`, deduplicate by `content_hash`, strip ANSI escapes, and pair error-to-recovery sequences (`exit_code != 0` followed by `exit_code == 0`); (2) call HTTP `WorkerClient` (`gemini`, `openai`, or `ollama`) requesting strict JSON (`entities_upsert`, `rules_upsert`, `lessons_learned`, `refinements`); (3) confidence-gate merges into `cortex.db` (`confidence >= auto_merge_confidence` without conflicting `user_direct` records -> `active`, otherwise `pending_review`, using internal rule categories `entity_review` and `refinement_review` for queued entity and refinement proposals); (4) mark processed, purge chunks older than `staging_ttl_hours`, optimize FTS5 indexes, and optionally auto-sync.
- **Sync (`cortex sync`)**: `SyncBackend` (`Push`, `Pull`, `Status`) across `ssh` (SFTP + `known_hosts`), `s3` (AWS SigV4), and `turso` (libSQL Hrana HTTP). Merges rows via LWW (`updated_at`, tie-break `device_id`) honoring `deleted_at` tombstones and 5-step FK-safe transactions. Transfers `vault.enc` strictly as ciphertext.

## 7. Acceptance Criteria Summary (Phases 1-5)

- **Phase 1**: Config, migrations, alias resolution (`10.45.0.21` -> `jena`), snippet-only `log search`, and exact-window `log slice`.
- **Phase 2**: `vault.enc` `CRTXV1`, no plaintext export command, positional secret arg rejection, `allowed_bins` enforcement, and zero leakage across raw/Base64/hex/URL encodings in `cortex exec`.
- **Phase 3**: Mocked HTTP tests for `gemini`/`openai`/`ollama`, dedupe by `content_hash`, error-to-recovery lesson gating, TTL purge, `review`, and `schedule`.
- **Phase 4**: Mock/in-process server tests for `ssh`, `s3`, and `turso` verifying deterministic offline LWW merges with tombstones and ciphertext-only `vault.enc` transfer.
- **Phase 5**: `skills/SKILL.md` and `cortex index` under 200 tokens, harness hooks, docs, static CGO-free build, and per-phase git commits.

See also: [docs/architecture.md](architecture.md), [docs/security.md](security.md), and [docs/sync.md](sync.md).
