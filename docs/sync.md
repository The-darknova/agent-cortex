# Agent Cortex Multi-PC Sync

`agent-cortex` synchronizes curated knowledge (`cortex.db`) and ciphertext secrets (`vault.enc`) across machines using a **pull-merge-push** model, without syncing raw local `staging.db` logs or overwriting local `device_id`.

## What Syncs (and What Stays Local)

- **Synced**:
  - `cortex.db` curated tables exported as a `SyncSnapshot`: `entities`, `entity_aliases`, `relations`, and `rules` (including soft-delete tombstones via `deleted_at`).
  - `vault.enc`: always transferred strictly as ciphertext over the wire.
- **Never synced**:
  - `staging.db` (local-only raw session chunks, auto-purged after `pipeline.staging_ttl_hours`).
  - Local `device_id` stored in `sync_meta`.

## Identity, Timestamps & Tombstones

- **ULIDs**: Every entity, relation, rule, and `device_id` uses monotonic ULIDs (`github.com/oklog/ulid/v2`).
- **Fixed-Width UTC Timestamps**: `2006-01-02T15:04:05.000000Z` ensures lexicographical `TEXT` sorting matches chronological order across machines.
- **Soft-Delete Tombstones**: Deletions record `deleted_at`, `updated_at`, and `device_id` rather than physically removing rows so deletions propagate cleanly across PCs.

## How Sync Works (Pull-Merge-Push & Concurrency)

Sync is exposed via `cortex sync pull`, `cortex sync push`, and `cortex sync status` (and optionally runs after consolidation when `sync.auto_sync_on_digest = true`).

- **`cortex sync pull`**:
  1. Fetches the remote manifest, snapshot, and `vault.enc` ciphertext from the configured backend.
  2. Verifies SHA-256 digests against the manifest and decrypts the snapshot if encrypted.
  3. Exports local `cortex.db`, merges local and remote snapshots via `MergeSnapshots`, and applies the result in a single FK-safe SQLite transaction (`ApplyMergedSnapshot`), updating `last_pull_at`.
  4. Reconciles `vault.enc` via `MergeVaultFiles`.
- **`cortex sync push`** (pull-before-push + CAS retry):
  1. Runs a pre-push pull and LWW merge first so concurrent remote edits are never clobbered.
  2. Exports the merged `SyncSnapshot` and reads local `vault.enc` bytes.
  3. Calls `ConditionalPush` (compare-and-swap against the pulled remote state) when supported. If another machine pushed concurrently (`ErrSyncConflict`), it retries once (up to 2 attempts: re-pull, re-merge, re-push).
  4. Updates `last_push_at` in `sync_meta`.
- **Remote DB Encryption & Anti-Downgrade**:
  - `sync.encrypt_remote_db` defaults to `true`.
  - When enabled, the JSON snapshot is wrapped in a `CRTXV1` envelope (Argon2id + AES-256-GCM) using your shared vault passphrase before upload.
  - Pulls strictly require `manifest.json`, non-empty SHA-256 digests, matching hashes, and `CRTXV1` headers, refusing plaintext downgrade attempts.

## Deterministic LWW Merge & FK-Safe Apply

1. **LWW Comparator**: Newer `updated_at` wins (including `deleted_at` tombstones). Exact timestamp ties break deterministically by higher `device_id` lexicographically.
2. **Canonical Name Collision Remapping**: If two machines independently create entities with the same case-insensitive `canonical_name` under different ULIDs, LWW selects one winner, builds `remap[loserID] = winnerID`, and rewrites all `entity_aliases.entity_id` and `relations.{from,to}_entity_id` references (dropping self-collapsing or dangling edges).
3. **5-Step FK-Safe SQLite Transaction**: Applies merged state with `PRAGMA foreign_keys=ON` intact and without overwriting local `device_id`:
   1. Temporarily rename all existing `entities.canonical_name` values to `'__remap_' || id` to prevent `UNIQUE` collisions on swaps or renames.
   2. Upsert all winning entities.
   3. Upsert remapped aliases and relations, then delete dangling child rows referencing loser IDs.
   4. Delete loser entity rows.
   5. Upsert merged rules, rebuild `cortex_fts`, and update `sync_meta`.

## Vault Ciphertext Sync

- `vault.enc` is always transferred strictly as ciphertext over the wire.
- On a new machine without a local `vault.enc`, `sync pull` writes the remote ciphertext directly (`0600`) without decryption.
- If local and remote SHA-256 hashes match, `sync pull` is a no-op.
- When both local and remote `vault.enc` exist and differ by SHA-256, both are unlocked in memory using the shared passphrase, merged entry-by-entry via LWW (`updated_at`, `device_id`, `deleted_at`), zeroed on close, and written atomically.

## Setup Guide

> **No Remote Cortex Installation Needed:** `cortex` only runs on your local PCs. You never need to install `cortex` on the remote server or execute manual SQL.
>
> **What you set up once:** provision the remote target and credentials, then edit `[sync]` in `~/.config/cortex/config.toml` (defaults to `backend = "none"`).
>
> **What Cortex auto-configures on first push/pull:**
> - **SSH / SFTP**: only requires SSH + SFTP enabled and write permission at `ssh_remote_dir`. Cortex never runs remote shell commands (SFTP-only accounts such as `ForceCommand internal-sftp` work) and auto-creates `ssh_remote_dir` and `blobs/` (`0700`) on first push.
> - **S3 / R2 / MinIO**: only requires an existing bucket and keys; Cortex auto-writes `blobs/` and `manifest.json` under `s3_prefix`.
> - **Turso / libSQL**: only requires an empty database and token; Cortex auto-creates all schema tables on first push/pull.

### Step 1: Initialize Local Config

```bash
cortex init
```

This creates `~/.config/cortex/config.toml` (overrideable via `CORTEX_CONFIG` or `--config`) and local SQLite stores under `~/.local/share/cortex`.

### Step 2: Provision a Backend & Configure `[sync]`

Pick one backend (`turso`, `s3`, or `ssh`) and update the `[sync]` section of `~/.config/cortex/config.toml`.

#### Option A: Turso / libSQL (Managed Remote DB)

1. Create a database and auth token (no manual SQL schema is required; Cortex auto-creates tables on first push/pull):
   ```bash
   turso db create agent-cortex
   turso db show agent-cortex --url
   turso db tokens create agent-cortex
   ```
   When `encrypt_remote_db = true`, Cortex stores encrypted snapshots in `cortex_sync_blobs`. When `false`, it creates normalized SQL tables (`entities`, `entity_aliases`, `relations`, `rules`), plus `cortex_vault_blobs` and `cortex_sync_meta` in both modes.
2. Export the token in your shell profile:
   ```bash
   export CORTEX_TURSO_TOKEN="<your-turso-token>"
   ```
3. Configure `~/.config/cortex/config.toml`:
   ```toml
   [sync]
   backend = "turso"
   encrypt_remote_db = true
   auto_sync_on_digest = false
   turso_url = "libsql://agent-cortex-<org>.turso.io"
   turso_auth_token_env = "CORTEX_TURSO_TOKEN"
   ```

#### Option B: S3 / Cloudflare R2 / MinIO

1. Create a private bucket and an access key pair with `GetObject` and `PutObject` permissions.
2. Export credentials in your shell profile:
   ```bash
   export CORTEX_S3_ACCESS_KEY="<access-key>"
   export CORTEX_S3_SECRET_KEY="<secret-key>"
   ```
3. Configure `~/.config/cortex/config.toml`:
   ```toml
   [sync]
   backend = "s3"
   encrypt_remote_db = true
   auto_sync_on_digest = false
   s3_endpoint = "https://<account-id>.r2.cloudflarestorage.com" # leave "" for standard AWS S3
   s3_region = "auto"                                            # e.g. "us-east-1" for AWS S3
   s3_bucket = "my-cortex-sync"
   s3_prefix = "cortex/"
   s3_access_key_env = "CORTEX_S3_ACCESS_KEY"
   s3_secret_key_env = "CORTEX_S3_SECRET_KEY"
   s3_use_path_style = true                                      # true for MinIO/R2 path-style, false for AWS virtual-hosted
   ```

#### Option C: SSH / SFTP (VPS, NAS, or Homelab Server)

1. Trust the remote host key in `~/.ssh/known_hosts` (Cortex strictly verifies host keys):
   ```bash
   ssh-keyscan -p 22 my-server.example.com >> ~/.ssh/known_hosts
   ```
2. Authenticate via `SSH_AUTH_SOCK` (ssh-agent) or `ssh_key_path`. If the key is encrypted and not loaded into ssh-agent, export `CORTEX_SSH_KEY_PASSPHRASE`.
3. Configure `~/.config/cortex/config.toml` (`ssh_remote_dir` is created automatically on first push):
   ```toml
   [sync]
   backend = "ssh"
   encrypt_remote_db = true
   auto_sync_on_digest = false
   ssh_host = "my-server.example.com"
   ssh_port = 22
   ssh_user = "danny"
   ssh_key_path = "~/.ssh/id_ed25519"
   ssh_remote_dir = "~/.local/share/cortex-sync"
   ssh_known_hosts_path = "~/.ssh/known_hosts"
   ```

### Step 3: Validate & Push from PC #1

```bash
cortex config validate
cortex sync status
cortex sync push
```

- Because `encrypt_remote_db = true` by default, `cortex sync push` resolves your vault passphrase in this order: `CORTEX_PASSPHRASE` env var, OS keyring (`secrets.unlock_method = "os_keyring"`), then interactive `/dev/tty` prompt.
- On first push without a local `vault.enc`, Cortex prompts you to create and confirm the passphrase (and stores it in the OS keyring if enabled).

### Step 4: Connect PC #2 (and Additional PCs)

1. Install `cortex` and initialize a fresh local `device_id`:
   ```bash
   cortex init
   ```
2. Copy the same `[sync]` block into PC #2's `~/.config/cortex/config.toml` and configure the same backend credentials (`CORTEX_TURSO_TOKEN`, S3 keys, or SSH key and `known_hosts`).
3. Verify connectivity and pull:
   ```bash
   cortex config validate
   cortex sync status
   cortex sync pull
   ```
4. Enter the **same shared vault passphrase** used on PC #1 so Cortex can decrypt the remote `CRTXV1` snapshot (and merge `vault.enc` if both machines already have one).

### Optional: Automatic Sync on Digest

Set `auto_sync_on_digest = true` under `[sync]` so `cortex digest` automatically pushes after consolidating. Auto-sync runs non-interactively, so when `encrypt_remote_db = true` or merging differing vaults, the passphrase must be available in the OS keyring (`secrets.unlock_method = "os_keyring"`) or via `CORTEX_PASSPHRASE`.

## Supported Backends

| Backend | Transport & Layout | Optimistic Locking / Concurrency |
| :--- | :--- | :--- |
| **`ssh`** | Pure-Go SSH/SFTP (`golang.org/x/crypto/ssh` + `github.com/pkg/sftp`) with `known_hosts` verification (`sync.ssh_known_hosts_path`). Uploads content-addressed blobs (`blobs/snapshot-<sha>.{enc,json}`, `blobs/vault-<sha>.enc`), then updates `manifest.json` atomically via random `.tmp` + `PosixRename` (`0600`). | Owner-tokenized exclusive remote lockfile (`.cortex-sync.lock`, server-clock staleness >2m) + checks `manifest.UpdatedAt` matches pulled state. |
| **`s3`** | Pure-Go HTTP client with AWS Signature V4 (`HMAC-SHA256`) for AWS S3, Cloudflare R2, and MinIO. Uploads content-addressed blobs (`blobs/snapshot-<sha>.{enc,json}`, `blobs/vault-<sha>.enc`), then updates `manifest.json`. | Conditional HTTP `PUT` on `manifest.json` using `If-Match: <ETag>` (or `If-None-Match: *` on first push); HTTP `412` maps to `ErrSyncConflict`. |
| **`turso`** | Pure-Go libSQL Hrana HTTP pipeline (`/v2/pipeline`) supporting encrypted snapshot blobs (`cortex_sync_blobs`, `encrypt_remote_db = true`) and normalized SQL tables (`encrypt_remote_db = false`), plus `cortex_vault_blobs` and `cortex_sync_meta`. | Interactive Hrana stream with `BEGIN IMMEDIATE`, CAS `UPDATE cortex_sync_meta ... WHERE value = ?` (or `INSERT OR IGNORE` on init), writes, and `COMMIT` (or `ROLLBACK` on `affected_row_count == 0`). |
