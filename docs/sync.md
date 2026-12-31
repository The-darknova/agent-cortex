# Multi-PC Sync

`agent-cortex` syncs curated memory (`cortex.db`) and ciphertext secrets (`vault.enc`) across PCs using **pull-merge-push**.

- **Synced**: `entities`, `entity_aliases`, `relations`, `rules` (with `deleted_at` tombstones), and ciphertext-only `vault.enc`.
- **Never synced**: `staging.db` (local raw turns) and local `device_id`.

> **No remote `cortex` install needed:** `cortex` runs only on your local PCs. You never need to install it on the server or create SQL tables manually; Cortex initializes remote paths/tables on the first push/pull.

## Setup Guide

### 1. Initialize Local Config

```bash
cortex init
```

### 2. Provision One Backend & Edit `[sync]`

Configure `[sync]` in `~/.config/cortex/config.toml` (defaults to `backend = "none"`).

#### Option A: Turso / libSQL (Managed Remote DB)

```bash
turso db create agent-cortex
turso db show agent-cortex --url
turso db tokens create agent-cortex
export CORTEX_TURSO_TOKEN="<your-turso-token>"
```

```toml
[sync]
backend = "turso"
encrypt_remote_db = true
auto_sync_on_digest = false
turso_url = "libsql://agent-cortex-<org>.turso.io"
turso_auth_token_env = "CORTEX_TURSO_TOKEN"
```

#### Option B: S3 / Cloudflare R2 / MinIO

Create a private bucket and key pair with `GetObject` and `PutObject`, then export credentials:

```bash
export CORTEX_S3_ACCESS_KEY="<access-key>"
export CORTEX_S3_SECRET_KEY="<secret-key>"
```

```toml
[sync]
backend = "s3"
encrypt_remote_db = true
auto_sync_on_digest = false
s3_endpoint = "https://<account-id>.r2.cloudflarestorage.com" # "" for standard AWS S3
s3_region = "auto"                                            # e.g. "us-east-1" for AWS S3
s3_bucket = "my-cortex-sync"
s3_prefix = "cortex/"
s3_access_key_env = "CORTEX_S3_ACCESS_KEY"
s3_secret_key_env = "CORTEX_S3_SECRET_KEY"
s3_use_path_style = true # true for R2/MinIO, false for AWS virtual-hosted
```

#### Option C: SSH / SFTP (VPS, NAS, or Homelab)

Only SSH + SFTP write access at `ssh_remote_dir` is required (`ForceCommand internal-sftp` works; no remote shell commands run). Trust the host key first:

```bash
ssh-keyscan -p 22 my-server.example.com >> ~/.ssh/known_hosts
```

Authenticate via `SSH_AUTH_SOCK` (ssh-agent) or `ssh_key_path` (set `CORTEX_SSH_KEY_PASSPHRASE` if the key is encrypted and not in ssh-agent).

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

#### Option D: Local Directory (SSH Host Self-Sync / Shared Mount)

If `cortex` is also installed on the SSH sync host server itself (or uses a shared filesystem mount), use `backend = "local"` pointed at the **same** directory your remote PCs use for `ssh_remote_dir` (never `core.data_dir`). It uses the exact same `manifest.json`, `blobs/`, and `.cortex-sync.lock` protocol as `ssh` with no loopback SSH required:

```toml
[sync]
backend = "local"
local_dir = "~/.local/share/cortex-sync"
encrypt_remote_db = true
auto_sync_on_digest = false
```

### 3. Push from PC #1



```bash
cortex config validate
cortex sync status
cortex sync push
```

When `encrypt_remote_db = true` (default) and no local `vault.enc` exists yet, Cortex prompts you to create and confirm your shared vault passphrase (stored in the OS keyring if `secrets.unlock_method = "os_keyring"`).

### 4. Connect PC #2 (and More PCs)

```bash
cortex init   # Generates a fresh local device_id
```

Copy the same `[sync]` block into PC #2's `~/.config/cortex/config.toml`, configure the same backend credentials, then run:

```bash
cortex config validate
cortex sync status
cortex sync pull
```

Enter the **same shared vault passphrase** used on PC #1 to decrypt the remote snapshot and merge `vault.enc`.

### Optional: Auto-Sync After Digest

Set `auto_sync_on_digest = true` under `[sync]` so `cortex digest` pushes automatically. Because auto-sync is non-interactive, the passphrase must be available in the OS keyring or via `CORTEX_PASSPHRASE` (for `systemd --user`, place it in `~/.config/cortex/env`, mode `0600`).

## How Sync Works (Reference)

- **Pull-before-push & CAS retry**: `cortex sync pull` fetches, verifies SHA-256 digests, decrypts, merges via LWW, and updates `vault.enc`. `cortex sync push` pulls and merges first, then uses `ConditionalPush` (retrying once on `ErrSyncConflict`).
- **Deterministic LWW merge**: ULID IDs and fixed-width UTC timestamps (`2006-01-02T15:04:05.000000Z`). Newer `updated_at` wins (including `deleted_at` tombstones); ties break by higher `device_id`. Same-name entity collisions remap child aliases/relations in a 5-step FK-safe SQLite transaction (`PRAGMA foreign_keys=ON`).
- **Encryption & anti-downgrade**: With `encrypt_remote_db = true`, snapshots are wrapped in `CRTXV1` (Argon2id + AES-256-GCM). Pulls require `manifest.json`, matching SHA-256 digests, and `CRTXV1` headers, refusing plaintext downgrades.
- **Vault merge**: `vault.enc` travels strictly as ciphertext. If both sides exist and differ by SHA-256, both unlock in memory, merge per entry via LWW (`updated_at`, `device_id`, `deleted_at`), zero buffers on close, and write atomically.

## Backend Comparison

| Backend | Remote Layout | Concurrency / Locking |
| :--- | :--- | :--- |
| **`turso`** | Hrana HTTP (`/v2/pipeline`): `cortex_sync_blobs` (encrypted) or normalized SQL tables (plaintext), plus `cortex_vault_blobs` and `cortex_sync_meta` | `BEGIN IMMEDIATE` + CAS `UPDATE cortex_sync_meta ... WHERE value = ?` (`ROLLBACK` on `0` rows) |
| **`s3`** | AWS SigV4 HTTP: `blobs/snapshot-<sha>.{enc,json}`, `blobs/vault-<sha>.enc`, `manifest.json` | Conditional `PUT` with `If-Match: <ETag>` (or `If-None-Match: *`); HTTP `412` -> `ErrSyncConflict` |
| **`ssh`** | Pure-Go SFTP with `known_hosts`: `blobs/` + atomic `.tmp` + `PosixRename` `manifest.json` (`0600`) | Exclusive `.cortex-sync.lock` (2m stale timeout) + `manifest.UpdatedAt` match check |
| **`local`** | Direct filesystem (`sync.local_dir`, identical layout to `ssh`): `blobs/` + atomic `manifest.json` (`0600`) | Exclusive `.cortex-sync.lock` (2m stale timeout) + `manifest.UpdatedAt` match check |
