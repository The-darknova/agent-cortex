# Agent Cortex Multi-PC Sync

`agent-cortex` synchronizes curated knowledge (`cortex.db`) and ciphertext secrets (`vault.enc`) across machines without syncing raw local `staging.db` logs or overwriting local `device_id`.

## Identity, Timestamps & Tombstones

- **ULIDs**: Every entity, relation, rule, and `device_id` uses monotonic ULIDs (`github.com/oklog/ulid/v2`).
- **Fixed-Width UTC Timestamps**: `2006-01-02T15:04:05.000000Z` ensures lexicographical `TEXT` sorting matches chronological order across machines.
- **Soft-Delete Tombstones**: Deletions record `deleted_at`, `updated_at`, and `device_id` rather than physically removing rows so deletions propagate cleanly across PCs.

## Deterministic LWW Merge & FK-Safe Apply

1. **LWW Comparator**: Newer `updated_at` wins (including `deleted_at` tombstones). Exact timestamp ties break deterministically by higher `device_id` lexicographically.
2. **Canonical Name Collision Remapping**: If two machines independently create entities with the same `canonical_name` under different ULIDs, LWW selects one winner, builds `remap[loserID] = winnerID`, and rewrites all `entity_aliases.entity_id` and `relations.{from,to}_entity_id` references (dropping self-collapsing or dangling edges).
3. **5-Step FK-Safe SQLite Transaction**: Applies merged state with `PRAGMA foreign_keys=ON` intact by temporarily renaming loser `canonical_name` values, upserting winners, upserting remapped child rows, deleting loser rows, and upserting rules + rebuilding `cortex_fts`.

## Vault Ciphertext Sync

- `vault.enc` is always transferred strictly as ciphertext over the wire.
- On a new machine without a local `vault.enc`, `sync pull` writes the remote ciphertext directly (`0600`) without decryption.
- When both local and remote `vault.enc` exist and differ by SHA-256, both are unlocked in memory using the shared passphrase, merged entry-by-entry via LWW (`updated_at`, `device_id`, `deleted_at`), zeroed on close, and written atomically.

## Supported Backends

- **`ssh`**: Pure-Go SSH/SFTP (`golang.org/x/crypto/ssh` + `github.com/pkg/sftp`) with `known_hosts` verification (`sync.ssh_known_hosts_path`).
- **`s3`**: Pure-Go HTTP client with AWS Signature V4 (`HMAC-SHA256`) compatible with AWS S3, Cloudflare R2, and MinIO.
- **`turso`**: Pure-Go libSQL Hrana HTTP pipeline (`/v2/pipeline`) supporting both encrypted snapshot blobs (`encrypt_remote_db = true`) and normalized SQL tables (`encrypt_remote_db = false`).
