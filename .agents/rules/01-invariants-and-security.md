# Invariants and Security Guardrails

1. **Pure CLI Only (No MCP)**: Do not add an MCP server, JSON-RPC listener, or protocol wrapper. Every operation must run through the single static `cortex` binary (`CGO_ENABLED=0`). Never introduce CGO dependencies.
2. **Zero-Exposure Secrets**:
   - Never add any command, flag, or debug path that prints or exports plaintext secrets (`get`, `show`, `dump`, etc.).
   - Reject secret values passed as positional CLI arguments with exit code `2`.
   - Preserve the `CRTXV1` vault binary format (32-byte salt, Argon2id `time=3, memory=64 MiB, threads=4`, 12-byte AES-256-GCM nonce, 38-byte AAD), atomic `0600` writes, and `clear(...)` zeroing of sensitive buffers on `Vault.Close()`.
   - Preserve canonical `allowed_bins` resolution (`exec.LookPath` + `filepath.EvalSymlinks`), inherited env scrubbing in `cortex exec`, and streaming multi-encoding output scrubbing (`raw`, `base64`, `hex`, `url`) with unconditional `Flush()`.
3. **Strict Two-Tier Storage Separation**:
   - `staging.db` is strictly local-only and automatically purged after `pipeline.staging_ttl_hours`. Never sync it.
   - `cortex.db` receives writes only from explicit user directives (`remember`, `entity set`, `rule add`) or the consolidation/review pipeline (`digest`, `review`).
4. **Multi-PC Sync Safety**:
   - Preserve monotonic ULID IDs and fixed-width UTC timestamps (`2006-01-02T15:04:05.000000Z`).
   - Use soft-delete tombstones (`deleted_at`) rather than hard deletes so offline deletions propagate cleanly.
   - Preserve the 5-step FK-safe LWW transaction (with `PRAGMA foreign_keys=ON`) and ciphertext-only `vault.enc` transport across `ssh`, `s3`, and `turso`.
