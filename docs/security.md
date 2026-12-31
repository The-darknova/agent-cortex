# Secrets & Security Model

`agent-cortex` keeps plaintext secrets out of LLM context, CLI positional arguments, shell history, and agent-readable stdout/stderr. There is **no plaintext export command**.

## Quick Usage

> **No `secret init` command:** `vault.enc` is created automatically on your first `cortex secret set`, `cortex secret import`, or encrypted `cortex sync push`.

```bash
# Store a secret (reads from --stdin, --from-clipboard, or no-echo /dev/tty prompt)
cortex secret set api_token --scope prod --allow-bin curl --stdin < token.txt

# Bulk-import from a .env file (without exposing values)
cortex secret import .env --scope app

# List metadata only (keys, scopes, allowed binaries)
cortex secret list --scope prod

# Inject by handle into an allowed command with scrubbed output
cortex exec --target jena --env API_TOKEN={{secret:api_token}} -- curl -H "Authorization: Bearer $API_TOKEN" https://example.com

# Rotate master passphrase or tombstone a secret
cortex secret rotate-passphrase
cortex secret delete api_token
```

Positional secret or passphrase arguments are rejected with exit code `2`.

## Passphrase Resolution Order

1. `CORTEX_PASSPHRASE` environment variable (if set).
2. If `secrets.unlock_method = "os_keyring"`: OS keyring (`service = "agent-cortex"`, `account = "vault-master-key"`), falling back to `/dev/tty`.
3. If `secrets.unlock_method = "passphrase"`: direct `/dev/tty` no-echo prompt (never reads from `stdin` so `--stdin` secret input never collides).
4. On initial vault or encrypted sync setup, prompts via `/dev/tty` with confirmation (never generates an unshareable random local-only key).

## Encrypted Vault (`vault.enc`)

- **Format (`CRTXV1`)**: `0..5` magic `CRTXV1`, `6..37` 32-byte salt, `38..49` 12-byte nonce, `50..end` AES-256-GCM ciphertext authenticated with 38-byte AAD (`magic || salt`).
- **KDF**: Argon2id (`time=3`, `memory=64 MiB`, `threads=4`, `keyLen=32`).
- **File & memory hygiene**: Atomic `0600` temp-file writes (`Sync` + `Rename`), permission warning if `mode & 0o077 != 0`, and `clear(...)` zeroing on mutable byte buffers (Go `string` fields remain immutable until GC).

## Execution Broker Safeguards (`cortex exec`)

- **Canonical `allowed_bins`**: `--allow-bin` pins entries to symlink-resolved absolute paths (warns outside trusted system dirs `/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin`). Execution resolves commands via `exec.LookPath` + `EvalSymlinks`; legacy bare names resolve strictly in trusted system dirs, blocking `./curl`, `/tmp/curl`, and `PATH` hijacking (exit `3`).
- **Target scope enforcement**: With `--target <entity>`, every injected secret must have scope `global` or match the entity's canonical name or active alias (case-insensitive); mismatches exit `3` before spawning.
- **Environment scrubbing**: Strips `CORTEX_PASSPHRASE` and Cortex LLM/sync credential env vars from the child unless explicitly bound via `--env`.
- **Streaming multi-encoding scrubber**: Redacts injected values across `raw`, `base64` (std/raw/URL/rawURL), `hex` (lower/upper), and `url` (query/path/lowercase `%xx`) as `[REDACTED:<key>]`, buffering across write boundaries and flushing both `stdout` and `stderr` before exiting.
- **Opt-in metadata audit log**: `secrets.audit_log = true` writes local-only `0600` JSONL records to `<data_dir>/exec_audit.jsonl` (`timestamp`, `keys`, `target`, `binary`, `exit_code`, `redacted`). Never logs secret values.
- **Exit-code passthrough**: Propagates the spawned child's exact exit code unchanged. Pre-exec Cortex errors print `error:` to `stderr` (`2` usage, `3` auth/policy denial).
