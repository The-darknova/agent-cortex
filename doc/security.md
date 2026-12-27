# Agent Cortex Security Model

`agent-cortex` enforces zero-exposure secret handling so plaintext secrets never enter LLM context, CLI positional arguments, shell history, or agent-readable `stdout`/`stderr`.

## Encrypted Vault (`vault.enc`)

- **Binary Format (`CRTXV1`)**:
  - Bytes `0..5`: Magic header `CRTXV1`
  - Bytes `6..37`: 32-byte CSPRNG salt
  - Bytes `38..49`: 12-byte AES-256-GCM nonce
  - Bytes `50..end`: AES-256-GCM ciphertext + tag authenticated with 38-byte AAD (`magic || salt`)
- **KDF**: Argon2id (`time=3`, `memory=64 MiB`, `threads=4`, `keyLen=32`).
- **Atomic File Writes & Memory Hygiene**: Writes use temporary `0600` files with `Sync()` and `Rename()`, and `Vault.Open()` warns when `vault.enc` has group/other permission bits set (`mode & 0o077 != 0`). Mutable byte buffers (`passphrase`, decrypted/marshaled JSON `[]byte`, and `execproxy` scrub byte slices) are zeroed via `clear(...)` on close/return; note that Go `string` values in `VaultEntry` are immutable on the GC heap until reclaimed by the runtime.
- **No Plaintext Export**: The `cortex secret` command group exposes only `set`, `import`, `list` (metadata only), `delete` (tombstone), and `rotate-passphrase` (alias `passwd`, atomic re-encryption without revealing values). Positional secret or passphrase arguments are rejected with exit code `2`.

## Passphrase Resolution Order

1. `CORTEX_PASSPHRASE` environment variable (if set).
2. If `secrets.unlock_method = "os_keyring"`, OS keyring lookup (`service = "agent-cortex"`, `account = "vault-master-key"`), falling back to `/dev/tty` if absent.
3. If `secrets.unlock_method = "passphrase"`, direct `/dev/tty` no-echo prompt (`os.Stdin` is never used for passphrases so `--stdin` secret input never collides).
4. On initial vault or encrypted sync setup, prompts via `/dev/tty` with confirmation for a shared user passphrase (never auto-generates an unshareable random local-only key).

## Execution Broker (`cortex exec`)

- **Canonical `allowed_bins` Enforcement**: `cortex secret set` and `cortex secret import` pin `--allow-bin` entries to canonical symlink-resolved absolute paths (warning if resolved outside trusted system directories `/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin`). At execution time, `cortex exec` resolves target commands via `exec.LookPath` + `filepath.EvalSymlinks`; legacy bare binary allowlist entries resolve strictly within trusted system directories (never caller `PATH`), blocking `./curl`, `/tmp/curl`, and `PATH` hijacking with exit code `3`.
- **`--target` Secret Scope Enforcement**: When `--target <entity>` is passed, every injected secret must have scope `"global"` or match the resolved target entity's canonical name or one of its active aliases (case-insensitive). Mismatched scopes are rejected with exit code `3` before spawning the child process.
- **Environment Scrubbing**: Strips `CORTEX_PASSPHRASE` and Cortex LLM/sync credential variables from the inherited child environment unless explicitly bound by `--env`.
- **Streaming Multi-Encoding Output Scrubber**: Buffers up to `maxPatternLen - 1` trailing bytes across `Write()` calls and replaces every injected secret in `raw`, `base64` (`StdEncoding`, `RawStdEncoding`, `URLEncoding`, `RawURLEncoding`), `hex` (lower/upper), and `url` (`QueryEscape`, `PathEscape`, plus lowercase `%xx` variants) with `[REDACTED:<key>]`. `Flush()` is called unconditionally on both `stdout` and `stderr` before propagating the child process exit code.
- **Opt-In Metadata Audit Log**: Setting `secrets.audit_log = true` in `config.toml` appends local-only JSONL records to `<data_dir>/exec_audit.jsonl` (mode `0600`, never synced) containing `timestamp`, `keys`, optional `target`, resolved `binary`, `exit_code`, and `redacted` flag. Plaintext secret values and environment values are never logged.
- **Exit-Code Passthrough**: Once spawned, the child process's exact exit code is propagated unchanged (for compatibility with shell scripts). Note that child exit codes `2` and `3` overlap with Cortex pre-exec failures (`2` for usage/validation errors, `3` for auth or policy denials); when an error occurs before exec, Cortex prints an `error:` diagnostic to `stderr`.
