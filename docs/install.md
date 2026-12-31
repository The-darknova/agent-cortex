# Installation Guide

`agent-cortex` ships as a single CGO-free static binary (`cortex`, `CGO_ENABLED=0`) with no runtime dependencies and no MCP server.

- **Supported platforms**: Linux (`amd64`, `arm64`) and macOS (`amd64`, `arm64`).
- **Source builds**: Require **Go 1.26+** (`go.mod` targets `go 1.26.0`).

## Method 1: Pre-built Static Binary (GitHub Releases)

Download the archive for your OS/arch and `SHA256SUMS` from [GitHub Releases](https://github.com/The-darknova/agent-cortex/releases). Each archive bundles `cortex`, `SKILL.md`, shell completions, `README.md`, and `LICENSE`.

```bash
# Set TAG to the latest release tag shown on GitHub Releases (e.g. v0.1.2).
TAG="<latest-tag>"
OS="$(uname -s | tr '[:upper:]' '[:lower:]')"
ARCH="$(uname -m)"
case "$ARCH" in
  x86_64) ARCH="amd64" ;;
  aarch64|arm64) ARCH="arm64" ;;
esac
ARCHIVE="agent-cortex_${TAG}_${OS}_${ARCH}.tar.gz"
BASE_URL="https://github.com/The-darknova/agent-cortex/releases/download/${TAG}"

curl -fsSLO "${BASE_URL}/${ARCHIVE}"
curl -fsSLO "${BASE_URL}/SHA256SUMS"
grep " ${ARCHIVE}$" SHA256SUMS | sha256sum -c -   # macOS: shasum -a 256 -c -

tar -xzf "${ARCHIVE}"
mkdir -p ~/.local/bin
install -m 0755 cortex ~/.local/bin/cortex
```

## Method 2: Arch Linux (`PKGBUILD`)

From a cloned repo (or the extracted `agent-cortex_<tag>_packaging.tar.gz` release archive):

```bash
cd packaging/aur
makepkg -si
```

Installs `/usr/bin/cortex`, `SKILL.md`, `README.md`, `LICENSE`, and system shell completions.

## Method 3: Homebrew (macOS / Linux)

```bash
brew install --build-from-source packaging/homebrew/agent-cortex.rb
```

Builds `cortex` with `CGO_ENABLED=0`, installs `SKILL.md` in `pkgshare`, and generates shell completions.

## Method 4: `go install` (Go 1.26+)

```bash
CGO_ENABLED=0 go install github.com/The-darknova/agent-cortex/cmd/cortex@latest
export PATH="$(go env GOPATH)/bin:$PATH"
```

## Method 5: Build from Source

```bash
git clone https://github.com/The-darknova/agent-cortex.git
cd agent-cortex
make check    # Optional: run go vet, -race tests, static tests, and build
make install  # Builds bin/cortex and symlinks ~/.local/bin/cortex and ~/.agents/skills/agent-cortex
```

Manual fallback without `make`:

```bash
CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o cortex ./cmd/cortex
mkdir -p ~/.local/bin
install -m 0755 cortex ~/.local/bin/cortex
```

## Post-Install Checklist

1. **Ensure `~/.local/bin` is on `PATH`** (skip if installed via Arch/Homebrew):
   ```bash
   export PATH="$HOME/.local/bin:$PATH"
   ```
2. **Initialize and verify**:
   ```bash
   cortex version
   cortex init
   cortex config validate
   cortex doctor
   ```
   `cortex init` creates `~/.config/cortex/config.toml` and SQLite stores under `~/.local/share/cortex`. An initial `[warn] llm_worker` in `cortex doctor` is expected because the default worker (`gemini`) requires `CORTEX_LLM_KEY`; switch to a local harness or Ollama in [worker.md](worker.md) to clear it without an API key.
3. **Optional shell completions** (already installed for Arch/Homebrew):
   ```bash
   source <(cortex completion bash)              # Bash
   cortex completion zsh > "${fpath[1]}/_cortex" # Zsh
   cortex completion fish | source               # Fish
   ```
4. **Install the global agent skill** (`make install` does this automatically):
   Copy or symlink `SKILL.md` (from release tarball, `packaging/aur`, Homebrew `pkgshare`, or `.agents/skills/agent-cortex`) into `~/.agents/skills/agent-cortex`.

## Next Steps

- [Config & Harnesses](harnesses.md): wire up automatic turn capture (`agy`, `claude-code`, `codex`, `gemini-cli`, or `log_watcher`).
- [Consolidation & Worker LLMs](worker.md): choose a worker provider and enable `cortex schedule install`.
- [Secrets & Security](security.md): store secrets and run brokered commands with `cortex exec`.
- [Multi-PC Sync](sync.md): configure Turso, S3/R2/MinIO, or SSH/SFTP sync.

## Upgrading & Uninstalling

Upgrade by repeating the method you installed with (`makepkg -si`, `brew reinstall --build-from-source ...`, `go install ...@latest`, `git pull && make install`, or downloading the newer tarball).

```bash
rm -f ~/.local/bin/cortex ~/.agents/skills/agent-cortex # Source / manual install
pacman -R agent-cortex                                  # Arch Linux
brew uninstall agent-cortex                             # Homebrew
```

Uninstall never deletes `~/.config/cortex` or `~/.local/share/cortex`. Remove them manually only if you want to wipe local state and encrypted secrets.
