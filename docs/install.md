# Agent Cortex Installation Guide

`agent-cortex` compiles to a single pure-Go static CLI binary (`cortex`, `CGO_ENABLED=0`) with no external runtime dependencies and no MCP server.

## Prerequisites & Supported Platforms

- **Supported platforms**: Linux (`amd64`, `arm64`) and macOS (`amd64`, `arm64`).
- **Pre-built release binaries**: Static (`CGO_ENABLED=0`) binaries with zero runtime dependencies.
- **Building from source**: Requires **Go 1.26+** (`go.mod` targets `go 1.26.0`).

## Method 1: Pre-built Static Binary (GitHub Releases)

Download the archive for your OS/architecture and `SHA256SUMS` from [GitHub Releases](https://github.com/The-darknova/agent-cortex/releases).

Each archive is named `agent-cortex_<tag>_<os>_<arch>.tar.gz` and bundles:
- `cortex` (static binary)
- `SKILL.md` (universal agent skill)
- `completions/{cortex.bash,_cortex,cortex.fish}`
- `README.md` and `LICENSE`

```bash
# Replace TAG, OS (linux|darwin), and ARCH (amd64|arm64) as needed.
TAG="v0.1.0"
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

# Verify checksum (Linux: sha256sum, macOS: shasum -a 256)
grep " ${ARCHIVE}$" SHA256SUMS | sha256sum -c -
# macOS alternative:
# grep " ${ARCHIVE}$" SHA256SUMS | shasum -a 256 -c -

# Extract and install into ~/.local/bin (or /usr/local/bin)
tar -xzf "${ARCHIVE}"
mkdir -p ~/.local/bin
install -m 0755 cortex ~/.local/bin/cortex
```

## Method 2: `go install` (Go 1.26+)

```bash
CGO_ENABLED=0 go install github.com/The-darknova/agent-cortex/cmd/cortex@latest
```

Make sure `$(go env GOPATH)/bin` is on your `PATH`:

```bash
export PATH="$(go env GOPATH)/bin:$PATH"
```

## Method 3: Build & Install from Source

```bash
git clone https://github.com/The-darknova/agent-cortex.git
cd agent-cortex

# Build static bin/cortex and symlink ~/.local/bin/cortex and ~/.agents/skills/agent-cortex
make install
```

To run the full verification suite (`go vet`, race tests, static tests, and static build) before installing:

```bash
make check
make install
```

Manual build fallback (without `make`):

```bash
CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o cortex ./cmd/cortex
mkdir -p ~/.local/bin
install -m 0755 cortex ~/.local/bin/cortex
```

## Method 4: Arch Linux (`PKGBUILD`)

From a cloned repository (or the extracted `agent-cortex_<tag>_packaging.tar.gz` release archive):

```bash
cd packaging/aur
makepkg -si
```

This builds and tests `cortex` with `CGO_ENABLED=0` and installs:
- `/usr/bin/cortex`
- `/usr/share/doc/agent-cortex/SKILL.md` and `README.md`
- `/usr/share/licenses/agent-cortex/LICENSE`
- Bash, Zsh, and Fish completions in the standard system directories

## Method 5: Homebrew Formula (macOS / Linux)

From a cloned repository:

```bash
brew install --build-from-source packaging/homebrew/agent-cortex.rb
```

This builds `cortex` with `CGO_ENABLED=0`, installs `SKILL.md` under `pkgshare`, and generates shell completions automatically.

## Post-Install Setup & Verification

### 1. Ensure `cortex` Is on `PATH`

If you installed to `~/.local/bin`, ensure it is exported in your shell profile (`~/.bashrc`, `~/.zshrc`, or `~/.config/fish/config.fish`):

```bash
export PATH="$HOME/.local/bin:$PATH"
```

### 2. Verify, Initialize, and Run Diagnostics

```bash
cortex version
cortex init
cortex config validate
cortex doctor
```

`cortex init` creates `~/.config/cortex/config.toml` and initializes `cortex.db` and `staging.db` under `~/.local/share/cortex`.

### 3. Shell Completions (Optional)

If you installed via `make install`, `go install`, or a release tarball:

```bash
# Bash
source <(cortex completion bash)

# Zsh
cortex completion zsh > "${fpath[1]}/_cortex"

# Fish
cortex completion fish | source
```

### 4. Agent Skill & Harness Integration

- `make install` automatically symlinks `.agents/skills/agent-cortex` to `~/.agents/skills/agent-cortex`. For other install methods, copy `SKILL.md` (bundled in release archives, `packaging/aur`, Homebrew `pkgshare`, or `skills/SKILL.md` in the repo) into your agent skills directory.
- Install post-turn ingestion hooks for supported harnesses:

```bash
cortex harness list
cortex harness install claude-code   # or gemini-cli, codex, generic
```

### 5. Next Steps

- **Multi-PC Remote Sync**: Follow [docs/sync.md](sync.md) to configure Turso, S3/R2/MinIO, or SSH/SFTP sync.
- **Periodic Consolidation**: Run `cortex schedule install` to install a `systemd --user` timer or cron job.

## Upgrading

- **GitHub Releases**: Repeat Method 1 with the newer tag and checksum.
- **`go install`**: Re-run `CGO_ENABLED=0 go install github.com/The-darknova/agent-cortex/cmd/cortex@latest`.
- **Source (`make install`)**: Pull the latest commits and run `make install` (symlinks update in place).
- **Arch Linux (`PKGBUILD`)**: Pull the updated `packaging/aur/PKGBUILD` (or extract the new `agent-cortex_<tag>_packaging.tar.gz`) and run `makepkg -si`.
- **Homebrew**: Run `brew reinstall --build-from-source packaging/homebrew/agent-cortex.rb` after updating the formula.

## Uninstalling

Remove only the binary, symlinks, or package:

```bash
# Source (make install) or manual ~/.local/bin install
rm -f ~/.local/bin/cortex ~/.agents/skills/agent-cortex

# Arch Linux
pacman -R agent-cortex

# Homebrew
brew uninstall agent-cortex
```

Your configuration (`~/.config/cortex`) and local databases/vault (`~/.local/share/cortex`) are **not** deleted when uninstalling the binary. Remove them manually only if you want to wipe all local Cortex state.
