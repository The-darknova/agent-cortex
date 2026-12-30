#!/usr/bin/env bash
set -euo pipefail

# Validates parity between packaging/aur/PKGBUILD, packaging/aur/.SRCINFO,
# and packaging/homebrew/agent-cortex.rb, and optionally updates release checksums.
#
# Usage:
#   packaging/scripts/check-packaging.sh [--strict-checksums] [--root <dir>]
#   packaging/scripts/check-packaging.sh --update-checksum <version> <sha256> [--root <dir>]

STRICT_CHECKSUMS=0
UPDATE_VERSION=""
UPDATE_SHA256=""
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"

while [ "$#" -gt 0 ]; do
  case "$1" in
    --strict-checksums)
      STRICT_CHECKSUMS=1
      shift
      ;;
    --update-checksum)
      [ "$#" -ge 3 ] || { echo "error: --update-checksum requires <version> <sha256>" >&2; exit 2; }
      UPDATE_VERSION="$2"
      UPDATE_SHA256="$3"
      shift 3
      ;;
    --root)
      [ "$#" -ge 2 ] || { echo "error: --root requires <dir>" >&2; exit 2; }
      ROOT_DIR="$2"
      shift 2
      ;;
    *)
      echo "error: unknown flag: $1" >&2
      exit 2
      ;;
  esac
done

PKGBUILD="${ROOT_DIR}/packaging/aur/PKGBUILD"
SRCINFO="${ROOT_DIR}/packaging/aur/.SRCINFO"
FORMULA="${ROOT_DIR}/packaging/homebrew/agent-cortex.rb"

for f in "$PKGBUILD" "$SRCINFO" "$FORMULA"; do
  [ -f "$f" ] || { echo "error: missing packaging file: $f" >&2; exit 1; }
done

if [ -n "$UPDATE_VERSION" ]; then
  if ! [[ "$UPDATE_VERSION" =~ ^v?[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
    echo "error: invalid version (expected X.Y.Z or vX.Y.Z): $UPDATE_VERSION" >&2
    exit 2
  fi
  if ! [[ "$UPDATE_SHA256" =~ ^[0-9a-f]{64}$ ]]; then
    echo "error: invalid sha256 digest (expected 64 lowercase hex chars): $UPDATE_SHA256" >&2
    exit 2
  fi
  VER="${UPDATE_VERSION#v}"
  python3 - "$PKGBUILD" "$SRCINFO" "$FORMULA" "$VER" "$UPDATE_SHA256" <<'PY'
import pathlib, re, sys

pkgbuild_p, srcinfo_p, formula_p, ver, sha = sys.argv[1:6]

def patch(path, replacements):
    p = pathlib.Path(path)
    text = p.read_text()
    for pat, repl in replacements:
        new_text, count = re.subn(pat, lambda _, r=repl: r, text, flags=re.MULTILINE)
        if count == 0:
            raise SystemExit(f"error: pattern {pat!r} did not match in {path}")
        text = new_text
    p.write_text(text)

patch(pkgbuild_p, [
    (r"^pkgver=.*$", f"pkgver={ver}"),
    (r"^pkgrel=.*$", "pkgrel=1"),
    (r"^sha256sums=\(.*\)$", f"sha256sums=('{sha}')"),
])
patch(srcinfo_p, [
    (r"^\tpkgver = .*$", f"\tpkgver = {ver}"),
    (r"^\tpkgrel = .*$", "\tpkgrel = 1"),
    (r"^\tsource = .*$", f"\tsource = agent-cortex-{ver}.tar.gz::https://github.com/The-darknova/agent-cortex/archive/refs/tags/v{ver}.tar.gz"),
    (r"^\tsha256sums = .*$", f"\tsha256sums = {sha}"),
])
patch(formula_p, [
    (r'^\s*url ".*$', f'  url "https://github.com/The-darknova/agent-cortex/archive/refs/tags/v{ver}.tar.gz"'),
    (r'^\s*sha256 ".*$', f'  sha256 "{sha}"'),
])
PY
  echo "updated packaging recipes to version=${VER} sha256=${UPDATE_SHA256}"
fi

python3 - "$PKGBUILD" "$SRCINFO" "$FORMULA" "$STRICT_CHECKSUMS" <<'PY'
import pathlib, re, sys

pkgbuild_p, srcinfo_p, formula_p, strict_s = sys.argv[1:5]
strict = strict_s == "1"

pkgbuild = pathlib.Path(pkgbuild_p).read_text()
srcinfo = pathlib.Path(srcinfo_p).read_text()
formula = pathlib.Path(formula_p).read_text()

def must(pattern, text, label):
    m = re.search(pattern, text, flags=re.MULTILINE)
    if not m:
        raise SystemExit(f"error: missing {label}")
    return m.group(1).strip()

pb_ver = must(r"^pkgver=([^\s]+)$", pkgbuild, "PKGBUILD pkgver")
pb_rel = must(r"^pkgrel=([^\s]+)$", pkgbuild, "PKGBUILD pkgrel")
pb_url = must(r'^url="([^"]+)"$', pkgbuild, "PKGBUILD url")
pb_sha = must(r"^sha256sums=\('([^']+)'\)$", pkgbuild, "PKGBUILD sha256sums")

si_ver = must(r"^\tpkgver = ([^\s]+)$", srcinfo, ".SRCINFO pkgver")
si_rel = must(r"^\tpkgrel = ([^\s]+)$", srcinfo, ".SRCINFO pkgrel")
si_hp = must(r"^\turl = ([^\s]+)$", srcinfo, ".SRCINFO url")
si_sha = must(r"^\tsha256sums = ([^\s]+)$", srcinfo, ".SRCINFO sha256sums")
si_url = must(r"^\tsource = [^:]+::([^\s]+)$", srcinfo, ".SRCINFO source URL")

hb_hp = must(r'^\s*homepage "([^"]+)"$', formula, "Homebrew homepage")
hb_url = must(r'^\s*url "([^"]+)"$', formula, "Homebrew url")
hb_sha = must(r'^\s*sha256 "([^"]+)"$', formula, "Homebrew sha256")

expected_url = f"https://github.com/The-darknova/agent-cortex/archive/refs/tags/v{pb_ver}.tar.gz"
errors = []

if pb_url != si_hp or pb_url != hb_hp:
    errors.append(f"homepage mismatch: PKGBUILD={pb_url} .SRCINFO={si_hp} Homebrew={hb_hp}")
if pb_ver != si_ver:
    errors.append(f"version mismatch: PKGBUILD={pb_ver} vs .SRCINFO={si_ver}")
if pb_rel != si_rel:
    errors.append(f"pkgrel mismatch: PKGBUILD={pb_rel} vs .SRCINFO={si_rel}")
if pb_sha != si_sha:
    errors.append(f"sha256 mismatch: PKGBUILD={pb_sha} vs .SRCINFO={si_sha}")
if si_url != expected_url:
    errors.append(f".SRCINFO URL mismatch: got {si_url}, want {expected_url}")
if hb_url != expected_url:
    errors.append(f"Homebrew URL mismatch: got {hb_url}, want {expected_url}")

if strict:
    hex64 = re.compile(r"^[0-9a-f]{64}$")
    if not hex64.match(pb_sha):
        errors.append(f"PKGBUILD sha256sums is not a valid 64-char sha256: {pb_sha}")
    if not hex64.match(hb_sha):
        errors.append(f"Homebrew sha256 is not a valid 64-char sha256: {hb_sha}")
    if hex64.match(pb_sha) and hex64.match(hb_sha) and pb_sha != hb_sha:
        errors.append(f"checksum mismatch: PKGBUILD={pb_sha} vs Homebrew={hb_sha}")

if errors:
    for e in errors:
        print(f"error: {e}", file=sys.stderr)
    raise SystemExit(1)

print(f"packaging parity ok: version={pb_ver}-{pb_rel} strict={strict}")
PY
