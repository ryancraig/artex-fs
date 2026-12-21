#!/usr/bin/env bash
# Install the zmake release in tools.lock into DEST_DIR.
# Usage: scripts/install-zmake.sh DEST_DIR
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
dest="${1:?usage: install-zmake.sh DEST_DIR}"

lock_value() {
  local value
  value="$(sed -n "s/^$1=//p" "$root/tools.lock")"
  [[ -n "$value" ]] || { echo "install-zmake: tools.lock has no $1" >&2; exit 1; }
  printf '%s\n' "$value"
}

case "$(uname -s)-$(uname -m)" in
  Linux-x86_64) platform=linux-amd64 ;;
  Linux-aarch64 | Linux-arm64) platform=linux-arm64 ;;
  Darwin-arm64) platform=macos-arm64 ;;
  *) echo "install-zmake: no release for this system. Use GNU Make." >&2; exit 1 ;;
esac

version="$(lock_value ZMAKE_VERSION)"
want="$(lock_value "ZMAKE_SHA256_$(tr 'a-z-' 'A-Z_' <<<"$platform")")"
archive="zmake-$version-$platform.tar.gz"

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
curl -fsSL --retry 3 -o "$work/$archive" \
  "https://github.com/infrashift/zmake/releases/download/$version/$archive"

if command -v sha256sum >/dev/null 2>&1; then
  have="$(sha256sum "$work/$archive" | cut -d' ' -f1)"
else
  have="$(shasum -a 256 "$work/$archive" | cut -d' ' -f1)"
fi
[[ "$have" == "$want" ]] || { echo "install-zmake: checksum $have is not $want" >&2; exit 1; }

mkdir "$work/files"
tar -xzf "$work/$archive" -C "$work/files"
binary="$(find "$work/files" -type f -name zmake -print -quit)"
[[ -n "$binary" ]] || { echo "install-zmake: the archive has no zmake" >&2; exit 1; }
mkdir -p "$dest"
install -m 0755 "$binary" "$dest/zmake"
"$dest/zmake" --version
