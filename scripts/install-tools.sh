#!/usr/bin/env bash
# Install the gate tools of tools.lock into DEST_DIR, for linux-amd64.
# Usage: scripts/install-tools.sh DEST_DIR
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
dest="${1:?usage: install-tools.sh DEST_DIR}"

lock_value() {
  local value
  value="$(sed -n "s/^$1=//p" "$root/tools.lock")"
  [[ -n "$value" ]] || { echo "install-tools: tools.lock has no $1" >&2; exit 1; }
  printf '%s\n' "$value"
}

[[ "$(uname -s)-$(uname -m)" == "Linux-x86_64" ]] || {
  echo "install-tools: only linux-amd64 has pins" >&2
  exit 1
}

go_want="$(lock_value GO_VERSION)"
go_have="$(go env GOVERSION)"
[[ "$go_have" == "$go_want" ]] || { echo "install-tools: Go is $go_have, tools.lock wants $go_want" >&2; exit 1; }

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
mkdir -p "$dest"

# fetch URL FILE SHA256 downloads URL to FILE and refuses another checksum.
fetch() {
  curl -fsSL --retry 3 -o "$2" "$1"
  local have
  have="$(sha256sum "$2" | cut -d' ' -f1)"
  [[ "$have" == "$3" ]] || { echo "install-tools: $1 has checksum $have, not $3" >&2; exit 1; }
}

version="$(lock_value GOLANGCI_LINT_VERSION)"
archive="golangci-lint-${version#v}-linux-amd64.tar.gz"
fetch "https://github.com/golangci/golangci-lint/releases/download/$version/$archive" \
  "$work/$archive" "$(lock_value GOLANGCI_LINT_SHA256_LINUX_AMD64)"
tar -xzf "$work/$archive" -C "$work"
install -m 0755 "$work/golangci-lint-${version#v}-linux-amd64/golangci-lint" "$dest/golangci-lint"

for tool in semscope lexiscope; do
  upper="${tool^^}"
  version="$(lock_value "${upper}_VERSION")"
  fetch "https://github.com/infrashift/$tool/releases/download/$version/$tool-linux-amd64" \
    "$work/$tool" "$(lock_value "${upper}_SHA256_LINUX_AMD64")"
  install -m 0755 "$work/$tool" "$dest/$tool"
done

version="$(lock_value SHELLCHECK_VERSION)"
archive="shellcheck-$version.linux.x86_64.tar.xz"
fetch "https://github.com/koalaman/shellcheck/releases/download/$version/$archive" \
  "$work/$archive" "$(lock_value SHELLCHECK_SHA256_LINUX_AMD64)"
tar -xJf "$work/$archive" -C "$work"
install -m 0755 "$work/shellcheck-$version/shellcheck" "$dest/shellcheck"

GOBIN="$dest" go install "$(lock_value OKFW_MODULE)@$(lock_value OKFW_COMMIT)"

"$dest/golangci-lint" version
"$dest/semscope" --version
"$dest/lexiscope" --version | head -n 1
"$dest/shellcheck" --version | sed -n 2p
"$dest/okfw" --version
