#!/usr/bin/env bash
# Run golangci-lint on each clean Go path in .lint-clean.
# Set GOLANGCI_ALL=1 to lint the full repository.
set -euo pipefail

GOLANGCI_CMD="${GOLANGCI_LINT:-golangci-lint}"

if [[ "${GOLANGCI_ALL:-0}" == "1" ]]; then
  exec "$GOLANGCI_CMD" run ./...
fi

pkgs=()
while IFS= read -r line; do
  line="${line%%#*}"
  line="$(echo "$line" | xargs)"
  [[ -n "$line" ]] || continue
  [[ -d "$line" ]] || continue
  if find "$line" -maxdepth 3 -name '*.go' -print -quit | grep -q .; then
    pkgs+=("./$line/...")
  fi
done < .lint-clean

if [[ "${#pkgs[@]}" -eq 0 ]]; then
  echo "golangci-lint: no clean Go packages in .lint-clean yet"
  exit 0
fi

exec "$GOLANGCI_CMD" run "${pkgs[@]}"
