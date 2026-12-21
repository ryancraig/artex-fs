#!/usr/bin/env bash
# Run semscope (NASA Power of 10) on each clean Go path in .lint-clean.
# Set SEMSCOPE_ALL=1 to scan the full repository.
set -euo pipefail

SEMSCOPE_CMD="${SEMSCOPE:-semscope}"

if [[ "${SEMSCOPE_ALL:-0}" == "1" ]]; then
  exec "$SEMSCOPE_CMD" scan -r nasa-p10 -r .semscope.cue --fail-level warning .
fi

paths=()
while IFS= read -r line; do
  line="${line%%#*}"
  line="$(echo "$line" | xargs)"
  [[ -n "$line" ]] || continue
  [[ -e "$line" ]] || continue
  if find "$line" -maxdepth 3 -name '*.go' -print -quit | grep -q .; then
    paths+=("$line")
  fi
done < .lint-clean

if [[ "${#paths[@]}" -eq 0 ]]; then
  echo "semscope: no clean Go paths in .lint-clean yet"
  exit 0
fi

exec "$SEMSCOPE_CMD" scan -r nasa-p10 -r .semscope.cue --fail-level warning "${paths[@]}"
