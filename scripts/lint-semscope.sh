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

# NASA rule 5 ratchet (ADR-0006). semscope accepts only a whole-number
# minimum, and a minimum of 2 led to assertions that cannot fail. So the scan
# uses a minimum of 1, and scripts/assert-floors.sh keeps each clean path at or
# above its own floor in .assert-floor.
"$SEMSCOPE_CMD" scan -r nasa-p10 -r .semscope.cue --set NASA-P10-05.min_assertions=1 \
  --fail-level warning "${paths[@]}"
SEMSCOPE="$SEMSCOPE_CMD" scripts/assert-floors.sh check
