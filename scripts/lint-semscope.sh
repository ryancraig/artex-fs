#!/usr/bin/env bash
# Run semscope (NASA Power of 10) on each clean Go path in .lint-clean.
# Set SEMSCOPE_ALL=1 to scan each folder of the repository that has Go files.
# ADR-0006 adapts the rules to Go, so the full scan does not include the
# Python scripts of skills, eval and ci.
set -euo pipefail

SEMSCOPE_CMD="${SEMSCOPE:-semscope}"

if [[ "${SEMSCOPE_ALL:-0}" == "1" ]]; then
  go_dirs=()
  while IFS= read -r dir; do go_dirs+=("$dir"); done < <(git ls-files '*.go' | awk -F/ 'NF > 1 { print $1 }' | sort -u)
  "$SEMSCOPE_CMD" scan -r nasa-p10 -r .semscope.cue --set NASA-P10-05.min_assertions=1 \
    --fail-level warning "${go_dirs[@]}"
  SEMSCOPE="$SEMSCOPE_CMD" exec scripts/assert-floors.sh check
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

# Each folder with Go files must be in .lint-clean, so a new package cannot
# skip the gates (Phase 6).
missing=()
while IFS= read -r dir; do
  covered=0
  for path in "${paths[@]}"; do
    path="${path%/}"
    if [[ "$dir" == "$path" || "$dir" == "$path"/* ]]; then
      covered=1
      break
    fi
  done
  [[ "$covered" -eq 1 ]] || missing+=("$dir")
done < <(git ls-files '*.go' | xargs -n1 dirname | sort -u)
if [[ "${#missing[@]}" -gt 0 ]]; then
  echo "semscope: these Go folders are not in .lint-clean: ${missing[*]}" >&2
  echo "semscope: make them clean, then add them to .lint-clean (ADR-0006)" >&2
  exit 1
fi

# NASA rule 5 ratchet (ADR-0006). semscope accepts only a whole-number
# minimum, and a minimum of 2 led to assertions that cannot fail. So the scan
# uses a minimum of 1, and scripts/assert-floors.sh keeps each clean path at or
# above its own floor in .assert-floor.
"$SEMSCOPE_CMD" scan -r nasa-p10 -r .semscope.cue --set NASA-P10-05.min_assertions=1 \
  --fail-level warning "${paths[@]}"
SEMSCOPE="$SEMSCOPE_CMD" scripts/assert-floors.sh check
