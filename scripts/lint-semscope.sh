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
# uses a minimum of 1, and the average of the clean paths must not fall below
# the floor in .assert-floor.
"$SEMSCOPE_CMD" scan -r nasa-p10 -r .semscope.cue --set NASA-P10-05.min_assertions=1 \
  --fail-level warning "${paths[@]}"

# A scan of rule 5 alone, with a minimum that always fails, prints the totals.
floor="$(tr -d '[:space:]' < .assert-floor)"
others=NASA-P10-01,NASA-P10-02,NASA-P10-03,NASA-P10-04,NASA-P10-06,NASA-P10-07,NASA-P10-08,NASA-P10-09,NASA-P10-10
totals="$("$SEMSCOPE_CMD" scan -r nasa-p10 -r .semscope.cue --omit-rule "$others" \
  --set NASA-P10-05.min_assertions=1000000 "${paths[@]}" 2>&1 \
  | grep -oE '[0-9]+ assertions in [0-9]+ functions' || true)"
if [[ -z "$totals" ]]; then
  echo "assertion ratchet: semscope printed no rule 5 totals" >&2
  exit 1
fi
read -r asserts _ _ funcs _ <<< "$totals"
if ! awk -v a="$asserts" -v f="$funcs" -v m="$floor" 'BEGIN { exit !(a >= m * f) }'; then
  awk -v a="$asserts" -v f="$funcs" -v m="$floor" 'BEGIN { printf "assertion ratchet: %d assertions in %d functions (average %.3f) is below the floor %s in .assert-floor\n", a, f, a / f, m }' >&2
  exit 1
fi
awk -v a="$asserts" -v f="$funcs" -v m="$floor" 'BEGIN { printf "assertion ratchet: %d assertions in %d functions (average %.3f, floor %s)\n", a, f, a / f, m }'
