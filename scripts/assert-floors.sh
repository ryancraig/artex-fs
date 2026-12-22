#!/usr/bin/env bash
# NASA rule 5 ratchet for each clean Go path (ADR-0006).
#
# .assert-floor has one line for each Go path in .lint-clean: the path and the
# lowest average of assertions in each function that the path may have.
#
#   scripts/assert-floors.sh check  fail when a path is below its floor or has no floor
#   scripts/assert-floors.sh add    write the floor of each path that has no floor yet
#
# "add" never changes a floor that exists. To raise a floor, edit its line.
set -euo pipefail

SEMSCOPE_CMD="${SEMSCOPE:-semscope}"
FLOORS=.assert-floor
mode="${1:-check}"
others=NASA-P10-01,NASA-P10-02,NASA-P10-03,NASA-P10-04,NASA-P10-06,NASA-P10-07,NASA-P10-08,NASA-P10-09,NASA-P10-10

# totals prints "ASSERTIONS FUNCTIONS" for one path, or nothing if it has no function.
# A scan of rule 5 alone, with a minimum that always fails, prints the totals.
totals() {
  "$SEMSCOPE_CMD" scan -r nasa-p10 -r .semscope.cue --omit-rule "$others" \
    --set NASA-P10-05.min_assertions=1000000 "$1" 2>&1 \
    | grep -oE '[0-9]+ assertions in [0-9]+ functions' \
    | awk '{ print $1, $4 }' || true
}

go_paths() {
  while IFS= read -r line; do
    line="${line%%#*}"
    line="$(echo "$line" | xargs)"
    [[ -n "$line" && -e "$line" ]] || continue
    if find "$line" -maxdepth 3 -name '*.go' ! -name '*_test.go' -print -quit | grep -q .; then
      echo "$line"
    fi
  done < .lint-clean
}

floor_of() {
  awk -v p="$1" '$1 == p { print $2; found = 1 } END { if (!found) print "" }' "$FLOORS"
}

touch "$FLOORS"
failed=0
checked=0
while IFS= read -r path; do
  read -r asserts funcs <<< "$(totals "$path")"
  [[ -n "${funcs:-}" && "$funcs" -gt 0 ]] || continue
  floor="$(floor_of "$path")"
  case "$mode" in
    add)
      if [[ -z "$floor" ]]; then
        # Cut the average to two decimals, so the path is at its floor now.
        awk -v p="$path" -v a="$asserts" -v f="$funcs" 'BEGIN { printf "%s %.2f\n", p, int(a * 100 / f) / 100 }' >> "$FLOORS"
      fi
      ;;
    check)
      checked=$((checked + 1))
      if [[ -z "$floor" ]]; then
        echo "assertion ratchet: $path has no floor in $FLOORS (run scripts/assert-floors.sh add)" >&2
        failed=1
      elif ! awk -v a="$asserts" -v f="$funcs" -v m="$floor" 'BEGIN { exit !(a + 1e-9 >= m * f) }'; then
        awk -v p="$path" -v a="$asserts" -v f="$funcs" -v m="$floor" \
          'BEGIN { printf "assertion ratchet: %s has %d assertions in %d functions (average %.2f), below its floor %s\n", p, a, f, a / f, m }' >&2
        failed=1
      fi
      ;;
    *)
      echo "usage: scripts/assert-floors.sh [check|add]" >&2
      exit 2
      ;;
  esac
done < <(go_paths)

if [[ "$mode" == "add" ]]; then
  sort -o "$FLOORS" "$FLOORS"
  exit 0
fi
if [[ "$failed" -ne 0 ]]; then
  exit 1
fi
echo "assertion ratchet: $checked paths at or above their floors in $FLOORS"
