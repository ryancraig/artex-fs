#!/usr/bin/env bash
# Run golangci-lint on each clean Go path in .lint-clean.
# A folder entry lints its packages. A .go file entry lints the package of the
# file and reports only the findings in the listed files, so a large package can
# join the gate one file at a time.
# Set GOLANGCI_ALL=1 to lint the full repository.
set -euo pipefail

GOLANGCI_CMD="${GOLANGCI_LINT:-golangci-lint}"
# Other projects on the same machine can hold the lock of golangci-lint.
RUN=(run --allow-parallel-runners)

if [[ "${GOLANGCI_ALL:-0}" == "1" ]]; then
  exec "$GOLANGCI_CMD" "${RUN[@]}" ./...
fi

pkgs=()
files=()
while IFS= read -r line; do
  line="${line%%#*}"
  line="$(echo "$line" | xargs)"
  [[ -n "$line" ]] || continue
  if [[ "$line" == *.go ]]; then
    [[ -f "$line" ]] || { echo "lint-go: $line is in .lint-clean but does not exist" >&2; exit 1; }
    files+=("$line")
    continue
  fi
  [[ -d "$line" ]] || continue
  if find "$line" -maxdepth 3 -name '*.go' -print -quit | grep -q .; then
    pkgs+=("./$line/...")
  fi
done < .lint-clean

status=0
if [[ "${#pkgs[@]}" -gt 0 ]]; then
  "$GOLANGCI_CMD" "${RUN[@]}" "${pkgs[@]}" || status=$?
fi

# A file whose folder is also a folder entry is already in the run above.
kept=()
for f in "${files[@]}"; do
  dir="$(dirname "$f")"
  if [[ " ${pkgs[*]} " != *" ./$dir/... "* ]]; then
    kept+=("$f")
  fi
done
files=("${kept[@]+"${kept[@]}"}")

if [[ "${#files[@]}" -gt 0 ]]; then
  report="$(mktemp)"
  trap 'rm -f "$report"' EXIT
  file_pkgs=()
  while IFS= read -r dir; do
    file_pkgs+=("./$dir")
  done < <(printf '%s\n' "${files[@]}" | xargs -n1 dirname | sort -u)
  # The run fails when any file of the package has a finding; only the listed files count here.
  "$GOLANGCI_CMD" "${RUN[@]}" --output.json.path="$report" --output.text.path=/dev/null "${file_pkgs[@]}" >/dev/null || true
  if [[ ! -s "$report" ]]; then
    echo "lint-go: golangci-lint wrote no report for ${file_pkgs[*]}" >&2
    exit 1
  fi
  wanted="$(printf '%s\n' "${files[@]}" | jq -R . | jq -s .)"
  found="$(jq -r --argjson wanted "$wanted" '
    [(.Issues // [])[] | select(.Pos.Filename as $f | $wanted | index($f))]
    | .[] | "\(.Pos.Filename):\(.Pos.Line):\(.Pos.Column): \(.Text) (\(.FromLinter))"' "$report")"
  if [[ -n "$found" ]]; then
    echo "$found"
    echo "lint-go: $(echo "$found" | wc -l) finding(s) in clean files" >&2
    status=1
  fi
fi

if [[ "${#pkgs[@]}" -eq 0 && "${#files[@]}" -eq 0 ]]; then
  echo "golangci-lint: no clean Go packages in .lint-clean yet"
fi
exit "$status"
