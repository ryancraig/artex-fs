#!/usr/bin/env bash
# Run lexiscope (ASD-STE100) on .okfw and each clean path in .lint-clean.
# Set DOC_LINT_ALL=1 to scan active documentation and all Go packages. Records
# stay out: the changelog, the audit reports, the record of the upstream
# imports and the code of conduct.
set -euo pipefail

LEXISCOPE_CMD="${LEXISCOPE:-lexiscope}"
FLAGS=(
  --ruleset ste-100
  --ruleset vocabulary.cue
  --fail-on note
  --exclude 'index.md'
  --exclude 'log.md'
  --exclude 'daily'
  --exclude '.ephemeral'
)

paths=(".okfw")
if [[ "${DOC_LINT_ALL:-0}" == "1" ]]; then
  paths+=(NOTICE.md README.md SECURITY.md CONTRIBUTING.md HTTP_USER_AGENT.md .github/PULL_REQUEST_TEMPLATE.md docs skills)
  go_dirs=()
  while IFS= read -r dir; do go_dirs+=("$dir"); done < <(git ls-files '*.go' | awk -F/ 'NF > 1 { print $1 }' | sort -u)
  paths+=("${go_dirs[@]}")
fi
while IFS= read -r line; do
  line="${line%%#*}"
  line="$(echo "$line" | xargs)"
  [[ -n "$line" ]] || continue
  [[ -e "$line" ]] || continue
  paths+=("$line")
done < .lint-clean

# lexiscope reads Markdown, so it checks a copy of llms.txt.
copy_dir="$(mktemp -d)"
trap 'rm -rf "$copy_dir"' EXIT
cp llms.txt "$copy_dir/llms.txt.md"
paths+=("$copy_dir/llms.txt.md")

"$LEXISCOPE_CMD" scan "${FLAGS[@]}" "${paths[@]}"
