#!/usr/bin/env bash
# Run lexiscope (ASD-STE100) on .okfw and each clean path in .lint-clean.
# Set DOC_LINT_ALL=1 to scan active documentation and all Go packages.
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

if [[ "${DOC_LINT_ALL:-0}" == "1" ]]; then
  exec "$LEXISCOPE_CMD" scan "${FLAGS[@]}" .okfw NOTICE.md README.md SECURITY.md CONTRIBUTING.md docs agent alerts cmd config db evidence guard intercept internal llmhttp llmpool llmrec mcphttp oast replay report schema server sidequestion traffic
fi

paths=(".okfw")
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
