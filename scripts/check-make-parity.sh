#!/usr/bin/env bash
# Prove that the Makefile (GNU Make) and the ZMakefile (zmake) declare the
# same variables, targets and recipes.
#
# The text comparison needs no tool. The dry run needs zmake and GNU Make, and
# the script skips it when one is missing. Set PARITY_STRICT=1 to fail instead.
set -euo pipefail

dir="${1:-$(cd "$(dirname "$0")/.." && pwd)}"
MAKE_CMD="${MAKE_CMD:-make}"
ZMAKE_CMD="${ZMAKE_CMD:-zmake}"

unset MAKEFLAGS MFLAGS MAKELEVEL MAKEOVERRIDES

mk="$dir/Makefile"
zmk="$dir/ZMakefile"
[[ -r "$mk" ]]  || { echo "FAIL  missing $mk"; exit 1; }
[[ -r "$zmk" ]] || { echo "FAIL  missing $zmk"; exit 1; }

fail=0
bad() { printf 'FAIL  %s\n' "$1"; fail=1; }

rule_re='^@?[A-Za-z0-9_.-]+:([^=]|$)'
targets_of() {
  grep -E "$rule_re" "$1" | sed -E 's/^@?([A-Za-z0-9_.-]+):.*/\1/' | grep -v '^\.PHONY$' | sort -u
}

mk_targets="$(targets_of "$mk")"
zmk_targets="$(targets_of "$zmk")"
[[ -n "$mk_targets" ]] || bad "no targets found in Makefile"

only_mk="$(comm -23 <(echo "$mk_targets") <(echo "$zmk_targets"))"
only_zmk="$(comm -13 <(echo "$mk_targets") <(echo "$zmk_targets"))"
[[ -z "$only_mk" ]]  || bad "only in Makefile: $(echo "$only_mk" | tr '\n' ' ')"
[[ -z "$only_zmk" ]] || bad "only in ZMakefile: $(echo "$only_zmk" | tr '\n' ' ')"

phony="$(grep -E '^\.PHONY:' "$mk" | sed -E 's/^\.PHONY://' | tr -s ' \t' '\n' | grep -v '^$' | sort -u || true)"
not_phony="$(comm -23 <(echo "$mk_targets") <(echo "$phony"))"
[[ -z "$not_phony" ]] || bad "Makefile targets missing from .PHONY: $(echo "$not_phony" | tr '\n' ' ')"

plain="$(grep -E "$rule_re" "$zmk" | grep -vE '^(@|\.PHONY:)' || true)"
[[ -z "$plain" ]] || bad "ZMakefile rules without @: $(echo "$plain" | cut -d: -f1 | tr '\n' ' ')"

if ! diff <(grep -E '^## ' "$mk") <(grep -E '^## ' "$zmk") >/dev/null; then
  bad "the '## ' help lines differ:"
  diff <(grep -E '^## ' "$mk") <(grep -E '^## ' "$zmk") | sed 's/^/      /' || true
fi

# Change ZMakefile syntax to Makefile syntax, and remove normal comments.
canonical() {
  sed -E -e '/^\.PHONY:/d' -e '/^#($|[^#])/d' \
    -e 's/^(@|task[[:space:]]+)([A-Za-z0-9_.-]+[[:space:]]*:)/\2/' \
    -e 's/^[[:space:]]+/\t/' "$1" | cat -s | sed -e '/./,$!d'
}
if ! text_diff="$(diff <(canonical "$mk") <(canonical "$zmk"))"; then
  bad "the text differs (< Makefile, > ZMakefile):"
  printf '%s\n' "$text_diff" | sed 's/^/      /'
fi

dry_run=1
for tool in "$MAKE_CMD" "$ZMAKE_CMD"; do
  command -v "$tool" >/dev/null 2>&1 && continue
  dry_run=0
  if [[ "${PARITY_STRICT:-0}" == "1" ]]; then
    bad "$tool is missing, and PARITY_STRICT=1 needs the dry run"
  else
    echo "NOTE  $tool is missing, so only the text comparison runs"
  fi
done

normalize() { sed -E 's/^z?make: /MAKE: /'; }
checked=0
while IFS= read -r t; do
  [[ -n "$t" ]] || continue
  checked=$((checked + 1))
  [[ "$dry_run" -eq 1 ]] || continue
  m_rc=0; m_out="$(cd "$dir" && "$MAKE_CMD" -n -f Makefile "$t" 2>&1)" || m_rc=$?
  z_rc=0; z_out="$(cd "$dir" && "$ZMAKE_CMD" -n -f ZMakefile "$t" 2>&1)" || z_rc=$?
  m_out="$(normalize <<<"$m_out")"; z_out="$(normalize <<<"$z_out")"
  if [[ "$m_rc" -ne 0 || "$z_rc" -ne 0 ]]; then
    bad "dry run of '$t' failed (make rc=$m_rc, zmake rc=$z_rc)"
    printf '%s\n%s\n' "$m_out" "$z_out" | sed 's/^/      /'
  elif [[ "$m_out" != "$z_out" ]]; then
    bad "dry run differs for '$t':"
    diff <(echo "$m_out") <(echo "$z_out") | sed 's/^/      /' || true
  fi
done < <(comm -12 <(echo "$mk_targets") <(echo "$zmk_targets"))

if [[ "$fail" -eq 0 ]]; then
  printf 'PASS  Makefile and ZMakefile agree (%d targets)\n' "$checked"
fi
exit "$fail"
