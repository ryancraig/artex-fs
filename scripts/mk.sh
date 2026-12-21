#!/bin/sh
# Run repository targets with zmake, or with GNU Make when zmake is missing.
# Usage: scripts/mk.sh [VAR=value ...] [target ...]
set -eu
cd "$(dirname "$0")/.."

zmake_cmd="${ZMAKE:-zmake}"
make_cmd="${MAKE_CMD:-make}"

if command -v "$zmake_cmd" >/dev/null 2>&1; then
  exec "$zmake_cmd" -f ZMakefile "$@"
fi
if command -v "$make_cmd" >/dev/null 2>&1; then
  echo "mk: $zmake_cmd not found, so $make_cmd reads the Makefile" >&2
  exec "$make_cmd" -f Makefile "$@"
fi
echo "mk: install zmake or GNU Make" >&2
exit 127
