#!/usr/bin/env bash
set -euo pipefail
: "${NODESRC:?Set NODESRC to a built SHRINCSnet 52785a9 source tree}"
src="$(realpath "$NODESRC")"
cd "$(dirname "$0")/.."
PYTHONPATH="$src/test/functional" python3 -B tools/regtest.py --configfile="$src/build/test/config.ini" "$@"
