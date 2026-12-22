#!/usr/bin/env bash
set -euo pipefail
export HDK_TARGET="${HDK_TARGET-hashstone}"
: "${NODESRC:?Set NODESRC to the built source tree for HDK_TARGET}"
src="$(realpath "$NODESRC")"
cd "$(dirname "$0")/.."
PYTHONPATH="$src/test/functional" python3 -B tools/regtest.py --configfile="$src/build/test/config.ini" "$@"
