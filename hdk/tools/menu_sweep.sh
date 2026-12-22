#!/usr/bin/env bash
set -euo pipefail
: "${NODESRC:?Set NODESRC to a built experimental checkout}"
: "${HDK_BIN_DIR:?Set HDK_BIN_DIR to a directory with the release CLI}"
src="$(realpath "$NODESRC")"
PYTHONPATH="$src/test/functional" python3 -B "$(dirname "$0")/menu_sweep.py" --configfile="$src/build/test/config.ini" "$@"
