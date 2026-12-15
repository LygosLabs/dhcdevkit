#!/usr/bin/env bash
set -euo pipefail
: "${NODESRC:?Set NODESRC to a separate built SHRINCSnet 52785a9 checkout}"
src="$(realpath "$NODESRC")"
cd "$(dirname "$0")"
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$PWD/target}"
export PYTHONPATH="$PWD/../hdk/tools:$src/test/functional"
cargo build --release --locked --offline
python3 -B joint.py --configfile="$src/build/test/config.ini" "$@"
