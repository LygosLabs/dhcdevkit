#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
src="$(realpath "${NODESRC:?Set NODESRC to a built SHRINCSnet 52785a9 tree}")"
cargo build --release --locked
PYTHONPATH="$src/test/functional" python3 -B regtest.py \
    --configfile="$src/build/test/config.ini" --portseed=3719 "$@"
