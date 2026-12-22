#!/usr/bin/env bash
set -euo pipefail
unset PYTHONOPTIMIZE
cd -- "$(dirname -- "$0")"
export CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-2}" CARGO_TARGET_DIR="$PWD/target"
src=$(realpath "${NODESRC:?Set NODESRC to a built experimental tree}")
export VERIFIER="$(realpath "${VERIFIER:-../../dhc-verify/dist/dhc-verify.mjs}")"
test -s "$VERIFIER"
cargo build --offline --locked --example upgrade
PYTHONPATH="$src/test/functional:$PWD/../../hdk/tools" python3 -B upgrade.py --configfile="$src/build/test/config.ini" \
    --portseed="${PORTSEED:-3912}" --randomseed=3912
