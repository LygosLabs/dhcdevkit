#!/usr/bin/env bash
set -euo pipefail
unset PYTHONOPTIMIZE
cd -- "$(dirname -- "$0")"
if [[ "${HDK_TARGET-hashstone}" != hashstone ]]; then
    echo "Paired paths require the Hashstone node and test framework" >&2
    exit 1
fi
src=$(realpath "${NODESRC:?Set NODESRC to a built Hashstone node source tree}")
test -x "$src/build/bin/bitcoind"
test -f "$src/build/test/config.ini"
test -f "$src/test/functional/feature_p2mr.py"
export CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-2}" CARGO_TARGET_DIR="$PWD/target"
cargo build --locked --offline
export HDK_TARGET=hashstone
if [[ -z "${HDK_BIN_DIR:-}" ]]; then
    CARGO_TARGET_DIR="$PWD/../../hdk/target" cargo build --locked --offline --release \
        --manifest-path ../../hdk/Cargo.toml --bin hdk
    export HDK_BIN_DIR="$PWD/../../hdk/target/release"
fi
test -x "$HDK_BIN_DIR/hdk"
PYTHONPATH="$src/test/functional:$PWD/../../hdk/tools" python3 -B paired.py \
    --configfile="$src/build/test/config.ini" --portseed="${PORTSEED:-3949}" --randomseed=3949
