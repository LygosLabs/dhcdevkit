#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
: "${NODESRC:?Set NODESRC to a built experimental node tree}"
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$PWD/../../hdk/target/disjoint}"
export CARGO_TARGET_DIR="$(realpath -m "$CARGO_TARGET_DIR")"
cargo build --manifest-path ../../hdk/Cargo.toml --locked --offline -j3 --release --bin hdk --example disjoint
export PYTHONPATH="$NODESRC/test/functional:$PWD/../../hdk/tools"
exec python3 -B regtest.py --configfile="$NODESRC/build/test/config.ini" --portseed=3732 --randomseed=3732 "$@"
