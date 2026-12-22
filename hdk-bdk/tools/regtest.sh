#!/usr/bin/env bash
# Use only the independent, disposable experimental runner in this repository.
set -euo pipefail
cd "$(dirname "$0")/.."
umask 077
export CARGO_BUILD_JOBS=2 CARGO_TARGET_DIR="$PWD/target" CARGO_NET_OFFLINE=true
mkdir -p "$CARGO_TARGET_DIR"
work=$(mktemp -d "$CARGO_TARGET_DIR/blocks.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT
export HDK_NODE_EXPORT="$work"
bash ../tests/node/run.sh
cargo test --offline --locked --test wallet -- --exact regtest::mined_splice_and_reorg --ignored --nocapture
