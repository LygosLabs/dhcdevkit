#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
src="$(realpath "${NODESRC:?Set NODESRC to a built node tree from hdk/REGTEST.md}")"
unset PYTHONOPTIMIZE
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$PWD/target}"
export CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-3}"
export HDK_TARGET="${HDK_TARGET-hashstone}"
case "$HDK_TARGET" in
    hashstone)  wallet=hdk-shrincs-wallet; features=() ;;
    shrincsnet) wallet=shrincsnet-bdk; features=(--features shrincsnet) ;;
    *) echo "Expected HDK_TARGET=hashstone or shrincsnet" >&2; exit 1 ;;
esac
cargo build --release --locked --offline --bin "$wallet" "${features[@]}"
export HDK_WALLET_BIN="$CARGO_TARGET_DIR/release/$wallet"
PYTHONPATH="$PWD/../../hdk/tools:$src/test/functional" python3 -B regtest.py \
    --configfile="$src/build/test/config.ini" --portseed=3801 "$@"
