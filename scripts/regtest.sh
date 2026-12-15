#!/usr/bin/env bash
# Each runner owns its temporary chain, wallet and regtest node processes.
set -euo pipefail
cd -- "$(dirname -- "$0")/.."
root="$PWD"
unset PYTHONOPTIMIZE CARGO_TARGET_DIR
export CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-3}"
: "${NODESRC:?Set NODESRC to a built SHRINCSnet tree as described in hdk/REGTEST.md}"
NODESRC="$(realpath "$NODESRC")"
export NODESRC
test -x "$NODESRC/build/bin/bitcoind"
test -f "$NODESRC/build/test/config.ini"
test -s dhc-verify/dist/dhc-verify.mjs || { echo 'Run scripts/check.sh first' >&2; exit 1; }
export HDK_BIN_DIR="$root/hdk/target/release"
CARGO_TARGET_DIR="$root/hdk/target" cargo build --locked --manifest-path hdk/Cargo.toml --release --bins --examples
# These runners deliberately build offline, including on a fresh runner.
for project in hdk-bdk tests/node examples/ddk examples/node-sync examples/shrincs-wallet; do
    if [[ "${CARGO_NET_OFFLINE:-false}" != true ]]; then
        cargo fetch --locked --manifest-path "$project/Cargo.toml"
    fi
done
export CARGO_NET_OFFLINE=true
bash hdk/tools/regtest.sh --portseed=3717 --randomseed=3717 \
  --portable="$root/hdk-wasm/scripts/settle.mjs" \
  --review-splice="$root/hdk-wasm/scripts/preapproval.mjs"
bash hdk-bdk/tools/regtest.sh
CARGO_TARGET_DIR="$root/examples/shrincs-wallet/target" bash examples/shrincs-wallet/regtest.sh
bash examples/node-sync/run.sh
bash examples/ddk/upgrade.sh
bash dhc-verify/chain/run_regtest.sh
bash research/privacy/leaf-tags/run.sh --regtest
