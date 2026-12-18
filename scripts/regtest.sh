#!/usr/bin/env bash
# Each runner owns its temporary chain, wallet and regtest node processes.
set -euo pipefail
cd -- "$(dirname -- "$0")/.."
root="$PWD"
unset PYTHONOPTIMIZE CARGO_TARGET_DIR
export CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-3}"
export HDK_TARGET="${HDK_TARGET-hashstone}"
: "${NODESRC:?Set NODESRC to a built node tree as described in hdk/REGTEST.md}"
python3 -B hdk/tools/node_rules.py >/dev/null
extra=()
if [[ "${HDK_TEST_P521:-0}" == 1 ]]; then
  [[ "$HDK_TARGET" == hashstone ]] || { echo 'P-521 requires Hashstone' >&2; exit 1; }
  extra+=(--p521-payout)
fi
echo "Running isolated regtest for $HDK_TARGET"
NODESRC="$(realpath "$NODESRC")"
export NODESRC
test -x "$NODESRC/build/bin/bitcoind"
test -f "$NODESRC/build/test/config.ini"
test -s dhc-verify/dist/dhc-verify.mjs || { echo 'Run scripts/check.sh first' >&2; exit 1; }
export HDK_BIN_DIR="$root/hdk/target/release"
CARGO_TARGET_DIR="$root/hdk/target" cargo build --locked --manifest-path hdk/Cargo.toml --release --bins --examples
# These runners deliberately build offline, including on a fresh runner.
for project in hdk-bdk tests/node tests/ladder research/fees examples/ddk examples/node-sync examples/shrincs-wallet; do
    if [[ "${CARGO_NET_OFFLINE:-false}" != true ]]; then
        cargo fetch --locked --manifest-path "$project/Cargo.toml"
    fi
done
export CARGO_NET_OFFLINE=true
bash hdk/tools/regtest.sh "${extra[@]}" --portseed=3717 --randomseed=3717 \
  --portable="$root/hdk-wasm/scripts/settle.mjs" \
  --review-splice="$root/hdk-wasm/scripts/preapproval.mjs"
bash hdk-bdk/tools/regtest.sh
CARGO_TARGET_DIR="$root/examples/shrincs-wallet/target" bash examples/shrincs-wallet/regtest.sh
bash examples/node-sync/run.sh
bash examples/ddk/upgrade.sh
bash dhc-verify/chain/run_regtest.sh
bash research/privacy/leaf-tags/run.sh --regtest
CARGO_TARGET_DIR="$root/hdk/target" bash tests/disjoint/run.sh
DHC_VERIFY="$root/dhc-verify/dist/dhc-verify.mjs" bash tests/ladder/run.sh
bash research/fees/run.sh --regtest
