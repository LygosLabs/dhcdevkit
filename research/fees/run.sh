#!/usr/bin/env bash
# Standalone reproducible experiment for CPFP fee sponsorship and recovery on
# chains of pre-signed DHC split transactions.
#
# Usage:
#   ./run.sh                         # offline Rust build, clippy, and self-check
#   ./run.sh --regtest               # also run isolated regtest
#   NODESRC=/path/to/hashstone ./run.sh --regtest
set -euo pipefail
cd -- "$(dirname -- "$0")"
umask 077
unset PYTHONOPTIMIZE

export CARGO_BUILD_JOBS=2
export CARGO_NET_OFFLINE=true
export CARGO_TARGET_DIR="$PWD/target"

cargo build --release --locked --offline -j 2
cargo clippy --locked --offline -j 2 -- -D warnings

BIN="$CARGO_TARGET_DIR/release/dhc-chain-fees"
"$BIN" --offline

if [[ "${1:-}" == "--regtest" ]]; then
    shift
    src="$(realpath "${NODESRC:-../../hdk/.lab/${HDK_TARGET:-hashstone}}")"
    test -x "$src/build/bin/bitcoind" || {
        echo "Missing built bitcoind under NODESRC (pass NODESRC=/path/to/hashstone)" >&2
        exit 1
    }
    test -f "$src/build/test/config.ini" || {
        echo "Missing test/config.ini under NODESRC" >&2
        exit 1
    }
    mkdir -p "$CARGO_TARGET_DIR"
    work="$(mktemp -d "$CARGO_TARGET_DIR/regtest.XXXXXXXX")"
    trap 'rm -rf -- "$work"' EXIT
    export TMPDIR="$work"
    export CHAIN_FEES_BIN="$BIN"
    PYTHONPATH="$src/test/functional:$PWD/../../hdk/tools" python3 -B regtest.py \
        --configfile="$src/build/test/config.ini" \
        --portseed=3733 \
        --randomseed=3733 \
        --tmpdir="$work/chain" \
        --cachedir="$work/cache" \
        --summary-out="$PWD/target/latest-summary.json" \
        "$@"
    PYTHONPATH="$PWD/../../hdk/tools" python3 -B - <<'PYTHON' > target/expected-summary.json
import json
from node_rules import PROFILES
with open("evidence/summary.json") as f:
    report = json.load(f)
report["profiles"] = {p: report["profiles"][p] for p in PROFILES}
print(json.dumps(report, indent=2, sort_keys=True))
PYTHON
    diff -u target/expected-summary.json target/latest-summary.json
fi
