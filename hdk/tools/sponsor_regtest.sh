#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
NODESRC="${NODESRC:-$PWD/.lab/${HDK_TARGET-hashstone}}"
src="$(realpath "$NODESRC")"
test -x "$src/build/bin/bitcoind" || {
  echo "Missing built bitcoind under NODESRC ($NODESRC)" >&2
  exit 1
}
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$PWD/target}"
PYTHONPATH="$src/test/functional" python3 -B tools/sponsor_regtest.py \
  --configfile="$src/build/test/config.ini" \
  --portseed=3901 \
  "$@"
