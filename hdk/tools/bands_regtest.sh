#!/usr/bin/env bash
set -euo pipefail

if [[ "$(uname -s)" != "Linux" ]]; then
  echo "tools/bands_regtest.sh is Linux-only" >&2
  exit 1
fi

cd "$(dirname "$0")/.."
NODESRC="${NODESRC:-$PWD/.lab/${HDK_TARGET-hashstone}}"
src="$(realpath "$NODESRC")"
test -x "$src/build/bin/bitcoind" || {
  echo "Missing built bitcoind under NODESRC ($NODESRC)" >&2
  exit 1
}
test -f "$src/build/test/config.ini" || {
  echo "Missing experimental test config under NODESRC ($NODESRC)" >&2
  exit 1
}

export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$PWD/target}"
PYTHONPATH="$src/test/functional" python3 -B tools/bands_regtest.py \
  --configfile="$src/build/test/config.ini" \
  --portseed=3654 \
  "$@"
