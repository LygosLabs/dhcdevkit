#!/usr/bin/env bash
# Run an isolated, disposable experimental regtest suite. Uses no existing node or wallet.
set -euo pipefail
umask 077
unset PYTHONOPTIMIZE
dir="$(cd -- "$(dirname -- "$0")" && pwd)"
src="$(realpath "${NODESRC:-$dir/../../hdk/.lab/${HDK_TARGET-hashstone}}")"
test -x "$src/build/bin/bitcoind"
test -f "$src/build/test/config.ini"
work="$(mktemp -d "${TMPDIR:-/tmp}/dhc-chain-regtest.XXXXXXXX")"
trap 'rm -rf -- "$work"' EXIT
seed="${PORTSEED:-3721}"
PYTHONPATH="$src/test/functional" python3 -B "$dir/test_regtest.py" \
  --configfile="$src/build/test/config.ini" \
  --portseed="$seed" \
  --randomseed="$seed" \
  --tmpdir="$work/chain" \
  --cachedir="$work/cache" \
  "$@"
