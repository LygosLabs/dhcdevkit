#!/usr/bin/env bash
# One disposable, offline experimental regtest. Use no existing node or wallet.
set -euo pipefail
cd -- "$(dirname -- "$0")"
umask 077
unset PYTHONOPTIMIZE
export CARGO_BUILD_JOBS=2 CARGO_NET_OFFLINE=true CARGO_TARGET_DIR="$PWD/target"
src=$(realpath "${NODESRC:-../../hdk/.lab/${HDK_TARGET-hashstone}}")
test -x "$src/build/bin/bitcoind"
test -f "$src/build/test/config.ini"
mkdir -p target
work=$(mktemp -d "$PWD/target/regtest.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT
export TMPDIR="$work"
cargo build --release --locked --offline
cargo build --manifest-path ../../hdk/Cargo.toml --example watch --no-default-features --release --locked --offline
PYTHONPATH="$src/test/functional:$PWD/../../hdk/tools" python3 -B replay.py \
  --configfile="$src/build/test/config.ini" --portseed=3876 --randomseed=3876 \
  --tmpdir="$work/chain" --cachedir="$work/cache"
