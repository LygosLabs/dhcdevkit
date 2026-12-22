#!/usr/bin/env bash
# Run the live BDK + hdk-bdk RPC sync example against one disposable local experimental regtest node.
set -euo pipefail
cd -- "$(dirname -- "$0")"
umask 077

export CARGO_BUILD_JOBS=2
export CARGO_NET_OFFLINE=true
export CARGO_TARGET_DIR="$PWD/target"

nodesrc=$(realpath "${NODESRC:-../../hdk/.lab/${HDK_TARGET-hashstone}}")
bitcoind_bin="$nodesrc/build/bin/bitcoind"
if [[ ! -x "$bitcoind_bin" ]]; then
  echo "error: experimental bitcoind binary not found; set NODESRC to a built checkout" >&2
  exit 1
fi

port_seed="${HDK_PORT_SEED:-3722}"
rpc_port=$((16000 + (12 * port_seed) % 4987))

mkdir -p "$CARGO_TARGET_DIR"
work=$(mktemp -d "$CARGO_TARGET_DIR/regtest.XXXXXXXX")
bitcoind_pid=""

cleanup() {
  local status=$?
  if [[ -n "$bitcoind_pid" ]] && kill -0 "$bitcoind_pid" 2>/dev/null; then
    kill -TERM "$bitcoind_pid" 2>/dev/null || true
    for _ in $(seq 1 50); do
      if ! kill -0 "$bitcoind_pid" 2>/dev/null; then
        break
      fi
      sleep 0.1
    done
    if kill -0 "$bitcoind_pid" 2>/dev/null; then
      kill -KILL "$bitcoind_pid" 2>/dev/null || true
    fi
    wait "$bitcoind_pid" 2>/dev/null || true
  fi
  rm -rf -- "$work"
  exit "$status"
}
trap cleanup EXIT INT TERM

mkdir -p "$work/datadir" "$work/state"
python3 -B ../../hdk/tools/node_rules.py >"$work/activation"
mapfile -t activation <"$work/activation"

cargo build --offline --locked

"$bitcoind_bin" \
  -regtest \
  -datadir="$work/datadir" \
  -server=1 \
  -listen=0 \
  -networkactive=0 \
  -connect=0 \
  -dnsseed=0 \
  -discover=0 \
  -acceptnonstdtxn=0 \
  "${activation[@]}" \
  -rpcbind=127.0.0.1 \
  -rpcallowip=127.0.0.1 \
  -rpcport="$rpc_port" \
  -daemon=0 \
  -printtoconsole=0 &
bitcoind_pid=$!

cookie_file="$work/datadir/regtest/.cookie"
ready=0
for _ in $(seq 1 100); do
  if ! kill -0 "$bitcoind_pid" 2>/dev/null; then
    echo "error: bitcoind exited before becoming ready" >&2
    exit 1
  fi
  if [[ -s "$cookie_file" ]] && grep -q 'Done loading' "$work/datadir/regtest/debug.log" 2>/dev/null; then
    ready=1
    break
  fi
  sleep 0.1
done

if [[ "$ready" -ne 1 ]]; then
  echo "error: timed out waiting for local regtest bitcoind RPC" >&2
  exit 1
fi

HDK_RPC_URL="http://127.0.0.1:$rpc_port" \
HDK_RPC_COOKIE="$cookie_file" \
HDK_STATE_DIR="$work/state" \
  "$CARGO_TARGET_DIR/debug/hdk-node-sync"
