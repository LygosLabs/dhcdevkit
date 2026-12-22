#!/usr/bin/env bash
# Build one explicitly pinned regtest node in a new directory.
set -euo pipefail
: "${NODESRC:?Set NODESRC to a new node source directory}"
case "${HDK_TARGET-hashstone}" in
  hashstone)
    url=https://github.com/bitcoin-hashcover/bitcoin.git
    rev=fc7e394785c2c70f05c30cbb8a4d0d2d11cdb748
    ;;
  shrincsnet)
    url=https://github.com/shrincsnet/bitcoin-dev.git
    rev=52785a92f5cbfa7af4be66354b151d7717b0b38f
    ;;
  *) echo "HDK_TARGET must be hashstone or shrincsnet" >&2; exit 1 ;;
esac
mkdir -p "$(dirname "$NODESRC")"
mkdir "$NODESRC"
git init "$NODESRC"
git -C "$NODESRC" fetch --depth=1 "$url" "$rev"
git -C "$NODESRC" checkout --detach "$rev"
cmake -S "$NODESRC" -B "$NODESRC/build" -DBUILD_TESTS=OFF -DENABLE_IPC=OFF \
  -DENABLE_WALLET=OFF -DBUILD_CLI=OFF -DBUILD_BITCOIN_BIN=OFF -DWITH_ZMQ=OFF
cmake --build "$NODESRC/build" --target bitcoind -j"${CARGO_BUILD_JOBS:-3}"
