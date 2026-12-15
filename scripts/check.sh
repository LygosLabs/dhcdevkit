#!/usr/bin/env bash
# Run the node-free checks against the binaries and clients from this checkout.
set -euo pipefail
cd -- "$(dirname -- "$0")/.."
root="$PWD"
export CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-3}"
export HDK_RUST_BIN_DIR="$root/hdk/target/release"
export HDK_RUST_CRATE_DIR="$root/hdk" HDK_WASM_DIR="$root/hdk-wasm"
export HDK_PY_WIRE="$root/hdk/tools/wire.py" HDK_REQUIRE_INTEROP=1
unset CARGO_TARGET_DIR

install_flags=(--frozen-lockfile --ignore-scripts)
if [[ "${CARGO_NET_OFFLINE:-false}" == true ]]; then
  install_flags+=(--offline)
else
  # The Wasm build and the Rust parity fixtures compile offline.
  cargo fetch --locked --manifest-path hdk-wasm/Cargo.toml
  cargo fetch --locked --manifest-path hdk-wasm/tools/bindgen/Cargo.toml
fi

(
  cd hdk
  export CARGO_TARGET_DIR="$PWD/target"
  cargo build --locked --release --bins
  cargo test --locked --all-features
)
for project in hdk-bdk examples/ddk; do
  (cd "$project" && CARGO_TARGET_DIR="$PWD/target" cargo test --locked)
done
for project in hdk-js hdk-verify hdk-desk; do
  (cd "$project" && pnpm install "${install_flags[@]}")
done
(cd hdk-wasm && npm run build)
(cd hdk-js && npm run typecheck && npm test)
(cd hdk-wasm && npm test)
for project in hdk-verify hdk-desk; do
  (cd "$project" && npm run build && npm test)
done
