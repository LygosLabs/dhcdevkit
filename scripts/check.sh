#!/usr/bin/env bash
# Run the node-free checks against the binaries and clients from this checkout.
set -euo pipefail
cd -- "$(dirname -- "$0")/.."
root="$PWD"
export CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-3}"
export HDK_RUST_BIN_DIR="$root/hdk/target/release"
export HDK_RUST_CRATE_DIR="$root/hdk" HDK_WASM_DIR="$root/hdk-wasm"
export HDK_PY_WIRE="$root/hdk/tools/wire.py" HDK_REQUIRE_INTEROP=1
# Offline fixtures cover both node dialects, regardless of a shell default.
unset CARGO_TARGET_DIR HDK_TARGET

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
  cargo fmt --all --check
  cargo build --locked --release --bins --examples
  for features in --all-features --no-default-features; do
    cargo clippy --locked --all-targets "$features" -- -D warnings
    cargo test --locked "$features"
  done
  RUSTDOCFLAGS="-D warnings" cargo doc --no-deps --locked --all-features
)
for project in hdk-bdk hdk-ddk examples/ddk dhc-peer; do
  (cd "$project" && CARGO_TARGET_DIR="$PWD/target" cargo test --locked)
done
for project in hdk-js dhc-verify hdk-desk; do
  (cd "$project" && pnpm install "${install_flags[@]}")
done
python3 -B hdk-wasm/scripts/notices.py | cmp - hdk-wasm/THIRD_PARTY_NOTICES.txt
(cd hdk-wasm && npm run build)
(cd hdk-js && npm run typecheck && npm test)
(cd hdk-wasm && npm test)
for project in dhc-verify hdk-desk; do
  (cd "$project" && npm run build && npm test)
done

# The offline files can circulate individually.
for bundle in dhc-verify/dist/dhc-verify.{html,mjs} hdk-desk/dist/recovery-desk.html; do
  grep -Fq 'DHC Dev Kit contributors' "$bundle"
  grep -Fq 'DHC Dev Kit WebAssembly notices' "$bundle"
done

# Two consecutive builds must emit identical files for the same toolchain.
(
  cd dhc-verify
  before=$(cat dist/SHA256SUMS)
  npm run build
  test "$before" = "$(cat dist/SHA256SUMS)"
  (cd dist && sha256sum -c SHA256SUMS)
  python3 -B tools/package.py
  python3 -B chain/test_core_offline.py
)
