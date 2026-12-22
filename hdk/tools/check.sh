#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$PWD/target}"
# This offline suite also verifies historical Typed files.
unset HDK_TARGET
cargo fmt --all --check
for features in --all-features --no-default-features; do
  cargo clippy --locked --all-targets "$features" -- -D warnings
  cargo test --locked "$features"
done
RUSTDOCFLAGS="-D warnings" cargo doc --no-deps --locked --all-features
for example in basic splice sponsor quorum recovery bands; do
  cargo run --locked --no-default-features --example "$example"
done
CARGO_TARGET_DIR="$CARGO_TARGET_DIR/distribution" cargo package --locked --allow-dirty
