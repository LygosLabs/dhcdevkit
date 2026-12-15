#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
WASM_TARGET_DIR="$ROOT/target"
TOOLS_TARGET_DIR="$ROOT/target-tools"
DIST_DIR="$ROOT/dist"
WASM_OUT_DIR="$DIST_DIR/wasm"

export CARGO_HOME="${CARGO_HOME:-$HOME/.cargo}"

require_cmd() {
  if ! command -v "$1" >/dev/null 2>&1; then
    echo "error: required tool '$1' not found in PATH" >&2
    exit 1
  fi
}

require_cmd cargo
require_cmd rustc
require_cmd rustup

CC_BIN="${CC_wasm32_unknown_unknown:-clang}"
AR_BIN="${AR_wasm32_unknown_unknown:-llvm-ar}"
require_cmd "$CC_BIN"
require_cmd "$AR_BIN"

if ! rustup target list --installed | grep -qx "wasm32-unknown-unknown"; then
  echo "error: rustup target 'wasm32-unknown-unknown' is not installed" >&2
  exit 1
fi

# Cargo hashes an external path dependency by absolute path, even when
# rustc remaps file names. Stage the two crates in a fixed relative layout
# off-tree. Leave both development manifests and source trees untouched.
stage="$(mktemp -d)"
dist_stage=""
dist_old=""
cleanup() {
  rm -rf -- "$stage"
  if [ -n "$dist_stage" ]; then
    rm -rf -- "$dist_stage"
  fi
  if [ -n "$dist_old" ]; then
    rm -rf -- "$dist_old"
  fi
}
trap cleanup EXIT
project="$stage/hdk-wasm"
mkdir -p "$project/hdk"
cp "$ROOT/Cargo.lock" "$project/"
cp -R "$ROOT/src" "$project/"
cp "$ROOT/../hdk/Cargo.toml" "$project/hdk/"
cp -R "$ROOT/../hdk/src" "$project/hdk/"
sed 's|path = "../hdk"|path = "hdk"|' "$ROOT/Cargo.toml" > "$project/Cargo.toml"
grep -Fq 'path = "hdk"' "$project/Cargo.toml" || {
  echo 'error: failed to stage the local HDK dependency' >&2
  exit 1
}

# Remap paths in panic messages. The encoded form accepts spaces in paths.
printf -v wasm_flags '%s\037%s\037%s\037%s\037%s' \
  '--cfg' 'getrandom_backend="unsupported"' \
  "--remap-path-prefix=$HOME=/build" \
  "--remap-path-prefix=$CARGO_HOME=/cargo" \
  "--remap-path-prefix=$stage=/project"

echo "[1/4] Building hdk-wasm for wasm32-unknown-unknown (offline, RNG backend disabled)..."
CARGO_TARGET_DIR="$WASM_TARGET_DIR" \
CARGO_ENCODED_RUSTFLAGS="$wasm_flags" \
CC_wasm32_unknown_unknown="$CC_BIN" \
AR_wasm32_unknown_unknown="$AR_BIN" \
  cargo build \
    --offline \
    --locked \
    --release \
    --target wasm32-unknown-unknown \
    --manifest-path "$project/Cargo.toml"

echo "[2/4] Building local wasm-bindgen 0.2.127 generator (offline, no global install)..."
CARGO_TARGET_DIR="$TOOLS_TARGET_DIR" \
  cargo build \
    --offline \
    --locked \
    --release \
    --manifest-path "$ROOT/tools/bindgen/Cargo.toml"

echo "[3/4] Generating WebAssembly ESM bindings into staged dist/wasm/..."
dist_stage="$(mktemp -d "$ROOT/.dist-stage.XXXXXX")"
chmod 755 "$dist_stage"
mkdir -p "$dist_stage/wasm"

"$TOOLS_TARGET_DIR/release/hdk-wasm-bindgen" \
  "$WASM_TARGET_DIR/wasm32-unknown-unknown/release/hdk_wasm.wasm" \
  "$dist_stage/wasm" \
  hdk_wasm

echo "[4/4] Staging portable Node/browser ESM adapter into dist/..."
cp "$ROOT"/js/*.js "$ROOT"/js/*.d.ts "$dist_stage/"
cp "$ROOT/../LICENSE" "$ROOT/THIRD_PARTY_NOTICES.txt" "$dist_stage/"
# Both standalone tools bundle core.js with esbuild's inline legal comments.
# Keep the notices in each file even when it travels without the repository.
{
  printf '/*!\n'
  cat "$dist_stage/LICENSE" "$dist_stage/THIRD_PARTY_NOTICES.txt"
  printf '*/\n'
  cat "$ROOT/js/core.js"
} > "$dist_stage/core.js"

if [ ! -e "$DIST_DIR" ]; then
  mv -T "$dist_stage" "$DIST_DIR"
  dist_stage=""
elif mv --exchange "$dist_stage" "$DIST_DIR" 2>/dev/null; then
  # Atomic RENAME_EXCHANGE succeeded; $dist_stage now holds the previous dist/.
  rm -rf -- "$dist_stage"
  dist_stage=""
else
  dist_old="$(mktemp -u "$ROOT/.dist-old.XXXXXX")"
  mv -T "$DIST_DIR" "$dist_old"
  mv -T "$dist_stage" "$DIST_DIR"
  dist_stage=""
  rm -rf -- "$dist_old"
  dist_old=""
fi

WASM_SIZE="$(wc -c < "$WASM_OUT_DIR/hdk_wasm_bg.wasm")"
echo "Built hdk-wasm successfully:"
echo "  WASM binary : $WASM_OUT_DIR/hdk_wasm_bg.wasm (${WASM_SIZE} bytes)"
echo "  ESM entry   : $DIST_DIR/index.js"
echo "  Browser ESM : $DIST_DIR/browser.js"
echo "  Node ESM    : $DIST_DIR/node.js"
echo "  TypeScript  : $DIST_DIR/index.d.ts"
