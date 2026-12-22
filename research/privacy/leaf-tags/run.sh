#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$PWD/target}"
mkdir -p "$CARGO_TARGET_DIR"
stage=$(mktemp -d "$CARGO_TARGET_DIR/leaf-tags.XXXXXXXX")
trap 'rm -rf "$stage"' EXIT
cp -R ../../../hdk/{Cargo.toml,Cargo.lock,src} "$stage/"
cp lab.rs "$stage/src/"
printf '\n/// Isolated leaf-tag experiment.\npub mod lab;\n' >> "$stage/src/lib.rs"
mkdir "$stage/examples"
printf 'fn main() -> anyhow::Result<()> { hdk::lab::run() }\n' > "$stage/examples/leaf_tags.rs"
patch --fuzz=0 --directory="$stage" -p1 < tags.patch
cargo build --manifest-path "$stage/Cargo.toml" --release --offline --locked \
    --no-default-features --example leaf_tags
export LEAF_TAGS="$CARGO_TARGET_DIR/release/examples/leaf_tags"
if [[ ${1:-} == --regtest ]]; then
    src=$(realpath "${NODESRC:?Set NODESRC to a built experimental tree}")
    PYTHONPATH="$src/test/functional:$PWD/../../../hdk/tools" python3 -B regtest.py \
        --configfile="$src/build/test/config.ini" --portseed=3728
else
    for profile in typed hash-cover; do
        "$LEAF_TAGS" "$profile"
    done
fi
