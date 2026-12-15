#!/usr/bin/env bash
# Compare isolated experiments with v1. No part of the SDK loads these models.
set -euo pipefail
cd -- "$(dirname -- "$0")/../research/privacy"
unset CARGO_TARGET_DIR PYTHONOPTIMIZE
export CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-3}"
(cd hash-only && python3 -B -m unittest discover -v)
python3 -I alternatives/calc_sizes.py >/dev/null
(cd metadata && CARGO_TARGET_DIR="$PWD/target" cargo test --release --locked)
bash leaf-tags/run.sh
