#!/usr/bin/env bash
# Run after scripts/check.sh. Only the fixture sees PostgreSQL and the admin token.
set -euo pipefail
cd -- "$(dirname -- "$0")/.."
unset CARGO_TARGET_DIR PYTHONOPTIMIZE
export CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-3}"
for project in dhc-oracle examples/dual-oracle; do
    (
        cd "$project"
        export CARGO_TARGET_DIR="$PWD/target"
        cargo fmt --check
        cargo clippy --locked --all-targets -- -D warnings
    )
done
CARGO_TARGET_DIR="$PWD/examples/dual-oracle/target" cargo test --locked --manifest-path examples/dual-oracle/Cargo.toml
python3 -B examples/price-feed/test_feed.py
./dhc-oracle/scripts/with-service.sh bash -euc '
    CARGO_TARGET_DIR="$PWD/dhc-oracle/target" cargo test --locked --manifest-path dhc-oracle/Cargo.toml
    python3 -B examples/price-feed/rehearsal.py
'
