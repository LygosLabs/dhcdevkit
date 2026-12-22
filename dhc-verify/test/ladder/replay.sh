#!/usr/bin/env bash
# Replay the signed agreement and the witnessed spends without a node.
set -euo pipefail
cd -- "$(dirname -- "$0")"
exec node ../../dist/dhc-verify.mjs --ladder ladder.json --policy policy.json \
  --observed funding.hex --vout 0 --spend split-0.hex --spend payout-0.hex \
  --spend split-1.hex --spend payout-1.hex --spend split-2.hex \
  --spend repay.hex --spend payout-2.hex "$@"
