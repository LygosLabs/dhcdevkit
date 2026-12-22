# Fixed-step liquidation ladder regtest

This disconnected regtest exercises both delivery modes (`Fixed` and `Registered`) in [`hdk::ladder`](../../hdk/LADDER.md). [Hashstone](../../hdk/REGTEST.md) runs HashCover. Historical SHRINCSnet also runs Typed.

[Rust driver](src/main.rs) · [Node test](ladder_regtest.py) · [Runner script](run.sh)

## Run

From this directory:

```sh
NODESRC=/path/to/built/hashstone bash run.sh
HDK_TARGET=shrincsnet NODESRC=/path/to/built/shrincsnet bash run.sh
```

`run.sh` defaults `NODESRC` to `../../hdk/.lab/$HDK_TARGET`, builds the release binary offline against the locked workspace cache, starts a single disposable regtest node with port seed `3734` (`-networkactive=0`, `-acceptnonstdtxn=0`, P2MR and HashCover active at height 1), writes the run report to `target/latest.json`, and removes the temporary node directory on exit.

Set `DHC_VERIFY` to the absolute path of the built `dhc-verify.mjs` to cross-check the mined funding output, each witness ID, all three winners and a changed witness with the standalone verifier. The repository [regtest runner](../../scripts/regtest.sh) enables this check.

## Coverage

Each supported `(profile, delivery)` combinations exercises one 1 BTC (`100,000,000` sat) collateral output split into ten equal `0.1 BTC` (`10,000,000` sat) steps with an eight-buyer roster (`buyer-01`..`buyer-08`):

1. **Setup, signing, and archive recovery**: generates fresh synthetic keys and oracle menus, funds `100,000,000` sats on regtest, binds and verifies all pre-signed approvals, tests `VerifiedLadder::archive` / `VerifiedLadder::restore` (rejecting wrong pins and noncanonical bytes), and checks all ten stage templates (including single-output terminal step 9).
2. **Unconfirmed mempool chain**: broadcasts five linked transactions before mining — `split 0 -> split 1 -> split 2 -> repay 3` plus immediate `collect 2` off `split 2:0` — leaving `split 0:0` (`buyer-01`) and `split 1:0` (`buyer-02`) uncollected while the untouched `70,000,000` sat remainder is repaid (`69,990,000` sats to `repay_script`). Verifies mempool ancestor/descendant counts (`4` ancestors for `repay 3` and `collect 2`, `5` descendants for `split 0`) and confirms all five transactions in a single block.
3. **Delayed out-of-order claims & repeat winners**: advances extra blocks while `split 0:0` and `split 1:0` stay unspent after repayment, then confirms `buyer-02`'s delayed claim on step 1 (at 4 confirmations) and `buyer-01`'s delayed claim on step 0 (at 6 confirmations). `buyer-01` wins both step 0 and step 2 (using a distinct payout script on step 2 in `Registered` mode).
4. **Negative & identification checks**: checks SDK-level rejections and 28 node `testmempoolaccept` rejections per scenario (wrong decision openings, cross-step opening replays, wrong buyer openings, other buyer branch with real winner opening, wrong recipients, tampered output values, corrupted SHRINCS signatures, wrong buyer signature, corrupted P2MR control blocks, and mempool/confirmed double-spend conflicts). Verifies `VerifiedLadder::identify` classifies every confirmed transaction and rejects every tampered transaction.

## Measured sizes and fees

| Profile | Delivery | Sigs / party | Split | Repay | Collect |
| --- | --- | ---: | ---: | ---: | ---: |
| Typed | Fixed | 100 | 2,052 WU / 513 vB (10,000 sat) | 1,880 WU / 470 vB (10,000 sat) | 1,944 WU / 486 vB (10,000 sat) |
| HashCover | Fixed | 100 | 2,050 WU / 513 vB (10,000 sat) | 1,878 WU / 470 vB (10,000 sat) | 1,942 WU / 486 vB (10,000 sat) |
| Typed | Registered | 20 | 1,988 WU / 497 vB (10,000 sat) | 1,816 WU / 454 vB (10,000 sat) | 6,378 WU / 1,595 vB (20,000 sat) |
| HashCover | Registered | 20 | 1,986 WU / 497 vB (10,000 sat) | 1,814 WU / 454 vB (10,000 sat) | 6,377 WU / 1,595 vB (20,000 sat) |

`Registered` buyer claims use stateless SHRINCS signatures so a registered buyer can safely claim repeat wins across steps.
