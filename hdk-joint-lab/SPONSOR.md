# Fee-sponsored one-input anchored rollovers

This second mode of `hdk-joint-lab` tests whether a **one-input authorized loan rollover** with no ordinary change or beneficiary output can pay a minimal baseline fee (`1 sat`), be rejected on its own under a `5,123 sat/kvB` relay floor, and be confirmed via CPFP using an independent confirmed P2MR sponsor coin — comparing `short-short` vs `stateless-stateless` parents and `first-use` vs `stateless` children, plus child-only fee RBF after restoring the sponsor key statelessly.

## How it works

Each trial creates a fresh 12-exit loan on a disposable private SHRINCSnet regtest node running with `-minrelaytxfee=0.00005123` (`5,123 sat/kvB`) and funds two independent confirmed P2MR coins (loan source `10,500,000` sats, sponsor `500,000` sats).

1. **One-input anchored rollover parent:** Spends only the prior collateral (`10,000,000` sats) and commits two outputs: the successor collateral (`9,999,759` sats) and one `240`-sat Pay-to-Anchor output (`fees::standard_anchor_output()`, `OP_1 0x4e73`), with a `1`-sat parent fee and no ordinary change or beneficiary output.
2. **SDK verification & preflight sizing:** Exercises `VerifiedContract::estimate_funding_weight`, `VerifiedContract::estimate_approved_funding_weight`, `VerifiedContract::verify_signed_funding`, `fees::ParentExit::from_signed_funding`, `SponsorInput::new`, `WitnessKind::P2mrFirstUse(profile)`, `SponsorPlan::payout_input_request` with `FirstUse`, `fees::verify_package`, and the portable WebAssembly `identifySpend` verifier (`verify.mjs`).
3. **Node policy checks & package confirmation:** Confirms the `1`-sat parent is rejected alone (`min relay fee not met`), confirms a `1`-sat-short stateless child is rejected at the exact integer ceiling boundary (`min relay fee not met`), submits `[parent, child]` via `submitpackage`, verifies mempool `vsize`, `ancestorsize`, and fees match preflight metrics, and mines the package.
4. **Successor settlement:** Restores the confirmed successor from `new-Borrower.hdk` via `VerifiedContract::restore_pinned` and mines its `repay` exit, verifying the single output pays the exact preapproved `9,989,759` sats to the borrower payout script.

## Measured costs at exact `5,123 sat/kvB`

All 8 base rows target `5,123 sat/kvB` with `ChangePolicy::RequireChange` on the sponsor coin and `1` sat paid by the parent. Every row achieved `excess_fee_sats = 0` and exact match between preflight, finalized, and node-checked metrics.

| Profile | Parent mode | Child mode | Parent vB (WU) | Child vB (WU) | Package vB | Child fee (sat) | Package fee (sat) |
|---|---|---|---:|---:|---:|---:|---:|
| `typed` | `short-short` | `first-use` | 451 (1,802) | 296 (1,182) | 747 | 3,826 | 3,827 |
| `typed` | `short-short` | `stateless` | 451 (1,802) | 1,603 (6,411) | 2,054 | 10,522 | 10,523 |
| `typed` | `stateless-stateless` | `first-use` | 3,065 (12,260) | 296 (1,182) | 3,361 | 17,218 | 17,219 |
| `typed` | `stateless-stateless` | `stateless` | 3,065 (12,260) | 1,603 (6,411) | 4,668 | 23,914 | 23,915 |
| `hash-cover` | `short-short` | `first-use` | 450 (1,800) | 296 (1,181) | 746 | 3,821 | 3,822 |
| `hash-cover` | `short-short` | `stateless` | 450 (1,800) | 1,603 (6,410) | 2,053 | 10,517 | 10,518 |
| `hash-cover` | `stateless-stateless` | `first-use` | 3,065 (12,258) | 296 (1,181) | 3,361 | 17,218 | 17,219 |
| `hash-cover` | `stateless-stateless` | `stateless` | 3,065 (12,258) | 1,603 (6,410) | 4,668 | 23,914 | 23,915 |

Key deltas confirmed on-chain:
- Replacing both parent joint signatures with first-use signatures removes exactly `2 * 5,229 = 10,458 WU` (`2,614–2,615 vB`).
- Replacing the sponsor child's stateless signature with `WitnessKind::P2mrFirstUse(profile)` removes exactly `5,229 WU` (`1,307 vB`).
- `typed` vs `hash-cover` P2MR child differs by exactly `1 WU` (`51`-byte vs `50`-byte leaf script).
- Combined `short-short` + `first-use` (`746–747 vB`, `3,822–3,827 sat`) is `6.25×` smaller and cheaper than `stateless-stateless` + `stateless` (`4,668 vB`, `23,915 sat`).

## Preflight vs actual metrics

- **Parent preflight (`estimate_approved_funding_weight`):**
  - Unsigned PSBT (`estimate_funding_weight`): conservative stateless bound `12,260 WU` (`typed`) / `12,258 WU` (`hash-cover`).
  - After lender short preapproval: `7,031 WU` (`typed`) / `7,029 WU` (`hash-cover`), crediting exactly `1 * 5,229 WU`; stateless lender stays at `12,260 WU` / `12,258 WU`.
  - After both approvals: `1,802 WU` / `1,800 WU` (`short-short`) and `12,260 WU` / `12,258 WU` (`stateless-stateless`), matching the finalized and node-confirmed parent weight with `0 WU` error in every trial.
- **Child & package preflight (`SponsorPlan::planned_metrics()`):**
  - Matched `SponsoredPackage::metrics()` and the node's `getmempoolentry` (`vsize`, `ancestorsize`, `fees.base`, `fees.ancestor`) identically in all 12 trials (`excess_fee_sats = 0`, `preflight_exact_match = true`).

## Child-only fee RBF with restored stateless sponsor

Viable on SHRINCSnet regtest with the `1`-sat parent untouched in the mempool. After `[parent, child1]` enters the mempool at `5,123 sat/kvB` (`child1` signed with live `FirstUse`), the sponsor verifies that `FirstUse` rejects a different child plan with `Retired`, drops the live signer, restores stateless-only signing via `StatelessKey::restore`, verifies the `P2mrFirstUse` plan rejects the stateless signature, and replans `child2` with `WitnessKind::for_p2mr_profile(profile)` at `15,000 sat/kvB`.

Broadcasting `child2` alone via `sendrawtransaction` evicts `child1` (improving the cluster feerate diagram from `5.123` to `15.000 sat/vB` and paying the incremental relay fee for the larger `1,603 vB` child) while keeping the `1`-sat parent's `txid`, `wtxid`, and bytes untouched. Both `[parent, child2]` confirm in the next block, `child1` is absent, and the successor settles `repay` to `9,989,759` sats.

| Profile | Parent mode | Initial `first-use` pkg @ `5,123 sat/kvB` | Replaced `stateless` child vB | Final pkg vB @ `15,000 sat/kvB` | Final child fee (sat) | Final pkg fee (sat) |
|---|---|---:|---:|---:|---:|---:|
| `typed` | `short-short` | 747 vB / 3,827 sat | 1,603 | 2,054 | 30,809 | 30,810 |
| `typed` | `stateless-stateless` | 3,361 vB / 17,219 sat | 1,603 | 4,668 | 70,019 | 70,020 |
| `hash-cover` | `short-short` | 746 vB / 3,822 sat | 1,603 | 2,053 | 30,794 | 30,795 |
| `hash-cover` | `stateless-stateless` | 3,361 vB / 17,219 sat | 1,603 | 4,668 | 70,019 | 70,020 |

## Invocation & artifacts

Run from `hdk-joint-lab` against the built SHRINCSnet regtest checkout (the report path must be new):

~~~sh
export HDK_TARGET=shrincsnet NODESRC=/path/to/built/shrincsnet
export CARGO_TARGET_DIR="$PWD/target"
bash run.sh --sponsored --report="$PWD/target/sponsored.csv" --portseed=3641 2>&1 | tee "$PWD/target/sponsored.log"
~~~

The original 40-loan suite remains unchanged when `--sponsored` is omitted:

~~~sh
bash run.sh --report="$PWD/results.csv" --portseed=3641
~~~

Recorded outputs from the disposable regtest run:
- `target/sponsored.csv` (schema version `sponsored-v1`, 12 rows covering 48 confirmed transactions across both profiles, both parent modes, and all three child scenarios)
- `target/sponsored.log` (node log from the disposable SHRINCSnet run)

All runs use synthetic keys, local approvals, a simulated oracle, and a temporary private regtest chain. Non-TRUC version-2 anchor pinning trade-offs and first-use single-instance operational requirements still apply as documented in `README.md` and `../hdk/FEES.md`.
