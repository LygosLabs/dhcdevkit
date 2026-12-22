# Measuring HDK loans

These experiments use synthetic funds, local processes and a pinned SHRINCSnet node on a private regtest. A result in virtual bytes describes the serialized Bitcoin transaction. The canonical backup is a separate off-chain file containing every exit signature. Only the selected script, its proof, two signatures and the required openings go on chain. The fixed fees used to exercise relay do not estimate market prices.

## What changed with signing mode

Each configuration below signs the same named menu of 10 liquidators, repayment and cancellation. The small menu has one amount per liquidator and a timed refund. The larger menu has five amounts per liquidator and no timed refund. The liquidation sends 85% of the net collateral to recipient 10 and the balance to the borrower. Other choices can change the output count or Merkle proof depth.

| Exits | Both parties' exit signing modes | HashCover repayment vB | HashCover liquidation vB | Typed liquidation vB | Approx. archive |
|---:|---|---:|---:|---:|---:|
| 13 | Stateful | 478 | 521 | 522 | 48 kB |
| 13 | Mixed | 1,774 | 1,817 | 1,817 | 183 kB |
| 13 | Stateless | 3,069 | 3,112 | 3,112 | 317 kB |
| 52 | Stateful | 510 | 553 | 554 | 161 kB |
| 52 | Mixed | 1,798 | 1,841 | 1,841 | 697 kB |
| 52 | Stateless | 3,085 | 3,128 | 3,128 | 1,232 kB |

Here kB is 1,000 bytes. The mixed case uses a stateless borrower and a stateful lender. The transaction figures assume explicit SIGHASH_ALL. Neither the historical hybrid witness nor a contingency leaf is present. The default joint signer uses stateless signatures independently of these exit modes. See the opt-in experiment below for short joint signatures. Funding wallet choice, input count, change outputs and the number of oracles matter. See [other node scenarios](REGTEST.md) before applying these sizes to a different template.

For a hypothetical target of 5 sat/vB and an assumed price of 100,000 USD per BTC, a 553 vB exit calls for 2,765 sats, or about $2.77. That is a planning calculation. A signed exit's absolute fee is fixed. A child fee bump needs a spendable parent output and a separate allowance for the child's size. See the [sponsor measurements](FEES.md).

## Cooperative signing experiment

The separate `hdk-joint-lab` program included in the full kit uses one fresh key per wallet input and per joint signer. The SDK’s opt-in [first-use signer](FIRST-USE.md) consumes the option to make a short signature on its first approved spend. A seed-only signer reconstructs the same public key for later stateless signatures. The library's standard cooperative signer remains stateless. Copying or rolling back the live signer could reuse its one-time state. The supported recovery path only reopens stateless signing.

[Forty loans](evidence/joint.csv) produced 104 confirmed transactions on two profiles. Each tested four joint witness combinations on the same transaction body and a new stateless agreement on a different payout. The [node log](evidence/joint.log) records virtual bytes in column order from the CSV. A 12-exit HashCover renewal with one input and one output measured 437 vB with two short signatures, 1,745 vB with one short signature and 3,052 vB with two stateless signatures. A top-up used two inputs and three signatures, including the wallet input. A smaller witness does not reduce the fee already committed to by a signed transaction.

### Paying fees on a renewal without change

In [12 sponsored renewals](evidence/sponsored.csv), the parties committed to a 240-sat anchor and a 1-sat parent fee. The [regtest node](evidence/sponsored.log) refused the parent alone. A third party could spend the anchor and add its own wallet input. At a target of 5,123 sat per 1,000 vB, a HashCover renewal with short signatures needed 450 vB for the parent and 296 vB for a short child, or 3,822 sats for the package. Restoring all signers first needed 3,065 + 1,603 vB, or 23,915 sats. These are measured fees for that target.

Four replacements changed only the child after the sponsor restored its key. The new target was 15 sat/vB. Every repayment still paid 9,989,759 sats. This requires an agreed usable output, a willing sponsor with a coin and suitable relay policy. A node accepting a local package does not establish P2P propagation. See [fee policy](FEES.md).

## Setup and recovery

The [worker trials](evidence/workers.csv) use the typed profile, three fresh contracts per configuration and alternating execution order. Each measurement starts a native release CLI, generates a full synthetic loan, produces both exit batches, encodes the archive, verifies it and assembles one exit. The tool checks each stateful signature position in order and signs no second message with the same position. The optional worker limit applies to local exit batch signing. Each party's setup, verification, startup and file work are also in the elapsed time.

| Exit mode | Exits | 1 worker, median seconds | Up to 8 workers, median seconds |
|---|---:|---:|---:|
| Stateful | 13 | 0.54 | 0.54 |
| Stateful | 52 | 0.73 | 0.57 |
| Stateful | 1,022 | 66.37 | 14.36 |
| Mixed | 13 | 1.73 | 0.73 |
| Mixed | 52 | 5.37 | 1.22 |
| Mixed | 312 | 36.17 | 6.95 |
| Stateless | 13 | 2.93 | 0.94 |
| Stateless | 52 | 10.33 | 1.97 |
| Stateless | 177 | 34.43 | 6.02 |

The largest rows are different menus. Compare worker limits within a row. Timings reflect one Linux workstation with other jobs running. They are neither device latency estimates nor service capacity guarantees. The separate `recover_us` column measures a new Rust CLI process reconstructing an exit from the backup, funding transaction and receipt. It excludes chain sync and the portable client's work.

## Saved experiments

One full pass covers (13 + 52) outcomes × 3 signing modes × 2 script profiles = 390 independently generated loans. IDs, transaction hashes and archive byte counts vary on rerun. The runner verifies the ordered outputs and fee and deletes the setup directory before asking a new process for the exact signed transaction. It keeps synthetic fingerprints and timings, with no signing keys.

| File | Generator and recovery | Purpose |
|---|---|---|
| [baseline.csv](evidence/baseline.csv) | Previous alpha.1, two passes | Reference for the original 13- and 52-exit formats |
| [forward.csv](evidence/forward.csv) | Alpha.1 to an alpha.2 development build | Decode, verify and recover the earlier format |
| [backward.csv](evidence/backward.csv) | Alpha.2 development build to alpha.1 | Check the common archive format in reverse |
| [mined.csv](evidence/mined.csv) and [node receipts](evidence/mined.log) | Alpha.2 development build, two passes | Validate one-worker signed exits with Rust, Python framing, TypeScript and WebAssembly, then mine on the node |
| [packed.csv](evidence/packed.csv) and [package receipts](evidence/packed.log) | Linux build and unpacked npm clients, one pass | Repeat with up to eight signing workers |
| [kit.csv](evidence/kit.csv) and [node receipts](evidence/kit.log) | Second package run with the lender handoff verifier | Repeat all 390 settlements after adding the portable PSBT checks |
| [distribution.csv](evidence/distribution.csv) and [node receipts](evidence/distribution.log) | Alpha.2 kit, one pass | Verify the packaged clients and Linux commands with a four-worker limit |
| [alpha3-forward.csv](evidence/alpha3-forward.csv) and [alpha3-backward.csv](evidence/alpha3-backward.csv) | Alpha.2 and an alpha.3 development build | Recover the common v1 archive in both directions |
| [bundles.csv](evidence/bundles.csv) and [node receipts](evidence/bundles.log) | Alpha.3 with the portable recovery script | Reassemble shuffled fragments including duplicates, check the full backup and settle |
| [desk-matrix.csv](evidence/desk-matrix.csv) and [node receipts](evidence/desk-matrix.log) | Alpha.3 with the offline recovery page | Exercise the bundled application in a Node DOM harness with 390 full files and 384 recipient files, including pre-receipt review |
| [renewals.csv](evidence/renewals.csv) and [node report](evidence/renewals.log) | 48 rolling histories, each with 52 updates | Exercise changes of lender keys, collateral and wallet change, late receipts and rollbacks |
| [extended.csv](evidence/extended.csv) and [node report](evidence/extended.log) | Six longer histories, each with 260 updates | Exercise a Linux release build through 65 complete cycles of increases, renewals and withdrawals |
| [short-renewals.csv](evidence/short-renewals.csv) and [report](evidence/short-renewals.log) | Six shorter histories | Repeat after the participant coordinator gained deferred signing |
| [backup-drill.csv](evidence/backup-drill.csv) and [report](evidence/backup-drill.log) | Six histories of 260 updates with per-generation recovery | Reopen all 1,566 backups and check missing fragments, prior pins and prior coins |

The backward test resumed after interruption at 268 records. The runner validated the saved prefix and continued with the same binaries. Earlier builds were frozen while other parts of the kit were being written. The 52-update histories used the earlier coordinator, and the one-worker portable run predates WebAssembly verification of mutual closes. The first two package runs use successive client builds. The second includes portable PSBT review. The sponsor CLI gained support for multiple source transactions afterward. The expanded regtest run exercises that command separately. The distribution run used the alpha.2 client packages. The alpha.3 runs exercise the same exit formats. Only the v1 archive travels between releases. The new HDKR and HDKC containers require the new client. These are fixture compatibility checks. They do not establish arbitrary forward compatibility, wire support for a different protocol, or compatibility of newer tracker snapshots with older binaries.

The eleven recovery datasets cover 5,070 distinct loans in thirteen passes over 390 cases. Six datasets use the node, accounting for 2,730 of those loans. For timed exits, the offline CLI defaults to block height 120. The corresponding full node runs reach the timeouts at heights between 128 and 32,767. A [separate 12-case check](evidence/timeout.csv) confirmed a one-byte increase in the script number and one extra weight unit. That changes rounded virtual size only for stateful HashCover (462 to 463 vB) and stateless typed P2MR (3,053 to 3,054 vB). The calculator uses the mined sizes.

On the node runs, the original funding body is signed with MiniWallet, confirmed and retrieved from the node. The Python reference codec checks canonical bytes and named openings. The TypeScript client independently checks framing, structure, receipts, order and amounts. The portable signature verifier uses the same Rust HDK implementation compiled to WebAssembly. Rust and WebAssembly must reproduce identical settlement bytes. The node applies its own script checks, rejects immature timeouts, mines the exact signed exit and returns a witness that the Rust client classifies. The saved node logs are ordered transaction references from temporary chains. They cannot be looked up on a public explorer. The `exit_sha256` CSV field is a single SHA-256 of the full signed byte string, distinct from a txid or wtxid.

Each 52-update sequence adds 150,000 sats 13 times, removes that amount 13 times and performs 26 flat renewals. Each 260-update sequence repeats that schedule five times on the same loan. Existing collateral and one wallet coin alternate input order. The test generates fresh keys, a new lender payout script and a new event each time. Every 13 updates it disconnects and reconnects a block. It reconstructs the prior exit and requires the node to reject it after the new state confirms. The new archive must refuse the old receipt. It then discards the final joint signing keys before recovering the agreed payout. The independent [branch test](evidence/branches.log) also switches between competing choices across a reorg.

The four rolling tests together cover 66 histories, 5,640 confirmed changes and 438 disconnect/reconnect checks. The backup drill checks the initial loan plus every successor, independent of whether the signer remains available. Its full-file verification uses an approved ID and a node-observed coin. The recovery page uses the same inputs. Its tests run without a browser download dialog.

### Separate admission checks

- The [recipient sweep](evidence/claims.csv) used a frozen alpha.3 development build. It checks six loans at this demo’s frame limits, counting 204 stateful, 62 mixed or 35 stateless recipients per profile with five lots each plus repayment and cancellation. Each of the 3,022 competing exits was reproduced from just its authenticated [claim](CLAIMS.md), the independent funding data and a test receipt. The [node](evidence/claims.log) checked admission for each exit separately. Only repayment and cancellation were mined for each loan, on different branches. They have identical txids and different witnesses. Other applications can fit fewer recipients if their labels, scripts or other terms take more space.
- The [price experiment](PRICE-SWEEP.md) computes 524,288 native settlements from 65,536 prices, four valid oracle sets and two profiles. The node checked [272 distinct numeric witnesses](evidence/price-variants.csv) and [32 named band witnesses](evidence/bands.csv). Two numeric settlements and eight band settlements were mined. [Named bands](BANDS.md) help oracles agree across a binary prefix boundary, at the cost of revealing the thresholds to them.
- These experiments use counterfactual receipts to test alternatives against the same coin. Never release multiple outcomes in a live oracle. They are counted separately from the independent loans above.

## Run and check

The [measurement checker](tools/measurements.py) requires only Python 3. It checks the complete case schedules, distinct IDs and settlement fingerprints, consistency of sizes across builds, ordered node transaction references, signing trials and renewal totals. It summarizes the recorded evidence. It does not re-execute script or prove inclusion in a chain.

```sh
python3 -B tools/measurements.py --html loan-lab.html > summary.json
```

To reproduce these two-profile measurements, select the historical SHRINCSnet build in [REGTEST.md](REGTEST.md) and export `HDK_TARGET=shrincsnet`. The Hashstone node runner exercises HashCover only. Set `OLD` to an earlier binary for cross-version testing and keep new outputs separate. The commands below repeat the test shapes with your selected binaries. The historical timings and exact old build combinations are specific to the saved runs. Running the portable tests requires built `hdk-js` and `hdk-wasm` siblings. Place the SDKs side by side as in the kit. The individual Rust scenarios work without Node when `--portable` is omitted. Reproducing the entire measurement set also requires the joint signing lab from the full kit and a built SHRINCSnet checkout. The checker itself can run on the saved evidence with Python alone.

```sh
mkdir -p local-results
RUN="$PWD/local-results"
BIN="$HDK_BIN_DIR/hdk"
PORTABLE="$PWD/../hdk-wasm/scripts/settle.mjs"
python3 -B tools/recovery_matrix.py "$OLD" "$RUN/baseline.csv" --rounds 2
python3 -B tools/recovery_matrix.py "$OLD" "$RUN/forward.csv" --recover-with "$BIN" --quote-with "$BIN"
python3 -B tools/recovery_matrix.py "$BIN" "$RUN/backward.csv" --recover-with "$OLD" --quote-with "$BIN"
python3 -B tools/batch_timings.py "$BIN" "$RUN/workers.csv" --rounds 3 --workers 8 --large
bash tools/regtest.sh --matrix --repetitions=2 --portable="$PORTABLE" --report="$RUN/mined.csv" > "$RUN/mined.log" 2>&1
bash tools/regtest.sh --matrix --workers=8 --portable="$PORTABLE" --report="$RUN/packed.csv" > "$RUN/packed.log" 2>&1
bash tools/regtest.sh --matrix --workers=8 --portable="$PORTABLE" --report="$RUN/kit.csv" > "$RUN/kit.log" 2>&1
bash tools/regtest.sh --matrix --workers=4 --portable="$PORTABLE" --report="$RUN/distribution.csv" > "$RUN/distribution.log" 2>&1
HDK_SCALE=1 bash tools/regtest.sh --portable="$PORTABLE" --review-splice="$PWD/../hdk-wasm/scripts/preapproval.mjs" > "$RUN/regtest.log" 2>&1
bash tools/regtest.sh --renewals=52 --repetitions=8 --report="$RUN/renewals.csv" > "$RUN/renewals.log" 2>&1
bash tools/regtest.sh --renewals=4 --report="$RUN/short-renewals.csv" > "$RUN/short-renewals.log" 2>&1
bash tools/regtest.sh --renewals=260 --report="$RUN/extended.csv" > "$RUN/extended.log" 2>&1
PYTHONPATH="$NODESRC/test/functional" python3 -B tools/timeout_sizes.py "$BIN" "$RUN/timeout.csv"
bash ../hdk-joint-lab/run.sh --report="$RUN/joint.csv" > "$RUN/joint.log" 2>&1
bash ../hdk-joint-lab/run.sh --sponsored --report="$RUN/sponsored.csv" > "$RUN/sponsored.log" 2>&1
bash tools/regtest.sh --renewals=260 --recovery-drill --report="$RUN/backup-drill.csv" > "$RUN/backup-drill.log" 2>&1
python3 -B tools/recovery_matrix.py "$OLD" "$RUN/alpha3-forward.csv" --recover-with "$BIN" --quote-with "$BIN"
python3 -B tools/recovery_matrix.py "$BIN" "$RUN/alpha3-backward.csv" --recover-with "$OLD" --quote-with "$BIN"
bash tools/regtest.sh --matrix --workers=8 --portable="$PWD/../hdk-wasm/scripts/recovery.mjs" --report="$RUN/bundles.csv" > "$RUN/bundles.log" 2>&1
# Install the recovery desk's development dependencies before its DOM run.
bash tools/regtest.sh --matrix --workers=8 --portable="$PWD/../hdk-desk/probe.mjs" --report="$RUN/desk-matrix.csv" > "$RUN/desk-matrix.log" 2>&1
bash tools/price_sweep.sh --out-dir="$RUN/price" > "$RUN/price.log" 2>&1
bash tools/bands_regtest.sh --out-dir="$RUN/bands" > "$RUN/bands.log" 2>&1
cp "$RUN/price/summary.csv" "$RUN/price.csv"
cp "$RUN/price/variants.csv" "$RUN/price-variants.csv"
cp "$RUN/price/samples.csv" "$RUN/price-samples.csv"
cp "$RUN/bands/summary.csv" "$RUN/bands.csv"
for mode in stateful mixed stateless
do
  for profile in typed hashcover
  do
    bash tools/menu_sweep.sh --mode="$mode" --profile="$profile" --report="$RUN/claims-$mode-$profile.csv" \
      --portable="$PORTABLE" --claim-client="$PWD/../hdk-wasm/scripts/claim.mjs" >> "$RUN/claims.log" 2>&1
  done
done
awk 'FNR==1 && NR!=1 {next} {print}' "$RUN"/claims-*.csv > "$RUN/claims.csv"
python3 -B tools/measurements.py "$RUN" --html "$RUN/loan-lab.html"
```

For a short smoke test, combine `--matrix --sample` with a fresh report path. To resume a matrix, keep the same binaries, flags and report, append to its original log and add `--resume`. For a node run this starts a fresh chain. Ensure every completed CSV row has its corresponding log entry before resuming. Long histories and timing runs require a new output file.
