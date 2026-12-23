# Independent block validation

Use only disposable regtest chains and test coins. Run these commands from `hdk/` on Linux with Python 3.14, CMake, a C++ compiler, Boost and the usual Bitcoin Core build dependencies. The [build script](../scripts/build-node.sh) fetches a pinned commit into a **new** directory. Skip that step for an existing build.

## Hashstone

The default [runner](tools/regtest.py) uses the [Hashstone P-521 branch at fc7e394](https://github.com/bitcoin-hashcover/bitcoin/tree/fc7e394785c2c70f05c30cbb8a4d0d2d11cdb748). The same HashCover settlements also work on [p2mr-checkshrincs at 4c336d6](https://github.com/bitcoin-hashcover/bitcoin/tree/4c336d64cf471d601f71f3a977fc706adaaaac28) without P-521.

~~~sh
export HDK_TARGET=hashstone NODESRC="$PWD/.lab/hashstone"
../scripts/build-node.sh
export CARGO_TARGET_DIR="$PWD/target" HDK_BIN_DIR="$PWD/target/release"
cargo build --locked --release --bins --examples
bash tools/regtest.sh
~~~

Hashstone activates P2MR with `-testactivationheight=p2mr@1`. CHECKSHRINCS uses ordinary `0xc0` leaves and signature key version 3. A Typed `0xc2` leaf has no such enforcement on this target. The script root alone cannot establish compatibility. Authenticate the full script description before accepting a wallet destination. The runner checks the deployment layout after activation, which catches a wrong test tree but cannot authenticate the node binary.

The optional `--p521-payout` test requires the P-521 branch. It pays a HashCover repayment to a separate P-521 recipient, uses the node's test signer for the sweep, checks that a changed payout is refused and mines the valid spend. The contract itself still uses two SHRINCS signatures.

The [paired-paths example](../examples/paired-paths/README.md) confirms two alternative witnesses on competing regtest branches. It also [tests two wallet secrets](TRIPWIRE.md) and redeems a saved claim in a separate process on both Hashstone builds. From this folder, use `cargo fetch --locked` and `cargo fetch --locked --manifest-path ../examples/paired-paths/Cargo.toml` and then `../examples/paired-paths/run.sh` with the exported variables above.

For the complete suite run `./scripts/check.sh` from the repository root, then `HDK_TEST_P521=1 ./scripts/regtest.sh` with the exported variables above. Omit `HDK_TEST_P521` on a node without that extension. This also exercises wallet funding, DLC upgrades, observer restarts, witness changes, DHC Verify and chain reorganizations. Keep Python assertions enabled.

## Historical SHRINCSnet

Use the [52785a9 node](https://github.com/shrincsnet/bitcoin-dev/tree/52785a92f5cbfa7af4be66354b151d7717b0b38f) to reproduce the two-profile measurements below. This node requires both `p2mr@1` and `hashcover@1`. The same runner enables both and compares Typed with HashCover.

~~~sh
export HDK_TARGET=shrincsnet NODESRC="$PWD/.lab/shrincsnet"
../scripts/build-node.sh
HDK_SCALE=1 bash tools/regtest.sh
~~~

See [measurement schedules](MEASUREMENTS.md) for recovery, price bands and sponsored renewals. Each run uses synthetic coins and disposable nodes with nonstandard transactions disabled.

## Recorded run

The [expanded node run](evidence/regtest.log) mined **85 transactions across 30 independent loans**. This count includes 30 initial locks, two simple rollovers, one fixed reserve addition, 18 cooperative PSBT splices, four sponsor children, two mutual closes and 28 pre-signed settlements. MiniWallet setup is excluded. The default suite omits six large loans, giving 73 transactions. Other evidence below comes from separate independent runs.

All 14 single-oracle demo exits, including the six large menus, were also reproduced byte for byte using the TypeScript codec and the Rust verifier compiled to WebAssembly. To include this check and both lender preapproval reviews, run the following from the Rust folder with the two built clients alongside it.

~~~sh
HDK_SCALE=1 bash tools/regtest.sh \
  --portable="$PWD/../hdk-wasm/scripts/settle.mjs" \
  --review-splice="$PWD/../hdk-wasm/scripts/preapproval.mjs"
~~~

### Two approvals now, one borrower choice later

The lender prepared two successor contracts increasing 10,000,000 sats to either 11,000,000 or 12,000,000. Both consumed the same identified 2,500,000-sat reserve coin. Each proposal had distinct keys, announcement, archive, backup receipts and lender PSBT. The harness took all lender directories offline before the borrower approved its own loan input and wallet contribution. Both options were exercised across two profiles. The node confirmed the selected option, rejected the alternative as spent, and accepted repayment from the chosen archive. A separate run exercised a reorg between those two options.

The [restart and fork test](evidence/branches.log) uses `bash tools/regtest.sh --branches`. It checkpoints the initial lock, observes the first successor and its repayment, then replaces those two blocks with three containing the alternative successor and its repayment. The [observer](examples/watch.rs) restarts between updates. The surviving payout changes from 10,990,000 to 11,990,000 sats in one profile and the reverse in the other. The observer counts one balance during the pending splice and zero after final settlement. A truncated replacement and a rollback below the checkpoint are refused without changing the saved snapshot.

The same replay also starts a second observer with only the first approved archive. It records the joint spend as unclassified, checkpoints it and recovers the exact transaction by witness ID. The recovered bytes must match the node. Supplying the approved successor lets it recognize the splice without fetching the block again. A separate local feed check withholds the witness and confirms that the txid alone cannot activate the successor. After a reorg, recovery rejects the displaced spend. See [spend observations](TRACKER.md#record-a-spend-before-interpreting-it).

For a separate check before borrower signing, the kit includes a portable verifier. Run this from the Rust folder with the built sibling client in place.

~~~sh
bash tools/regtest.sh --branches --review-splice="$PWD/../hdk-wasm/scripts/preapproval.mjs"
~~~

The driver gives the verifier both approved IDs, the observed predecessor transaction, two archives, two signed successor backup acknowledgments and the previous lender's PSBT. For both alternatives in each profile it checks input coins, change, fee and increase. After the borrower chooses, the lab compares each forecast txid and weight bound with the completed transaction. The [recorded branch test](evidence/branches.log) also mines both alternatives on different branches.

### Direct agreement and fee sponsorship

The two parties also jointly closed an existing loan without any oracle decision. Both approved a 6,000,000 and 3,990,000 sat split outside the original outcome menu. The signed close was 3,079 vB in both profiles. The runner tested the exact ordered outputs, refused a changed proposal and duplicate or reversed signatures, and checked both mined outputs.

In the [observer rerun](evidence/observer.log), a separate monitor had only the initial archive. It retained each close as an unclassified spend, reported zero remaining collateral and recovered the exact mined transaction after checkpointing. The log includes selected lines from the default run and a separate 30-loan run with the portable verifier. The archive sizes in the larger menu table below come from the earlier [expanded run](evidence/regtest.log).

For a rollover with no wallet change, the parties agreed **in advance** to include a 240-sat P2A anchor. The 3,049 vB parent paid 1 sat and was refused alone. An independent sponsor supplied a separate coin to a 1,603 vB child paying 23,259 sats. The node accepted the 4,652 vB package at exactly 5 sat/vB through `submitpackage`. It confirmed both transactions, then accepted recovery of the successor. A fee child still needs a usable output, additional fee money, suitable package policy and a broadcaster. This is a local submission result. [Eight dedicated sponsorship tests](FEES.md) cover further edge cases.

The same method worked for a top-up with no wallet change while the lender was offline. A 2,000,241 sat reserve added exactly 2,000,000 sats to the loan. The remainder funded the agreed anchor and 1 sat parent fee. In both profiles the 4,557 vB update needed a 1,603 vB child paying 30,799 sats at the same 5 sat/vB package target. The successor paid 11,990,000 sats back to the borrower after repayment. One test used two separate funding transactions. The other spent the existing loan and a separately spendable wallet change output from one transaction. These are different UTXOs. Only output zero of each lock is loan collateral.

### PSBT splices and quorum settlement

Each row covers one complete loan. The initial wallet coin provides 10,500,000 sats. The first contract locks 10,000,000 and returns 490,000 change. The first splice adds a new 3,000,000-sat wallet coin at input zero, moves the previous contract to input one, locks 12,000,000 and returns 990,000. The second splice withdraws 1,500,000 sats, leaving 10,490,000 in the successor. Each step pays 10,000 sats. The exit pays 10,480,000.

| Profile | Oracle event | Lock vB | Add vB | Withdraw vB | Exit vB |
|---|---|---:|---:|---:|---:|
| Typed | Named | 1,605 | 4,587 | 3,079 | 459 |
| Typed | Numeric | 1,605 | 4,587 | 3,079 | 953 |
| HashCover | Named | 1,605 | 4,587 | 3,079 | 459 |
| HashCover | Numeric | 1,605 | 4,587 | 3,079 | 952 |

The [Rust example](examples/splice.rs) combines PSBTs signed separately by the old parties. The numerical contract signs 12 distinct prefixes for a 16-bit value. The selected observations of 19,998 and 19,999 share an 11-bit prefix. The named contract uses repayment. In all four scenarios the node rejected an incomplete vote with only one valid oracle, then mined the valid two-of-three settlement. The runner also reconstructed the transaction from its canonical archive in a separate process and compared the bytes.

### Single-oracle cases

| Profile | Exit signer mode | Operation | Exit vB | Payouts in test sats |
|---|---|---|---:|---|
| Typed | Stateful | Repay | 479 | 9,990,000 |
| HashCover | Stateful | Liquidator 10 | 521 | 8,491,500 + 1,498,500 |
| Typed | Mixed | Roll over, liquidator 2 | 1,817 | 8,483,000 + 1,497,000 |
| HashCover | Stateful | Roll over, 85% to recipient 7 | 553 | 8,483,000 + 1,497,000 |
| Typed | Stateful | 100% to recipient 9 | 511 | 9,990,000 |
| HashCover | Stateless | Cancel | 3,061 | 9,990,000 |
| Typed | Stateful | Timeout, initially non-final | 463 | 9,990,000 |
| HashCover | Stateful | Preapproved top-up, repay | 478 | 11,980,000 |

The loan signer mode refers to pre-signed exits. The joint keys use stateless signatures. Each demo starts with 10,000,000 locked sats and each loan spend pays 10,000 sats. The reserve adds 2,000,000 sats. We chose those fees for the demonstration. They do not estimate market fees. HDK includes an offer commitment in each leaf, so transaction sizes can differ from earlier signet experiments. All participants and oracles use synthetic data on the same Linux host. These tests do not exercise a real tripwire, public propagation, independent operators or live funds.


## Larger menus and longer runs

With `HDK_SCALE=1`, each profile also signs a distinct agreement for each row. The final liquidation pays 85% of net collateral to the last of the listed recipients and returns the remainder. Each recipient has five amount choices. The two additional exits are repayment and cancellation.

| Signer mode | Recipients | Exits | Typed archive bytes | HashCover archive bytes | Typed / HashCover liquidation vB |
|---|---:|---:|---:|---:|---:|
| Both stateful | 204 | 1,022 | 3,203,679 | 3,203,930 | 619 / 618 |
| Mixed | 62 | 312 | 4,148,880 | 4,149,013 | 1,870 / 1,869 |
| Both stateless | 35 | 177 | 4,164,580 | 4,164,527 | 3,145 / 3,144 |

The next whole recipient was refused at setup. The balanced stateful signer allows at most 1,024 signatures in this kit. With mixed or stateless signatures the complete agreement exceeded the 4 MiB wire limit. Different scripts, output counts or encodings change the limits. The archive size also varies slightly with the encoded numeric fields. These are SDK and fixture constraints.

See [the measurement protocol](MEASUREMENTS.md) for exhaustive settlement, repeated collateral changes and worker scaling. Test directory paths and random seeds are omitted from the saved command logs.
