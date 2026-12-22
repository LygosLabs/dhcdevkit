# One short signature for a cooperative update

This separate research program tests a question about a **single loan coin**. Can two parties authorize one cooperative spend with short SHRINCS signatures, then still agree on a different transaction if the first proposal falls through?

On the pinned SHRINCSnet regtest node, yes. Each joint and funding wallet key is created with `hdk::signing::first_use::FirstUse` from the opt-in `first-use` feature of `discreet-hash-contracts` (`0.2.0-alpha.3`). Each live signer uses position zero of its depth-one tree for one Bitcoin spend digest, refuses any different transaction with `Retired`, and can be dropped in favor of `StatelessKey::restore` to reconstruct the same public key for stateless signing only. The loan script, keys and transaction ID are identical across four signature combinations for the original proposal. A revised close requires fresh signatures over a different transaction ID; both parties approve it statelessly after restoring from backup.

HDK's default API remains stateless (`StatelessKey` and `StatelessRequest::complete`). Enabling `first-use` adds `FirstUse` while `StatelessRequest::complete_spend` accepts verified short or stateless signatures on Bitcoin spend requests. This lab consumes those SDK primitives directly (with no local SHRINCS signer or direct `shrincs` dependency) and exercises standard HDK PSBT signing, lender preapproval checks, `combine_funding_psbt`, `verify_splice_approvals` and `finalize_funding` for both short and stateless signatures without manual witness assembly. It makes no change to consensus, to the archive format or to the SDK stateless defaults.

## What it cost

These are node-checked virtual bytes for 12-exit HashCover loans, one UTXO per loan. All rows were tested with the same P2MR script types and a fixed 10,000 sat fee. Each column shows the two **joint approvals** on a single contract input. The top-up adds a second, separately signed wallet input and returns wallet change.

| Transaction | Both short | One short | Both stateless |
|---|---:|---:|---:|
| Renew, one output | 437 | 1,745 | 3,052 |
| Close by agreement, two outputs | 480 | 1,788 | 3,095 |
| Top up with stateless wallet signature | 1,988 | 3,295 | 4,603 |
| Top up with short wallet signature | 681 | 1,988 | 3,295 |

The initial lock had one wallet input plus collateral and change outputs. It used 297 vB with a short signature and 1,605 vB with a stateless signature. Typed P2MR differed by at most one vB in every cell. One 548-byte signature in place of a 5,777-byte signature removes 5,229 witness bytes (`hdk::signing::first_use::savings_wu()`). Round to virtual bytes once per complete transaction.

The test paid the same fee at every size. A smaller witness saves sats only when the parties set a lower absolute fee before signing. If a stateless approval is needed later, the transaction may need a higher fee. A new proposal requires both parties to authorize its body. A child transaction requires a spendable output, funds for the child and compatible relay policy.

## What the borrower has to remember

* Counting confirmed spends is insufficient. Preparing two different updates already calls for two different approvals, even if neither is broadcast.
* Every participant uses a separate joint key per contract. A wallet also needs a distinct first-use key per funding coin to get the measured wallet savings. Wallet coins, joint spends and the advance batch of exit signatures are three separate jobs.
* In this experiment each live signer is created with `FirstUse::create` in [the HDK `first-use` module](../hdk/src/signing/first_use.rs), which hands the 48-byte backup seed to the caller before returning the signer. A live `FirstUse` signer consumes its single short-signing slot on the first spend attempt (even if signing fails), returns byte-identical retries for the exact same digest, and fails with `Retired` on any different digest with no automatic fallback. The second leaf is deliberately unused. Non-spend messages such as `BackupAck` reject short signing and remain stateless both before and after one-use retirement. Dropping the live object and calling `StatelessKey::restore` reconstructs only a `StatelessKey` with no imported short ability. A depth-zero key derived from the same seed via `StatelessKey::from_seed` is a different commitment.
* The simulator keeps the synthetic fixture seed in process memory and sends no seed to the node or portable verifier. This is a software convention. An old process snapshot could restore the original signing capability. A production design would need to prevent cloning, rollback and concurrent reuse, or keep cooperative approvals stateless. The experiment does not establish protection against those failures.
* An abandoned proposal remains valid while its inputs remain available. Signing the revised close does not revoke the first proposal. The two transactions can race. The node confirms only one for each loan.
* A borrower with just the signed exit archive and an opening can still recover a repayment with neither joint key. The experiment changes the cooperative and wallet costs only.

## Reproduce

Use the sibling `../hdk` (`0.2.0-alpha.3` with `first-use`) and built `../hdk-wasm`, the separately built [SHRINCSnet node](../hdk/REGTEST.md), Node.js 22 or later and a Rust toolchain with the locked dependencies cached. Run from this folder. The report path must be new.

~~~sh
export HDK_TARGET=shrincsnet NODESRC=/absolute/path/to/built/shrincsnet
cargo fetch --locked
bash run.sh --report="$PWD/results.csv"
~~~

[The runner](joint.py) creates 40 independent loans and checks all four witnesses and one revised close on each (200 joint candidates total). [The fixture program](src/main.rs) exercises HDK PSBT signing, preapproval checks, combining and finalization for both short and stateless variants, post-retirement backup acknowledgments, and explicit `StatelessKey::restore` fallback on every loan. The runner compares txids, witness IDs, fees, output amounts, weight and raw confirmed bytes, then checks every joint spend with [HDK compiled to WebAssembly](verify.mjs). Each of the five choices is mined on a fresh loan for each profile and transaction case. Each update is followed by an archive-recovered repayment. The 104 confirmed transactions consist of 40 locks, 40 joint spends and 24 repayments, excluding test wallet setup. Each lock tests both wallet signature modes. Top-ups also test the alternate wallet signature against the same body.

The [recorded rows](../hdk/evidence/joint.csv) name the borrower mode first. The last choice in each group is an alternative cooperative close even when the original proposal was a rollover. [The node log](../hdk/evidence/joint.log) and the kit's fee calculator use these fixtures. The node runs on a temporary private chain. These are test transactions with synthetic keys, local approvals and a simulated oracle. The portable verifier shares Rust code with the native kit. It cannot establish that a recipient is the right person or that a funding coin is unspent.


## Before a signature is available

The lab checks `VerifiedContract::estimate_funding_paths` before signing wallet locks, renewals and top-ups. Each P2MR path supplies its public keys or its verified predecessor. Both the intended response lengths and fully restored weights are checked against final transactions. The [sponsor experiment](SPONSOR.md) includes a no-change parent with an agreed anchor and a separately funded child.
