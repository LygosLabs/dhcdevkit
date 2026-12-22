# A top-up and two witnesses for one settlement

Both experimental profiles confirmed the same numeric payout on two competing branches. The first branch disclosed an extra digit. The replacement branch omitted that digit. Both exits had the **same transaction ID and different witness IDs**. The [restarting observer](../../hdk/examples/watch.rs) retained the exact spend, identified the two complete voters and refused to return an earlier witness after the active branch changed.

[Transaction sizes and checks](summary.json) · [Recovery evidence](observer.json) · [Rust fixture driver](src/main.rs) · [Node test](replay.py)

## Reproduce

From this directory, run `./run.sh`. The [script](run.sh) defaults to the built Hashstone tree at `../../hdk/.lab/hashstone` relative to this directory. Override `NODESRC` for a different local checkout. It builds the driver and observer offline with two Cargo jobs, uses the sibling SDK's [observer client](../../hdk/tools/participants.py), compares both reports with the saved JSON and removes the temporary chain, archives and snapshots.

Hashstone checks the HashCover rows of both saved reports. Use `HDK_TARGET=shrincsnet` and the [historical node](../../hdk/REGTEST.md) to check both profiles.

The runner uses port seed 3876, a single disposable node with networking disabled, standard transactions required, and P2MR and HashCover active at height one. It uses synthetic fixtures and no development stack or external funds.

## What confirmed

1. An initial contract locked 10,000,000 sats and returned 490,000 sats to the wallet. The node accepted its exit in a mempool check.
2. A cooperative top-up spent a new 3,000,000-sat wallet input at index zero and the initial loan at index one. It locked 12,000,000 sats and returned 990,000 sats. The predecessor exit then failed with a spent input.
3. Oracles 0 and 2 observed 20,000 and 20,031. Both matched prefix `01001110001`. The first mined witness also disclosed a matching digit from oracle 1. The node confirmed 4,000,000 sats to the lender and 7,990,000 sats to the borrower.
4. The runner disconnected the settlement block, mined the two-voter witness without the extra digit, extended that branch by one block and reconsidered the original block. The longer branch stayed active. All stages paid 10,000 test sats each.

| Profile | Complete rows plus one digit | Complete rows only |
| --- | --- | --- |
| Typed | 4,013 WU / 1,004 vB | 3,981 WU / 996 vB |
| HashCover | 4,011 WU / 1,003 vB | 3,979 WU / 995 vB |

The extra opening costs 32 witness bytes, or 8 vB, and contributes zero votes. All four canonical quorum subsets passed mempool checks. Combinations with 7, 7 and 8 matching digits or 11, 5 and 6 matching digits failed the threshold even with two matches at each bit position. The timeout failed before maturity, passed at maturity and failed after either confirmed exit.

## What the observer recovered

The runner restarts the observer for every operation. It first feeds two pending variants locally to simulate a witness change. Both mined branches then come from the node, including the block that supersedes the pending observation.

- The first confirmed witness produced `Noncanonical`, with voters `[0, 2]` and `partial_oracles: [1]`. The strict reader still returned `partial oracle vote`. The loan was spent and the tracked balance fell to zero. A checkpoint retained the witness.
- Disconnecting the spend restored 12,000,000 sats and cleared the spender. A rollback below the checkpoint and a noncontiguous replacement both left the saved snapshot unchanged.
- Replaying the longer branch atomically changed the classification to `Canonical`. The observer showed two spend confirmations, the same two voters and zero remaining collateral.
- For each pending and confirmed variant, including both checkpointed exits, the read-only `recover` request returned the current transaction byte for byte and rejected the other witness ID. During disconnect it refused to return the removed spend. The Rust driver independently reloaded both snapshots, checked exact transaction equality and verified that omitting the successor archive leaves a splice unclassified.

The tracker trusts a validating chain source. This exercise checks local confirmation and recovery. Peer propagation, public-network behavior and finality remain outside the test. No loan eligibility, default, grace or maturity rules changed.

## Replaying the same forks in a wallet

[The BDK integration test](../../hdk-bdk/tests/regtest/mod.rs) runs this rehearsal and checks the lock, splice and settlement in a descriptor wallet and the HDK tracker. Run `bash tools/regtest.sh` from the sibling `hdk-bdk` directory. It sets `HDK_NODE_EXPORT` to a private disposable directory, reads the two sets of raw blocks, archives and approval IDs after the node exits, and removes the files on exit. The default rehearsal writes no export. Keep these synthetic records local because they contain revealed oracle values.
