# Two ways to settle one Hashstone output

Can a Discreet Log Contract (DLC) and a Discreet Hash Contract (DHC) pay the same recipient from the same Bitcoin output? In this [Hashstone](https://delvingbitcoin.org/t/hashstone-hashcover-p-521/3835) regtest experiment, **either witness settles the same transaction**. Only one spend can confirm on the active chain.

```text
One P2MR output · 1,000,000 test sats
├── DLC                 2-of-2 secp256k1 Schnorr
└── DHC
    ├── Repayment       repayment opening   + 2 SHRINCS signatures
    └── Liquidation     liquidation opening + 2 SHRINCS signatures
```

For each outcome, the two paths spend the same outpoint and pay the same 990,000 sats to a single test recipient. Both pay a fixed 10,000 sat fee. Their transaction IDs match and their witness IDs differ.

| Settlement path | Weight | Virtual size | What the witness reveals |
| --- | ---: | ---: | --- |
| DLC | 614 WU | 154 vB | Two Schnorr signatures, the executed script and its Merkle proof |
| DHC | 1,752 WU | 438 vB | Two stateful SHRINCS signatures, the opening, the executed script and its Merkle proof |

These sizes apply to the two-outcome tree above. The DLC witness omits the oracle opening. The DHC witness exposes it to anyone who can see the transaction.

## Two wallet secrets

The same runner also exercises the [optional Rust tripwire API](../../hdk/TRIPWIRE.md). These fresh loans place collateral at output zero and pay SHRINCS-only recipients. The classical leaf requires two independent wallet preimages in addition to both Schnorr signatures. A wallet can veto a classical spend while its own secret remains private. Once both secrets have been released, wallet policy cannot invalidate a complete spend.

| Wallets withholding | Repayment | Liquidation |
| --- | --- | --- |
| Neither | DLC, 188 vB | DLC, 188 vB |
| Borrower | DHC, 438 vB | DHC, 438 vB |
| Lender | DHC, 438 vB | DHC, 438 vB |
| Both offline | DHC, 438 vB | DHC, 438 vB |

The [Rust wallets](src/tripwire.rs) verify and export both HDKC claims before funding. Python independently reconstructs the tree, funding transaction, payout bodies and classical sighashes. In the offline cases the signer discards both wallet gates and DLC adaptor signatures before the oracle decision. After the signer exits, a fresh `hdk redeem` process receives only one claim, its approved digest, the funding transaction read from the mined block and the receipt. Every case checks that the fallback is accepted, mines the selected path and confirms a spend by the intended recipient.

The [base results](fixtures/tripwire-hashstone.json) and [P-521 results](fixtures/tripwire-plus521.json) each cover eight loans, 24 confirmed transactions and 22 rejected witnesses. Rejections include missing, reversed and repeated secrets and substituting an oracle opening. Reports omit preimages and private keys. The two wallets and oracle share one synthetic test process. No live alert service or cryptographic failure is simulated.

## Inspect the transactions

- [Base node results](fixtures/hashstone.json) from [p2mr-checkshrincs at 4c336d6](https://github.com/bitcoin-hashcover/bitcoin/tree/4c336d64cf471d601f71f3a977fc706adaaaac28)
- [P-521 node results](fixtures/plus521.json) from [p521-tapscript at fc7e394](https://github.com/bitcoin-hashcover/bitcoin/tree/fc7e394785c2c70f05c30cbb8a4d0d2d11cdb748). P-521 is active on this build. The experiment uses only secp256k1 and SHRINCS.

Each file contains separate `repay` and `liquidate` cases. Decode `funding_hex` and find output 1. Compare `settlement_hex.secp` with `settlement_hex.dhc` to see two spends of that output. Inspect the last two witness items for the script and control block. These are disposable regtest transactions, so public explorers cannot look them up.

## How the test works

For the original ungated layout, the test proceeds in four steps.

1. The [Python harness](paired.py) constructs both payouts. The [Rust signer](src/main.rs) prepares both parties' encrypted Schnorr signatures using a DDK oracle adaptor point and signs each DHC leaf at a distinct SHRINCS index. The party keys go out of scope before funding.
2. After funding confirms, the [simulated oracle](../dual-oracle/README.md) records one decision and produces a DLC attestation and DHC opening for that label. The signer checks that the attestation completes only the chosen outcome and that the oracle refuses a conflicting decision. Neither party needs to sign again.
3. The node accepts each witness independently under standard relay policy. It rejects a changed recipient or missing signature on either path, and a wrong opening on the DHC path. Once one witness enters the mempool, the node refuses the competing witness with `txn-same-nonwitness-data-in-mempool`.
4. For repayment, the harness mines the DLC spend, disconnects its block, then mines the DHC spend on a longer branch. For liquidation, it reverses the order. It checks both mined transactions byte for byte and verifies the surviving payout.

## Run it

Use disposable keys and test coins only. From the repository root with [the node build prerequisites](../../hdk/REGTEST.md#hashstone) and stable Rust installed, run the following commands. If you already have a matching build, set `NODESRC` to its source tree and skip the build step.

```sh
export HDK_TARGET=hashstone NODESRC="$PWD/hdk/.lab/hashstone"
./scripts/build-node.sh
cargo fetch --locked --manifest-path hdk/Cargo.toml
cargo fetch --locked --manifest-path examples/paired-paths/Cargo.toml
./examples/paired-paths/run.sh
```

The runner checks the original fixtures’ transaction IDs, outpoints, amounts and sizes, then exercises fresh contracts on an isolated node with peer networking disabled. It writes `examples/paired-paths/target/results.json` for the original layout and `examples/paired-paths/target/tripwire.json` for the gated layout. Fresh keys change the hashes on each run. Set `PORTSEED` to override the default of 3949. The [full regtest suite](../../scripts/regtest.sh) includes this example on Hashstone.

## Scope

**Either branch can authorize a spend.** In the original layout both parties know the ungated classical branch. A SHRINCS alternative cannot protect the output if the classical branch becomes unsafe. If the two oracle formats authorize conflicting payouts, Bitcoin has no rule to prefer one. The experiment assumes consistent decisions.

This custom tree is outside the HDK v1 archive format and DHC Verify. Its Schnorr branch requires fresh adaptor signatures over script-path sighashes. Existing P2WSH ECDSA signatures cannot be reused. To move an existing DLC into a new DHC output, see the [cooperative upgrade](../ddk/README.md#exercise-a-cooperative-upgrade).

The original signer trusts the local harness to supply the correct transaction digests. The original example uses a synthetic leaf tag and disposable P2TR recipients. It omits independent wallet review, timelocks, refunds, production oracle storage and network relay.
