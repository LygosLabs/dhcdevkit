# Run one agreement through DDK and HDK

[The example](examples/parallel_loan.rs) gives each engine a synthetic 150,000 sat input and the same P2WPKH wallet signer. It checks that both engines deliver the agreed net amounts to the same scripts.

| Outcome | Borrower receives | Lender receives |
| --- | ---: | ---: |
| Repayment | 100,000 sats | 0 sats |
| Liquidation | 40,000 sats | 60,000 sats |
| Default | 0 sats | 100,000 sats |
| Refund or timeout | 100,000 sats | 0 sats |

From this directory, run the example and its integration tests with a current stable Rust toolchain. No Bitcoin node is needed.

```sh
cargo run --locked --example parallel_loan
cargo test --locked
```

[The paired functions](src/lib.rs) show where to check an agreement, request a funding signature and complete a wallet response. [The full flow](src/parallel_loan.rs) compares DDK 2.0.0-rc.11 with the local HDK crate. The optional [import adapter](../../hdk-ddk/README.md) keeps DDK dependencies outside HDK.

Compare the locked amount, change, fees, locktimes and settlement witnesses in the output. DDK uses adaptor signatures and a time-based refund in this example. The comparison deliberately chooses hash openings, explicit fees and a block-height timeout on the HDK side. The HDK flow saves signed replies across a restart and verifies both backup acknowledgments before funding. Each protocol requires its own messages and oracle data.

## Exercise a cooperative upgrade

The [native upgrade](examples/upgrade.rs) spends the existing DLC coin directly into a DHC on the same disposable regtest chain. It preserves the ordered outputs and exact Unix locktimes of the old CETs and refund. See [upgrade assumptions and signing order](../../hdk/UPGRADE.md).

From the repository root after building the clients, run these checks with dependencies cached.

```sh
cargo test --offline --locked --manifest-path examples/ddk/Cargo.toml --test upgrade
NODESRC=/path/to/hashstone bash examples/ddk/upgrade.sh
HDK_TARGET=shrincsnet NODESRC=/path/to/shrincsnet bash examples/ddk/upgrade.sh
```

The [runner](upgrade.py) uses one isolated [regtest node](../../hdk/REGTEST.md) with P2MR active at height one. The old fixture constructs mutually exclusive signed CETs solely to check equivalence and simulate conflicting spends. It never represents an operational oracle. A fresh migration process receives only the three original public messages, saved contract ID, observed funding transaction and source transaction. It uses disposable fixture keys for the old participants, verifies the predecessor with DDK and negotiates the new agreement with a fresh DHC oracle. It receives no classical attestation, signed CET or refund. A separate recovery process reconstructs the approved archive and assembles the successor settlement.

Hashstone runs 14 HashCover cases across two funding plans and seven histories with DHC Verify in Hashstone mode. Historical SHRINCSnet runs all 28 cases across Typed and HashCover. Sixteen settle repayment, liquidation, default or refund on the DHC. Twelve exercise an ordinary competing old CET or refund, including a branch switch after opening disclosure. The node checks a timed successor before its deadline, at equal median time past and one second later. Each named exit is also rebuilt from a single-recipient claim. DHC Verify checks both signatures on the previous 2-of-2 input and any extra wallet input. The [portable check](upgrade-check.mjs) compares both client libraries with the Rust settlement. The runner writes a fresh local report to `examples/ddk/target/upgrade-results.json`.

In the measured run the old output occupied index 1. Spending it alone used 149 vB. Adding the 1,162 sat wallet input used 217 vB. Both plans preserved the 100,000 sat net payouts above. These sizes describe the synthetic fixtures. Quote the actual PSBT before authorizing a different move.

## Replay the public upgrade

This loan used fresh keys and faucet coins on the public SHRINCSnet custom signet. Both parties authorized the move with their original DLC funding keys. The original oracle signed the announcement at setup and never issued an attestation. The successor used a fresh hash oracle and Typed SHRINCS signatures.

| Block | Transaction | What to inspect | Fee in sats | vB |
| --- | --- | --- | ---: | ---: |
| 4125 | [DLC funding](https://mempool.shrincsnet.com/tx/600b192fd88a14366f2186b89f94c4d915447daedcafb72ccba5e1556b107d08) | Output 1 locks 102,028 sats in a 2-of-2 P2WSH script | 1,836 | 153 |
| 4126 | [Cooperative upgrade](https://mempool.shrincsnet.com/tx/aa3fdef09c10c172a99112495e228ddede540c20e97b6bff36ec9dab45ae3305) | The only input spends that output. Output 0 locks 101,000 sats in P2MR | 1,028 | 149 |
| 4127 | [DHC repayment](https://mempool.shrincsnet.com/tx/9e88e0596517f68d6f697a59b8e059217db0c22209b4e4e43a9e71a088090e27) | The witness supplies the opening for `repaid`. The borrower receives 100,000 sats | 1,000 | 437 |

The DLC’s 2,028-sat closing reserve covered both the upgrade and settlement fees. The borrower kept the full agreed payout. The outcome locktime was `1797372950` and the refund locktime was `1797460343` in both contracts.

From the repository root, run the [offline replay](tests/signet_upgrade.rs). It needs no node, wallet or signing keys.

```sh
cargo test --locked --manifest-path examples/ddk/Cargo.toml --test signet_upgrade -- --nocapture
```

DDK verifies the original Offer, Accept and Sign exchange and reconstructs the funding transaction. HDK checks the signed archive, both backup acknowledgments and both signatures on the upgrade. The replay compares the ordered outputs and locktimes for repayment, liquidation, default and refund. It reconstructs the exact mined repayment from both the full archive and a single-outcome claim.

You can also run [DHC Verify](../../dhc-verify/README.md) after building the clients. This checks the DHC against the saved policy and the original funding transaction. Use the Rust replay above to compare the original DLC messages and all alternative payouts.

```sh
cd examples/ddk/fixtures/signet-upgrade
node ../../../../dhc-verify/dist/dhc-verify.mjs --policy policy.json --require-terms --require-backups \
  --dlc-funding dlc.hex --funding upgrade.hex --receipt receipt.json --exit repayment.hex \
  archive.hdk borrower.ack lender.ack
```

The [public fixture](fixtures/signet-upgrade) includes the simulated parties’ signed messages and policy so readers can inspect the off-chain terms. In a real agreement, keep those records private and obtain approval pins independently. Offline replay checks internal consistency. It cannot establish block inclusion or oracle truth.

The exercise used a separate signet harness that checked the SHRINCSnet challenge on a dedicated node. The DLC transcript uses the signet genesis hash, which other signets share. The DHC retains the SDK’s experimental domain strings. The standard DDK import adapter still accepts only regtest.
