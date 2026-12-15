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
NODESRC=/path/to/shrincsnet bash examples/ddk/upgrade.sh
```

The [runner](upgrade.py) uses one isolated node with both experimental rules active at height one. The old fixture constructs mutually exclusive signed CETs solely to check equivalence and simulate conflicting spends. It never represents an operational oracle. A fresh migration process receives only the three original public messages, saved contract ID, observed funding transaction and source transaction. It uses disposable fixture keys for the old participants, verifies the predecessor with DDK and negotiates the new agreement with a fresh DHC oracle. It receives no classical attestation, signed CET or refund. A separate recovery process reconstructs the approved archive and assembles the successor settlement.

The 28 cases combine Typed and HashCover with two funding plans and seven possible histories. Sixteen settle repayment, liquidation, default or refund on the DHC. Twelve exercise an ordinary competing old CET or refund, including a branch switch after opening disclosure. The node checks a timed successor before its deadline, at equal median time past and one second later. Each named exit is also rebuilt from a single-recipient claim. DHC Verify checks both signatures on the previous 2-of-2 input and any extra wallet input. The [portable check](upgrade-check.mjs) compares both client libraries with the Rust settlement. The runner writes a fresh local report to `examples/ddk/target/upgrade-results.json`.

In the measured run the old output occupied index 1. Spending it alone used 149 vB. Adding the 1,162 sat wallet input used 217 vB. Both plans preserved the 100,000 sat net payouts above. These sizes describe the synthetic fixtures. Quote the actual PSBT before authorizing a different move.
