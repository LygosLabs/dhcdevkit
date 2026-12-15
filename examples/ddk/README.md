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

[The paired functions](src/lib.rs) show where to check an agreement, request a funding signature and complete a wallet response. [The full flow](src/parallel_loan.rs) compares DDK 2.0.0-rc.11 with the local HDK crate. Only this example depends on DDK.

Compare the locked amount, change, fees, locktimes and settlement witnesses in the output. DDK uses adaptor signatures and a time-based refund in this example. HDK uses hash openings, explicit fees and a block-height timeout. The HDK flow saves signed replies across a restart and verifies both backup acknowledgments before funding. Each protocol requires its own messages and oracle data.
