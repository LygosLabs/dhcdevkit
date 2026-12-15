# DHC Dev Kit

DHC Dev Kit lets two parties agree on Bitcoin payouts before they fund a **Discreet Hash Contract (DHC)**. They exchange **Offer → Accept → Sign**, verify the signed exits and acknowledge their backups. Once the chosen oracle reveals a matching opening, anyone with the corresponding signed exit can assemble the settlement. The parties can also cooperate to update or close the contract.

**Experimental SHRINCSnet regtest only.** Use synthetic keys and test coins. The examples discard keys. The scripts depend on experimental consensus rules. No license has been selected.

## Run an exchange

From the repository root with a current stable Rust toolchain, run the [restartable exchange](hdk/examples/exchange.rs). It works without a wallet service or Bitcoin node.

```sh
cargo run --locked --manifest-path hdk/Cargo.toml --no-default-features --example exchange
```

To see the same synthetic agreement run through DDK and HDK with a shared wallet signer, run the [comparison](examples/ddk/README.md).

```sh
cargo run --locked --manifest-path examples/ddk/Cargo.toml --example parallel_loan
```

## Find your entry point

| To work on | Start with |
| --- | --- |
| Contracts, signing, oracles and command-line tools | [Rust SDK](hdk/README.md) · [Design](hdk/DESIGN.md) · [API migration](hdk/MIGRATION.md) |
| Peer messages and restart recovery | [Wire format](hdk/WIRE.md) · [Exchange](hdk/EXCHANGE.md) · [Backups](hdk/RECOVERY.md) |
| Wallet sync and chain reorganizations | [BDK adapter](hdk-bdk/README.md) · [Tracker](hdk/TRACKER.md) |
| Browser and Node integration | [TypeScript codecs](hdk-js/README.md) · [Rust WebAssembly verifier](hdk-wasm/README.md) |
| Independent terms, oracle and payout review | [HDK Verify](hdk-verify/README.md) · [Rust review API](hdk/REVIEW.md) |
| Recovering a payout from a backup or recipient claim | [Recovery desk](hdk-desk/README.md) · [Claims](hdk/CLAIMS.md) |
| Regtest experiments | [Node setup](hdk/REGTEST.md) · [Spend recovery](tests/node/README.md) · [Cooperative signing](hdk-joint-lab/README.md) |

The libraries and applications share this checkout. Each crate or application keeps its own manifest and lockfile. The Rust SDK (HDK) builds independently and is imported as `hdk`.

## Build and check the clients

On Linux, install stable Rust with rustup, Clang, LLVM, Python 3, Node.js 22 or newer with npm, and pnpm 10. Run these commands from the repository root.

```sh
rustup target add wasm32-unknown-unknown
./scripts/check.sh
```

The [check script](scripts/check.sh) builds the native tools, runs the Rust suites, compiles the verifier to WebAssembly and checks the TypeScript and browser clients against the Rust implementation. With dependencies already cached, run `CARGO_NET_OFFLINE=true ./scripts/check.sh`. The node experiments are separate.

Open `hdk-verify/dist/hdk-verify.html` locally and choose **Follow the exchange**. Try changing the trusted oracle. The original signature still verifies, but the key no longer matches your policy. For a recovery walkthrough, open `hdk-desk/dist/recovery-desk.html`.

Use independently obtained terms, oracle keys and funding evidence when reviewing an agreement. An offline match cannot establish the truth of an oracle decision or whether the collateral is still unspent.
