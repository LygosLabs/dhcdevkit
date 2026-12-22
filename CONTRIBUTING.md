# Contributing to DHC Dev Kit

A clearer example, a reproducible bug report or a small test can all help. Browse the [roadmap](ROADMAP.md) for open questions. The project uses the [MIT License](LICENSE).

**Experimental regtest only.** Follow the [node selection guide](hdk/REGTEST.md) for Hashstone and legacy SHRINCSnet. Use synthetic data, disposable keys and test coins. Keep real keys, wallet files and private agreements out of issues and pull requests. Follow [SECURITY.md](SECURITY.md) for sensitive reports.

## Try the exchange

From the repository root on Linux with stable Rust, run the [two-peer example](hdk/examples/exchange.rs). The first build may download dependencies. You can run it without a Bitcoin node, wallet or database.

```sh
cargo run --locked --manifest-path hdk/Cargo.toml --no-default-features --example exchange
```

Look for `Both peers verified both backups`. The example stops at an unsigned funding transaction and broadcasts nothing.

## Pick a small change

- Walk through [independent review](hdk/REVIEW.md) with just one backup acknowledgment. Document how to tell which peer still needs to respond.
- Add a case to the [upgrade tests](examples/ddk/tests/upgrade.rs) where an extra fee input returns change. Check that every outcome and refund keeps the original payout scripts in order, exact satoshi amounts and exact locktime.

Run the upgrade tests from the repository root without a node.

```sh
cargo test --locked --manifest-path examples/ddk/Cargo.toml --test upgrade
```

## Check and share your work

For broader changes, follow the [setup instructions](README.md) and run [`./scripts/check.sh`](scripts/check.sh). The [pull request workflow](.github/workflows/verify.yml) also runs [oracle service checks](scripts/check-service.sh) and [privacy experiments](scripts/check-privacy.sh). The [node tests](scripts/regtest.sh) run on pushes to `main` and manual workflow runs. See [node setup](hdk/REGTEST.md) to run them locally.

For a bug, include the revision, a minimal synthetic example, the command you ran and the expected and actual results. In a pull request, explain what changed, how you checked it and any checks you couldn't run. For protocol changes, describe how existing [wire messages](hdk/WIRE.md) and saved backups would behave.
