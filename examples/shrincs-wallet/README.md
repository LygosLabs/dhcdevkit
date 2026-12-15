# Fund and settle an HDK contract with the SHRINCSnet BDK fork

Run from this directory with a current stable Rust toolchain. The first build fetches the pinned public dependencies. Subsequent runs can use Cargo’s `--offline` option.

```sh
cargo fmt --check
cargo clippy --release --locked -- -D warnings
cargo run --release --locked
```

The default run uses a synthetic source transaction. All keys are fresh, the participants and oracle run in one process, and the signer uses a temporary state directory. Never send real coins to these scripts. The example discards the keys and signing state on exit.

## What crosses the wallet boundary

1. BDK recognizes 110,000 sats sent to its `p2mr::shrincs_descriptor`. HDK uses that outpoint and output in a two-outcome offer, verifies both participants’ signatures and builds the funding PSBT for 100,000 sats of collateral.
2. BDK supplies the descriptor proof with `Wallet::get_psbt_input` and signs the HDK transaction with `p2mr::sign_pqc`. The example checks the prevout, preserves explicit `SIGHASH_ALL` and verifies the finalized PQC input. HDK independently finalizes the signed PSBT. Its serialized transaction must match BDK’s extraction byte for byte. Flipping one signature bit leaves the txid unchanged and must fail HDK verification.
3. The simulated oracle opens `paid`. BDK recognizes the 90,000 sat HDK payout, builds a new PSBT and signs a spend returning 89,000 sats to the same test script.

## Check on a disposable node

Follow the [Linux node build instructions](../../hdk/REGTEST.md) through the `bitcoind` build at [52785a9](https://github.com/shrincsnet/bitcoin-dev/tree/52785a92f5cbfa7af4be66354b151d7717b0b38f). Keep `NODESRC` set to the absolute path of that tree. From this example directory run `./regtest.sh` with Python assertions enabled.

The runner reads the upstream test framework and build configuration. It starts one clean regtest node with port seed 3719, activates P2MR and HashCover at height one and disables nonstandard transactions. MiniWallet supplies the initial coins. The node must reject the modified signature, accept all three valid transactions, return their exact bytes from mined blocks and report the final unspent output. Fresh keys give different transaction IDs on every run.

## Compatibility and scope

[BDK feat/p2mr at 6c7e049](https://github.com/shrincsnet/bdk-dev/tree/6c7e049a3416cc3ff1b635511419d62daefa0aec) depends on [the P2MR miniscript fork at 5365f5e](https://github.com/shrincsnet/rust-miniscript-dev/tree/5365f5e14b8cd98ed564e226441faf93ed03565c). Cargo only applies patches from the root manifest, so this standalone package pins both revisions and keeps the patch local. The lockfile resolves one `bitcoin 0.32.102` for BDK and HDK. Their separate SHRINCS implementations interoperate through the typed witness.

This checks a two-leaf SHRINCS-only descriptor (the same leaf twice), one input and a typed contract. The wallet ingests transactions directly without chain synchronization. The demo omits durable backup approvals, key recovery, hybrid signatures, P-521 spends and live network operation.
