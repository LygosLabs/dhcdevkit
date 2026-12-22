# Fund a contract and spend its payout with SHRINCS

The default wallet uses HDK's HashCover scripts on Hashstone. The separate SHRINCSnet example uses the pinned BDK fork. Both use disposable keys, one simulated oracle and two participants in a single process. **Use test coins only.** Signing keys and state are discarded on exit.

## Run without a node

From this directory with stable Rust, run the default example against a synthetic source transaction.

```sh
cargo fetch --locked
cargo run --release --locked --offline
```

The [Hashstone wallet](src/main.rs) checks its target before deriving a P2MR receiving script from two distinct SHRINCS keys. It matches that exact script in the source transaction. A P2MR root alone cannot tell a sender which leaves the recipient controls.

1. The wallet contributes 110,000 sats. The [shared contract](src/lib.rs) locks 100,000 sats with two possible outcomes. Both outcomes use locally constructed payout scripts. The example verifies both participants' signatures and binds the contract to the selected target before creating the funding PSBT.
2. A request to sign with the Typed profile must fail. The primary key signs the HashCover input with explicit `SIGHASH_ALL`. The wallet verifies the proof and signature against the source output. HDK's finalized funding bytes must match PSBT extraction exactly. Changing one signature bit preserves the txid and must fail verification.
3. The simulated oracle opens `paid`. The wallet checks the 90,000 sat payout against its original script and signs a new PSBT with the **backup key**. It verifies the second leaf with `wallet::verified_payout` before extracting the sweep. The sweep returns 89,000 sats to the same disposable script.

## Run on a disposable node

Follow the [node build instructions](../../hdk/REGTEST.md) and set `NODESRC` to the matching built source tree. Fetch dependencies as above. The runner builds offline.

```sh
HDK_TARGET=hashstone bash regtest.sh
```

Hashstone is the default. This case runs with only `-testactivationheight=p2mr@1`, on either the [SHRINCS build](https://github.com/bitcoin-hashcover/bitcoin/tree/4c336d64cf471d601f71f3a977fc706adaaaac28) or the [build with P-521 active](https://github.com/bitcoin-hashcover/bitcoin/tree/fc7e394785c2c70f05c30cbb8a4d0d2d11cdb748). Both exercise SHRINCS exclusively.

The runner starts an isolated regtest node with port seed 3801, networking disabled and standard policy enforced. MiniWallet supplies the source coin. The node must reject the altered signature and mine the exact funding, settlement and sweep bytes. The test checks each spent outpoint, witness leaf version and amount, then confirms the final unspent output. On Hashstone the two wallet spends must reveal different leaves.

## Legacy SHRINCSnet BDK case

Use the [SHRINCSnet node](https://github.com/shrincsnet/bitcoin-dev/tree/52785a92f5cbfa7af4be66354b151d7717b0b38f) for this case. Set `NODESRC` to that tree before the second command. The runner also activates `hashcover@1` here.

```sh
cargo run --release --locked --offline --features shrincsnet --bin shrincsnet-bdk
HDK_TARGET=shrincsnet bash regtest.sh
```

The [legacy binary](src/bin/shrincsnet.rs) uses the [BDK fork](https://github.com/shrincsnet/bdk-dev/tree/6c7e049a3416cc3ff1b635511419d62daefa0aec) and its [miniscript fork](https://github.com/shrincsnet/rust-miniscript-dev/tree/5365f5e14b8cd98ed564e226441faf93ed03565c). BDK tracks the coins, supplies the descriptor proof, signs and finalizes both wallet spends using a temporary signer state directory. Its descriptor repeats one Typed leaf. The example checks that the verified funding input passes SHRINCSnet rules and fails HDK's Hashstone target check. Hashstone reserves leaf version `0xc2` for upgrades. A successful deposit to this descriptor would give no assurance that its intended conditions are enforced.

The examples omit chain synchronization, durable backup approvals, key recovery, P-521 signing and public relay.
