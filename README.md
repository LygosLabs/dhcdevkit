# DHC Dev Kit

Two parties can agree on a set of Bitcoin payouts, fund one output, and settle later even if one party goes offline. DHC Dev Kit is an experimental implementation of **Discreet Hash Contracts (DHCs)** using SHRINCS signatures and hash-based oracle commitments.

**Experimental regtest only.** New examples use HashCover on [Hashstone](hdk/REGTEST.md). The historical SHRINCSnet target also supports Typed contracts. Use disposable keys and test coins. The examples discard keys and depend on experimental consensus rules. Never send real funds to these scripts.

[Roadmap](ROADMAP.md) · [Contributing](CONTRIBUTING.md) · [Report a security concern](SECURITY.md) · [MIT License](LICENSE)

## Choose the node first

Set `HDK_TARGET=hashstone` for the Rust CLIs and select **Hashstone** in [DHC Verify](dhc-verify/README.md) or pass `--target hashstone`. The kit checks the contract, supplied predecessors and disclosed wallet paths. A bare P2MR address hides the scripts behind it. Derive payout and change scripts with a [compatible wallet](examples/shrincs-wallet/README.md) before signing.

Hashstone uses the HashCover profile (`0xc0`). It reserves Typed (`0xc2`) for upgrades, so the expected signature checks are absent there. Never fund a Typed output on Hashstone. Unrestricted offline readers remain available for historical files.

## How it works

1. An oracle signs a list of outcomes and a hash for each one. Both parties independently check the oracle key, event, payouts and time limits.
2. The parties exchange **Offer → Accept → Sign**, verify every pre-signed exit and acknowledge their backups before signing the funding transaction.
3. The oracle publishes the secret matching one hash. Anyone with that opening and the corresponding signed exit can assemble the settlement once eligible. The parties can also agree to update or close the contract together.

A unilateral oracle spend reveals the opening. Someone with the public announcement can link it to an outcome. See the [privacy experiments](research/privacy/README.md) for what observers can infer and which changes are still under study.

## See it on-chain

These transactions used test coins on the public SHRINCSnet custom signet. The loan events were simulated.

### Three sales, repayment and a late collection

This [funding output](https://mempool.shrincsnet.com/tx/8e36f9a5c6447197cf6a06bcc5781ba5721b8ef0d61a54e17ec06ddcdbfa44e9) locked 200,000 test sats in block 5852. The parties agreed to ten equal steps and three eligible buyers. Each sale spends the live loan output once. Output 0 holds the sold lot and output 1 keeps the remaining collateral locked. Follow output 1 down the table.

| Sale | Split transaction | Remaining collateral | Collection from output 0 |
| --- | --- | ---: | --- |
| 1 | [Split off 20,000 sats](https://mempool.shrincsnet.com/tx/43242e410770175c64011ccf70507dac7768efa1bc1be3fc8f5558d987c04587) | 180,000 sats | [North](https://mempool.shrincsnet.com/tx/1ff78787ac3ba1afd344cc3ef72ec8c4d62c59f7add8b7f063e34ad5e691aeb8) |
| 2 | [Split off 20,000 sats](https://mempool.shrincsnet.com/tx/7a003b5f807cf0fc027bc791270c92102273d788a2de67b11d56e32d5e057f47) | 160,000 sats | [West](https://mempool.shrincsnet.com/tx/2bd3d41e23e3ac4c77cba8d50447722677ca023eaadb9341365a08a4e444ff34) |
| 3 | [Split off 20,000 sats](https://mempool.shrincsnet.com/tx/8b14136fa57494600bec35c83b076786ebf8fda83c42781e8f2c8597dbbc467e) | 140,000 sats | [East, after repayment](https://mempool.shrincsnet.com/tx/e2b8cd33c5c701283796fa9facfb177a142cd9a765d6b4f15241b8dae18ae3a2) |

The [repayment](https://mempool.shrincsnet.com/tx/75cb3a44f6939418eb9df43433d56b35bf8b1a917c3288c57de226816afc7ce6) returned **138,800 sats** to the borrower. It confirmed in block 5854. East collected in block 5855. Each buyer received 17,600 sats after the 1,200-sat split fee and 1,200-sat collection fee. Repayment cost a further 1,200 sats. The buyer choice never changes the transaction ID used for the next step.

After [building the clients](#build-and-check-the-clients), open `dhc-verify/dist/dhc-verify.html`, select **Partial liquidation ladder** and click **Replay three sales and repayment**. The [standalone CLI](dhc-verify/README.md#verify-a-ladder-or-a-two-event-top-up) checks the same records with `bash dhc-verify/test/ladder/replay.sh --summary`. The [ladder guide](hdk/LADDER.md) compares fixed destinations with letting a registered buyer sign for its own lot.

### DLC to DHC upgrade

[Fund a DLC](https://mempool.shrincsnet.com/tx/600b192fd88a14366f2186b89f94c4d915447daedcafb72ccba5e1556b107d08) → [Upgrade to a DHC](https://mempool.shrincsnet.com/tx/aa3fdef09c10c172a99112495e228ddede540c20e97b6bff36ec9dab45ae3305) → [Release collateral on repayment](https://mempool.shrincsnet.com/tx/9e88e0596517f68d6f697a59b8e059217db0c22209b4e4e43a9e71a088090e27)

The borrower and lender spent the DLC’s 102,028-sat output directly into a 101,000-sat DHC. Their two signatures were enough for the move. They needed no extra deposit or attestation from the original oracle. The new contract preserved the payouts and Unix locktimes for all three outcomes and the refund. Once the new oracle published the opening for `repaid`, the settlement returned 100,000 sats to the borrower.

[Replay the upgrade](examples/ddk/README.md#replay-the-public-upgrade) to check the signed agreements and reproduce the mined repayment.

### Top-up and rollover

One [funding transaction in block 2296](https://mempool.shrincsnet.com/tx/0206a418ffc48bfbbdd97f85308da3e6264bf5e82a1941fd0b89ac2a6f85b06f) locked 55,000 sats for each of 17 loans in one batch. Follow two of those outputs through the next two blocks.

| Funding output | Block 2297 | Block 2298 |
| --- | --- | --- |
| HashCover (`vout 14`) | [Top up](https://mempool.shrincsnet.com/tx/356a363f5978476d57eafbe2fbd9aa55e0e77cc3b4525a29a10fcf0efe356831) from a 20,000-sat reserve, locking 74,343 sats after fees | [Release 73,881 sats on repayment](https://mempool.shrincsnet.com/tx/8ee356b13987f6a8457e11d53a2b27196cb822bc4d304bba3f39224589cbfed7) |
| Typed (`vout 8`) | [Roll over cooperatively](https://mempool.shrincsnet.com/tx/25ce29e6ce6516da62fbd2bc0e8a0f21aa4c6b10adb90d8e576c1b79f188ef88), locking 53,251 sats after fees | [Liquidate the new loan](https://mempool.shrincsnet.com/tx/51e248b5bea02d5e8ee9bc8c22e1b2555895f19aa998e0076b0ac56ec525d60e) in two payouts of 36,000 and 16,738 sats |

Compare three more liquidations using [Typed SHRINCS](https://mempool.shrincsnet.com/tx/79e46b944ead1e89e2104f284e7219de5e00652a7be66ed827308c6772c00a8d), [HashCover](https://mempool.shrincsnet.com/tx/d372806853d1c98627854bdebc25f7785edf59010933b9cd18411ea6e2f47e81) and [hybrid signatures](https://mempool.shrincsnet.com/tx/70542989a75cf833497e4d862985c3dffabf1a93ccc6883b5c1453ffd5ff20fa).

You can replay [the eight transactions from this batch](hdk/fixtures/mined-transactions.json) offline. The [replay check](hdk/evidence/replay.txt) verifies Merkle paths and signatures. It does not check block inclusion.

```sh
cargo run --locked --manifest-path hdk/Cargo.toml --bin hdk -- replay
```

## Run an exchange

From the repository root with a current stable Rust toolchain, run the [restartable exchange](hdk/examples/exchange.rs). It works without a wallet service or Bitcoin node.

```sh
cargo run --locked --manifest-path hdk/Cargo.toml --no-default-features --example exchange
```

To see the same synthetic agreement run through DDK and HDK with a shared wallet signer, run the [comparison](examples/ddk/README.md).

```sh
cargo run --locked --manifest-path examples/ddk/Cargo.toml --example parallel_loan
```

Already have a funded DLC in a test environment? Try the [cooperative upgrade](hdk/UPGRADE.md). The two original funding keys authorize one transaction. Both parties approve the new oracle, and the adapter checks that every payout and Unix locktime carries over.

## Find your entry point

| To work on | Start with |
| --- | --- |
| Contracts, signing, oracles and command-line tools | [Rust SDK](hdk/README.md) · [Design](hdk/DESIGN.md) · [API migration](hdk/MIGRATION.md) |
| Upgrade a funded DLC with both original keys | [Cooperative upgrade](hdk/UPGRADE.md) · [DDK adapter](hdk-ddk/README.md) · [Regtest rehearsal](examples/ddk/README.md#exercise-a-cooperative-upgrade) |
| Sell fixed lots while keeping the rest locked | [Ladder SDK and signing costs](hdk/LADDER.md) · [Mined tests](tests/ladder/README.md) · [Fee experiments](research/fees/README.md) |
| Preserve old payouts during an unconfirmed top-up | [Two-event top-up](hdk/DISJOINT.md) · [Exclusive oracle decisions](dhc-oracle/README.md#http-contract) |
| Peer messages and restart recovery | [Wire format](hdk/WIRE.md) · [Exchange](hdk/EXCHANGE.md) · [Backups](hdk/RECOVERY.md) |
| Local peer communication and persistence | [SQLite exchange and authenticated Unix sockets](dhc-peer/README.md) |
| Oracle service and reference inputs | [PostgreSQL oracle](dhc-oracle/README.md) · [BTC-USD minute close](examples/price-feed/README.md) · [One DDK and DHC decision](examples/dual-oracle/README.md) |
| Wallet sync and chain reorganizations | [BDK adapter](hdk-bdk/README.md) · [Live RPC sync](examples/node-sync/README.md) · [Tracker](hdk/TRACKER.md) |
| Signing with the experimental P2MR wallet | [Hashstone wallet and historical BDK round trip](examples/shrincs-wallet/README.md) |
| Browser and Node integration | [TypeScript codecs](hdk-js/README.md) · [Rust WebAssembly verifier](hdk-wasm/README.md) |
| Independent terms, oracle and payout review | [DHC Verify](dhc-verify/README.md) · [Rust review API](hdk/REVIEW.md) · [Read-only node checks](dhc-verify/chain/README.md) |
| What an observer can learn | [Witness privacy and experiments](research/privacy/README.md) |
| Recovering a payout from a backup or recipient claim | [Recovery desk](hdk-desk/README.md) · [Claims](hdk/CLAIMS.md) |
| Regtest experiments | [Node setup](hdk/REGTEST.md) · [Spend recovery](tests/node/README.md) · [Cooperative signing](hdk-joint-lab/README.md) |

The libraries and applications share this checkout. Each crate or application keeps its own manifest and lockfile. The Rust SDK (HDK) builds independently and is imported as `hdk`.

## Build and check the clients

On Linux, install stable Rust with rustup, Clang, LLVM, Python 3.11 or newer, Node.js 22 or newer with npm, and pnpm 10. Run these commands from the repository root.

```sh
rustup target add wasm32-unknown-unknown
./scripts/check.sh
```

The [check script](scripts/check.sh) builds the native tools, runs the Rust suites, compiles the verifier to WebAssembly and checks the TypeScript and browser clients against the Rust implementation. With dependencies already cached, run `CARGO_NET_OFFLINE=true ./scripts/check.sh`. The node experiments are separate.

Open `dhc-verify/dist/dhc-verify.html` locally and choose **Follow the exchange**. Try changing the trusted oracle. The original signature still verifies, but the key no longer matches your policy. For a recovery walkthrough, open `hdk-desk/dist/recovery-desk.html`.

Use independently obtained terms, oracle keys and funding evidence when reviewing an agreement. An offline match cannot establish the truth of an oracle decision or whether the collateral is still unspent.

## Test the integrations

Run these from the repository root after the client build. Each command uses disposable fixtures. Keep Python assertions enabled.

| Command | What it checks | Additional requirements |
| --- | --- | --- |
| `./scripts/check-service.sh` | Concurrent oracle writers, process restart, a recorded price, matching DDK and DHC evidence and a full peer exchange reviewed against the service | Linux, Docker with a cached `postgres:17` image, OpenSSL and curl |
| `./scripts/check-privacy.sh` | Hash-only models, signature positions, alternate commitments and local signed witnesses | GNU patch |
| `NODESRC=/path/to/hashstone ./scripts/regtest.sh` | Funding, DLC upgrades, two-event top-ups, partial liquidations, fee sponsorship, settlement, wallet signatures, witness changes, reorgs and private-tag spends | [Built experimental node](hdk/REGTEST.md), Python 3.14 and the pinned BDK fork dependencies |

The [verification workflow](.github/workflows/verify.yml) runs the client, service and privacy checks on pull requests and pushes to main. On main and manual runs it also builds pinned Hashstone and historical SHRINCSnet nodes and runs isolated regtests on each. Its `dhc-verify-<commit>` artifact contains the self-contained HTML and CLI, the license, third-party notices and SHA-256 checksums. Use a trusted build of the expected revision. A checksum from the same download detects corruption but cannot authenticate the source.

The oracle example assumes one trusted database and unencrypted test keys. The peer example authenticates processes on one Linux host. The forked BDK signer and the upstream BDK sync example are separate experiments. None of these tools enables the experimental spending rules on Bitcoin mainnet.

## License

DHC Dev Kit is available under the [MIT License](LICENSE). Dependencies retain their own licenses. The offline tools include the [WebAssembly dependency notices](hdk-wasm/THIRD_PARTY_NOTICES.txt). Keep these notices with any copies of the standalone builds, including earlier snapshots.
