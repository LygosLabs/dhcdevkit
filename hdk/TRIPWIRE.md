# Two wallet secrets for one Hashstone loan

**Experimental regtest only.** The borrower and lender can each decline the classical settlement path while keeping the pre-signed DHC payment available. This choice must be built into the funding output. An existing loan needs a new output to adopt it.

For example, a borrower repays and the oracle publishes the repayment opening. If the lender is offline or either party has stopped authorizing elliptic-curve spends, the borrower can recover with the saved repayment claim and the opening. The lender needs no new signature from the borrower to collect an authorized liquidation either.

```text
One P2MR collateral output
├── DLC          two wallet secrets + two Schnorr signatures
├── Repayment    repayment opening  + two pre-signed SHRINCS signatures
└── Liquidation  liquidation opening + two pre-signed SHRINCS signatures
```

For a given outcome, both paths pay the same scripts and amounts with the same fee and transaction ID. The witnesses differ. The [two-outcome example](../examples/paired-paths/README.md#two-wallet-secrets) pays 990,000 test sats from a 1,000,000 sat loan. Its gated DLC spend uses 188 vB and its DHC spend uses 438 vB. A larger outcome menu or split payout can change these sizes.

## What the wallets control

Each party generates a random 32-byte secret and shares only its SHA-256 hash. The classical leaf checks both hashes before checking both signatures. The node enforces those checks. Each wallet decides locally whether to release its secret. A risk alert can tell either wallet to stop. No shared alert service or network vote is required.

**Disclosure is irreversible.** Treat a preimage sent to a peer as public. Once both preimages are available, a wallet cannot disable that branch by deleting local state, even if a transaction drops from the mempool or a block is reorganized. A failure of elliptic-curve signatures during that interval remains a risk. If the borrower discloses first, the lender can complete disclosure even if the borrower later changes their mind. Use fresh keys and secrets for each output, including replacements. Never fund the same output script twice. See the [hashlock disclosure example in BIP 199](https://bips.dev/199/).

The DHC witness reveals its oracle opening. The DLC witness reveals the two independent wallet secrets. Anyone with a matching DHC claim and opening can race the DLC broadcast for the same payout. No wallet can promise which witness confirms.

## Rust workflow

Use [`hdk::contract::tripwire`](src/contract/tripwire.rs). The [running example](../examples/paired-paths/src/tripwire.rs) models two devices in one process. The [integration tests](tests/tripwire.rs) also cover a two-recipient liquidation.

1. Each wallet creates a `Secret::fresh()`, a dedicated `ExitSigner` and an independent DLC signing key. Exchange `Party` values containing the public keys and `Secret::commitment()`. Keep each secret on its originating device.
2. Independently check the event, oracle identities, identical outcome menus, funding coins, change, payout scripts and amounts. Authenticate the DLC announcement separately and set `dlc_announcement_sha256` to SHA-256 of its exact TLV bytes. Approve and save `PairedOffer::id()` locally. The ID commits to both wallets' public material and the complete terms in a separate domain.
3. Call `PairedOffer::prepare(approved)` on each device. Bind each local secret to the plan and role with `Secret::bind`. Review the funding transaction. Create and verify DLC adaptor signatures externally over `dlc_sighash(label)` for each outcome. Call `sign_fallbacks` once per signer and exchange the two batches. Each participant calls `verify(borrower, lender)` to check all DHC signatures.
4. Before authorizing funding, both parties save each `VerifiedPair::claim(label)`, agree on its SHA-256 digest over authenticated channels and test recovery. Store the claim bytes and trusted digest independently. Check that the wallet signs the exact agreed funding transaction. Monitor output zero for confirmation and competing spends.
5. For a classical spend, each wallet independently calls `request_release` with the DHC receipt and completed DLC signatures in borrower then lender order. This additional wallet check requires a matching DHC opening off chain. Inspect the payout and apply the current local policy before calling `WalletGate::disclose`. With both disclosures, `ReleaseRequest::complete` returns the signed transaction.
6. To withhold, skip disclosure. To retire a gate, drop it. To settle via DHC, pass the saved claim bytes, trusted digest and independently observed coin to [`Claim::open`](CLAIMS.md), then call `settle` with the receipt. This path needs neither wallet secret, DLC signature nor live counterparty. The recipient still needs its payout key to spend the proceeds.

## Boundaries

The paired agreement supports immediate named outcomes and one DHC oracle. It has no joint update leaf, timed refund, v1 exchange or paired archive. Existing HDK v1 agreements and backups are unchanged. The fallback files use the regular HDKC format. A single claim verifies one payout and cannot authenticate all alternative branches. DHC Verify does not review the entire paired agreement.

The SDK verifies the DHC announcement, fallback signatures and completed Schnorr signatures. The external DLC implementation must check its own oracle announcement, adaptor signatures and correspondence to the approved DHC event. The caller supplies chain evidence, verifies wallet destinations and manages backups. The example uses a simulated dual oracle, disposable keys and in-memory gates. Losing a gate, including on process restart, leaves DHC recovery available. This experiment provides no secure storage, rollback protection, automatic alert feed or guarantee against an undetected break.

## Proposal compatibility

The tested [Hashstone](https://delvingbitcoin.org/t/hashstone-hashcover-p-521/3835) layout uses ordinary secp256k1 checks and dedicated SHRINCS opcodes in HashCover leaves. The policy needs no separate consensus tripwire.

[Waystone](https://delvingbitcoin.org/t/waystone-bitcoin-cryptography-upgrade-proposal/3789) also allows hashlocks and SHRINCS. Its P2MR signature rules exclude standalone secp256k1 even with added hashlocks. A port could gate a P-521 or supported hybrid path and use the proposal's prefixed SHRINCS checks for the fallback. That requires a compatible DLC signing and verification flow. Neither Hashstone node run tests Waystone.
