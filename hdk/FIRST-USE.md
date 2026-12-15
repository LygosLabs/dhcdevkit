# Short signatures on wallet and cooperative spends

A loan can consume all its collateral once and still require more than one signature. For example, a lender that preapproves two possible top-ups signs **two distinct updates**. A borrower who changes the amount after a signing attempt needs another approval even if the first transaction never reached a node. Count the messages the device signs, including messages that stay off chain.

## Which state belongs where?

| Job | Data to keep | What happens after restart |
| --- | --- | --- |
| Sign the menu of exits | Use a fresh exit key per party. One stateful batch assigns one position per exit. Save the resulting signatures and exact approved offer. | Reuse saved bytes. If a batch fails, negotiate a fresh contract and exit keys before funding. |
| Settle a funded loan | Each party keeps a full verified archive and independently approved ID. The observer supplies the collateral coin. | Reassemble from the archive and receipt. Neither party signs again. |
| Approve a joint update, joint close or wallet spend | Use an independent identity for each role and contract or coin. Stateless signing is the default. | Restore the signer from its private backup and expected public key. A previously saved valid signature can still be reused for its exact request. |
| Collect oracle evidence | Keep the original announcement and durable decisions. The attester protects its independent derivation secret. | Replaying a decision returns the same opening. Do not release a different one for the same event. |

## Opt in on a device that can guarantee one live signer

Enable the Rust feature `first-use` to generate fresh identities with [FirstUse](src/signing/first_use.rs). Verification, fee quotes and stateless restoration work without this feature.

1. Call `FirstUse::create` with a callback that durably and privately saves the supplied 48-byte seed and public key. Anchor the expected public key independently. If storage fails, abandon that identity. The SDK cannot test your storage guarantees.
2. Use `key.public_key()` as a wallet or joint public key. Sign a backup acknowledgment with `key.stateless()`. An acknowledgment cannot consume the one short approval.
3. Review the exact transaction. Construct a wallet request with `VerifiedContract::payout_input_request` or a joint update with `VerifiedContract::splice_input_request`. Use `key.sign(request)` to apply it. For external handoff, call `key.approve(&request)`, persist the returned signature before transmission, then use `complete_spend` on an independently reconstructed request.
4. The live object retires its short signing slot before it invokes SHRINCS. A retry for the same context and digest gets the cached signature. A different digest returns `Retired`. Review a replacement separately and use a stateless response if you approve it.
5. On restart call `StatelessKey::restore(&seed, expected_public_key)`. Both depth-zero ordinary keys and depth-one first-use identities are supported. Recovery always returns a stateless signer. Never use an exit signing seed here.

A mutex serializes concurrent threads sharing one object. A cloned VM, forked process or restored snapshot can duplicate the live state. Use ordinary stateless signing if the environment permits that. The examples have no HSM or production backup service.

## Estimate before committing the fee

`VerifiedContract::estimate_funding_paths` takes one [InputPath](src/contract/funding.rs) per input in order. For a payout supply the two wallet public keys, profile and intended signing mode. For a splice supply the verified previous contract and each party's intended mode. HDK reconstructs the payout scripts and checks the predecessor coins. For P2WPKH and Taproot key-path inputs use `NativeWallet`. A compact archive requires `resolve_funding` with independently observed input information on each restore.

The result includes `planned` and `stateless` weights. They describe two alternatives for the same transaction body. The latter assumes every SHRINCS response must be recreated after a restart. The SDK cannot know which signing slots remain usable. The simpler `estimate_funding_weight` assumes each unlisted P2MR input is a wallet, so omitting a predecessor can underquote a joint spend.

With partial approvals in hand, call `estimate_approved_funding_weight` with the PSBT and every predecessor. This counts the short signatures that verify, and budgets full length for missing signatures. Retain the exact PSBT to keep those savings. Check the completed transaction with `verify_signed_funding` and check the input coins independently.

A short response uses 548 bytes and a stateless response uses 5,777. Each replacement saves 5,229 weight units. Round once per transaction. When sponsoring a package add the rounded sizes of the parent and child. A larger witness can lower the fee rate even though the fixed fee and transaction ID stay unchanged. See [CPFP policy](FEES.md) for the anchor, change, relay and replacement constraints.
