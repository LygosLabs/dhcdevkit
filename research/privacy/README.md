# What can a third party learn from a DHC spend?

**We can remove the exposed offer ID and make signing positions less informative without another trusted party or lattice cryptography.** None of the tested changes hides an ordinary unilateral oracle exit from someone with the public announcement.

We assumed a borrower or lender may disappear after funding. The other side must still be able to settle from its own backup and the public oracle response. Neither a watchtower nor a second private response from the oracle is available.

## What the tests established

| Question | Result | Evidence |
| --- | --- | --- |
| Can someone with only the offer ID find a spend? | In v1 the literal ID is pushed and dropped in every contract script, including cooperative closes. A private 32-byte tag in its place removed this direct match without increasing script length. | [Six mined spends across both profiles](leaf-tags/README.md) |
| Can a timeout reveal an event without an opening? | Yes, in our fixtures. The witness exposes enough information to reconstruct candidate sibling scripts and compare their hashes with the Merkle path. Secret per-leaf tags disrupted this test. | [Offline observer results](metadata/REPORT.md) |
| Can signature positions leak the chosen outcome? | Both stateful signers normally use the same position in sorted outcome order. Independent permutations broke that correspondence in the v1 prototype. Signature lengths still reveal the tree depth. | [Real SHRINCS signatures and unmodified HDK verification](metadata/README.md) |
| Can the parties settle without putting an opening on chain? | Yes, if both cooperate. A joint close can pay the same outputs. It uses different signatures and a different witness. Either party with a valid unilateral exit can still publish that exit. | [Mined transactions](leaf-tags/README.md) |
| Can a unilateral payout hide its public hashlock? | No for the current script. It reveals the opening and the announced digest. The tag experiment retained both on both profiles. | [Script construction](../../hdk/src/contract/events.rs) and [hash-only models](hash-only/README.md) |

The [P2MR proposal](https://bips.dev/360/#specification) commits to a script tree at funding. Spending reveals the selected script, stack arguments and a Merkle proof. A witness can therefore leak information about another leaf even though its full script never appears on chain. A party with the funding outpoint can follow its spend regardless of tags. Amounts, timing, reused scripts, change and the transaction graph remain visible. A unique public announcement can identify a specific event and outcome. A shared announcement alone does not identify a particular borrower.

## Recommended order

1. **Keep v1 readable.** Use fresh payout scripts when practical and limit distribution of full archives. A recipient claim reduces off-chain disclosure. It produces the same unilateral transaction. Avoid reusing the same wallet graph across independent contracts where fees permit.
2. **Test signer-only changes first.** Give each signer an independent, private permutation of one-use positions while preserving the exact order of returned signatures. Commit the completed reply before sending it. Never retry an interrupted batch with the same stateful key. This experiment verified v1 acceptance and unchanged transaction weight. Production signers and recovery flows still need independent review.
3. **Keep private tags versioned.** A new output root changes the funding transaction and all pre-signed exits. A real protocol must bind the private salt during negotiation, back it up and restore it from an independent copy. A single-recipient claim should omit the salt. The [mined patch](leaf-tags/tags.patch) uses one process per contract. The [metadata study](metadata/REPORT.md) also explores different layouts, tagless joint leaves and per-leaf keys offline. These are separate experiments.
4. **Keep the public unilateral exit.** Prefer a cooperative close when both parties agree and disclosure matters. [Alternative constructions](alternatives/README.md) change cryptographic or operational assumptions. We found no practical replacement meeting all the constraints.

No SDK signing defaults, consensus rules, exchange frames, funded contracts or servicing policies change here. The results are experimental. From the repository root, run `./scripts/check-privacy.sh` after `./scripts/check.sh`. With a built SHRINCSnet tree, run `NODESRC=/path/to/checkout ./research/privacy/leaf-tags/run.sh --regtest`.
