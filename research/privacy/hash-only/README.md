# Testing the public opening constraint

Can the winner spend after a public oracle decision without the other party, a monitoring service or a second message from the oracle? Can that spend also hide the event from someone who reads both the chain and the public announcements?

For the [current oracle branch](../../../hdk/src/contract/events.rs), the answer to the second question is **no**. A single-oracle exit requires the witness item whose SHA-256 digest equals the commitment in the selected leaf. An observer can make the same comparison. A quorum exposes the selected leaf’s commitments and which slots opened. Numeric contracts reveal the selected prefix, which can cover many prices.

## Scope of the argument

This is a direct property of the current script and a finite set of variants. We have no impossibility proof covering arbitrary protocols, hash-based signatures or proofs. The observer knows the public bulletin and sees a full witness. A successful search links a deposit to a candidate announcement. A unique match within a small fixture set says little about anonymity in a larger population. Neither a match nor a failed search establishes the parties’ identities.

The Python model exercises four intuitive changes.

* Applying another public hash to an already public commitment can leave the witness available before release. When a hidden earlier link of a hash chain is required, the observer can also follow the chain forward.
* A salt known to the parties does not let them compute a commitment to an unknown opening with an arbitrary secret suffix. If the proposed witness can be computed using only the public digest and information already held by the spender, it cannot enforce waiting for the oracle.
* Publishing an outcome-specific verification key as an alternative gate exposes another public identifier when the same key occurs in the script.
* A toy Merkle-puzzle exchange illustrates poor scaling for a particular hash-only key agreement proposal. [Barak and Mahmoody](https://arxiv.org/abs/0801.3669) bound random-oracle queries in that model. The paper does not give a general lower bound on announcement bytes or a theorem about Bitcoin scripts. The example's 256 GiB estimate assumes 2^32 puzzles of 64 bytes each. It is specific to that encoding.

## Tested variants

| Variant | Effect in the model | Additional requirement |
| --- | --- | --- |
| C1, private per-leaf tags and independent permutations | Hides the raw offer ID and disrupts the tested timeout sibling match. Oracle exits remain directly recognizable. | Private entropy, agreed reconstruction and backup of the tag inputs. No new party. |
| C2, time-delayed settlement with a challenge window | Unchallenged settlement omits the opening. A challenge reveals it. | A monitoring party must act in time and the oracle must publish before a deadline. This fails the offline requirement. |
| C3, private per-contract openings | An outside observer with only the public bulletin fails to match the opening. The oracle can match it. | Private registration and delivery let the oracle selectively withhold a response. This fails the public-bulletin requirement. |

A cooperative close can avoid an oracle witness, but requires two willing signers. Even an unused claim can identify the funding outpoint. None of these models hides the UTXO graph, timing, output values or payout reuse.

## Run locally

Use Python 3.11 or later in this directory. [The model](script_vm.py) uses a toy signature scheme, simplified script execution and synthetic fixtures. Treat its size figures as illustrations. Use the [real signature study](../metadata/README.md) and the [disposable node test](../leaf-tags/README.md) for measured behavior.

```sh
python3 -B -m unittest discover -v
python3 -B run_demo.py
python3 -B run_demo.py --json
```

The word `unlinked` in the table means the specified observer found no match using the tests implemented in [the model](constructions.py). The demonstration checks the candidate event against five decoys. Its tests cover both script profiles, failure conditions and the limits of the three variants.
