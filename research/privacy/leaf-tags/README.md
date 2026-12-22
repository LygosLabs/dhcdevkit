# Private leaf tags on SHRINCSnet

This lab tests just the prefix change in [the hash-only model](../hash-only/README.md). It uses HDK signatures and two named outcomes, a height-110 refund and a joint close. All keys and test coins are disposable.

Run from this directory with stable Rust, Bash, GNU patch and the dependencies from `hdk/Cargo.lock` already cached. Both builds run offline.

```sh
./run.sh
# Optional, with NODESRC set to the matching node tree. Hashstone runs HashCover only.
# Set HDK_TARGET=shrincsnet to reproduce the two-profile run.
./run.sh --regtest
```

See [HDK's node build instructions](../../../hdk/REGTEST.md) for the pinned 52785a9 tree. Keep Python assertions enabled. The runner creates one clean regtest with port seed 3728, both activation heights at one and nonstandard transactions disabled. Each of the six competing spend cases gets a separate funding coin. The runner compares exact mined bytes against the inspected transaction and checks the unspent 90,000 sat payout.

## Experiment

The runner copies HDK source and manifests into a temporary build directory, applies [one patch](tags.patch) without fuzzy matching and removes the copy on exit. It never writes the original crate or its fixtures. The patch checks the original 32-byte offer ID push and overwrites only its payload. The drop opcode and script body remain intact.

```text
tag = SHA256("dhc/leaf-tag/lab-v1" || salt32 || offer_id32 || SHA256(script_body))
```

The body after the drop identifies the leaf. Identical bodies would receive identical tags. Each process generates one private 32-byte salt for one contract. Both simulated participants see the same salt in memory. There is no new trusted party, oracle channel, lattice primitive or consensus rule. A deployment would need a versioned protocol to privately share, authenticate and back up that salt. Losing it prevents reconstruction. These experimental roots change the funding transaction and invalidate ordinary v1 signatures. No experimental archives are exported.

## Observed results

Both the offline checks and the node run passed. Values below are script bytes before and after the fixed-width replacement.

| Path | Typed | HashCover | Public opening and announcement commitment |
| --- | ---: | ---: | --- |
| Joint close | 136 → 136 | 134 → 134 | Both absent |
| Timeout refund | 140 → 140 | 138 → 138 | Both absent |
| Unilateral paid exit | 171 → 171 | 169 → 169 | Both present |

[The experiment](lab.rs) scans each serialized witness for the raw offer ID, salt, opening and commitment. It checks three distinct tags, verifies signed exits against the agreement and checks exact payout scripts and amounts. The joint and unilateral paths pay the same outputs with the same txid and different witness IDs. The unilateral witness still contains the public opening and the script still contains its announced SHA256 digest. **A public observer can link that spend to the oracle.**

Absence of a byte string proves no general anonymity property. Key reuse, payout patterns, timing, tree structure and signing indices remain observable. This trial does not permute indices or test sibling reconstruction.
