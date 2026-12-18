# Fixed-step liquidation with HDK

A synthetic [regtest](REGTEST.md) experiment for a roster agreed before funding. Both
loan parties pre-sign a repayment and a sale at every remaining balance. A
sale first splits off a fixed gross lot. The winning buyer collects that lot
in a separate transaction. No signature from either loan party is needed
after setup, even when a buyer wins several times or waits to collect.

Check `target.check_profile(policy.profile)?` against your local `p2mr::Target` before signing or funding. Hashstone requires HashCover. Use Typed only on historical SHRINCSnet. A payout address alone cannot establish wallet compatibility.

Run from the HDK crate with a local dependency cache.

```sh
cargo test --locked --offline --test ladder
cargo run --locked --offline --example ladder
cargo run --locked --offline --release -j 3 --example ladder -- --bench
```

The [example](examples/ladder.rs) runs both profiles and both delivery modes
offline. It sells twice to the same buyer and repays the remainder. The
benchmark constructs and verifies all ten steps with 61 buyers. Each JSON
line records a single timing sample in microseconds for both parties
combined, canonical backup length and actual serialized transaction sizes in
virtual bytes for the selected paths. Signing excludes key generation, oracle
work, construction, backup, buyer signatures, transport and wallet operations.
The example discards all secrets and uses a fabricated funding outpoint.

## What the parties authorize

For balance B and gross lot L, each loan output has two competing spends.

| Decision | Output 0 | Output 1 |
| --- | --- | --- |
| repay | B minus repayment fee to the repayment script | none |
| sell | L minus split fee to the winner tree | B minus L to the next loan tree, omitted at B = L |

The [public example](../README.md#three-sales-repayment-and-a-late-collection) used a 1,200 sat fee on each split, collection and repayment. Amounts below are in test sats.

```text
Loan 200,000
  └─ Split 1 ──┬─ 18,800 sold ──→ North 17,600
               └─ Loan 180,000
                    └─ Split 2 ──┬─ 18,800 sold ──→ West 17,600
                                 └─ Loan 160,000
                                      └─ Split 3 ──┬─ 18,800 sold ──→ East 17,600
                                                   └─ Loan 140,000
                                                        └─ Repay ──→ Borrower 138,800
```

The next stage always spends output 1 of this exact split. A delivery always
spends output 0. Changing the winner changes neither the split nor its txid.
Changing the parent transaction can invalidate every dependent signature.
The SDK provides no dedicated fee anchor or cooperative replacement path.
Check the signed fee budget against the expected relay policy before funding.
The final sale exhausts the collateral. Repayment closes the loan at any
stage and leaves earlier sold lots collectible.

| Delivery | Party signatures each, S stages and N buyers | Who selects the payout |
| --- | --- | --- |
| Fixed | S × (2 + N) | Both loan parties preapprove the exact destination and amount per winner. Anyone holding the archive and openings can relay it. |
| Registered | 2 × S | The registered winner signs after selection. The gross lot pays the split fee and the buyer chooses the remaining fee and destination. |

At ten steps and 61 buyers this is 630 or 20 signatures per party. The
example uses a single fresh stateful tree per party. A large tree can make
signing substantially slower than separate small batches. Both designs
commit to S × N winner choices. There is no unknown-buyer path, arbitrary
sale size, shortcut for selling all remaining lots, grace period or timeout.

## One offline measurement

A single release run on a Ryzen 9 5950X with Rust 1.98.0 and SHRINCS 0.2.0,
one signing worker and fresh random keys. Timings are elapsed milliseconds,
including any contention on the shared host. They are illustrative, with no
latency guarantees. Reproduce the experiment with the command ending in
`--bench` above.

| Profile | Delivery | Announce | Build | Party keygen | Party signing | Party verification |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| HashCover | Fixed | 1,817.80 | 3.39 | 85.56 | 36,043.00 | 18.26 |
| HashCover | Registered | 1,831.27 | 2.79 | 32.50 | 36.11 | 0.56 |
| Typed | Fixed | 1,839.62 | 3.33 | 86.99 | 36,076.47 | 19.48 |
| Typed | Registered | 1,881.28 | 2.76 | 33.59 | 35.66 | 0.56 |

Announce covers generation and signing of all twenty event menus. Build
authenticates the menus, constructs the trees and computes transaction
digests. Each party column includes both parties together. Generation of
wallet and oracle keys occurs outside these intervals. Buyer signing, backup
encoding and restoration are also outside the timed sections.

| Profile | Delivery | Archive bytes | Split vB | Delivery vB | Repay vB |
| --- | --- | ---: | ---: | ---: | ---: |
| HashCover | Fixed | 2,068,646 | 537 | 534 | 494 |
| HashCover | Registered | 369,333 | 497 | 1,619 | 454 |
| Typed | Fixed | 2,068,733 | 538 | 535 | 495 |
| Typed | Registered | 369,270 | 497 | 1,619 | 454 |

Each of the first two sales pays the same buyer (`buyer-001`), whose path
is one hash shorter than the longest path. Vbytes vary with the inclusion
proof, signature format and payout script. Archive lengths vary slightly
with the decimal JSON encoding of random digest bytes. Here payouts are P2MR and the
registered buyer signs statelessly. The example sells 10,000,000 sats gross
each time. The split fee is 6,000 sats and the delivery fee is 6,000 sats
fixed or 20,000 sats buyer-selected. Repayment after two sales returns
79,994,000 sats. These illustrative fees do not follow a live feerate.

### Signing time and data sent by each party

Use `cargo run --locked --offline --release --example ladder -- --bench --workers 4`
to measure a single batch with up to four signing workers. Each worker uses
a disjoint range of one-time positions. The example signs first as borrower,
then as lender. It reports the size of each `Approval` as compact JSON.
The following separate run used the same machine, ten lots and 61 buyers.

| Profile | Delivery | Borrower time | Lender time | Approval bytes per party |
| --- | --- | ---: | ---: | ---: |
| HashCover | Fixed | 4,502 ms | 4,503 ms | 875,071 |
| HashCover | Registered | 5.28 ms | 5.02 ms | 24,541 |
| Typed | Fixed | 4,587 ms | 4,599 ms | 875,071 |
| Typed | Registered | 5.19 ms | 5.00 ms | 24,541 |

These are desktop measurements for signing alone. Each approval excludes
the shared menus, policy, funding data, transport framing and backups.
Registered buyers supply a key at setup and sign when they win. This saves
work for the two loan parties and increases the size of the collection
transaction. Exchanging a fixed destination requires no buyer signature.

## Ceremony and recovery

1. Select a fresh 32-byte ID, profile, announcement key, buyer roster and
   exact integer amounts. Use 1–64 whole lots, 2–128 buyers and at most
   1,024 approvals per party. Labels are 1–64 ASCII letters, digits, dots,
   hyphens or underscores. Check scripts, wallet ownership, fees and buyer
   key registration independently. The SDK checks witness program forms,
   default dust thresholds and positive fees. Relay and market feasibility
   still require separate checks.
2. Use `Delivery::signatures_per_party` to size each fresh `ExitSigner`.
   Exchange public keys and independently pin the complete `Policy`.
   A payout address alone grants no registered signing authority.
3. Use `Policy::event_ids` at zero-based step i. Each ID is SHA256 of compact
   serde JSON for the tuple `("hdk/ladder/v1", policy, i, kind)`, with
   `kind` equal to `main` or `winner`. The main menu has exactly `repay`
   and `sell`. The winner menu has all buyer labels. Use sorted maps.
   `Plan::new` authenticates both announcements against the pinned key and
   rejects reused commitments. `Policy::announce` is a synthetic oracle helper.
4. Construct a txid-stable funding transaction paying exactly
   `Plan::funding_output()`. Independently check the inputs, change, fees,
   output script, amount and index. Bind each reconstructed plan to the same
   `OutPoint` and pin that outpoint separately. Never change funding after
   approval. Review `BoundPlan::templates()` in order. Each stage contains
   repayment, split, then any fixed deliveries in sorted label order.
5. Each party calls `approve` with its own signer and exchanges only its
   `Approval`. Both call `finish` with borrower then lender approvals.
   Each party durably saves `archive()`, rereads it with
   `VerifiedLadder::restore` and checks the funding output against the
   independently verified transaction. Confirm both backups before funding.
   Restart with new keys and ID after an interrupted signing ceremony.
6. Supply the released main opening to `repay` or `split`. Both `deliver`
   and `claim` check the sale and winner openings for the same step. The
   split witness carries the sale opening and the delivery witness carries
   the winner opening. For `claim`, verify the proposed output and fee before
   completing the signing request. Use stateless buyer signatures for
   repeated wins and replacements. A reused one-time index is unsafe.
7. `identify` recognizes exact witnessed SDK spends. A registered key holder
   with an opening can also spend its sold output using another transaction
   shape. Treat unrecognized spends as requiring investigation. Check actual
   chain inclusion, predecessor witnesses, conflicts and reorgs separately.

## Archive and trust boundaries

The separate ladder v1 archive is canonical compact serde JSON with fields
`version`, `policy`, `events`, `funding`, `borrower`, `lender` in that order.
The last two are ordered signature arrays. No signing keys or openings are
included. Preserve the exact bytes. Bound reads to `MAX_ARCHIVE_BYTES`
(32 MiB) before decoding. Restore re-creates scripts, transactions and
sighashes, compares independent pins and verifies all approvals. Keep the
policy and funding pins outside the archive. The existing HDK wire formats
are unchanged.

The oracle must authorize one decision per event, withhold winners until a
valid sale and protect against contradictory approvals, rollback and
premature disclosure. The two signed menus do not enforce that release
policy. An opening is transferable. Missing decisions can strand funds.
The example derives secrets directly and simulates no external eligibility,
payment, settlement finality or liveness guarantee. Use test coins only.

## Check a complete history

The [public test transactions](../README.md#three-sales-repayment-and-a-late-collection)
use three fixed buyers. The [offline verifier](../dhc-verify/README.md#verify-a-ladder-or-a-two-event-top-up)
checks the signed schedule and witnessed spends. The [wallet adapter](../hdk-bdk/README.md)
tracks pending and confirmed balances and uncollected lots separately.
The [reference oracle](../dhc-oracle/README.md#http-contract) records `sell`
and the selected buyer atomically or records `repay` alone. The caller
checks eligibility and the active stage. See the [node tests](../tests/ladder/README.md)
and [fee experiments](../research/fees/README.md) for unconfirmed chains and replacement limits.
