# DHC Dev Kit roadmap

**Experimental SHRINCSnet regtest only.** Use synthetic agreements, disposable keys and test coins. [Contribute](CONTRIBUTING.md) a test case or design idea in a public issue. For sensitive findings, follow [SECURITY.md](SECURITY.md).

## What works today

Two peers can [restart an exchange](hdk/EXCHANGE.md), verify both backup acknowledgments and hand an unsigned funding transaction to a wallet. Each can [recover independently](hdk/RECOVERY.md) and settle with a matching oracle opening or take an agreed refund after its deadline.

The [DDK adapter](hdk-ddk/README.md) verifies a single enumerated DLC. Both parties can then [upgrade to a DHC](hdk/UPGRADE.md) on the same chain by signing with the original funding keys. Every outcome and the refund retain their exact ordered payout scripts, satoshi amounts and locktimes. The parties agree on a fresh DHC oracle announcement. The old oracle can be offline.

## Open questions

### Which other agreements can carry over exactly?

The adapter rejects numeric DLCs. Can we map every price to the original payout after rounding? Try a table of prices on either side of a boundary. Show where combining adjacent prices would change a payment or timelock.

### How should a wallet recover during an upgrade?

What should a wallet show after a restart if a reorganization replaces the upgrade with the old refund? Use the [regtest rehearsal](examples/ddk/README.md#exercise-a-cooperative-upgrade) to sketch a timeline with both outpoints and one balance at each step.

### How much can a witness reveal?

[Private tags](research/privacy/README.md) can hide a direct offer ID match. A public oracle opening can still identify the outcome. How could each party restore the secret salt for those tags independently? Try a [recipient claim](hdk/CLAIMS.md) that reveals only the selected tag and keeps the salt private.
