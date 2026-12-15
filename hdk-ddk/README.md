# DDK import adapter

`hdk_ddk::verify_predecessor` converts a signed DDK 2.0.0-rc.11 single enumerated DLC and a trusted funding transaction into an `hdk::contract::upgrade::DlcPredecessor`. Supply the saved contract ID in DDK byte order. The adapter verifies the original messages locally, without contacting the oracle or requesting an outcome attestation. The caller checks the network, confirmation depth, outpoint availability and any competing spend against an independently trusted node.

See the [upgrade guide](../hdk/UPGRADE.md), [end-to-end example](../examples/ddk/examples/upgrade.rs) and [tests](../examples/ddk/tests/upgrade.rs). The example includes the adapter. HDK builds independently. Use only synthetic SHRINCSnet regtest data.

```sh
cargo test --locked --manifest-path ../examples/ddk/Cargo.toml --test upgrade
```
