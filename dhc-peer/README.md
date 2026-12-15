# A local DHC peer

A Linux reference host for [HDK Exchange](../hdk/EXCHANGE.md) using SQLite and authenticated Unix sockets. **Experimental SHRINCSnet regtest only.** The [example](examples/exchange.rs) uses synthetic coins and disposable keys. It stops at an unsigned wallet PSBT.

Run from this directory with stable Rust and a C compiler for bundled SQLite. Add `--offline` to the Cargo build and test commands when dependencies are cached.

```sh
export CARGO_TARGET_DIR="$PWD/target" CARGO_BUILD_JOBS=2
cargo run --locked --example exchange
cargo test --locked --all-targets
cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
```

The borrower launches a lender, receives an Accept, closes its database and waits for the lender to exit. A new lender process reopens its own database and resends Accept without the exit signer. The borrower must see an exact duplicate. After Sign, both peers sync and reread separate archives, check that funding is blocked, exchange signed acknowledgments, and compare their unsigned PSBTs. Temporary directories are removed on normal exit. The test command runs this scenario and [failure cases](tests/host.rs).

## Use the library

1. Provision a private durable directory, fresh exit and joint keys per negotiation, and an independently authenticated mapping between party keys and live local processes. Keep the supervisor and the processes in the same PID namespace. On **both** ends call `local::Channel::authenticate` on a connected Unix stream with the expected UID, PID and per-operation timeout. Linux supplies credentials via `SO_PEERCRED`. Keep the peer alive while checking credentials, discard stale PIDs, and authenticate again on every reconnect. Never pass the connected descriptors to other processes.
2. Call `Store::create` with a new database path, local role, local public keys and a canonical offer. The borrower sends its committed Offer with `Channel::send`. The lender reads it with `Channel::offer` before creating its own store. Review `store.load()?.offer()` against independent terms, oracle and party keys, chain evidence, size and fees. Call `store.approve(independently_reviewed_id)` locally.
3. The lender calls `store.accept` and the borrower calls `store.sign` after receiving Accept. Inspect the reconstructed request in each signer callback. Send the committed slot using `channel.send(&store, slot)`. Read it with `channel.receive(&mut store, slot)`. Only [HDK v1 frames](../hdk/WIRE.md) cross this channel. The application chooses the expected slot including the acknowledgment role. For another transport, authenticate before `Store::post`.
4. After Sign, each party calls `store.backup(directory, callback)` with a dedicated durable directory for its independent archive. An existing archive must match exactly. The stateless joint signer receives a request only after sync and verified readback. Exchange both BackupAck frames. Obtain a detached view via `store.load()?` and call `view.funding()?`. For compact offers, supply independently verified funding with `view.resolve_funding` after every reload. See [wallet handoff](../hdk/HANDOFF.md).
5. After a disconnect, drop the stream, reopen with `Store::open` and the same trusted local identity, and inspect `store.load()?.stage()`. Resend the same committed slot when receipt is uncertain. Successful socket writes do not prove receipt. Identical messages return `Update::Duplicate`. An invalid, out-of-order or conflicting message cannot advance the exchange. Drop the channel on errors and investigate conflicts before continuing. There is no automatic delivery queue.

## Failure boundaries

SQLite uses its default rollback journal on a fresh database with `synchronous=EXTRA`. Writers start with `BEGIN IMMEDIATE` and replay the latest bounded transcript against its local pins. Approval, pins and transcript commit together. While entering an exit callback the host first **commits a signing marker**. All connections refuse to load a marked session. Only the initiating operation can atomically replace the marker with a verified reply. An overlapping caller can retry after that operation completes.

If the signer refused, crashed or lost its reply and the marker remains, **retire the negotiation**. Start with fresh keys and event. Never clear the marker, recreate an exit seed or infer signer availability from an empty slot. An uncommitted signer lost before its turn also requires a fresh negotiation. The database cannot enforce one-use across independent stores or devices.

The host trusts the filesystem, SQLite locking and sync, supervisor and key custody. Pins and transcript are separate columns in one plaintext database. The digest detects a changed transcript against current pins. Replacing the database with an older copy rolls back both records and the signing marker. An attacker with write access can also change approval. Protect the latest trusted state independently against tampering and rollback and keep separate recoverable backups. Acknowledgments cannot guarantee future retention.

The example's parent also supervises both roles and supplies the same synthetic review fixture out of band. It receives public keys through a child pipe. The lender keeps a disposable plaintext stateless seed outside SQLite for the restart. These same-user processes have no filesystem isolation. Kernel credentials identify local endpoints only. They provide no remote authentication, application attestation, encryption or protection against a compromised supervisor. The example has no wallet connection, chain validation or broadcast.
