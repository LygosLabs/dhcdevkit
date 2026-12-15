# Simulated HDK oracle process (`hdk-oracle`)

`hdk-oracle` is a separate, self-contained local oracle process and file-based API for **experimental SHRINCSnet regtest and synthetic test fixtures only**. It performs no network I/O, talks to no wallet or Bitcoin node, and holds no real funds.

The oracle learns only an opaque 32-byte event identifier (`EVENT_HEX`) and either a public set of outcome labels or an unsigned numeric bit width. It has no knowledge of counterparties, contract or offer IDs, UTXOs, scripts, payout amounts, or quorum membership.

## Command contract

Every command writes **only** a single JSON value to `stdout` on success. On failure it writes nothing to `stdout`, prints a diagnostic to `stderr`, and exits with a non-zero status. Secrets are never written to `stdout` or `stderr`.

### 1. Initialize an oracle identity

```sh
hdk-oracle init DIR
```

Creates a fresh local oracle state directory at `DIR` with OS-generated random stateless SHRINCS signing material (48 bytes) and a random HMAC opening derivation key (32 bytes), then prints the public `hdk::signing::Key` as JSON:

```json
"<96 lowercase hex characters representing the 48-byte SHRINCS verification key>"
```

- `DIR` may be a new path or an existing empty directory.
- `init` never overwrites existing state: running it on an already-initialized directory, a non-empty directory, a regular file, or a symlink fails closed without modifying existing files.

### 2. Announce an event

```sh
hdk-oracle announce DIR EVENT_HEX --labels LABELS_JSON_PATH
hdk-oracle announce DIR EVENT_HEX --bits N
```

- `EVENT_HEX` is 64 hexadecimal characters encoding the opaque 32-byte event identifier (stored canonically in lowercase).
- `--labels LABELS_JSON_PATH` reads a UTF-8 JSON file (up to 4 MiB) containing an array of at least two unique, non-empty outcome label strings, e.g. `["repay", "liquidate"]`. Labels are preserved verbatim without Unicode normalization and sorted lexicographically by UTF-8 bytes.
- `--bits N` announces an unsigned binary numeric measurement event of width `N` (`1..=63`), committing to both bit choices at each digit position via `hdk::numeric::announce`.
- Prints a `serde_json`-encoded `hdk::oracle::Announcement`:

```json
{
  "commitments": {
    "liquidate": [0, 1, "... 32 unsigned bytes (0..255) ..."],
    "repay": [0, 1, "... 32 unsigned bytes (0..255) ..."]
  },
  "signature": "<lowercase hex SHRINCS signature>"
}
```

- **Pinning and idempotency:** The first valid `announce` pins `EVENT_HEX` to its exact kind (`enum` or `numeric`) and menu (exact label set or bit width), persists the signed announcement, and prints it. Repeated `announce` calls for the same `EVENT_HEX` and same menu (including differently ordered `--labels` arrays) return the exact persisted `Announcement`. Any attempt to change labels, change `--bits`, or switch between `--labels` and `--bits` for an already-announced `EVENT_HEX` fails closed.

### 3. Decide an event

```sh
hdk-oracle decide DIR EVENT_HEX --label LABEL
hdk-oracle decide DIR EVENT_HEX --value UINT
```

Persists the single outcome durably through the public SDK APIs (`hdk::oracle::decide` or `hdk::numeric::decide`) before releasing any opening, then prints a `serde_json`-encoded `hdk::contract::events::Receipt`:

- For an enumerated event (`--label LABEL`):

```json
{
  "kind": "event",
  "label": "repay",
  "opening": "<64 lowercase hex characters representing the 32-byte SHA-256 preimage>"
}
```

- For a numeric event (`--value UINT`, where `0 <= UINT < 2^bits`):

```json
{
  "kind": "numeric",
  "votes": [
    [
      0,
      {
        "value": 19999,
        "openings": [
          [0, 1, "... 32 unsigned bytes per bit, most significant first ..."]
        ]
      }
    ]
  ]
}
```

- **Idempotency and single-decision enforcement:** Retrying `decide` with the exact same choice after a restart or concurrently succeeds and prints the identical `Receipt`. Supplying a different label or value, using `--label` on a numeric event (or `--value` on an enumerated event), deciding an unannounced event, or passing an unannounced label or out-of-range value fails closed. Rejected unannounced labels or out-of-range values do not consume the event.

## Directory layout and permissions

On Unix systems, `hdk-oracle` creates owner-only directories (`0700`) and files (`0600`) suitable for local synthetic test fixtures:

```text
DIR/                            (0700)
├── identity.json               (0600)  version, public_key, signing_seed (hex), hmac_key (hex)
├── announcements/              (0700)
│   └── event-<64hex>.json      (0600)  pinned event spec and signed Announcement
└── decisions/                  (0700)
    └── decision-<64hex>.json           written by hdk::oracle::decide / hdk::numeric::decide
```

- `announce` and `decide` fail closed if `DIR`, `identity.json`, `announcements/`, or `decisions/` is missing, corrupted, or symlinked, or if `identity.json` has group/world permissions (`mode & 0o077 != 0`). They never silently create missing state directories.
- Concurrent processes sharing one `DIR` coordinate via OS file locks (`flock`): `init` holds an exclusive lock on `DIR`; `announce` and `decide` take a shared lock on `DIR`; `announce` serializes writes under an exclusive lock on `DIR/announcements`; `decide` reads the pinned announcement under a shared lock on `DIR/announcements` and delegates single-decision persistence and locking of `DIR/decisions` to the public HDK SDK.

## Interoperating from another program

Any language or process can drive `hdk-oracle` by spawning it as a subprocess, checking exit status `0`, and parsing `stdout` as JSON.

### Byte encoding note

Match the existing HDK JSON types (`WIRE.md` and `src/contract/events.rs`):

- `Key` (`init` stdout), `Announcement.signature`, and `Receipt::Event.opening` are **lowercase hex strings**.
- `Announcement.commitments[*]` and `Observation.openings[*]` are **JSON arrays of 32 unsigned integers (`0..=255`)**.

### Shell example (single-oracle enumerated flow)

```sh
work=$(mktemp -d)
oracle_dir="$work/oracle"
event_hex=$(python3 -c 'import secrets; print(secrets.token_hex(32))')

printf '["repay","liquidate"]\n' > "$work/labels.json"

hdk-oracle init "$oracle_dir" > "$work/oracle-key.json"
hdk-oracle announce "$oracle_dir" "$event_hex" --labels "$work/labels.json" > "$work/announcement.json"

# After both parties construct, verify, and archive the contract using
# oracle-key.json and announcement.json:
hdk-oracle decide "$oracle_dir" "$event_hex" --label repay > "$work/receipt.json"

# Settle directly with the HDK CLI:
hdk settle "$work/archive.hdk" "$work/funding.hex" "$work/receipt.json" > "$work/exit.hex"
```

For a single-oracle numeric contract, pass `--bits 16` to `announce` and `--value 19999` to `decide`. The printed `Receipt::Numeric` (using vote index `0`) can be passed directly to `hdk settle` without modification.

For enumerated single-oracle events, `receipt.json` is also directly accepted by `python3 tools/wire.py decode archive "$work/archive.hdk" --id "$offer_id" --receipt "$work/receipt.json"`.

### Python example (independent verification and k-of-n quorum assembly)

Each oracle in a `k`-of-`n` quorum must be initialized in its **own** directory so every attester has independent signing and HMAC secrets. Because each `hdk-oracle` process is oblivious to its quorum position, the calling application maps each oracle's receipt onto its agreed zero-based index in the contract `Policy`:

```python
import hashlib
import json
import subprocess
from pathlib import Path

def call_oracle(binary: str, *args: str):
    proc = subprocess.run([binary, *args], capture_output=True, text=True, check=True)
    return json.loads(proc.stdout)

def assemble_enum_quorum(oracle_bin: str, dirs: dict[int, Path], event_hex: str, label: str):
    votes = []
    for index, oracle_dir in dirs.items():
        receipt = call_oracle(oracle_bin, "decide", str(oracle_dir), event_hex, "--label", label)
        assert receipt["kind"] == "event" and receipt["label"] == label
        votes.append([index, list(bytes.fromhex(receipt["opening"]))])
    return {"kind": "quorum", "label": label, "votes": votes}

def assemble_numeric_quorum(oracle_bin: str, dirs: dict[int, Path], event_hex: str, values: dict[int, int]):
    votes = []
    for index, oracle_dir in dirs.items():
        receipt = call_oracle(
            oracle_bin, "decide", str(oracle_dir), event_hex, "--value", str(values[index])
        )
        assert receipt["kind"] == "numeric" and len(receipt["votes"]) == 1
        _local_idx, observation = receipt["votes"][0]
        votes.append([index, observation])
    return {"kind": "numeric", "votes": votes}

def verify_event_opening(announcement: dict, receipt: dict) -> None:
    assert receipt["kind"] == "event"
    expected = bytes(announcement["commitments"][receipt["label"]])
    actual = hashlib.sha256(bytes.fromhex(receipt["opening"])).digest()
    assert actual == expected
```

Note the encoding difference in `Receipt::Quorum`: each quorum vote carries the 32-byte opening as a `Digest` JSON byte array (`[u8; 32]`), whereas `Receipt::Event.opening` is a 64-character hex string (see `src/contract/events.rs`). In Rust, deserialize `Receipt::Event { opening, .. }` and construct `Receipt::Quorum { label, votes: vec![(idx, opening), ...] }` directly.

Always verify every announcement's SHRINCS signature against the independently authenticated `Key` (e.g., via `Announcement::verify` or `Offer::validate` in HDK); checking SHA-256 preimages alone does not verify the SHRINCS signature.

## Trust model and limitations

- **Simulated oracle only:** The caller supplies the final label or measurement. `hdk-oracle` does not observe external market feeds, confirm payments, adjudicate disputes, or attest to real-world truth.
- **No key vault or memory hardening:** Secret material is stored in plaintext inside `DIR/identity.json` with owner-only `0600` file permissions inside `0700` directories. There is no encryption at rest, HSM support, secure deletion, or memory zeroization. Anyone who can read `identity.json` can derive every opening for any event and bypass the single-decision guard.
- **Local filesystem durability assumptions:** Single-decision and menu-pinning guarantees apply only to cooperating local processes sharing one directory on a Linux filesystem with working `flock`, atomic `rename`, and `fsync`. Deleting `DIR`, restoring a filesystem snapshot/backup, cloning a VM/container, or modifying files directly defeats the guard.
- **No transport, auth, or network service:** `hdk-oracle` is an offline local CLI. Authentication of the oracle's public key, transport security, access control, rate limiting, and audit logging belong to any surrounding system.
- **Fresh event IDs required:** Every contract and every amendment must use a fresh, unique 32-byte `EVENT_HEX`. Reusing an `EVENT_HEX` with a different menu fails; reusing it with the same menu links contracts to the same opening.
- **Public labels only:** Labels are persisted in plaintext and embedded in public announcements and decision records. Never place private user identifiers, secrets, or sensitive metadata in outcome labels.
- **Numeric contract semantics:** A numeric decision releases openings for all `N` bits; contract settlement publishes only the prefix identifying the winning band. Releasing two conflicting observations for the same numeric event would allow an observer to recombine digit openings into unattested values, which is why the single-decision store must never be rolled back. In a multi-oracle numeric quorum, two values inside the same payout band that fall under different binary prefixes cannot form a quorum; quorums do not compute medians.
- **Test fixtures only:** This tool targets experimental SHRINCSnet regtest research and synthetic tests. Do not use it with Bitcoin mainnet keys or real funds.
