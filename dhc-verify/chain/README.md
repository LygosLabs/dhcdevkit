# DHC Verify Chain Companion

Optional read-only companion to [DHC Verify](../README.md) for inspecting a locally verified contract against a trusted local Hashstone or historical SHRINCSnet regtest node.

The offline verifier (`../dist/dhc-verify.mjs`) stays completely independent and never touches a node. This companion invokes a fresh local copy of `dhc-verify.mjs`, reads chain state over loopback HTTP JSON-RPC using an explicit read-only method allowlist, and keeps offline verification strictly separate from node observation:

- `assessment.verifierMatched` reflects the local offline verifier verdict (`match`, `incomplete`, or `mismatch`).
- `assessment.chainState` and `assessment.onChainEvidence` reflect what the local node observes at a single chain tip.
- The CLI accepts local contract files only and never takes a peer-supplied verification report as input.

## Requirements

- Python 3 (standard library only)
- Node.js 22+ and a built `../dist/dhc-verify.mjs`
- A trusted local Hashstone or historical SHRINCSnet regtest node (`bitcoind` on loopback `http://127.0.0.1:<port>`)

## CLI usage

Use `--target hashstone` to require HashCover during both initial and observed-spend review. The companion also calls `getdeploymentinfo` at the reported tip and requires active P2MR without a separate HashCover deployment. It records `provenance.target` on success. This is a consistency check against a trusted node. Pin the [node build](../../hdk/REGTEST.md) separately. Omit the flag to inspect historical SHRINCSnet contracts.

Pass the loopback RPC URL (with explicit port and no embedded credentials) and the node's private `.cookie` file path. Credentials are never accepted in CLI arguments, URLs, or logged in errors.

```sh
python3 -B chain_check.py \
  --rpc-url "$REGTEST_RPC_URL" --rpc-cookie "$REGTEST_COOKIE" \
  --target hashstone --policy approved.json --require-terms --require-backups \
  --require locked --depth 2 archive.hdk borrower.ack lender.ack
```

Replace `archive.hdk` with `offer.hdk accept.hdk sign.hdk` (plus optional `.ack` files), or use `--exchange state.hdkx --pins local.pins.json`. Use `--verifier-cli PATH` to select a specific `dhc-verify.mjs` build.

| Flag | Purpose |
| --- | --- |
| `--rpc-url URL` | Required loopback `http://<host>:<port>` regtest RPC endpoint (no userinfo, path, query, or proxy/redirect). |
| `--rpc-cookie PATH` | Path to local bitcoind `.cookie` file (keep private). |
| `--policy PATH` | Independent local policy JSON passed to `dhc-verify.mjs`. |
| `--require-terms` | Require all eleven independent policy fields in `dhc-verify.mjs`. |
| `--require-backups` | Require both signed backup acknowledgments. |
| `--exchange PATH` / `--pins PATH` | Restore a saved HDKX exchange with separately trusted local pins instead of individual frames. |
| `--close PATH` | Verify an observed cooperative close witness against an independent close proposal JSON. |
| `--require {inputs,locked,settled}` | Evaluate a caller-selected confirmation requirement (see below). |
| `--depth N` | Minimum confirmations for `--require` (positive integer, default `1`). |
| `--max-block-scan N` | Bounded recent block scan when `-txindex` is unavailable (default `0`). |
| `--verifier-cli PATH` | Override standalone verifier path (default `../dist/dhc-verify.mjs`). |

### Confirmation requirements (`--require`)

Every `--require` mode requires `assessment.verifierMatched == true` and no funding input mismatches or conflicts.

| Mode | Additional on-chain evidence required |
| --- | --- |
| `--require inputs` | Every funding input is fully specified (compact offers cannot pass), confirmed unspent at depth `>= N`, matches expected sats and script, with a complete mempool scan. |
| `--require locked` | Collateral output matches expected sats and script, is confirmed unspent (`funded_confirmed`) at depth `>= N`, with a complete mempool scan. |
| `--require settled` | Collateral matches expected sats and script, is confirmed spent (`spent_confirmed`) at depth `>= N`, and the spending transaction witness verified as either an archived exit (`verified_exit`) or a cooperative close matching `--close` (`verified_close`). |

### Exit codes

- `0`: Offline verifier matched and (if `--require` was given) the requirement is satisfied.
- `2`: Offline verifier is `incomplete`, or the verifier matched but `--require` is not yet satisfied.
- `1`: Offline verifier returned `mismatch`, or input validation, RPC, tip consistency, or close verification failed (error JSON written to stderr).

## Report structure and witness classification

Reports use schema `dhc-chain-report/v1` with exact decimal satoshi strings (never floats) and deterministic JSON output at a fixed tip:

- `provenance`: `chain` (`regtest`), `tipHeight`, `tipHash`, `tipTime`, `tipMedianTime`, `txindex`, `pruned`, `maxBlockScan`, `blocksScanned`, `mempoolTxCount`, `mempoolScanComplete`, `verifierSource`.
- `verifier`: Fresh local `dhc-verify.mjs` verdict, stage, IDs, signatures, checked/missing/mismatched fields, backups, and exchange summary.
- `fundingInputs`: Per-input state (`unspent_confirmed`, `unspent_mempool`, `spent_mempool`, `spent_confirmed`, `unseen`, `unavailable_or_spent`, `missing_vout`), compact-input flag, observed vs expected sats/script, spender, and conflict detection.
- `collateral`: Expected vs observed sats/script, status, confirmations, block height/hash, and `unavailableReason` when history is unavailable.
- `spend`: Observed spend status, txid, wtxid, candidate exits (`matchedExits`, `ambiguousTxid`), and verified `witness` details when available.
- `assessment`: Explicit separation of `verifierMatched` vs `chainState`, `onChainEvidence`, input/collateral checks, and human-readable `notes`.
- `requirement`: Present when `--require` is passed on the CLI.

Multiple archived exits (or a cooperative close with identical outputs) can share the same unsigned transaction ID. An unsigned txid match is reported only as `exit_candidate` and never satisfies `--require settled`. `inspect_local_contract` (used by the CLI) fetches the funding and spending raw transactions from the node and invokes `dhc-verify.mjs --observed ... --spend ... [--close ...]` to classify the exact witness (`verified_exit`, `verified_close`, or `unclassified_spend`).

## Limitations

- **Experimental regtest only.** Mainnet, testnet, and signet nodes are rejected.
- **Point-in-time observation.** Reorganizations can reverse any observation. If the tip changes mid-inspection, the check aborts with `TipChangedError`; retry after the node settles. Stale `-txindex` entries (`confirmations == 0`) are ignored.
- **Unavailable history.** Without `-txindex` (or on a pruned node), already-spent outputs can return `unseen_or_spent` or prevent fetching raw transactions for witness verification. Use `--max-block-scan N` for a bounded scan of unpruned recent blocks.
- **Scope.** Read-only observation never signs, broadcasts, or makes servicing or maturity decisions. It cannot establish wallet ownership, counterparty identity, or oracle truth. Checking funding input signatures requires a separate `dhc-verify.mjs --funding` review.

## Tests and CI

Run from `dhc-verify/chain/`:

```sh
# Offline suite (in-memory node stub + real ../dist/dhc-verify.mjs on local fixtures)
python3 -B test_core_offline.py

# Isolated disposable regtest suite (seed 3721, no existing wallet or dev stack)
NODESRC=/path/to/hashstone bash run_regtest.sh
HDK_TARGET=shrincsnet NODESRC=/path/to/shrincsnet bash run_regtest.sh
```

`run_regtest.sh` launches two clean regtest nodes (`-txindex=1` and `-txindex=0`) in an isolated temporary directory using `hdk/target/release` binaries and `../dist/dhc-verify.mjs`.
