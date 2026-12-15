// Called from a temporary directory containing only public recovery files.
// The harness knows one approved ID and the fixed synthetic collateral and fee.
// No oracle identity or payout assumptions are copied from the received file.
import assert from "node:assert/strict";
import { readFileSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { tmpdir } from "node:os";
import { spawnSync } from "node:child_process";
import { createVerifierSync } from "../../hdk-wasm/dist/node.js";
import { decodeArchive, encodeFrame } from "../../hdk-js/dist/index.js";
import { review } from "../verify.js";

const [offerId] = process.argv.slice(2);
assert.match(offerId, /^[0-9a-f]{64}$/);
const v = createVerifierSync();
const archive = readFileSync("archive.hdk");
const observed = readFileSync("funding.hex");
const receipt = readFileSync("receipt.json");
const a = await decodeArchive(archive, offerId);
const frames = await Promise.all(["offer", "accept", "sign"].map((k) => encodeFrame(k, a[k])));
const policy = JSON.stringify({ offerId, lockedSats: "10000000", exitFeeSats: "10000", threshold: 1 });
for (const n of [1, 2]) {
  const step = await review(v, frames.slice(0, n), policy);
  assert.equal(step.verdict, "incomplete");
  assert.deepEqual(step.signatures, { oracle: true, lender: n === 2, borrower: false });
  assert.equal(step.evidence.archiveSha256, null);
}

const compact = await review(v, [archive], policy, { observed, receipt });
const separate = await review(v, frames, policy, { observed, receipt });
assert.deepEqual(separate, { ...compact, stage: "Offer + Accept + Sign" });
assert.equal(compact.verdict, "incomplete");
assert.deepEqual(compact.missing, ["oracleKeys", "eventId"]);
assert.equal(compact.evidence.funding.witnessesVerified, false);
assert.equal(compact.evidence.chainChecked, false);
const tx = v.settleContract(archive, offerId, { fundingTx: observed.toString().trim() }, receipt);
assert.equal(tx.wtxid, compact.evidence.settlement.wtxid);
assert.equal(tx.feeSats, 10_000n);
assert.equal(
  tx.outputs.reduce((n, o) => n + o.valueSats, 0n),
  9_990_000n,
);

// Identify the witnessed path without using the receipt. Pay to one precise
// script and amount at the selected exit even if another exit shares its txid.
const recipient = compact.evidence.settlement.outputs.at(-1);
const address = compact.addresses[recipient.script];
assert.match(address, /^bcrt1z/);
const byWitness = await review(v, [archive], policy, {
  observed,
  spend: Buffer.from(tx.txHex),
  requireBackups: true,
  address,
  payoutSats: recipient.sats,
  outcome: tx.outcomeLabel ?? undefined,
});
const identified = byWitness.evidence.settlement;
assert.deepEqual(identified, {
  ...compact.evidence.settlement,
  source: "witness",
  receiptKind: null,
  exactTransactionChecked: true,
});
assert.equal(identified.kind, tx.outcomeLabel === null ? "timeout" : "outcome");
assert.equal(byWitness.verdict, "incomplete");
assert.equal(byWitness.evidence.backups.required, true);
assert.equal(byWitness.payoutCheck.matched, true);
assert.ok(
  byWitness.payoutCheck.matches.some(
    (m) => m.label === tx.outcomeLabel && m.output === tx.outputs.length - 1,
  ),
);

if (process.env.HDK_REVIEW_BIN) {
  // Compare Rust and portable reports with the same sparse reference.
  const dir = mkdtempSync(join(tmpdir(), "hdk-compare-"));
  try {
    const path = join(dir, "local.json");
    writeFileSync(path, policy);
    const native = spawnSync(
      process.env.HDK_REVIEW_BIN,
      ["review", "--require-backups", "--policy", path, "archive.hdk"],
      { encoding: "utf8", maxBuffer: 8 << 20 },
    );
    assert.equal(native.status, 2, native.stderr);
    const rust = JSON.parse(native.stdout);
    const web = byWitness;
    for (const key of [
      "actual",
      "expected",
      "checked",
      "mismatches",
      "missing",
      "unreferenced",
      "signatures",
      "verdict",
      "stage",
      "collateralScript",
      "collateralOutpoint",
      "exitTxids",
    ])
      assert.deepEqual(rust[key], web[key], key);
    for (const key of ["archiveSha256", "backups"])
      assert.deepEqual(rust.evidence[key], web.evidence[key], key);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}
process.stdout.write(tx.txHex);
