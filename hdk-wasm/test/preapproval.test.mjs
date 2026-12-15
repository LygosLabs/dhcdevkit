import { rustBinDir as bin } from "./binaries.mjs";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import * as browser from "../dist/browser.js";
import * as node from "../dist/node.js";

const root = fileURLToPath(new URL("../", import.meta.url));
const pythonTools = resolve(root, "../hdk/tools");
const sync = browser.createVerifierSync(readFileSync(browser.WASM_URL));

for (const profile of ["typed", "hash-cover"]) {
  test(`offline lender handoff before signing, both predecessor positions (${profile})`, async (t) => {
    const sandbox = mkdtempSync(join(tmpdir(), "hdk-option-"));
    t.after(() => rmSync(sandbox, { recursive: true, force: true }));
    execFileSync("python3", ["-B", "test/prepare.py", sandbox, bin, profile], {
      cwd: root,
      env: { ...process.env, PYTHONPATH: pythonTools },
    });
    const read = (...path) => readFileSync(join(sandbox, ...path));
    const text = (...path) => read(...path).toString().trim();
    const first = read("open", "archive.hdk");
    const approved = text("open", "borrower.id");
    const fundingTx = text("open", "funding.hex");
    const parent = sync.inspectFundingTx(fundingTx);
    const anchor = {
      outpoint: parent.collateralOutpoint.outpoint,
      valueSats: parent.collateralOutput.valueSats,
      scriptPubkeyHex: parent.collateralOutput.scriptPubkeyHex,
    };
    const options = [0,1].map(i => {
      const dir = `option-${i}`;
      return {
        archiveFrame: read(dir, "archive.hdk"),
        approvedOfferId: text(dir, "borrower.id"),
        backupAcks: [read(dir, "lender.ack"), read(dir, "borrower.ack")],
        lenderPsbt: read(dir, "lender.psbt"),
      };
    });
    for (const [i, handoff] of options.entries()) {
      const dir = `option-${i}`;
      const review = (changes = {}, prev = anchor) =>
        sync.verifyLenderPreapproval(first, approved, prev, { ...handoff, ...changes });
      const r = review();
      const asyncResult = await node.verifyLenderPreapproval(first, approved, { fundingTx }, handoff);
      assert.deepEqual(r, asyncResult);
      assert.equal(r.predecessorInput, i);
      assert.equal(r.previousOfferId, approved);
      assert.equal(r.inputs[i].outpoint.outpoint, anchor.outpoint);
      assert.equal(r.inputs[1-i].valueSats, 2_500_000n);
      assert.equal(r.lenderApprovalVerified, true);
      assert.equal(r.successor.offerId, handoff.approvedOfferId);
      assert.equal(r.collateralDeltaSats, BigInt(i+1) * 1_000_000n);
      assert.equal(r.change.length, 1);
      assert.equal(r.change[0].index, 1);
      assert.equal(r.feeSats, 10_000n);
      assert.equal(r.collateralDeltaSats + r.change[0].valueSats + r.feeSats, 2_500_000n);
      assert.equal(r.verificationBoundary.verified.externalCoinAnchor, true);
      assert.equal(r.verificationBoundary.verified.backupAckSignatures, true);
      assert.equal(r.verificationBoundary.verified.jointSpendSignatures, false);
      assert.equal(r.verificationBoundary.notVerified.fundingTxSignatures, false);
      assert.equal(r.successor.verificationBoundary.verified.externalCoinAnchor, false);
      const finished = text(dir, "funding.hex");
      const tx = sync.inspectFundingTx(finished);
      assert.equal(r.successor.fundingTxid, tx.txid);
      assert.ok(tx.weight <= r.estimatedWeight && r.estimatedWeight <= tx.weight + 1);
      assert.equal(Math.ceil(r.estimatedWeight / 4), r.estimatedVbytes);
      assert.equal(sync.identifySpend(first, approved, anchor, finished, handoff).spend.inputIndex, i);
      const other = options[1-i];
      const changed = new Uint8Array(handoff.lenderPsbt);
      changed[changed.length - 100] ^= 1;
      for (const invalid of [
        { lenderPsbt: other.lenderPsbt },
        { approvedOfferId: other.approvedOfferId },
        { archiveFrame: other.archiveFrame },
        { lenderPsbt: changed },
        { lenderPsbt: read(dir, "borrower.psbt") },
        { lenderPsbt: read(dir, `wallet-${1-i}.psbt`) },
        { lenderPsbt: Buffer.concat([handoff.lenderPsbt, Buffer.of(0)]) },
        { backupAcks: [handoff.backupAcks[1], handoff.backupAcks[1]] },
        { backupAcks: other.backupAcks },
        { backupAcks: [] },
      ]) assert.throws(() => review(invalid), node.HdkWasmError);
      assert.throws(() => review({}, { ...anchor, valueSats: 1n }), { code: "RECOVERY_MISMATCH" });
      assert.throws(() => sync.verifyLenderPreapproval(first, other.approvedOfferId, anchor, handoff),
        { code: "WIRE_DECODE_FAILED" });
    }
  });
}
