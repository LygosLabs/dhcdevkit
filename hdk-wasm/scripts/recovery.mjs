// Run as the portable probe in HDK's recovery_matrix.py on disposable test data.
// The independent offer ID and externally observed funding tx anchor all opens.
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  encodeRecoveryBundle, fragmentRecoveryBundle, encodeRecoveryFragment,
  RecoveryReassembler, verifyReceiptJson,
} from "../../hdk-js/dist/index.js";
import { verifyRecoveryBundle, settleRecoveryBundle } from "../dist/node.js";

const [id] = process.argv.slice(2);
assert.match(id, /^[0-9a-f]{64}$/);
assert.ok(process.env.HDK_BIN_DIR, "HDK_BIN_DIR must contain the HDK alpha.3 CLI");
const binary = join(process.env.HDK_BIN_DIR, "hdk");
const cli = (...args) => execFileSync(binary, args, {maxBuffer: 8 * 1024 * 1024});
const scratch = mkdtempSync(join(tmpdir(), "hdk-bundle-"));
const save = (name, bytes) => {
  const target = join(scratch, name);
  writeFileSync(target, bytes, {flag: "wx", mode: 0o600});
  return target;
};
try {
  const archiveFrame = new Uint8Array(readFileSync("archive.hdk"));
  const fundingTx = readFileSync("funding.hex", "utf8").trim();
  const receipt = new Uint8Array(readFileSync("receipt.json"));
  const approved = save("approved.id", id);
  const pack = ["pack", "archive.hdk", "funding.hex", "--approved", approved];
  const transport = cli(...pack);
  const pins = {
    expectedOfferId: id,
    expectedBundleSha256: createHash("sha256").update(transport).digest("hex"),
  };
  const encoded = await encodeRecoveryBundle({archiveFrame, fundingTx, pinnedId: id});
  assert.deepEqual(encoded, new Uint8Array(transport));
  // Simulate shuffled delivery and a duplicate in between two valid chunks.
  const size = 4096;
  const parts = await fragmentRecoveryBundle(encoded, size);
  const frames = await Promise.all(parts.map(encodeRecoveryFragment));
  const stream = cli(...pack, "--chunk", String(size));
  assert.deepEqual(Buffer.concat(frames), stream);
  const queue = frames.reverse();
  queue.splice(1, 0, queue[0]);
  const inbox = new RecoveryReassembler(pins);
  for (const part of queue) await inbox.push(part);
  const recovered = await inbox.finish();
  const assembled = await inbox.assembleBytes();
  assert.deepEqual(assembled, encoded);
  const outcome = await verifyReceiptJson(recovered.archive, receipt);
  const anchor = {fundingTx, expectedBundleSha256: pins.expectedBundleSha256};
  const verified = await verifyRecoveryBundle(assembled, id, anchor);
  assert.ok(verified.bundleSha256PinChecked);
  assert.deepEqual(verified.archiveFrame, archiveFrame);
  assert.equal(verified.bundleFundingTxHex, fundingTx);
  const settlement = await settleRecoveryBundle(assembled, id, anchor, receipt);
  assert.ok(settlement.bundleSha256PinChecked);
  assert.equal(settlement.outcomeLabel, outcome.label);
  assert.deepEqual(
    settlement.outputs.map(o => [o.valueSats, o.scriptPubkeyHex]),
    outcome.outputs.map(o => [o.value, o.script_pubkey]),
  );
  const native = cli(
    "recover", save("reversed.hdkf", Buffer.concat(queue)), "funding.hex",
    "--approved", approved, "--fragments", "--sha256", pins.expectedBundleSha256,
    "--receipt", "receipt.json",
  );
  assert.equal(native.toString().trim(), settlement.txHex);
  process.stdout.write(settlement.txHex);
} finally {
  rmSync(scratch, {recursive:true, force:true});
}
