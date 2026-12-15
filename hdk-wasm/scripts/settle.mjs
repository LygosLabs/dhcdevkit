// Offline interoperability probe for a single synthetic HDK loan directory.
// Supply the independently approved offer ID as the only CLI argument.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { decodeArchive, encodeFrame, reviewArchive, verifyReceiptJson } from "../../hdk-js/dist/index.js";
import { settleContract } from "../dist/node.js";

const [id] = process.argv.slice(2);
assert.match(id, /^[0-9a-f]{64}$/);
const frame = new Uint8Array(readFileSync("archive.hdk"));
const receipt = new Uint8Array(readFileSync("receipt.json"));
const fundingTx = readFileSync("funding.hex", "utf8").trim();
const archive = await decodeArchive(frame, id);
assert.deepEqual(await encodeFrame("archive", archive), frame);
const review = await reviewArchive(archive);
assert.equal(review.valid, true, JSON.stringify(review.issues));
assert.equal(review.offerIdHex, id);
assert.equal(review.archiveFrameByteLength, frame.length);
const expected = await verifyReceiptJson(archive, receipt);
const result = await settleContract(frame, id, { fundingTx }, receipt);
assert.equal(result.offerId, id);
assert.equal(result.archiveSha256, review.archiveSha256Hex);
assert.equal(result.outcomeLabel, expected.label);
assert.equal(result.receiptKind, expected.kind);
assert.deepEqual(result.matchedOracles, expected.matchedOracles);
assert.deepEqual(
  result.outputs.map(o => [o.valueSats, o.scriptPubkeyHex]),
  expected.outputs.map(o => [o.value, o.script_pubkey]),
);
assert.equal(result.feeSats, archive.offer.terms.exit_fee_sats);
process.stdout.write(result.txHex);
