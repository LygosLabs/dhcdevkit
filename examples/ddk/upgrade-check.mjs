// Cross-check the node fixture using the public portable APIs.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { decodeArchive, reviewArchive, reviewOffer, verifyReceiptJson } from "../../hdk-js/dist/index.js";
import { verifySignedFunding, settleContract } from "../../hdk-wasm/dist/node.js";

const frame = readFileSync("borrower.hdk");
const pin = readFileSync("approved.id");
const fundingTx = readFileSync("observed-migration.hex", "utf8");
const receipt = readFileSync("receipt.json");
const archive = await decodeArchive(frame, pin);
const review = await reviewArchive(archive);
assert.deepEqual(review.issues, []);
const schedule = archive.offer.timestamps;
assert.equal(review.offer.exits.timeout.timestamp, schedule.refund_time);
assert.equal(review.offer.exits.timeout.height, undefined);
assert.equal(review.offer.exits.exitCount, 4);
assert.ok(review.offer.exits.outcomes.every((exit) => exit.lockTime === schedule.outcome_time));

const bad = { ...archive.offer, timestamps: { ...schedule, refund_time: schedule.outcome_time } };
assert.equal((await reviewOffer(bad)).valid, false);
const wrong = structuredClone(archive.offer);
wrong.funding.inputs[0].output.script_pubkey = "0020" + "00".repeat(32);
assert.ok((await reviewOffer(wrong)).issues.some((i) => i.code === "INVALID_DLC_SOURCE"));

const result = await verifySignedFunding(frame, pin, fundingTx);
assert.equal(result.walletInputCount, archive.offer.funding.inputs.length - 1);
assert.equal(result.inputs[0].kind, "dlc");
assert.equal(result.verificationBoundary.verified.dlcFundingSignatures, true);
assert.deepEqual(result.contract.dlc, archive.offer.dlc);
assert.equal(result.contract.refundTime, schedule.refund_time);
assert.equal(result.contract.outcomeTime, schedule.outcome_time);
const match = await verifyReceiptJson(archive, receipt);
const exit = await settleContract(frame, pin, { fundingTx }, receipt);
assert.equal(exit.txHex, readFileSync("exit.hex", "utf8"));
if (match.kind === "timeout") {
  assert.equal(match.timeoutTimestamp, schedule.refund_time);
  assert.equal(match.timeoutHeight, undefined);
  assert.equal(exit.lockTime, schedule.refund_time);
} else {
  assert.equal(exit.lockTime, schedule.outcome_time);
}
