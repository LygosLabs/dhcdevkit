// Disposable private-chain test. No offer, other payouts, wallet or archive.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { verifyClaim, settleClaim } from "../dist/node.js";
const [sha256] = process.argv.slice(2);
assert.match(sha256, /^[0-9a-f]{64}$/);
const claim = new Uint8Array(readFileSync("claim.hdkc"));
const receipt = new Uint8Array(readFileSync("receipt.json"));
const anchor = {fundingTx: readFileSync("funding.hex", "utf8").trim()};
const review = await verifyClaim(claim, sha256, anchor);
const settled = await settleClaim(claim, sha256, anchor, receipt);
assert.equal(review.claimSha256, sha256);
assert.equal(review.label, JSON.parse(new TextDecoder().decode(receipt)).label);
assert.equal(review.unsignedTxid, settled.txid);
assert.equal(settled.feeSats, review.feeSats);
assert.deepEqual(settled.outputs, review.outputs);
assert.deepEqual(settled.prevout, review.prevout);
process.stdout.write(settled.txHex);
