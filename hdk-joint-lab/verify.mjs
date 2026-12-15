// The independent node supplies the observed funding bytes. Terms and keys
// belong to synthetic fixtures, with no remote service or persistent signers.
import { readFileSync } from "node:fs";
import assert from "node:assert/strict";
import { identifySpend, verifyCooperativeClose } from "../hdk-wasm/dist/node.js";

const v = JSON.parse(readFileSync(0, "utf8"));
const anchor = { fundingTx: v.lock };
const original = readFileSync("old-Lender.hdk");
const successor = v.next && {
  archiveFrame: readFileSync("new-Lender.hdk"),
  approvedOfferId: v.next,
};
for (const item of v.cases) {
  if (item.close) {
    const check = await verifyCooperativeClose(
      original, v.old, anchor, item.close, item.raw,
    );
    assert.equal(check.txHex, item.raw);
    assert.equal(check.wtxid, item.wtxid);
    assert.equal(check.verificationBoundary.verified.jointSpendSignatures, true);
  } else {
    const check = await identifySpend(
      original, v.old, anchor, item.raw, successor,
    );
    assert.deepEqual(check.spend, {
      kind: "splice", successorOfferId: v.next, inputIndex: 0,
    });
    assert.equal(check.verificationBoundary.verified.jointSpendSignatures, true);
  }
}
