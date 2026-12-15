// Offline review of a single synthetic lender handoff received on stdin.
// The application supplies both approved IDs and the previous funding tx.
// Archive, acknowledgment and PSBT bytes are lowercase hex for this transport.
import { readFileSync } from "node:fs";
import { verifyLenderPreapproval } from "../dist/node.js";

function bytes(value) {
  if (typeof value !== "string" || !/^(?:[0-9a-f]{2})+$/.test(value))
    throw new TypeError("expected lowercase hexadecimal");
  return Buffer.from(value, "hex");
}

const data = JSON.parse(readFileSync(0, "utf8"));
const review = await verifyLenderPreapproval(
  bytes(data.previousArchive), data.previousId, { fundingTx: data.previousFunding },
  {
    archiveFrame: bytes(data.nextArchive),
    approvedOfferId: data.nextId,
    backupAcks: data.backupAcks.map(bytes),
    lenderPsbt: bytes(data.psbt),
  },
);
const { successor, inputs, change, feeSats, collateralDeltaSats, predecessorInput,
        estimatedWeight, estimatedVbytes } = review;
process.stdout.write(JSON.stringify({
  approvedOfferId: successor.offerId,
  fundingTxid: successor.fundingTxid,
  predecessorInput, inputs, change, feeSats, collateralDeltaSats,
  estimatedWeight, estimatedVbytes,
}, (_, v) => typeof v === "bigint" ? v.toString() : v));
