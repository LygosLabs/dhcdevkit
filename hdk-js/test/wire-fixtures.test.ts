import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import {
  bytesToHex,
  computeArchiveSha256,
  computeOfferId,
  computeOfferIdHex,
  decodeAccept,
  decodeArchive,
  decodeFrame,
  decodeOffer,
  decodeSign,
  encodeFrame,
  encodeMessageJson,
  HdkOpeningError,
  parseFrameHeader,
  parseMessageJson,
  reviewArchive,
  reviewOffer,
  sha256Hex,
  toCanonicalJsonBytes,
  verifyReceiptJson,
  type Offer,
} from "../src/index.js";

const here = dirname(fileURLToPath(import.meta.url));
const fixtureDir = resolve(here, "../../fixtures");

const ARCHIVE_JSON_BYTES = new Uint8Array(
  readFileSync(resolve(fixtureDir, "wire-archive.json")),
);
const RECEIPT_JSON_BYTES = new Uint8Array(
  readFileSync(resolve(fixtureDir, "wire-receipt.json")),
);

// Published vectors from HDK WIRE.md
const EXPECTED_OFFER_ID =
  "e8be5e03ca17f4556aaa8c7b5ac00405c27aea013c62e4823be5fc6a79184697";
const EXPECTED_OFFER_HEADER_PREFIX = "48444b0101010000411d";
const EXPECTED_REPAY_COMMITMENT =
  "b6223484d1b833d36244184cf6c92b36a82674d648ede18a84dae19f4822f368";

const EXPECTED_VECTORS = {
  offer: {
    length: 16_711,
    sha256: "34356160b43d32efd6f02f5c7730e5ffa13e8eb967ba04676aeddaa22b3b895a",
  },
  accept: {
    length: 15_713,
    sha256: "6dcf47790b8bfdd71e00d25e1cf0ec2a60a80b04e3b7eb1ff5f6784fd83ac6cc",
  },
  sign: {
    length: 15_715,
    sha256: "69777e0debce3c86a8914a1a717b9e4d92aa79282945eb53179f206b5a297390",
  },
  archive: {
    length: 48_083,
    sha256: "762fdc80aa1744cb81a52858a1b6870ee98657e9ae328a3531b4f6eed73aecbe",
  },
} as const;

/** Recursively alphabetize every plain JSON object's keys and pretty-print. */
function alphabetizeAndPrettyPrint(value: unknown): string {
  const sortObj = (v: unknown): unknown => {
    if (Array.isArray(v)) return v.map(sortObj);
    if (v !== null && typeof v === "object") {
      const record = v as Record<string, unknown>;
      const sorted: Record<string, unknown> = {};
      for (const k of Object.keys(record).sort()) {
        sorted[k] = sortObj(record[k]);
      }
      return sorted;
    }
    return v;
  };
  return `${JSON.stringify(sortObj(value), null, 2)}\n`;
}

test("real fixture vectors match WIRE.md offer ID, frame lengths, and SHA-256 digests", async () => {
  const archive = parseMessageJson("archive", ARCHIVE_JSON_BYTES);

  const offerIdHex = await computeOfferIdHex(archive.offer);
  assert.equal(offerIdHex, EXPECTED_OFFER_ID);

  const offerFrame = await encodeFrame("offer", archive.offer);
  const acceptFrame = await encodeFrame("accept", archive.accept);
  const signFrame = await encodeFrame("sign", archive.sign);
  const archiveFrame = await encodeFrame("archive", archive);

  // Check exact Offer header prefix + ID bytes
  assert.equal(
    bytesToHex(offerFrame.subarray(0, 42)),
    EXPECTED_OFFER_HEADER_PREFIX + EXPECTED_OFFER_ID,
  );

  // Check all four frame lengths and SHA-256 hashes
  for (const [kind, frame] of [
    ["offer", offerFrame],
    ["accept", acceptFrame],
    ["sign", signFrame],
    ["archive", archiveFrame],
  ] as const) {
    assert.equal(frame.byteLength, EXPECTED_VECTORS[kind].length, `${kind} length`);
    assert.equal(await sha256Hex(frame), EXPECTED_VECTORS[kind].sha256, `${kind} sha256`);

    const header = parseFrameHeader(frame.subarray(0, 42));
    assert.equal(header.kind, kind);
    assert.equal(header.offerIdHex, EXPECTED_OFFER_ID);
    assert.equal(header.totalFrameLength, frame.byteLength);
  }

  // Archive SHA-256 helper matches the full canonical Archive wire frame digest
  assert.equal(
    bytesToHex(await computeArchiveSha256(archive)),
    EXPECTED_VECTORS.archive.sha256,
  );

  // Decode all four frames strictly against pinned Offer ID (and unsolicited offer)
  const decodedOfferUnsolicited = await decodeOffer(offerFrame);
  const decodedOfferPinned = await decodeOffer(offerFrame, EXPECTED_OFFER_ID);
  const decodedAccept = await decodeAccept(acceptFrame, EXPECTED_OFFER_ID);
  const decodedSign = await decodeSign(signFrame, EXPECTED_OFFER_ID);
  const decodedArchive = await decodeArchive(archiveFrame, EXPECTED_OFFER_ID);

  assert.equal(await computeOfferIdHex(decodedOfferUnsolicited), EXPECTED_OFFER_ID);
  assert.equal(await computeOfferIdHex(decodedOfferPinned), EXPECTED_OFFER_ID);
  assert.deepEqual(toCanonicalJsonBytes("accept", decodedAccept), acceptFrame.subarray(42));
  assert.deepEqual(toCanonicalJsonBytes("sign", decodedSign), signFrame.subarray(42));
  assert.deepEqual(toCanonicalJsonBytes("archive", decodedArchive), archiveFrame.subarray(42));

  // Generic decodeFrame also works for every kind
  const genericAccept = await decodeFrame("accept", acceptFrame, await computeOfferId(archive.offer));
  assert.equal(genericAccept.lender.length, 13);
});

test("reordered pretty-printed fixture JSON reconstructs identical canonical binary frames", async () => {
  // All satoshi amounts in the demo fixture fit in safe integers, so JSON.parse + alphabetize
  // simulates an external JSON producer emitting keys in alphabetical order with whitespace.
  const raw = JSON.parse(new TextDecoder().decode(ARCHIVE_JSON_BYTES)) as {
    offer: unknown;
    accept: unknown;
    sign: unknown;
  };

  for (const [kind, obj] of [
    ["offer", raw.offer],
    ["accept", raw.accept],
    ["sign", raw.sign],
    ["archive", raw],
  ] as const) {
    const prettyReordered = alphabetizeAndPrettyPrint(obj);
    const frame = await encodeMessageJson(kind, prettyReordered);
    assert.equal(frame.byteLength, EXPECTED_VECTORS[kind].length);
    assert.equal(await sha256Hex(frame), EXPECTED_VECTORS[kind].sha256);
  }
});

test("fixture review surfaces exact funding, exit payouts, timeout, fees, commitments, and SHRINCS lengths", async () => {
  const archive = parseMessageJson("archive", ARCHIVE_JSON_BYTES);
  const offerReview = await reviewOffer(archive.offer);
  assert.equal(offerReview.valid, true);
  assert.deepEqual(offerReview.issues, []);
  assert.equal(offerReview.offerIdHex, EXPECTED_OFFER_ID);
  assert.equal(offerReview.profile, "typed");
  assert.equal(offerReview.funding.mode, "source-only");
  assert.equal(offerReview.funding.lockedSats, 10_000_000n);
  assert.equal(offerReview.funding.exitFeeSats, 10_000n);
  assert.equal(offerReview.funding.netExitPayoutSats, 9_990_000n);
  assert.equal(offerReview.exits.exitCount, 13);
  assert.equal(offerReview.exits.outcomes.length, 12);
  assert.equal(offerReview.exits.timeout?.height, 120);
  assert.equal(offerReview.exits.timeout?.exitIndex, 12);
  assert.equal(offerReview.exits.timeout?.totalPayoutSats, 9_990_000n);
  assert.equal(offerReview.oraclePolicy.kind, "enumerated");
  assert.equal(offerReview.oraclePolicy.threshold, 1);
  assert.equal(offerReview.oraclePolicy.oracleCount, 1);
  assert.equal(
    offerReview.oraclePolicy.oracles[0]?.commitments.get("repay"),
    EXPECTED_REPAY_COMMITMENT,
  );
  assert.equal(offerReview.oraclePolicy.oracles[0]?.signature.mode, "stateless");
  assert.equal(offerReview.oraclePolicy.oracles[0]?.signature.byteLength, 5777);

  // Explicit non-verification boundary
  assert.equal(offerReview.verificationBoundary.notVerified.shrincsSignatures, false);
  assert.equal(offerReview.verificationBoundary.notVerified.bitcoinChainState, false);
  assert.equal(offerReview.verificationBoundary.notVerified.keyAuthentication, false);

  const archiveReview = await reviewArchive(archive);
  assert.equal(archiveReview.valid, true);
  assert.equal(archiveReview.archiveFrameByteLength, EXPECTED_VECTORS.archive.length);
  assert.equal(archiveReview.archiveSha256Hex, EXPECTED_VECTORS.archive.sha256);
  assert.equal(archiveReview.accept.signatureCount, 13);
  assert.equal(archiveReview.sign.signatureCount, 13);

  // Fixture uses depth-4 stateful SHRINCS signatures (596 bytes) at indices 0..12
  for (let i = 0; i < 13; i++) {
    const lenderSig = archiveReview.accept.signatures[i]!;
    const borrowerSig = archiveReview.sign.signatures[i]!;
    assert.equal(lenderSig.valid, true);
    assert.equal(lenderSig.mode, "stateful");
    assert.equal(lenderSig.byteLength, 596);
    assert.equal(lenderSig.leafDepth, 4);
    assert.equal(lenderSig.leafIndex, BigInt(i));

    assert.equal(borrowerSig.valid, true);
    assert.equal(borrowerSig.mode, "stateful");
    assert.equal(borrowerSig.byteLength, 596);
    assert.equal(borrowerSig.leafDepth, 4);
    assert.equal(borrowerSig.leafIndex, BigInt(i));
  }
});

test("fixture event receipt verifies against announced SHA-256 commitment and fails on tamper", async () => {
  const archive = parseMessageJson("archive", ARCHIVE_JSON_BYTES);
  const verified = await verifyReceiptJson(archive, RECEIPT_JSON_BYTES);

  assert.equal(verified.kind, "event");
  assert.equal(verified.label, "repay");
  assert.equal(verified.exitIndex, 11);
  assert.equal(verified.outputs.length, 1);
  assert.equal(verified.outputs[0]?.value, 9_990_000n);
  assert.deepEqual(verified.matchedOracles, [0]);
  assert.equal(verified.verificationBoundary.notVerified.shrincsSignatures, false);

  // Flip one bit in the announced 'repay' commitment and confirm verification fails
  const tamperedCommitments = new Map(archive.offer.announcement.commitments);
  const repayDigest = new Uint8Array(tamperedCommitments.get("repay")!);
  repayDigest[0] = repayDigest[0]! ^ 1;
  tamperedCommitments.set("repay", repayDigest);
  const tamperedOffer: Offer = {
    ...archive.offer,
    announcement: {
      ...archive.offer.announcement,
      commitments: tamperedCommitments,
    },
  };
  await assert.rejects(
    verifyReceiptJson(tamperedOffer, RECEIPT_JSON_BYTES),
    (err: unknown) => err instanceof HdkOpeningError && err.code === "INVALID_OPENING",
  );
});
