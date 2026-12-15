import assert from "node:assert/strict";
import test from "node:test";

import {
  buildBackupAckPreimage,
  bytesToHex,
  classifyScriptPubkey,
  computeArchiveSha256,
  computeOfferId,
  EMPTY_SHA256_HEX,
  expectedNumericCommitmentLabels,
  HdkOpeningError,
  hexToBytes,
  inspectShrincsSignature,
  LOCKTIME_HEIGHT_MAX,
  MAX_MONEY_SATS,
  numericDigitLabel,
  parseReceiptJson,
  reviewAccept,
  reviewArchive,
  reviewBackupAck,
  reviewBackupAcks,
  reviewOffer,
  reviewSign,
  sha256,
  SHRINCS_STATELESS_SIGNATURE_SIZE,
  verifyNamedOpening,
  verifyNumericObservation,
  verifyNumericPrefixOpenings,
  verifyReceipt,
  verifyReceiptJson,
  type Announcement,
  type Archive,
  type BackupAck,
  type Digest,
  type Offer,
} from "../src/index.js";

function makeKey(tag: number): string {
  return tag.toString(16).padStart(2, "0").repeat(48);
}

function makeOutpoint(tag: number, vout = 0): string {
  return `${tag.toString(16).padStart(2, "0").repeat(32)}:${vout}`;
}

function makeP2wpkh(tag: number): string {
  return `0014${tag.toString(16).padStart(2, "0").repeat(20)}`;
}

function makeP2tr(tag: number): string {
  return `5120${tag.toString(16).padStart(2, "0").repeat(32)}`;
}

function makeP2mr(tag: number): string {
  return `5220${tag.toString(16).padStart(2, "0").repeat(32)}`;
}

function makeP2wsh(tag: number): string {
  return `0020${tag.toString(16).padStart(2, "0").repeat(32)}`;
}

function makeStatelessSig(fillByte = 0xa5): string {
  return `ff${fillByte.toString(16).padStart(2, "0").repeat(SHRINCS_STATELESS_SIGNATURE_SIZE - 1)}`;
}

function makeStatefulSig(depth: number, leafIndex: bigint, fillByte = 0x5a): string {
  const indexSize = Math.ceil(Math.min(depth, 64) / 8);
  const size = 1 + 16 + indexSize + 514 + depth * 16;
  const bytes = new Uint8Array(size).fill(fillByte);
  bytes[0] = 255 - depth;
  let idx = leafIndex;
  for (let i = indexSize - 1; i >= 0; i--) {
    bytes[17 + i] = Number(idx & 0xffn);
    idx >>= 8n;
  }
  return bytesToHex(bytes);
}

async function syntheticOpening(oracleTag: number, label: string): Promise<Digest> {
  return sha256(new TextEncoder().encode(`synthetic-opening:${oracleTag}:${label}`));
}

async function syntheticAnnouncement(
  oracleTag: number,
  labels: readonly string[],
): Promise<{ announcement: Announcement; openings: Map<string, Digest> }> {
  const openings = new Map<string, Digest>();
  const commitments = new Map<string, Digest>();
  for (const label of labels) {
    const opening = await syntheticOpening(oracleTag, label);
    openings.set(label, opening);
    commitments.set(label, await sha256(opening));
  }
  return {
    announcement: {
      commitments,
      signature: makeStatelessSig(oracleTag),
    },
    openings,
  };
}

test("inspectShrincsSignature validates stateless and stateful SHRINCS v0.2.0 wire framing", () => {
  // Stateless exact 5777 bytes with 0xff prefix
  const stateless = inspectShrincsSignature(makeStatelessSig(0x11));
  assert.deepEqual(stateless, { valid: true, mode: "stateless", byteLength: 5777 });

  assert.equal(inspectShrincsSignature("").valid, false);
  assert.equal(inspectShrincsSignature("ff" + "11".repeat(5775)).valid, false);
  assert.equal(inspectShrincsSignature("ff" + "11".repeat(5777)).valid, false);
  assert.equal(inspectShrincsSignature("fe" + "11".repeat(5776)).valid, false);

  // Stateful boundary depths: 1 (548B), 4 (596B), 8 (660B), 9 (677B), 63, 64, 255 (4619B)
  const expectedSizes: readonly [number, number, bigint][] = [
    [1, 548, 1n],
    [4, 596, 15n],
    [8, 660, 255n],
    [9, 677, 511n],
    [63, 1547, (1n << 63n) - 1n],
    [64, 1563, (1n << 64n) - 1n],
    [255, 4619, (1n << 64n) - 1n],
  ];
  for (const [depth, expectedLen, maxIdx] of expectedSizes) {
    const sig = makeStatefulSig(depth, maxIdx);
    const info = inspectShrincsSignature(sig);
    assert.equal(info.valid, true, `depth ${depth}`);
    assert.equal(info.mode, "stateful");
    if (info.mode === "stateful") {
      assert.equal(info.byteLength, expectedLen);
      assert.equal(info.leafDepth, depth);
      assert.equal(info.leafIndex, maxIdx);
    }
    // Truncated by 1 byte or extended by 1 byte rejected
    assert.equal(inspectShrincsSignature(sig.slice(0, -2)).valid, false, `short depth ${depth}`);
    assert.equal(inspectShrincsSignature(sig + "00").valid, false, `long depth ${depth}`);
  }

  // Leaf index out of range for depth < 64 (e.g. depth 4 allows 0..15, not 16)
  const overflowDepth4 = makeStatefulSig(4, 16n);
  const badInfo = inspectShrincsSignature(overflowDepth4);
  assert.equal(badInfo.valid, false);
  assert.equal(badInfo.mode, "invalid");
});

test("reviews multi-oracle quorum offer with explicit funding and verifies quorum receipts", async () => {
  const labels = ["due", "paid"];
  const o0 = await syntheticAnnouncement(1, labels);
  const o1 = await syntheticAnnouncement(2, labels);
  const o2 = await syntheticAnnouncement(3, labels);

  const source = makeOutpoint(0x10, 0);
  const secondInput = makeOutpoint(0x11, 2);
  const thirdInput = makeOutpoint(0x12, 1);

  const offer: Offer = {
    terms: {
      profile: "hash-cover",
      event_id: new Uint8Array(32).fill(0x22),
      oracle: makeKey(1),
      source,
      locked_sats: 100_000n,
      exit_fee_sats: 1_000n,
      outcomes: new Map([
        ["due", [{ value: 99_000n, script_pubkey: makeP2mr(0x31) }]],
        [
          "paid",
          [
            { value: 80_000n, script_pubkey: makeP2tr(0x32) },
            { value: 19_000n, script_pubkey: makeP2wpkh(0x33) },
          ],
        ],
      ]),
      timeout: null,
    },
    borrower: { exits: makeKey(10), joint: makeKey(11) },
    lender: { exits: makeKey(12), joint: makeKey(13) },
    announcement: o0.announcement,
    policy: {
      threshold: 2,
      additional: [
        [makeKey(2), o1.announcement],
        [makeKey(3), o2.announcement],
      ],
      bits: null,
    },
    funding: {
      inputs: [
        { outpoint: source, output: { value: 60_000n, script_pubkey: makeP2mr(0x40) } },
        { outpoint: secondInput, output: { value: 30_000n, script_pubkey: makeP2tr(0x41) } },
        { outpoint: thirdInput, output: { value: 25_000n, script_pubkey: makeP2wpkh(0x42) } },
      ],
      change: [{ value: 13_500n, script_pubkey: makeP2wpkh(0x43) }],
      fee_sats: 1_500n,
    },
  };

  const review = await reviewOffer(offer);
  assert.equal(review.valid, true);
  assert.deepEqual(review.issues, []);
  assert.equal(review.funding.mode, "explicit-plan");
  assert.equal(review.funding.plan?.totalInputSats, 115_000n);
  assert.equal(review.funding.plan?.totalChangeSats, 13_500n);
  assert.equal(review.funding.plan?.feeSats, 1_500n);
  assert.equal(review.funding.plan?.balanced, true);
  assert.deepEqual(
    review.funding.plan?.inputs.map((i) => i.output.scriptType),
    ["p2mr", "p2tr", "p2wpkh"],
  );
  assert.equal(review.oraclePolicy.kind, "enumerated");
  assert.equal(review.oraclePolicy.threshold, 2);
  assert.equal(review.oraclePolicy.oracleCount, 3);
  assert.equal(review.exits.exitCount, 2);
  assert.equal(review.exits.timeout, null);

  // Single-oracle named opening check works at individual level
  const single = await verifyNamedOpening(offer, "due", o2.openings.get("due")!, 2);
  assert.equal(single.oracleIndex, 2);
  assert.equal(single.exitIndex, 0);

  // Single-oracle Event receipt FAILS quorum threshold (1 < 2)
  await assert.rejects(
    verifyReceipt(offer, {
      kind: "event",
      label: "due",
      opening: o0.openings.get("due")!,
    }),
    (err: unknown) => err instanceof HdkOpeningError && err.code === "INSUFFICIENT_QUORUM",
  );

  // 2-of-3 Quorum receipt with oracle 2 and oracle 0 (out of order) SUCCEEDS
  const quorumResult = await verifyReceiptJson(
    offer,
    JSON.stringify({
      kind: "quorum",
      label: "due",
      votes: [
        [2, Array.from(o2.openings.get("due")!)],
        [0, Array.from(o0.openings.get("due")!)],
      ],
    }),
  );
  assert.equal(quorumResult.kind, "quorum");
  assert.equal(quorumResult.label, "due");
  assert.deepEqual(quorumResult.matchedOracles, [0, 2]);
  assert.equal(quorumResult.threshold, 2);

  // Duplicate oracle vote rejected
  await assert.rejects(
    verifyReceipt(offer, {
      kind: "quorum",
      label: "due",
      votes: [
        [0, o0.openings.get("due")!],
        [0, o0.openings.get("due")!],
      ],
    }),
    (err: unknown) => err instanceof HdkOpeningError && err.code === "DUPLICATE_ORACLE_VOTE",
  );

  // Cross-label opening rejected
  await assert.rejects(
    verifyReceipt(offer, {
      kind: "quorum",
      label: "due",
      votes: [
        [0, o0.openings.get("due")!],
        [1, o1.openings.get("paid")!],
      ],
    }),
    (err: unknown) => err instanceof HdkOpeningError && err.code === "INVALID_OPENING",
  );

  // Timeout receipt rejected when timeout is null
  await assert.rejects(
    verifyReceipt(offer, { kind: "timeout" }),
    (err: unknown) => err instanceof HdkOpeningError && err.code === "NO_TIMEOUT_AGREED",
  );
});

test("verifies numeric multi-oracle full observations and prefix-only SHA-256 openings including 63-bit values", async () => {
  // 1. 4-bit numeric contract with prefix cover: "0" (0..7), "10" (8..11), "11" (12..15)
  const bits = 4;
  const digitLabels = expectedNumericCommitmentLabels(bits);
  const o0 = await syntheticAnnouncement(20, digitLabels);
  const o1 = await syntheticAnnouncement(21, digitLabels);
  const o2 = await syntheticAnnouncement(22, digitLabels);

  const numericOffer: Offer = {
    terms: {
      profile: "typed",
      event_id: new Uint8Array(32).fill(0x55),
      oracle: makeKey(20),
      source: makeOutpoint(0x60, 0),
      locked_sats: 50_000n,
      exit_fee_sats: 500n,
      outcomes: new Map([
        ["0", [{ value: 49_500n, script_pubkey: makeP2mr(1) }]],
        ["10", [{ value: 49_500n, script_pubkey: makeP2mr(2) }]],
        ["11", [{ value: 49_500n, script_pubkey: makeP2mr(3) }]],
      ]),
      timeout: { height: 500, outputs: [{ value: 49_500n, script_pubkey: makeP2mr(4) }] },
    },
    borrower: { exits: makeKey(30), joint: makeKey(31) },
    lender: { exits: makeKey(32), joint: makeKey(33) },
    announcement: o0.announcement,
    policy: {
      threshold: 2,
      additional: [
        [makeKey(21), o1.announcement],
        [makeKey(22), o2.announcement],
      ],
      bits,
    },
  };

  const review = await reviewOffer(numericOffer);
  assert.equal(review.valid, true);
  assert.equal(review.oraclePolicy.kind, "numeric");
  assert.equal(review.oraclePolicy.bits, 4);
  assert.equal(review.oraclePolicy.domainSize, 16n);
  assert.equal(review.oraclePolicy.maxNumericWitnessItems, 3 * 2);
  assert.deepEqual(review.exits.outcomes[0]?.numericRange, { start: 0n, end: 7n, prefixBits: 1 });
  assert.deepEqual(review.exits.outcomes[1]?.numericRange, { start: 8n, end: 11n, prefixBits: 2 });
  assert.deepEqual(review.exits.outcomes[2]?.numericRange, { start: 12n, end: 15n, prefixBits: 2 });

  const buildObservation = (openings: Map<string, Digest>, value: bigint) => {
    const bin = value.toString(2).padStart(bits, "0");
    return {
      value,
      openings: Array.from(bin, (bit, i) => openings.get(numericDigitLabel(bits, i, bit as "0" | "1"))!),
    };
  };

  // Oracle 0 observes 9 (1001), oracle 1 observes 11 (1011) -> both in prefix "10"!
  const obs0 = buildObservation(o0.openings, 9n);
  const obs1 = buildObservation(o1.openings, 11n);
  const obs2Conflict = buildObservation(o2.openings, 12n); // 1100 -> prefix "11"

  const checkedObs0 = await verifyNumericObservation(numericOffer, obs0, 0);
  assert.equal(checkedObs0.matchedLabel, "10");
  assert.equal(checkedObs0.binary, "1001");
  assert.equal(checkedObs0.revealedPrefixOpenings.length, 2);

  // Full numeric quorum receipt succeeds and reveals ONLY the 2-bit prefix openings
  const numResult = await verifyReceipt(numericOffer, {
    kind: "numeric",
    votes: [
      [0, obs0],
      [1, obs1],
    ],
  });
  assert.equal(numResult.kind, "numeric");
  assert.equal(numResult.label, "10");
  assert.equal(numResult.exitIndex, 1);
  assert.equal(numResult.revealedPrefixLength, 2);
  assert.equal(numResult.revealedPrefixOpenings?.get(0)?.length, 2);
  assert.equal(numResult.revealedPrefixOpenings?.get(1)?.length, 2);

  // Prefix-only verification works with JUST the 2 revealed prefix openings (no lower bits!)
  const prefixResult = await verifyNumericPrefixOpenings(numericOffer, "10", [
    { oracleIndex: 0, prefixOpenings: checkedObs0.revealedPrefixOpenings },
    { oracleIndex: 1, prefixOpenings: obs1.openings.slice(0, 2) },
  ]);
  assert.equal(prefixResult.kind, "numeric-prefix");
  assert.equal(prefixResult.label, "10");
  assert.deepEqual(prefixResult.matchedOracles, [0, 1]);

  // Tampered prefix digit fails prefix verification
  const badPrefix = new Uint8Array(obs1.openings[1]!);
  badPrefix[0] = badPrefix[0]! ^ 1;
  await assert.rejects(
    verifyNumericPrefixOpenings(numericOffer, "10", [
      { oracleIndex: 0, prefixOpenings: obs0.openings.slice(0, 2) },
      { oracleIndex: 1, prefixOpenings: [obs1.openings[0]!, badPrefix] },
    ]),
    (err: unknown) => err instanceof HdkOpeningError && err.code === "INVALID_OPENING",
  );

  // Conflicting prefixes across oracles rejected
  await assert.rejects(
    verifyReceipt(numericOffer, {
      kind: "numeric",
      votes: [
        [0, obs0],
        [2, obs2Conflict],
      ],
    }),
    (err: unknown) => err instanceof HdkOpeningError && err.code === "CONFLICTING_NUMERIC_PREFIX",
  );

  // Tampered low-order digit in full Observation STILL fails full observation check!
  const tamperedObs0 = {
    ...obs0,
    openings: obs0.openings.map((d, i) => {
      if (i !== 3) return d;
      const copy = new Uint8Array(d);
      copy[0] = copy[0]! ^ 1;
      return copy;
    }),
  };
  await assert.rejects(
    verifyReceipt(numericOffer, {
      kind: "numeric",
      votes: [
        [0, tamperedObs0],
        [1, obs1],
      ],
    }),
    (err: unknown) => err instanceof HdkOpeningError && err.code === "INVALID_OPENING",
  );

  // Timeout receipt succeeds on this offer
  const timeoutRes = await verifyReceipt(numericOffer, { kind: "timeout" });
  assert.equal(timeoutRes.kind, "timeout");
  assert.equal(timeoutRes.exitIndex, 3);
  assert.equal(timeoutRes.timeoutHeight, 500);

  // 2. 63-bit numeric contract with exact 63-bit value (> Number.MAX_SAFE_INTEGER)
  const bits63 = 63;
  const labels63 = expectedNumericCommitmentLabels(bits63);
  const o63 = await syntheticAnnouncement(70, labels63);
  const offer63: Offer = {
    terms: {
      profile: "typed",
      event_id: new Uint8Array(32).fill(0x70),
      oracle: makeKey(70),
      source: makeOutpoint(0x70, 0),
      locked_sats: 10_000n,
      exit_fee_sats: 1_000n,
      outcomes: new Map([
        ["0", [{ value: 9_000n, script_pubkey: makeP2mr(71) }]],
        ["1", [{ value: 9_000n, script_pubkey: makeP2mr(72) }]],
      ]),
      timeout: null,
    },
    borrower: { exits: makeKey(73), joint: makeKey(74) },
    lender: { exits: makeKey(75), joint: makeKey(76) },
    announcement: o63.announcement,
    policy: { threshold: 1, additional: [], bits: bits63 },
  };
  const rev63 = await reviewOffer(offer63);
  assert.equal(rev63.valid, true);
  assert.equal(rev63.oraclePolicy.domainSize, 1n << 63n);
  assert.equal(rev63.exits.outcomes[1]?.numericRange?.end, (1n << 63n) - 1n);

  const hugeVal = 9_223_372_036_854_775_807n; // 2^63 - 1
  const bin63 = hugeVal.toString(2).padStart(63, "0");
  const openings63 = Array.from(bin63, (bit, i) =>
    Array.from(o63.openings.get(numericDigitLabel(63, i, bit as "0" | "1"))!),
  );
  const rawNumericReceipt = `{"kind":"numeric","votes":[[0,{"value":${hugeVal.toString(10)},"openings":${JSON.stringify(openings63)}}]]}`;
  const parsedReceipt = parseReceiptJson(rawNumericReceipt);
  assert.equal(parsedReceipt.kind, "numeric");
  if (parsedReceipt.kind === "numeric") {
    assert.equal(parsedReceipt.votes[0]?.[1].value, hugeVal);
  }
  const verified63 = await verifyReceiptJson(offer63, rawNumericReceipt);
  assert.equal(verified63.label, "1");
  assert.equal(verified63.numericValues?.[0]?.[1], hugeVal);
});

test("reviewOffer, reviewAccept, reviewSign, and reviewBackupAcks catch structural and economic violations", async () => {
  const labels = ["a", "b"];
  const o0 = await syntheticAnnouncement(80, labels);
  const validOffer: Offer = {
    terms: {
      profile: "typed",
      event_id: new Uint8Array(32).fill(0x80),
      oracle: makeKey(80),
      source: makeOutpoint(0x80, 0),
      locked_sats: 10_000n,
      exit_fee_sats: 1_000n,
      outcomes: new Map([
        ["a", [{ value: 9_000n, script_pubkey: makeP2mr(81) }]],
        ["b", [{ value: 9_000n, script_pubkey: makeP2mr(82) }]],
      ]),
      timeout: { height: LOCKTIME_HEIGHT_MAX, outputs: [{ value: 9_000n, script_pubkey: makeP2mr(83) }] },
    },
    borrower: { exits: makeKey(84), joint: makeKey(85) },
    lender: { exits: makeKey(86), joint: makeKey(87) },
    announcement: o0.announcement,
  };

  assert.equal((await reviewOffer(validOffer)).valid, true);

  // Collect various structural failures
  const brokenOffer: Offer = {
    ...validOffer,
    terms: {
      ...validOffer.terms,
      source: `${"0".repeat(64)}:4294967295`, // null outpoint
      reserve: {
        outpoint: makeOutpoint(0x88, 0),
        output: { value: MAX_MONEY_SATS + 1n, script_pubkey: "6a04deadbeef" }, // non-witness + > MAX_MONEY
      },
      locked_sats: MAX_MONEY_SATS + 1n,
      exit_fee_sats: MAX_MONEY_SATS + 1n,
      outcomes: new Map([
        ["a", [{ value: 5_000n, script_pubkey: makeP2mr(81) }]], // doesn't balance
        ["b", [{ value: 0n, script_pubkey: "" }]], // zero value + empty script
      ]),
      timeout: { height: LOCKTIME_HEIGHT_MAX + 1, outputs: [] }, // timestamp locktime + empty outputs
    },
    lender: { exits: makeKey(84), joint: makeKey(87) }, // duplicates borrower.exits
    announcement: {
      commitments: new Map([
        ["a", hexToBytes(EMPTY_SHA256_HEX, 32)], // SHA256("") forbidden
        ["b", hexToBytes(EMPTY_SHA256_HEX, 32)], // duplicate + empty
      ]),
      signature: makeStatefulSig(4, 0n), // announcements must be stateless!
    },
    funding: {
      inputs: [
        { outpoint: makeOutpoint(0x99, 0), output: { value: 5_000n, script_pubkey: makeP2wsh(1) } },
      ],
      change: [],
      fee_sats: 0n,
    },
  };

  const brokenReview = await reviewOffer(brokenOffer);
  assert.equal(brokenReview.valid, false);
  const codes = new Set(brokenReview.issues.map((i) => i.code));
  for (const expectedCode of [
    "DUPLICATE_KEY",
    "NULL_SOURCE_OUTPOINT",
    "INVALID_RESERVE_SCRIPT",
    "INVALID_RESERVE_VALUE",
    "LOCKED_SATS_EXCEEDS_MAX_MONEY",
    "INVALID_EXIT_FEE",
    "CONFLICTING_RESERVE_AND_FUNDING",
    "FUNDING_FIRST_INPUT_MISMATCH",
    "UNSUPPORTED_FUNDING_INPUT_SCRIPT",
    "ZERO_FUNDING_FEE",
    "FUNDING_BALANCE_MISMATCH",
    "INVALID_TIMEOUT_HEIGHT",
    "EMPTY_EXIT_OUTPUTS",
    "ZERO_OUTPUT_VALUE",
    "EMPTY_SCRIPT_PUBKEY",
    "EXIT_VALUE_MISMATCH",
    "EMPTY_OPENING_COMMITMENT",
    "INVALID_ANNOUNCEMENT_SIGNATURE_FORMAT",
  ]) {
    assert.ok(codes.has(expectedCode), `expected review issue ${expectedCode}, got ${[...codes].join(", ")}`);
  }

  // Exit batch review catches wrong count, invalid signature framing, and reused stateful leaf index
  const offerId = await computeOfferId(validOffer);
  const acceptValid = {
    offer_id: offerId,
    lender: [makeStatefulSig(2, 0n), makeStatefulSig(2, 1n), makeStatefulSig(2, 2n)],
  };
  const signValid = {
    offer_id: offerId,
    borrower: [makeStatelessSig(1), makeStatelessSig(2), makeStatelessSig(3)],
  };
  assert.equal((await reviewAccept(acceptValid, validOffer)).valid, true);
  assert.equal((await reviewSign(signValid, validOffer)).valid, true);

  const acceptDuplicateLeaf = await reviewAccept(
    {
      offer_id: offerId,
      lender: [makeStatefulSig(2, 0n), makeStatefulSig(2, 0n), "deadbeef"],
    },
    validOffer,
  );
  assert.equal(acceptDuplicateLeaf.valid, false);
  const acceptCodes = new Set(acceptDuplicateLeaf.issues.map((i) => i.code));
  assert.ok(acceptCodes.has("DUPLICATE_STATEFUL_LEAF_INDEX"));
  assert.ok(acceptCodes.has("INVALID_EXIT_SIGNATURE_FORMAT"));

  // BackupAck pair review against canonical Archive
  const archive: Archive = { offer: validOffer, accept: acceptValid, sign: signValid };
  const archiveReview = await reviewArchive(archive);
  assert.equal(archiveReview.valid, true);
  const archiveSha = await computeArchiveSha256(archive);
  assert.equal(bytesToHex(archiveSha), archiveReview.archiveSha256Hex);

  const borrowerAck: BackupAck = {
    offer_id: offerId,
    role: "borrower",
    archive_sha256: archiveSha,
    signature: makeStatelessSig(0x90),
  };
  const lenderAck: BackupAck = {
    offer_id: offerId,
    role: "lender",
    archive_sha256: archiveSha,
    signature: makeStatelessSig(0x91),
  };

  const singleAckReview = await reviewBackupAck(borrowerAck, { archive });
  assert.equal(singleAckReview.valid, true);
  assert.equal(singleAckReview.expectedSignerJointKey, validOffer.borrower.joint);
  assert.equal(singleAckReview.offerIdMatches, true);
  assert.equal(singleAckReview.archiveSha256Matches, true);
  assert.equal(singleAckReview.signingContext, "hdk/regtest/backup/v1");
  assert.deepEqual(
    singleAckReview.signingPreimage,
    buildBackupAckPreimage("borrower", offerId, archiveSha),
  );
  assert.equal(singleAckReview.signingPreimage[0], 0);
  assert.equal(singleAckReview.verificationBoundary.notVerified.shrincsSignatures, false);

  // Pair review accepts either order
  const pairAB = await reviewBackupAcks(archive, borrowerAck, lenderAck);
  const pairBA = await reviewBackupAcks(archive, lenderAck, borrowerAck);
  assert.equal(pairAB.valid, true);
  assert.equal(pairBA.valid, true);
  assert.equal(pairBA.lender?.signingPreimage[0], 1);
  assert.equal(pairBA.lender?.expectedSignerJointKey, validOffer.lender.joint);

  // Reject duplicate role, wrong archive_sha256, and stateful signature on BackupAck
  const dupRolePair = await reviewBackupAcks(archive, borrowerAck, borrowerAck);
  assert.equal(dupRolePair.valid, false);
  assert.ok(dupRolePair.issues.some((i) => i.code === "DUPLICATE_ACK_ROLE"));

  const wrongHash = new Uint8Array(archiveSha);
  wrongHash[0] = wrongHash[0]! ^ 1;
  const badAckReview = await reviewBackupAck(
    {
      ...lenderAck,
      archive_sha256: wrongHash,
      signature: makeStatefulSig(4, 0n),
    },
    { archive },
  );
  assert.equal(badAckReview.valid, false);
  assert.equal(badAckReview.archiveSha256Matches, false);
  assert.ok(badAckReview.issues.some((i) => i.code === "ARCHIVE_SHA256_MISMATCH"));
  assert.ok(badAckReview.issues.some((i) => i.code === "INVALID_ACK_SIGNATURE_FORMAT"));

  // Script classification coverage
  assert.equal(classifyScriptPubkey(makeP2wpkh(1)).scriptType, "p2wpkh");
  assert.equal(classifyScriptPubkey(makeP2wsh(1)).scriptType, "p2wsh");
  assert.equal(classifyScriptPubkey(makeP2tr(1)).scriptType, "p2tr");
  assert.equal(classifyScriptPubkey(makeP2mr(1)).scriptType, "p2mr");
  assert.equal(classifyScriptPubkey("5304deadbeef").scriptType, "witness-other");
  assert.equal(classifyScriptPubkey("6a02cafe").scriptType, "non-witness");
  assert.equal(classifyScriptPubkey("").scriptType, "empty");
});

test("reviewOffer rejects incomplete/overlapping numeric prefix covers, invalid bit widths, and >208 witness budget", async () => {
  const labels4 = expectedNumericCommitmentLabels(4);
  const o0 = await syntheticAnnouncement(101, labels4);
  const baseNumeric: Offer = {
    terms: {
      profile: "typed",
      event_id: new Uint8Array(32).fill(0xc1),
      oracle: makeKey(101),
      source: makeOutpoint(0xc1, 0),
      locked_sats: 10_000n,
      exit_fee_sats: 1_000n,
      outcomes: new Map([
        ["0", [{ value: 9_000n, script_pubkey: makeP2mr(1) }]],
        ["10", [{ value: 9_000n, script_pubkey: makeP2mr(2) }]],
      ]), // incomplete (missing "11")
      timeout: null,
    },
    borrower: { exits: makeKey(102), joint: makeKey(103) },
    lender: { exits: makeKey(104), joint: makeKey(105) },
    announcement: o0.announcement,
    policy: { threshold: 1, additional: [], bits: 4 },
  };

  const incomplete = await reviewOffer(baseNumeric);
  assert.equal(incomplete.valid, false);
  assert.ok(incomplete.issues.some((i) => i.code === "INCOMPLETE_NUMERIC_PREFIX_COVER"));

  // Overlapping prefixes: "0", "01", "1"
  const overlapping = await reviewOffer({
    ...baseNumeric,
    terms: {
      ...baseNumeric.terms,
      outcomes: new Map([
        ["0", [{ value: 9_000n, script_pubkey: makeP2mr(1) }]],
        ["01", [{ value: 9_000n, script_pubkey: makeP2mr(2) }]],
        ["1", [{ value: 9_000n, script_pubkey: makeP2mr(3) }]],
      ]),
    },
  });
  assert.equal(overlapping.valid, false);
  assert.ok(overlapping.issues.some((i) => i.code === "INVALID_NUMERIC_PREFIX_COVER"));

  // Invalid bits (0 and 64)
  for (const badBits of [0, 64]) {
    const res = await reviewOffer({
      ...baseNumeric,
      policy: { threshold: 1, additional: [], bits: badBits },
    });
    assert.equal(res.valid, false);
    assert.ok(res.issues.some((i) => i.code === "INVALID_NUMERIC_BITS"));
  }

  // Witness budget check: 4 oracles * 53-bit prefix = 212 > 208
  const bits53 = 53;
  const labels53 = expectedNumericCommitmentLabels(bits53);
  const oracles53 = await Promise.all([110, 111, 112, 113].map((tag) => syntheticAnnouncement(tag, labels53)));
  const prefixes53 = new Map<string, readonly { value: bigint; script_pubkey: string }[]>();
  // Minimal complete prefix cover reaching depth 53: "0"*53, "0"*52 + "1", "0"*51 + "1", ..., "1"
  prefixes53.set("0".repeat(53), [{ value: 9_000n, script_pubkey: makeP2mr(1) }]);
  for (let i = 52; i >= 0; i--) {
    prefixes53.set(`${"0".repeat(i)}1`, [{ value: 9_000n, script_pubkey: makeP2mr(2) }]);
  }
  const overBudget = await reviewOffer({
    terms: {
      profile: "typed",
      event_id: new Uint8Array(32).fill(0xc2),
      oracle: makeKey(110),
      source: makeOutpoint(0xc2, 0),
      locked_sats: 10_000n,
      exit_fee_sats: 1_000n,
      outcomes: prefixes53,
      timeout: null,
    },
    borrower: { exits: makeKey(120), joint: makeKey(121) },
    lender: { exits: makeKey(122), joint: makeKey(123) },
    announcement: oracles53[0]!.announcement,
    policy: {
      threshold: 2,
      additional: [
        [makeKey(111), oracles53[1]!.announcement],
        [makeKey(112), oracles53[2]!.announcement],
        [makeKey(113), oracles53[3]!.announcement],
      ],
      bits: bits53,
    },
  });
  assert.equal(overBudget.valid, false);
  assert.equal(overBudget.oraclePolicy.maxNumericWitnessItems, 212);
  assert.ok(overBudget.issues.some((i) => i.code === "NUMERIC_WITNESS_BUDGET_EXCEEDED"));
});
