import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import {
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import {
  bytesToHex,
  computeArchiveSha256,
  computeOfferId,
  computeOfferIdHex,
  concatBytes,
  encodeFrame,
  EXCHANGE_TRANSCRIPT_MAGIC,
  EXCHANGE_TRANSCRIPT_PREFIX,
  EXCHANGE_TRANSCRIPT_SLOT_COUNT,
  EXCHANGE_TRANSCRIPT_SLOTS,
  EXCHANGE_TRANSCRIPT_VERSION,
  ExchangeTranscript,
  HdkExchangeError,
  HdkWireError,
  hexToBytes,
  MAX_EXCHANGE_TRANSCRIPT_SIZE,
  MAX_FRAME_SIZE,
  normalizeExchangePins,
  parseExchangePinsJson,
  parseMessageJson,
  restoreExchangeTranscript,
  serializeExchangePinsBytes,
  serializeExchangePinsJson,
  sha256,
  type Archive,
  type BackupAck,
  type Digest,
  type ExchangeFrameSlot,
  type ExchangePins,
  type ExchangeVerifier,
  type Offer,
  type Party,
  type Role,
} from "../src/index.js";

const here = dirname(fileURLToPath(import.meta.url));
const pkgRoot = resolve(here, "../..");
const FIXTURE_ARCHIVE_BYTES = new Uint8Array(
  readFileSync(resolve(pkgRoot, "fixtures/wire-archive.json")),
);

function buildRawTranscript(slots: readonly [Uint8Array, Uint8Array, Uint8Array, Uint8Array, Uint8Array]): Uint8Array {
  let total = EXCHANGE_TRANSCRIPT_PREFIX.byteLength;
  for (const s of slots) {
    total += 4 + s.byteLength;
  }
  const out = new Uint8Array(total);
  const view = new DataView(out.buffer);
  out.set(EXCHANGE_TRANSCRIPT_PREFIX, 0);
  let offset = EXCHANGE_TRANSCRIPT_PREFIX.byteLength;
  for (const s of slots) {
    view.setUint32(offset, s.byteLength, false);
    offset += 4;
    out.set(s, offset);
    offset += s.byteLength;
  }
  return out;
}

const EMPTY = new Uint8Array(0);

async function makeFixtureWithAcks(opts?: { compact?: boolean }) {
  const baseArchive = parseMessageJson("archive", FIXTURE_ARCHIVE_BYTES);
  let offer: Offer;
  if (opts?.compact) {
    const { funding: _omitted, ...compactOffer } = baseArchive.offer;
    offer = compactOffer;
  } else {
    const terms = baseArchive.offer.terms;
    const { reserve: _omittedReserve, ...termsWithoutReserve } = terms;
    const fundingFee = 1_000n;
    const changeSats = 5_000n;
    offer = {
      ...baseArchive.offer,
      terms: termsWithoutReserve,
      funding: {
        inputs: [
          {
            outpoint: terms.source,
            output: {
              value: terms.locked_sats + fundingFee + changeSats,
              script_pubkey: "5220" + "11".repeat(32),
            },
          },
        ],
        change: [
          {
            value: changeSats,
            script_pubkey: "5220" + "22".repeat(32),
          },
        ],
        fee_sats: fundingFee,
      },
    };
  }
  const offerId = await computeOfferId(offer);
  const offerIdHex = bytesToHex(offerId);
  const accept = { ...baseArchive.accept, offer_id: offerId };
  const sign = { ...baseArchive.sign, offer_id: offerId };
  const archive: Archive = { offer, accept, sign };

  const offerFrame = await encodeFrame("offer", offer);
  const acceptFrame = await encodeFrame("accept", accept);
  const signFrame = await encodeFrame("sign", sign);
  const archiveFrame = await encodeFrame("archive", archive);
  const archiveSha256 = await computeArchiveSha256(archive);

  const borrowerAck: BackupAck = {
    offer_id: offerId,
    role: "borrower",
    archive_sha256: archiveSha256,
    signature: "ff" + "a1".repeat(5776),
  };
  const lenderAck: BackupAck = {
    offer_id: offerId,
    role: "lender",
    archive_sha256: archiveSha256,
    signature: "ff" + "b2".repeat(5776),
  };
  const borrowerAckFrame = await encodeFrame("ack", borrowerAck);
  const lenderAckFrame = await encodeFrame("ack", lenderAck);

  return {
    offer,
    offerId,
    offerIdHex,
    accept,
    sign,
    archive,
    archiveSha256,
    offerFrame,
    acceptFrame,
    signFrame,
    archiveFrame,
    borrowerAck,
    lenderAck,
    borrowerAckFrame,
    lenderAckFrame,
  };
}

function makeRecordingVerifier(opts?: {
  failOn?: keyof ExchangeVerifier;
  asyncMode?: boolean;
}) {
  const calls: { method: keyof ExchangeVerifier; argLengths: number[] }[] = [];
  const invoke = (method: keyof ExchangeVerifier, args: readonly (Uint8Array | undefined)[]) => {
    calls.push({
      method,
      argLengths: args.map((a) => (a === undefined ? -1 : a.byteLength)),
    });
    if (opts?.failOn === method) {
      const err = new Error(`mock cryptographic rejection in ${method}`);
      if (opts?.asyncMode) {
        return Promise.reject(err);
      }
      throw err;
    }
    return opts?.asyncMode ? Promise.resolve({ ok: true }) : { ok: true };
  };

  const verifier: ExchangeVerifier = {
    verifyOffer: (offerFrame, approvedOfferId) =>
      invoke("verifyOffer", [offerFrame, approvedOfferId]),
    verifyAccept: (offerFrame, acceptFrame, approvedOfferId) =>
      invoke("verifyAccept", [offerFrame, acceptFrame, approvedOfferId]),
    verifySign: (offerFrame, acceptFrame, signFrame, approvedOfferId) =>
      invoke("verifySign", [offerFrame, acceptFrame, signFrame, approvedOfferId]),
    verifyArchive: (archiveFrame, approvedOfferId) =>
      invoke("verifyArchive", [archiveFrame, approvedOfferId]),
    verifyBackupAck: (archiveFrame, approvedOfferId, ackFrame) =>
      invoke("verifyBackupAck", [archiveFrame, approvedOfferId, ackFrame]),
    verifyBackupAcks: (archiveFrame, approvedOfferId, ackAFrame, ackBFrame) =>
      invoke("verifyBackupAcks", [archiveFrame, approvedOfferId, ackAFrame, ackBFrame]),
  };

  return { verifier, calls };
}

test("ExchangePins JSON parsing, canonical Rust serde serialization, and strict rejection", async () => {
  const fixture = await makeFixtureWithAcks();
  const transcript = buildRawTranscript([fixture.offerFrame, EMPTY, EMPTY, EMPTY, EMPTY]);
  const digest = await sha256(transcript);

  const reviewPins: ExchangePins = {
    role: "borrower",
    party: fixture.offer.borrower,
    approved: null,
    transcript_sha256: digest,
  };
  const reviewJson = serializeExchangePinsJson(reviewPins);
  const reviewBytes = serializeExchangePinsBytes(reviewPins);
  assert.equal(
    reviewJson,
    `{"role":"borrower","party":{"exits":"${fixture.offer.borrower.exits}","joint":"${fixture.offer.borrower.joint}"},"approved":null,"transcript_sha256":[${Array.from(digest).join(",")}]}`,
  );
  assert.deepEqual(reviewBytes, new TextEncoder().encode(reviewJson));

  const parsedReview = parseExchangePinsJson(reviewBytes);
  assert.equal(parsedReview.role, "borrower");
  assert.deepEqual(parsedReview.party, fixture.offer.borrower);
  assert.equal(parsedReview.approved, null);
  assert.deepEqual(parsedReview.transcript_sha256, digest);

  // Approved pins serialize approved as 32-element u8 array matching Rust serde_json
  const approvedPins = normalizeExchangePins({
    role: "lender",
    party: fixture.offer.lender,
    approved: fixture.offerIdHex,
    transcript_sha256: bytesToHex(digest),
  });
  const approvedJson = serializeExchangePinsJson(approvedPins);
  assert.equal(
    approvedJson,
    `{"role":"lender","party":{"exits":"${fixture.offer.lender.exits}","joint":"${fixture.offer.lender.joint}"},"approved":[${Array.from(fixture.offerId).join(",")}],"transcript_sha256":[${Array.from(digest).join(",")}]}`,
  );
  const parsedApproved = parseExchangePinsJson(approvedJson);
  assert.deepEqual(parsedApproved.approved, fixture.offerId);
  assert.deepEqual(parsedApproved.transcript_sha256, digest);

  // Reject unknown fields, missing fields, duplicate keys, bad role, bad hex, out-of-range u8, hex digest in JSON
  assert.throws(
    () => parseExchangePinsJson(reviewJson.replace("{", '{"extra":1,')),
    (err: unknown) => err instanceof HdkWireError && err.code === "UNKNOWN_FIELD",
  );
  assert.throws(
    () =>
      parseExchangePinsJson(
        JSON.stringify({
          role: "borrower",
          party: fixture.offer.borrower,
          transcript_sha256: Array.from(digest),
        }),
      ),
    (err: unknown) => err instanceof HdkWireError && err.code === "MISSING_FIELD",
  );
  assert.throws(
    () => parseExchangePinsJson(reviewJson.replace('"role":"borrower"', '"role":"borrower","role":"borrower"')),
    (err: unknown) => err instanceof HdkWireError && err.code === "DUPLICATE_KEY",
  );
  assert.throws(
    () => parseExchangePinsJson(reviewJson.replace('"borrower"', '"oracle"')),
    (err: unknown) => err instanceof HdkWireError && err.code === "INVALID_ROLE",
  );
  assert.throws(
    () =>
      parseExchangePinsJson(
        reviewJson.replace(fixture.offer.borrower.exits, fixture.offer.borrower.exits.toUpperCase()),
      ),
    (err: unknown) => err instanceof HdkWireError && err.code === "INVALID_KEY",
  );
  assert.throws(
    () =>
      parseExchangePinsJson(
        JSON.stringify({
          role: "borrower",
          party: fixture.offer.borrower,
          approved: fixture.offerIdHex,
          transcript_sha256: Array.from(digest),
        }),
      ),
    (err: unknown) => err instanceof HdkWireError && err.code === "INVALID_DIGEST",
  );
  assert.throws(
    () =>
      parseExchangePinsJson(
        JSON.stringify({
          role: "borrower",
          party: fixture.offer.borrower,
          approved: null,
          transcript_sha256: [256, ...Array.from(digest).slice(1)],
        }),
      ),
    (err: unknown) => err instanceof HdkWireError && err.code === "INVALID_INTEGER",
  );
});

test("all 7 public phases distinguish structural-only inspection from verified signed reply, acknowledged archive, and funding eligibility", async () => {
  assert.deepEqual(EXCHANGE_TRANSCRIPT_MAGIC, new Uint8Array([0x48, 0x44, 0x4b, 0x58]));
  assert.equal(EXCHANGE_TRANSCRIPT_VERSION, 1);
  assert.equal(EXCHANGE_TRANSCRIPT_SLOT_COUNT, 5);
  assert.deepEqual(EXCHANGE_TRANSCRIPT_SLOTS, [
    "offer",
    "accept",
    "sign",
    "borrower-ack",
    "lender-ack",
  ]);
  assert.equal(MAX_EXCHANGE_TRANSCRIPT_SIZE, 5 + 5 * (4 + MAX_FRAME_SIZE));
  assert.equal(MAX_EXCHANGE_TRANSCRIPT_SIZE, 20_971_545);

  for (const compact of [false, true] as const) {
    const f = await makeFixtureWithAcks({ compact });

    const phases: {
      name: string;
      approved: Digest | null;
      slots: [Uint8Array, Uint8Array, Uint8Array, Uint8Array, Uint8Array];
      expectedStage: ExchangeTranscript["stage"];
      expectedVerifierCalls: (keyof ExchangeVerifier)[];
      expectedEligibilityWithVerifier: ExchangeTranscript["status"]["fundingEligibility"];
      availableSlots: ExchangeFrameSlot[];
    }[] = [
      {
        name: "review",
        approved: null,
        slots: [f.offerFrame, EMPTY, EMPTY, EMPTY, EMPTY],
        expectedStage: { kind: "review" },
        expectedVerifierCalls: ["verifyOffer"],
        expectedEligibilityWithVerifier: "not-approved",
        availableSlots: ["offer"],
      },
      {
        name: "awaiting-accept",
        approved: f.offerId,
        slots: [f.offerFrame, EMPTY, EMPTY, EMPTY, EMPTY],
        expectedStage: { kind: "awaiting-accept" },
        expectedVerifierCalls: ["verifyOffer"],
        expectedEligibilityWithVerifier: "awaiting-signatures",
        availableSlots: ["offer"],
      },
      {
        name: "awaiting-sign",
        approved: f.offerId,
        slots: [f.offerFrame, f.acceptFrame, EMPTY, EMPTY, EMPTY],
        expectedStage: { kind: "awaiting-sign" },
        expectedVerifierCalls: ["verifyAccept"],
        expectedEligibilityWithVerifier: "awaiting-signatures",
        availableSlots: ["offer", "accept"],
      },
      {
        name: "awaiting-backups-none",
        approved: f.offerId,
        slots: [f.offerFrame, f.acceptFrame, f.signFrame, EMPTY, EMPTY],
        expectedStage: { kind: "awaiting-backups", borrower: false, lender: false },
        expectedVerifierCalls: ["verifySign", "verifyArchive"],
        expectedEligibilityWithVerifier: "awaiting-backups",
        availableSlots: ["offer", "accept", "sign", "archive"],
      },
      {
        name: "awaiting-backups-borrower",
        approved: f.offerId,
        slots: [f.offerFrame, f.acceptFrame, f.signFrame, f.borrowerAckFrame, EMPTY],
        expectedStage: { kind: "awaiting-backups", borrower: true, lender: false },
        expectedVerifierCalls: ["verifySign", "verifyBackupAck"],
        expectedEligibilityWithVerifier: "awaiting-backups",
        availableSlots: ["offer", "accept", "sign", "archive", "borrower-ack"],
      },
      {
        name: "awaiting-backups-lender",
        approved: f.offerId,
        slots: [f.offerFrame, f.acceptFrame, f.signFrame, EMPTY, f.lenderAckFrame],
        expectedStage: { kind: "awaiting-backups", borrower: false, lender: true },
        expectedVerifierCalls: ["verifySign", "verifyBackupAck"],
        expectedEligibilityWithVerifier: "awaiting-backups",
        availableSlots: ["offer", "accept", "sign", "archive", "lender-ack"],
      },
      {
        name: "backed-up",
        approved: f.offerId,
        slots: [f.offerFrame, f.acceptFrame, f.signFrame, f.borrowerAckFrame, f.lenderAckFrame],
        expectedStage: { kind: "backed-up" },
        expectedVerifierCalls: ["verifySign", "verifyBackupAcks"],
        expectedEligibilityWithVerifier: compact
          ? "requires-funding-resolution"
          : "ready-for-wallet-handoff",
        availableSlots: ["offer", "accept", "sign", "archive", "borrower-ack", "lender-ack"],
      },
    ];

    const allSlots: ExchangeFrameSlot[] = [
      "offer",
      "accept",
      "sign",
      "archive",
      "borrower-ack",
      "lender-ack",
    ];

    for (const role of ["borrower", "lender"] as const) {
      const party: Party = role === "borrower" ? f.offer.borrower : f.offer.lender;

      for (const phase of phases) {
        const raw = buildRawTranscript(phase.slots);
        const transcriptSha = await sha256(raw);
        const pins: ExchangePins = {
          role,
          party,
          approved: phase.approved,
          transcript_sha256: transcriptSha,
        };

        // 1. Structural-only restore MUST NEVER claim verified signatures or funding eligibility
        const structural = await ExchangeTranscript.restore(raw, pins);
        assert.deepEqual(structural.stage, phase.expectedStage, `${phase.name} stage`);
        assert.equal(structural.signaturesVerified, false);
        assert.equal(structural.status.verificationMode, "structural-only");
        assert.equal(structural.status.signaturesVerified, false);
        assert.equal(structural.status.verifiedAccept, false);
        assert.equal(structural.status.verifiedSign, false);
        assert.equal(structural.status.verifiedLocalExitReply, false);
        assert.equal(structural.status.verifiedArchive, false);
        assert.equal(structural.status.verifiedBorrowerAck, false);
        assert.equal(structural.status.verifiedLenderAck, false);
        assert.equal(structural.status.verifiedFullyAcknowledgedArchive, false);
        assert.equal(structural.status.fundingEligibility, "not-verified");
        assert.equal(structural.verificationBoundary.mode, "structural-only");
        assert.equal(structural.verificationBoundary.signaturesVerified, false);
        assert.equal(structural.verificationBoundary.notVerified.shrincsSignatures, false);
        assert.equal(structural.verificationBoundary.notVerified.rollbackProtection, false);
        assert.equal(structural.verificationBoundary.notVerified.bitcoinChainState, false);
        assert.equal(structural.verificationBoundary.notVerified.keyAuthentication, false);
        assert.equal(structural.verificationBoundary.notVerified.backupDurability, false);

        // 2. Snapshot round-trip produces exact identical bytes & Rust-format pins JSON
        const snap = await structural.snapshot();
        assert.deepEqual(snap.transcript, raw);
        assert.equal(snap.transcriptSha256Hex, bytesToHex(transcriptSha));
        assert.deepEqual(parseExchangePinsJson(snap.pinsJsonBytes), pins);

        // 3. Frame retrieval and exact retry matching for all slots
        for (const slot of allSlots) {
          const expectedPresent = phase.availableSlots.includes(slot);
          assert.equal(structural.hasFrame(slot), expectedPresent);
          if (expectedPresent) {
            const bytes = structural.frame(slot);
            const retry = structural.checkRetryFrame(slot, bytes);
            assert.deepEqual(retry, {
              status: "duplicate",
              slot,
              byteLength: bytes.byteLength,
              signaturesVerified: false,
            });
            const mutated = new Uint8Array(bytes);
            mutated[mutated.byteLength - 1] = mutated[mutated.byteLength - 1]! ^ 0x01;
            assert.throws(
              () => structural.checkRetryFrame(slot, mutated),
              (err: unknown) =>
                err instanceof HdkExchangeError && err.code === "EXCHANGE_CONFLICTING_FRAME",
            );
            assert.throws(
              () => structural.checkRetryFrame(slot, bytes.subarray(0, bytes.byteLength - 1)),
              (err: unknown) =>
                err instanceof HdkExchangeError && err.code === "EXCHANGE_CONFLICTING_FRAME",
            );
          } else {
            assert.throws(
              () => structural.frame(slot),
              (err: unknown) =>
                err instanceof HdkExchangeError && err.code === "EXCHANGE_FRAME_UNAVAILABLE",
            );
            assert.throws(
              () => structural.checkRetryFrame(slot, f.offerFrame),
              (err: unknown) =>
                err instanceof HdkExchangeError && err.code === "EXCHANGE_FRAME_UNAVAILABLE",
            );
          }
        }

        // 4. Restore with deliberately supplied verifier (sync or async)
        const { verifier, calls } = makeRecordingVerifier({ asyncMode: role === "lender" });
        const verified = await restoreExchangeTranscript(raw, pins, { verifier });
        assert.deepEqual(
          calls.map((c) => c.method),
          phase.expectedVerifierCalls,
          `unexpected verifier calls at ${phase.name}`,
        );
        if (phase.name === "review") {
          assert.deepEqual(calls[0]?.argLengths, [f.offerFrame.byteLength, -1]);
        } else if (phase.name === "awaiting-accept") {
          assert.deepEqual(calls[0]?.argLengths, [f.offerFrame.byteLength, 32]);
        }

        assert.equal(verified.signaturesVerified, true);
        assert.equal(verified.status.verificationMode, "cryptographic-verifier");
        assert.equal(verified.status.fundingEligibility, phase.expectedEligibilityWithVerifier);
        assert.equal(verified.status.hasFullFundingPlan, !compact);
        assert.equal(verified.status.requiresFundingResolution, compact);
        assert.equal(verified.status.verifiedAccept, phase.availableSlots.includes("accept"));
        assert.equal(verified.status.verifiedSign, phase.availableSlots.includes("sign"));
        assert.equal(
          verified.status.verifiedLocalExitReply,
          role === "lender"
            ? phase.availableSlots.includes("accept")
            : phase.availableSlots.includes("sign"),
        );
        assert.equal(verified.status.verifiedArchive, phase.availableSlots.includes("archive"));
        assert.equal(
          verified.status.verifiedBorrowerAck,
          phase.availableSlots.includes("borrower-ack"),
        );
        assert.equal(
          verified.status.verifiedLenderAck,
          phase.availableSlots.includes("lender-ack"),
        );
        assert.equal(
          verified.status.verifiedFullyAcknowledgedArchive,
          phase.name === "backed-up",
        );
        assert.equal(verified.verificationBoundary.mode, "cryptographic-verifier");
        assert.equal(verified.verificationBoundary.signaturesVerified, true);
        // Even with a cryptographic verifier, stale pins / rollback replay CANNOT be detected here!
        assert.equal(verified.verificationBoundary.notVerified.rollbackProtection, false);
        assert.equal(verified.verificationBoundary.notVerified.bitcoinChainState, false);
        assert.equal(verified.verificationBoundary.notVerified.keyAuthentication, false);
        assert.equal(verified.verificationBoundary.notVerified.backupDurability, false);
      }
    }
  }
});

test("strict bounds, digest, role/keys, approval, slot ordering, role substitution, non-canonical frames, and verifier errors fail closed", async () => {
  const f = await makeFixtureWithAcks();
  const fullTranscript = buildRawTranscript([
    f.offerFrame,
    f.acceptFrame,
    f.signFrame,
    f.borrowerAckFrame,
    f.lenderAckFrame,
  ]);
  const fullPins: ExchangePins = {
    role: "borrower",
    party: f.offer.borrower,
    approved: f.offerId,
    transcript_sha256: await sha256(fullTranscript),
  };

  async function pinFor(bytes: Uint8Array, overrides: Partial<ExchangePins> = {}): Promise<ExchangePins> {
    return {
      ...fullPins,
      transcript_sha256: await sha256(bytes),
      ...overrides,
    };
  }

  // 1. Wrong digest
  const badDigest = new Uint8Array(fullPins.transcript_sha256);
  badDigest[0] = badDigest[0]! ^ 0x01;
  await assert.rejects(
    restoreExchangeTranscript(fullTranscript, { ...fullPins, transcript_sha256: badDigest }),
    (err: unknown) => err instanceof HdkExchangeError && err.code === "EXCHANGE_DIGEST_MISMATCH",
  );

  // 2. Wrong role with borrower party keys
  await assert.rejects(
    restoreExchangeTranscript(fullTranscript, { ...fullPins, role: "lender" }),
    (err: unknown) => err instanceof HdkExchangeError && err.code === "EXCHANGE_PARTY_MISMATCH",
  );

  // 3. Wrong exits key or wrong joint key
  await assert.rejects(
    restoreExchangeTranscript(fullTranscript, {
      ...fullPins,
      party: { exits: f.offer.lender.exits, joint: f.offer.borrower.joint },
    }),
    (err: unknown) => err instanceof HdkExchangeError && err.code === "EXCHANGE_PARTY_MISMATCH",
  );
  await assert.rejects(
    restoreExchangeTranscript(fullTranscript, {
      ...fullPins,
      party: { exits: f.offer.borrower.exits, joint: f.offer.lender.joint },
    }),
    (err: unknown) => err instanceof HdkExchangeError && err.code === "EXCHANGE_PARTY_MISMATCH",
  );

  // 4. Wrong approved ID
  const wrongApproved = new Uint8Array(f.offerId);
  wrongApproved[0] = wrongApproved[0]! ^ 0xff;
  await assert.rejects(
    restoreExchangeTranscript(fullTranscript, { ...fullPins, approved: wrongApproved }),
    (err: unknown) => err instanceof HdkExchangeError && err.code === "EXCHANGE_APPROVAL_MISMATCH",
  );

  // 5. Unapproved pins (approved: null) with populated accept/sign/ack slots
  for (const unapprovedSlots of [
    [f.offerFrame, f.acceptFrame, EMPTY, EMPTY, EMPTY] as const,
    [f.offerFrame, f.acceptFrame, f.signFrame, EMPTY, EMPTY] as const,
    [f.offerFrame, EMPTY, EMPTY, f.borrowerAckFrame, EMPTY] as const,
  ]) {
    const raw = buildRawTranscript(unapprovedSlots);
    await assert.rejects(
      restoreExchangeTranscript(raw, await pinFor(raw, { approved: null })),
      (err: unknown) => err instanceof HdkExchangeError && err.code === "EXCHANGE_APPROVAL_REQUIRED",
    );
  }

  // 6. Slot ordering gaps (missing offer, sign without accept, ack without sign)
  for (const badOrderSlots of [
    [EMPTY, EMPTY, EMPTY, EMPTY, EMPTY] as const,
    [f.offerFrame, EMPTY, f.signFrame, EMPTY, EMPTY] as const,
    [f.offerFrame, f.acceptFrame, EMPTY, f.borrowerAckFrame, EMPTY] as const,
    [f.offerFrame, f.acceptFrame, EMPTY, EMPTY, f.lenderAckFrame] as const,
  ]) {
    const raw = buildRawTranscript(badOrderSlots);
    await assert.rejects(
      restoreExchangeTranscript(raw, await pinFor(raw)),
      (err: unknown) => err instanceof HdkExchangeError && err.code === "EXCHANGE_SLOT_ORDER",
    );
  }

  // 7. Wrong wire kind in slot (e.g. sign in accept slot, accept in ack slot)
  for (const wrongKindSlots of [
    [f.offerFrame, f.signFrame, f.acceptFrame, EMPTY, EMPTY] as const,
    [f.offerFrame, f.acceptFrame, f.signFrame, f.acceptFrame, EMPTY] as const,
  ]) {
    const raw = buildRawTranscript(wrongKindSlots);
    await assert.rejects(
      restoreExchangeTranscript(raw, await pinFor(raw)),
      (err: unknown) => err instanceof HdkWireError && err.code === "WRONG_KIND",
    );
  }

  // 8. Role substitution on BackupAck slots (lender ack in borrower slot, borrower ack in lender slot)
  const swappedBorrowerSlot = buildRawTranscript([
    f.offerFrame,
    f.acceptFrame,
    f.signFrame,
    f.lenderAckFrame,
    EMPTY,
  ]);
  await assert.rejects(
    restoreExchangeTranscript(swappedBorrowerSlot, await pinFor(swappedBorrowerSlot)),
    (err: unknown) => err instanceof HdkExchangeError && err.code === "EXCHANGE_ROLE_MISMATCH",
  );
  const swappedLenderSlot = buildRawTranscript([
    f.offerFrame,
    f.acceptFrame,
    f.signFrame,
    EMPTY,
    f.borrowerAckFrame,
  ]);
  await assert.rejects(
    restoreExchangeTranscript(swappedLenderSlot, await pinFor(swappedLenderSlot)),
    (err: unknown) => err instanceof HdkExchangeError && err.code === "EXCHANGE_ROLE_MISMATCH",
  );

  // 9. BackupAck covering wrong archive_sha256
  const wrongArchiveSha = new Uint8Array(f.archiveSha256);
  wrongArchiveSha[3] = wrongArchiveSha[3]! ^ 0x01;
  const wrongArchiveAckFrame = await encodeFrame("ack", {
    ...f.borrowerAck,
    archive_sha256: wrongArchiveSha,
  });
  const wrongArchiveAckTranscript = buildRawTranscript([
    f.offerFrame,
    f.acceptFrame,
    f.signFrame,
    wrongArchiveAckFrame,
    EMPTY,
  ]);
  await assert.rejects(
    restoreExchangeTranscript(wrongArchiveAckTranscript, await pinFor(wrongArchiveAckTranscript)),
    (err: unknown) => err instanceof HdkExchangeError && err.code === "EXCHANGE_INVALID_FRAME",
  );

  // 10. Structural accept batch count mismatch
  const shortAcceptFrame = await encodeFrame("accept", {
    offer_id: f.offerId,
    lender: f.accept.lender.slice(0, f.accept.lender.length - 1),
  });
  const shortAcceptTranscript = buildRawTranscript([
    f.offerFrame,
    shortAcceptFrame,
    EMPTY,
    EMPTY,
    EMPTY,
  ]);
  await assert.rejects(
    restoreExchangeTranscript(shortAcceptTranscript, await pinFor(shortAcceptTranscript)),
    (err: unknown) => err instanceof HdkExchangeError && err.code === "EXCHANGE_INVALID_FRAME",
  );

  // 11. Unknown version, bad magic, short prefix, truncated slot length/payload, trailing bytes, oversize slot, oversize transcript
  const badVersion = new Uint8Array(fullTranscript);
  badVersion[4] = 2;
  await assert.rejects(
    restoreExchangeTranscript(badVersion, await pinFor(badVersion)),
    (err: unknown) =>
      err instanceof HdkExchangeError && err.code === "UNSUPPORTED_EXCHANGE_TRANSCRIPT",
  );

  const badMagic = new Uint8Array(fullTranscript);
  badMagic[3] = 0x52; // HDKR
  await assert.rejects(
    restoreExchangeTranscript(badMagic, await pinFor(badMagic)),
    (err: unknown) =>
      err instanceof HdkExchangeError && err.code === "UNSUPPORTED_EXCHANGE_TRANSCRIPT",
  );

  await assert.rejects(
    restoreExchangeTranscript(fullTranscript.subarray(0, 4), fullPins),
    (err: unknown) =>
      err instanceof HdkExchangeError && err.code === "UNSUPPORTED_EXCHANGE_TRANSCRIPT",
  );

  const truncatedHeader = fullTranscript.subarray(0, 8);
  await assert.rejects(
    restoreExchangeTranscript(truncatedHeader, await pinFor(truncatedHeader)),
    (err: unknown) =>
      err instanceof HdkExchangeError && err.code === "TRUNCATED_EXCHANGE_TRANSCRIPT",
  );

  const truncatedEnd = fullTranscript.subarray(0, fullTranscript.byteLength - 1);
  await assert.rejects(
    restoreExchangeTranscript(truncatedEnd, await pinFor(truncatedEnd)),
    (err: unknown) =>
      err instanceof HdkExchangeError && err.code === "TRUNCATED_EXCHANGE_TRANSCRIPT",
  );

  const trailing = concatBytes(fullTranscript, new Uint8Array([0]));
  await assert.rejects(
    restoreExchangeTranscript(trailing, await pinFor(trailing)),
    (err: unknown) => err instanceof HdkExchangeError && err.code === "TRAILING_DATA",
  );

  const hugeSlot = new Uint8Array(fullTranscript);
  new DataView(hugeSlot.buffer).setUint32(5, MAX_FRAME_SIZE + 1, false);
  await assert.rejects(
    restoreExchangeTranscript(hugeSlot, await pinFor(hugeSlot)),
    (err: unknown) => err instanceof HdkExchangeError && err.code === "EXCHANGE_LIMIT_EXCEEDED",
  );

  await assert.rejects(
    restoreExchangeTranscript(new Uint8Array(MAX_EXCHANGE_TRANSCRIPT_SIZE + 1), fullPins),
    (err: unknown) => err instanceof HdkExchangeError && err.code === "EXCHANGE_LIMIT_EXCEEDED",
  );

  // 12. Non-canonical JSON inside a slot frame fails wire decode
  const nonCanonicalAcceptPayload = new TextEncoder().encode(
    ` ${new TextDecoder().decode(f.acceptFrame.subarray(42))}`,
  );
  const nonCanonicalAcceptFrame = new Uint8Array(42 + nonCanonicalAcceptPayload.byteLength);
  nonCanonicalAcceptFrame.set(f.acceptFrame.subarray(0, 42), 0);
  new DataView(nonCanonicalAcceptFrame.buffer).setUint32(
    6,
    nonCanonicalAcceptPayload.byteLength,
    false,
  );
  nonCanonicalAcceptFrame.set(nonCanonicalAcceptPayload, 42);
  const nonCanonicalTranscript = buildRawTranscript([
    f.offerFrame,
    nonCanonicalAcceptFrame,
    EMPTY,
    EMPTY,
    EMPTY,
  ]);
  await assert.rejects(
    restoreExchangeTranscript(nonCanonicalTranscript, await pinFor(nonCanonicalTranscript)),
    (err: unknown) => err instanceof HdkWireError && err.code === "NONCANONICAL_PAYLOAD",
  );

  // 13. Incomplete verifier rejected fail-closed; verifier rejection propagates EXCHANGE_VERIFICATION_FAILED
  await assert.rejects(
    restoreExchangeTranscript(fullTranscript, fullPins, {
      verifier: {} as unknown as ExchangeVerifier,
    }),
    (err: unknown) => err instanceof HdkExchangeError && err.code === "INVALID_TYPE",
  );

  const failing = makeRecordingVerifier({ failOn: "verifyBackupAcks", asyncMode: true });
  await assert.rejects(
    restoreExchangeTranscript(fullTranscript, fullPins, { verifier: failing.verifier }),
    (err: unknown) =>
      err instanceof HdkExchangeError && err.code === "EXCHANGE_VERIFICATION_FAILED",
  );

  // 13. Defensive buffer isolation (mutating input or output buffers cannot corrupt ExchangeTranscript)
  const mutableTranscript = new Uint8Array(fullTranscript);
  const mutableApproved = new Uint8Array(f.offerId);
  const mutableDigest = new Uint8Array(fullPins.transcript_sha256);
  const restored = await restoreExchangeTranscript(mutableTranscript, {
    role: "borrower",
    party: f.offer.borrower,
    approved: mutableApproved,
    transcript_sha256: mutableDigest,
  });
  mutableTranscript.fill(0);
  mutableApproved.fill(0);
  mutableDigest.fill(0);

  const exportedOffer = restored.frame("offer");
  exportedOffer.fill(0xff);
  assert.deepEqual(restored.frame("offer"), f.offerFrame);

  const exportedPins = restored.pins();
  exportedPins.transcript_sha256.fill(0xff);
  exportedPins.approved?.fill(0xff);
  assert.deepEqual(restored.pins(), fullPins);

  const snapAfterMutation = await restored.snapshot();
  assert.deepEqual(snapAfterMutation.transcript, fullTranscript);
});

test("no sibling imports and portable browser-only declarations in dist/", () => {
  const srcDir = resolve(pkgRoot, "src");
  const distDir = resolve(pkgRoot, "dist");

  const srcFiles = readdirSync(srcDir).filter((f) => f.endsWith(".ts"));
  const distFiles = readdirSync(distDir).filter((f) => f.endsWith(".js") || f.endsWith(".d.ts"));
  assert.ok(distFiles.includes("exchange.js"));
  assert.ok(distFiles.includes("exchange.d.ts"));

  const forbiddenSiblingAndNodePatterns = [
    /\bfrom\s+["']node:/,
    /\bimport\s*\(\s*["']node:/,
    /\brequire\s*\(/,
    /\bBuffer\b/,
    /\bprocess\./,
    /\b__dirname\b/,
    /\b__filename\b/,
    /\bfrom\s+["'][^"']*hdk-wasm/,
    /\bimport\s*\(\s*["'][^"']*hdk-wasm/,
    /\bfrom\s+["']\.\.\/\.\./,
    /\bdiscreet-hash-contracts\b/,
  ];

  for (const [dir, files] of [
    [srcDir, srcFiles],
    [distDir, distFiles],
  ] as const) {
    for (const file of files) {
      const content = readFileSync(resolve(dir, file), "utf8");
      for (const pattern of forbiddenSiblingAndNodePatterns) {
        assert.equal(
          pattern.test(content),
          false,
          `${dir}/${file} matched forbidden pattern ${String(pattern)}`,
        );
      }
    }
  }

  // Compile an external browser-only consumer against dist/index.d.ts with types: []
  const workDir = mkdtempSync(join(tmpdir(), "hdk-js-portable-dts-"));
  try {
    const consumerTs = join(workDir, "consumer.ts");
    const distIndexPath = JSON.stringify(resolve(distDir, "index.js"));
    writeFileSync(
      consumerTs,
      `import {
  ExchangeTranscript,
  MAX_EXCHANGE_TRANSCRIPT_SIZE,
  parseExchangePinsJson,
  restoreExchangeTranscript,
  serializeExchangePinsBytes,
  type ExchangePins,
  type ExchangeVerifier,
} from ${distIndexPath};

async function check(raw: Uint8Array, pinsJson: Uint8Array, verifier: ExchangeVerifier) {
  const pins: ExchangePins = parseExchangePinsJson(pinsJson);
  const structural = await restoreExchangeTranscript(raw, pins);
  const verified = await ExchangeTranscript.restore(raw, pins, { verifier });
  const snap = await verified.snapshot();
  const retry = verified.checkRetryFrame("offer", structural.frame("offer"));
  return {
    max: MAX_EXCHANGE_TRANSCRIPT_SIZE,
    snapBytes: serializeExchangePinsBytes(snap.pins),
    retry,
  };
}
void check;
`,
      "utf8",
    );
    const tsconfigPath = join(workDir, "tsconfig.json");
    writeFileSync(
      tsconfigPath,
      JSON.stringify(
        {
          compilerOptions: {
            target: "ES2022",
            module: "NodeNext",
            moduleResolution: "NodeNext",
            lib: ["ES2022", "DOM"],
            types: [],
            strict: true,
            noUncheckedIndexedAccess: true,
            exactOptionalPropertyTypes: true,
            noEmit: true,
          },
          include: ["consumer.ts"],
        },
        null,
        2,
      ),
      "utf8",
    );
    const tscBin = resolve(pkgRoot, "node_modules/.bin/tsc");
    const checkProc = spawnSync(tscBin, ["-p", tsconfigPath], { encoding: "utf8" });
    assert.equal(
      checkProc.status,
      0,
      `Portable declaration check failed:\n${checkProc.stdout}\n${checkProc.stderr}`,
    );
  } finally {
    rmSync(workDir, { recursive: true, force: true });
  }
});
