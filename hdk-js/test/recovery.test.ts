import assert from "node:assert/strict";
import { readdirSync, readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import {
  bytesToHex,
  computeOfferIdHex,
  concatBytes,
  decodeRecoveryBundle,
  decodeRecoveryFragment,
  encodeFrame,
  encodeRecoveryBundle,
  encodeRecoveryFragment,
  fragmentRecoveryBundle,
  HdkRecoveryError,
  HdkWireError,
  HEADER_SIZE,
  hexToBytes,
  MAX_FRAME_SIZE,
  MAX_FUNDING_TX_SIZE,
  MAX_RECOVERY_BUNDLE_SIZE,
  MAX_RECOVERY_FRAGMENT_COUNT,
  MAX_RECOVERY_FRAGMENT_FRAME_SIZE,
  MAX_RECOVERY_FRAGMENT_PAYLOAD,
  MIN_FUNDING_TX_SIZE,
  MIN_RECOVERY_BUNDLE_SIZE,
  MIN_RECOVERY_FRAGMENT_PAYLOAD,
  parseCanonicalFundingTx,
  parseMessageJson,
  parseRecoveryBundleHeader,
  parseRecoveryFragmentHeader,
  RECOVERY_BUNDLE_HEADER_SIZE,
  RECOVERY_BUNDLE_TRAILER_SIZE,
  RECOVERY_BUNDLE_VERSION,
  RECOVERY_FRAGMENT_HEADER_SIZE,
  RECOVERY_FRAGMENT_TRAILER_SIZE,
  RECOVERY_FRAGMENT_VERSION,
  RECOVERY_NETWORK,
  RECOVERY_NETWORK_CODE,
  RecoveryReassembler,
  sha256,
  sha256Hex,
  type Archive,
} from "../src/index.js";

const here = dirname(fileURLToPath(import.meta.url));
const pkgRoot = resolve(here, "../..");
const FIXTURE_ARCHIVE_BYTES = new Uint8Array(
  readFileSync(resolve(pkgRoot, "fixtures/wire-archive.json")),
);
const EXPECTED_FIXTURE_ID =
  "e8be5e03ca17f4556aaa8c7b5ac00405c27aea013c62e4823be5fc6a79184697";
const EXPECTED_FIXTURE_ARCHIVE_SHA256 =
  "762fdc80aa1744cb81a52858a1b6870ee98657e9ae328a3531b4f6eed73aecbe";

function encodeCompactSize(n: number): Uint8Array {
  if (n < 0xfd) {
    return new Uint8Array([n]);
  }
  if (n <= 0xffff) {
    const out = new Uint8Array(3);
    out[0] = 0xfd;
    new DataView(out.buffer).setUint16(1, n, true);
    return out;
  }
  const out = new Uint8Array(5);
  out[0] = 0xfe;
  new DataView(out.buffer).setUint32(1, n, true);
  return out;
}

function u32le(n: number): Uint8Array {
  const out = new Uint8Array(4);
  new DataView(out.buffer).setUint32(0, n, true);
  return out;
}

function i32le(n: number): Uint8Array {
  const out = new Uint8Array(4);
  new DataView(out.buffer).setInt32(0, n, true);
  return out;
}

function u64le(n: bigint): Uint8Array {
  const out = new Uint8Array(8);
  new DataView(out.buffer).setBigUint64(0, n, true);
  return out;
}

function buildSyntheticFundingTx(opts: {
  version?: number;
  inputs?: readonly {
    prevTxidDisplayHex: string;
    prevVout: number;
    scriptSig?: Uint8Array;
    sequence?: number;
    witness?: readonly Uint8Array[];
  }[];
  outputs?: readonly {
    value: bigint;
    scriptPubkeyHex: string;
  }[];
  lockTime?: number;
  forceSegwitMarker?: boolean;
}): Uint8Array {
  const version = opts.version ?? 2;
  const inputs = opts.inputs ?? [
    {
      prevTxidDisplayHex: "11".repeat(32),
      prevVout: 0,
      scriptSig: new Uint8Array(0),
      sequence: 0xffff_fffd,
      witness: [],
    },
  ];
  const outputs = opts.outputs ?? [
    {
      value: 10_000_000n,
      scriptPubkeyHex: "5220" + "aa".repeat(32),
    },
  ];
  const lockTime = opts.lockTime ?? 0;

  const hasWitness =
    opts.forceSegwitMarker ?? inputs.some((inp) => (inp.witness?.length ?? 0) > 0);

  const parts: Uint8Array[] = [i32le(version)];
  if (hasWitness) {
    parts.push(new Uint8Array([0x00, 0x01]));
  }
  parts.push(encodeCompactSize(inputs.length));
  for (const inp of inputs) {
    const prevBytes = hexToBytes(inp.prevTxidDisplayHex, 32);
    const reversed = new Uint8Array(32);
    for (let i = 0; i < 32; i++) {
      reversed[i] = prevBytes[31 - i]!;
    }
    const scriptSig = inp.scriptSig ?? new Uint8Array(0);
    parts.push(
      reversed,
      u32le(inp.prevVout),
      encodeCompactSize(scriptSig.byteLength),
      scriptSig,
      u32le(inp.sequence ?? 0xffff_ffff),
    );
  }
  parts.push(encodeCompactSize(outputs.length));
  for (const out of outputs) {
    const spk = hexToBytes(out.scriptPubkeyHex);
    parts.push(u64le(out.value), encodeCompactSize(spk.byteLength), spk);
  }
  if (hasWitness) {
    for (const inp of inputs) {
      const stack = inp.witness ?? [];
      parts.push(encodeCompactSize(stack.length));
      for (const item of stack) {
        parts.push(encodeCompactSize(item.byteLength), item);
      }
    }
  }
  parts.push(u32le(lockTime));
  return concatBytes(...parts);
}

async function recomputeTrailer(frame: Uint8Array): Promise<Uint8Array> {
  const out = new Uint8Array(frame);
  const bodyEnd = out.byteLength - RECOVERY_BUNDLE_TRAILER_SIZE;
  const digest = await sha256(out.subarray(0, bodyEnd));
  out.set(digest, bodyEnd);
  return out;
}

async function craftRawBundle(
  networkCode: number,
  pinnedId: Uint8Array,
  archiveBytes: Uint8Array,
  fundingBytes: Uint8Array,
): Promise<Uint8Array> {
  const bodyLen =
    RECOVERY_BUNDLE_HEADER_SIZE + archiveBytes.byteLength + fundingBytes.byteLength;
  const out = new Uint8Array(bodyLen + RECOVERY_BUNDLE_TRAILER_SIZE);
  out.set([0x48, 0x44, 0x4b, 0x52], 0);
  out[4] = RECOVERY_BUNDLE_VERSION;
  out[5] = networkCode;
  out.set(pinnedId, 6);
  const view = new DataView(out.buffer);
  view.setUint32(38, archiveBytes.byteLength, false);
  view.setUint32(42, fundingBytes.byteLength, false);
  out.set(archiveBytes, RECOVERY_BUNDLE_HEADER_SIZE);
  out.set(fundingBytes, RECOVERY_BUNDLE_HEADER_SIZE + archiveBytes.byteLength);
  const digest = await sha256(out.subarray(0, bodyLen));
  out.set(digest, bodyLen);
  return out;
}

test("parseCanonicalFundingTx parses legacy and witnessed SegWit txs and rejects non-canonical encodings", async () => {
  const prevTxid = "0123456789abcdef".repeat(4);
  const spk0 = "5220" + "ab".repeat(32);
  const spk1 = "5220" + "cd".repeat(32);

  const legacyTx = buildSyntheticFundingTx({
    version: 2,
    inputs: [{ prevTxidDisplayHex: prevTxid, prevVout: 3, sequence: 0xffff_fffd }],
    outputs: [
      { value: 10_000_000n, scriptPubkeyHex: spk0 },
      { value: 49_000n, scriptPubkeyHex: spk1 },
    ],
    lockTime: 120,
  });

  const parsedLegacy = await parseCanonicalFundingTx(legacyTx);
  assert.equal(parsedLegacy.version, 2);
  assert.equal(parsedLegacy.lockTime, 120);
  assert.equal(parsedLegacy.hasWitness, false);
  assert.equal(parsedLegacy.txid, parsedLegacy.wtxid);
  assert.equal(parsedLegacy.inputs.length, 1);
  assert.equal(parsedLegacy.inputs[0]?.prevTxid, prevTxid);
  assert.equal(parsedLegacy.inputs[0]?.prevVout, 3);
  assert.equal(parsedLegacy.inputs[0]?.outpoint, `${prevTxid}:3`);
  assert.equal(parsedLegacy.inputs[0]?.sequence, 0xffff_fffd);
  assert.equal(parsedLegacy.outputs.length, 2);
  assert.equal(parsedLegacy.collateral.value, 10_000_000n);
  assert.equal(parsedLegacy.collateral.script_pubkey, spk0);
  assert.equal(parsedLegacy.fundingOutpoint, `${parsedLegacy.txid}:0`);

  // Same non-witness fields WITH a SegWit witness on input 0 -> same txid, different wtxid!
  const witnessedTx = buildSyntheticFundingTx({
    version: 2,
    inputs: [
      {
        prevTxidDisplayHex: prevTxid,
        prevVout: 3,
        sequence: 0xffff_fffd,
        witness: [new Uint8Array(64).fill(0x55), new Uint8Array(33).fill(0x02)],
      },
    ],
    outputs: [
      { value: 10_000_000n, scriptPubkeyHex: spk0 },
      { value: 49_000n, scriptPubkeyHex: spk1 },
    ],
    lockTime: 120,
  });

  const parsedWitnessed = await parseCanonicalFundingTx(witnessedTx);
  assert.equal(parsedWitnessed.hasWitness, true);
  assert.equal(parsedWitnessed.txid, parsedLegacy.txid);
  assert.notEqual(parsedWitnessed.wtxid, parsedWitnessed.txid);
  assert.equal(parsedWitnessed.inputs[0]?.witness.length, 2);
  assert.equal(parsedWitnessed.fundingOutpoint, `${parsedLegacy.txid}:0`);

  // Mixed witness stacks (input 0 empty, input 1 non-empty) is canonical BIP-144 SegWit
  const mixedWitnessTx = buildSyntheticFundingTx({
    inputs: [
      { prevTxidDisplayHex: prevTxid, prevVout: 0, witness: [] },
      { prevTxidDisplayHex: "22".repeat(32), prevVout: 1, witness: [new Uint8Array([0x42])] },
    ],
    outputs: [{ value: 50_000n, scriptPubkeyHex: spk0 }],
  });
  const parsedMixed = await parseCanonicalFundingTx(mixedWitnessTx);
  assert.equal(parsedMixed.hasWitness, true);
  assert.equal(parsedMixed.inputs[0]?.witness.length, 0);
  assert.equal(parsedMixed.inputs[1]?.witness.length, 1);

  // Non-canonical empty-witness SegWit marker+flag (00 01 with all empty witness stacks) MUST fail
  const emptySegwit = buildSyntheticFundingTx({
    inputs: [{ prevTxidDisplayHex: prevTxid, prevVout: 0, witness: [] }],
    outputs: [{ value: 10_000_000n, scriptPubkeyHex: spk0 }],
    forceSegwitMarker: true,
  });
  await assert.rejects(
    parseCanonicalFundingTx(emptySegwit),
    (err: unknown) => err instanceof HdkRecoveryError && err.code === "INVALID_FUNDING_TX",
  );

  // Unsupported SegWit flag (00 02)
  const badFlag = new Uint8Array(witnessedTx);
  badFlag[5] = 0x02;
  await assert.rejects(
    parseCanonicalFundingTx(badFlag),
    (err: unknown) => err instanceof HdkRecoveryError && err.code === "INVALID_FUNDING_TX",
  );

  // Zero inputs and zero outputs
  const zeroInputs = concatBytes(i32le(2), new Uint8Array([0x00, 0x00]), u32le(0));
  await assert.rejects(
    parseCanonicalFundingTx(zeroInputs),
    (err: unknown) => err instanceof HdkRecoveryError && err.code === "INVALID_FUNDING_TX",
  );
  const zeroOutputs = buildSyntheticFundingTx({ outputs: [] });
  await assert.rejects(
    parseCanonicalFundingTx(zeroOutputs),
    (err: unknown) => err instanceof HdkRecoveryError && err.code === "INVALID_FUNDING_TX",
  );

  // Non-minimal CompactSize varints (0xfd encoding 1, 0xfe encoding 253, 0xff encoding 65536)
  const nonMinimalFd = concatBytes(
    i32le(2),
    new Uint8Array([0xfd, 0x01, 0x00]),
    legacyTx.subarray(5),
  );
  await assert.rejects(
    parseCanonicalFundingTx(nonMinimalFd),
    (err: unknown) => err instanceof HdkRecoveryError && err.code === "INVALID_FUNDING_TX",
  );
  const nonMinimalFe = concatBytes(
    i32le(2),
    new Uint8Array([0xfe, 0xfd, 0x00, 0x00, 0x00]),
    legacyTx.subarray(5),
  );
  await assert.rejects(
    parseCanonicalFundingTx(nonMinimalFe),
    (err: unknown) => err instanceof HdkRecoveryError && err.code === "INVALID_FUNDING_TX",
  );
  const nonMinimalFf = concatBytes(
    i32le(2),
    new Uint8Array([0xff, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00]),
    legacyTx.subarray(5),
  );
  await assert.rejects(
    parseCanonicalFundingTx(nonMinimalFf),
    (err: unknown) => err instanceof HdkRecoveryError && err.code === "INVALID_FUNDING_TX",
  );

  // Trailing bytes, truncation, too short, oversize
  await assert.rejects(
    parseCanonicalFundingTx(concatBytes(legacyTx, new Uint8Array([0x00]))),
    (err: unknown) => err instanceof HdkRecoveryError && err.code === "INVALID_FUNDING_TX",
  );
  await assert.rejects(
    parseCanonicalFundingTx(legacyTx.subarray(0, legacyTx.byteLength - 1)),
    (err: unknown) => err instanceof HdkRecoveryError && err.code === "INVALID_FUNDING_TX",
  );
  await assert.rejects(
    parseCanonicalFundingTx(new Uint8Array(MIN_FUNDING_TX_SIZE - 1)),
    (err: unknown) => err instanceof HdkRecoveryError && err.code === "INVALID_FUNDING_TX",
  );
  await assert.rejects(
    parseCanonicalFundingTx(new Uint8Array(MAX_FUNDING_TX_SIZE + 1)),
    (err: unknown) => err instanceof HdkRecoveryError && err.code === "RECOVERY_LIMIT_EXCEEDED",
  );
});

test("encodeRecoveryBundle and decodeRecoveryBundle round-trip, inspect headers, and enforce strict bounds/pins", async () => {
  const archive = parseMessageJson("archive", FIXTURE_ARCHIVE_BYTES);
  const archiveFrame = await encodeFrame("archive", archive);
  const fundingTx = buildSyntheticFundingTx({
    inputs: [
      {
        prevTxidDisplayHex: "33".repeat(32),
        prevVout: 0,
        witness: [new Uint8Array(128).fill(0x7a)],
      },
    ],
    outputs: [{ value: 10_000_000n, scriptPubkeyHex: "5220" + "44".repeat(32) }],
  });

  // Encoding from raw archiveFrame or Archive object produces byte-identical HDKR bundles
  const fromFrame = await encodeRecoveryBundle({
    archiveFrame,
    fundingTx,
    pinnedId: EXPECTED_FIXTURE_ID,
  });
  const fromObject = await encodeRecoveryBundle({
    archive,
    fundingTx: bytesToHex(fundingTx),
  });
  assert.deepEqual(fromFrame, fromObject);

  // Header inspection works on just the first 46 bytes
  const header = parseRecoveryBundleHeader(fromFrame.subarray(0, RECOVERY_BUNDLE_HEADER_SIZE));
  assert.equal(header.version, RECOVERY_BUNDLE_VERSION);
  assert.equal(header.network, RECOVERY_NETWORK);
  assert.equal(header.networkCode, RECOVERY_NETWORK_CODE);
  assert.equal(header.pinnedIdHex, EXPECTED_FIXTURE_ID);
  assert.equal(header.archiveLength, archiveFrame.byteLength);
  assert.equal(header.fundingTxLength, fundingTx.byteLength);
  assert.equal(header.totalBundleLength, fromFrame.byteLength);

  // Full decode with and without caller pins
  const expectedBundleSha256Hex = await sha256Hex(fromFrame);
  const decoded = await decodeRecoveryBundle(fromFrame, {
    expectedNetwork: RECOVERY_NETWORK,
    expectedOfferId: EXPECTED_FIXTURE_ID,
    expectedBundleSha256: expectedBundleSha256Hex,
  });
  assert.equal(decoded.pinnedIdHex, EXPECTED_FIXTURE_ID);
  assert.equal(decoded.archiveSha256Hex, EXPECTED_FIXTURE_ARCHIVE_SHA256);
  assert.equal(decoded.bundleSha256Hex, expectedBundleSha256Hex);
  assert.deepEqual(decoded.archiveFrame, archiveFrame);
  assert.deepEqual(decoded.fundingTxBytes, fundingTx);
  assert.equal(decoded.fundingTx.hasWitness, true);
  assert.equal(decoded.verificationBoundary.notVerified.shrincsSignatures, false);
  assert.equal(decoded.verificationBoundary.notVerified.bitcoinChainState, false);
  assert.equal(decoded.verificationBoundary.notVerified.keyAuthentication, false);

  // Defensive copy check: mutating caller buffer after decode does not affect decoded bundle
  const mutableCopy = new Uint8Array(fromFrame);
  const isolatedDecoded = await decodeRecoveryBundle(mutableCopy);
  mutableCopy.fill(0xff);
  assert.deepEqual(isolatedDecoded.archiveFrame, archiveFrame);
  assert.deepEqual(isolatedDecoded.fundingTxBytes, fundingTx);

  // Wrong expectedOfferId or wrong expectedBundleSha256 pin
  const wrongId = "ff".repeat(32);
  await assert.rejects(
    decodeRecoveryBundle(fromFrame, { expectedOfferId: wrongId }),
    (err: unknown) => err instanceof HdkRecoveryError && err.code === "OFFER_ID_MISMATCH",
  );
  await assert.rejects(
    decodeRecoveryBundle(fromFrame, { expectedBundleSha256: "00".repeat(32) }),
    (err: unknown) => err instanceof HdkRecoveryError && err.code === "RECOVERY_CHECKSUM_MISMATCH",
  );

  // Bad magic, bad version, bad network byte
  const badMagic = new Uint8Array(fromFrame);
  badMagic[0] = 0x58;
  await assert.rejects(
    decodeRecoveryBundle(badMagic),
    (err: unknown) => err instanceof HdkRecoveryError && err.code === "UNSUPPORTED_RECOVERY_HEADER",
  );

  const badVersion = new Uint8Array(fromFrame);
  badVersion[4] = 2;
  await assert.rejects(
    decodeRecoveryBundle(badVersion),
    (err: unknown) => err instanceof HdkRecoveryError && err.code === "UNSUPPORTED_RECOVERY_HEADER",
  );

  const badNetwork = new Uint8Array(fromFrame);
  badNetwork[5] = 0;
  await assert.rejects(
    decodeRecoveryBundle(badNetwork),
    (err: unknown) => err instanceof HdkRecoveryError && err.code === "UNSUPPORTED_RECOVERY_NETWORK",
  );

  // Truncated header, truncated body/trailer, trailing bytes
  await assert.rejects(
    decodeRecoveryBundle(fromFrame.subarray(0, 10)),
    (err: unknown) => err instanceof HdkRecoveryError && err.code === "TRUNCATED_RECOVERY_FRAME",
  );
  await assert.rejects(
    decodeRecoveryBundle(fromFrame.subarray(0, fromFrame.byteLength - 1)),
    (err: unknown) => err instanceof HdkRecoveryError && err.code === "TRUNCATED_RECOVERY_FRAME",
  );
  await assert.rejects(
    decodeRecoveryBundle(concatBytes(fromFrame, new Uint8Array([1, 2, 3]))),
    (err: unknown) => err instanceof HdkRecoveryError && err.code === "TRAILING_DATA",
  );

  // Bit flips anywhere (header, archive, funding tx, witness, trailer) fail checksum
  const fundingStart = RECOVERY_BUNDLE_HEADER_SIZE + archiveFrame.byteLength;
  for (const pos of [
    6,
    RECOVERY_BUNDLE_HEADER_SIZE + 10,
    fundingStart + 4,
    fromFrame.byteLength - RECOVERY_BUNDLE_TRAILER_SIZE - 10,
    fromFrame.byteLength - 1,
  ]) {
    const flipped = new Uint8Array(fromFrame);
    flipped[pos] = flipped[pos]! ^ 0x01;
    await assert.rejects(
      decodeRecoveryBundle(flipped),
      (err: unknown) => err instanceof HdkRecoveryError && err.code === "RECOVERY_CHECKSUM_MISMATCH",
    );
  }

  // Header declared-length bounds rejected before full body read
  const hugeArchiveHeader = new Uint8Array(fromFrame.subarray(0, RECOVERY_BUNDLE_HEADER_SIZE));
  new DataView(hugeArchiveHeader.buffer).setUint32(38, MAX_FRAME_SIZE + 1, false);
  assert.throws(
    () => parseRecoveryBundleHeader(hugeArchiveHeader),
    (err: unknown) => err instanceof HdkRecoveryError && err.code === "RECOVERY_LIMIT_EXCEEDED",
  );

  const tinyArchiveHeader = new Uint8Array(fromFrame.subarray(0, RECOVERY_BUNDLE_HEADER_SIZE));
  new DataView(tinyArchiveHeader.buffer).setUint32(38, HEADER_SIZE - 1, false);
  assert.throws(
    () => parseRecoveryBundleHeader(tinyArchiveHeader),
    (err: unknown) => err instanceof HdkRecoveryError && err.code === "TRUNCATED_RECOVERY_FRAME",
  );

  const hugeFundingHeader = new Uint8Array(fromFrame.subarray(0, RECOVERY_BUNDLE_HEADER_SIZE));
  new DataView(hugeFundingHeader.buffer).setUint32(42, MAX_FUNDING_TX_SIZE + 1, false);
  assert.throws(
    () => parseRecoveryBundleHeader(hugeFundingHeader),
    (err: unknown) => err instanceof HdkRecoveryError && err.code === "RECOVERY_LIMIT_EXCEEDED",
  );

  const tinyFundingHeader = new Uint8Array(fromFrame.subarray(0, RECOVERY_BUNDLE_HEADER_SIZE));
  new DataView(tinyFundingHeader.buffer).setUint32(42, MIN_FUNDING_TX_SIZE - 1, false);
  assert.throws(
    () => parseRecoveryBundleHeader(tinyFundingHeader),
    (err: unknown) => err instanceof HdkRecoveryError && err.code === "INVALID_FUNDING_TX",
  );

  // Archive whose offer ID disagrees with bundle header pinned_id (with valid trailer) fails wire decode
  const mismatchedPinBundle = await craftRawBundle(
    RECOVERY_NETWORK_CODE,
    hexToBytes(wrongId),
    archiveFrame,
    fundingTx,
  );
  await assert.rejects(
    decodeRecoveryBundle(mismatchedPinBundle),
    (err: unknown) => err instanceof HdkWireError && err.code === "OFFER_ID_MISMATCH",
  );

  // Non-canonical funding tx inside bundle (with valid trailer) fails INVALID_FUNDING_TX
  const badSegwitTx = buildSyntheticFundingTx({
    inputs: [{ prevTxidDisplayHex: "33".repeat(32), prevVout: 0, witness: [] }],
    outputs: [{ value: 10_000_000n, scriptPubkeyHex: "5220" + "44".repeat(32) }],
    forceSegwitMarker: true,
  });
  const nonCanonicalBundle = await craftRawBundle(
    RECOVERY_NETWORK_CODE,
    hexToBytes(EXPECTED_FIXTURE_ID),
    archiveFrame,
    badSegwitTx,
  );
  await assert.rejects(
    decodeRecoveryBundle(nonCanonicalBundle),
    (err: unknown) => err instanceof HdkRecoveryError && err.code === "INVALID_FUNDING_TX",
  );

  // Encode input guards
  await assert.rejects(
    encodeRecoveryBundle({ archiveFrame, archive, fundingTx }),
    (err: unknown) => err instanceof HdkRecoveryError && err.code === "INVALID_TYPE",
  );
  await assert.rejects(
    encodeRecoveryBundle({ fundingTx }),
    (err: unknown) => err instanceof HdkRecoveryError && err.code === "INVALID_TYPE",
  );
  await assert.rejects(
    encodeRecoveryBundle({ archive, fundingTx, pinnedId: wrongId }),
    (err: unknown) => err instanceof HdkRecoveryError && err.code === "OFFER_ID_MISMATCH",
  );
});

test("fragmentRecoveryBundle and RecoveryReassembler handle reordering, duplicates, conflicts, mixed backups, and bounds", async () => {
  const archive = parseMessageJson("archive", FIXTURE_ARCHIVE_BYTES);
  const archiveFrame = await encodeFrame("archive", archive);

  const txWitnessed = buildSyntheticFundingTx({
    inputs: [
      {
        prevTxidDisplayHex: "55".repeat(32),
        prevVout: 0,
        witness: [new Uint8Array(96).fill(0x9b)],
      },
    ],
    outputs: [{ value: 10_000_000n, scriptPubkeyHex: "5220" + "66".repeat(32) }],
  });
  const txUnsigned = buildSyntheticFundingTx({
    inputs: [{ prevTxidDisplayHex: "55".repeat(32), prevVout: 0 }],
    outputs: [{ value: 10_000_000n, scriptPubkeyHex: "5220" + "66".repeat(32) }],
  });

  // Also create a second distinct contract archive (different event_id -> different offer ID)
  const otherEventId = new Uint8Array(archive.offer.terms.event_id);
  otherEventId[0] = otherEventId[0]! ^ 0xff;
  const otherOffer = {
    ...archive.offer,
    terms: { ...archive.offer.terms, event_id: otherEventId },
  };
  const otherIdHex = await computeOfferIdHex(otherOffer);
  const otherIdBytes = hexToBytes(otherIdHex);
  const otherArchive: Archive = {
    offer: otherOffer,
    accept: { ...archive.accept, offer_id: otherIdBytes },
    sign: { ...archive.sign, offer_id: otherIdBytes },
  };

  const b1 = await encodeRecoveryBundle({ archiveFrame, fundingTx: txWitnessed });
  const b1Unsigned = await encodeRecoveryBundle({ archiveFrame, fundingTx: txUnsigned });
  const b2 = await encodeRecoveryBundle({ archive: otherArchive, fundingTx: txUnsigned });

  const b1ShaHex = await sha256Hex(b1);
  assert.notEqual(b1ShaHex, await sha256Hex(b1Unsigned));

  // 1. Multi-fragment encode/decode + out-of-order reassembly + idempotent duplicates
  const fragments = await fragmentRecoveryBundle(b1, 1024);
  assert.ok(fragments.length > 40);
  const frames = await Promise.all(fragments.map((f) => encodeRecoveryFragment(f)));

  // Header pre-inspection on 82-byte prefix
  const firstHeader = parseRecoveryFragmentHeader(
    frames[0]!.subarray(0, RECOVERY_FRAGMENT_HEADER_SIZE),
  );
  assert.equal(firstHeader.version, RECOVERY_FRAGMENT_VERSION);
  assert.equal(firstHeader.network, RECOVERY_NETWORK);
  assert.equal(firstHeader.pinnedIdHex, EXPECTED_FIXTURE_ID);
  assert.equal(firstHeader.bundleSha256Hex, b1ShaHex);
  assert.equal(firstHeader.totalBytes, b1.byteLength);
  assert.equal(firstHeader.index, 0);
  assert.equal(firstHeader.count, fragments.length);
  assert.equal(firstHeader.chunkSize, 1024);
  assert.equal(firstHeader.payloadLength, 1024);
  assert.equal(firstHeader.totalFrameLength, frames[0]!.byteLength);

  // Schedule: odd indices reversed, then even indices
  const schedule: number[] = [];
  for (let i = frames.length - 1; i >= 0; i--) {
    if (i % 2 === 1) schedule.push(i);
  }
  for (let i = 0; i < frames.length; i += 2) {
    schedule.push(i);
  }

  const reassembler = new RecoveryReassembler();
  assert.equal(reassembler.received, 0);
  assert.equal(reassembler.total, null);
  assert.equal(reassembler.complete, false);
  assert.deepEqual(reassembler.missingIndices(), []);
  await assert.rejects(
    reassembler.finish(),
    (err: unknown) => err instanceof HdkRecoveryError && err.code === "INCOMPLETE_RECOVERY_FRAGMENTS",
  );

  const mid = Math.floor(schedule.length / 2);
  const firstHalf = schedule.slice(0, mid);
  const secondHalf = schedule.slice(mid);

  for (const idx of firstHalf) {
    const progress = await reassembler.push(frames[idx]!);
    assert.equal(progress.accepted, true);
    assert.equal(progress.index, idx);
    assert.equal(progress.total, frames.length);
    assert.equal(progress.complete, false);
  }

  assert.equal(reassembler.received, firstHalf.length);
  assert.equal(reassembler.total, frames.length);
  assert.equal(reassembler.pinnedIdHex, EXPECTED_FIXTURE_ID);
  assert.equal(reassembler.bundleSha256Hex, b1ShaHex);
  assert.equal(reassembler.missingIndices().length, secondHalf.length);
  await assert.rejects(
    reassembler.finish(),
    (err: unknown) => err instanceof HdkRecoveryError && err.code === "INCOMPLETE_RECOVERY_FRAGMENTS",
  );

  // Idempotent duplicate of already-received fragment
  const dup = await reassembler.push(frames[firstHalf[0]!]!);
  assert.equal(dup.accepted, false);
  assert.equal(dup.received, firstHalf.length);

  // Mixed backup #1: different contract
  const otherContractFrame = await encodeRecoveryFragment((await fragmentRecoveryBundle(b2, 1024))[0]!);
  await assert.rejects(
    reassembler.push(otherContractFrame),
    (err: unknown) => err instanceof HdkRecoveryError && err.code === "MIXED_RECOVERY_BACKUP",
  );

  // Mixed backup #2: same contract, different bundle SHA-256 (unsigned vs witnessed)
  const sameContractOtherBundleFrame = await encodeRecoveryFragment(
    (await fragmentRecoveryBundle(b1Unsigned, 1024))[0]!,
  );
  await assert.rejects(
    reassembler.push(sameContractOtherBundleFrame),
    (err: unknown) => err instanceof HdkRecoveryError && err.code === "MIXED_RECOVERY_BACKUP",
  );

  // Mixed backup #3: same bundle, different chunk geometry (chunk_size 2048)
  const otherGeomFrame = await encodeRecoveryFragment((await fragmentRecoveryBundle(b1, 2048))[0]!);
  await assert.rejects(
    reassembler.push(otherGeomFrame),
    (err: unknown) => err instanceof HdkRecoveryError && err.code === "MIXED_RECOVERY_BACKUP",
  );

  // Conflicting duplicate: same index & header, flipped payload byte + recomputed trailer
  const conflicting = new Uint8Array(frames[firstHalf[0]!]!);
  conflicting[RECOVERY_FRAGMENT_HEADER_SIZE] = conflicting[RECOVERY_FRAGMENT_HEADER_SIZE]! ^ 0x80;
  const conflictingSigned = await recomputeTrailer(conflicting);
  await assert.rejects(
    reassembler.push(conflictingSigned),
    (err: unknown) => err instanceof HdkRecoveryError && err.code === "CONFLICTING_RECOVERY_FRAGMENT",
  );

  // Reassembler state remained uncorrupted after all rejections; finish remaining fragments
  for (const idx of secondHalf) {
    const progress = await reassembler.push(frames[idx]!);
    assert.equal(progress.accepted, true);
  }
  assert.equal(reassembler.complete, true);
  assert.deepEqual(reassembler.missingIndices(), []);

  // Late duplicate after completion is still idempotent
  const lateDup = await reassembler.push(frames[0]!);
  assert.equal(lateDup.accepted, false);
  assert.equal(lateDup.complete, true);

  const assembledBytes = await reassembler.assembleBytes();
  assert.deepEqual(assembledBytes, b1);
  const reassembled = await reassembler.finish({ expectedOfferId: EXPECTED_FIXTURE_ID });
  assert.equal(reassembled.bundleSha256Hex, b1ShaHex);
  assert.equal(reassembled.archiveSha256Hex, EXPECTED_FIXTURE_ARCHIVE_SHA256);

  // 2. Single-fragment bundle (MAX_RECOVERY_FRAGMENT_PAYLOAD = 65535)
  const single = await fragmentRecoveryBundle(b1, MAX_RECOVERY_FRAGMENT_PAYLOAD);
  assert.equal(single.length, 1);
  const singleFrame = await encodeRecoveryFragment(single[0]!);
  const pinnedReassembler = new RecoveryReassembler({
    expectedOfferId: EXPECTED_FIXTURE_ID,
    expectedBundleSha256: b1ShaHex,
  });
  assert.equal(pinnedReassembler.pinnedIdHex, EXPECTED_FIXTURE_ID);
  assert.equal(pinnedReassembler.bundleSha256Hex, b1ShaHex);
  const pSingle = await pinnedReassembler.push(singleFrame);
  assert.equal(pSingle.accepted, true);
  assert.equal(pSingle.complete, true);
  const singleDecoded = await pinnedReassembler.finish();
  assert.equal(singleDecoded.bundleSha256Hex, b1ShaHex);

  // 3. Pre-pinned reassembler rejects wrong contract or wrong SHA-256 on first fragment
  const prePinned = new RecoveryReassembler({
    expectedOfferId: EXPECTED_FIXTURE_ID,
    expectedBundleSha256: b1ShaHex,
  });
  await assert.rejects(
    prePinned.push(otherContractFrame),
    (err: unknown) => err instanceof HdkRecoveryError && err.code === "OFFER_ID_MISMATCH",
  );
  await assert.rejects(
    prePinned.push(sameContractOtherBundleFrame),
    (err: unknown) => err instanceof HdkRecoveryError && err.code === "RECOVERY_CHECKSUM_MISMATCH",
  );
  assert.equal(prePinned.received, 0);

  // 4. Forged fragment whose assembled payload disagrees with claimed bundle_sha256 fails finish()
  const forgedHash = new Uint8Array(singleFrame);
  forgedHash[38] = forgedHash[38]! ^ 0x01;
  const forgedHashFrame = await recomputeTrailer(forgedHash);
  const rBadHash = new RecoveryReassembler();
  await rBadHash.push(forgedHashFrame);
  await assert.rejects(
    rBadHash.finish(),
    (err: unknown) => err instanceof HdkRecoveryError && err.code === "RECOVERY_CHECKSUM_MISMATCH",
  );

  // 5. Forged fragment claiming wrong pinned_id while carrying a valid bundle fails finish() with MIXED_RECOVERY_BACKUP
  const forgedId = new Uint8Array(singleFrame);
  forgedId[6] = forgedId[6]! ^ 0x01;
  const forgedIdFrame = await recomputeTrailer(forgedId);
  const rBadId = new RecoveryReassembler();
  await rBadId.push(forgedIdFrame);
  await assert.rejects(
    rBadId.finish(),
    (err: unknown) => err instanceof HdkRecoveryError && err.code === "MIXED_RECOVERY_BACKUP",
  );
  await assert.rejects(
    rBadId.finish({ expectedOfferId: EXPECTED_FIXTURE_ID }),
    (err: unknown) => err instanceof HdkRecoveryError && err.code === "MIXED_RECOVERY_BACKUP",
  );
});

test("fragment bounds, geometry validation, and reassembler ceilings fail closed", async () => {
  const archive = parseMessageJson("archive", FIXTURE_ARCHIVE_BYTES);
  const fundingTx = buildSyntheticFundingTx({});
  const bundleBytes = await encodeRecoveryBundle({ archive, fundingTx });

  // Invalid chunk sizes at fragmentation time
  await assert.rejects(
    fragmentRecoveryBundle(bundleBytes, MIN_RECOVERY_FRAGMENT_PAYLOAD - 1),
    (err: unknown) => err instanceof HdkRecoveryError && err.code === "INVALID_FRAGMENT_HEADER",
  );
  await assert.rejects(
    fragmentRecoveryBundle(bundleBytes, MAX_RECOVERY_FRAGMENT_PAYLOAD + 1),
    (err: unknown) => err instanceof HdkRecoveryError && err.code === "RECOVERY_LIMIT_EXCEEDED",
  );

  // Reassembler constructor bounds validation
  assert.throws(
    () => new RecoveryReassembler({ maxFragments: 0 }),
    (err: unknown) => err instanceof HdkRecoveryError && err.code === "INVALID_FRAGMENT_HEADER",
  );
  assert.throws(
    () => new RecoveryReassembler({ maxFragments: MAX_RECOVERY_FRAGMENT_COUNT + 1 }),
    (err: unknown) => err instanceof HdkRecoveryError && err.code === "RECOVERY_LIMIT_EXCEEDED",
  );
  assert.throws(
    () => new RecoveryReassembler({ maxBundleBytes: MIN_RECOVERY_BUNDLE_SIZE - 1 }),
    (err: unknown) => err instanceof HdkRecoveryError && err.code === "INVALID_FRAGMENT_HEADER",
  );
  assert.throws(
    () => new RecoveryReassembler({ maxBundleBytes: MAX_RECOVERY_BUNDLE_SIZE + 1 }),
    (err: unknown) => err instanceof HdkRecoveryError && err.code === "RECOVERY_LIMIT_EXCEEDED",
  );

  const frags = await fragmentRecoveryBundle(bundleBytes, 1024);
  const firstFrame = await encodeRecoveryFragment(frags[0]!);

  // Tighter caller-chosen bounds rejected on first fragment
  const smallCount = new RecoveryReassembler({ maxFragments: 5 });
  await assert.rejects(
    smallCount.push(firstFrame),
    (err: unknown) => err instanceof HdkRecoveryError && err.code === "RECOVERY_LIMIT_EXCEEDED",
  );
  const smallBytes = new RecoveryReassembler({ maxBundleBytes: 10_000 });
  await assert.rejects(
    smallBytes.push(firstFrame),
    (err: unknown) => err instanceof HdkRecoveryError && err.code === "RECOVERY_LIMIT_EXCEEDED",
  );

  // Bad magic, version, network, checksum, truncation, trailing bytes, oversize
  const badMagic = new Uint8Array(firstFrame);
  badMagic[3] = 0x58;
  await assert.rejects(
    decodeRecoveryFragment(badMagic),
    (err: unknown) => err instanceof HdkRecoveryError && err.code === "UNSUPPORTED_RECOVERY_HEADER",
  );
  const badVer = new Uint8Array(firstFrame);
  badVer[4] = RECOVERY_FRAGMENT_VERSION + 1;
  await assert.rejects(
    decodeRecoveryFragment(badVer),
    (err: unknown) => err instanceof HdkRecoveryError && err.code === "UNSUPPORTED_RECOVERY_HEADER",
  );
  const badNet = new Uint8Array(firstFrame);
  badNet[5] = 9;
  await assert.rejects(
    decodeRecoveryFragment(badNet),
    (err: unknown) => err instanceof HdkRecoveryError && err.code === "UNSUPPORTED_RECOVERY_NETWORK",
  );
  const badChecksum = new Uint8Array(firstFrame);
  badChecksum[RECOVERY_FRAGMENT_HEADER_SIZE + 1] =
    badChecksum[RECOVERY_FRAGMENT_HEADER_SIZE + 1]! ^ 0x01;
  await assert.rejects(
    decodeRecoveryFragment(badChecksum),
    (err: unknown) => err instanceof HdkRecoveryError && err.code === "RECOVERY_CHECKSUM_MISMATCH",
  );
  await assert.rejects(
    decodeRecoveryFragment(firstFrame.subarray(0, firstFrame.byteLength - 1)),
    (err: unknown) => err instanceof HdkRecoveryError && err.code === "TRUNCATED_RECOVERY_FRAME",
  );
  await assert.rejects(
    decodeRecoveryFragment(concatBytes(firstFrame, new Uint8Array([0]))),
    (err: unknown) => err instanceof HdkRecoveryError && err.code === "TRAILING_DATA",
  );
  await assert.rejects(
    decodeRecoveryFragment(new Uint8Array(MAX_RECOVERY_FRAGMENT_FRAME_SIZE + 1)),
    (err: unknown) => err instanceof HdkRecoveryError && err.code === "RECOVERY_LIMIT_EXCEEDED",
  );

  // Header limits checked before buffering
  const hugeTotalHeader = new Uint8Array(firstFrame.subarray(0, RECOVERY_FRAGMENT_HEADER_SIZE));
  new DataView(hugeTotalHeader.buffer).setUint32(70, MAX_RECOVERY_BUNDLE_SIZE + 1, false);
  assert.throws(
    () => parseRecoveryFragmentHeader(hugeTotalHeader),
    (err: unknown) => err instanceof HdkRecoveryError && err.code === "RECOVERY_LIMIT_EXCEEDED",
  );

  const hugeCountHeader = new Uint8Array(firstFrame.subarray(0, RECOVERY_FRAGMENT_HEADER_SIZE));
  new DataView(hugeCountHeader.buffer).setUint32(70, MIN_RECOVERY_BUNDLE_SIZE, false);
  new DataView(hugeCountHeader.buffer).setUint16(76, MAX_RECOVERY_FRAGMENT_COUNT + 1, false);
  assert.throws(
    () => parseRecoveryFragmentHeader(hugeCountHeader),
    (err: unknown) => err instanceof HdkRecoveryError && err.code === "RECOVERY_LIMIT_EXCEEDED",
  );

  // index >= count rejected
  const oobIndex = new Uint8Array(firstFrame);
  const count = new DataView(oobIndex.buffer).getUint16(76, false);
  new DataView(oobIndex.buffer).setUint16(74, count, false);
  await assert.rejects(
    decodeRecoveryFragment(await recomputeTrailer(oobIndex)),
    (err: unknown) => err instanceof HdkRecoveryError && err.code === "INVALID_FRAGMENT_HEADER",
  );

  // Wrong payload_len for non-final chunk rejected
  const shortBody = new Uint8Array(
    firstFrame.subarray(0, firstFrame.byteLength - RECOVERY_FRAGMENT_TRAILER_SIZE - 1),
  );
  new DataView(shortBody.buffer).setUint16(80, 1023, false);
  const shortTrailer = await sha256(shortBody);
  await assert.rejects(
    decodeRecoveryFragment(concatBytes(shortBody, shortTrailer)),
    (err: unknown) => err instanceof HdkRecoveryError && err.code === "INVALID_FRAGMENT_HEADER",
  );
});

test("dist/ build contains pure browser-compatible ESM with zero Node imports or globals", () => {
  const distDir = resolve(pkgRoot, "dist");
  const files = readdirSync(distDir).filter((f) => f.endsWith(".js") || f.endsWith(".d.ts"));
  assert.ok(files.includes("recovery.js"));
  assert.ok(files.includes("recovery.d.ts"));

  const forbiddenPatterns = [
    /\bfrom\s+["']node:/,
    /\bimport\s*\(\s*["']node:/,
    /\brequire\s*\(/,
    /\bBuffer\b/,
    /\bprocess\./,
    /\b__dirname\b/,
    /\b__filename\b/,
  ];

  for (const file of files) {
    const content = readFileSync(resolve(distDir, file), "utf8");
    for (const pattern of forbiddenPatterns) {
      assert.equal(
        pattern.test(content),
        false,
        `dist/${file} matched forbidden Node pattern ${String(pattern)}`,
      );
    }
  }
});
