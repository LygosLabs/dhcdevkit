import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import {
  bytesToHex,
  compareUtf8,
  computeArchiveSha256,
  computeOfferIdHex,
  decodeAccept,
  decodeArchive,
  decodeBackupAck,
  decodeFrame,
  decodeOffer,
  decodeSign,
  encodeFrame,
  encodeMessageJson,
  escapeCanonicalJsonString,
  HdkWireError,
  HEADER_SIZE,
  MAX_FRAME_SIZE,
  MAX_PAYLOAD_SIZE,
  parseFrameHeader,
  parseMessageJson,
  parseStrictJson,
  toCanonicalJson,
  U64_MAX,
  type BackupAckInput,
  type Offer,
} from "../src/index.js";

const here = dirname(fileURLToPath(import.meta.url));
const fixtureArchiveBytes = new Uint8Array(
  readFileSync(resolve(here, "../../fixtures/wire-archive.json")),
);

function replaceBody(frame: Uint8Array, payload: Uint8Array): Uint8Array {
  const out = new Uint8Array(HEADER_SIZE + payload.byteLength);
  out.set(frame.subarray(0, HEADER_SIZE), 0);
  new DataView(out.buffer, out.byteOffset, HEADER_SIZE).setUint32(
    6,
    payload.byteLength,
    false,
  );
  out.set(payload, HEADER_SIZE);
  return out;
}

function makeKey(byte: number): string {
  return byte.toString(16).padStart(2, "0").repeat(48);
}

function makeDigest(byte: number): Uint8Array {
  return new Uint8Array(32).fill(byte);
}

function makeOutpoint(byte: number, vout = 0): string {
  return `${byte.toString(16).padStart(2, "0").repeat(32)}:${vout}`;
}

test("compareUtf8 matches raw UTF-8 byte order across BMP, supplementary, NFD/NFC, and numeric strings", () => {
  const samples = [
    "",
    "\u0000",
    "\u0008",
    "\u0009",
    "\u000a",
    "\u000c",
    "\u000d",
    "\u001f",
    "/",
    "0",
    "00",
    "01",
    "1",
    "10",
    "11",
    "2",
    "__proto__",
    "constructor",
    "e\u0301",
    "é",
    "\u007f",
    "\u0080",
    "\u07ff",
    "\u0800",
    "\ud7ff",
    "\ue000",
    "\uffff",
    "\u{10000}",
    "\u{1f600}",
    "\u{10ffff}",
    "改/\u0000\n\"\\\u007f",
  ];

  const byCompareUtf8 = [...samples].sort(compareUtf8);
  const byNodeBufferUtf8 = [...samples].sort((a, b) =>
    Buffer.compare(Buffer.from(a, "utf8"), Buffer.from(b, "utf8")),
  );
  assert.deepEqual(byCompareUtf8, byNodeBufferUtf8);

  // Explicitly confirm U+E000 sorts BEFORE U+10000 (unlike JS UTF-16 code-unit order!)
  assert.ok("\u{10000}" < "\u{e000}", "JS UTF-16 `<` orders U+10000 before U+E000");
  assert.equal(compareUtf8("\u{e000}", "\u{10000}"), -1);
  assert.equal(compareUtf8("00", "1"), -1);
  assert.equal(compareUtf8("10", "2"), -1);
});

test("canonical UTF-8 map ordering and string escaping round-trip and reject non-canonical order", async () => {
  const base = parseMessageJson("archive", fixtureArchiveBytes).offer;
  const exoticLabels = [
    "\u{10000}",
    "\u{e000}",
    "é",
    "e\u0301",
    "改/\u0000\n\"\\\u007f",
    "00",
    "1",
    "10",
    "2",
    "__proto__",
  ];

  // Construct outcomes as a plain Record (where JS iterates "1", "2", "10" first!)
  const outcomesRecord: Record<string, readonly { value: bigint; script_pubkey: string }[]> = {};
  for (const label of exoticLabels) {
    Object.defineProperty(outcomesRecord, label, {
      value: [],
      enumerable: true,
      writable: true,
      configurable: true,
    });
  }

  const offerFrame = await encodeFrame("offer", {
    ...base,
    terms: {
      ...base.terms,
      outcomes: outcomesRecord,
    },
  });

  const decoded = await decodeOffer(offerFrame);
  const actualOrder = Array.from(decoded.terms.outcomes.keys());
  const expectedOrder = [...exoticLabels].sort((a, b) =>
    Buffer.compare(Buffer.from(a, "utf8"), Buffer.from(b, "utf8")),
  );
  assert.deepEqual(actualOrder, expectedOrder);

  // Verify exact escape rules: slash, DEL, and non-ASCII emitted verbatim; controls escaped
  const jsonText = new TextDecoder().decode(offerFrame.subarray(HEADER_SIZE));
  assert.ok(jsonText.includes('"改/\\u0000\\n\\"\\\\\u007f":[]'));
  assert.ok(jsonText.includes('"\u{e000}":[],"\u{10000}":[]'));
  assert.ok(jsonText.includes('"00":[],"1":[],"10":[],"2":[]'));

  // Swapping U+E000 and U+10000 in the wire payload MUST be rejected as non-canonical
  const swappedText = jsonText.replace(
    '"\u{e000}":[],"\u{10000}":[]',
    '"\u{10000}":[],"\u{e000}":[]',
  );
  assert.notEqual(swappedText, jsonText);
  const swappedPayload = new TextEncoder().encode(swappedText);
  // Even if header offer ID were recomputed? No, non-canonical JSON fails before ID accept!
  await assert.rejects(
    decodeOffer(replaceBody(offerFrame, swappedPayload)),
    (err: unknown) => err instanceof HdkWireError && err.code === "NONCANONICAL_PAYLOAD",
  );
});

test("escapeCanonicalJsonString matches WIRE.md rules and rejects lone surrogates", () => {
  assert.equal(
    escapeCanonicalJsonString('\x00\x01\b\t\n\f\r\x1f/"\\\x7fé\u{10000}'),
    '"\\u0000\\u0001\\b\\t\\n\\f\\r\\u001f/\\"\\\\\x7fé\u{10000}"',
  );
  assert.throws(
    () => escapeCanonicalJsonString("\ud800"),
    (err: unknown) => err instanceof HdkWireError && err.code === "INVALID_UNICODE_SURROGATE",
  );
  assert.throws(
    () => escapeCanonicalJsonString("\udc00"),
    (err: unknown) => err instanceof HdkWireError && err.code === "INVALID_UNICODE_SURROGATE",
  );
});

test("large u64 integers round-trip without silent IEEE-754 rounding and unsafe numbers are rejected", async () => {
  const base = parseMessageJson("archive", fixtureArchiveBytes).offer;

  const a = 9_007_199_254_740_992n; // 2^53 (Number.MAX_SAFE_INTEGER + 1)
  const b = 9_007_199_254_740_993n; // 2^53 + 1 (collapses to `a` under JS JSON.parse!)
  const maxI64 = 9_223_372_036_854_775_807n; // 2^63 - 1
  const maxU64 = U64_MAX; // 18446744073709551615n (2^64 - 1)

  const offerA: Offer = {
    ...base,
    terms: {
      ...base.terms,
      locked_sats: a,
      exit_fee_sats: maxI64,
      outcomes: new Map([
        ["a", [{ value: maxU64, script_pubkey: "5220" + "11".repeat(32) }]],
        ["b", [{ value: b, script_pubkey: "5220" + "22".repeat(32) }]],
      ]),
    },
    funding: {
      inputs: [
        {
          outpoint: base.terms.source,
          output: { value: maxU64, script_pubkey: "5220" + "33".repeat(32) },
        },
      ],
      change: [{ value: b, script_pubkey: "5220" + "44".repeat(32) }],
      fee_sats: maxU64,
    },
  };

  const offerB: Offer = {
    ...offerA,
    terms: {
      ...offerA.terms,
      locked_sats: b,
    },
  };

  const frameA = await encodeFrame("offer", offerA);
  const frameB = await encodeFrame("offer", offerB);
  assert.notEqual(await computeOfferIdHex(offerA), await computeOfferIdHex(offerB));

  const decodedA = await decodeOffer(frameA);
  const decodedB = await decodeOffer(frameB);

  assert.equal(decodedA.terms.locked_sats, a);
  assert.equal(decodedB.terms.locked_sats, b);
  assert.equal(decodedA.terms.exit_fee_sats, maxI64);
  assert.equal(decodedA.terms.outcomes.get("a")?.[0]?.value, maxU64);
  assert.equal(decodedA.terms.outcomes.get("b")?.[0]?.value, b);
  assert.equal(decodedA.funding?.inputs[0]?.output.value, maxU64);
  assert.equal(decodedA.funding?.change[0]?.value, b);
  assert.equal(decodedA.funding?.fee_sats, maxU64);

  // Raw JSON import preserves exact u64 digits without JS JSON.parse rounding
  const rawJson = toCanonicalJson("offer", offerA);
  assert.ok(rawJson.includes('"locked_sats":9007199254740992'));
  assert.ok(rawJson.includes('"value":18446744073709551615'));
  assert.ok(rawJson.includes('"value":9007199254740993'));
  const reparsedFrame = await encodeMessageJson("offer", rawJson);
  assert.deepEqual(reparsedFrame, frameA);

  // Overflow (2^64), negative, -0, float, exponent, leading zero, and boolean rejected
  for (const badLiteral of [
    "18446744073709551616",
    "-1",
    "-0",
    "1.0",
    "1e6",
    "01",
    "true",
    '"100"',
  ]) {
    const mutated = rawJson.replace('"locked_sats":9007199254740992', `"locked_sats":${badLiteral}`);
    assert.throws(
      () => parseMessageJson("offer", mutated),
      (err: unknown) => err instanceof HdkWireError,
      `should reject locked_sats=${badLiteral}`,
    );
  }

  // Passing an unsafe JS `number` (> MAX_SAFE_INTEGER) to encodeFrame MUST fail instead of rounding
  await assert.rejects(
    encodeFrame("offer", {
      ...base,
      terms: {
        ...base.terms,
        locked_sats: 9_007_199_254_740_992,
      },
    }),
    (err: unknown) => err instanceof HdkWireError && err.code === "INVALID_INTEGER",
  );
});

test("independent manipulation of ordered fields is rejected on wire decode and canonicalized on JSON encode", async () => {
  const archive = parseMessageJson("archive", fixtureArchiveBytes);
  const offerIdHex = await computeOfferIdHex(archive.offer);
  const archiveSha = await computeArchiveSha256(archive);

  // 1. Offer field swap (lender before borrower)
  const offerFrame = await encodeFrame("offer", archive.offer);
  const offerJson = toCanonicalJson("offer", archive.offer);
  const parsedOffer = JSON.parse(offerJson) as Record<string, unknown>;
  const reorderedOfferJson = JSON.stringify({
    terms: parsedOffer["terms"],
    lender: parsedOffer["lender"],
    borrower: parsedOffer["borrower"],
    announcement: parsedOffer["announcement"],
  });
  await assert.rejects(
    decodeOffer(replaceBody(offerFrame, new TextEncoder().encode(reorderedOfferJson))),
    (err: unknown) => err instanceof HdkWireError && err.code === "NONCANONICAL_PAYLOAD",
  );
  assert.deepEqual(await encodeMessageJson("offer", reorderedOfferJson), offerFrame);

  // 2. Party field swap (joint before exits)
  const partySwapped = offerJson.replace(
    `"borrower":{"exits":"${archive.offer.borrower.exits}","joint":"${archive.offer.borrower.joint}"}`,
    `"borrower":{"joint":"${archive.offer.borrower.joint}","exits":"${archive.offer.borrower.exits}"}`,
  );
  assert.notEqual(partySwapped, offerJson);
  await assert.rejects(
    decodeOffer(replaceBody(offerFrame, new TextEncoder().encode(partySwapped))),
    (err: unknown) => err instanceof HdkWireError && err.code === "NONCANONICAL_PAYLOAD",
  );
  assert.deepEqual(await encodeMessageJson("offer", partySwapped), offerFrame);

  // 3. Output field swap (script_pubkey before value)
  const firstOut = archive.offer.terms.outcomes.get("cancel")![0]!;
  const outputSwapped = offerJson.replace(
    `{"value":${firstOut.value.toString(10)},"script_pubkey":"${firstOut.script_pubkey}"}`,
    `{"script_pubkey":"${firstOut.script_pubkey}","value":${firstOut.value.toString(10)}}`,
  );
  await assert.rejects(
    decodeOffer(replaceBody(offerFrame, new TextEncoder().encode(outputSwapped))),
    (err: unknown) => err instanceof HdkWireError && err.code === "NONCANONICAL_PAYLOAD",
  );
  assert.deepEqual(await encodeMessageJson("offer", outputSwapped), offerFrame);

  // 4. Accept field swap (lender before offer_id)
  const acceptFrame = await encodeFrame("accept", archive.accept);
  const acceptObj = JSON.parse(toCanonicalJson("accept", archive.accept)) as Record<string, unknown>;
  const acceptSwapped = JSON.stringify({
    lender: acceptObj["lender"],
    offer_id: acceptObj["offer_id"],
  });
  await assert.rejects(
    decodeAccept(replaceBody(acceptFrame, new TextEncoder().encode(acceptSwapped)), offerIdHex),
    (err: unknown) => err instanceof HdkWireError && err.code === "NONCANONICAL_PAYLOAD",
  );
  assert.deepEqual(await encodeMessageJson("accept", acceptSwapped), acceptFrame);

  // 5. Sign field swap (borrower before offer_id)
  const signFrame = await encodeFrame("sign", archive.sign);
  const signObj = JSON.parse(toCanonicalJson("sign", archive.sign)) as Record<string, unknown>;
  const signSwapped = JSON.stringify({
    borrower: signObj["borrower"],
    offer_id: signObj["offer_id"],
  });
  await assert.rejects(
    decodeSign(replaceBody(signFrame, new TextEncoder().encode(signSwapped)), offerIdHex),
    (err: unknown) => err instanceof HdkWireError && err.code === "NONCANONICAL_PAYLOAD",
  );
  assert.deepEqual(await encodeMessageJson("sign", signSwapped), signFrame);

  // 6. Archive field swap (accept before offer)
  const archiveFrame = await encodeFrame("archive", archive);
  const archiveObj = JSON.parse(toCanonicalJson("archive", archive)) as Record<string, unknown>;
  const archiveSwapped = JSON.stringify({
    accept: archiveObj["accept"],
    offer: archiveObj["offer"],
    sign: archiveObj["sign"],
  });
  await assert.rejects(
    decodeArchive(replaceBody(archiveFrame, new TextEncoder().encode(archiveSwapped)), offerIdHex),
    (err: unknown) => err instanceof HdkWireError && err.code === "NONCANONICAL_PAYLOAD",
  );
  assert.deepEqual(await encodeMessageJson("archive", archiveSwapped), archiveFrame);

  // 7. BackupAck (kind 5) field swaps (role before offer_id; signature before archive_sha256)
  const ackInput: BackupAckInput = {
    offer_id: archive.accept.offer_id,
    role: "borrower",
    archive_sha256: archiveSha,
    signature: "ff" + "aa".repeat(5776),
  };
  const ackFrame = await encodeFrame("ack", ackInput);
  assert.equal(ackFrame[5], 5);
  const ackDecoded = await decodeBackupAck(ackFrame, offerIdHex);
  assert.equal(ackDecoded.role, "borrower");
  assert.equal(bytesToHex(ackDecoded.archive_sha256), bytesToHex(archiveSha));

  const ackObj = JSON.parse(toCanonicalJson("ack", ackInput)) as Record<string, unknown>;
  for (const reordered of [
    JSON.stringify({
      role: ackObj["role"],
      offer_id: ackObj["offer_id"],
      archive_sha256: ackObj["archive_sha256"],
      signature: ackObj["signature"],
    }),
    JSON.stringify({
      offer_id: ackObj["offer_id"],
      role: ackObj["role"],
      signature: ackObj["signature"],
      archive_sha256: ackObj["archive_sha256"],
    }),
  ]) {
    await assert.rejects(
      decodeBackupAck(replaceBody(ackFrame, new TextEncoder().encode(reordered)), offerIdHex),
      (err: unknown) => err instanceof HdkWireError && err.code === "NONCANONICAL_PAYLOAD",
    );
    assert.deepEqual(await encodeMessageJson("ack", reordered), ackFrame);
  }
});

test("rejects bad headers, BOM, invalid UTF-8, duplicates, non-canonical escapes, optional nulls, and unknown fields", async () => {
  const archive = parseMessageJson("archive", fixtureArchiveBytes);
  const offerFrame = await encodeFrame("offer", archive.offer);
  const offerJson = new TextDecoder().decode(offerFrame.subarray(HEADER_SIZE));

  // Header byte flips at magic, version, network, kind, length, offer_id
  for (const idx of [0, 3, 4, 5, 9, 10]) {
    const bad = new Uint8Array(offerFrame);
    bad[idx] = bad[idx]! ^ 0xff;
    await assert.rejects(decodeOffer(bad), (err: unknown) => err instanceof HdkWireError);
  }

  // Truncation & trailing bytes
  await assert.rejects(decodeOffer(offerFrame.subarray(0, 41)), HdkWireError);
  await assert.rejects(
    decodeOffer(offerFrame.subarray(0, offerFrame.byteLength - 1)),
    HdkWireError,
  );
  const withNewline = new Uint8Array(offerFrame.byteLength + 1);
  withNewline.set(offerFrame);
  withNewline[offerFrame.byteLength] = 0x0a;
  await assert.rejects(decodeOffer(withNewline), HdkWireError);

  // UTF-8 BOM in payload and in loose JSON
  const bomPayload = new Uint8Array([0xef, 0xbb, 0xbf, ...offerFrame.subarray(HEADER_SIZE)]);
  await assert.rejects(
    decodeOffer(replaceBody(offerFrame, bomPayload)),
    (err: unknown) => err instanceof HdkWireError && err.code === "UTF8_BOM",
  );
  assert.throws(
    () => parseMessageJson("offer", bomPayload),
    (err: unknown) => err instanceof HdkWireError && err.code === "UTF8_BOM",
  );

  // Invalid UTF-8 bytes
  await assert.rejects(
    decodeOffer(replaceBody(offerFrame, new Uint8Array([0x7b, 0xff, 0x7d]))),
    (err: unknown) => err instanceof HdkWireError && err.code === "INVALID_UTF8",
  );

  // Exact negative mutations from HDK tests/wire.rs plus escape-alias duplicate key
  const mutations: readonly [string, string][] = [
    ['{"terms"', '{ "terms"'],
    ['"profile"', '"profile":"typed","profile"'],
    ['"outcomes":{', '"outcomes":{"cancel":[],'],
    ['"outcomes":{', '"outcomes":{"\\u0063ancel":[],'],
    ['"value"', '"extra":1,"value"'],
    ['"locked_sats":10000000', '"locked_sats":true'],
    ['"cancel"', '"\\u0063ancel"'],
    ['"locked_sats"', '"reserve":null,"locked_sats"'],
    ['"announcement"', '"policy":null,"announcement"'],
    ['"announcement"', '"funding":null,"announcement"'],
  ];

  for (const [from, to] of mutations) {
    assert.ok(offerJson.includes(from), `fixture should contain ${from}`);
    const mutated = offerJson.replace(from, to);
    await assert.rejects(
      decodeOffer(replaceBody(offerFrame, new TextEncoder().encode(mutated))),
      HdkWireError,
      `should reject mutation ${from} -> ${to}`,
    );
  }

  // Duplicate keys MUST also fail in loose parseMessageJson
  assert.throws(
    () => parseMessageJson("offer", offerJson.replace('"outcomes":{', '"outcomes":{"\\u0063ancel":[],')),
    (err: unknown) => err instanceof HdkWireError && err.code === "DUPLICATE_KEY",
  );

  // Missing required nullable field `timeout` rejected
  const parsedForTimeout = JSON.parse(offerJson) as { terms: Record<string, unknown> };
  delete parsedForTimeout.terms["timeout"];
  const withoutTimeout = JSON.stringify(parsedForTimeout);
  assert.ok(!withoutTimeout.includes('"timeout"'));
  assert.throws(
    () => parseMessageJson("offer", withoutTimeout),
    (err: unknown) => err instanceof HdkWireError && err.code === "MISSING_FIELD",
  );

  // Missing required nullable field `bits` in policy rejected
  const parsedWithMissingBits = JSON.parse(offerJson) as Record<string, unknown>;
  parsedWithMissingBits["policy"] = { threshold: 1, additional: [] };
  assert.throws(
    () => parseMessageJson("offer", JSON.stringify(parsedWithMissingBits)),
    (err: unknown) => err instanceof HdkWireError && err.code === "MISSING_FIELD",
  );

  // Deep nesting DoS rejected
  assert.throws(
    () => parseStrictJson("[".repeat(100) + "]".repeat(100)),
    (err: unknown) => err instanceof HdkWireError && err.code === "MAX_DEPTH_EXCEEDED",
  );

  // Lone surrogate escape rejected in JSON
  assert.throws(
    () => parseStrictJson('{"a":"\\ud800"}'),
    (err: unknown) => err instanceof HdkWireError && err.code === "INVALID_UNICODE_SURROGATE",
  );
});

test("enforces pinned IDs, message kinds, archive ID consistency, and BackupAck roles", async () => {
  const archive = parseMessageJson("archive", fixtureArchiveBytes);
  const offerIdHex = await computeOfferIdHex(archive.offer);
  const wrongIdHex = "00".repeat(32);

  const acceptFrame = await encodeFrame("accept", archive.accept);
  const signFrame = await encodeFrame("sign", archive.sign);
  const archiveFrame = await encodeFrame("archive", archive);
  const ackFrame = await encodeFrame("ack", {
    offer_id: archive.accept.offer_id,
    role: "lender",
    archive_sha256: await computeArchiveSha256(archive),
    signature: "ff" + "11".repeat(5776),
  });

  // Non-offer frames MUST reject missing expectedOfferId
  for (const [kind, frame] of [
    ["accept", acceptFrame],
    ["sign", signFrame],
    ["archive", archiveFrame],
    ["ack", ackFrame],
  ] as const) {
    await assert.rejects(
      decodeFrame(kind, frame, undefined as unknown as string),
      (err: unknown) => err instanceof HdkWireError && err.code === "OFFER_ID_REQUIRED",
    );
    await assert.rejects(
      decodeFrame(kind, frame, wrongIdHex),
      (err: unknown) => err instanceof HdkWireError && err.code === "OFFER_ID_MISMATCH",
    );
  }

  // Wrong kind rejected
  await assert.rejects(
    decodeSign(acceptFrame, offerIdHex),
    (err: unknown) => err instanceof HdkWireError && err.code === "WRONG_KIND",
  );
  await assert.rejects(
    decodeBackupAck(signFrame, offerIdHex),
    (err: unknown) => err instanceof HdkWireError && err.code === "WRONG_KIND",
  );

  // Body offer_id differing from header rejected
  const flippedId = new Uint8Array(archive.accept.offer_id);
  flippedId[0] = flippedId[0]! ^ 1;
  const wrongAcceptPayload = new TextEncoder().encode(
    toCanonicalJson("accept", { ...archive.accept, offer_id: flippedId }),
  );
  await assert.rejects(
    decodeAccept(replaceBody(acceptFrame, wrongAcceptPayload), offerIdHex),
    (err: unknown) => err instanceof HdkWireError && err.code === "OFFER_ID_MISMATCH",
  );

  // Inconsistent archive accept/sign IDs rejected on both encode and decode
  const badArchiveAccept = { ...archive, accept: { ...archive.accept, offer_id: flippedId } };
  const badArchiveSign = { ...archive, sign: { ...archive.sign, offer_id: flippedId } };
  for (const bad of [badArchiveAccept, badArchiveSign]) {
    await assert.rejects(
      encodeFrame("archive", bad),
      (err: unknown) => err instanceof HdkWireError && err.code === "ARCHIVE_ID_MISMATCH",
    );
    const badPayload = new TextEncoder().encode(toCanonicalJson("archive", bad));
    await assert.rejects(
      decodeArchive(replaceBody(archiveFrame, badPayload), offerIdHex),
      (err: unknown) => err instanceof HdkWireError && err.code === "ARCHIVE_ID_MISMATCH",
    );
  }

  // Invalid BackupAck roles rejected
  for (const badRole of ["Borrower", "Lender", "oracle", ""]) {
    assert.throws(
      () =>
        parseMessageJson(
          "ack",
          JSON.stringify({
            offer_id: Array.from(makeDigest(1)),
            role: badRole,
            archive_sha256: Array.from(makeDigest(2)),
            signature: "aa",
          }),
        ),
      (err: unknown) => err instanceof HdkWireError && err.code === "INVALID_ROLE",
    );
  }
});

test("enforces exact 4 MiB frame limit (accepts 4,194,304 bytes and rejects 4,194,305 bytes)", async () => {
  const offerId = makeDigest(0x42);
  const offerIdHex = bytesToHex(offerId);

  // Base Accept with empty signature string: {"offer_id":[66,...],"lender":[""]}
  const baseFrame = await encodeFrame("accept", {
    offer_id: offerId,
    lender: [""],
  });
  const remaining = MAX_FRAME_SIZE - baseFrame.byteLength;
  assert.equal(remaining % 2, 0, "remaining space should be even (hex expands 2 chars/byte)");

  // Exact 4 MiB frame succeeds on both encode and decode
  const exactHex = "ab".repeat(remaining / 2);
  const exactFrame = await encodeFrame("accept", {
    offer_id: offerId,
    lender: [exactHex],
  });
  assert.equal(exactFrame.byteLength, MAX_FRAME_SIZE);
  assert.equal(parseFrameHeader(exactFrame).payloadLength, MAX_PAYLOAD_SIZE);
  const decodedExact = await decodeAccept(exactFrame, offerIdHex);
  assert.equal(decodedExact.lender[0]?.length, exactHex.length);

  // 4 MiB + 2 bytes rejected on encode
  await assert.rejects(
    encodeFrame("accept", {
      offer_id: offerId,
      lender: [exactHex + "cd"],
    }),
    (err: unknown) => err instanceof HdkWireError && err.code === "OVERSIZE_FRAME",
  );

  // Handcrafted 4 MiB + 1 byte frame (matching header length!) rejected on decode and header parse
  const overHeader = new Uint8Array(HEADER_SIZE);
  overHeader.set(exactFrame.subarray(0, HEADER_SIZE), 0);
  new DataView(overHeader.buffer).setUint32(6, MAX_PAYLOAD_SIZE + 1, false);
  assert.throws(
    () => parseFrameHeader(overHeader),
    (err: unknown) => err instanceof HdkWireError && err.code === "OVERSIZE_FRAME",
  );

  const oversizedFrame = new Uint8Array(MAX_FRAME_SIZE + 1);
  oversizedFrame.set(overHeader, 0);
  oversizedFrame.set(exactFrame.subarray(HEADER_SIZE), HEADER_SIZE);
  oversizedFrame[MAX_FRAME_SIZE] = 0x20;
  await assert.rejects(
    decodeAccept(oversizedFrame, offerIdHex),
    (err: unknown) => err instanceof HdkWireError && err.code === "OVERSIZE_FRAME",
  );
});

test("strict outpoint and hex validation rejects uppercase, odd length, leading zeros, and overflow", async () => {
  const base = parseMessageJson("archive", fixtureArchiveBytes).offer;

  for (const badOutpoint of [
    makeOutpoint(0xab, 0).toUpperCase(),
    `${"aa".repeat(31)}:0`,
    `${"aa".repeat(32)}:00`,
    `${"aa".repeat(32)}:01`,
    `${"aa".repeat(32)}:-1`,
    `${"aa".repeat(32)}:4294967296`,
    `${"aa".repeat(32)}:0:0`,
    `${"aa".repeat(32)}`,
  ]) {
    await assert.rejects(
      encodeFrame("offer", { ...base, terms: { ...base.terms, source: badOutpoint } }),
      (err: unknown) => err instanceof HdkWireError && err.code === "INVALID_OUTPOINT",
      `should reject outpoint ${badOutpoint}`,
    );
  }

  // Max valid u32 vout is accepted on wire
  const maxVoutFrame = await encodeFrame("offer", {
    ...base,
    terms: { ...base.terms, source: makeOutpoint(1, 4_294_967_295) },
  });
  const decodedMaxVout = await decodeOffer(maxVoutFrame);
  assert.equal(decodedMaxVout.terms.source, makeOutpoint(1, 4_294_967_295));

  // Uppercase key or odd-length signature rejected
  await assert.rejects(
    encodeFrame("offer", {
      ...base,
      terms: { ...base.terms, oracle: makeKey(0xab).toUpperCase() },
    }),
    (err: unknown) => err instanceof HdkWireError && err.code === "INVALID_KEY",
  );
  await assert.rejects(
    encodeFrame("accept", {
      offer_id: makeDigest(1),
      lender: ["abc"],
    }),
    (err: unknown) => err instanceof HdkWireError && err.code === "INVALID_HEX",
  );
});
