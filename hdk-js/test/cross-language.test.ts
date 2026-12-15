import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import test from "node:test";
import { fileURLToPath, pathToFileURL } from "node:url";

import {
  bytesToHex,
  computeArchiveSha256,
  computeOfferId,
  computeOfferIdHex,
  concatBytes,
  decodeAccept,
  decodeArchive,
  decodeBackupAck,
  decodeFrame,
  decodeOffer,
  decodeRecoveryBundle,
  decodeRecoveryFragment,
  decodeSign,
  encodeFrame,
  encodeMessageJson,
  encodeRecoveryBundle,
  encodeRecoveryFragment,
  EXCHANGE_TRANSCRIPT_PREFIX,
  ExchangeTranscript,
  expectedNumericCommitmentLabels,
  fragmentRecoveryBundle,
  HdkExchangeError,
  HdkRecoveryError,
  HdkWireError,
  HEADER_SIZE,
  hexToBytes,
  MAX_FRAME_SIZE,
  MAX_RECOVERY_FRAGMENT_PAYLOAD,
  parseExchangePinsJson,
  parseMessageJson,
  parseStrictJson,
  RecoveryReassembler,
  restoreExchangeTranscript,
  reviewArchive,
  reviewBackupAcks,
  reviewOffer,
  sha256,
  toCanonicalJson,
  toCanonicalJsonBytes,
  U64_MAX,
  verifyNumericPrefixOpenings,
  verifyReceiptJson,
  type Archive,
  type BackupAck,
  type Digest,
  type ExchangeFrameSlot,
  type ExchangePins,
  type ExchangeStage,
  type ExchangeVerifier,
  type Offer,
  type Party,
  type WireKind,
} from "../src/index.js";

const here = dirname(fileURLToPath(import.meta.url));
const pkgRoot = resolve(here, "../..");
const fixtureArchivePath = resolve(pkgRoot, "fixtures/wire-archive.json");
const fixtureReceiptPath = resolve(pkgRoot, "fixtures/wire-receipt.json");

const pythonWirePath =
  process.env["HDK_PY_WIRE"] ?? resolve(pkgRoot, "../hdk/tools/wire.py");
const rustBinDir =
  process.env["HDK_RUST_BIN_DIR"] ?? resolve(pkgRoot, "../hdk/target/debug");
const rustCrateDir =
  process.env["HDK_RUST_CRATE_DIR"] ?? resolve(pkgRoot, "../hdk");
const hdkWasmDir =
  process.env["HDK_WASM_DIR"] ?? resolve(pkgRoot, "../hdk-wasm");
const requireInterop = process.env["HDK_REQUIRE_INTEROP"] === "1";

function pythonAvailable(): boolean {
  if (!existsSync(pythonWirePath)) {
    return false;
  }
  const probe = spawnSync("python3", ["-B", "--version"], { encoding: "utf8" });
  return probe.status === 0;
}

function runPythonWire(args: readonly string[], input: Uint8Array) {
  // Always invoke with -B and PYTHONDONTWRITEBYTECODE=1 so Python never writes
  // __pycache__ files into the sibling hdk directory.
  return spawnSync("python3", ["-B", pythonWirePath, ...args], {
    input: Buffer.from(input),
    env: { ...process.env, PYTHONDONTWRITEBYTECODE: "1" },
    maxBuffer: MAX_FRAME_SIZE + 1024 * 1024,
  });
}

function makeKey(tag: number): string {
  return tag.toString(16).padStart(2, "0").repeat(48);
}

function makeOutpoint(tag: number, vout = 0): string {
  return `${tag.toString(16).padStart(2, "0").repeat(32)}:${vout}`;
}

function makeP2mr(tag: number): string {
  return `5220${tag.toString(16).padStart(2, "0").repeat(32)}`;
}

async function makeCommitments(tag: number, labels: readonly string[]): Promise<Map<string, Digest>> {
  const out = new Map<string, Digest>();
  for (const label of labels) {
    out.set(label, await sha256(new TextEncoder().encode(`interop:${tag}:${label}`)));
  }
  return out;
}

function prettyReorderedJsonBytes(canonicalJson: string): Uint8Array {
  // Use Python's json.loads/json.dumps(sort_keys=True, indent=2) to preserve exact arbitrary
  // integer precision (including 2^64-1!) while scrambling struct field order and adding whitespace.
  const proc = spawnSync(
    "python3",
    [
      "-B",
      "-c",
      "import json, sys; print(json.dumps(json.loads(sys.stdin.read()), sort_keys=True, indent=2, ensure_ascii=False))",
    ],
    {
      input: Buffer.from(canonicalJson, "utf8"),
      env: { ...process.env, PYTHONDONTWRITEBYTECODE: "1" },
    },
  );
  assert.equal(proc.status, 0, proc.stderr.toString("utf8"));
  return new Uint8Array(proc.stdout);
}

async function assertBidirectionalParity(
  kind: WireKind,
  message: Offer | Archive | BackupAck | { offer_id: Digest; lender: readonly string[] } | { offer_id: Digest; borrower: readonly string[] },
  pinnedIdHex: string,
  extraDecodeArgs: readonly string[] = [],
): Promise<Uint8Array> {
  const tsFrame = await encodeFrame(kind as never, message as never);
  const canonicalPayload = toCanonicalJsonBytes(kind as never, message as never);

  // 1. TS frame -> Python decode
  const pyDecodeArgs =
    kind === "offer"
      ? ["decode", "offer", "--id", pinnedIdHex, ...extraDecodeArgs]
      : ["decode", kind, "--id", pinnedIdHex, ...extraDecodeArgs];
  const pyDecoded = runPythonWire(pyDecodeArgs, tsFrame);
  assert.equal(
    pyDecoded.status,
    0,
    `Python failed to decode TS ${kind} frame: ${pyDecoded.stderr.toString("utf8")}`,
  );
  assert.deepEqual(new Uint8Array(pyDecoded.stdout), canonicalPayload);

  // 2. Pretty alphabetized JSON (preserving exact u64s!) -> Python encode -> byte-identical to TS frame -> TS decode
  const scrambledJson = prettyReorderedJsonBytes(
    toCanonicalJson(kind as never, message as never),
  );
  const pyEncoded = runPythonWire(["encode", kind], scrambledJson);
  assert.equal(
    pyEncoded.status,
    0,
    `Python failed to encode ${kind} JSON: ${pyEncoded.stderr.toString("utf8")}`,
  );
  const pyFrame = new Uint8Array(pyEncoded.stdout);
  assert.deepEqual(pyFrame, tsFrame, `TS and Python binary ${kind} frames must match byte-for-byte`);

  // TS decodes Python's binary frame strictly against pinned ID
  const tsDecoded =
    kind === "offer"
      ? await decodeOffer(pyFrame, pinnedIdHex)
      : await decodeFrame(kind, pyFrame, pinnedIdHex);
  assert.deepEqual(toCanonicalJsonBytes(kind as never, tsDecoded as never), canonicalPayload);

  // TS also encodes the scrambled pretty JSON directly to the identical frame
  const tsFromScrambled = await encodeMessageJson(kind, scrambledJson);
  assert.deepEqual(tsFromScrambled, tsFrame);

  return tsFrame;
}

test("cross-language interop with HDK reference tools/wire.py (fixture + fresh synthetic messages)", async (t) => {
  if (!pythonAvailable()) {
    if (requireInterop) {
      assert.fail(`HDK_REQUIRE_INTEROP=1 but ${pythonWirePath} or python3 is unavailable`);
    }
    t.skip(`Optional sibling reference codec not present at ${pythonWirePath}`);
    return;
  }

  // 1. Real fixture all 4 kinds + receipt check
  const fixtureArchive = parseMessageJson(
    "archive",
    new Uint8Array(readFileSync(fixtureArchivePath)),
  );
  const fixtureIdHex = await computeOfferIdHex(fixtureArchive.offer);
  await assertBidirectionalParity("offer", fixtureArchive.offer, fixtureIdHex, [
    "--receipt",
    fixtureReceiptPath,
  ]);
  await assertBidirectionalParity("accept", fixtureArchive.accept, fixtureIdHex);
  await assertBidirectionalParity("sign", fixtureArchive.sign, fixtureIdHex);
  await assertBidirectionalParity("archive", fixtureArchive, fixtureIdHex, [
    "--receipt",
    fixtureReceiptPath,
  ]);

  // 2. Fresh synthetic 2-of-3 numeric quorum Offer with explicit funding + numeric prefix keys
  const numericLabels = expectedNumericCommitmentLabels(8);
  const numericOffer: Offer = {
    terms: {
      profile: "hash-cover",
      event_id: new Uint8Array(32).fill(0xa1),
      oracle: makeKey(1),
      source: makeOutpoint(0xa1, 0),
      locked_sats: 1_000_000n,
      exit_fee_sats: 2_500n,
      outcomes: new Map([
        ["00", [{ value: 997_500n, script_pubkey: makeP2mr(1) }]],
        ["01", [{ value: 997_500n, script_pubkey: makeP2mr(2) }]],
        ["1", [{ value: 997_500n, script_pubkey: makeP2mr(3) }]],
      ]),
      timeout: null,
    },
    borrower: { exits: makeKey(10), joint: makeKey(11) },
    lender: { exits: makeKey(12), joint: makeKey(13) },
    announcement: {
      commitments: await makeCommitments(1, numericLabels),
      signature: "ff" + "10".repeat(5776),
    },
    policy: {
      threshold: 2,
      additional: [
        [
          makeKey(2),
          {
            commitments: await makeCommitments(2, numericLabels),
            signature: "ff" + "20".repeat(5776),
          },
        ],
        [
          makeKey(3),
          {
            commitments: await makeCommitments(3, numericLabels),
            signature: "ff" + "30".repeat(5776),
          },
        ],
      ],
      bits: 8,
    },
    funding: {
      inputs: [
        { outpoint: makeOutpoint(0xa1, 0), output: { value: 600_000n, script_pubkey: makeP2mr(4) } },
        { outpoint: makeOutpoint(0xa2, 3), output: { value: 450_000n, script_pubkey: makeP2mr(5) } },
      ],
      change: [{ value: 45_000n, script_pubkey: makeP2mr(6) }],
      fee_sats: 5_000n,
    },
  };
  const numericOfferIdHex = await computeOfferIdHex(numericOffer);
  await assertBidirectionalParity("offer", numericOffer, numericOfferIdHex);

  // 3. Fresh synthetic reserve top-up Offer with exotic Unicode labels, controls, and u64::MAX
  const exoticLabels = [
    "\u{10000}",
    "\u{e000}",
    "é",
    "e\u0301",
    "改/\u0000\b\t\n\f\r\u001f\"\\\u007f",
    "00",
    "1",
    "10",
    "2",
  ];
  const exoticOffer: Offer = {
    terms: {
      profile: "typed",
      event_id: new Uint8Array(32).fill(0xb2),
      oracle: makeKey(40),
      source: makeOutpoint(0xb2, 4_294_967_295),
      reserve: {
        outpoint: makeOutpoint(0xb3, 7),
        output: { value: 9_007_199_254_740_993n, script_pubkey: makeP2mr(41) },
      },
      locked_sats: U64_MAX,
      exit_fee_sats: 9_223_372_036_854_775_807n,
      outcomes: new Map(
        exoticLabels.map((label, i) => [
          label,
          [{ value: 9_007_199_254_740_992n + BigInt(i), script_pubkey: makeP2mr(42 + i) }],
        ]),
      ),
      timeout: {
        height: 499_999_999,
        outputs: [{ value: U64_MAX, script_pubkey: makeP2mr(60) }],
      },
    },
    borrower: { exits: makeKey(41), joint: makeKey(42) },
    lender: { exits: makeKey(43), joint: makeKey(44) },
    announcement: {
      commitments: await makeCommitments(40, exoticLabels),
      signature: "ff" + "40".repeat(5776),
    },
  };
  const exoticIdHex = await computeOfferIdHex(exoticOffer);
  await assertBidirectionalParity("offer", exoticOffer, exoticIdHex);

  // 4. Fresh synthetic Archive + Wire Kind 5 BackupAcks (both borrower and lender)
  const numericOfferId = await computeOfferId(numericOffer);
  const synthArchive: Archive = {
    offer: numericOffer,
    accept: {
      offer_id: numericOfferId,
      lender: ["ff" + "a1".repeat(5776), "ff" + "a2".repeat(5776), "ff" + "a3".repeat(5776)],
    },
    sign: {
      offer_id: numericOfferId,
      borrower: ["ff" + "b1".repeat(5776), "ff" + "b2".repeat(5776), "ff" + "b3".repeat(5776)],
    },
  };
  await assertBidirectionalParity("archive", synthArchive, numericOfferIdHex);

  const synthArchiveSha = await computeArchiveSha256(synthArchive);
  for (const role of ["borrower", "lender"] as const) {
    const ack: BackupAck = {
      offer_id: numericOfferId,
      role,
      archive_sha256: synthArchiveSha,
      signature: "ff" + (role === "borrower" ? "c1" : "c2").repeat(5776),
    };
    const ackFrame = await assertBidirectionalParity("ack", ack, numericOfferIdHex);
    const decoded = await decodeBackupAck(ackFrame, numericOfferIdHex);
    assert.equal(decoded.role, role);
    assert.equal(bytesToHex(decoded.archive_sha256), bytesToHex(synthArchiveSha));
  }

  // 5. Negative rejection parity: both TS and Python reject non-canonical and invalid frames
  const validAckFrame = await encodeFrame("ack", {
    offer_id: numericOfferId,
    role: "borrower",
    archive_sha256: synthArchiveSha,
    signature: "aa",
  });
  const ackText = new TextDecoder().decode(validAckFrame.subarray(HEADER_SIZE));
  const swappedAckPayload = new TextEncoder().encode(
    ackText.replace('"offer_id":', '"extra":1,"offer_id":'),
  );
  const badFrame = new Uint8Array(HEADER_SIZE + swappedAckPayload.byteLength);
  badFrame.set(validAckFrame.subarray(0, HEADER_SIZE), 0);
  new DataView(badFrame.buffer).setUint32(6, swappedAckPayload.byteLength, false);
  badFrame.set(swappedAckPayload, HEADER_SIZE);

  await assert.rejects(decodeBackupAck(badFrame, numericOfferIdHex), HdkWireError);
  const pyBad = runPythonWire(["decode", "ack", "--id", numericOfferIdHex], badFrame);
  assert.equal(pyBad.status, 2);

  // Reordered BackupAck payload rejected by BOTH TS and Python
  const ackObj = JSON.parse(ackText) as Record<string, unknown>;
  const reorderedAckPayload = new TextEncoder().encode(
    JSON.stringify({
      role: ackObj["role"],
      offer_id: ackObj["offer_id"],
      archive_sha256: ackObj["archive_sha256"],
      signature: ackObj["signature"],
    }),
  );
  const reorderedAckFrame = new Uint8Array(HEADER_SIZE + reorderedAckPayload.byteLength);
  reorderedAckFrame.set(validAckFrame.subarray(0, HEADER_SIZE), 0);
  new DataView(reorderedAckFrame.buffer).setUint32(6, reorderedAckPayload.byteLength, false);
  reorderedAckFrame.set(reorderedAckPayload, HEADER_SIZE);
  await assert.rejects(decodeBackupAck(reorderedAckFrame, numericOfferIdHex), HdkWireError);
  const pyReordered = runPythonWire(["decode", "ack", "--id", numericOfferIdHex], reorderedAckFrame);
  assert.equal(pyReordered.status, 2);
});

test("cross-language interop with prebuilt Rust HDK binaries (fresh top-up demo + numeric oracle)", async (t) => {
  const hdkBin = resolve(rustBinDir, "hdk");
  const oracleBin = resolve(rustBinDir, "hdk-oracle");
  if (!existsSync(hdkBin) || !existsSync(oracleBin)) {
    if (requireInterop) {
      assert.fail(`HDK_REQUIRE_INTEROP=1 but prebuilt Rust binaries were not found in ${rustBinDir}`);
    }
    t.skip(`Optional sibling Rust binaries not present in ${rustBinDir}`);
    return;
  }

  const workDir = mkdtempSync(join(tmpdir(), "hdk-js-interop-"));
  try {
    // 1. Fresh Rust synthetic hash-cover top-up contract with reserve + 52 exits
    const demoDir = join(workDir, "demo");
    const demo = spawnSync(
      hdkBin,
      [
        "demo",
        demoDir,
        "--profile",
        "hashcover",
        "--lots",
        "--top-up",
        "--outcome",
        "liquidate-07-85",
      ],
      { encoding: "utf8" },
    );
    assert.equal(demo.status, 0, demo.stderr);

    const freshArchiveJson = new Uint8Array(readFileSync(join(demoDir, "archive.json")));
    const freshReceiptJson = new Uint8Array(readFileSync(join(demoDir, "receipt.json")));
    const expectedExitHex = readFileSync(join(demoDir, "exit.hex"), "utf8").trim();

    const archive = parseMessageJson("archive", freshArchiveJson);
    const offerIdHex = await computeOfferIdHex(archive.offer);

    const archiveReview = await reviewArchive(archive);
    assert.equal(archiveReview.valid, true, JSON.stringify(archiveReview.issues));
    assert.equal(archiveReview.offer.profile, "hash-cover");
    assert.equal(archiveReview.offer.funding.mode, "source-with-reserve");
    assert.equal(archiveReview.offer.exits.exitCount, 52);
    assert.equal(archiveReview.accept.signatureCount, 52);
    assert.equal(archiveReview.sign.signatureCount, 52);

    // Encode archive.hdk in TypeScript, decode it back, and pass our binary frame to Rust `hdk settle`
    const tsArchiveFrame = await encodeFrame("archive", archive);
    const roundTripped = await decodeArchive(tsArchiveFrame, offerIdHex);
    assert.equal(roundTripped.accept.lender.length, 52);

    const tsArchivePath = join(demoDir, "ts-archive.hdk");
    writeFileSync(tsArchivePath, tsArchiveFrame);
    const settled = spawnSync(
      hdkBin,
      ["settle", tsArchivePath, join(demoDir, "funding.hex"), join(demoDir, "receipt.json")],
      { encoding: "utf8" },
    );
    assert.equal(settled.status, 0, settled.stderr);
    assert.equal(settled.stdout.trim(), expectedExitHex);

    // Verify receipt SHA-256 opening in TypeScript
    const verifiedReceipt = await verifyReceiptJson(archive, freshReceiptJson);
    assert.equal(verifiedReceipt.kind, "event");
    assert.equal(verifiedReceipt.label, "liquidate-07-85");

    // 2. Fresh Rust numeric oracle (16-bit): real signed Announcement + real Receipt::Numeric
    const oracleDir = join(workDir, "oracle");
    const initProc = spawnSync(oracleBin, ["init", oracleDir], { encoding: "utf8" });
    assert.equal(initProc.status, 0, initProc.stderr);
    const oracleKey = JSON.parse(initProc.stdout) as string;

    const eventHex = "42".repeat(32);
    const annProc = spawnSync(
      oracleBin,
      ["announce", oracleDir, eventHex, "--bits", "16"],
      { encoding: "utf8" },
    );
    assert.equal(annProc.status, 0, annProc.stderr);
    const annNode = parseStrictJson(annProc.stdout);
    assert.ok(
      typeof annNode === "object" && annNode !== null && !Array.isArray(annNode) && "kind" in annNode,
    );

    // Build a valid 16-bit prefix cover covering 0..65535 using 3 prefixes:
    // "00" (0..16383), "01" (16384..32767 -> contains 19999!), "1" (32768..65535)
    const rawAnn = JSON.parse(annProc.stdout) as {
      commitments: Record<string, number[]>;
      signature: string;
    };
    const numericOffer: Offer = {
      terms: {
        profile: "typed",
        event_id: new Uint8Array(32).fill(0x42),
        oracle: oracleKey,
        source: makeOutpoint(0xd1, 0),
        locked_sats: 100_000n,
        exit_fee_sats: 1_000n,
        outcomes: new Map([
          ["00", [{ value: 99_000n, script_pubkey: makeP2mr(1) }]],
          ["01", [{ value: 99_000n, script_pubkey: makeP2mr(2) }]],
          ["1", [{ value: 99_000n, script_pubkey: makeP2mr(3) }]],
        ]),
        timeout: null,
      },
      borrower: { exits: makeKey(201), joint: makeKey(202) },
      lender: { exits: makeKey(203), joint: makeKey(204) },
      announcement: {
        commitments: new Map(
          Object.entries(rawAnn.commitments).map(([k, v]) => [k, new Uint8Array(v)]),
        ),
        signature: rawAnn.signature,
      },
      policy: { threshold: 1, additional: [], bits: 16 },
    };

    const numOfferReview = await reviewOffer(numericOffer);
    assert.equal(numOfferReview.valid, true, JSON.stringify(numOfferReview.issues));
    assert.equal(numOfferReview.oraclePolicy.oracles[0]?.signature.mode, "stateless");
    assert.equal(numOfferReview.oraclePolicy.oracles[0]?.signature.byteLength, 5777);

    // Ask Rust `hdk-oracle` to decide measurement 19999 and verify full + prefix-only openings in TS
    const decideProc = spawnSync(
      oracleBin,
      ["decide", oracleDir, eventHex, "--value", "19999"],
      { encoding: "utf8" },
    );
    assert.equal(decideProc.status, 0, decideProc.stderr);

    const numVerified = await verifyReceiptJson(numericOffer, decideProc.stdout);
    assert.equal(numVerified.kind, "numeric");
    assert.equal(numVerified.label, "01");
    assert.equal(numVerified.revealedPrefixLength, 2);
    assert.equal(numVerified.numericValues?.[0]?.[1], 19_999n);

    const prefixOpenings = numVerified.revealedPrefixOpenings?.get(0);
    assert.ok(prefixOpenings && prefixOpenings.length === 2);
    const prefixChecked = await verifyNumericPrefixOpenings(numericOffer, "01", [
      { oracleIndex: 0, prefixOpenings },
    ]);
    assert.equal(prefixChecked.kind, "numeric-prefix");
    assert.equal(prefixChecked.label, "01");

    // 3. Full 5-kind ceremony (Offer, Accept, Sign, Archive, BackupAck kind 5) with Rust hdk-peer
    const peerBin = resolve(rustBinDir, "hdk-peer");
    if (existsSync(peerBin)) {
      const startPeer = async (
        dir: string,
        role: "borrower" | "lender",
        approvedPath: string,
        count: number,
      ): Promise<{
        party: Party;
        finish: (stdinBytes: Uint8Array) => Promise<Uint8Array>;
      }> => {
        const child = spawn(peerBin, [
          "participate",
          "--approved",
          approvedPath,
          dir,
          role,
          String(count),
        ]);
        const stderrChunks: Buffer[] = [];
        child.stderr.on("data", (chunk: Buffer) => stderrChunks.push(chunk));

        let buf = Buffer.alloc(0);
        const party = await new Promise<Party>((resolveParty, rejectParty) => {
          const onData = (chunk: Buffer) => {
            buf = Buffer.concat([buf, chunk]);
            const nl = buf.indexOf(0x0a);
            if (nl !== -1) {
              child.stdout.off("data", onData);
              const line = buf.subarray(0, nl).toString("utf8");
              buf = buf.subarray(nl + 1);
              resolveParty(JSON.parse(line) as Party);
            }
          };
          child.stdout.on("data", onData);
          child.once("error", rejectParty);
          child.once("close", (code) => {
            rejectParty(
              new Error(`hdk-peer ${role} exited early (${code}): ${Buffer.concat(stderrChunks).toString("utf8")}`),
            );
          });
        });

        const finish = (stdinBytes: Uint8Array) =>
          new Promise<Uint8Array>((resolveOut, rejectOut) => {
            const chunks: Buffer[] = buf.length > 0 ? [buf] : [];
            child.stdout.on("data", (chunk: Buffer) => chunks.push(chunk));
            child.once("error", rejectOut);
            child.once("close", (code) => {
              if (code !== 0) {
                rejectOut(
                  new Error(`hdk-peer ${role} failed (${code}): ${Buffer.concat(stderrChunks).toString("utf8")}`),
                );
                return;
              }
              resolveOut(new Uint8Array(Buffer.concat(chunks)));
            });
            child.stdin.end(Buffer.from(stdinBytes));
          });

        return { party, finish };
      };

      const approvedPath = join(workDir, "approved.id");
      const lenderDir = join(workDir, "peer-lender");
      const borrowerDir = join(workDir, "peer-borrower");

      const lenderPeer = await startPeer(lenderDir, "lender", approvedPath, 3);
      const borrowerPeer = await startPeer(borrowerDir, "borrower", approvedPath, 3);

      const ceremonyOffer: Offer = {
        ...numericOffer,
        borrower: borrowerPeer.party,
        lender: lenderPeer.party,
      };
      const ceremonyIdHex = await computeOfferIdHex(ceremonyOffer);
      writeFileSync(approvedPath, ceremonyIdHex, "utf8");

      const tsOfferFrame = await encodeFrame("offer", ceremonyOffer);
      const rustAcceptFrame = await lenderPeer.finish(tsOfferFrame);
      const decodedAccept = await decodeAccept(rustAcceptFrame, ceremonyIdHex);

      const rustSignFrame = await borrowerPeer.finish(
        concatBytes(tsOfferFrame, rustAcceptFrame),
      );
      const decodedSign = await decodeSign(rustSignFrame, ceremonyIdHex);

      const ceremonyArchive: Archive = {
        offer: ceremonyOffer,
        accept: decodedAccept,
        sign: decodedSign,
      };
      const tsArchiveFrame = await encodeFrame("archive", ceremonyArchive);

      // Both Rust peers accept our TS Archive frame and emit signed Kind 5 BackupAck frames
      const lenderAckProc = spawnSync(peerBin, ["backup", lenderDir], {
        input: Buffer.from(tsArchiveFrame),
      });
      assert.equal(lenderAckProc.status, 0, lenderAckProc.stderr.toString("utf8"));
      const borrowerAckProc = spawnSync(peerBin, ["backup", borrowerDir], {
        input: Buffer.from(tsArchiveFrame),
      });
      assert.equal(borrowerAckProc.status, 0, borrowerAckProc.stderr.toString("utf8"));

      const rustLenderAckFrame = new Uint8Array(lenderAckProc.stdout);
      const rustBorrowerAckFrame = new Uint8Array(borrowerAckProc.stdout);

      // TypeScript strictly decodes BOTH real Rust Kind 5 frames and re-encodes identically
      const lenderAck = await decodeBackupAck(rustLenderAckFrame, ceremonyIdHex);
      const borrowerAck = await decodeBackupAck(rustBorrowerAckFrame, ceremonyIdHex);
      assert.deepEqual(await encodeFrame("ack", lenderAck), rustLenderAckFrame);
      assert.deepEqual(await encodeFrame("ack", borrowerAck), rustBorrowerAckFrame);

      // Review both real Rust BackupAcks against the canonical Archive
      const ackPair = await reviewBackupAcks(ceremonyArchive, lenderAck, borrowerAck);
      assert.equal(ackPair.valid, true, JSON.stringify(ackPair.issues));
      assert.equal(ackPair.borrower?.role, "borrower");
      assert.equal(ackPair.lender?.role, "lender");
      assert.equal(ackPair.borrower?.signature.mode, "stateless");
      assert.equal(ackPair.lender?.signature.mode, "stateless");

      // Also verify Python tools/wire.py agrees byte-for-byte with Rust & TS on Kind 5
      if (pythonAvailable()) {
        await assertBidirectionalParity("ack", lenderAck, ceremonyIdHex);
        await assertBidirectionalParity("ack", borrowerAck, ceremonyIdHex);
      }
    }
  } finally {
    rmSync(workDir, { recursive: true, force: true });
  }
});

test("cross-language interop with Rust hdk::recovery via throwaway offline Cargo producer", async (t) => {
  const recoveryRsPath = resolve(rustCrateDir, "src/recovery.rs");
  const crateLockPath = resolve(rustCrateDir, "Cargo.lock");
  const crateManifestPath = resolve(rustCrateDir, "Cargo.toml");
  const cargoProbe = spawnSync("cargo", ["--version"], { encoding: "utf8" });

  if (
    !existsSync(recoveryRsPath) ||
    !existsSync(crateLockPath) ||
    !existsSync(crateManifestPath) ||
    cargoProbe.status !== 0
  ) {
    if (requireInterop) {
      assert.fail(
        `HDK_REQUIRE_INTEROP=1 but Rust hdk::recovery (${recoveryRsPath}) or cargo is unavailable`,
      );
    }
    t.skip(`Optional sibling Rust crate or cargo not present at ${rustCrateDir}`);
    return;
  }

  const workDir = mkdtempSync(join(tmpdir(), "hdk-js-recovery-rust-"));
  try {
    const projDir = join(workDir, "producer");
    const targetDir = join(workDir, "target");
    const outDir = join(workDir, "out");
    mkdirSync(join(projDir, "src"), { recursive: true });
    mkdirSync(outDir, { recursive: true });

    const cratePathToml = JSON.stringify(rustCrateDir);
    writeFileSync(
      join(projDir, "Cargo.toml"),
      `[package]
name = "zz-hdk-recovery-interop"
version = "0.1.0"
edition = "2024"
publish = false

[dependencies]
anyhow = "1"
discreet-hash-contracts = { path = ${cratePathToml} }
hex = "0.4"
serde_json = "1"
sha2 = "0.10"
`,
      "utf8",
    );

    const upstreamLock = readFileSync(crateLockPath, "utf8");
    const lockedLock = `${upstreamLock.trimEnd()}

[[package]]
name = "zz-hdk-recovery-interop"
version = "0.1.0"
dependencies = [
 "anyhow",
 "discreet-hash-contracts",
 "hex",
 "serde_json",
 "sha2",
]
`;
    writeFileSync(join(projDir, "Cargo.lock"), lockedLock, "utf8");

    writeFileSync(
      join(projDir, "src/main.rs"),
      `use anyhow::{Context, Result, bail};
use hdk::{
    bitcoin::{
        Amount, OutPoint, ScriptBuf, TxOut, Txid,
        consensus::encode::serialize as consensus_serialize,
        hashes::Hash,
    },
    contract::{
        self, Archive, CreateOfferParams, PartyKeys, Reserve, Terms, Timeout,
        events::Receipt,
        funding::Funding,
    },
    oracle,
    p2mr::{self, Profile},
    recovery::{
        Error as RecoveryError, MAX_FRAGMENT_PAYLOAD, Network, OpenAnchor, Reassembler,
        RecoveryBundle,
    },
    signing::{ExitSigner, Mode, StatelessKey},
};
use serde_json::json;
use std::{env, fs, path::Path};

fn write_bundle_artifacts(
    out_dir: &Path,
    prefix: &str,
    bundle: &RecoveryBundle,
    receipt: Option<&Receipt>,
    expected_exit_txid: Option<String>,
) -> Result<()> {
    let encoded = bundle.encode()?;
    let bundle_sha = bundle.sha256()?;
    fs::write(out_dir.join(format!("{prefix}.hdkr")), &encoded)?;
    fs::write(out_dir.join(format!("{prefix}.archive.hdk")), bundle.archive_frame())?;
    fs::write(
        out_dir.join(format!("{prefix}.funding.bin")),
        consensus_serialize(bundle.funding_tx()),
    )?;

    let frags_1024_dir = out_dir.join(format!("{prefix}.frags-1024"));
    fs::create_dir_all(&frags_1024_dir)?;
    let frags_1024 = bundle.fragment(1024)?;
    for f in &frags_1024 {
        fs::write(
            frags_1024_dir.join(format!("{:04}.hdkf", f.index())),
            f.encode(),
        )?;
    }

    let frags_single_dir = out_dir.join(format!("{prefix}.frags-single"));
    fs::create_dir_all(&frags_single_dir)?;
    let frags_single = bundle.fragment(MAX_FRAGMENT_PAYLOAD)?;
    for f in &frags_single {
        fs::write(
            frags_single_dir.join(format!("{:04}.hdkf", f.index())),
            f.encode(),
        )?;
    }

    let meta = json!({
        "pinned_id": hex::encode(bundle.pinned_id()),
        "archive_sha256": hex::encode(bundle.archive_sha256()),
        "bundle_sha256": hex::encode(bundle_sha),
        "txid": bundle.funding_tx().compute_txid().to_string(),
        "wtxid": bundle.funding_tx().compute_wtxid().to_string(),
        "outpoint": bundle.funding_outpoint().to_string(),
        "collateral_value": bundle.collateral().value.to_sat().to_string(),
        "collateral_spk": hex::encode(bundle.collateral().script_pubkey.as_bytes()),
        "frag_count_1024": frags_1024.len(),
        "frag_count_single": frags_single.len(),
        "receipt": receipt,
        "expected_exit_txid": expected_exit_txid,
    });
    fs::write(
        out_dir.join(format!("{prefix}.meta.json")),
        serde_json::to_vec_pretty(&meta)?,
    )?;
    Ok(())
}

fn produce(fixture_archive_path: &Path, fixture_receipt_path: &Path, out_dir: &Path) -> Result<()> {
    // 1. Fixture archive with unsigned funding transaction
    let archive: Archive = serde_json::from_slice(&fs::read(fixture_archive_path)?)?;
    let receipt: Receipt = serde_json::from_slice(&fs::read(fixture_receipt_path)?)?;
    let id = archive.offer.id()?;
    let ready = contract::verify_signed_contract(archive, id)?;
    let fixture_exit = receipt.settle(&ready)?;
    let fixture_bundle = RecoveryBundle::from_ready(
        &ready,
        ready.funding().clone(),
        Network::ExperimentalRegtest,
    )?;
    write_bundle_artifacts(
        out_dir,
        "fixture",
        &fixture_bundle,
        Some(&receipt),
        Some(fixture_exit.compute_txid().to_string()),
    )?;

    // 2. Fresh synthetic regtest contract with witnessed P2MR funding transaction
    let profile = Profile::Typed;
    let wallet_primary = StatelessKey::fresh()?;
    let wallet_backup = StatelessKey::fresh()?;
    let wallet_coin = Reserve {
        outpoint: OutPoint::new(Txid::from_byte_array([0x42; 32]), 0),
        output: TxOut {
            value: Amount::from_sat(120_000),
            script_pubkey: p2mr::payout(
                profile,
                wallet_primary.public_key(),
                wallet_backup.public_key(),
            )?,
        },
    };
    let payout = |sats: u64| -> Result<Vec<TxOut>> {
        Ok(vec![TxOut {
            value: Amount::from_sat(sats),
            script_pubkey: p2mr::payout(
                profile,
                StatelessKey::fresh()?.public_key(),
                StatelessKey::fresh()?.public_key(),
            )?,
        }])
    };
    let event_id = [0x99u8; 32];
    let opening_key = [0x77u8; 32];
    let oracle_key = StatelessKey::fresh()?;
    let terms = Terms {
        profile,
        event_id,
        oracle: oracle_key.public_key(),
        source: wallet_coin.outpoint,
        reserve: None,
        locked_sats: 100_000,
        exit_fee_sats: 1_000,
        outcomes: [
            ("repay".into(), payout(99_000)?),
            ("default".into(), payout(99_000)?),
        ]
        .into(),
        timeout: Some(Timeout {
            height: 300_000,
            outputs: payout(99_000)?,
        }),
    };
    let ann = oracle::announce(&opening_key, &oracle_key, &event_id, terms.outcomes.keys())?;
    let borrower = ExitSigner::fresh(Mode::Stateful, terms.exit_count())?;
    let lender = ExitSigner::fresh(Mode::Stateful, terms.exit_count())?;
    let offer = contract::create_offer(CreateOfferParams {
        terms,
        borrower: PartyKeys::new(&borrower, &StatelessKey::fresh()?),
        lender: PartyKeys::new(&lender, &StatelessKey::fresh()?),
        announcement: ann,
        policy: None,
    })?
    .with_funding(Funding {
        inputs: vec![wallet_coin],
        change: payout(19_000)?,
        fee_sats: 1_000,
    })?;
    let synth_id = offer.id()?;
    let accept = contract::accept_offer(&offer, synth_id, lender)?;
    let sign = contract::sign_accept(&offer, synth_id, &accept, borrower)?;
    let synth_ready = contract::verify_signed_contract(Archive { offer, accept, sign }, synth_id)?;
    let mut psbt = synth_ready.create_funding_psbt()?;
    synth_ready.sign_payout_input(
        &mut psbt,
        0,
        profile,
        &wallet_primary,
        wallet_backup.public_key(),
    )?;
    let funding_tx = synth_ready.finalize_funding(&psbt, &[])?;
    assert!(!funding_tx.input[0].witness.is_empty());

    let synth_receipt = Receipt::Event {
        label: "repay".into(),
        opening: oracle::opening(&opening_key, &event_id, "repay"),
    };
    let synth_exit = synth_receipt.settle(&synth_ready)?;
    let synth_bundle =
        RecoveryBundle::from_ready(&synth_ready, funding_tx, Network::ExperimentalRegtest)?;
    write_bundle_artifacts(
        out_dir,
        "witnessed",
        &synth_bundle,
        Some(&synth_receipt),
        Some(synth_exit.compute_txid().to_string()),
    )?;

    Ok(())
}

fn verify(
    meta_path: &Path,
    ts_bundle_path: &Path,
    ts_frags_dir: &Path,
    bad_noncanonical_bundle_path: &Path,
) -> Result<()> {
    let meta: serde_json::Value = serde_json::from_slice(&fs::read(meta_path)?)?;
    let pinned_bytes: [u8; 32] = hex::decode(meta["pinned_id"].as_str().context("pinned_id")?)?
        .try_into()
        .map_err(|_| anyhow::anyhow!("bad pinned_id"))?;
    let bundle_sha: [u8; 32] =
        hex::decode(meta["bundle_sha256"].as_str().context("bundle_sha256")?)?
            .try_into()
            .map_err(|_| anyhow::anyhow!("bad bundle_sha256"))?;
    let outpoint: OutPoint = meta["outpoint"].as_str().context("outpoint")?.parse()?;
    let value: u64 = meta["collateral_value"]
        .as_str()
        .context("collateral_value")?
        .parse()?;
    let spk = ScriptBuf::from_bytes(hex::decode(
        meta["collateral_spk"].as_str().context("collateral_spk")?,
    )?);
    let receipt: Receipt = serde_json::from_value(meta["receipt"].clone())?;
    let expected_exit_txid = meta["expected_exit_txid"]
        .as_str()
        .context("expected_exit_txid")?;

    let anchor = OpenAnchor::new(
        Network::ExperimentalRegtest,
        pinned_bytes,
        outpoint,
        TxOut {
            value: Amount::from_sat(value),
            script_pubkey: spk,
        },
    )
    .with_sha256(bundle_sha);

    // 1. Open TS-encoded bundle directly and settle receipt
    let ts_bundle = fs::read(ts_bundle_path)?;
    let opened = RecoveryBundle::open_bytes(&ts_bundle, &anchor)?;
    let exit_tx = opened.settle(&receipt)?;
    if exit_tx.compute_txid().to_string() != expected_exit_txid {
        bail!("exit txid mismatch from TS bundle");
    }

    // 2. Reassemble TS-encoded fragments in reverse order (+ duplicate) and open + settle
    let mut entries: Vec<_> = fs::read_dir(ts_frags_dir)?
        .collect::<std::result::Result<Vec<_>, _>>()?;
    entries.sort_by_key(|e| e.file_name());
    entries.reverse();
    let mut reassembler = Reassembler::for_anchor(&anchor);
    for (i, entry) in entries.iter().enumerate() {
        let raw = fs::read(entry.path())?;
        let p = reassembler.push(&raw)?;
        assert!(p.accepted);
        if i == 0 {
            let dup = reassembler.push(&raw)?;
            assert!(!dup.accepted);
        }
    }
    let from_frags = reassembler.finish_and_open(&anchor)?;
    let exit_from_frags = from_frags.settle(&receipt)?;
    if exit_from_frags.compute_txid().to_string() != expected_exit_txid {
        bail!("exit txid mismatch from TS fragments");
    }

    // 3. Negative parity: Rust also rejects the TS-crafted non-canonical SegWit bundle
    let bad_bytes = fs::read(bad_noncanonical_bundle_path)?;
    let err = RecoveryBundle::decode(&bad_bytes)
        .err()
        .context("expected non-canonical bundle to fail")?;
    if !matches!(
        err.downcast_ref::<RecoveryError>(),
        Some(RecoveryError::InvalidFundingTx)
    ) {
        bail!("expected InvalidFundingTx, got {err:#}");
    }

    Ok(())
}

fn main() -> Result<()> {
    let args: Vec<String> = env::args().collect();
    match args.get(1).map(String::as_str) {
        Some("produce") => produce(
            Path::new(&args[2]),
            Path::new(&args[3]),
            Path::new(&args[4]),
        ),
        Some("verify") => verify(
            Path::new(&args[2]),
            Path::new(&args[3]),
            Path::new(&args[4]),
            Path::new(&args[5]),
        ),
        _ => bail!("usage: produce|verify ..."),
    }
}
`,
      "utf8",
    );

    const buildProc = spawnSync(
      "cargo",
      ["build", "--offline", "--locked"],
      {
        cwd: projDir,
        env: { ...process.env, CARGO_TARGET_DIR: targetDir },
        encoding: "utf8",
      },
    );
    assert.equal(
      buildProc.status,
      0,
      `Throwaway Rust recovery producer failed to build offline:\n${buildProc.stderr}`,
    );

    const helperBin = join(targetDir, "debug", "zz-hdk-recovery-interop");
    const produceProc = spawnSync(
      helperBin,
      ["produce", fixtureArchivePath, fixtureReceiptPath, outDir],
      { encoding: "utf8" },
    );
    assert.equal(produceProc.status, 0, produceProc.stderr);

    for (const prefix of ["fixture", "witnessed"] as const) {
      const meta = JSON.parse(
        readFileSync(join(outDir, `${prefix}.meta.json`), "utf8"),
      ) as {
        pinned_id: string;
        archive_sha256: string;
        bundle_sha256: string;
        txid: string;
        wtxid: string;
        outpoint: string;
        collateral_value: string;
        collateral_spk: string;
        frag_count_1024: number;
        frag_count_single: number;
      };

      const rustBundleBytes = new Uint8Array(readFileSync(join(outDir, `${prefix}.hdkr`)));
      const rustArchiveFrame = new Uint8Array(readFileSync(join(outDir, `${prefix}.archive.hdk`)));
      const rustFundingBytes = new Uint8Array(readFileSync(join(outDir, `${prefix}.funding.bin`)));

      // 1. TS strictly decodes Rust's RecoveryBundle::encode() with pins
      const decoded = await decodeRecoveryBundle(rustBundleBytes, {
        expectedOfferId: meta.pinned_id,
        expectedBundleSha256: meta.bundle_sha256,
      });
      assert.equal(decoded.pinnedIdHex, meta.pinned_id);
      assert.equal(decoded.archiveSha256Hex, meta.archive_sha256);
      assert.equal(decoded.bundleSha256Hex, meta.bundle_sha256);
      assert.equal(decoded.fundingTx.txid, meta.txid);
      assert.equal(decoded.fundingTx.wtxid, meta.wtxid);
      assert.equal(decoded.fundingTx.fundingOutpoint, meta.outpoint);
      assert.equal(decoded.fundingTx.collateral.value, BigInt(meta.collateral_value));
      assert.equal(decoded.fundingTx.collateral.script_pubkey, meta.collateral_spk);
      assert.deepEqual(decoded.archiveFrame, rustArchiveFrame);
      assert.deepEqual(decoded.fundingTxBytes, rustFundingBytes);
      if (prefix === "witnessed") {
        assert.equal(decoded.fundingTx.hasWitness, true);
        assert.notEqual(decoded.fundingTx.txid, decoded.fundingTx.wtxid);
      } else {
        assert.equal(decoded.fundingTx.hasWitness, false);
        assert.equal(decoded.fundingTx.txid, decoded.fundingTx.wtxid);
      }

      // 2. TS re-encodes byte-for-byte identically to Rust RecoveryBundle::encode()
      const tsEncodedFromFrame = await encodeRecoveryBundle({
        archiveFrame: decoded.archiveFrame,
        fundingTx: decoded.fundingTxBytes,
        pinnedId: meta.pinned_id,
      });
      assert.deepEqual(
        tsEncodedFromFrame,
        rustBundleBytes,
        `TS and Rust ${prefix} HDKR bundles must match byte-for-byte`,
      );
      const tsEncodedFromArchive = await encodeRecoveryBundle({
        archive: decoded.archive,
        fundingTx: decoded.fundingTxBytes,
      });
      assert.deepEqual(tsEncodedFromArchive, rustBundleBytes);

      // 3. TS decodes & reassembles Rust's 1024-byte fragments out-of-order and matches Rust's exact fragment bytes
      const rustFragsDir = join(outDir, `${prefix}.frags-1024`);
      const rustFragFiles = readdirSync(rustFragsDir).sort();
      assert.equal(rustFragFiles.length, meta.frag_count_1024);

      const tsFragments = await fragmentRecoveryBundle(tsEncodedFromFrame, 1024);
      assert.equal(tsFragments.length, rustFragFiles.length);

      const tsFragsOutDir = join(outDir, `${prefix}.ts-frags-1024`);
      mkdirSync(tsFragsOutDir, { recursive: true });
      const reassembler = new RecoveryReassembler({
        expectedOfferId: meta.pinned_id,
        expectedBundleSha256: meta.bundle_sha256,
      });

      for (let i = rustFragFiles.length - 1; i >= 0; i--) {
        const rustFragBytes = new Uint8Array(readFileSync(join(rustFragsDir, rustFragFiles[i]!)));
        const decodedFrag = await decodeRecoveryFragment(rustFragBytes);
        assert.equal(decodedFrag.index, i);

        const tsFragBytes = await encodeRecoveryFragment(tsFragments[i]!);
        assert.deepEqual(
          tsFragBytes,
          rustFragBytes,
          `TS and Rust ${prefix} HDKF fragment ${i} must match byte-for-byte`,
        );
        writeFileSync(join(tsFragsOutDir, `${String(i).padStart(4, "0")}.hdkf`), tsFragBytes);

        const progress = await reassembler.push(rustFragBytes);
        assert.equal(progress.accepted, true);
      }
      const reassembled = await reassembler.finish();
      assert.equal(reassembled.bundleSha256Hex, meta.bundle_sha256);

      // Also check single-fragment parity
      const rustSingleBytes = new Uint8Array(
        readFileSync(join(outDir, `${prefix}.frags-single/0000.hdkf`)),
      );
      const tsSingleFragments = await fragmentRecoveryBundle(
        tsEncodedFromFrame,
        MAX_RECOVERY_FRAGMENT_PAYLOAD,
      );
      assert.equal(tsSingleFragments.length, meta.frag_count_single);
      const tsSingleBytes = await encodeRecoveryFragment(tsSingleFragments[0]!);
      assert.deepEqual(tsSingleBytes, rustSingleBytes);

      // 4. Craft a non-canonical empty-witness SegWit bundle to verify negative parity in BOTH TS and Rust
      const rawTx = rustFundingBytes;
      // Inject 0x00 0x01 marker/flag into an unsigned tx (or strip witnesses into empty stacks)
      const nonCanonicalTx =
        prefix === "fixture"
          ? concatBytes(
              rawTx.subarray(0, 4),
              new Uint8Array([0x00, 0x01]),
              rawTx.subarray(4, rawTx.byteLength - 4),
              new Uint8Array(decoded.fundingTx.inputs.length).fill(0x00),
              rawTx.subarray(rawTx.byteLength - 4),
            )
          : concatBytes(
              // Minimal synthetic 1-in 1-out empty-witness SegWit tx
              hexToBytes(
                "02000000000101" +
                  "11".repeat(32) +
                  "0000000000ffffffff" +
                  "01" +
                  "1027000000000000" +
                  "0151" +
                  "00" +
                  "00000000",
              ),
            );
      const badBodyLen = 46 + rustArchiveFrame.byteLength + nonCanonicalTx.byteLength;
      const badBundle = new Uint8Array(badBodyLen + 32);
      badBundle.set([0x48, 0x44, 0x4b, 0x52, 0x01, 0x01], 0);
      badBundle.set(hexToBytes(meta.pinned_id), 6);
      const badView = new DataView(badBundle.buffer);
      badView.setUint32(38, rustArchiveFrame.byteLength, false);
      badView.setUint32(42, nonCanonicalTx.byteLength, false);
      badBundle.set(rustArchiveFrame, 46);
      badBundle.set(nonCanonicalTx, 46 + rustArchiveFrame.byteLength);
      badBundle.set(await sha256(badBundle.subarray(0, badBodyLen)), badBodyLen);

      await assert.rejects(
        decodeRecoveryBundle(badBundle),
        (err: unknown) => err instanceof HdkRecoveryError && err.code === "INVALID_FUNDING_TX",
      );

      // 5. Hand TS-produced bundle & TS-produced fragments back to Rust Reassembler::finish_and_open + settle!
      const tsBundlePath = join(outDir, `${prefix}.ts.hdkr`);
      const badBundlePath = join(outDir, `${prefix}.bad.hdkr`);
      writeFileSync(tsBundlePath, tsEncodedFromFrame);
      writeFileSync(badBundlePath, badBundle);

      const verifyProc = spawnSync(
        helperBin,
        ["verify", join(outDir, `${prefix}.meta.json`), tsBundlePath, tsFragsOutDir, badBundlePath],
        { encoding: "utf8" },
      );
      assert.equal(
        verifyProc.status,
        0,
        `Rust failed to open/settle TS ${prefix} recovery bundle/fragments:\n${verifyProc.stderr}`,
      );
    }
  } finally {
    rmSync(workDir, { recursive: true, force: true });
  }
});

function buildRawExchangeTranscript(
  slots: readonly [Uint8Array, Uint8Array, Uint8Array, Uint8Array, Uint8Array],
): Uint8Array {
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

async function tryLoadSiblingHdkWasm(): Promise<{
  readonly syncVerifier: ExchangeVerifier;
  readonly asyncModule: ExchangeVerifier;
} | null> {
  const entryPath = resolve(hdkWasmDir, "dist/node.js");
  if (!existsSync(entryPath)) {
    return null;
  }
  const mod = (await import(pathToFileURL(entryPath).href)) as ExchangeVerifier & {
    createVerifier: () => Promise<ExchangeVerifier>;
  };
  const syncVerifier = await mod.createVerifier();
  return { syncVerifier, asyncModule: mod };
}

test("cross-language interop with Rust hdk::exchange via ephemeral offline Cargo consumer (all phases, pins, retry, funding eligibility, optional hdk-wasm verifier)", async (t) => {
  const exchangeRsPath = resolve(rustCrateDir, "src/exchange.rs");
  const crateLockPath = resolve(rustCrateDir, "Cargo.lock");
  const crateManifestPath = resolve(rustCrateDir, "Cargo.toml");
  const cargoProbe = spawnSync("cargo", ["--version"], { encoding: "utf8" });

  if (
    !existsSync(exchangeRsPath) ||
    !existsSync(crateLockPath) ||
    !existsSync(crateManifestPath) ||
    cargoProbe.status !== 0
  ) {
    if (requireInterop) {
      assert.fail(
        `HDK_REQUIRE_INTEROP=1 but Rust hdk::exchange (${exchangeRsPath}) or cargo is unavailable`,
      );
    }
    t.skip(`Optional sibling Rust crate or cargo not present at ${rustCrateDir}`);
    return;
  }

  const workDir = mkdtempSync(join(tmpdir(), "hdk-js-exchange-rust-"));
  try {
    const projDir = join(workDir, "consumer");
    const targetDir = join(workDir, "target");
    const outDir = join(workDir, "out");
    mkdirSync(join(projDir, "src"), { recursive: true });
    mkdirSync(outDir, { recursive: true });

    const cratePathToml = JSON.stringify(rustCrateDir);
    writeFileSync(
      join(projDir, "Cargo.toml"),
      `[package]
name = "zz-hdk-exchange-interop"
version = "0.1.0"
edition = "2024"
publish = false

[dependencies]
anyhow = "1"
discreet-hash-contracts = { path = ${cratePathToml} }
hex = "0.4"
serde_json = "1"
sha2 = "0.10"
`,
      "utf8",
    );

    const upstreamLock = readFileSync(crateLockPath, "utf8");
    const lockedLock = `${upstreamLock.trimEnd()}

[[package]]
name = "zz-hdk-exchange-interop"
version = "0.1.0"
dependencies = [
 "anyhow",
 "discreet-hash-contracts",
 "hex",
 "serde_json",
 "sha2",
]
`;
    writeFileSync(join(projDir, "Cargo.lock"), lockedLock, "utf8");

    writeFileSync(
      join(projDir, "src/main.rs"),
      `use anyhow::{Context, Result, bail, ensure};
use hdk::{
    bitcoin::{Amount, OutPoint, ScriptBuf, TxOut, Txid, WPubkeyHash, hashes::Hash},
    contract::{
        self, CreateOfferParams, PartyKeys, Reserve, Terms, Timeout,
        delivery::Role,
        funding::Funding,
    },
    exchange::{Exchange, Frame, Pins, Stage, Update},
    oracle,
    p2mr::Profile,
    signing::{ExitSigner, Mode, StatelessKey},
    wire,
};
use serde_json::{Value, json};
use std::{env, fs, path::Path};

fn payout(tag: u8, sats: u64) -> TxOut {
    TxOut {
        value: Amount::from_sat(sats),
        script_pubkey: ScriptBuf::new_p2wpkh(&WPubkeyHash::from_byte_array([tag; 20])),
    }
}

fn stage_json(stage: Stage) -> Value {
    match stage {
        Stage::Review => json!({ "kind": "review" }),
        Stage::AwaitingAccept => json!({ "kind": "awaiting-accept" }),
        Stage::AwaitingSign => json!({ "kind": "awaiting-sign" }),
        Stage::AwaitingBackups { borrower, lender } => json!({
            "kind": "awaiting-backups",
            "borrower": borrower,
            "lender": lender,
        }),
        Stage::BackedUp => json!({ "kind": "backed-up" }),
    }
}

fn slot_spec() -> [(&'static str, Frame); 6] {
    [
        ("offer", Frame::Offer),
        ("accept", Frame::Accept),
        ("sign", Frame::Sign),
        ("archive", Frame::Archive),
        ("borrower-ack", Frame::BackupAck(Role::Borrower)),
        ("lender-ack", Frame::BackupAck(Role::Lender)),
    ]
}

fn parse_slot(name: &str) -> Result<Frame> {
    for (label, frame) in slot_spec() {
        if label == name {
            return Ok(frame);
        }
    }
    bail!("unknown slot {name}");
}

fn record_phase(
    out_dir: &Path,
    records: &mut Vec<Value>,
    scenario: &str,
    phase: &str,
    peer: &Exchange,
    compact: bool,
) -> Result<()> {
    let key = format!("{scenario}_{phase}");
    let (transcript, pins) = peer.snapshot()?;
    let pins_json = serde_json::to_vec(&pins)?;
    fs::write(out_dir.join(format!("{key}.hdkx")), &transcript)?;
    fs::write(out_dir.join(format!("{key}.pins.json")), &pins_json)?;

    let frames_dir = out_dir.join(format!("{key}.frames"));
    fs::create_dir_all(&frames_dir)?;
    let mut available_slots = Vec::new();
    for (slot_name, frame_kind) in slot_spec() {
        if let Ok(bytes) = peer.frame(frame_kind) {
            fs::write(frames_dir.join(format!("{slot_name}.hdk")), &bytes)?;
            available_slots.push(slot_name);
        }
    }

    records.push(json!({
        "key": key,
        "scenario": scenario,
        "phase": phase,
        "compact": compact,
        "role": match peer.role() {
            Role::Borrower => "borrower",
            Role::Lender => "lender",
        },
        "offer_id": hex::encode(peer.offer().id()?),
        "stage": stage_json(peer.stage()),
        "funding_ok": peer.funding().is_ok(),
        "available_slots": available_slots,
    }));
    Ok(())
}

fn run_scenario(out_dir: &Path, records: &mut Vec<Value>, scenario: &str, compact: bool) -> Result<()> {
    let source_coin = Reserve {
        outpoint: OutPoint::new(Txid::from_byte_array([if compact { 0x31 } else { 0x21 }; 32]), 1),
        output: payout(9, 105_000),
    };
    let oracle_key = StatelessKey::fresh()?;
    let event_id = [if compact { 0x42 } else { 0x41 }; 32];
    let terms = Terms {
        profile: Profile::Typed,
        event_id,
        oracle: oracle_key.public_key(),
        source: source_coin.outpoint,
        reserve: None,
        locked_sats: 100_000,
        exit_fee_sats: 1_000,
        outcomes: [
            ("repay".into(), vec![payout(1, 99_000)]),
            ("default".into(), vec![payout(2, 99_000)]),
        ]
        .into(),
        timeout: Some(Timeout {
            height: 600,
            outputs: vec![payout(2, 99_000)],
        }),
    };
    let announcement = oracle::announce(&[0x55; 32], &oracle_key, &event_id, terms.outcomes.keys())?;

    let borrower_exits = ExitSigner::fresh(Mode::Stateful, terms.exit_count())?;
    let lender_exits = ExitSigner::fresh(Mode::Stateful, terms.exit_count())?;
    let borrower_joint = StatelessKey::fresh()?;
    let lender_joint = StatelessKey::fresh()?;
    let borrower_party = PartyKeys::new(&borrower_exits, &borrower_joint);
    let lender_party = PartyKeys::new(&lender_exits, &lender_joint);

    let mut offer = contract::create_offer(CreateOfferParams {
        terms,
        borrower: borrower_party,
        lender: lender_party,
        announcement,
        policy: None,
    })?;
    if !compact {
        offer = offer.with_funding(Funding {
            inputs: vec![source_coin.clone()],
            change: vec![payout(3, 4_000)],
            fee_sats: 1_000,
        })?;
    }
    let id = offer.id()?;
    let offer_frame = wire::encode(&offer)?;

    // 1. Review (borrower & lender)
    let mut borrower = Exchange::observe(Role::Borrower, borrower_party, &offer_frame)?;
    let mut lender = Exchange::observe(Role::Lender, lender_party, &offer_frame)?;
    record_phase(out_dir, records, scenario, "borrower_review", &borrower, compact)?;
    record_phase(out_dir, records, scenario, "lender_review", &lender, compact)?;

    // 2. AwaitingAccept (borrower & lender)
    borrower.approve(id)?;
    lender.approve(id)?;
    record_phase(out_dir, records, scenario, "borrower_awaiting_accept", &borrower, compact)?;
    record_phase(out_dir, records, scenario, "lender_awaiting_accept", &lender, compact)?;

    // 3. AwaitingSign (lender signed accept; borrower receives accept)
    ensure!(lender.accept(|req| Ok(req.sign(lender_exits)?))? == Update::Recorded);
    let accept_frame = lender.frame(Frame::Accept)?;
    ensure!(borrower.post(Frame::Accept, &accept_frame)? == Update::Recorded);
    record_phase(out_dir, records, scenario, "lender_awaiting_sign", &lender, compact)?;
    record_phase(out_dir, records, scenario, "borrower_awaiting_sign", &borrower, compact)?;

    // 4. AwaitingBackups { borrower: false, lender: false }
    ensure!(borrower.sign(|req| Ok(req.sign(borrower_exits)?))? == Update::Recorded);
    let sign_frame = borrower.frame(Frame::Sign)?;
    ensure!(lender.post(Frame::Sign, &sign_frame)? == Update::Recorded);
    record_phase(out_dir, records, scenario, "borrower_awaiting_backups_none", &borrower, compact)?;
    record_phase(out_dir, records, scenario, "lender_awaiting_backups_none", &lender, compact)?;

    // 5 & 6. Single-sided backups: borrower-only and lender-only
    let archive_bytes = borrower.frame(Frame::Archive)?;
    ensure!(archive_bytes == lender.frame(Frame::Archive)?);
    ensure!(borrower.acknowledge(&archive_bytes, |req| req.sign(&borrower_joint))? == Update::Recorded);
    ensure!(lender.acknowledge(&archive_bytes, |req| req.sign(&lender_joint))? == Update::Recorded);
    record_phase(out_dir, records, scenario, "borrower_awaiting_backups_borrower", &borrower, compact)?;
    record_phase(out_dir, records, scenario, "lender_awaiting_backups_lender", &lender, compact)?;

    // 7. BackedUp (both peers exchange BackupAcks)
    let borrower_ack = borrower.frame(Frame::BackupAck(Role::Borrower))?;
    let lender_ack = lender.frame(Frame::BackupAck(Role::Lender))?;
    ensure!(lender.post(Frame::BackupAck(Role::Borrower), &borrower_ack)? == Update::Recorded);
    ensure!(borrower.post(Frame::BackupAck(Role::Lender), &lender_ack)? == Update::Recorded);
    record_phase(out_dir, records, scenario, "borrower_backed_up", &borrower, compact)?;
    record_phase(out_dir, records, scenario, "lender_backed_up", &lender, compact)?;

    if compact {
        // Save compact funding resolution parameters so verify() confirms resolve_funding works after TS round-trip
        fs::write(
            out_dir.join(format!("{scenario}_resolve.json")),
            serde_json::to_vec_pretty(&json!({
                "source": source_coin,
                "fee_sats": 5000u64,
            }))?,
        )?;
    }

    Ok(())
}

fn produce(out_dir: &Path) -> Result<()> {
    let mut records = Vec::new();
    run_scenario(out_dir, &mut records, "full", false)?;
    run_scenario(out_dir, &mut records, "compact", true)?;
    fs::write(
        out_dir.join("manifest.json"),
        serde_json::to_vec_pretty(&records)?,
    )?;
    Ok(())
}

fn verify(out_dir: &Path) -> Result<()> {
    let manifest: Vec<Value> = serde_json::from_slice(&fs::read(out_dir.join("manifest.json"))?)?;
    for entry in manifest {
        let key = entry["key"].as_str().context("key")?;
        let scenario = entry["scenario"].as_str().context("scenario")?;
        let compact = entry["compact"].as_bool().context("compact")?;
        let expected_stage = &entry["stage"];
        let expected_funding_ok = entry["funding_ok"].as_bool().context("funding_ok")?;
        let available_slots = entry["available_slots"].as_array().context("available_slots")?;

        let ts_bytes = fs::read(out_dir.join(format!("{key}.ts.hdkx")))?;
        let ts_pins: Pins = serde_json::from_slice(&fs::read(out_dir.join(format!("{key}.ts.pins.json")))?)?;

        let mut restored = Exchange::restore(&ts_bytes, ts_pins)
            .with_context(|| format!("Rust Exchange::restore failed for TS snapshot {key}"))?;
        ensure!(
            &stage_json(restored.stage()) == expected_stage,
            "stage mismatch after TS->Rust restore for {key}"
        );
        ensure!(
            restored.snapshot()? == (ts_bytes, ts_pins),
            "snapshot mismatch after TS->Rust restore for {key}"
        );
        ensure!(
            restored.funding().is_ok() == expected_funding_ok,
            "funding eligibility mismatch for {key}"
        );

        // Retry every completed exact frame -> Update::Duplicate, and confirm tampered frame is refused
        for slot_val in available_slots {
            let slot_name = slot_val.as_str().context("slot_name")?;
            let frame_kind = parse_slot(slot_name)?;
            let ts_frame = fs::read(out_dir.join(format!("{key}.ts.frames/{slot_name}.hdk")))?;
            ensure!(restored.frame(frame_kind)? == ts_frame, "frame mismatch {key}/{slot_name}");
            ensure!(
                restored.post(frame_kind, &ts_frame)? == Update::Duplicate,
                "expected Update::Duplicate on retry of {key}/{slot_name}"
            );
            let mut mutated = ts_frame.clone();
            if let Some(last) = mutated.last_mut() {
                *last ^= 0x01;
            }
            ensure!(
                restored.post(frame_kind, &mutated).is_err(),
                "expected conflicting frame rejection for {key}/{slot_name}"
            );
        }

        // For compact BackedUp phase, confirm funding() fails before resolve_funding and succeeds after!
        if compact && expected_stage["kind"].as_str() == Some("backed-up") {
            ensure!(restored.funding().is_err(), "compact backed-up must fail funding() before resolve_funding");
            let resolve_meta: Value = serde_json::from_slice(&fs::read(out_dir.join(format!("{scenario}_resolve.json")))?)?;
            let source: Reserve = serde_json::from_value(resolve_meta["source"].clone())?;
            let fee_sats = resolve_meta["fee_sats"].as_u64().context("fee_sats")?;
            restored.resolve_funding(source, fee_sats)?;
            ensure!(restored.funding().is_ok(), "compact backed-up should allow funding() after resolve_funding");
        }
    }

    // Also verify negative parity: tampered-signature transcripts written by TS are rejected by Rust
    for bad_name in ["tampered_accept", "tampered_sign", "tampered_ack"] {
        let bad_bytes = fs::read(out_dir.join(format!("{bad_name}.hdkx")))?;
        let bad_pins: Pins = serde_json::from_slice(&fs::read(out_dir.join(format!("{bad_name}.pins.json")))?)?;
        ensure!(
            Exchange::restore(&bad_bytes, bad_pins).is_err(),
            "Rust should reject {bad_name}"
        );
    }

    Ok(())
}

fn main() -> Result<()> {
    let args: Vec<String> = env::args().collect();
    match args.get(1).map(String::as_str) {
        Some("produce") => produce(Path::new(&args[2])),
        Some("verify") => verify(Path::new(&args[2])),
        _ => bail!("usage: produce|verify <out_dir>"),
    }
}
`,
      "utf8",
    );

    const buildProc = spawnSync(
      "cargo",
      ["build", "--offline", "--locked"],
      {
        cwd: projDir,
        env: {
          ...process.env,
          CARGO_TARGET_DIR: targetDir,
          CARGO_BUILD_JOBS: process.env["CARGO_BUILD_JOBS"] ?? "3",
        },
        encoding: "utf8",
      },
    );
    assert.equal(
      buildProc.status,
      0,
      `Ephemeral Rust exchange consumer failed to build offline:\n${buildProc.stderr}`,
    );

    const helperBin = join(targetDir, "debug", "zz-hdk-exchange-interop");
    const produceProc = spawnSync(helperBin, ["produce", outDir], { encoding: "utf8" });
    assert.equal(produceProc.status, 0, produceProc.stderr);

    const wasmVerifiers = await tryLoadSiblingHdkWasm();
    if (wasmVerifiers === null && requireInterop) {
      assert.fail(`HDK_REQUIRE_INTEROP=1 but sibling hdk-wasm dist/node.js was not found in ${hdkWasmDir}`);
    }

    interface ManifestEntry {
      key: string;
      scenario: "full" | "compact";
      phase: string;
      compact: boolean;
      role: "borrower" | "lender";
      offer_id: string;
      stage: ExchangeStage;
      funding_ok: boolean;
      available_slots: ExchangeFrameSlot[];
    }

    const manifest = JSON.parse(
      readFileSync(join(outDir, "manifest.json"), "utf8"),
    ) as ManifestEntry[];
    assert.equal(manifest.length, 24); // 2 scenarios * 12 peer phase snapshots covering all 7 public stages

    let fullBackedUpEntry: ManifestEntry | undefined;

    for (let idx = 0; idx < manifest.length; idx++) {
      const entry = manifest[idx]!;
      const rustBytes = new Uint8Array(readFileSync(join(outDir, `${entry.key}.hdkx`)));
      const rustPinsBytes = new Uint8Array(readFileSync(join(outDir, `${entry.key}.pins.json`)));
      const parsedPins = parseExchangePinsJson(rustPinsBytes);

      // 1. Structural-only restore: stage parity, NEVER verified or funding-eligible
      const structural = await restoreExchangeTranscript(rustBytes, parsedPins);
      assert.deepEqual(structural.stage, entry.stage, `structural stage parity for ${entry.key}`);
      assert.equal(structural.role, entry.role);
      assert.equal(structural.offerIdHex, entry.offer_id);
      assert.equal(structural.signaturesVerified, false);
      assert.equal(structural.status.fundingEligibility, "not-verified");
      assert.equal(structural.status.verifiedArchive, false);
      assert.equal(structural.status.verifiedFullyAcknowledgedArchive, false);
      assert.equal(structural.verificationBoundary.mode, "structural-only");
      assert.equal(structural.verificationBoundary.notVerified.shrincsSignatures, false);
      assert.equal(structural.verificationBoundary.notVerified.rollbackProtection, false);

      // 2. Cryptographic restore via live sibling hdk-wasm (alternate sync HdkWasmVerifier and async module namespace)
      let active: ExchangeTranscript = structural;
      if (wasmVerifiers !== null) {
        const verifier =
          idx % 2 === 0 ? wasmVerifiers.syncVerifier : wasmVerifiers.asyncModule;
        const verified = await ExchangeTranscript.restore(rustBytes, parsedPins, { verifier });
        assert.deepEqual(verified.stage, entry.stage, `verified stage parity for ${entry.key}`);
        assert.equal(verified.signaturesVerified, true);
        assert.equal(verified.verificationBoundary.mode, "cryptographic-verifier");
        assert.equal(verified.verificationBoundary.notVerified.rollbackProtection, false);

        // Distinguish signed reply, fully acknowledged archive, and funding eligibility
        if (entry.stage.kind === "review") {
          assert.equal(verified.status.fundingEligibility, "not-approved");
          assert.equal(verified.status.verifiedLocalExitReply, false);
          assert.equal(verified.status.verifiedFullyAcknowledgedArchive, false);
        } else if (entry.stage.kind === "awaiting-accept") {
          assert.equal(verified.status.fundingEligibility, "awaiting-signatures");
          assert.equal(verified.status.verifiedLocalExitReply, false);
        } else if (entry.stage.kind === "awaiting-sign") {
          assert.equal(verified.status.fundingEligibility, "awaiting-signatures");
          assert.equal(verified.status.verifiedAccept, true);
          assert.equal(verified.status.verifiedSign, false);
          assert.equal(verified.status.verifiedLocalExitReply, entry.role === "lender");
          assert.equal(verified.status.verifiedArchive, false);
        } else if (entry.stage.kind === "awaiting-backups") {
          assert.equal(verified.status.fundingEligibility, "awaiting-backups");
          assert.equal(verified.status.verifiedArchive, true);
          assert.equal(verified.status.verifiedFullyAcknowledgedArchive, false);
          assert.equal(verified.status.verifiedBorrowerAck, entry.stage.borrower);
          assert.equal(verified.status.verifiedLenderAck, entry.stage.lender);
        } else {
          assert.equal(verified.status.verifiedArchive, true);
          assert.equal(verified.status.verifiedFullyAcknowledgedArchive, true);
          assert.equal(
            verified.status.fundingEligibility,
            entry.compact ? "requires-funding-resolution" : "ready-for-wallet-handoff",
          );
          assert.equal(
            verified.status.fundingEligibility === "ready-for-wallet-handoff",
            entry.funding_ok,
          );
        }
        active = verified;
      }

      // 3. Exact frame parity and retry matching for all completed slots
      const tsFramesDir = join(outDir, `${entry.key}.ts.frames`);
      mkdirSync(tsFramesDir, { recursive: true });
      for (const slot of entry.available_slots) {
        const rustFrame = new Uint8Array(
          readFileSync(join(outDir, `${entry.key}.frames/${slot}.hdk`)),
        );
        const tsFrame = active.frame(slot);
        assert.deepEqual(tsFrame, rustFrame, `frame byte parity for ${entry.key}/${slot}`);
        const retry = active.checkRetryFrame(slot, rustFrame);
        assert.equal(retry.status, "duplicate");
        assert.equal(retry.slot, slot);
        assert.equal(retry.byteLength, rustFrame.byteLength);
        writeFileSync(join(tsFramesDir, `${slot}.hdk`), tsFrame);
      }

      // 4. Canonical re-encoding parity: TS snapshot matches Rust bytes and Rust serde_json pins byte-for-byte
      const snap = await active.snapshot();
      assert.deepEqual(snap.transcript, rustBytes, `transcript round-trip parity for ${entry.key}`);
      assert.deepEqual(snap.pinsJsonBytes, rustPinsBytes, `pins JSON parity for ${entry.key}`);

      writeFileSync(join(outDir, `${entry.key}.ts.hdkx`), snap.transcript);
      writeFileSync(join(outDir, `${entry.key}.ts.pins.json`), snap.pinsJsonBytes);

      if (entry.key === "full_borrower_backed_up") {
        fullBackedUpEntry = entry;
      }
    }

    // 5. Negative cryptographic parity: tamper 1 byte inside real SHRINCS signatures (preserving valid framing + fresh transcript_sha256)
    assert.ok(fullBackedUpEntry);
    const fullBackedUp = await restoreExchangeTranscript(
      new Uint8Array(readFileSync(join(outDir, `${fullBackedUpEntry.key}.hdkx`))),
      parseExchangePinsJson(new Uint8Array(readFileSync(join(outDir, `${fullBackedUpEntry.key}.pins.json`)))),
    );
    const offerFrame = fullBackedUp.frame("offer");
    const acceptFrame = fullBackedUp.frame("accept");
    const signFrame = fullBackedUp.frame("sign");
    const bAckFrame = fullBackedUp.frame("borrower-ack");
    const lAckFrame = fullBackedUp.frame("lender-ack");

    function flipLastSignatureHexChar(hex: string): string {
      const last = hex[hex.length - 1]!;
      const flipped = last === "0" ? "1" : "0";
      return hex.slice(0, -1) + flipped;
    }

    const badAcceptFrame = await encodeFrame("accept", {
      offer_id: fullBackedUp.accept!.offer_id,
      lender: fullBackedUp.accept!.lender.map((s, i) =>
        i === 0 ? flipLastSignatureHexChar(s) : s,
      ),
    });
    const badSignFrame = await encodeFrame("sign", {
      offer_id: fullBackedUp.sign!.offer_id,
      borrower: fullBackedUp.sign!.borrower.map((s, i) =>
        i === 0 ? flipLastSignatureHexChar(s) : s,
      ),
    });
    const badAckFrame = await encodeFrame("ack", {
      ...fullBackedUp.borrowerAck!,
      signature: flipLastSignatureHexChar(fullBackedUp.borrowerAck!.signature),
    });

    const empty = new Uint8Array(0);
    const tamperedCases: readonly [string, Uint8Array][] = [
      ["tampered_accept", buildRawExchangeTranscript([offerFrame, badAcceptFrame, empty, empty, empty])],
      ["tampered_sign", buildRawExchangeTranscript([offerFrame, acceptFrame, badSignFrame, empty, empty])],
      ["tampered_ack", buildRawExchangeTranscript([offerFrame, acceptFrame, signFrame, badAckFrame, lAckFrame])],
    ];

    for (const [name, badBytes] of tamperedCases) {
      const badPins: ExchangePins = {
        role: "borrower",
        party: fullBackedUp.offer.borrower,
        approved: fullBackedUp.offerId,
        transcript_sha256: await sha256(badBytes),
      };
      // Structural-only inspection succeeds structurally but NEVER claims verified signatures or funding eligibility
      const structOnly = await restoreExchangeTranscript(badBytes, badPins);
      assert.equal(structOnly.signaturesVerified, false);
      assert.equal(structOnly.status.fundingEligibility, "not-verified");
      assert.equal(structOnly.status.verifiedFullyAcknowledgedArchive, false);

      // With live hdk-wasm cryptographic verifier, every tampered SHRINCS signature FAILS CLOSED!
      if (wasmVerifiers !== null) {
        await assert.rejects(
          restoreExchangeTranscript(badBytes, badPins, {
            verifier: wasmVerifiers.syncVerifier,
          }),
          (err: unknown) =>
            err instanceof HdkExchangeError && err.code === "EXCHANGE_VERIFICATION_FAILED",
          `hdk-wasm verifier must reject ${name}`,
        );
      }

      writeFileSync(join(outDir, `${name}.hdkx`), badBytes);
      writeFileSync(
        join(outDir, `${name}.pins.json`),
        new TextEncoder().encode(
          JSON.stringify({
            role: badPins.role,
            party: badPins.party,
            approved: Array.from(badPins.approved!),
            transcript_sha256: Array.from(badPins.transcript_sha256),
          }),
        ),
      );
    }

    // 6. Hand ALL 28 TS-re-encoded snapshots + pins + frames (plus tampered cases) back to Rust Exchange::restore!
    const verifyProc = spawnSync(helperBin, ["verify", outDir], { encoding: "utf8" });
    assert.equal(
      verifyProc.status,
      0,
      `Rust failed to restore/verify TS exchange snapshots:\n${verifyProc.stderr}`,
    );
  } finally {
    rmSync(workDir, { recursive: true, force: true });
  }
});
