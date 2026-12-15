import { rustBinDir } from "./binaries.mjs";
import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import {
  HdkWasmError,
  identifySpend,
  inspectFundingTx,
  restoreContract,
  settleContract,
  verifyAccept,
  verifyArchive,
  verifyBackupAck,
  verifyBackupAcks,
  verifyOffer,
  verifySign,
} from "../dist/node.js";

const here = dirname(fileURLToPath(import.meta.url));
const pkgRoot = resolve(here, "..");
const hdkRoot = resolve(pkgRoot, "../hdk");
const hdkJsDist = resolve(pkgRoot, "../hdk-js/dist/index.js");

const hdkBin = resolve(rustBinDir, "hdk");
const oracleBin = resolve(rustBinDir, "hdk-oracle");
const peerBin = resolve(rustBinDir, "hdk-peer");
const pythonWirePath = resolve(hdkRoot, "tools/wire.py");

function bytesToHex(bytes) {
  return Buffer.from(bytes).toString("hex");
}

function hexToBytes(hex) {
  return new Uint8Array(Buffer.from(hex, "hex"));
}

function flipFirstByteHex(hexStr) {
  const firstByte = parseInt(hexStr.slice(0, 2), 16) ^ 0x01;
  return firstByte.toString(16).padStart(2, "0") + hexStr.slice(2);
}

function flipMiddleByteHex(hexStr) {
  const mid = Math.floor(hexStr.length / 4) * 2;
  const byteVal = parseInt(hexStr.slice(mid, mid + 2), 16) ^ 0x01;
  return hexStr.slice(0, mid) + byteVal.toString(16).padStart(2, "0") + hexStr.slice(mid + 2);
}

function runPythonWire(args, inputBytes) {
  const proc = spawnSync("python3", ["-B", pythonWirePath, ...args], {
    input: Buffer.from(inputBytes),
    env: { ...process.env, PYTHONDONTWRITEBYTECODE: "1" },
    maxBuffer: 8 * 1024 * 1024,
  });
  assert.equal(
    proc.status,
    0,
    `tools/wire.py ${args.join(" ")} failed: ${proc.stderr.toString("utf8")}`,
  );
  return new Uint8Array(proc.stdout);
}

/**
 * Re-encode a mutated HDK message payload into a canonically framed HDK v1 frame
 * using the sibling Python reference codec (read-only), so tests verify cryptographic
 * rejection rather than accidental JSON or frame-header syntax errors.
 */
function reframeCanonicalJson(kind, jsonObj) {
  return runPythonWire(["encode", kind], Buffer.from(JSON.stringify(jsonObj), "utf8"));
}

function extractFrameOfferIdHex(frame) {
  return bytesToHex(frame.subarray(10, 42));
}

function assertHonestBoundary(boundary, expected) {
  assert.equal(boundary.verified.canonicalWireFrame, true);
  assert.equal(boundary.verified.oracleAnnouncementSignatures, true);
  assert.equal(boundary.verified.p2mrTreeAndSighashes, true);
  for (const [key, val] of Object.entries(expected)) {
    assert.equal(boundary.verified[key], val, `boundary.verified.${key}`);
  }
  assert.equal(boundary.notVerified.bitcoinChainInclusion, false);
  assert.equal(boundary.notVerified.utxoUnspentStatus, false);
  assert.equal(boundary.notVerified.fundingTxSignatures, false);
  assert.equal(boundary.notVerified.timelockMaturity, false);
  assert.equal(boundary.notVerified.relayAndFeePolicy, false);
  assert.equal(boundary.notVerified.keyAuthentication, false);
  assert.equal(boundary.notVerified.backupDurability, false);
  assert.ok(Array.isArray(boundary.notes) && boundary.notes.length >= 3);
}

test("WIRE.md synthetic fixture: full verification, recovery, and exact byte parity with native Rust settle", async () => {
  assert.ok(existsSync(hdkBin), `Sibling hdk binary required at ${hdkBin}`);
  assert.ok(existsSync(hdkJsDist), `Sibling hdk-js dist required at ${hdkJsDist}`);

  const hdkJs = await import(hdkJsDist);
  const archiveJsonBytes = new Uint8Array(
    readFileSync(resolve(hdkRoot, "fixtures/wire-archive.json")),
  );
  const receiptJsonBytes = new Uint8Array(
    readFileSync(resolve(hdkRoot, "fixtures/wire-receipt.json")),
  );

  const parsedArchive = hdkJs.parseMessageJson("archive", archiveJsonBytes);
  const offerFrame = await hdkJs.encodeFrame("offer", parsedArchive.offer);
  const acceptFrame = await hdkJs.encodeFrame("accept", parsedArchive.accept);
  const signFrame = await hdkJs.encodeFrame("sign", parsedArchive.sign);
  const archiveFrame = await hdkJs.encodeFrame("archive", parsedArchive);

  const expectedOfferId = "e8be5e03ca17f4556aaa8c7b5ac00405c27aea013c62e4823be5fc6a79184697";
  const expectedArchiveSha = "762fdc80aa1744cb81a52858a1b6870ee98657e9ae328a3531b4f6eed73aecbe";

  // 1. Unsolicited Offer & Pinned Offer
  const unsolicitedOffer = await verifyOffer(offerFrame);
  assert.equal(unsolicitedOffer.offerId, expectedOfferId);
  assert.equal(unsolicitedOffer.pinnedOfferIdChecked, false);
  assert.equal(unsolicitedOffer.profile, "typed");
  assert.equal(unsolicitedOffer.signingContext, "");
  assert.equal(unsolicitedOffer.lockedSats, 10_000_000n);
  assert.equal(unsolicitedOffer.exitFeeSats, 10_000n);
  assert.equal(unsolicitedOffer.exitCount, 13);
  assert.equal(unsolicitedOffer.timeoutHeight, 120);
  assert.equal(unsolicitedOffer.exits.length, 13);
  assertHonestBoundary(unsolicitedOffer.verificationBoundary, {
    pinnedOfferId: false,
    lenderExitSignatures: false,
    borrowerExitSignatures: false,
    backupAckSignatures: false,
    externalCoinAnchor: false,
    receiptOpenings: false,
  });

  const pinnedOffer = await verifyOffer(offerFrame, expectedOfferId);
  assert.equal(pinnedOffer.pinnedOfferIdChecked, true);
  assert.equal(pinnedOffer.fundingTxHex, unsolicitedOffer.fundingTxHex);
  assertHonestBoundary(pinnedOffer.verificationBoundary, { pinnedOfferId: true });

  // 2. Accept (verifies all 13 lender stateful SHRINCS signatures)
  const verifiedAccept = await verifyAccept(offerFrame, acceptFrame, expectedOfferId);
  assert.equal(verifiedAccept.offerId, expectedOfferId);
  assert.equal(verifiedAccept.lenderSignatureCount, 13);
  assert.equal(verifiedAccept.fundingTxid, pinnedOffer.fundingTxid);
  assertHonestBoundary(verifiedAccept.verificationBoundary, {
    pinnedOfferId: true,
    lenderExitSignatures: true,
    borrowerExitSignatures: false,
  });

  // 3. Sign (separate Offer + Accept + Sign frames -> verify_signed_contract)
  const verifiedFromTriplet = await verifySign(
    offerFrame,
    acceptFrame,
    signFrame,
    hexToBytes(expectedOfferId),
  );
  assert.equal(verifiedFromTriplet.offerId, expectedOfferId);
  assert.equal(verifiedFromTriplet.archiveSha256, expectedArchiveSha);
  assert.equal(verifiedFromTriplet.lenderSignatureCount, 13);
  assert.equal(verifiedFromTriplet.borrowerSignatureCount, 13);

  // 4. Archive (Kind 4 frame -> wire::decode + verify_signed_contract)
  const verifiedArchive = await verifyArchive(archiveFrame, expectedOfferId);
  assert.equal(verifiedArchive.offerId, expectedOfferId);
  assert.equal(verifiedArchive.archiveSha256, expectedArchiveSha);
  assert.equal(verifiedArchive.archiveByteLength, 48_083);
  assert.deepEqual(verifiedArchive.fundingTxBytes, verifiedFromTriplet.fundingTxBytes);
  assertHonestBoundary(verifiedArchive.verificationBoundary, {
    pinnedOfferId: true,
    lenderExitSignatures: true,
    borrowerExitSignatures: true,
    externalCoinAnchor: false,
    receiptOpenings: false,
  });

  // 5. Restore & settle against independently pinned coin AND compare byte-for-byte with native Rust CLI
  const workDir = mkdtempSync(join(tmpdir(), "hdk-wasm-fixture-"));
  try {
    const archivePath = join(workDir, "archive.hdk");
    const fundingPath = join(workDir, "funding.hex");
    const receiptPath = join(workDir, "receipt.json");
    writeFileSync(archivePath, archiveFrame);
    writeFileSync(fundingPath, verifiedArchive.fundingTxHex, "utf8");
    writeFileSync(receiptPath, receiptJsonBytes);

    const rustSettle = spawnSync(hdkBin, ["settle", archivePath, fundingPath, receiptPath], {
      encoding: "utf8",
    });
    assert.equal(rustSettle.status, 0, rustSettle.stderr);
    const nativeExitHex = rustSettle.stdout.trim();

    const restoredByCoin = await restoreContract(archiveFrame, expectedOfferId, {
      outpoint: verifiedArchive.collateralOutpoint.outpoint,
      valueSats: verifiedArchive.collateralOutput.valueSats,
      scriptPubkeyHex: verifiedArchive.collateralOutput.scriptPubkeyHex,
    });
    assert.equal(restoredByCoin.anchorMode, "explicit-coin");
    assert.equal(restoredByCoin.matchedOutpoint.outpoint, verifiedArchive.collateralOutpoint.outpoint);
    assertHonestBoundary(restoredByCoin.verificationBoundary, {
      pinnedOfferId: true,
      lenderExitSignatures: true,
      borrowerExitSignatures: true,
      externalCoinAnchor: true,
      receiptOpenings: false,
    });

    const settledByCoin = await settleContract(
      archiveFrame,
      expectedOfferId,
      {
        outpoint: verifiedArchive.collateralOutpoint.outpoint,
        valueSats: verifiedArchive.collateralOutput.valueSats,
        scriptPubkeyHex: verifiedArchive.collateralOutput.scriptPubkeyHex,
      },
      receiptJsonBytes,
    );
    assert.equal(settledByCoin.txHex, nativeExitHex);
    assert.equal(bytesToHex(settledByCoin.txBytes), nativeExitHex);
    // Pin the original v1 spend as well as comparing the two current engines.
    // The txid alone would miss changes to the Merkle proof or signatures.
    assert.equal(settledByCoin.txid, "b62bd386e1bbecb06e72a10617625a16ad3c8270bf26951f2f1f229838a8c0a9");
    assert.equal(settledByCoin.wtxid, "149350feb42693ba6b6ceb3e8a5020ba9938ff25186df660e3ad7aa00fdd2138");
    assert.equal(settledByCoin.receiptKind, "event");
    assert.equal(settledByCoin.outcomeLabel, "repay");
    assert.deepEqual(settledByCoin.matchedOracles, [0]);
    assert.equal(settledByCoin.feeSats, 10_000n);
    assert.equal(settledByCoin.outputs.length, 1);
    assert.equal(settledByCoin.outputs[0].valueSats, 9_990_000n);
    assertHonestBoundary(settledByCoin.verificationBoundary, {
      pinnedOfferId: true,
      lenderExitSignatures: true,
      borrowerExitSignatures: true,
      externalCoinAnchor: true,
      receiptOpenings: true,
      consensusTxSerialization: true,
    });

    const settledByFundingTx = await settleContract(
      archiveFrame,
      expectedOfferId,
      { fundingTx: verifiedArchive.fundingTxHex },
      new TextDecoder().decode(receiptJsonBytes),
    );
    assert.equal(settledByFundingTx.txHex, nativeExitHex);
    assert.equal(settledByFundingTx.anchorMode, "funding-tx");
  } finally {
    rmSync(workDir, { recursive: true, force: true });
  }
});

test("fresh mixed-mode contract (stateless borrower + stateful lender): exact byte parity and comprehensive tamper detection", async () => {
  assert.ok(existsSync(hdkBin), `Sibling hdk binary required at ${hdkBin}`);

  const workDir = mkdtempSync(join(tmpdir(), "hdk-wasm-mixed-"));
  try {
    const demoDir = join(workDir, "mixed");
    const demo = spawnSync(
      hdkBin,
      ["demo", demoDir, "--profile", "typed", "--mode", "mixed", "--outcome", "liquidate-02"],
      { encoding: "utf8" },
    );
    assert.equal(demo.status, 0, demo.stderr);

    const offerFrame = new Uint8Array(readFileSync(join(demoDir, "offer.hdk")));
    const archiveFrame = new Uint8Array(readFileSync(join(demoDir, "archive.hdk")));
    const rawArchiveJson = new Uint8Array(readFileSync(join(demoDir, "archive.json")));
    const fundingHex = readFileSync(join(demoDir, "funding.hex"), "utf8").trim();
    const receiptBytes = new Uint8Array(readFileSync(join(demoDir, "receipt.json")));
    const expectedExitHex = readFileSync(join(demoDir, "exit.hex"), "utf8").trim();

    const archiveObj = JSON.parse(new TextDecoder().decode(rawArchiveJson));
    // Sanity-check that Rust really generated a mixed contract:
    // borrower signatures are 5777 bytes (stateless = 11554 hex chars)
    // lender signatures are depth-4 stateful (596 bytes = 1192 hex chars)
    assert.equal(archiveObj.sign.borrower[0].length, 5777 * 2);
    assert.equal(archiveObj.accept.lender[0].length, 596 * 2);

    const offerId = extractFrameOfferIdHex(offerFrame);
    assert.equal(extractFrameOfferIdHex(archiveFrame), offerId);

    const verifiedOffer = await verifyOffer(offerFrame, offerId);
    assert.equal(verifiedOffer.offerId, offerId);
    assert.equal(verifiedOffer.exitCount, 13);

    const inspectedFunding = await inspectFundingTx(fundingHex);
    assert.equal(inspectedFunding.collateralOutpoint.outpoint, verifiedOffer.collateralOutpoint.outpoint);
    assert.equal(inspectedFunding.collateralOutput.valueSats, 10_000_000n);

    const verifiedArchive = await verifyArchive(archiveFrame, offerId);
    assert.equal(verifiedArchive.lenderSignatureCount, 13);
    assert.equal(verifiedArchive.borrowerSignatureCount, 13);

    // Exact byte parity via both explicit coin anchor and fundingTx anchor
    const explicitAnchor = {
      outpoint: inspectedFunding.collateralOutpoint.outpoint,
      valueSats: inspectedFunding.collateralOutput.valueSats,
      scriptPubkeyHex: inspectedFunding.collateralOutput.scriptPubkeyHex,
    };

    const restored = await restoreContract(archiveFrame, offerId, explicitAnchor);
    assert.equal(restored.matchedOutpoint.outpoint, explicitAnchor.outpoint);
    assert.equal(restored.matchedCoin.valueSats, explicitAnchor.valueSats);

    const settledCoin = await settleContract(archiveFrame, offerId, explicitAnchor, receiptBytes);
    assert.equal(settledCoin.txHex, expectedExitHex);
    assert.equal(bytesToHex(settledCoin.txBytes), expectedExitHex);
    assert.equal(settledCoin.receiptKind, "event");
    assert.equal(settledCoin.outcomeLabel, "liquidate-02");
    assert.deepEqual(settledCoin.matchedOracles, [0]);

    const settledTx = await settleContract(
      archiveFrame,
      offerId,
      { fundingTx: hexToBytes(fundingHex) },
      receiptBytes,
    );
    assert.equal(settledTx.txHex, expectedExitHex);

    // Spend identification on the settled transaction
    const identified = await identifySpend(archiveFrame, offerId, explicitAnchor, expectedExitHex);
    assert.deepEqual(identified.spend, {
      kind: "outcome",
      label: "liquidate-02",
      oracles: [0],
    });
    assert.equal(identified.spendTxid, settledCoin.txid);

    // --- TAMPER MATRIX ---

    // 1. Tampered borrower stateless exit signature (exit 0) -> VERIFICATION_FAILED
    const badBorrowerObj = structuredClone(archiveObj);
    badBorrowerObj.sign.borrower[0] = flipMiddleByteHex(badBorrowerObj.sign.borrower[0]);
    const badBorrowerFrame = reframeCanonicalJson("archive", badBorrowerObj);
    await assert.rejects(
      verifyArchive(badBorrowerFrame, offerId),
      (err) =>
        err instanceof HdkWasmError &&
        err.code === "VERIFICATION_FAILED" &&
        /invalid SHRINCS signature/i.test(err.message),
    );
    await assert.rejects(
      settleContract(badBorrowerFrame, offerId, explicitAnchor, receiptBytes),
      (err) => err instanceof HdkWasmError && err.code === "VERIFICATION_FAILED",
    );

    // 2. Tampered lender stateful exit signature (last exit / timeout) -> VERIFICATION_FAILED
    const badLenderObj = structuredClone(archiveObj);
    const lastIdx = badLenderObj.accept.lender.length - 1;
    badLenderObj.accept.lender[lastIdx] = flipMiddleByteHex(badLenderObj.accept.lender[lastIdx]);
    const badLenderAcceptFrame = reframeCanonicalJson("accept", badLenderObj.accept);
    const badLenderArchiveFrame = reframeCanonicalJson("archive", badLenderObj);
    await assert.rejects(
      verifyAccept(offerFrame, badLenderAcceptFrame, offerId),
      (err) =>
        err instanceof HdkWasmError &&
        err.code === "VERIFICATION_FAILED" &&
        /invalid SHRINCS signature/i.test(err.message),
    );
    await assert.rejects(
      restoreContract(badLenderArchiveFrame, offerId, explicitAnchor),
      (err) => err instanceof HdkWasmError && err.code === "VERIFICATION_FAILED",
    );

    // 3. Tampered oracle announcement signature (even with newly computed offer ID!) -> VERIFICATION_FAILED
    const badOracleOfferObj = structuredClone(archiveObj.offer);
    badOracleOfferObj.announcement.signature = flipMiddleByteHex(
      badOracleOfferObj.announcement.signature,
    );
    const badOracleOfferFrame = reframeCanonicalJson("offer", badOracleOfferObj);
    const badOracleOfferId = extractFrameOfferIdHex(badOracleOfferFrame);
    await assert.rejects(
      verifyOffer(badOracleOfferFrame, badOracleOfferId),
      (err) =>
        err instanceof HdkWasmError &&
        err.code === "VERIFICATION_FAILED" &&
        /oracle announcement|invalid SHRINCS signature/i.test(err.message),
    );

    // 4. Changed pinned approved Offer ID -> WIRE_DECODE_FAILED
    const wrongOfferId = flipFirstByteHex(offerId);
    await assert.rejects(
      verifyOffer(offerFrame, wrongOfferId),
      (err) => err instanceof HdkWasmError && err.code === "WIRE_DECODE_FAILED",
    );
    await assert.rejects(
      verifyArchive(archiveFrame, wrongOfferId),
      (err) => err instanceof HdkWasmError && err.code === "WIRE_DECODE_FAILED",
    );
    await assert.rejects(
      restoreContract(archiveFrame, wrongOfferId, explicitAnchor),
      (err) => err instanceof HdkWasmError && err.code === "WIRE_DECODE_FAILED",
    );
    await assert.rejects(
      settleContract(archiveFrame, wrongOfferId, explicitAnchor, receiptBytes),
      (err) => err instanceof HdkWasmError && err.code === "WIRE_DECODE_FAILED",
    );

    // 5. Changed external outpoint (wrong txid and wrong vout) -> RECOVERY_MISMATCH
    const wrongTxidOutpoint = `${flipFirstByteHex(inspectedFunding.collateralOutpoint.txid)}:0`;
    await assert.rejects(
      restoreContract(archiveFrame, offerId, {
        ...explicitAnchor,
        outpoint: wrongTxidOutpoint,
      }),
      (err) => err instanceof HdkWasmError && err.code === "RECOVERY_MISMATCH",
    );
    await assert.rejects(
      settleContract(
        archiveFrame,
        offerId,
        {
          ...explicitAnchor,
          outpoint: `${inspectedFunding.collateralOutpoint.txid}:1`,
        },
        receiptBytes,
      ),
      (err) => err instanceof HdkWasmError && err.code === "RECOVERY_MISMATCH",
    );

    // 6. Changed external coin valueSats -> RECOVERY_MISMATCH
    await assert.rejects(
      restoreContract(archiveFrame, offerId, {
        ...explicitAnchor,
        valueSats: explicitAnchor.valueSats - 1n,
      }),
      (err) => err instanceof HdkWasmError && err.code === "RECOVERY_MISMATCH",
    );

    // 7. Changed external coin scriptPubkeyHex -> RECOVERY_MISMATCH
    await assert.rejects(
      restoreContract(archiveFrame, offerId, {
        ...explicitAnchor,
        scriptPubkeyHex: flipMiddleByteHex(explicitAnchor.scriptPubkeyHex),
      }),
      (err) => err instanceof HdkWasmError && err.code === "RECOVERY_MISMATCH",
    );

    // 8. Changed funding transaction (last locktime byte flipped -> different txid) -> RECOVERY_MISMATCH
    const badFundingBytes = hexToBytes(fundingHex);
    badFundingBytes[badFundingBytes.length - 1] ^= 0x01;
    await assert.rejects(
      settleContract(archiveFrame, offerId, { fundingTx: badFundingBytes }, receiptBytes),
      (err) => err instanceof HdkWasmError && err.code === "RECOVERY_MISMATCH",
    );

    // 9. Changed receipt opening / label / invalid schema -> SETTLEMENT_FAILED
    const receiptObj = JSON.parse(new TextDecoder().decode(receiptBytes));
    const badOpeningReceipt = JSON.stringify({
      ...receiptObj,
      opening: flipFirstByteHex(receiptObj.opening),
    });
    await assert.rejects(
      settleContract(archiveFrame, offerId, explicitAnchor, badOpeningReceipt),
      (err) => err instanceof HdkWasmError && err.code === "SETTLEMENT_FAILED",
    );

    const wrongLabelReceipt = JSON.stringify({
      ...receiptObj,
      label: "repay",
    });
    await assert.rejects(
      settleContract(archiveFrame, offerId, explicitAnchor, wrongLabelReceipt),
      (err) => err instanceof HdkWasmError && err.code === "SETTLEMENT_FAILED",
    );

    const extraFieldReceipt = JSON.stringify({
      ...receiptObj,
      unexpected: true,
    });
    await assert.rejects(
      settleContract(archiveFrame, offerId, explicitAnchor, extraFieldReceipt),
      (err) => err instanceof HdkWasmError && err.code === "SETTLEMENT_FAILED",
    );

    // 10. Raw unframed archive JSON rejected (must pass raw canonical HDK v1 frame!)
    await assert.rejects(
      restoreContract(rawArchiveJson, offerId, explicitAnchor),
      (err) => err instanceof HdkWasmError && err.code === "WIRE_DECODE_FAILED",
    );

    // 11. Trailing byte appended to valid canonical frame rejected
    const withTrailingByte = new Uint8Array(archiveFrame.byteLength + 1);
    withTrailingByte.set(archiveFrame, 0);
    withTrailingByte[archiveFrame.byteLength] = 0x0a;
    await assert.rejects(
      verifyArchive(withTrailingByte, offerId),
      (err) => err instanceof HdkWasmError && err.code === "WIRE_DECODE_FAILED",
    );
  } finally {
    rmSync(workDir, { recursive: true, force: true });
  }
});

test("fresh hash-cover 52-exit top-up & splice identification + timeout contract parity", async () => {
  assert.ok(existsSync(hdkBin), `Sibling hdk binary required at ${hdkBin}`);

  const workDir = mkdtempSync(join(tmpdir(), "hdk-wasm-variants-"));
  try {
    // A. HashCover 52-exit top-up contract (includes initial contract + cooperative splice funding tx)
    const topUpDir = join(workDir, "hashcover-topup");
    const topUpProc = spawnSync(
      hdkBin,
      [
        "demo",
        topUpDir,
        "--profile",
        "hashcover",
        "--lots",
        "--top-up",
        "--outcome",
        "liquidate-07-85",
      ],
      { encoding: "utf8" },
    );
    assert.equal(topUpProc.status, 0, topUpProc.stderr);

    const successorArchiveFrame = new Uint8Array(readFileSync(join(topUpDir, "archive.hdk")));
    const successorId = extractFrameOfferIdHex(successorArchiveFrame);
    const topUpFundingHex = readFileSync(join(topUpDir, "funding.hex"), "utf8").trim();
    const topUpReceipt = new Uint8Array(readFileSync(join(topUpDir, "receipt.json")));
    const topUpExpectedExitHex = readFileSync(join(topUpDir, "exit.hex"), "utf8").trim();

    const settledTopUp = await settleContract(
      successorArchiveFrame,
      successorId,
      { fundingTx: topUpFundingHex },
      topUpReceipt,
    );
    assert.equal(settledTopUp.profile, "hash-cover");
    assert.equal(settledTopUp.outcomeLabel, "liquidate-07-85");
    assert.equal(settledTopUp.txHex, topUpExpectedExitHex);
    assert.equal(bytesToHex(settledTopUp.txBytes), topUpExpectedExitHex);

    // Verify cooperative splice spend identification on initial.json -> topUpFundingHex
    const initialJson = JSON.parse(readFileSync(join(topUpDir, "initial.json"), "utf8"));
    const initialArchiveFrame = reframeCanonicalJson("archive", initialJson);
    const initialOfferId = extractFrameOfferIdHex(initialArchiveFrame);
    const initialFundingHex = readFileSync(join(topUpDir, "initial.hex"), "utf8").trim();

    const spliceSpend = await identifySpend(
      initialArchiveFrame,
      initialOfferId,
      { fundingTx: initialFundingHex },
      topUpFundingHex,
      { archiveFrame: successorArchiveFrame, approvedOfferId: successorId },
    );
    assert.deepEqual(spliceSpend.spend, {
      kind: "splice",
      successorOfferId: successorId,
      inputIndex: 0,
    });

    // Tamper 1 bit in the splice witness (near the middle of the witnessed topUpFundingHex) -> rejected!
    const badSpliceBytes = hexToBytes(topUpFundingHex);
    badSpliceBytes[Math.floor(badSpliceBytes.length / 2)] ^= 0x01;
    await assert.rejects(
      identifySpend(
        initialArchiveFrame,
        initialOfferId,
        { fundingTx: initialFundingHex },
        badSpliceBytes,
        { archiveFrame: successorArchiveFrame, approvedOfferId: successorId },
      ),
      (err) =>
        err instanceof HdkWasmError &&
        (err.code === "SPEND_IDENTIFICATION_FAILED" || err.code === "TX_DECODE_FAILED"),
    );

    // B. Timeout exit contract (stateless mode, height 500)
    const timeoutDir = join(workDir, "timeout");
    const timeoutProc = spawnSync(
      hdkBin,
      [
        "demo",
        timeoutDir,
        "--profile",
        "typed",
        "--mode",
        "stateless",
        "--outcome",
        "timeout",
        "--height",
        "500",
      ],
      { encoding: "utf8" },
    );
    assert.equal(timeoutProc.status, 0, timeoutProc.stderr);

    const timeoutArchive = new Uint8Array(readFileSync(join(timeoutDir, "archive.hdk")));
    const timeoutOfferId = extractFrameOfferIdHex(timeoutArchive);
    const timeoutFundingHex = readFileSync(join(timeoutDir, "funding.hex"), "utf8").trim();
    const timeoutReceipt = new Uint8Array(readFileSync(join(timeoutDir, "receipt.json")));
    const timeoutExpectedExitHex = readFileSync(join(timeoutDir, "exit.hex"), "utf8").trim();

    const settledTimeout = await settleContract(
      timeoutArchive,
      timeoutOfferId,
      { fundingTx: timeoutFundingHex },
      timeoutReceipt,
    );
    assert.equal(settledTimeout.receiptKind, "timeout");
    assert.equal(settledTimeout.outcomeLabel, null);
    assert.equal(settledTimeout.lockTime, 500);
    assert.equal(settledTimeout.txHex, timeoutExpectedExitHex);

    const identifiedTimeout = await identifySpend(
      timeoutArchive,
      timeoutOfferId,
      { fundingTx: timeoutFundingHex },
      timeoutExpectedExitHex,
    );
    assert.deepEqual(identifiedTimeout.spend, { kind: "timeout", height: 500 });
  } finally {
    rmSync(workDir, { recursive: true, force: true });
  }
});

test("full 5-kind ceremony with native Rust hdk-oracle (16-bit numeric) + hdk-peer BackupAcks and ack/receipt tamper checks", async () => {
  assert.ok(existsSync(hdkBin), `Sibling hdk binary required at ${hdkBin}`);
  assert.ok(existsSync(oracleBin), `Sibling hdk-oracle binary required at ${oracleBin}`);
  assert.ok(existsSync(peerBin), `Sibling hdk-peer binary required at ${peerBin}`);
  assert.ok(existsSync(hdkJsDist), `Sibling hdk-js dist required at ${hdkJsDist}`);

  const hdkJs = await import(hdkJsDist);
  const workDir = mkdtempSync(join(tmpdir(), "hdk-wasm-ceremony-"));
  try {
    // 1. Real Rust 16-bit numeric oracle announcement
    const oracleDir = join(workDir, "oracle");
    const initProc = spawnSync(oracleBin, ["init", oracleDir], { encoding: "utf8" });
    assert.equal(initProc.status, 0, initProc.stderr);
    const oracleKey = JSON.parse(initProc.stdout);

    const eventHex = "42".repeat(32);
    const annProc = spawnSync(oracleBin, ["announce", oracleDir, eventHex, "--bits", "16"], {
      encoding: "utf8",
    });
    assert.equal(annProc.status, 0, annProc.stderr);
    const rawAnn = JSON.parse(annProc.stdout);

    // 2. Spawn borrower & lender Rust hdk-peer processes
    const startPeer = async (dir, role, approvedPath, count) => {
      const child = spawn(peerBin, [
        "participate",
        "--approved",
        approvedPath,
        dir,
        role,
        String(count),
      ]);
      const stderrChunks = [];
      child.stderr.on("data", (chunk) => stderrChunks.push(chunk));

      let buf = Buffer.alloc(0);
      const party = await new Promise((resolveParty, rejectParty) => {
        const onData = (chunk) => {
          buf = Buffer.concat([buf, chunk]);
          const nl = buf.indexOf(0x0a);
          if (nl !== -1) {
            child.stdout.off("data", onData);
            const line = buf.subarray(0, nl).toString("utf8");
            buf = buf.subarray(nl + 1);
            resolveParty(JSON.parse(line));
          }
        };
        child.stdout.on("data", onData);
        child.once("error", rejectParty);
        child.once("close", (code) => {
          rejectParty(
            new Error(
              `hdk-peer ${role} exited early (${code}): ${Buffer.concat(stderrChunks).toString("utf8")}`,
            ),
          );
        });
      });

      const finish = (stdinBytes) =>
        new Promise((resolveOut, rejectOut) => {
          const chunks = buf.length > 0 ? [buf] : [];
          child.stdout.on("data", (chunk) => chunks.push(chunk));
          child.once("error", rejectOut);
          child.once("close", (code) => {
            if (code !== 0) {
              rejectOut(
                new Error(
                  `hdk-peer ${role} failed (${code}): ${Buffer.concat(stderrChunks).toString("utf8")}`,
                ),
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

    const makeP2mr = (tag) => `5220${tag.toString(16).padStart(2, "0").repeat(32)}`;
    const ceremonyOffer = {
      terms: {
        profile: "hash-cover",
        event_id: new Uint8Array(32).fill(0x42),
        oracle: oracleKey,
        source: `${"d1".repeat(32)}:0`,
        locked_sats: 100_000n,
        exit_fee_sats: 1_000n,
        outcomes: new Map([
          ["00", [{ value: 99_000n, script_pubkey: makeP2mr(1) }]],
          ["01", [{ value: 99_000n, script_pubkey: makeP2mr(2) }]],
          ["1", [{ value: 99_000n, script_pubkey: makeP2mr(3) }]],
        ]),
        timeout: null,
      },
      borrower: borrowerPeer.party,
      lender: lenderPeer.party,
      announcement: {
        commitments: new Map(
          Object.entries(rawAnn.commitments).map(([k, v]) => [k, new Uint8Array(v)]),
        ),
        signature: rawAnn.signature,
      },
      policy: { threshold: 1, additional: [], bits: 16 },
    };

    const offerId = await hdkJs.computeOfferIdHex(ceremonyOffer);
    writeFileSync(approvedPath, offerId, "utf8");

    const offerFrame = await hdkJs.encodeFrame("offer", ceremonyOffer);
    const acceptFrame = await lenderPeer.finish(offerFrame);
    const signFrame = await borrowerPeer.finish(hdkJs.concatBytes(offerFrame, acceptFrame));

    const decodedAccept = await hdkJs.decodeAccept(acceptFrame, offerId);
    const decodedSign = await hdkJs.decodeSign(signFrame, offerId);
    const archiveFrame = await hdkJs.encodeFrame("archive", {
      offer: ceremonyOffer,
      accept: decodedAccept,
      sign: decodedSign,
    });

    // Verify all ceremony stages cryptographically in hdk-wasm!
    const verifiedOffer = await verifyOffer(offerFrame, offerId);
    assert.equal(verifiedOffer.oraclePolicy.kind, "numeric");
    assert.equal(verifiedOffer.oraclePolicy.bits, 16);
    assert.equal(verifiedOffer.profile, "hash-cover");

    const verifiedAccept = await verifyAccept(offerFrame, acceptFrame, offerId);
    assert.equal(verifiedAccept.lenderSignatureCount, 3);

    const verifiedSign = await verifySign(offerFrame, acceptFrame, signFrame, offerId);
    const verifiedArchive = await verifyArchive(archiveFrame, offerId);
    assert.equal(verifiedSign.archiveSha256, verifiedArchive.archiveSha256);

    // 3. Real Rust Kind 5 BackupAck frames from both peers
    const lenderAckProc = spawnSync(peerBin, ["backup", lenderDir], {
      input: Buffer.from(archiveFrame),
    });
    assert.equal(lenderAckProc.status, 0, lenderAckProc.stderr.toString("utf8"));
    const borrowerAckProc = spawnSync(peerBin, ["backup", borrowerDir], {
      input: Buffer.from(archiveFrame),
    });
    assert.equal(borrowerAckProc.status, 0, borrowerAckProc.stderr.toString("utf8"));

    const lenderAckFrame = new Uint8Array(lenderAckProc.stdout);
    const borrowerAckFrame = new Uint8Array(borrowerAckProc.stdout);

    // Single-ack verification
    const singleBorrower = await verifyBackupAck(archiveFrame, offerId, borrowerAckFrame);
    assert.equal(singleBorrower.role, "borrower");
    assert.equal(singleBorrower.signerJointKey, borrowerPeer.party.joint);
    assert.equal(singleBorrower.archiveSha256, verifiedArchive.archiveSha256);
    assert.equal(singleBorrower.backupContext, "hdk/regtest/backup/v1");
    assertHonestBoundary(singleBorrower.verificationBoundary, {
      pinnedOfferId: true,
      lenderExitSignatures: true,
      borrowerExitSignatures: true,
      backupAckSignatures: true,
    });

    const singleLender = await verifyBackupAck(archiveFrame, offerId, lenderAckFrame);
    assert.equal(singleLender.role, "lender");
    assert.equal(singleLender.signerJointKey, lenderPeer.party.joint);

    // Pair verification in BOTH argument orders
    const pairAB = await verifyBackupAcks(archiveFrame, offerId, lenderAckFrame, borrowerAckFrame);
    const pairBA = await verifyBackupAcks(archiveFrame, offerId, borrowerAckFrame, lenderAckFrame);
    assert.equal(pairAB.archiveSha256, verifiedArchive.archiveSha256);
    assert.equal(pairBA.archiveSha256, verifiedArchive.archiveSha256);
    assert.equal(pairAB.borrowerJointKey, borrowerPeer.party.joint);
    assert.equal(pairAB.lenderJointKey, lenderPeer.party.joint);
    assertHonestBoundary(pairAB.verificationBoundary, {
      pinnedOfferId: true,
      lenderExitSignatures: true,
      borrowerExitSignatures: true,
      backupAckSignatures: true,
    });

    // --- BackupAck Tamper Detection ---

    // Duplicate role (two borrower acks) -> VERIFICATION_FAILED
    await assert.rejects(
      verifyBackupAcks(archiveFrame, offerId, borrowerAckFrame, borrowerAckFrame),
      (err) =>
        err instanceof HdkWasmError &&
        err.code === "VERIFICATION_FAILED" &&
        /both borrower and lender/i.test(err.message),
    );

    // 1-bit flip in BackupAck SHRINCS signature -> VERIFICATION_FAILED
    const lenderAckObj = JSON.parse(new TextDecoder().decode(lenderAckFrame.subarray(42)));
    const badSigAckObj = {
      ...lenderAckObj,
      signature: flipMiddleByteHex(lenderAckObj.signature),
    };
    const badSigAckFrame = reframeCanonicalJson("ack", badSigAckObj);
    await assert.rejects(
      verifyBackupAck(archiveFrame, offerId, badSigAckFrame),
      (err) =>
        err instanceof HdkWasmError &&
        err.code === "VERIFICATION_FAILED" &&
        /invalid SHRINCS signature/i.test(err.message),
    );
    await assert.rejects(
      verifyBackupAcks(archiveFrame, offerId, badSigAckFrame, borrowerAckFrame),
      (err) => err instanceof HdkWasmError && err.code === "VERIFICATION_FAILED",
    );

    // Changed archive_sha256 in BackupAck -> VERIFICATION_FAILED
    const badHashAckObj = structuredClone(lenderAckObj);
    badHashAckObj.archive_sha256[0] ^= 0x01;
    const badHashAckFrame = reframeCanonicalJson("ack", badHashAckObj);
    await assert.rejects(
      verifyBackupAck(archiveFrame, offerId, badHashAckFrame),
      (err) =>
        err instanceof HdkWasmError &&
        err.code === "VERIFICATION_FAILED" &&
        /different archive/i.test(err.message),
    );

    // Swapped role in BackupAck (lender signature claiming role "borrower") -> VERIFICATION_FAILED
    const swappedRoleAckObj = { ...lenderAckObj, role: "borrower" };
    const swappedRoleAckFrame = reframeCanonicalJson("ack", swappedRoleAckObj);
    await assert.rejects(
      verifyBackupAck(archiveFrame, offerId, swappedRoleAckFrame),
      (err) => err instanceof HdkWasmError && err.code === "VERIFICATION_FAILED",
    );

    // 4. Numeric oracle decision (19999 -> binary "0100111000011111" -> prefix "01") & byte parity with Rust CLI
    const decideProc = spawnSync(
      oracleBin,
      ["decide", oracleDir, eventHex, "--value", "19999"],
      { encoding: "utf8" },
    );
    assert.equal(decideProc.status, 0, decideProc.stderr);
    const numericReceiptJson = decideProc.stdout;

    const archivePath = join(workDir, "numeric.hdk");
    const fundingPath = join(workDir, "numeric-funding.hex");
    const receiptPath = join(workDir, "numeric-receipt.json");
    writeFileSync(archivePath, archiveFrame);
    writeFileSync(fundingPath, verifiedArchive.fundingTxHex, "utf8");
    writeFileSync(receiptPath, numericReceiptJson, "utf8");

    const rustSettle = spawnSync(hdkBin, ["settle", archivePath, fundingPath, receiptPath], {
      encoding: "utf8",
    });
    assert.equal(rustSettle.status, 0, rustSettle.stderr);
    const expectedNumericExitHex = rustSettle.stdout.trim();

    const settledNumeric = await settleContract(
      archiveFrame,
      offerId,
      {
        outpoint: verifiedArchive.collateralOutpoint.outpoint,
        valueSats: verifiedArchive.collateralOutput.valueSats,
        scriptPubkeyHex: verifiedArchive.collateralOutput.scriptPubkeyHex,
      },
      numericReceiptJson,
    );
    assert.equal(settledNumeric.txHex, expectedNumericExitHex);
    assert.equal(bytesToHex(settledNumeric.txBytes), expectedNumericExitHex);
    assert.equal(settledNumeric.receiptKind, "numeric");
    assert.equal(settledNumeric.outcomeLabel, "01");
    assert.deepEqual(settledNumeric.matchedOracles, [0]);
    assert.deepEqual(settledNumeric.numericInterval, {
      prefix: "01",
      first: 16_384n,
      last: 32_767n,
    });

    const identifiedNumeric = await identifySpend(
      archiveFrame,
      offerId,
      { fundingTx: verifiedArchive.fundingTxHex },
      expectedNumericExitHex,
    );
    assert.deepEqual(identifiedNumeric.spend, {
      kind: "numeric",
      prefix: "01",
      first: 16_384n,
      last: 32_767n,
      oracles: [0],
    });

    // Both an unavailable exit and a bad attestation remain settlement errors.
    assert.equal(verifiedArchive.timeoutHeight, null);
    await assert.rejects(
      settleContract(
        archiveFrame,
        offerId,
        { fundingTx: verifiedArchive.fundingTxHex },
        JSON.stringify({ kind: "timeout" }),
      ),
      (err) => err instanceof HdkWasmError && err.code === "SETTLEMENT_FAILED",
    );

    // Tampered numeric digit opening -> SETTLEMENT_FAILED
    const badNumReceipt = JSON.parse(numericReceiptJson);
    badNumReceipt.votes[0][1].openings[0][0] ^= 0x01;
    await assert.rejects(
      settleContract(
        archiveFrame,
        offerId,
        { fundingTx: verifiedArchive.fundingTxHex },
        JSON.stringify(badNumReceipt),
      ),
      (err) => err instanceof HdkWasmError && err.code === "SETTLEMENT_FAILED",
    );
  } finally {
    rmSync(workDir, { recursive: true, force: true });
  }
});

test("2-of-3 multi-oracle quorum contract: exact byte parity, additional oracle tamper, and quorum receipt checks", async () => {
  assert.ok(existsSync(hdkBin), `Sibling hdk binary required at ${hdkBin}`);
  assert.ok(existsSync(oracleBin), `Sibling hdk-oracle binary required at ${oracleBin}`);
  assert.ok(existsSync(peerBin), `Sibling hdk-peer binary required at ${peerBin}`);
  assert.ok(existsSync(hdkJsDist), `Sibling hdk-js dist required at ${hdkJsDist}`);

  const hdkJs = await import(hdkJsDist);
  const workDir = mkdtempSync(join(tmpdir(), "hdk-wasm-quorum-"));
  try {
    const labelsPath = join(workDir, "labels.json");
    writeFileSync(labelsPath, JSON.stringify(["repay", "cancel", "liquidate"]), "utf8");
    const eventHex = "99".repeat(32);

    const oracles = [];
    for (let i = 0; i < 3; i++) {
      const dir = join(workDir, `oracle-${i}`);
      const initP = spawnSync(oracleBin, ["init", dir], { encoding: "utf8" });
      assert.equal(initP.status, 0, initP.stderr);
      const key = JSON.parse(initP.stdout);

      const annP = spawnSync(oracleBin, ["announce", dir, eventHex, "--labels", labelsPath], {
        encoding: "utf8",
      });
      assert.equal(annP.status, 0, annP.stderr);
      const ann = JSON.parse(annP.stdout);
      oracles.push({
        dir,
        key,
        announcement: {
          commitments: new Map(
            Object.entries(ann.commitments).map(([k, v]) => [k, new Uint8Array(v)]),
          ),
          signature: ann.signature,
        },
      });
    }

    const startPeer = async (dir, role, approvedPath, count) => {
      const child = spawn(peerBin, [
        "participate",
        "--approved",
        approvedPath,
        dir,
        role,
        String(count),
      ]);
      const stderrChunks = [];
      child.stderr.on("data", (chunk) => stderrChunks.push(chunk));
      let buf = Buffer.alloc(0);
      const party = await new Promise((resolveParty, rejectParty) => {
        const onData = (chunk) => {
          buf = Buffer.concat([buf, chunk]);
          const nl = buf.indexOf(0x0a);
          if (nl !== -1) {
            child.stdout.off("data", onData);
            const line = buf.subarray(0, nl).toString("utf8");
            buf = buf.subarray(nl + 1);
            resolveParty(JSON.parse(line));
          }
        };
        child.stdout.on("data", onData);
        child.once("error", rejectParty);
        child.once("close", (code) =>
          rejectParty(new Error(`hdk-peer ${role} exited (${code}): ${Buffer.concat(stderrChunks)}`)),
        );
      });
      const finish = (stdinBytes) =>
        new Promise((resolveOut, rejectOut) => {
          const chunks = buf.length > 0 ? [buf] : [];
          child.stdout.on("data", (chunk) => chunks.push(chunk));
          child.once("error", rejectOut);
          child.once("close", (code) => {
            if (code !== 0) {
              rejectOut(new Error(`hdk-peer ${role} failed (${code}): ${Buffer.concat(stderrChunks)}`));
              return;
            }
            resolveOut(new Uint8Array(Buffer.concat(chunks)));
          });
          child.stdin.end(Buffer.from(stdinBytes));
        });
      return { party, finish };
    };

    const approvedPath = join(workDir, "approved.id");
    const lenderPeer = await startPeer(join(workDir, "lender"), "lender", approvedPath, 3);
    const borrowerPeer = await startPeer(join(workDir, "borrower"), "borrower", approvedPath, 3);

    const makeP2mr = (tag) => `5220${tag.toString(16).padStart(2, "0").repeat(32)}`;
    const quorumOffer = {
      terms: {
        profile: "typed",
        event_id: new Uint8Array(32).fill(0x99),
        oracle: oracles[0].key,
        source: `${"c3".repeat(32)}:0`,
        locked_sats: 500_000n,
        exit_fee_sats: 5_000n,
        outcomes: new Map([
          ["cancel", [{ value: 495_000n, script_pubkey: makeP2mr(10) }]],
          ["liquidate", [{ value: 495_000n, script_pubkey: makeP2mr(11) }]],
          ["repay", [{ value: 495_000n, script_pubkey: makeP2mr(12) }]],
        ]),
        timeout: null,
      },
      borrower: borrowerPeer.party,
      lender: lenderPeer.party,
      announcement: oracles[0].announcement,
      policy: {
        threshold: 2,
        additional: [
          [oracles[1].key, oracles[1].announcement],
          [oracles[2].key, oracles[2].announcement],
        ],
        bits: null,
      },
    };

    const offerId = await hdkJs.computeOfferIdHex(quorumOffer);
    writeFileSync(approvedPath, offerId, "utf8");

    const offerFrame = await hdkJs.encodeFrame("offer", quorumOffer);
    const acceptFrame = await lenderPeer.finish(offerFrame);
    const signFrame = await borrowerPeer.finish(hdkJs.concatBytes(offerFrame, acceptFrame));
    const archiveFrame = await hdkJs.encodeFrame("archive", {
      offer: quorumOffer,
      accept: await hdkJs.decodeAccept(acceptFrame, offerId),
      sign: await hdkJs.decodeSign(signFrame, offerId),
    });

    const verified = await verifyArchive(archiveFrame, offerId);
    assert.equal(verified.oraclePolicy.kind, "enumerated");
    assert.equal(verified.oraclePolicy.threshold, 2);
    assert.equal(verified.oraclePolicy.oracleCount, 3);
    assert.equal(verified.oraclePolicy.oracleKeys.length, 3);

    // Tamper additional oracle 1's announcement signature -> VERIFICATION_FAILED
    const badAddOracleOffer = JSON.parse(new TextDecoder().decode(offerFrame.subarray(42)));
    badAddOracleOffer.policy.additional[0][1].signature = flipMiddleByteHex(
      badAddOracleOffer.policy.additional[0][1].signature,
    );
    const badAddOracleFrame = reframeCanonicalJson("offer", badAddOracleOffer);
    await assert.rejects(
      verifyOffer(badAddOracleFrame, extractFrameOfferIdHex(badAddOracleFrame)),
      (err) => err instanceof HdkWasmError && err.code === "VERIFICATION_FAILED",
    );

    // Collect openings for "liquidate" from oracle 0 and oracle 2 (2-of-3 quorum)
    const decide0 = JSON.parse(
      spawnSync(oracleBin, ["decide", oracles[0].dir, eventHex, "--label", "liquidate"], {
        encoding: "utf8",
      }).stdout,
    );
    const decide2 = JSON.parse(
      spawnSync(oracleBin, ["decide", oracles[2].dir, eventHex, "--label", "liquidate"], {
        encoding: "utf8",
      }).stdout,
    );

    const opening0Bytes = Array.from(hexToBytes(decide0.opening));
    const opening2Bytes = Array.from(hexToBytes(decide2.opening));
    const quorumReceiptJson = JSON.stringify({
      kind: "quorum",
      label: "liquidate",
      votes: [
        [0, opening0Bytes],
        [2, opening2Bytes],
      ],
    });

    const archivePath = join(workDir, "quorum.hdk");
    const fundingPath = join(workDir, "quorum-funding.hex");
    const receiptPath = join(workDir, "quorum-receipt.json");
    writeFileSync(archivePath, archiveFrame);
    writeFileSync(fundingPath, verified.fundingTxHex, "utf8");
    writeFileSync(receiptPath, quorumReceiptJson, "utf8");

    const rustSettle = spawnSync(hdkBin, ["settle", archivePath, fundingPath, receiptPath], {
      encoding: "utf8",
    });
    assert.equal(rustSettle.status, 0, rustSettle.stderr);
    const expectedQuorumExitHex = rustSettle.stdout.trim();

    const settledQuorum = await settleContract(
      archiveFrame,
      offerId,
      {
        outpoint: verified.collateralOutpoint.outpoint,
        valueSats: verified.collateralOutput.valueSats,
        scriptPubkeyHex: verified.collateralOutput.scriptPubkeyHex,
      },
      quorumReceiptJson,
    );
    assert.equal(settledQuorum.txHex, expectedQuorumExitHex);
    assert.equal(bytesToHex(settledQuorum.txBytes), expectedQuorumExitHex);
    assert.equal(settledQuorum.receiptKind, "quorum");
    assert.equal(settledQuorum.outcomeLabel, "liquidate");
    assert.deepEqual(settledQuorum.matchedOracles, [0, 2]);

    // Quorum receipt tamper checks: insufficient votes (1-of-3), duplicate oracle, flipped opening
    await assert.rejects(
      settleContract(
        archiveFrame,
        offerId,
        { fundingTx: verified.fundingTxHex },
        JSON.stringify({ kind: "quorum", label: "liquidate", votes: [[0, opening0Bytes]] }),
      ),
      (err) => err instanceof HdkWasmError && err.code === "SETTLEMENT_FAILED",
    );
    await assert.rejects(
      settleContract(
        archiveFrame,
        offerId,
        { fundingTx: verified.fundingTxHex },
        JSON.stringify({
          kind: "quorum",
          label: "liquidate",
          votes: [
            [0, opening0Bytes],
            [0, opening0Bytes],
          ],
        }),
      ),
      (err) => err instanceof HdkWasmError && err.code === "SETTLEMENT_FAILED",
    );
    const flipped2 = [...opening2Bytes];
    flipped2[0] ^= 0x01;
    await assert.rejects(
      settleContract(
        archiveFrame,
        offerId,
        { fundingTx: verified.fundingTxHex },
        JSON.stringify({
          kind: "quorum",
          label: "liquidate",
          votes: [
            [0, opening0Bytes],
            [2, flipped2],
          ],
        }),
      ),
      (err) => err instanceof HdkWasmError && err.code === "SETTLEMENT_FAILED",
    );
  } finally {
    rmSync(workDir, { recursive: true, force: true });
  }
});
