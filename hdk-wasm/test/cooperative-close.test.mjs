import { rustBinDir as releaseBinDir } from "./binaries.mjs";
import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import { randomBytes } from "node:crypto";
import { existsSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import {
  WASM_URL as BROWSER_WASM_URL,
  createVerifierSync as createBrowserVerifierSync,
} from "../dist/browser.js";
import {
  HdkWasmError,
  identifySpend,
  inspectFundingTx,
  settleContract,
  verifyArchive,
  verifyCooperativeClose,
} from "../dist/node.js";

const here = dirname(fileURLToPath(import.meta.url));
const pkgRoot = resolve(here, "..");
const hdkRoot = resolve(pkgRoot, "../hdk");
const peerBin = resolve(releaseBinDir, "hdk-peer");
const oracleBin = resolve(releaseBinDir, "hdk-oracle");
const pythonWirePath = resolve(hdkRoot, "tools/wire.py");

function bytesToHex(bytes) {
  return Buffer.from(bytes).toString("hex");
}

function hexToBytes(hex) {
  return new Uint8Array(Buffer.from(hex, "hex"));
}

function flipFirstByteHex(hexStr) {
  const first = parseInt(hexStr.slice(0, 2), 16) ^ 0x01;
  return first.toString(16).padStart(2, "0") + hexStr.slice(2);
}

function flipMiddleByteHex(hexStr) {
  const mid = Math.floor(hexStr.length / 4) * 2;
  const byteVal = parseInt(hexStr.slice(mid, mid + 2), 16) ^ 0x01;
  return hexStr.slice(0, mid) + byteVal.toString(16).padStart(2, "0") + hexStr.slice(mid + 2);
}

function flipMiddleByte(bytes) {
  const copy = new Uint8Array(bytes);
  copy[Math.floor(copy.length / 2)] ^= 0x01;
  return copy;
}

function runBin(bin, args, { input, expectFail = false } = {}) {
  const proc = spawnSync(bin, args, {
    input: input !== undefined ? Buffer.from(input) : undefined,
    maxBuffer: 16 * 1024 * 1024,
  });
  if (expectFail) {
    assert.notEqual(proc.status, 0, `expected ${bin} ${args.join(" ")} to fail`);
    assert.equal(proc.stdout.length, 0, `expected empty stdout on failure for ${args[0]}`);
  } else {
    assert.equal(
      proc.status,
      0,
      `${bin} ${args.join(" ")} failed (${proc.status}): ${proc.stderr.toString("utf8")}`,
    );
  }
  return new Uint8Array(proc.stdout);
}

function wireEncode(kind, obj) {
  const proc = spawnSync("python3", ["-B", pythonWirePath, "encode", kind], {
    input: Buffer.from(JSON.stringify(obj), "utf8"),
    env: { ...process.env, PYTHONDONTWRITEBYTECODE: "1" },
    maxBuffer: 16 * 1024 * 1024,
  });
  assert.equal(
    proc.status,
    0,
    `tools/wire.py encode ${kind} failed: ${proc.stderr.toString("utf8")}`,
  );
  return new Uint8Array(proc.stdout);
}

function wireDecode(kind, frame, approvedOfferIdHex) {
  const proc = spawnSync(
    "python3",
    ["-B", pythonWirePath, "decode", kind, "--id", approvedOfferIdHex],
    {
      input: Buffer.from(frame),
      env: { ...process.env, PYTHONDONTWRITEBYTECODE: "1" },
      maxBuffer: 16 * 1024 * 1024,
    },
  );
  assert.equal(
    proc.status,
    0,
    `tools/wire.py decode ${kind} failed: ${proc.stderr.toString("utf8")}`,
  );
  return JSON.parse(proc.stdout.toString("utf8"));
}

async function startPeerParticipate(dir, role, count, approvedPath, { stateless = false } = {}) {
  const args = ["participate", dir, role, String(count), "--approved", approvedPath];
  if (stateless) {
    args.push("--stateless");
  }
  const child = spawn(peerBin, args);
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
          `hdk-peer participate (${role}) exited early (${code}): ${Buffer.concat(stderrChunks).toString("utf8")}`,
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
              `hdk-peer participate (${role}) failed (${code}): ${Buffer.concat(stderrChunks).toString("utf8")}`,
            ),
          );
          return;
        }
        resolveOut(new Uint8Array(Buffer.concat(chunks)));
      });
      child.stdin.end(Buffer.from(stdinBytes));
    });

  return { party, finish };
}

function readCompactSize(bytes, offset) {
  const first = bytes[offset];
  if (first < 0xfd) {
    return { value: first, next: offset + 1 };
  }
  if (first === 0xfd) {
    return { value: bytes[offset + 1] | (bytes[offset + 2] << 8), next: offset + 3 };
  }
  if (first === 0xfe) {
    const view = new DataView(bytes.buffer, bytes.byteOffset + offset + 1, 4);
    return { value: view.getUint32(0, true), next: offset + 5 };
  }
  throw new Error("unexpected 64-bit compactSize in cooperative close test transaction");
}

function writeCompactSize(n) {
  if (n < 0xfd) {
    return new Uint8Array([n]);
  }
  if (n <= 0xffff) {
    return new Uint8Array([0xfd, n & 0xff, (n >> 8) & 0xff]);
  }
  const out = new Uint8Array(5);
  out[0] = 0xfe;
  new DataView(out.buffer).setUint32(1, n, true);
  return out;
}

function parseSingleInputSegwitWitness(txBytes) {
  assert.equal(txBytes[4], 0x00, "expected segwit marker");
  assert.equal(txBytes[5], 0x01, "expected segwit flag");
  let offset = 6;
  const vin = readCompactSize(txBytes, offset);
  assert.equal(vin.value, 1, "expected single-input transaction");
  offset = vin.next + 36;
  const scriptSig = readCompactSize(txBytes, offset);
  offset = scriptSig.next + scriptSig.value + 4;
  const vout = readCompactSize(txBytes, offset);
  offset = vout.next;
  for (let i = 0; i < vout.value; i++) {
    offset += 8;
    const spk = readCompactSize(txBytes, offset);
    offset = spk.next + spk.value;
  }
  const prefix = txBytes.subarray(0, offset);
  const witCount = readCompactSize(txBytes, offset);
  offset = witCount.next;
  const items = [];
  for (let i = 0; i < witCount.value; i++) {
    const itemLen = readCompactSize(txBytes, offset);
    offset = itemLen.next;
    items.push(new Uint8Array(txBytes.subarray(offset, offset + itemLen.value)));
    offset += itemLen.value;
  }
  const locktime = txBytes.subarray(offset);
  assert.equal(locktime.byteLength, 4, "expected 4-byte locktime suffix");
  return { prefix, items, locktime };
}

function rebuildSingleInputSegwitWitness(prefix, items, locktime) {
  const parts = [prefix, writeCompactSize(items.length)];
  for (const item of items) {
    parts.push(writeCompactSize(item.byteLength), item);
  }
  parts.push(locktime);
  return new Uint8Array(Buffer.concat(parts));
}

function mutateWitness(txBytes, mutateItems) {
  const { prefix, items, locktime } = parseSingleInputSegwitWitness(txBytes);
  const cloned = items.map((item) => new Uint8Array(item));
  const nextItems = mutateItems(cloned) ?? cloned;
  return rebuildSingleInputSegwitWitness(prefix, nextItems, locktime);
}

/**
 * Create an offline synthetic HDK loan using genuine local `hdk-oracle` and `hdk-peer`
 * binaries, matching `../hdk/tools/participants.py` and `../hdk/tools/regtest.py` (`mutual_close`).
 */
async function createSyntheticLoan(workDir, { profile, mixed = false }) {
  const rules = profile === "hash-cover" ? ["--hashcover"] : ["--typed"];
  const oracleDir = join(workDir, "oracle");
  const oracleKey = JSON.parse(
    new TextDecoder().decode(runBin(oracleBin, ["init", oracleDir])),
  );

  const labelsPath = join(workDir, "labels.json");
  writeFileSync(labelsPath, JSON.stringify(["repay", "liquidate", "cancel"]), "utf8");

  const walletDir = join(workDir, "wallet");
  const walletSpk = new TextDecoder().decode(
    runBin(peerBin, ["wallet-init", walletDir, ...rules]),
  );
  const refundSpk = new TextDecoder().decode(
    runBin(peerBin, ["wallet-init", join(workDir, "refund"), ...rules]),
  );
  const lenderSpk = new TextDecoder().decode(
    runBin(peerBin, ["wallet-init", join(workDir, "destination"), ...rules]),
  );

  const eventHex = randomBytes(32).toString("hex");
  const announcement = JSON.parse(
    new TextDecoder().decode(
      runBin(oracleBin, ["announce", oracleDir, eventHex, "--labels", labelsPath]),
    ),
  );

  const lockedSats = 10_000_000;
  const exitFeeSats = 10_000;
  const net = lockedSats - exitFeeSats;
  const sold = Math.floor((net * 85) / 100);
  const outcomes = {
    repay: [{ value: net, script_pubkey: refundSpk }],
    cancel: [{ value: net, script_pubkey: refundSpk }],
    liquidate: [
      { value: sold, script_pubkey: lenderSpk },
      { value: net - sold, script_pubkey: refundSpk },
    ],
  };

  const sourceOutpoint = `${randomBytes(32).toString("hex")}:1`;
  const sourceCoin = {
    outpoint: sourceOutpoint,
    output: { value: 10_010_000, script_pubkey: walletSpk },
  };

  const borrowerDir = join(workDir, "borrower");
  const lenderDir = join(workDir, "lender");
  const borrowerIdPath = join(workDir, "borrower.id");
  const lenderIdPath = join(workDir, "lender.id");

  const borrowerPeer = await startPeerParticipate(borrowerDir, "borrower", 3, borrowerIdPath, {
    stateless: mixed,
  });
  const lenderPeer = await startPeerParticipate(lenderDir, "lender", 3, lenderIdPath);

  const offer = {
    terms: {
      profile,
      event_id: Array.from(hexToBytes(eventHex)),
      oracle: oracleKey,
      source: sourceOutpoint,
      locked_sats: lockedSats,
      exit_fee_sats: exitFeeSats,
      outcomes,
      timeout: null,
    },
    borrower: borrowerPeer.party,
    lender: lenderPeer.party,
    announcement,
    funding: {
      inputs: [sourceCoin],
      change: [],
      fee_sats: 10_000,
    },
  };

  const offerFrame = wireEncode("offer", offer);
  const offerId = bytesToHex(offerFrame.subarray(10, 42));
  writeFileSync(borrowerIdPath, offerId, "utf8");
  writeFileSync(lenderIdPath, offerId, "utf8");

  const acceptFrame = await lenderPeer.finish(offerFrame);
  const signFrame = await borrowerPeer.finish(Buffer.concat([offerFrame, acceptFrame]));

  const accept = wireDecode("accept", acceptFrame, offerId);
  const sign = wireDecode("sign", signFrame, offerId);
  const archiveObj = { offer, accept, sign };
  const archiveFrame = wireEncode("archive", archiveObj);
  const archivePath = join(workDir, "archive.hdk");
  writeFileSync(archivePath, archiveFrame);

  const borrowerAck = runBin(peerBin, ["backup", borrowerDir], { input: archiveFrame });
  const lenderAck = runBin(peerBin, ["backup", lenderDir], { input: archiveFrame });
  const borrowerAckPath = join(workDir, "borrower.ack");
  const lenderAckPath = join(workDir, "lender.ack");
  writeFileSync(borrowerAckPath, borrowerAck);
  writeFileSync(lenderAckPath, lenderAck);

  const handoff = [
    "--approved",
    borrowerIdPath,
    "--archive",
    archivePath,
    "--acks",
    borrowerAckPath,
    lenderAckPath,
  ];
  const walletPsbt = runBin(peerBin, ["wallet-sign", walletDir, "0", ...handoff]);
  const walletPsbtPath = join(workDir, "wallet-0.psbt");
  writeFileSync(walletPsbtPath, walletPsbt);

  const fundingHex = new TextDecoder()
    .decode(runBin(peerBin, ["finalize", ...handoff, "--partial", walletPsbtPath]))
    .trim();

  return {
    profile,
    oracleDir,
    eventHex,
    borrowerDir,
    lenderDir,
    borrowerParty: borrowerPeer.party,
    lenderParty: lenderPeer.party,
    refundSpk,
    lenderSpk,
    outcomes,
    offerId,
    archiveObj,
    archiveFrame,
    fundingHex,
  };
}

/**
 * Execute genuine `hdk-peer close-draft` / `close-sign` / `close-finalize` for a synthetic loan.
 */
async function executePeerCooperativeClose(workDir, prefix, loan, outputs, feeSats) {
  const termsPath = join(workDir, `${prefix}-terms.json`);
  writeFileSync(
    termsPath,
    JSON.stringify({
      outputs: outputs.map((o) => ({ value: Number(o.valueSats), script_pubkey: o.scriptPubkeyHex })),
      fee_sats: Number(feeSats),
    }),
    "utf8",
  );

  const borrowerDraftHex = new TextDecoder()
    .decode(runBin(peerBin, ["close-draft", loan.borrowerDir, termsPath]))
    .trim();
  const lenderDraftHex = new TextDecoder()
    .decode(runBin(peerBin, ["close-draft", loan.lenderDir, termsPath]))
    .trim();
  assert.equal(borrowerDraftHex, lenderDraftHex, "both peers must draft identical unsigned close");

  const inspectedDraft = await inspectFundingTx(borrowerDraftHex);
  const unsignedTxid = inspectedDraft.txid;

  const borrowerSig = runBin(peerBin, [
    "close-sign",
    loan.borrowerDir,
    termsPath,
    "--approved",
    unsignedTxid,
  ]);
  const lenderSig = runBin(peerBin, [
    "close-sign",
    loan.lenderDir,
    termsPath,
    "--approved",
    unsignedTxid,
  ]);

  const borrowerSigPath = join(workDir, `${prefix}-borrower.sig`);
  const lenderSigPath = join(workDir, `${prefix}-lender.sig`);
  writeFileSync(borrowerSigPath, borrowerSig);
  writeFileSync(lenderSigPath, lenderSig);

  // Confirm genuine hdk-peer itself rejects duplicate and swapped signature arguments too.
  runBin(peerBin, ["close-finalize", loan.borrowerDir, termsPath, borrowerSigPath, borrowerSigPath], {
    expectFail: true,
  });
  runBin(peerBin, ["close-finalize", loan.borrowerDir, termsPath, lenderSigPath, borrowerSigPath], {
    expectFail: true,
  });

  const signedHex = new TextDecoder()
    .decode(
      runBin(peerBin, [
        "close-finalize",
        loan.borrowerDir,
        termsPath,
        borrowerSigPath,
        lenderSigPath,
      ]),
    )
    .trim();

  return {
    termsPath,
    unsignedHex: borrowerDraftHex,
    unsignedTxid,
    signedHex,
    signedBytes: hexToBytes(signedHex),
  };
}

function assertCooperativeCloseBoundary(boundary) {
  assert.equal(boundary.verified.canonicalWireFrame, true);
  assert.equal(boundary.verified.pinnedOfferId, true);
  assert.equal(boundary.verified.oracleAnnouncementSignatures, true);
  assert.equal(boundary.verified.lenderExitSignatures, true);
  assert.equal(boundary.verified.borrowerExitSignatures, true);
  assert.equal(boundary.verified.backupAckSignatures, false);
  assert.equal(boundary.verified.jointSpendSignatures, true);
  assert.equal(boundary.verified.p2mrTreeAndSighashes, true);
  assert.equal(boundary.verified.externalCoinAnchor, true);
  assert.equal(boundary.verified.receiptOpenings, false);
  assert.equal(boundary.verified.consensusTxSerialization, true);

  assert.equal(boundary.notVerified.bitcoinChainInclusion, false);
  assert.equal(boundary.notVerified.utxoUnspentStatus, false);
  assert.equal(boundary.notVerified.fundingTxSignatures, false);
  assert.equal(boundary.notVerified.timelockMaturity, false);
  assert.equal(boundary.notVerified.relayAndFeePolicy, false);
  assert.equal(boundary.notVerified.keyAuthentication, false);
  assert.equal(boundary.notVerified.backupDurability, false);

  const joined = boundary.notes.join("\n");
  assert.match(joined, /business reason/i);
  assert.match(joined, /without an oracle decision/i);
  assert.match(joined, /race/i);
}

test("genuine local hdk-peer close-draft/close-sign/close-finalize verification (typed & hash-cover) + comprehensive proposal/witness refusal", async () => {
  assert.ok(existsSync(peerBin), `Sibling release hdk-peer binary required at ${peerBin}`);
  assert.ok(existsSync(oracleBin), `Sibling release hdk-oracle binary required at ${oracleBin}`);
  assert.ok(existsSync(pythonWirePath), `Sibling tools/wire.py required at ${pythonWirePath}`);

  const wasmBytes = new Uint8Array(readFileSync(fileURLToPath(BROWSER_WASM_URL)));
  const browserVerifier = createBrowserVerifierSync(wasmBytes);

  for (const { profile, mixed } of [
    { profile: "typed", mixed: false },
    { profile: "hash-cover", mixed: true },
  ]) {
    const workDir = mkdtempSync(join(tmpdir(), `hdk-wasm-close-${profile}-`));
    try {
      const loan = await createSyntheticLoan(workDir, { profile, mixed });
      const verifiedArchive = await verifyArchive(loan.archiveFrame, loan.offerId);
      const inspectedFunding = await inspectFundingTx(loan.fundingHex);
      assert.equal(
        inspectedFunding.collateralOutpoint.outpoint,
        verifiedArchive.collateralOutpoint.outpoint,
      );

      const explicitAnchor = {
        outpoint: inspectedFunding.collateralOutpoint.outpoint,
        valueSats: inspectedFunding.collateralOutput.valueSats,
        scriptPubkeyHex: inspectedFunding.collateralOutput.scriptPubkeyHex,
      };

      // Mutual split outside the original oracle outcome menu (mirrors tools/regtest.py mutual_close)
      const splitOutputs = [
        { valueSats: 6_000_000n, scriptPubkeyHex: loan.refundSpk },
        { valueSats: 3_990_000n, scriptPubkeyHex: loan.lenderSpk },
      ];
      const splitProposal = { outputs: splitOutputs, feeSats: 10_000n };

      // Sanity-check native hdk-peer rejects unbalanced fee draft before signing
      const badFeeTerms = join(workDir, "bad-fee-terms.json");
      writeFileSync(
        badFeeTerms,
        JSON.stringify({
          outputs: splitOutputs.map((o) => ({
            value: Number(o.valueSats),
            script_pubkey: o.scriptPubkeyHex,
          })),
          fee_sats: 10_001,
        }),
        "utf8",
      );
      runBin(peerBin, ["close-draft", loan.borrowerDir, badFeeTerms], { expectFail: true });

      const splitClose = await executePeerCooperativeClose(
        workDir,
        "split",
        loan,
        splitOutputs,
        10_000n,
      );

      // Confirm zero oracle decisions were needed for cooperative close
      const decisionsDir = join(loan.oracleDir, "decisions");
      assert.equal(
        existsSync(decisionsDir) ? readdirSync(decisionsDir).length : 0,
        0,
        "cooperative close must not require any oracle decision",
      );

      // 1. Positive verification via explicit coin anchor (Node async API)
      const verifiedByCoin = await verifyCooperativeClose(
        loan.archiveFrame,
        loan.offerId,
        explicitAnchor,
        splitProposal,
        splitClose.signedHex,
      );
      assert.equal(verifiedByCoin.offerId, loan.offerId);
      assert.equal(verifiedByCoin.archiveSha256, verifiedArchive.archiveSha256);
      assert.equal(verifiedByCoin.profile, profile);
      assert.equal(verifiedByCoin.signingContext, profile === "typed" ? "" : "bitcoin/tapscript");
      assert.equal(verifiedByCoin.anchorMode, "explicit-coin");
      assert.equal(verifiedByCoin.collateralOutpoint.outpoint, explicitAnchor.outpoint);
      assert.equal(verifiedByCoin.collateralOutput.valueSats, 10_000_000n);
      assert.equal(verifiedByCoin.borrowerJointKey, loan.borrowerParty.joint);
      assert.equal(verifiedByCoin.lenderJointKey, loan.lenderParty.joint);
      assert.equal(verifiedByCoin.txid, splitClose.unsignedTxid);
      assert.notEqual(verifiedByCoin.wtxid, verifiedByCoin.txid);
      assert.equal(verifiedByCoin.txHex, splitClose.signedHex);
      assert.deepEqual(verifiedByCoin.txBytes, splitClose.signedBytes);
      assert.equal(verifiedByCoin.byteLength, splitClose.signedBytes.byteLength);
      assert.ok(verifiedByCoin.vbytes > 0 && verifiedByCoin.weight > 0);
      assert.equal(verifiedByCoin.lockTime, 0);
      assert.equal(verifiedByCoin.feeSats, 10_000n);
      assert.equal(verifiedByCoin.inputs.length, 1);
      assert.equal(verifiedByCoin.inputs[0].outpoint, explicitAnchor.outpoint);
      assert.equal(verifiedByCoin.inputs[0].witnessItemCount, 4);
      assert.deepEqual(verifiedByCoin.outputs, [
        { index: 0, valueSats: 6_000_000n, scriptPubkeyHex: loan.refundSpk },
        { index: 1, valueSats: 3_990_000n, scriptPubkeyHex: loan.lenderSpk },
      ]);
      assertCooperativeCloseBoundary(verifiedByCoin.verificationBoundary);

      // 2. Positive verification via funding-tx anchor + Uint8Array inputs + number/string uint64s
      const verifiedByFundingTx = await verifyCooperativeClose(
        loan.archiveFrame,
        hexToBytes(loan.offerId),
        { fundingTx: hexToBytes(loan.fundingHex) },
        {
          outputs: [
            { valueSats: 6_000_000, scriptPubkeyHex: loan.refundSpk.toUpperCase() },
            { valueSats: "3990000", scriptPubkeyHex: loan.lenderSpk },
          ],
          feeSats: "10000",
        },
        splitClose.signedBytes,
      );
      assert.equal(verifiedByFundingTx.anchorMode, "funding-tx");
      assert.equal(verifiedByFundingTx.txid, verifiedByCoin.txid);
      assert.equal(verifiedByFundingTx.wtxid, verifiedByCoin.wtxid);
      assert.equal(verifiedByFundingTx.txHex, verifiedByCoin.txHex);
      assert.deepEqual(verifiedByFundingTx.txBytes, verifiedByCoin.txBytes);

      // 3. Positive verification via browser sync verifier API
      const verifiedInBrowser = browserVerifier.verifyCooperativeClose(
        loan.archiveFrame,
        loan.offerId,
        explicitAnchor,
        splitProposal,
        splitClose.signedBytes,
      );
      assert.equal(verifiedInBrowser.txHex, splitClose.signedHex);
      assert.equal(verifiedInBrowser.txid, splitClose.unsignedTxid);
      assertCooperativeCloseBoundary(verifiedInBrowser.verificationBoundary);

      // 4. identifySpend refuses the cooperative close (joint spend requires caller-approved close terms)
      await assert.rejects(
        identifySpend(loan.archiveFrame, loan.offerId, explicitAnchor, splitClose.signedBytes),
        (err) => err instanceof HdkWasmError && err.code === "SPEND_IDENTIFICATION_FAILED",
      );

      // --- MISMATCHED PROPOSAL REFUSAL MATRIX ---

      // P1. Swapped output order (same outputs, same fee, wrong order) -> COOPERATIVE_CLOSE_FAILED
      const swappedProposal = {
        outputs: [splitOutputs[1], splitOutputs[0]],
        feeSats: 10_000n,
      };
      await assert.rejects(
        verifyCooperativeClose(
          loan.archiveFrame,
          loan.offerId,
          explicitAnchor,
          swappedProposal,
          splitClose.signedBytes,
        ),
        (err) =>
          err instanceof HdkWasmError &&
          err.code === "COOPERATIVE_CLOSE_FAILED" &&
          /unexpected close transaction/i.test(err.message),
      );

      // P2. Balanced shift of 1 sat between outputs -> COOPERATIVE_CLOSE_FAILED
      await assert.rejects(
        verifyCooperativeClose(
          loan.archiveFrame,
          loan.offerId,
          explicitAnchor,
          {
            outputs: [
              { valueSats: 6_000_001n, scriptPubkeyHex: loan.refundSpk },
              { valueSats: 3_989_999n, scriptPubkeyHex: loan.lenderSpk },
            ],
            feeSats: 10_000n,
          },
          splitClose.signedBytes,
        ),
        (err) =>
          err instanceof HdkWasmError &&
          err.code === "COOPERATIVE_CLOSE_FAILED" &&
          /unexpected close transaction/i.test(err.message),
      );

      // P3. Changed output scriptPubKey (balanced) -> COOPERATIVE_CLOSE_FAILED
      await assert.rejects(
        verifyCooperativeClose(
          loan.archiveFrame,
          loan.offerId,
          explicitAnchor,
          {
            outputs: [
              splitOutputs[0],
              { valueSats: 3_990_000n, scriptPubkeyHex: flipMiddleByteHex(loan.lenderSpk) },
            ],
            feeSats: 10_000n,
          },
          splitClose.signedBytes,
        ),
        (err) =>
          err instanceof HdkWasmError &&
          err.code === "COOPERATIVE_CLOSE_FAILED" &&
          /unexpected close transaction/i.test(err.message),
      );

      // P4. Unbalanced fee (+1 sat and -1 sat) -> COOPERATIVE_CLOSE_FAILED
      await assert.rejects(
        verifyCooperativeClose(
          loan.archiveFrame,
          loan.offerId,
          explicitAnchor,
          { outputs: splitOutputs, feeSats: 10_001n },
          splitClose.signedBytes,
        ),
        (err) =>
          err instanceof HdkWasmError &&
          err.code === "COOPERATIVE_CLOSE_FAILED" &&
          /must equal collateral/i.test(err.message),
      );
      await assert.rejects(
        verifyCooperativeClose(
          loan.archiveFrame,
          loan.offerId,
          explicitAnchor,
          { outputs: splitOutputs, feeSats: 9_999n },
          splitClose.signedBytes,
        ),
        (err) =>
          err instanceof HdkWasmError &&
          err.code === "COOPERATIVE_CLOSE_FAILED" &&
          /must equal collateral/i.test(err.message),
      );

      // P5. Zero-sat output (balanced with fee) -> COOPERATIVE_CLOSE_FAILED (HDK validate_payouts)
      await assert.rejects(
        verifyCooperativeClose(
          loan.archiveFrame,
          loan.offerId,
          explicitAnchor,
          {
            outputs: [
              { valueSats: 0n, scriptPubkeyHex: loan.refundSpk },
              { valueSats: 9_990_000n, scriptPubkeyHex: loan.lenderSpk },
            ],
            feeSats: 10_000n,
          },
          splitClose.signedBytes,
        ),
        (err) =>
          err instanceof HdkWasmError &&
          err.code === "COOPERATIVE_CLOSE_FAILED" &&
          /empty payout/i.test(err.message),
      );

      // P5b. Different output count (single balanced output) -> COOPERATIVE_CLOSE_FAILED
      await assert.rejects(
        verifyCooperativeClose(
          loan.archiveFrame,
          loan.offerId,
          explicitAnchor,
          {
            outputs: [{ valueSats: 9_990_000n, scriptPubkeyHex: loan.refundSpk }],
            feeSats: 10_000n,
          },
          splitClose.signedBytes,
        ),
        (err) =>
          err instanceof HdkWasmError &&
          err.code === "COOPERATIVE_CLOSE_FAILED" &&
          /unexpected close transaction/i.test(err.message),
      );

      // P6. Genuine signed close for alternate (swapped) proposal refused against original proposal
      const swappedClose = await executePeerCooperativeClose(
        workDir,
        "swapped",
        loan,
        swappedProposal.outputs,
        10_000n,
      );
      assert.notEqual(swappedClose.unsignedTxid, splitClose.unsignedTxid);
      await assert.rejects(
        verifyCooperativeClose(
          loan.archiveFrame,
          loan.offerId,
          explicitAnchor,
          splitProposal,
          swappedClose.signedBytes,
        ),
        (err) =>
          err instanceof HdkWasmError &&
          err.code === "COOPERATIVE_CLOSE_FAILED" &&
          /unexpected close transaction/i.test(err.message),
      );

      // --- MISMATCHED / TAMPERED WITNESS REFUSAL MATRIX ---

      // Sanity-check test helper round-trips the signed SegWit transaction byte-for-byte
      assert.deepEqual(
        mutateWitness(splitClose.signedBytes, (items) => items),
        splitClose.signedBytes,
      );

      // W1. Unsigned close draft (matching txid, empty witness) -> COOPERATIVE_CLOSE_FAILED
      await assert.rejects(
        verifyCooperativeClose(
          loan.archiveFrame,
          loan.offerId,
          explicitAnchor,
          splitProposal,
          splitClose.unsignedHex,
        ),
        (err) =>
          err instanceof HdkWasmError &&
          err.code === "COOPERATIVE_CLOSE_FAILED" &&
          /missing joint approval or proof/i.test(err.message),
      );

      // W2. 1-bit flip in lender joint signature (witness item 0) -> COOPERATIVE_CLOSE_FAILED
      const badLenderSigTx = mutateWitness(splitClose.signedBytes, (items) => {
        items[0] = flipMiddleByte(items[0]);
      });
      await assert.rejects(
        verifyCooperativeClose(
          loan.archiveFrame,
          loan.offerId,
          explicitAnchor,
          splitProposal,
          badLenderSigTx,
        ),
        (err) =>
          err instanceof HdkWasmError &&
          err.code === "COOPERATIVE_CLOSE_FAILED" &&
          /invalid SHRINCS signature/i.test(err.message),
      );

      // W3. 1-bit flip in borrower joint signature (witness item 1) -> COOPERATIVE_CLOSE_FAILED
      const badBorrowerSigTx = mutateWitness(splitClose.signedBytes, (items) => {
        items[1] = flipMiddleByte(items[1]);
      });
      await assert.rejects(
        verifyCooperativeClose(
          loan.archiveFrame,
          loan.offerId,
          explicitAnchor,
          splitProposal,
          badBorrowerSigTx,
        ),
        (err) =>
          err instanceof HdkWasmError &&
          err.code === "COOPERATIVE_CLOSE_FAILED" &&
          /invalid SHRINCS signature/i.test(err.message),
      );

      // W4. Bad trailing SIGHASH_ALL byte on witness item 0 -> COOPERATIVE_CLOSE_FAILED
      const badSighashTx = mutateWitness(splitClose.signedBytes, (items) => {
        items[0][items[0].length - 1] = 0x02;
      });
      await assert.rejects(
        verifyCooperativeClose(
          loan.archiveFrame,
          loan.offerId,
          explicitAnchor,
          splitProposal,
          badSighashTx,
        ),
        (err) =>
          err instanceof HdkWasmError &&
          err.code === "COOPERATIVE_CLOSE_FAILED" &&
          /SIGHASH_ALL/i.test(err.message),
      );

      // W5. Swapped lender/borrower signatures in witness -> COOPERATIVE_CLOSE_FAILED
      const swappedSigsTx = mutateWitness(splitClose.signedBytes, (items) => [
        items[1],
        items[0],
        items[2],
        items[3],
      ]);
      await assert.rejects(
        verifyCooperativeClose(
          loan.archiveFrame,
          loan.offerId,
          explicitAnchor,
          splitProposal,
          swappedSigsTx,
        ),
        (err) =>
          err instanceof HdkWasmError &&
          err.code === "COOPERATIVE_CLOSE_FAILED" &&
          /invalid SHRINCS signature/i.test(err.message),
      );

      // W6. Duplicate borrower signature in both slots -> COOPERATIVE_CLOSE_FAILED
      const dupSigTx = mutateWitness(splitClose.signedBytes, (items) => [
        items[1],
        items[1],
        items[2],
        items[3],
      ]);
      await assert.rejects(
        verifyCooperativeClose(
          loan.archiveFrame,
          loan.offerId,
          explicitAnchor,
          splitProposal,
          dupSigTx,
        ),
        (err) =>
          err instanceof HdkWasmError &&
          err.code === "COOPERATIVE_CLOSE_FAILED" &&
          /invalid SHRINCS signature/i.test(err.message),
      );

      // W7. 1-bit flip in joint leaf script (witness item 2) -> COOPERATIVE_CLOSE_FAILED
      const badScriptTx = mutateWitness(splitClose.signedBytes, (items) => {
        items[2] = flipMiddleByte(items[2]);
      });
      await assert.rejects(
        verifyCooperativeClose(
          loan.archiveFrame,
          loan.offerId,
          explicitAnchor,
          splitProposal,
          badScriptTx,
        ),
        (err) =>
          err instanceof HdkWasmError &&
          err.code === "COOPERATIVE_CLOSE_FAILED" &&
          /wrong joint witness/i.test(err.message),
      );

      // W8. 1-bit flip in P2MR control block (witness item 3) -> COOPERATIVE_CLOSE_FAILED
      const badControlTx = mutateWitness(splitClose.signedBytes, (items) => {
        items[3] = flipMiddleByte(items[3]);
      });
      await assert.rejects(
        verifyCooperativeClose(
          loan.archiveFrame,
          loan.offerId,
          explicitAnchor,
          splitProposal,
          badControlTx,
        ),
        (err) =>
          err instanceof HdkWasmError &&
          err.code === "COOPERATIVE_CLOSE_FAILED" &&
          /wrong joint witness/i.test(err.message),
      );

      // W9. Extra witness stack item appended (same txid, 5 witness items) and missing witness item (3 items) -> COOPERATIVE_CLOSE_FAILED
      const extraWitTx = mutateWitness(splitClose.signedBytes, (items) => [
        ...items,
        new Uint8Array([0x01]),
      ]);
      await assert.rejects(
        verifyCooperativeClose(
          loan.archiveFrame,
          loan.offerId,
          explicitAnchor,
          splitProposal,
          extraWitTx,
        ),
        (err) =>
          err instanceof HdkWasmError &&
          err.code === "COOPERATIVE_CLOSE_FAILED" &&
          /missing joint approval or proof/i.test(err.message),
      );
      const truncatedWitTx = mutateWitness(splitClose.signedBytes, (items) => items.slice(0, 3));
      await assert.rejects(
        verifyCooperativeClose(
          loan.archiveFrame,
          loan.offerId,
          explicitAnchor,
          splitProposal,
          truncatedWitTx,
        ),
        (err) =>
          err instanceof HdkWasmError &&
          err.code === "COOPERATIVE_CLOSE_FAILED" &&
          /missing joint approval or proof/i.test(err.message),
      );

      // W9b. Non-zero lock_time on signed close transaction -> COOPERATIVE_CLOSE_FAILED
      const nonZeroLockTimeTx = new Uint8Array(splitClose.signedBytes);
      nonZeroLockTimeTx[nonZeroLockTimeTx.byteLength - 4] = 0x01;
      await assert.rejects(
        verifyCooperativeClose(
          loan.archiveFrame,
          loan.offerId,
          explicitAnchor,
          splitProposal,
          nonZeroLockTimeTx,
        ),
        (err) =>
          err instanceof HdkWasmError &&
          err.code === "COOPERATIVE_CLOSE_FAILED" &&
          /unexpected close transaction/i.test(err.message),
      );

      // W10. Pre-signed archived oracle exit sharing the EXACT SAME txid is refused as a cooperative close,
      // while a genuine mutually signed cooperative close with those exact same outputs is accepted.
      const repayProposal = {
        outputs: loan.outcomes.repay.map((o) => ({
          valueSats: BigInt(o.value),
          scriptPubkeyHex: o.script_pubkey,
        })),
        feeSats: 10_000n,
      };
      const repayReceipt = runBin(oracleBin, [
        "decide",
        loan.oracleDir,
        loan.eventHex,
        "--label",
        "repay",
      ]);
      const archivedRepayExit = await settleContract(
        loan.archiveFrame,
        loan.offerId,
        explicitAnchor,
        repayReceipt,
      );
      const repayClose = await executePeerCooperativeClose(
        workDir,
        "repay-close",
        loan,
        repayProposal.outputs,
        repayProposal.feeSats,
      );
      assert.equal(
        repayClose.unsignedTxid,
        archivedRepayExit.txid,
        "repay cooperative close and archived repay exit must share the exact same txid",
      );
      await assert.rejects(
        verifyCooperativeClose(
          loan.archiveFrame,
          loan.offerId,
          explicitAnchor,
          repayProposal,
          archivedRepayExit.txBytes,
        ),
        (err) => err instanceof HdkWasmError && err.code === "COOPERATIVE_CLOSE_FAILED",
      );
      const verifiedRepayClose = await verifyCooperativeClose(
        loan.archiveFrame,
        loan.offerId,
        explicitAnchor,
        repayProposal,
        repayClose.signedBytes,
      );
      assert.equal(verifiedRepayClose.txid, archivedRepayExit.txid);
      assert.notEqual(verifiedRepayClose.wtxid, archivedRepayExit.wtxid);

      // --- PINNED OFFER ID, EXTERNAL ANCHOR, ARCHIVE & TX DECODE REFUSALS ---

      // Wrong pinned Offer ID -> WIRE_DECODE_FAILED
      await assert.rejects(
        verifyCooperativeClose(
          loan.archiveFrame,
          flipFirstByteHex(loan.offerId),
          explicitAnchor,
          splitProposal,
          splitClose.signedBytes,
        ),
        (err) => err instanceof HdkWasmError && err.code === "WIRE_DECODE_FAILED",
      );

      // Raw unframed archive JSON -> WIRE_DECODE_FAILED (VerifiedContract::restore_pinned rejects unframed JSON)
      const unframedArchiveJson = new TextEncoder().encode(JSON.stringify(loan.archiveObj));
      await assert.rejects(
        verifyCooperativeClose(
          unframedArchiveJson,
          loan.offerId,
          explicitAnchor,
          splitProposal,
          splitClose.signedBytes,
        ),
        (err) => err instanceof HdkWasmError && err.code === "WIRE_DECODE_FAILED",
      );

      // Mismatched external coin anchor (outpoint, value, scriptPubKey, modified fundingTx) -> RECOVERY_MISMATCH
      await assert.rejects(
        verifyCooperativeClose(
          loan.archiveFrame,
          loan.offerId,
          {
            ...explicitAnchor,
            outpoint: `${flipFirstByteHex(inspectedFunding.collateralOutpoint.txid)}:0`,
          },
          splitProposal,
          splitClose.signedBytes,
        ),
        (err) => err instanceof HdkWasmError && err.code === "RECOVERY_MISMATCH",
      );
      await assert.rejects(
        verifyCooperativeClose(
          loan.archiveFrame,
          loan.offerId,
          { ...explicitAnchor, valueSats: explicitAnchor.valueSats - 1n },
          splitProposal,
          splitClose.signedBytes,
        ),
        (err) => err instanceof HdkWasmError && err.code === "RECOVERY_MISMATCH",
      );
      await assert.rejects(
        verifyCooperativeClose(
          loan.archiveFrame,
          loan.offerId,
          { ...explicitAnchor, scriptPubkeyHex: flipMiddleByteHex(explicitAnchor.scriptPubkeyHex) },
          splitProposal,
          splitClose.signedBytes,
        ),
        (err) => err instanceof HdkWasmError && err.code === "RECOVERY_MISMATCH",
      );
      const badFundingBytes = hexToBytes(loan.fundingHex);
      badFundingBytes[badFundingBytes.length - 1] ^= 0x01;
      await assert.rejects(
        verifyCooperativeClose(
          loan.archiveFrame,
          loan.offerId,
          { fundingTx: badFundingBytes },
          splitProposal,
          splitClose.signedBytes,
        ),
        (err) => err instanceof HdkWasmError && err.code === "RECOVERY_MISMATCH",
      );

      // Tampered archive exit signature -> VERIFICATION_FAILED
      const badArchiveObj = structuredClone(loan.archiveObj);
      badArchiveObj.sign.borrower[0] = flipMiddleByteHex(badArchiveObj.sign.borrower[0]);
      const badArchiveFrame = wireEncode("archive", badArchiveObj);
      await assert.rejects(
        verifyCooperativeClose(
          badArchiveFrame,
          loan.offerId,
          explicitAnchor,
          splitProposal,
          splitClose.signedBytes,
        ),
        (err) => err instanceof HdkWasmError && err.code === "VERIFICATION_FAILED",
      );

      // Trailing byte on signed close tx -> TX_DECODE_FAILED
      const withTrailingByte = new Uint8Array(splitClose.signedBytes.byteLength + 1);
      withTrailingByte.set(splitClose.signedBytes, 0);
      withTrailingByte[splitClose.signedBytes.byteLength] = 0x00;
      await assert.rejects(
        verifyCooperativeClose(
          loan.archiveFrame,
          loan.offerId,
          explicitAnchor,
          splitProposal,
          withTrailingByte,
        ),
        (err) => err instanceof HdkWasmError && err.code === "TX_DECODE_FAILED",
      );
    } finally {
      rmSync(workDir, { recursive: true, force: true });
    }
  }
});
