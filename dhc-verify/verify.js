// All transcript cryptography and transaction reconstruction run in HDK's Rust verifier.
// The local policy is independent of the transcript, including its embedded offer ID.
import {
  parseFrameHeader,
  restoreExchangeTranscript,
  parseExchangePinsJson,
  MAX_EXCHANGE_TRANSCRIPT_SIZE,
  decodeOffer,
  decodeArchive,
  encodeFrame,
  MAX_FRAME_SIZE,
} from "../hdk-js/dist/index.js";
import { checkAnnouncements } from "./oracle.js";
import { compare, destinations } from "./comparison.js";
import { readRecord } from "./json.js";
import { inspectEvidence } from "./evidence.js";
import {
  TARGETS,
  HASHSTONE_LIMITS,
  parseTarget,
  checkContractProfile,
  targetReport,
} from "./target.js";
export { MAX_FRAME_SIZE, MAX_EXCHANGE_TRANSCRIPT_SIZE, TARGETS };
export const PINS_LIMIT = 64 * 1024;

export const required = [
  "oracleKeys",
  "threshold",
  "eventId",
  "lockedSats",
  "exitFeeSats",
  "offerId",
];
const extra = ["profile", "bits", "parties", "funding", "exits"];
export const limits =
  "Experimental regtest only. No chain, wallet ownership, continued backup availability, event truth or loan servicing checks. Funding witnesses are checked only in signed funding mode.";

function requireTrue(ok, message) {
  if (!ok) throw new Error(message);
}

// All monetary policy fields are decimal strings, never JSON numbers.
function readPolicy(bytes) {
  const p = readRecord(bytes);
  requireTrue(
    p !== null && typeof p === "object" && !Array.isArray(p),
    "Expected a JSON policy object.",
  );
  for (const field of Object.keys(p)) {
    requireTrue([...required, ...extra, "dlc"].includes(field), "Unknown expectation: " + field);
  }
  if (Object.hasOwn(p, "oracleKeys")) {
    requireTrue(
      Array.isArray(p.oracleKeys) &&
        p.oracleKeys.length > 0 &&
        p.oracleKeys.length <= 16 &&
        p.oracleKeys.every((k) => typeof k === "string" && /^[0-9a-f]{96}$/.test(k)) &&
        new Set(p.oracleKeys).size === p.oracleKeys.length,
      "Provide the exact list of distinct 48-byte SHRINCS oracle keys in lowercase hex.",
    );
  }
  if (Object.hasOwn(p, "threshold"))
    requireTrue(
      Number.isInteger(p.threshold) &&
        p.threshold >= 1 &&
        p.threshold <= (p.oracleKeys?.length ?? 16),
      "Invalid expected oracle threshold.",
    );
  for (const field of ["eventId", "offerId"]) {
    if (Object.hasOwn(p, field))
      requireTrue(
        typeof p[field] === "string" && /^[0-9a-f]{64}$/.test(p[field]),
        field + " must be 64 lowercase hex characters.",
      );
  }
  for (const field of ["lockedSats", "exitFeeSats"]) {
    if (Object.hasOwn(p, field))
      requireTrue(
        typeof p[field] === "string" && /^(0|[1-9][0-9]*)$/.test(p[field]),
        field + " must be a decimal string in sats.",
      );
  }
  if (Object.hasOwn(p, "dlc")) {
    const d = p.dlc;
    requireTrue(
      d && Object.keys(d).length === 2 &&
        typeof d.contract_id === "string" && /^[0-9a-f]{64}$/.test(d.contract_id) &&
        Array.isArray(d.keys) && d.keys.length === 2 &&
        d.keys.every((k) => typeof k === "string" && /^0[23][0-9a-f]{64}$/.test(k)) &&
        d.keys[0] < d.keys[1],
      "Expected the DLC contract_id and two distinct sorted compressed funding keys.",
    );
  }
  return p;
}

function output(o) {
  return { sats: String(o.value), script: o.script_pubkey };
}
function coin(input) {
  return { outpoint: input.outpoint, ...output(input.output) };
}
function fundingPlan({ terms, funding }) {
  if (funding)
    return {
      inputs: funding.inputs.map(coin),
      change: funding.change.map(output),
      feeSats: String(funding.fee_sats),
    };
  const inputs = [{ outpoint: terms.source, sats: null, script: null }];
  if (terms.reserve) inputs.push(coin(terms.reserve));
  return { inputs, change: [], feeSats: null };
}

export async function review(verifier, frames, expected = "{}", options = {}) {
  const target = parseTarget(options.target);
  const policy = readPolicy(expected);
  let exchange = null;
  if (options.exchange !== undefined || options.pins !== undefined) {
    requireTrue(
      !frames.length,
      "Choose either an exchange transcript or individual message files.",
    );
    requireTrue(
      options.exchange instanceof Uint8Array && options.pins instanceof Uint8Array,
      "An exchange requires both the HDKX transcript and separately trusted local pins.",
    );
    const local = parseExchangePinsJson(options.pins, { maxBytes: PINS_LIMIT });
    const saved = await restoreExchangeTranscript(options.exchange, local, { verifier });
    // Pins authenticate the local exchange state. They do not replace independent
    // oracle or payout expectations or establish that this is the latest version.
    const status = saved.status;
    frames = [saved.frame("offer")];
    if (status.hasAcceptSlot) frames.push(saved.frame("accept"));
    if (status.hasSignSlot) frames.push(saved.frame("sign"));
    if (status.hasBorrowerAckSlot) frames.push(saved.frame("borrower-ack"));
    if (status.hasLenderAckSlot) frames.push(saved.frame("lender-ack"));
    exchange = {
      ...status,
      transcriptSha256: saved.transcriptSha256Hex,
      rollbackProtection: false,
    };
  }
  requireTrue(
    frames.length >= 1 && frames.length <= 5,
    "Supply an archive or Offer with optional Accept and Sign, plus up to two backup acknowledgments.",
  );
  const messages = new Map(),
    acks = [];
  for (const input of frames) {
    requireTrue(
      input instanceof Uint8Array && input.length <= MAX_FRAME_SIZE,
      "Invalid file or file over 4 MiB.",
    );
    const bytes = new Uint8Array(input);
    const { kind } = parseFrameHeader(bytes);
    if (kind === "ack") {
      requireTrue(acks.length < 2, "At most two backup acknowledgments can be supplied.");
      acks.push(bytes);
      continue;
    }
    requireTrue(!messages.has(kind), "Duplicate " + kind + " message.");
    messages.set(kind, bytes);
  }
  const archive = messages.get("archive"),
    accept = messages.get("accept"),
    sign = messages.get("sign");
  let frame = messages.get("offer"),
    offer;
  if (archive) {
    requireTrue(messages.size === 1, "Use a single archive without other messages.");
    // The header is used only for structural consistency. Its ID has no authority.
    ({ offer } = await decodeArchive(archive, parseFrameHeader(archive).offerIdHex));
    frame = await encodeFrame("offer", offer);
  } else {
    requireTrue(frame && (!sign || accept), "Use Offer, Offer + Accept, or Offer + Accept + Sign.");
    offer = await decodeOffer(frame);
  }
  const v = verifier.verifyOffer(frame);
  let contract;
  if (archive) contract = verifier.verifyArchive(archive, v.offerId);
  else if (sign) contract = verifier.verifySign(frame, accept, sign, v.offerId);
  else if (accept) verifier.verifyAccept(frame, accept, v.offerId);
  checkContractProfile(target, v.profile, "contract");

  const evidence = await inspectEvidence(
    verifier,
    { contract, archive, offer, accept, sign, acks, id: v.offerId, verifiedOffer: v },
    { ...options, target },
  );
  const { oracleKeys, threshold, bits } = v.oraclePolicy;
  const actual = {
    oracleKeys,
    threshold,
    eventId: v.eventId,
    lockedSats: String(v.lockedSats),
    exitFeeSats: String(v.exitFeeSats),
    offerId: v.offerId,
    profile: v.profile,
    bits,
    parties: v.parties,
    funding: fundingPlan(offer),
    ...(v.dlc ? { dlc: v.dlc } : {}),
    exits: v.exits.map(({ kind, label, lockTime, outputs }) => ({
      kind,
      label,
      lockTime,
      outputs: outputs.map((o) => ({ sats: String(o.valueSats), script: o.scriptPubkeyHex })),
    })),
  };
  const checked = [...required, ...extra, "dlc"].filter((k) => Object.hasOwn(policy, k));
  const { mismatches, differences } = compare(policy, actual, checked);
  const announcements = await checkAnnouncements(offer, policy, mismatches, options);
  if (announcements) evidence.announcements = announcements;
  const { addresses, payoutCheck } = destinations(
    verifier,
    actual,
    v.collateralOutput.scriptPubkeyHex,
    evidence.settlement,
    options,
  );
  if (payoutCheck && !payoutCheck.matched) mismatches.push("payout");
  const unreferenced = extra.filter((k) => !checked.includes(k));
  const missing = required.filter((k) => !checked.includes(k));
  if (options.requireTerms || offer.timestamps) missing.push(...unreferenced);
  if (v.dlc && !checked.includes("dlc")) missing.push("dlc");
  const signatures = {
    oracle: true,
    lender: Boolean(archive || accept),
    borrower: Boolean(archive || sign),
  };
  const pendingBackups = evidence.backups.required && acks.length !== 2;
  let reportLimits = limits;
  if (v.dlc) {
    reportLimits +=
      " DLC terms are compared with your local reference. Authenticate the old messages with DDK and verify the previous coin independently.";
  }
  if (target) reportLimits += " " + HASHSTONE_LIMITS;
  return {
    verdict: mismatches.length
      ? "mismatch"
      : missing.length || !signatures.borrower || pendingBackups
        ? "incomplete"
        : "match",
    target: targetReport(
      target,
      options.previous?.length ?? 0,
      evidence.funding?.witnessesVerified,
    ),
    signatures,
    exchange,
    evidence,
    checked,
    unreferenced,
    differences,
    addresses,
    payoutCheck,
    mismatches,
    missing,
    expected: policy,
    actual,
    stage: archive
      ? "Archive"
      : sign
        ? "Offer + Accept + Sign"
        : accept
          ? "Offer + Accept"
          : "Offer",
    collateralOutpoint: v.collateralOutpoint.outpoint,
    collateralScript: v.collateralOutput.scriptPubkeyHex,
    exitTxids: v.exits.map((e) => e.unsignedTxid),
    limits: reportLimits,
  };
}
