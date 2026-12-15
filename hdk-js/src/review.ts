import {
  bytesToHex,
  compareUtf8,
  concatBytes,
  EMPTY_SHA256_HEX,
  equalBytes,
  hexToBytes,
  sha256,
  utf8EncodeStrict,
} from "./bytes.js";
import { serializeCanonicalMessageBytes } from "./json.js";
import {
  normalizeAccept,
  normalizeArchive,
  normalizeBackupAck,
  normalizeDigestInput,
  normalizeOffer,
  normalizeSign,
  parseOutpoint,
} from "./schema.js";
import { inspectShrincsSignature } from "./shrincs.js";
import type {
  Accept,
  AcceptInput,
  Announcement,
  Archive,
  ArchiveInput,
  ArchiveReview,
  BackupAck,
  BackupAckInput,
  BackupAckPairReview,
  BackupAckReview,
  Digest,
  DigestInput,
  ExitBatchReview,
  NumericInterval,
  Offer,
  OfferInput,
  OfferReview,
  Output,
  ReviewedFundingPlan,
  ReviewedOracle,
  ReviewedOutcome,
  ReviewedOutput,
  ReviewedReserve,
  ReviewedTimeout,
  ReviewIssue,
  Role,
  ScriptType,
  ShrincsSignatureInfo,
  Sign,
  SignInput,
  VerificationBoundary,
} from "./types.js";
import {
  BACKUP_ACK_CONTEXT,
  computeArchiveSha256,
  computeOfferId,
  HDK_FRAME_PREFIX,
  HEADER_SIZE,
  MAX_FRAME_SIZE,
  MAX_PAYLOAD_SIZE,
  WIRE_KIND_CODES,
} from "./wire.js";

/** Maximum Bitcoin money supply in satoshis (`bitcoin::Amount::MAX_MONEY`). */
export const MAX_MONEY_SATS = 2_100_000_000_000_000n;

/** Maximum block-height locktime (`absolute::LockTime::from_height`). */
export const LOCKTIME_HEIGHT_MAX = 499_999_999;

export const MAX_ORACLES = 16;
export const MAX_NUMERIC_BITS = 63;
export const MAX_NUMERIC_WITNESS_ITEMS = 208;

const BINARY_PREFIX_RE = /^[01]+$/;

export function makeVerificationBoundary(verified: readonly string[]): VerificationBoundary {
  return {
    verified,
    notVerified: {
      shrincsSignatures: false,
      bitcoinChainState: false,
      keyAuthentication: false,
      notes: [
        "SHRINCS cryptographic signatures (announcements, exit batches, backup acks) are NOT verified; only hex syntax, batch counts, and SHRINCS v0.2.0 byte-length/mode framing are checked.",
        "Bitcoin chain state (UTXO existence, confirmations, unspent status, funding txid/P2MR script derivation, dust limits, relay fees, and timelock height maturity) is NOT verified.",
        "Counterparty and oracle public keys must be authenticated out-of-band before approving an Offer ID.",
      ],
    },
  };
}

export function classifyScriptPubkey(scriptHex: string): {
  readonly byteLength: number;
  readonly scriptType: ScriptType;
  readonly isWitnessProgram: boolean;
  readonly isSupportedFundingInputScript: boolean;
} {
  const bytes = hexToBytes(scriptHex);
  const len = bytes.byteLength;
  if (len === 0) {
    return {
      byteLength: 0,
      scriptType: "empty",
      isWitnessProgram: false,
      isSupportedFundingInputScript: false,
    };
  }
  const op0 = bytes[0]!;
  const isWitnessVersion = op0 === 0x00 || (op0 >= 0x51 && op0 <= 0x60);
  const isWitnessProgram =
    len >= 4 && len <= 42 && isWitnessVersion && bytes[1] === len - 2;

  if (len === 22 && op0 === 0x00 && bytes[1] === 0x14) {
    return {
      byteLength: len,
      scriptType: "p2wpkh",
      isWitnessProgram: true,
      isSupportedFundingInputScript: true,
    };
  }
  if (len === 34 && op0 === 0x00 && bytes[1] === 0x20) {
    return {
      byteLength: len,
      scriptType: "p2wsh",
      isWitnessProgram: true,
      isSupportedFundingInputScript: false,
    };
  }
  if (len === 34 && op0 === 0x51 && bytes[1] === 0x20) {
    return {
      byteLength: len,
      scriptType: "p2tr",
      isWitnessProgram: true,
      isSupportedFundingInputScript: true,
    };
  }
  if (len === 34 && op0 === 0x52 && bytes[1] === 0x20) {
    return {
      byteLength: len,
      scriptType: "p2mr",
      isWitnessProgram: true,
      isSupportedFundingInputScript: true,
    };
  }
  if (isWitnessProgram) {
    return {
      byteLength: len,
      scriptType: "witness-other",
      isWitnessProgram: true,
      isSupportedFundingInputScript: false,
    };
  }
  return {
    byteLength: len,
    scriptType: "non-witness",
    isWitnessProgram: false,
    isSupportedFundingInputScript: false,
  };
}

/** Build the canonical HDK numeric digit commitment label `hdk-bit-v1/<bits>/<index>/<bit>`. */
export function numericDigitLabel(bits: number, index: number, bit: "0" | "1"): string {
  return `hdk-bit-v1/${bits}/${index}/${bit}`;
}

/** Generate all `2 * bits` expected numeric commitment labels sorted in ascending UTF-8 byte order. */
export function expectedNumericCommitmentLabels(bits: number): string[] {
  const labels: string[] = [];
  for (let i = 0; i < bits; i++) {
    labels.push(numericDigitLabel(bits, i, "0"));
    labels.push(numericDigitLabel(bits, i, "1"));
  }
  labels.sort(compareUtf8);
  return labels;
}

/** Return the ordered list of `(key, announcement)` entries for an Offer (index 0 is primary). */
export function getOfferOracles(
  offer: Offer,
): readonly { readonly index: number; readonly isPrimary: boolean; readonly key: string; readonly announcement: Announcement }[] {
  const out: {
    readonly index: number;
    readonly isPrimary: boolean;
    readonly key: string;
    readonly announcement: Announcement;
  }[] = [
    {
      index: 0,
      isPrimary: true,
      key: offer.terms.oracle,
      announcement: offer.announcement,
    },
  ];
  if (offer.policy !== undefined) {
    for (let i = 0; i < offer.policy.additional.length; i++) {
      const [key, announcement] = offer.policy.additional[i]!;
      out.push({
        index: i + 1,
        isPrimary: false,
        key,
        announcement,
      });
    }
  }
  return out;
}

/** Number of pre-signed exit transactions required from each party (outcomes + optional timeout). */
export function getExitCount(offer: Offer): number {
  return offer.terms.outcomes.size + (offer.terms.timeout !== null || offer.timestamps ? 1 : 0);
}

/** Build the exact 65-byte BackupAck signing preimage `[roleByte, ...offerId, ...archiveSha256]`. */
export function buildBackupAckPreimage(
  role: Role,
  offerId: DigestInput,
  archiveSha256: DigestInput,
): Uint8Array {
  const idBytes = normalizeDigestInput(offerId, "offerId");
  const hashBytes = normalizeDigestInput(archiveSha256, "archiveSha256");
  const preimage = new Uint8Array(65);
  preimage[0] = role === "borrower" ? 0 : 1;
  preimage.set(idBytes, 1);
  preimage.set(hashBytes, 33);
  return preimage;
}

function reviewOutputs(
  outputs: readonly Output[],
  path: string,
  lockedSats: bigint,
  exitFeeSats: bigint,
  issues: ReviewIssue[],
): {
  readonly reviewed: readonly ReviewedOutput[];
  readonly totalPayoutSats: bigint;
  readonly feeSats: bigint;
  readonly payoutsByScript: ReadonlyMap<string, bigint>;
} {
  if (outputs.length === 0) {
    issues.push({
      code: "EMPTY_EXIT_OUTPUTS",
      path,
      message: "Exit transaction must have at least one output",
    });
  }

  let totalPayoutSats = 0n;
  const payoutsByScript = new Map<string, bigint>();
  const reviewed: ReviewedOutput[] = [];

  for (let i = 0; i < outputs.length; i++) {
    const out = outputs[i]!;
    const outPath = `${path}[${i}]`;
    const classified = classifyScriptPubkey(out.script_pubkey);
    if (out.value === 0n) {
      issues.push({
        code: "ZERO_OUTPUT_VALUE",
        path: `${outPath}.value`,
        message: "Exit output value must be greater than zero",
      });
    }
    if (classified.byteLength === 0) {
      issues.push({
        code: "EMPTY_SCRIPT_PUBKEY",
        path: `${outPath}.script_pubkey`,
        message: "Exit output script_pubkey must not be empty",
      });
    }
    totalPayoutSats += out.value;
    payoutsByScript.set(
      out.script_pubkey,
      (payoutsByScript.get(out.script_pubkey) ?? 0n) + out.value,
    );
    reviewed.push({
      index: i,
      value: out.value,
      scriptPubkey: out.script_pubkey,
      scriptByteLength: classified.byteLength,
      scriptType: classified.scriptType,
    });
  }

  if (totalPayoutSats + exitFeeSats !== lockedSats) {
    issues.push({
      code: "EXIT_VALUE_MISMATCH",
      path,
      message: `Exit payouts (${totalPayoutSats.toString(10)}) + exit_fee_sats (${exitFeeSats.toString(10)}) != locked_sats (${lockedSats.toString(10)})`,
    });
  }

  return {
    reviewed,
    totalPayoutSats,
    feeSats: lockedSats - totalPayoutSats,
    payoutsByScript,
  };
}

function validateNumericPrefixCover(
  bits: number,
  labels: readonly string[],
  issues: ReviewIssue[],
): {
  readonly intervals: ReadonlyMap<string, NumericInterval>;
  readonly longestPrefix: number;
} {
  const intervals = new Map<string, NumericInterval>();
  let longestPrefix = 0;
  const end = 1n << BigInt(bits);
  let cursor = 0n;
  let coverValidSoFar = true;

  for (const label of labels) {
    if (label.length === 0 || label.length > bits || !BINARY_PREFIX_RE.test(label)) {
      issues.push({
        code: "INVALID_NUMERIC_PREFIX",
        path: `$.terms.outcomes[${JSON.stringify(label)}]`,
        message: `Numeric outcome label must be a 1..${bits} bit binary string`,
      });
      coverValidSoFar = false;
      continue;
    }
    if (label.length > longestPrefix) {
      longestPrefix = label.length;
    }
    const width = BigInt(bits - label.length);
    const start = BigInt(`0b${label}`) << width;
    const span = 1n << width;
    const rangeEnd = start + span - 1n;
    intervals.set(label, {
      start,
      end: rangeEnd,
      prefixBits: label.length,
    });
    if (coverValidSoFar) {
      if (start !== cursor) {
        issues.push({
          code: "INVALID_NUMERIC_PREFIX_COVER",
          path: `$.terms.outcomes[${JSON.stringify(label)}]`,
          message: `Numeric prefix cover has a gap or overlap at '${label}' (expected start ${cursor.toString(10)}, got ${start.toString(10)})`,
        });
        coverValidSoFar = false;
      } else {
        cursor += span;
      }
    }
  }

  if (coverValidSoFar && cursor !== end) {
    issues.push({
      code: "INCOMPLETE_NUMERIC_PREFIX_COVER",
      path: "$.terms.outcomes",
      message: `Numeric prefix cover ends at ${cursor.toString(10)}, expected ${end.toString(10)} (2^${bits})`,
    });
  }

  return { intervals, longestPrefix };
}

/**
 * Inspect an HDK v1 Offer for exact funding, exit payouts, quorum, timeouts, fees,
 * oracle commitments, and structural/economic validity.
 *
 * Does NOT cryptographically verify SHRINCS signatures or Bitcoin chain state.
 */
export async function reviewOffer(offerInput: Offer | OfferInput): Promise<OfferReview> {
  const offer = normalizeOffer(offerInput);
  const offerId = await computeOfferId(offer);
  const offerIdHex = bytesToHex(offerId);
  const issues: ReviewIssue[] = [];

  const { terms, borrower, lender } = offer;

  if (offer.dlc) {
    const [a, b] = offer.dlc.keys;
    const script = hexToBytes(`5221${a}21${b}52ae`);
    const expected = "0020" + bytesToHex(await sha256(script));
    if (!offer.timestamps || offer.policy?.bits != null ||
        offer.funding?.inputs[0]?.output.script_pubkey !== expected) {
      issues.push({
        code: "INVALID_DLC_SOURCE",
        path: "$.dlc",
        message: "Expected timestamped named exits and the exact 2-of-2 DLC funding input",
      });
    }
  }

  // 1. Key separation across parties and all oracles
  const seenKeys = new Map<string, string>();
  const registerKey = (key: string, path: string): void => {
    const existing = seenKeys.get(key);
    if (existing !== undefined) {
      issues.push({
        code: "DUPLICATE_KEY",
        path,
        message: `Key duplicates ${existing}; all party and oracle keys must be distinct`,
      });
    } else {
      seenKeys.set(key, path);
    }
  };
  registerKey(terms.oracle, "$.terms.oracle");
  registerKey(borrower.exits, "$.borrower.exits");
  registerKey(lender.exits, "$.lender.exits");
  registerKey(borrower.joint, "$.borrower.joint");
  registerKey(lender.joint, "$.lender.joint");
  if (offer.policy !== undefined) {
    for (let i = 0; i < offer.policy.additional.length; i++) {
      registerKey(offer.policy.additional[i]![0], `$.policy.additional[${i}][0]`);
    }
  }

  // 2. Source outpoint and optional reserve
  const source = parseOutpoint(terms.source, "$.terms.source");
  if (source.isNull) {
    issues.push({
      code: "NULL_SOURCE_OUTPOINT",
      path: "$.terms.source",
      message: "Funding source outpoint must not be null",
    });
  }

  let reviewedReserve: ReviewedReserve | null = null;
  if (terms.reserve !== undefined) {
    const reserveOutpoint = parseOutpoint(terms.reserve.outpoint, "$.terms.reserve.outpoint");
    if (reserveOutpoint.isNull) {
      issues.push({
        code: "NULL_RESERVE_OUTPOINT",
        path: "$.terms.reserve.outpoint",
        message: "Reserve outpoint must not be null",
      });
    }
    if (reserveOutpoint.outpoint === source.outpoint) {
      issues.push({
        code: "DUPLICATE_RESERVE_OUTPOINT",
        path: "$.terms.reserve.outpoint",
        message: "Reserve outpoint must differ from terms.source",
      });
    }
    const classified = classifyScriptPubkey(terms.reserve.output.script_pubkey);
    if (!classified.isWitnessProgram) {
      issues.push({
        code: "INVALID_RESERVE_SCRIPT",
        path: "$.terms.reserve.output.script_pubkey",
        message: "Reserve output must be a native witness program",
      });
    }
    if (terms.reserve.output.value === 0n || terms.reserve.output.value > MAX_MONEY_SATS) {
      issues.push({
        code: "INVALID_RESERVE_VALUE",
        path: "$.terms.reserve.output.value",
        message: "Reserve output value must be in 1..MAX_MONEY satoshis",
      });
    }
    reviewedReserve = {
      outpoint: reserveOutpoint,
      output: {
        index: 0,
        value: terms.reserve.output.value,
        scriptPubkey: terms.reserve.output.script_pubkey,
        scriptByteLength: classified.byteLength,
        scriptType: classified.scriptType,
      },
    };
  }

  // 3. Collateral and exit fee bounds
  if (terms.locked_sats > MAX_MONEY_SATS) {
    issues.push({
      code: "LOCKED_SATS_EXCEEDS_MAX_MONEY",
      path: "$.terms.locked_sats",
      message: `locked_sats (${terms.locked_sats.toString(10)}) exceeds MAX_MONEY (${MAX_MONEY_SATS.toString(10)})`,
    });
  }
  if (terms.exit_fee_sats >= terms.locked_sats) {
    issues.push({
      code: "INVALID_EXIT_FEE",
      path: "$.terms.exit_fee_sats",
      message: `exit_fee_sats (${terms.exit_fee_sats.toString(10)}) must be strictly less than locked_sats (${terms.locked_sats.toString(10)})`,
    });
  }

  // 4. Optional explicit funding plan
  let reviewedPlan: ReviewedFundingPlan | null = null;
  if (offer.funding !== undefined) {
    if (terms.reserve !== undefined) {
      issues.push({
        code: "CONFLICTING_RESERVE_AND_FUNDING",
        path: "$.funding",
        message: "Offer cannot specify both terms.reserve and an explicit funding plan",
      });
    }
    if (
      offer.funding.inputs.length === 0 ||
      offer.funding.inputs[0]!.outpoint !== source.outpoint
    ) {
      issues.push({
        code: "FUNDING_FIRST_INPUT_MISMATCH",
        path: "$.funding.inputs[0]",
        message: "First funding input outpoint must match terms.source",
      });
    }

    const seenInputs = new Set<string>();
    let totalInputSats = 0n;
    const reviewedInputs: ReviewedReserve[] = [];
    for (let i = 0; i < offer.funding.inputs.length; i++) {
      const inp = offer.funding.inputs[i]!;
      const inpPath = `$.funding.inputs[${i}]`;
      const parsedOutpoint = parseOutpoint(inp.outpoint, `${inpPath}.outpoint`);
      if (parsedOutpoint.isNull) {
        issues.push({
          code: "NULL_FUNDING_INPUT",
          path: `${inpPath}.outpoint`,
          message: "Funding input outpoint must not be null",
        });
      }
      if (seenInputs.has(parsedOutpoint.outpoint)) {
        issues.push({
          code: "DUPLICATE_FUNDING_INPUT",
          path: `${inpPath}.outpoint`,
          message: `Duplicate funding input outpoint ${parsedOutpoint.outpoint}`,
        });
      } else {
        seenInputs.add(parsedOutpoint.outpoint);
      }
      const classified = classifyScriptPubkey(inp.output.script_pubkey);
      if (!classified.isSupportedFundingInputScript && !(i === 0 && offer.dlc && classified.scriptType === "p2wsh")) {
        issues.push({
          code: "UNSUPPORTED_FUNDING_INPUT_SCRIPT",
          path: `${inpPath}.output.script_pubkey`,
          message: `Funding input script must be P2WPKH, P2TR, or P2MR (got ${classified.scriptType})`,
        });
      }
      if (inp.output.value === 0n) {
        issues.push({
          code: "ZERO_FUNDING_INPUT_VALUE",
          path: `${inpPath}.output.value`,
          message: "Funding input value must be greater than zero",
        });
      }
      totalInputSats += inp.output.value;
      reviewedInputs.push({
        outpoint: parsedOutpoint,
        output: {
          index: i,
          value: inp.output.value,
          scriptPubkey: inp.output.script_pubkey,
          scriptByteLength: classified.byteLength,
          scriptType: classified.scriptType,
        },
      });
    }

    let totalChangeSats = 0n;
    const reviewedChange: ReviewedOutput[] = [];
    for (let i = 0; i < offer.funding.change.length; i++) {
      const ch = offer.funding.change[i]!;
      const chPath = `$.funding.change[${i}]`;
      const classified = classifyScriptPubkey(ch.script_pubkey);
      if (classified.byteLength === 0) {
        issues.push({
          code: "EMPTY_CHANGE_SCRIPT",
          path: `${chPath}.script_pubkey`,
          message: "Funding change script_pubkey must not be empty",
        });
      }
      if (ch.value === 0n) {
        issues.push({
          code: "ZERO_CHANGE_VALUE",
          path: `${chPath}.value`,
          message: "Funding change value must be greater than zero",
        });
      }
      totalChangeSats += ch.value;
      reviewedChange.push({
        index: i,
        value: ch.value,
        scriptPubkey: ch.script_pubkey,
        scriptByteLength: classified.byteLength,
        scriptType: classified.scriptType,
      });
    }

    if (offer.funding.fee_sats === 0n) {
      issues.push({
        code: "ZERO_FUNDING_FEE",
        path: "$.funding.fee_sats",
        message: "Explicit funding plan fee_sats must be greater than zero",
      });
    }
    if (totalInputSats > MAX_MONEY_SATS) {
      issues.push({
        code: "FUNDING_INPUTS_EXCEED_MAX_MONEY",
        path: "$.funding.inputs",
        message: `Total funding input satoshis (${totalInputSats.toString(10)}) exceeds MAX_MONEY`,
      });
    }
    const spent = terms.locked_sats + offer.funding.fee_sats + totalChangeSats;
    const balanced = spent === totalInputSats;
    if (!balanced) {
      issues.push({
        code: "FUNDING_BALANCE_MISMATCH",
        path: "$.funding",
        message: `locked_sats (${terms.locked_sats.toString(10)}) + fee_sats (${offer.funding.fee_sats.toString(10)}) + change (${totalChangeSats.toString(10)}) != total inputs (${totalInputSats.toString(10)})`,
      });
    }

    reviewedPlan = {
      inputs: reviewedInputs,
      change: reviewedChange,
      totalInputSats,
      totalChangeSats,
      lockedSats: terms.locked_sats,
      feeSats: offer.funding.fee_sats,
      balanced,
    };
  }

  // 5. Outcomes menu, numeric policy, and oracle quorum
  const outcomeLabels = Array.from(terms.outcomes.keys());
  if (outcomeLabels.length < 2) {
    issues.push({
      code: "INSUFFICIENT_OUTCOMES",
      path: "$.terms.outcomes",
      message: "Offer must define at least 2 outcomes",
    });
  }
  for (const label of outcomeLabels) {
    if (label.length === 0) {
      issues.push({
        code: "EMPTY_OUTCOME_LABEL",
        path: '$.terms.outcomes[""]',
        message: "Outcome labels must be non-empty",
      });
    }
  }

  const oracles = getOfferOracles(offer);
  const oracleCount = oracles.length;
  const threshold = offer.policy?.threshold ?? 1;
  const bits = offer.policy?.bits ?? null;

  if (oracleCount > MAX_ORACLES) {
    issues.push({
      code: "TOO_MANY_ORACLES",
      path: "$.policy.additional",
      message: `Oracle count ${oracleCount} exceeds maximum of ${MAX_ORACLES}`,
    });
  }
  if (threshold < 1 || threshold > oracleCount) {
    issues.push({
      code: "INVALID_ORACLE_THRESHOLD",
      path: "$.policy.threshold",
      message: `Oracle threshold ${threshold} must be between 1 and ${oracleCount}`,
    });
  }

  let numericIntervals: ReadonlyMap<string, NumericInterval> = new Map();
  let maxNumericWitnessItems: number | null = null;
  let expectedLabels: readonly string[] | null = null;
  let domainSize: bigint | null = null;

  if (bits !== null) {
    if (bits < 1 || bits > MAX_NUMERIC_BITS) {
      issues.push({
        code: "INVALID_NUMERIC_BITS",
        path: "$.policy.bits",
        message: `Numeric policy bits must be in 1..${MAX_NUMERIC_BITS}, got ${bits}`,
      });
    } else {
      domainSize = 1n << BigInt(bits);
      const numericCheck = validateNumericPrefixCover(bits, outcomeLabels, issues);
      numericIntervals = numericCheck.intervals;
      maxNumericWitnessItems = oracleCount * numericCheck.longestPrefix;
      if (maxNumericWitnessItems > MAX_NUMERIC_WITNESS_ITEMS) {
        issues.push({
          code: "NUMERIC_WITNESS_BUDGET_EXCEEDED",
          path: "$.terms.outcomes",
          message: `Worst-case numeric witness items (${oracleCount} oracles * ${numericCheck.longestPrefix} prefix bits = ${maxNumericWitnessItems}) exceeds script budget ${MAX_NUMERIC_WITNESS_ITEMS}`,
        });
      }
      expectedLabels = expectedNumericCommitmentLabels(bits);
    }
  } else {
    expectedLabels = outcomeLabels;
  }

  // Review exit payouts for every outcome in canonical UTF-8 / exit-index order
  const reviewedOutcomes: ReviewedOutcome[] = [];
  let exitIndex = 0;
  for (const [label, outputs] of terms.outcomes) {
    const checked = reviewOutputs(
      outputs,
      `$.terms.outcomes[${JSON.stringify(label)}]`,
      terms.locked_sats,
      terms.exit_fee_sats,
      issues,
    );
    reviewedOutcomes.push({
      exitIndex,
      label,
      lockTime: offer.timestamps?.outcome_time ?? 0,
      numericRange: numericIntervals.get(label) ?? null,
      outputs: checked.reviewed,
      totalPayoutSats: checked.totalPayoutSats,
      feeSats: checked.feeSats,
      payoutsByScript: checked.payoutsByScript,
    });
    exitIndex++;
  }

  // Review optional timeout
  let reviewedTimeout: ReviewedTimeout | null = null;
  const times = offer.timestamps;
  if (times && (terms.timeout || (times.outcome_time !== 0 && times.outcome_time <= LOCKTIME_HEIGHT_MAX)
      || times.refund_time <= LOCKTIME_HEIGHT_MAX || times.refund_time <= times.outcome_time)) {
    issues.push({
      code: "INVALID_TIMESTAMP_SCHEDULE",
      path: "$.timestamps",
      message: "Use a Unix refund time later than the outcome time, without a height timeout",
    });
  }
  if (terms.timeout && (terms.timeout.height < 1 || terms.timeout.height > LOCKTIME_HEIGHT_MAX)) {
    issues.push({
      code: "INVALID_TIMEOUT_HEIGHT",
      path: "$.terms.timeout.height",
      message: `Timeout block height must be in 1..${LOCKTIME_HEIGHT_MAX}, got ${terms.timeout.height}`,
    });
  }
  if (terms.timeout || times) {
    const checked = reviewOutputs(
      times ? times.refund_outputs : terms.timeout!.outputs,
      times ? "$.timestamps.refund_outputs" : "$.terms.timeout.outputs",
      terms.locked_sats,
      terms.exit_fee_sats,
      issues,
    );
    reviewedTimeout = {
      exitIndex,
      ...(times ? { timestamp: times.refund_time } : { height: terms.timeout!.height }),
      outputs: checked.reviewed,
      totalPayoutSats: checked.totalPayoutSats,
      feeSats: checked.feeSats,
      payoutsByScript: checked.payoutsByScript,
    };
  }

  // 6. Review oracle announcements, commitment sets, uniqueness, and stateless signature framing
  const seenCommitments = new Map<string, string>();
  seenCommitments.set(EMPTY_SHA256_HEX, "SHA256('')");

  const reviewedOracles: ReviewedOracle[] = [];
  for (const oracle of oracles) {
    const annPath = oracle.isPrimary
      ? "$.announcement"
      : `$.policy.additional[${oracle.index - 1}][1]`;
    const commitmentHexMap = new Map<string, string>();
    const actualLabels = Array.from(oracle.announcement.commitments.keys());

    if (expectedLabels !== null) {
      const sameLength = actualLabels.length === expectedLabels.length;
      const sameKeys =
        sameLength && actualLabels.every((label, i) => label === expectedLabels[i]);
      if (!sameKeys) {
        issues.push({
          code: "ORACLE_COMMITMENT_LABELS_MISMATCH",
          path: `${annPath}.commitments`,
          message: `Oracle ${oracle.index} commitment labels do not match expected event labels`,
        });
      }
    }

    for (const [label, digest] of oracle.announcement.commitments) {
      const hex = bytesToHex(digest);
      commitmentHexMap.set(label, hex);
      const commitPath = `${annPath}.commitments[${JSON.stringify(label)}]`;
      const prev = seenCommitments.get(hex);
      if (prev !== undefined) {
        issues.push({
          code: hex === EMPTY_SHA256_HEX ? "EMPTY_OPENING_COMMITMENT" : "DUPLICATE_COMMITMENT",
          path: commitPath,
          message:
            hex === EMPTY_SHA256_HEX
              ? "Commitment equals SHA-256 of empty bytes, which is forbidden"
              : `Commitment digest duplicates ${prev}`,
        });
      } else {
        seenCommitments.set(hex, commitPath);
      }
    }

    const sigInfo = inspectShrincsSignature(oracle.announcement.signature);
    if (!sigInfo.valid || sigInfo.mode !== "stateless") {
      issues.push({
        code: "INVALID_ANNOUNCEMENT_SIGNATURE_FORMAT",
        path: `${annPath}.signature`,
        message:
          sigInfo.valid
            ? `Announcement signature must be stateless SHRINCS (5777 bytes), got ${sigInfo.mode} (${sigInfo.byteLength} bytes)`
            : `Announcement signature has invalid SHRINCS framing: ${sigInfo.reason}`,
      });
    }

    reviewedOracles.push({
      index: oracle.index,
      isPrimary: oracle.isPrimary,
      key: oracle.key,
      commitmentCount: commitmentHexMap.size,
      commitments: commitmentHexMap,
      signature: sigInfo,
    });
  }

  const fundingMode =
    offer.funding !== undefined
      ? "explicit-plan"
      : terms.reserve !== undefined
        ? "source-with-reserve"
        : "source-only";

  return {
    offerId,
    offerIdHex,
    valid: issues.length === 0,
    issues,
    verificationBoundary: makeVerificationBoundary([
      "Canonical Offer ID derivation (SHA-256 with domain 'hdk/regtest/offer/v1\\0')",
      "Distinct party and oracle public keys (48-byte lowercase hex)",
      "Collateral, exit fee, output conservation, and MAX_MONEY satoshi bounds (exact bigint)",
      "Explicit funding plan input uniqueness, script types (P2WPKH/P2TR/P2MR or a declared 2-of-2 DLC), and balance",
      "Block-height or Unix timestamp locktime bounds and output conservation",
      "Oracle quorum bounds (1..16 oracles, 1..n threshold), numeric prefix cover, and witness item budget (<= 208)",
      "Announcement commitment label completeness, cross-oracle uniqueness, and non-empty-hash check",
      "Announcement signature stateless SHRINCS byte-length/framing syntax (5777 bytes, 0xff prefix)",
    ]),
    profile: terms.profile,
    eventIdHex: bytesToHex(terms.event_id),
    parties: {
      borrower: { ...borrower },
      lender: { ...lender },
    },
    funding: {
      mode: fundingMode,
      source,
      reserve: reviewedReserve,
      plan: reviewedPlan,
      lockedSats: terms.locked_sats,
      exitFeeSats: terms.exit_fee_sats,
      netExitPayoutSats: terms.locked_sats - terms.exit_fee_sats,
    },
    exits: {
      exitCount: getExitCount(offer),
      outcomes: reviewedOutcomes,
      timeout: reviewedTimeout,
    },
    oraclePolicy: {
      kind: bits === null ? "enumerated" : "numeric",
      bits,
      domainSize,
      threshold,
      oracleCount,
      maxNumericWitnessItems,
      oracles: reviewedOracles,
    },
  };
}

function reviewExitBatchInternal(
  role: Role,
  messageOfferId: Digest,
  signatureHexes: readonly string[],
  expectedOfferId: Digest,
  expectedSignatureCount: number,
  rootPath: string,
): ExitBatchReview {
  const issues: ReviewIssue[] = [];
  const offerIdHex = bytesToHex(messageOfferId);
  const matchesOfferId = equalBytes(messageOfferId, expectedOfferId);
  if (!matchesOfferId) {
    issues.push({
      code: "OFFER_ID_MISMATCH",
      path: `${rootPath}.offer_id`,
      message: `${role} offer_id (${offerIdHex}) does not match offer ID (${bytesToHex(expectedOfferId)})`,
    });
  }

  const fieldName = role === "lender" ? "lender" : "borrower";
  if (signatureHexes.length !== expectedSignatureCount) {
    issues.push({
      code: "EXIT_SIGNATURE_COUNT_MISMATCH",
      path: `${rootPath}.${fieldName}`,
      message: `Expected ${expectedSignatureCount} exit signatures, received ${signatureHexes.length}`,
    });
  }

  const seenStatefulLeaves = new Map<string, number>();
  const signatures: ShrincsSignatureInfo[] = [];

  for (let i = 0; i < signatureHexes.length; i++) {
    const info = inspectShrincsSignature(signatureHexes[i]!);
    signatures.push(info);
    if (!info.valid) {
      issues.push({
        code: "INVALID_EXIT_SIGNATURE_FORMAT",
        path: `${rootPath}.${fieldName}[${i}]`,
        message: `Exit signature ${i} has invalid SHRINCS framing: ${info.reason}`,
      });
    } else if (info.mode === "stateful") {
      const leafKey = `${info.leafDepth}:${info.leafIndex.toString(10)}`;
      const prev = seenStatefulLeaves.get(leafKey);
      if (prev !== undefined) {
        issues.push({
          code: "DUPLICATE_STATEFUL_LEAF_INDEX",
          path: `${rootPath}.${fieldName}[${i}]`,
          message: `Exit signature ${i} reuses stateful SHRINCS leaf (depth ${info.leafDepth}, index ${info.leafIndex.toString(10)}) already used at exit ${prev}`,
        });
      } else {
        seenStatefulLeaves.set(leafKey, i);
      }
    }
  }

  return {
    role,
    offerId: new Uint8Array(messageOfferId),
    offerIdHex,
    matchesOfferId,
    signatureCount: signatureHexes.length,
    expectedSignatureCount,
    signatures,
    valid: issues.length === 0,
    issues,
    verificationBoundary: makeVerificationBoundary([
      "Offer ID binding against the reviewed Offer",
      "Exact exit signature batch count (outcomes + optional timeout)",
      "SHRINCS v0.2.0 stateful/stateless byte-length framing and unique stateful leaf indices",
    ]),
  };
}

/** Review a lender `Accept` message against a reviewed `Offer`. */
export async function reviewAccept(
  acceptInput: Accept | AcceptInput,
  offerInput: Offer | OfferInput,
): Promise<ExitBatchReview> {
  const accept = normalizeAccept(acceptInput);
  const offer = normalizeOffer(offerInput);
  const expectedOfferId = await computeOfferId(offer);
  return reviewExitBatchInternal(
    "lender",
    accept.offer_id,
    accept.lender,
    expectedOfferId,
    getExitCount(offer),
    "$",
  );
}

/** Review a borrower `Sign` message against a reviewed `Offer`. */
export async function reviewSign(
  signInput: Sign | SignInput,
  offerInput: Offer | OfferInput,
): Promise<ExitBatchReview> {
  const sign = normalizeSign(signInput);
  const offer = normalizeOffer(offerInput);
  const expectedOfferId = await computeOfferId(offer);
  return reviewExitBatchInternal(
    "borrower",
    sign.offer_id,
    sign.borrower,
    expectedOfferId,
    getExitCount(offer),
    "$",
  );
}

/**
 * Review a complete `Archive` (Offer + Accept + Sign), including its canonical
 * wire frame SHA-256 digest (bound by `BackupAck.archive_sha256`).
 */
export async function reviewArchive(
  archiveInput: Archive | ArchiveInput,
): Promise<ArchiveReview> {
  const archive = normalizeArchive(archiveInput);
  const offerReview = await reviewOffer(archive.offer);
  const acceptReview = reviewExitBatchInternal(
    "lender",
    archive.accept.offer_id,
    archive.accept.lender,
    offerReview.offerId,
    offerReview.exits.exitCount,
    "$.accept",
  );
  const signReview = reviewExitBatchInternal(
    "borrower",
    archive.sign.offer_id,
    archive.sign.borrower,
    offerReview.offerId,
    offerReview.exits.exitCount,
    "$.sign",
  );

  const issues: ReviewIssue[] = [
    ...offerReview.issues.map((issue) => ({
      ...issue,
      path: issue.path.replace(/^\$/, "$.offer"),
    })),
    ...acceptReview.issues,
    ...signReview.issues,
  ];

  const payload = serializeCanonicalMessageBytes("archive", archive);
  const archiveFrameByteLength = HEADER_SIZE + payload.byteLength;
  if (payload.byteLength > MAX_PAYLOAD_SIZE) {
    issues.push({
      code: "OVERSIZE_FRAME",
      path: "$",
      message: `Canonical archive frame size ${archiveFrameByteLength} exceeds maximum ${MAX_FRAME_SIZE} bytes`,
    });
  }

  // Construct the canonical archive frame header using the derived Offer ID to compute archive_sha256.
  const header = new Uint8Array(HEADER_SIZE);
  header.set(HDK_FRAME_PREFIX, 0);
  header[5] = WIRE_KIND_CODES.archive;
  new DataView(header.buffer, header.byteOffset, HEADER_SIZE).setUint32(
    6,
    payload.byteLength >>> 0,
    false,
  );
  header.set(offerReview.offerId, 10);
  const archiveSha256 = await sha256(concatBytes(header, payload));

  return {
    offerId: offerReview.offerId,
    offerIdHex: offerReview.offerIdHex,
    archiveFrameByteLength,
    archiveSha256,
    archiveSha256Hex: bytesToHex(archiveSha256),
    valid: issues.length === 0,
    issues,
    verificationBoundary: makeVerificationBoundary([
      ...offerReview.verificationBoundary.verified,
      "Archive offer_id consistency across Offer, Accept, and Sign",
      "Accept and Sign exit signature counts and SHRINCS v0.2.0 byte-length framing",
      "Canonical Archive wire frame size limit (<= 4 MiB) and SHA-256 digest",
    ]),
    offer: offerReview,
    accept: acceptReview,
    sign: signReview,
  };
}

export interface ReviewBackupAckOptions {
  readonly offer?: Offer | OfferInput;
  readonly archive?: Archive | ArchiveInput;
  readonly expectedOfferId?: DigestInput;
  readonly expectedArchiveSha256?: DigestInput;
}

/**
 * Review a `BackupAck` (wire kind 5) against an Offer, Archive, or expected digests.
 * Computes the exact 65-byte backup signing preimage and checks stateless SHRINCS framing.
 * Does NOT cryptographically verify the SHRINCS signature.
 */
export async function reviewBackupAck(
  ackInput: BackupAck | BackupAckInput,
  options: ReviewBackupAckOptions = {},
): Promise<BackupAckReview> {
  const ack = normalizeBackupAck(ackInput);
  const issues: ReviewIssue[] = [];

  const sigInfo = inspectShrincsSignature(ack.signature);
  if (!sigInfo.valid || sigInfo.mode !== "stateless") {
    issues.push({
      code: "INVALID_ACK_SIGNATURE_FORMAT",
      path: "$.signature",
      message:
        sigInfo.valid
          ? `BackupAck signature must be stateless SHRINCS (5777 bytes), got ${sigInfo.mode} (${sigInfo.byteLength} bytes)`
          : `BackupAck signature has invalid SHRINCS framing: ${sigInfo.reason}`,
    });
  }

  let offer: Offer | undefined;
  let expectedOfferId: Digest | undefined;
  let expectedArchiveSha256: Digest | undefined;

  if (options.archive !== undefined) {
    const archive = normalizeArchive(options.archive);
    offer = archive.offer;
    expectedOfferId = await computeOfferId(archive.offer);
    expectedArchiveSha256 = await computeArchiveSha256(archive);
  }
  if (options.offer !== undefined) {
    offer = normalizeOffer(options.offer);
    expectedOfferId = await computeOfferId(offer);
  }
  if (options.expectedOfferId !== undefined) {
    expectedOfferId = normalizeDigestInput(options.expectedOfferId, "expectedOfferId");
  }
  if (options.expectedArchiveSha256 !== undefined) {
    expectedArchiveSha256 = normalizeDigestInput(
      options.expectedArchiveSha256,
      "expectedArchiveSha256",
    );
  }

  let offerIdMatches: boolean | null = null;
  if (expectedOfferId !== undefined) {
    offerIdMatches = equalBytes(ack.offer_id, expectedOfferId);
    if (!offerIdMatches) {
      issues.push({
        code: "OFFER_ID_MISMATCH",
        path: "$.offer_id",
        message: `BackupAck offer_id (${bytesToHex(ack.offer_id)}) does not match expected offer ID (${bytesToHex(expectedOfferId)})`,
      });
    }
  }

  let archiveSha256Matches: boolean | null = null;
  if (expectedArchiveSha256 !== undefined) {
    archiveSha256Matches = equalBytes(ack.archive_sha256, expectedArchiveSha256);
    if (!archiveSha256Matches) {
      issues.push({
        code: "ARCHIVE_SHA256_MISMATCH",
        path: "$.archive_sha256",
        message: `BackupAck archive_sha256 (${bytesToHex(ack.archive_sha256)}) does not match expected archive SHA-256 (${bytesToHex(expectedArchiveSha256)})`,
      });
    }
  }

  const expectedSignerJointKey =
    offer !== undefined
      ? ack.role === "borrower"
        ? offer.borrower.joint
        : offer.lender.joint
      : null;

  const signingPreimage = buildBackupAckPreimage(
    ack.role,
    ack.offer_id,
    ack.archive_sha256,
  );

  const verifiedChecks = [
    "BackupAck role, digest widths, and stateless SHRINCS signature byte-length/framing (5777 bytes, 0xff prefix)",
    "Exact 65-byte backup signing preimage construction ([roleByte, offer_id, archive_sha256])",
  ];
  if (offerIdMatches !== null) {
    verifiedChecks.push("BackupAck offer_id binding against expected Offer ID");
  }
  if (archiveSha256Matches !== null) {
    verifiedChecks.push("BackupAck archive_sha256 binding against canonical Archive wire frame SHA-256");
  }

  return {
    offerId: new Uint8Array(ack.offer_id),
    offerIdHex: bytesToHex(ack.offer_id),
    role: ack.role,
    archiveSha256: new Uint8Array(ack.archive_sha256),
    archiveSha256Hex: bytesToHex(ack.archive_sha256),
    signingContext: BACKUP_ACK_CONTEXT,
    signingPreimage,
    signingPreimageHex: bytesToHex(signingPreimage),
    expectedSignerJointKey,
    offerIdMatches,
    archiveSha256Matches,
    signature: sigInfo,
    valid: issues.length === 0,
    issues,
    verificationBoundary: makeVerificationBoundary(verifiedChecks),
  };
}

/**
 * Review a pair of `BackupAck` messages (one borrower, one lender, order immaterial)
 * against a canonical `Archive`. Mirrors `VerifiedContract::verify_backups` structurally while
 * explicitly omitting cryptographic SHRINCS verification.
 */
export async function reviewBackupAcks(
  archiveInput: Archive | ArchiveInput,
  firstInput: BackupAck | BackupAckInput,
  secondInput: BackupAck | BackupAckInput,
): Promise<BackupAckPairReview> {
  const archive = normalizeArchive(archiveInput);
  const offerId = await computeOfferId(archive.offer);
  const archiveSha256 = await computeArchiveSha256(archive);

  const first = await reviewBackupAck(firstInput, {
    offer: archive.offer,
    expectedOfferId: offerId,
    expectedArchiveSha256: archiveSha256,
  });
  const second = await reviewBackupAck(secondInput, {
    offer: archive.offer,
    expectedOfferId: offerId,
    expectedArchiveSha256: archiveSha256,
  });

  const issues: ReviewIssue[] = [];
  if (first.role === second.role) {
    issues.push({
      code: "DUPLICATE_ACK_ROLE",
      path: "$",
      message: `Both borrower and lender BackupAcks are required (received two '${first.role}' acks)`,
    });
  }
  for (const issue of first.issues) {
    issues.push({ ...issue, path: issue.path.replace(/^\$/, "$[0]") });
  }
  for (const issue of second.issues) {
    issues.push({ ...issue, path: issue.path.replace(/^\$/, "$[1]") });
  }

  const borrower = first.role === "borrower" ? first : second.role === "borrower" ? second : null;
  const lender = first.role === "lender" ? first : second.role === "lender" ? second : null;

  return {
    offerId,
    offerIdHex: bytesToHex(offerId),
    archiveSha256,
    archiveSha256Hex: bytesToHex(archiveSha256),
    borrower,
    lender,
    valid: issues.length === 0,
    issues,
    verificationBoundary: makeVerificationBoundary([
      "Presence of one borrower and one lender BackupAck (order immaterial)",
      "Both acknowledgments bind the exact Offer ID and canonical Archive wire frame SHA-256",
      "Both signatures have valid stateless SHRINCS byte-length/framing (5777 bytes, 0xff prefix)",
    ]),
  };
}

/**
 * Convenience helper to compute the SHA-256 of any UTF-8 string or raw bytes via Web Crypto.
 */
export async function sha256Hex(input: Uint8Array | string): Promise<string> {
  const bytes = typeof input === "string" ? utf8EncodeStrict(input) : input;
  return bytesToHex(await sha256(bytes));
}
