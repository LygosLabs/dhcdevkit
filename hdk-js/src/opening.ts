import { bytesToHex, equalBytes, hexToBytes, sha256 } from "./bytes.js";
import { HdkOpeningError, HdkWireError } from "./errors.js";
import { parseStrictJson, type JsonObjectNode, type JsonValue, type ParseJsonOptions } from "./json.js";
import {
  getOfferOracles,
  makeVerificationBoundary,
  MAX_NUMERIC_BITS,
  numericDigitLabel,
} from "./review.js";
import {
  normalizeArchive,
  normalizeDigest,
  normalizeDigestInput,
  normalizeOffer,
  normalizeUint32,
  normalizeUint64,
} from "./schema.js";
import type {
  Archive,
  ArchiveInput,
  Digest,
  DigestInput,
  Observation,
  ObservationInput,
  Offer,
  OfferInput,
  Output,
  Receipt,
  VerifiedOpeningResult,
} from "./types.js";
import { MAX_FRAME_SIZE } from "./wire.js";

const BINARY_PREFIX_RE = /^[01]+$/;

function isJsonObjectNode(value: JsonValue): value is JsonObjectNode {
  return (
    typeof value === "object" &&
    value !== null &&
    !Array.isArray(value) &&
    "kind" in value &&
    value.kind === "object"
  );
}

function assertExactReceiptFields(
  obj: JsonObjectNode,
  expected: readonly string[],
  path: string,
): void {
  const allowed = new Set(expected);
  for (const key of obj.map.keys()) {
    if (!allowed.has(key)) {
      throw new HdkOpeningError("INVALID_RECEIPT", `Unknown receipt field ${JSON.stringify(key)}`, `${path}.${key}`);
    }
  }
  for (const key of expected) {
    if (!obj.map.has(key)) {
      throw new HdkOpeningError("INVALID_RECEIPT", `Missing receipt field ${JSON.stringify(key)}`, `${path}.${key}`);
    }
  }
}

function parseObservationNode(value: JsonValue, path: string): Observation {
  if (!isJsonObjectNode(value)) {
    throw new HdkOpeningError("INVALID_RECEIPT", "Expected observation object", path);
  }
  assertExactReceiptFields(value, ["value", "openings"], path);
  const rawOpenings = value.map.get("openings");
  if (!Array.isArray(rawOpenings)) {
    throw new HdkOpeningError("INVALID_RECEIPT", "Expected openings array", `${path}.openings`);
  }
  return {
    value: normalizeUint64(value.map.get("value"), `${path}.value`),
    openings: rawOpenings.map((item, i) => normalizeDigest(item, `${path}.openings[${i}]`)),
  };
}

function normalizeObservationInput(obs: Observation | ObservationInput, path: string): Observation {
  if (typeof obs !== "object" || obs === null) {
    throw new HdkOpeningError("INVALID_RECEIPT", "Expected observation object", path);
  }
  if (!Array.isArray(obs.openings)) {
    throw new HdkOpeningError("INVALID_RECEIPT", "Expected observation openings array", `${path}.openings`);
  }
  return {
    value: normalizeUint64(obs.value, `${path}.value`),
    openings: obs.openings.map((item, i) => normalizeDigest(item, `${path}.openings[${i}]`)),
  };
}

/**
 * Strictly parse an HDK `Receipt` JSON (`event`, `quorum`, `numeric`, or `timeout`)
 * while preserving exact 64-bit `Observation.value` as `bigint` and rejecting
 * duplicate keys, unknown fields, and invalid encodings.
 */
export function parseReceiptJson(
  json: Uint8Array | string,
  options: ParseJsonOptions = {},
): Receipt {
  let root: JsonValue;
  try {
    root = parseStrictJson(json, {
      ...options,
      maxBytes: options.maxBytes ?? MAX_FRAME_SIZE,
    });
  } catch (err) {
    if (err instanceof HdkWireError) {
      throw new HdkOpeningError("INVALID_RECEIPT", err.message, err.path);
    }
    throw err;
  }
  if (!isJsonObjectNode(root)) {
    throw new HdkOpeningError("INVALID_RECEIPT", "Receipt must be a JSON object", "$");
  }
  const kind = root.map.get("kind");
  if (kind === "event") {
    assertExactReceiptFields(root, ["kind", "label", "opening"], "$");
    const label = root.map.get("label");
    const opening = root.map.get("opening");
    if (typeof label !== "string") {
      throw new HdkOpeningError("INVALID_RECEIPT", "Event receipt label must be a string", "$.label");
    }
    if (typeof opening !== "string") {
      throw new HdkOpeningError(
        "INVALID_RECEIPT",
        "Event receipt opening must be a 64-character lowercase hex string",
        "$.opening",
      );
    }
    try {
      return {
        kind: "event",
        label,
        opening: hexToBytes(opening, 32, "$.opening"),
      };
    } catch (err) {
      throw new HdkOpeningError(
        "INVALID_RECEIPT",
        err instanceof Error ? err.message : "Invalid event opening hex",
        "$.opening",
      );
    }
  }

  if (kind === "quorum") {
    assertExactReceiptFields(root, ["kind", "label", "votes"], "$");
    const label = root.map.get("label");
    const rawVotes = root.map.get("votes");
    if (typeof label !== "string") {
      throw new HdkOpeningError("INVALID_RECEIPT", "Quorum receipt label must be a string", "$.label");
    }
    if (!Array.isArray(rawVotes)) {
      throw new HdkOpeningError("INVALID_RECEIPT", "Quorum receipt votes must be an array", "$.votes");
    }
    const votes: [number, Digest][] = rawVotes.map((entry, i) => {
      if (!Array.isArray(entry) || entry.length !== 2) {
        throw new HdkOpeningError(
          "INVALID_RECEIPT",
          "Quorum vote must be a [oracleIndex, digest] tuple",
          `$.votes[${i}]`,
        );
      }
      return [
        normalizeUint32(entry[0], `$.votes[${i}][0]`),
        normalizeDigest(entry[1], `$.votes[${i}][1]`),
      ];
    });
    return { kind: "quorum", label, votes };
  }

  if (kind === "numeric") {
    assertExactReceiptFields(root, ["kind", "votes"], "$");
    const rawVotes = root.map.get("votes");
    if (!Array.isArray(rawVotes)) {
      throw new HdkOpeningError("INVALID_RECEIPT", "Numeric receipt votes must be an array", "$.votes");
    }
    const votes: [number, Observation][] = rawVotes.map((entry, i) => {
      if (!Array.isArray(entry) || entry.length !== 2) {
        throw new HdkOpeningError(
          "INVALID_RECEIPT",
          "Numeric vote must be a [oracleIndex, observation] tuple",
          `$.votes[${i}]`,
        );
      }
      return [
        normalizeUint32(entry[0], `$.votes[${i}][0]`),
        parseObservationNode(entry[1]!, `$.votes[${i}][1]`),
      ];
    });
    return { kind: "numeric", votes };
  }

  if (kind === "timeout") {
    assertExactReceiptFields(root, ["kind"], "$");
    return { kind: "timeout" };
  }

  throw new HdkOpeningError(
    "INVALID_RECEIPT",
    `Unsupported receipt kind ${JSON.stringify(kind)}`,
    "$.kind",
  );
}

function unwrapOffer(target: Offer | OfferInput | Archive | ArchiveInput): Offer {
  if (typeof target === "object" && target !== null && "offer" in target) {
    return normalizeArchive(target).offer;
  }
  return normalizeOffer(target);
}

function findOutcomeExit(
  offer: Offer,
  label: string,
): { readonly exitIndex: number; readonly outputs: readonly Output[] } {
  let exitIndex = 0;
  for (const [key, outputs] of offer.terms.outcomes) {
    if (key === label) {
      return { exitIndex, outputs };
    }
    exitIndex++;
  }
  throw new HdkOpeningError(
    "UNKNOWN_OUTCOME",
    `Outcome label ${JSON.stringify(label)} is not in offer.terms.outcomes`,
  );
}

export interface NamedOpeningCheck {
  readonly oracleIndex: number;
  readonly label: string;
  readonly exitIndex: number;
  readonly outputs: readonly Output[];
  readonly openingHex: string;
  readonly commitmentHex: string;
  readonly verificationBoundary: VerifiedOpeningResult["verificationBoundary"];
}

/**
 * Verify a single oracle's 32-byte SHA-256 opening against its announced commitment
 * for an enumerated (named) outcome label.
 */
export async function verifyNamedOpening(
  offerOrArchive: Offer | OfferInput | Archive | ArchiveInput,
  label: string,
  opening: DigestInput,
  oracleIndex = 0,
): Promise<NamedOpeningCheck> {
  const offer = unwrapOffer(offerOrArchive);
  if (offer.policy?.bits !== undefined && offer.policy.bits !== null) {
    throw new HdkOpeningError(
      "UNSUPPORTED_OUTCOME_MODE",
      "Named opening check cannot be used on a numeric offer (use verifyNumericObservation or verifyNumericPrefixOpenings)",
    );
  }
  const oracles = getOfferOracles(offer);
  const oracle = oracles[oracleIndex];
  if (!Number.isInteger(oracleIndex) || oracle === undefined) {
    throw new HdkOpeningError("UNKNOWN_ORACLE", `Unknown oracle index ${oracleIndex}`);
  }
  const { exitIndex, outputs } = findOutcomeExit(offer, label);
  const expected = oracle.announcement.commitments.get(label);
  if (expected === undefined) {
    throw new HdkOpeningError(
      "UNKNOWN_OUTCOME",
      `Oracle ${oracleIndex} announcement has no commitment for label ${JSON.stringify(label)}`,
    );
  }
  const openingBytes = normalizeDigestInput(opening, "opening");
  const actual = await sha256(openingBytes);
  if (!equalBytes(actual, expected)) {
    throw new HdkOpeningError(
      "INVALID_OPENING",
      `SHA-256 opening mismatch for oracle ${oracleIndex}, label ${JSON.stringify(label)}`,
    );
  }
  return {
    oracleIndex,
    label,
    exitIndex,
    outputs,
    openingHex: bytesToHex(openingBytes),
    commitmentHex: bytesToHex(expected),
    verificationBoundary: makeVerificationBoundary([
      `SHA-256(opening) matches oracle ${oracleIndex} announced commitment for label ${JSON.stringify(label)}`,
    ]),
  };
}

export interface NumericObservationCheck {
  readonly oracleIndex: number;
  readonly bits: number;
  readonly value: bigint;
  readonly binary: string;
  readonly matchedLabel: string;
  readonly exitIndex: number;
  readonly outputs: readonly Output[];
  readonly revealedPrefixOpenings: readonly Digest[];
  readonly verificationBoundary: VerifiedOpeningResult["verificationBoundary"];
}

/**
 * Verify one oracle's complete numeric `Observation` (all `bits` MSB-first digit
 * SHA-256 openings) against its announced `hdk-bit-v1/<bits>/<digit>/<bit>` commitments,
 * and determine the unique matching binary payout prefix in `offer.terms.outcomes`.
 */
export async function verifyNumericObservation(
  offerOrArchive: Offer | OfferInput | Archive | ArchiveInput,
  observationInput: Observation | ObservationInput,
  oracleIndex = 0,
): Promise<NumericObservationCheck> {
  const offer = unwrapOffer(offerOrArchive);
  const bits = offer.policy?.bits ?? null;
  if (bits === null) {
    throw new HdkOpeningError(
      "UNSUPPORTED_OUTCOME_MODE",
      "Numeric observation check requires a numeric offer (policy.bits set)",
    );
  }
  if (bits < 1 || bits > MAX_NUMERIC_BITS) {
    throw new HdkOpeningError(
      "UNSUPPORTED_OUTCOME_MODE",
      `Offer has invalid numeric bit width ${bits}`,
    );
  }
  const oracles = getOfferOracles(offer);
  const oracle = oracles[oracleIndex];
  if (!Number.isInteger(oracleIndex) || oracle === undefined) {
    throw new HdkOpeningError("UNKNOWN_ORACLE", `Unknown oracle index ${oracleIndex}`);
  }

  const observation = normalizeObservationInput(observationInput, "observation");
  const domain = 1n << BigInt(bits);
  if (observation.value >= domain || observation.openings.length !== bits) {
    throw new HdkOpeningError(
      "INVALID_OPENING",
      `Observation value (${observation.value.toString(10)}) or openings count (${observation.openings.length}) does not match ${bits}-bit numeric domain`,
    );
  }

  const binary = observation.value.toString(2).padStart(bits, "0");
  for (let i = 0; i < bits; i++) {
    const bit = binary[i] as "0" | "1";
    const digitName = numericDigitLabel(bits, i, bit);
    const expected = oracle.announcement.commitments.get(digitName);
    if (expected === undefined) {
      throw new HdkOpeningError(
        "UNKNOWN_OUTCOME",
        `Oracle ${oracleIndex} announcement is missing digit commitment '${digitName}'`,
      );
    }
    const actual = await sha256(observation.openings[i]!);
    if (!equalBytes(actual, expected)) {
      throw new HdkOpeningError(
        "INVALID_OPENING",
        `SHA-256 opening mismatch for oracle ${oracleIndex} digit ${i} ('${digitName}')`,
      );
    }
  }

  let matchedLabel: string | undefined;
  let matchedExitIndex = -1;
  let matchedOutputs: readonly Output[] | undefined;
  let exitIndex = 0;
  for (const [label, outputs] of offer.terms.outcomes) {
    if (BINARY_PREFIX_RE.test(label) && label.length <= bits && binary.startsWith(label)) {
      if (matchedLabel !== undefined) {
        throw new HdkOpeningError(
          "CONFLICTING_NUMERIC_PREFIX",
          `Measurement ${binary} matches multiple overlapping prefixes ('${matchedLabel}' and '${label}')`,
        );
      }
      matchedLabel = label;
      matchedExitIndex = exitIndex;
      matchedOutputs = outputs;
    }
    exitIndex++;
  }
  if (matchedLabel === undefined || matchedOutputs === undefined) {
    throw new HdkOpeningError(
      "UNKNOWN_OUTCOME",
      `Measurement ${binary} matches no payout prefix in offer.terms.outcomes`,
    );
  }

  return {
    oracleIndex,
    bits,
    value: observation.value,
    binary,
    matchedLabel,
    exitIndex: matchedExitIndex,
    outputs: matchedOutputs,
    revealedPrefixOpenings: observation.openings
      .slice(0, matchedLabel.length)
      .map((d) => new Uint8Array(d)),
    verificationBoundary: makeVerificationBoundary([
      `All ${bits} MSB-first SHA-256 digit openings match oracle ${oracleIndex} announced commitments`,
      `Measurement resolves uniquely to binary payout prefix '${matchedLabel}'`,
    ]),
  };
}

export interface NumericPrefixVote {
  readonly oracleIndex: number;
  readonly prefixOpenings: readonly DigestInput[];
}

/**
 * Explicitly verify prefix-only numeric SHA-256 openings (the exact `prefixLabel.length`
 * openings revealed on-chain in a numeric settlement witness, without requiring the
 * unrevealed lower-order digit openings) against a numeric offer's oracle quorum.
 */
export async function verifyNumericPrefixOpenings(
  offerOrArchive: Offer | OfferInput | Archive | ArchiveInput,
  prefixLabel: string,
  votes: readonly NumericPrefixVote[],
): Promise<VerifiedOpeningResult> {
  const offer = unwrapOffer(offerOrArchive);
  const bits = offer.policy?.bits ?? null;
  if (bits === null) {
    throw new HdkOpeningError(
      "UNSUPPORTED_OUTCOME_MODE",
      "Numeric prefix opening verification requires a numeric offer (policy.bits set)",
    );
  }
  if (bits < 1 || bits > MAX_NUMERIC_BITS) {
    throw new HdkOpeningError(
      "UNSUPPORTED_OUTCOME_MODE",
      `Offer has invalid numeric bit width ${bits}`,
    );
  }
  if (
    prefixLabel.length === 0 ||
    prefixLabel.length > bits ||
    !BINARY_PREFIX_RE.test(prefixLabel)
  ) {
    throw new HdkOpeningError(
      "UNKNOWN_OUTCOME",
      `Invalid binary prefix label ${JSON.stringify(prefixLabel)} for ${bits}-bit numeric contract`,
    );
  }

  const { exitIndex, outputs } = findOutcomeExit(offer, prefixLabel);
  const oracles = getOfferOracles(offer);
  const threshold = offer.policy?.threshold ?? 1;
  const seenOracles = new Set<number>();
  const revealedPrefixOpenings = new Map<number, readonly Digest[]>();

  for (let v = 0; v < votes.length; v++) {
    const vote = votes[v]!;
    const oracle = oracles[vote.oracleIndex];
    if (!Number.isInteger(vote.oracleIndex) || oracle === undefined) {
      throw new HdkOpeningError("UNKNOWN_ORACLE", `Unknown oracle index ${vote.oracleIndex}`);
    }
    if (seenOracles.has(vote.oracleIndex)) {
      throw new HdkOpeningError(
        "DUPLICATE_ORACLE_VOTE",
        `Duplicate vote from oracle index ${vote.oracleIndex}`,
      );
    }
    seenOracles.add(vote.oracleIndex);

    if (vote.prefixOpenings.length !== prefixLabel.length) {
      throw new HdkOpeningError(
        "INVALID_OPENING",
        `Expected ${prefixLabel.length} prefix openings for '${prefixLabel}', got ${vote.prefixOpenings.length}`,
      );
    }

    const checkedOpenings: Digest[] = [];
    for (let i = 0; i < prefixLabel.length; i++) {
      const bit = prefixLabel[i] as "0" | "1";
      const digitName = numericDigitLabel(bits, i, bit);
      const expected = oracle.announcement.commitments.get(digitName);
      if (expected === undefined) {
        throw new HdkOpeningError(
          "UNKNOWN_OUTCOME",
          `Oracle ${vote.oracleIndex} announcement is missing digit commitment '${digitName}'`,
        );
      }
      const openingBytes = normalizeDigestInput(
        vote.prefixOpenings[i]!,
        `votes[${v}].prefixOpenings[${i}]`,
      );
      const actual = await sha256(openingBytes);
      if (!equalBytes(actual, expected)) {
        throw new HdkOpeningError(
          "INVALID_OPENING",
          `SHA-256 prefix opening mismatch for oracle ${vote.oracleIndex} digit ${i} ('${digitName}')`,
        );
      }
      checkedOpenings.push(openingBytes);
    }
    revealedPrefixOpenings.set(vote.oracleIndex, checkedOpenings);
  }

  if (seenOracles.size < threshold) {
    throw new HdkOpeningError(
      "INSUFFICIENT_QUORUM",
      `Numeric prefix '${prefixLabel}' requires at least ${threshold} distinct oracle votes, got ${seenOracles.size}`,
    );
  }

  return {
    kind: "numeric-prefix",
    label: prefixLabel,
    exitIndex,
    outputs,
    matchedOracles: Array.from(seenOracles).sort((a, b) => a - b),
    threshold,
    revealedPrefixLength: prefixLabel.length,
    revealedPrefixOpenings,
    verificationBoundary: makeVerificationBoundary([
      `Prefix SHA-256 openings (${prefixLabel.length} of ${bits} bits) match announced commitments for ${seenOracles.size} distinct oracle(s)`,
      `Distinct valid oracle votes (${seenOracles.size}) meet quorum threshold (${threshold})`,
    ]),
  };
}

/**
 * Verify an HDK `Receipt` (`event`, `quorum`, `numeric`, or `timeout`) against an
 * `Offer` or `Archive`. Checks SHA-256 commitments, distinct oracle votes, quorum
 * thresholds, and shared numeric payout prefix.
 */
export async function verifyReceipt(
  offerOrArchive: Offer | OfferInput | Archive | ArchiveInput,
  receipt: Receipt,
): Promise<VerifiedOpeningResult> {
  const offer = unwrapOffer(offerOrArchive);
  const threshold = offer.policy?.threshold ?? 1;

  if (receipt.kind === "event") {
    const check = await verifyNamedOpening(offer, receipt.label, receipt.opening, 0);
    if (threshold > 1) {
      throw new HdkOpeningError(
        "INSUFFICIENT_QUORUM",
        `Single-oracle event receipt provides 1 vote, but offer requires threshold ${threshold}`,
      );
    }
    return {
      kind: "event",
      label: check.label,
      exitIndex: check.exitIndex,
      outputs: check.outputs,
      matchedOracles: [0],
      threshold,
      verificationBoundary: makeVerificationBoundary([
        `Primary oracle SHA-256 opening matches announced commitment for '${check.label}'`,
        "Single-oracle threshold (1-of-n) satisfied",
      ]),
    };
  }

  if (receipt.kind === "quorum") {
    if (offer.policy?.bits !== undefined && offer.policy.bits !== null) {
      throw new HdkOpeningError(
        "UNSUPPORTED_OUTCOME_MODE",
        "Quorum named receipt cannot be used on a numeric offer",
      );
    }
    const { exitIndex, outputs } = findOutcomeExit(offer, receipt.label);
    const seenOracles = new Set<number>();
    for (const [oracleIndex, opening] of receipt.votes) {
      if (seenOracles.has(oracleIndex)) {
        throw new HdkOpeningError(
          "DUPLICATE_ORACLE_VOTE",
          `Duplicate quorum vote from oracle index ${oracleIndex}`,
        );
      }
      await verifyNamedOpening(offer, receipt.label, opening, oracleIndex);
      seenOracles.add(oracleIndex);
    }
    if (seenOracles.size < threshold) {
      throw new HdkOpeningError(
        "INSUFFICIENT_QUORUM",
        `Outcome '${receipt.label}' requires at least ${threshold} distinct oracle votes, got ${seenOracles.size}`,
      );
    }
    return {
      kind: "quorum",
      label: receipt.label,
      exitIndex,
      outputs,
      matchedOracles: Array.from(seenOracles).sort((a, b) => a - b),
      threshold,
      verificationBoundary: makeVerificationBoundary([
        `All ${seenOracles.size} distinct oracle SHA-256 openings match announced commitments for '${receipt.label}'`,
        `Distinct valid oracle votes (${seenOracles.size}) meet quorum threshold (${threshold})`,
      ]),
    };
  }

  if (receipt.kind === "numeric") {
    const bits = offer.policy?.bits ?? null;
    if (bits === null) {
      throw new HdkOpeningError(
        "UNSUPPORTED_OUTCOME_MODE",
        "Numeric receipt cannot be used on an enumerated offer",
      );
    }
    const seenOracles = new Set<number>();
    const numericValues: [number, bigint][] = [];
    const revealedPrefixOpenings = new Map<number, readonly Digest[]>();
    let selectedLabel: string | undefined;
    let selectedExitIndex = -1;
    let selectedOutputs: readonly Output[] | undefined;

    for (const [oracleIndex, observation] of receipt.votes) {
      if (seenOracles.has(oracleIndex)) {
        throw new HdkOpeningError(
          "DUPLICATE_ORACLE_VOTE",
          `Duplicate numeric observation from oracle index ${oracleIndex}`,
        );
      }
      const checked = await verifyNumericObservation(offer, observation, oracleIndex);
      if (selectedLabel !== undefined && selectedLabel !== checked.matchedLabel) {
        throw new HdkOpeningError(
          "CONFLICTING_NUMERIC_PREFIX",
          `Oracle ${oracleIndex} resolved to prefix '${checked.matchedLabel}', conflicting with '${selectedLabel}'`,
        );
      }
      selectedLabel = checked.matchedLabel;
      selectedExitIndex = checked.exitIndex;
      selectedOutputs = checked.outputs;
      seenOracles.add(oracleIndex);
      numericValues.push([oracleIndex, checked.value]);
      revealedPrefixOpenings.set(oracleIndex, checked.revealedPrefixOpenings);
    }

    if (seenOracles.size < threshold || selectedLabel === undefined || selectedOutputs === undefined) {
      throw new HdkOpeningError(
        "INSUFFICIENT_QUORUM",
        `Numeric settlement requires at least ${threshold} distinct matching oracle observations, got ${seenOracles.size}`,
      );
    }

    return {
      kind: "numeric",
      label: selectedLabel,
      exitIndex: selectedExitIndex,
      outputs: selectedOutputs,
      matchedOracles: Array.from(seenOracles).sort((a, b) => a - b),
      threshold,
      numericValues,
      revealedPrefixLength: selectedLabel.length,
      revealedPrefixOpenings,
      verificationBoundary: makeVerificationBoundary([
        `All ${bits} MSB-first SHA-256 digit openings verified for ${seenOracles.size} distinct oracle(s)`,
        `All observations resolve to the same binary payout prefix '${selectedLabel}' (revealing ${selectedLabel.length} prefix opening(s) per oracle)`,
        `Distinct valid oracle observations (${seenOracles.size}) meet quorum threshold (${threshold})`,
      ]),
    };
  }

  if (receipt.kind === "timeout") {
    const times = offer.timestamps;
    if (offer.terms.timeout === null && !times) {
      throw new HdkOpeningError("NO_TIMEOUT_AGREED", "Offer does not define a timeout exit");
    }
    return {
      kind: "timeout",
      label: null,
      exitIndex: offer.terms.outcomes.size,
      outputs: times ? times.refund_outputs : offer.terms.timeout!.outputs,
      matchedOracles: [],
      threshold: 0,
      ...(times ? { timeoutTimestamp: times.refund_time } : { timeoutHeight: offer.terms.timeout!.height }),
      verificationBoundary: makeVerificationBoundary([
        times
          ? `Refund time ${times.refund_time} requires a separate chain median time past check`
          : `Offer includes a timeout exit at block height ${offer.terms.timeout!.height} (chain height maturity is NOT verified)`,
      ]),
    };
  }

  throw new HdkOpeningError("INVALID_RECEIPT", "Unknown receipt variant");
}

/** Parse raw UTF-8 Receipt JSON and verify it against an Offer or Archive. */
export async function verifyReceiptJson(
  offerOrArchive: Offer | OfferInput | Archive | ArchiveInput,
  json: Uint8Array | string,
  options: ParseJsonOptions = {},
): Promise<VerifiedOpeningResult> {
  const receipt = parseReceiptJson(json, options);
  return verifyReceipt(offerOrArchive, receipt);
}
