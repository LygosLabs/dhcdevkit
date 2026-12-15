import {
  bytesToHex,
  equalBytes,
  sha256,
  utf8EncodeStrict,
} from "./bytes.js";
import { HdkExchangeError } from "./errors.js";
import {
  escapeCanonicalJsonString,
  parseStrictJson,
  serializeDigest,
  serializeParty,
  type ParseJsonOptions,
} from "./json.js";
import {
  reviewAccept,
  reviewArchive,
  reviewBackupAck,
  reviewBackupAcks,
  reviewOffer,
  reviewSign,
} from "./review.js";
import {
  checkFields,
  normalizeDigest,
  normalizeDigestInput,
  normalizeParty,
  normalizeRole,
  readObjectEntries,
} from "./schema.js";
import type {
  Accept,
  Archive,
  BackupAck,
  Digest,
  ExchangeFrameRetryResult,
  ExchangeFrameSlot,
  ExchangeFundingEligibility,
  ExchangePins,
  ExchangePinsInput,
  ExchangeSnapshot,
  ExchangeStage,
  ExchangeStatus,
  ExchangeTranscriptSlot,
  ExchangeVerificationBoundary,
  ExchangeVerifier,
  Offer,
  Party,
  RestoreExchangeOptions,
  Role,
  Sign,
} from "./types.js";
import {
  decodeAccept,
  decodeBackupAck,
  decodeOffer,
  decodeSign,
  encodeFrame,
  MAX_FRAME_SIZE,
} from "./wire.js";

/** ASCII `"HDKX"` (`48 44 4b 58`) magic for v1 local exchange transcripts. */
export const EXCHANGE_TRANSCRIPT_MAGIC: Uint8Array = new Uint8Array([
  0x48, 0x44, 0x4b, 0x58,
]);

/** Binary format version for v1 local exchange transcripts. */
export const EXCHANGE_TRANSCRIPT_VERSION = 1 as const;

/** Exact 5-byte prefix `HDKX\x01` (`48 44 4b 58 01`). */
export const EXCHANGE_TRANSCRIPT_PREFIX: Uint8Array = new Uint8Array([
  0x48, 0x44, 0x4b, 0x58, 0x01,
]);

/** Fixed 5-slot storage order in an `HDKX` v1 transcript. */
export const EXCHANGE_TRANSCRIPT_SLOTS: readonly ExchangeTranscriptSlot[] = [
  "offer",
  "accept",
  "sign",
  "borrower-ack",
  "lender-ack",
] as const;

/** Fixed number of length-prefixed frame slots in an `HDKX` v1 transcript. */
export const EXCHANGE_TRANSCRIPT_SLOT_COUNT = 5;

/**
 * Exact maximum byte length of a v1 `HDKX` transcript:
 * `5 + 5 * (4 + MAX_FRAME_SIZE)` = `20,971,545` bytes.
 * Matches Rust `hdk::exchange::MAX_TRANSCRIPT_SIZE`.
 */
export const MAX_EXCHANGE_TRANSCRIPT_SIZE =
  EXCHANGE_TRANSCRIPT_PREFIX.byteLength +
  EXCHANGE_TRANSCRIPT_SLOT_COUNT * (4 + MAX_FRAME_SIZE);

const DEFAULT_MAX_PINS_JSON_BYTES = 64 * 1024;
const PINS_REQUIRED_FIELDS = [
  "role",
  "party",
  "approved",
  "transcript_sha256",
] as const;
const VERIFIER_REQUIRED_METHODS = [
  "verifyOffer",
  "verifyAccept",
  "verifySign",
  "verifyArchive",
  "verifyBackupAck",
  "verifyBackupAcks",
] as const;

const VALID_FRAME_SLOTS = new Set<string>([
  "offer",
  "accept",
  "sign",
  "archive",
  "borrower-ack",
  "lender-ack",
]);

const INTERNAL_CONSTRUCT = Symbol("ExchangeTranscript.internal");

function assertValidFrameSlot(slot: unknown): asserts slot is ExchangeFrameSlot {
  if (typeof slot !== "string" || !VALID_FRAME_SLOTS.has(slot)) {
    throw new HdkExchangeError(
      "INVALID_TYPE",
      `Unknown exchange frame slot ${JSON.stringify(slot)}`,
    );
  }
}

function assertUint8Array(value: unknown, label: string): asserts value is Uint8Array {
  if (!(value instanceof Uint8Array)) {
    throw new HdkExchangeError("INVALID_TYPE", `Expected Uint8Array ${label}`);
  }
}

function copyBytes(bytes: Uint8Array): Uint8Array {
  const out = new Uint8Array(bytes.byteLength);
  out.set(bytes);
  return out;
}

function assertValidVerifier(verifier: unknown): asserts verifier is ExchangeVerifier {
  if (
    verifier === null ||
    (typeof verifier !== "object" && typeof verifier !== "function")
  ) {
    throw new HdkExchangeError(
      "INVALID_TYPE",
      "Expected ExchangeVerifier object implementing verifyOffer/verifyAccept/verifySign/verifyArchive/verifyBackupAck/verifyBackupAcks",
    );
  }
  const candidate = verifier as Record<string, unknown>;
  for (const method of VERIFIER_REQUIRED_METHODS) {
    if (typeof candidate[method] !== "function") {
      throw new HdkExchangeError(
        "INVALID_TYPE",
        `Supplied ExchangeVerifier is missing required method '${method}'`,
      );
    }
  }
}

function normalizePinsInternal(
  value: unknown,
  path: string,
  allowHexDigests: boolean,
): ExchangePins {
  const obj = readObjectEntries(value, path);
  checkFields(obj, PINS_REQUIRED_FIELDS, [], path);

  const role = normalizeRole(obj.get("role"), `${path}.role`);
  const party = normalizeParty(obj.get("party"), `${path}.party`);

  const rawApproved = obj.get("approved");
  let approved: Digest | null;
  if (rawApproved === null) {
    approved = null;
  } else if (allowHexDigests) {
    approved = normalizeDigestInput(rawApproved as never, `${path}.approved`);
  } else {
    approved = normalizeDigest(rawApproved, `${path}.approved`);
  }

  const rawTranscriptSha = obj.get("transcript_sha256");
  const transcript_sha256 = allowHexDigests
    ? normalizeDigestInput(rawTranscriptSha as never, `${path}.transcript_sha256`)
    : normalizeDigest(rawTranscriptSha, `${path}.transcript_sha256`);

  return {
    role,
    party,
    approved,
    transcript_sha256,
  };
}

/**
 * Normalize and strictly validate a trusted local `ExchangePins` object.
 * Accepts 32-byte `Uint8Array`, 32-element `number[]`, or 64-char lowercase hex
 * digests for `approved` (when non-null) and `transcript_sha256`.
 */
export function normalizeExchangePins(
  input: ExchangePins | ExchangePinsInput,
  path = "$",
): ExchangePins {
  return normalizePinsInternal(input, path, true);
}

/**
 * Parse a Rust `serde_json`-encoded `hdk::exchange::Pins` JSON string or UTF-8 bytes.
 *
 * Strictly enforces `deny_unknown_fields`, rejects duplicate keys, BOM, trailing
 * data, invalid 48-byte hex keys, invalid roles, and non-u8 digest elements.
 */
export function parseExchangePinsJson(
  json: Uint8Array | string,
  options: ParseJsonOptions = {},
): ExchangePins {
  const maxBytes = options.maxBytes ?? DEFAULT_MAX_PINS_JSON_BYTES;
  const parsed = parseStrictJson(json, {
    ...options,
    maxBytes,
  });
  return normalizePinsInternal(parsed, "$", false);
}

/**
 * Serialize `ExchangePins` into exact Rust `serde_json::to_string(&pins)` format.
 */
export function serializeExchangePinsJson(pins: ExchangePins | ExchangePinsInput): string {
  const normalized = normalizeExchangePins(pins);
  const approvedJson =
    normalized.approved === null ? "null" : serializeDigest(normalized.approved);
  return (
    `{"role":${escapeCanonicalJsonString(normalized.role)}` +
    `,"party":${serializeParty(normalized.party)}` +
    `,"approved":${approvedJson}` +
    `,"transcript_sha256":${serializeDigest(normalized.transcript_sha256)}}`
  );
}

/**
 * Serialize `ExchangePins` into exact UTF-8 bytes matching Rust `serde_json::to_vec(&pins)`.
 */
export function serializeExchangePinsBytes(
  pins: ExchangePins | ExchangePinsInput,
): Uint8Array {
  return utf8EncodeStrict(serializeExchangePinsJson(pins));
}

function deriveStage(
  approved: Digest | null,
  hasAccept: boolean,
  hasSign: boolean,
  hasBorrowerAck: boolean,
  hasLenderAck: boolean,
): ExchangeStage {
  if (approved === null) {
    return { kind: "review" };
  }
  if (!hasAccept) {
    return { kind: "awaiting-accept" };
  }
  if (!hasSign) {
    return { kind: "awaiting-sign" };
  }
  if (hasBorrowerAck && hasLenderAck) {
    return { kind: "backed-up" };
  }
  return {
    kind: "awaiting-backups",
    borrower: hasBorrowerAck,
    lender: hasLenderAck,
  };
}

function deriveFundingEligibility(
  signaturesVerified: boolean,
  stage: ExchangeStage,
  hasFullFundingPlan: boolean,
): ExchangeFundingEligibility {
  if (!signaturesVerified) {
    return "not-verified";
  }
  switch (stage.kind) {
    case "review":
      return "not-approved";
    case "awaiting-accept":
    case "awaiting-sign":
      return "awaiting-signatures";
    case "awaiting-backups":
      return "awaiting-backups";
    case "backed-up":
      return hasFullFundingPlan
        ? "ready-for-wallet-handoff"
        : "requires-funding-resolution";
  }
}

function makeExchangeVerificationBoundary(
  signaturesVerified: boolean,
  hasAccept: boolean,
  hasSign: boolean,
  hasBorrowerAck: boolean,
  hasLenderAck: boolean,
): ExchangeVerificationBoundary {
  const structuralChecks: string[] = [
    "HDKX v1 prefix, 5-slot layout, slot length bounds (<= 4 MiB each), total size bound (<= 20,971,545 bytes), and zero trailing bytes",
    "Exact SHA-256 transcript digest equality against caller-supplied trusted pins.transcript_sha256",
    "Canonical HDK v1 wire framing and Offer ID consistency across all populated transcript slots",
    "Local role and both local party public keys (exits and joint) match the Offer",
    "Local approval pin consistency and strict slot prerequisite ordering (Offer -> Approval -> Accept -> Sign -> BackupAcks)",
    "Structural and economic Offer/Accept/Sign/Archive/BackupAck review and SHRINCS v0.2.0 byte-length/mode framing",
  ];
  if (hasSign) {
    structuralChecks.push(
      "Canonical derived Archive frame fits within 4 MiB wire limit and matches any BackupAck archive_sha256",
    );
  }
  if (hasBorrowerAck || hasLenderAck) {
    structuralChecks.push(
      "BackupAck role matches its transcript slot (no borrower/lender role substitution)",
    );
  }

  const rollbackNote =
    "Stale pins and rollback replay cannot be detected here: replaying an older transcript together with its older Pins passes digest verification unless Pins are kept in an independently authenticated, rollback-protected local store.";
  const externalStateNote =
    "Bitcoin chain state (UTXO existence, confirmations, unspent status, funding tx witnesses, timelock maturity), counterparty/oracle key authentication, one-use signer exclusion, and remote backup durability are NOT verified.";

  if (!signaturesVerified) {
    return {
      mode: "structural-only",
      signaturesVerified: false,
      verified: structuralChecks,
      notVerified: {
        shrincsSignatures: false,
        rollbackProtection: false,
        bitcoinChainState: false,
        keyAuthentication: false,
        backupDurability: false,
        notes: [
          "Structural-only inspection: SHRINCS cryptographic signatures (oracle announcements, lender/borrower exit batches, backup acks) and P2MR script/sighash derivation were NOT verified. Never treat structural-only output as authorized, signed, backed up, or eligible for funding without running a cryptographic verifier (e.g., hdk-wasm or Rust hdk::exchange::Exchange::restore).",
          rollbackNote,
          externalStateNote,
        ],
      },
    };
  }

  const verified = [...structuralChecks];
  verified.push(
    "Oracle announcement SHRINCS signature(s) and P2MR exit plan verified via caller-supplied ExchangeVerifier",
  );
  if (hasAccept) {
    verified.push(
      "Complete lender exit batch SHRINCS signatures verified via caller-supplied ExchangeVerifier",
    );
  }
  if (hasSign) {
    verified.push(
      "Complete borrower exit batch SHRINCS signatures and canonical Archive verified via caller-supplied ExchangeVerifier",
    );
  }
  if (hasBorrowerAck && hasLenderAck) {
    verified.push(
      "Both borrower and lender BackupAck SHRINCS signatures over Offer ID and Archive SHA-256 verified via caller-supplied ExchangeVerifier",
    );
  } else if (hasBorrowerAck) {
    verified.push(
      "Borrower BackupAck SHRINCS signature over Offer ID and Archive SHA-256 verified via caller-supplied ExchangeVerifier",
    );
  } else if (hasLenderAck) {
    verified.push(
      "Lender BackupAck SHRINCS signature over Offer ID and Archive SHA-256 verified via caller-supplied ExchangeVerifier",
    );
  }

  return {
    mode: "cryptographic-verifier",
    signaturesVerified: true,
    verified,
    notVerified: {
      rollbackProtection: false,
      bitcoinChainState: false,
      keyAuthentication: false,
      backupDurability: false,
      notes: [rollbackNote, externalStateNote],
    },
  };
}

interface ExchangeTranscriptData {
  readonly pins: ExchangePins;
  readonly offerId: Digest;
  readonly transcriptSha256: Digest;
  readonly archiveSha256: Digest | null;
  readonly offer: Offer;
  readonly accept: Accept | null;
  readonly sign: Sign | null;
  readonly archive: Archive | null;
  readonly borrowerAck: BackupAck | null;
  readonly lenderAck: BackupAck | null;
  readonly frames: ReadonlyMap<ExchangeFrameSlot, Uint8Array>;
  readonly stage: ExchangeStage;
  readonly status: ExchangeStatus;
  readonly verificationBoundary: ExchangeVerificationBoundary;
}

/**
 * Immutable restored view of a local HDK v1 `HDKX` exchange transcript and its
 * separately stored trusted `ExchangePins`.
 *
 * Restricted intentionally to reading, inspecting, checking exact duplicate
 * retry frames for already-completed slots, and canonically re-encoding the
 * exact restored transcript and pins. It never generates keys, issues
 * signatures, builds PSBTs, or advances an exchange.
 */
export class ExchangeTranscript {
  readonly #pins: ExchangePins;
  readonly #offerId: Digest;
  readonly #offerIdHex: string;
  readonly #approvedHex: string | null;
  readonly #transcriptSha256: Digest;
  readonly #transcriptSha256Hex: string;
  readonly #archiveSha256: Digest | null;
  readonly #archiveSha256Hex: string | null;
  readonly #offer: Offer;
  readonly #accept: Accept | null;
  readonly #sign: Sign | null;
  readonly #archive: Archive | null;
  readonly #borrowerAck: BackupAck | null;
  readonly #lenderAck: BackupAck | null;
  readonly #frames: ReadonlyMap<ExchangeFrameSlot, Uint8Array>;
  readonly #stage: ExchangeStage;
  readonly #status: ExchangeStatus;
  readonly #verificationBoundary: ExchangeVerificationBoundary;

  private constructor(token: symbol, data: ExchangeTranscriptData) {
    if (token !== INTERNAL_CONSTRUCT) {
      throw new HdkExchangeError(
        "INVALID_TYPE",
        "Construct ExchangeTranscript via restoreExchangeTranscript() or ExchangeTranscript.restore()",
      );
    }
    this.#pins = data.pins;
    this.#offerId = data.offerId;
    this.#offerIdHex = bytesToHex(data.offerId);
    this.#approvedHex =
      data.pins.approved === null ? null : bytesToHex(data.pins.approved);
    this.#transcriptSha256 = data.transcriptSha256;
    this.#transcriptSha256Hex = bytesToHex(data.transcriptSha256);
    this.#archiveSha256 = data.archiveSha256;
    this.#archiveSha256Hex =
      data.archiveSha256 === null ? null : bytesToHex(data.archiveSha256);
    this.#offer = data.offer;
    this.#accept = data.accept;
    this.#sign = data.sign;
    this.#archive = data.archive;
    this.#borrowerAck = data.borrowerAck;
    this.#lenderAck = data.lenderAck;
    this.#frames = data.frames;
    this.#stage = data.stage;
    this.#status = data.status;
    this.#verificationBoundary = data.verificationBoundary;
  }

  /** Restore a v1 `HDKX` transcript against trusted local `ExchangePins`. */
  static restore(
    transcript: Uint8Array,
    pins: ExchangePins | ExchangePinsInput,
    options?: RestoreExchangeOptions,
  ): Promise<ExchangeTranscript> {
    return restoreExchangeTranscriptImpl(transcript, pins, options, (data) => {
      return new ExchangeTranscript(INTERNAL_CONSTRUCT, data);
    });
  }

  get role(): Role {
    return this.#pins.role;
  }

  get party(): Party {
    return { ...this.#pins.party };
  }

  get approved(): Digest | null {
    return this.#pins.approved === null ? null : copyBytes(this.#pins.approved);
  }

  get approvedHex(): string | null {
    return this.#approvedHex;
  }

  get offerId(): Digest {
    return copyBytes(this.#offerId);
  }

  get offerIdHex(): string {
    return this.#offerIdHex;
  }

  get transcriptSha256(): Digest {
    return copyBytes(this.#transcriptSha256);
  }

  get transcriptSha256Hex(): string {
    return this.#transcriptSha256Hex;
  }

  get archiveSha256(): Digest | null {
    return this.#archiveSha256 === null ? null : copyBytes(this.#archiveSha256);
  }

  get archiveSha256Hex(): string | null {
    return this.#archiveSha256Hex;
  }

  get offer(): Offer {
    return this.#offer;
  }

  get accept(): Accept | null {
    return this.#accept;
  }

  get sign(): Sign | null {
    return this.#sign;
  }

  get archive(): Archive | null {
    return this.#archive;
  }

  get borrowerAck(): BackupAck | null {
    return this.#borrowerAck;
  }

  get lenderAck(): BackupAck | null {
    return this.#lenderAck;
  }

  get stage(): ExchangeStage {
    return { ...this.#stage };
  }

  get status(): ExchangeStatus {
    return {
      ...this.#status,
      stage: { ...this.#stage },
    };
  }

  get signaturesVerified(): boolean {
    return this.#status.signaturesVerified;
  }

  get verificationBoundary(): ExchangeVerificationBoundary {
    return this.#verificationBoundary;
  }

  /** Return a defensive copy of the trusted local `ExchangePins`. */
  pins(): ExchangePins {
    return {
      role: this.#pins.role,
      party: { ...this.#pins.party },
      approved: this.#pins.approved === null ? null : copyBytes(this.#pins.approved),
      transcript_sha256: copyBytes(this.#pins.transcript_sha256),
    };
  }

  /** Whether the canonical HDK v1 wire frame for `slot` is populated or derived. */
  hasFrame(slot: ExchangeFrameSlot): boolean {
    assertValidFrameSlot(slot);
    return this.#frames.has(slot);
  }

  /**
   * Return a defensive copy of the exact canonical HDK v1 wire frame bytes for
   * delivery, retry, or archive storage. Never invokes a signer.
   */
  frame(slot: ExchangeFrameSlot): Uint8Array {
    assertValidFrameSlot(slot);
    const bytes = this.#frames.get(slot);
    if (bytes === undefined) {
      throw new HdkExchangeError(
        "EXCHANGE_FRAME_UNAVAILABLE",
        `Exchange frame '${slot}' is not available at stage '${this.#stage.kind}'`,
      );
    }
    return copyBytes(bytes);
  }

  /**
   * Verify a retried/redelivered frame against an already-completed slot.
   *
   * Matches Rust `Exchange::post`'s duplicate-retry branch: exact byte equality
   * returns `{ status: "duplicate", ... }`, any byte difference throws
   * `EXCHANGE_CONFLICTING_FRAME`, and an unpopulated slot throws
   * `EXCHANGE_FRAME_UNAVAILABLE` (this API never advances an exchange).
   */
  checkRetryFrame(
    slot: ExchangeFrameSlot,
    candidateBytes: Uint8Array,
  ): ExchangeFrameRetryResult {
    assertValidFrameSlot(slot);
    assertUint8Array(candidateBytes, "candidate frame bytes");
    const cached = this.#frames.get(slot);
    if (cached === undefined) {
      throw new HdkExchangeError(
        "EXCHANGE_FRAME_UNAVAILABLE",
        `Exchange slot '${slot}' is not completed yet at stage '${this.#stage.kind}'`,
      );
    }
    if (!equalBytes(candidateBytes, cached)) {
      throw new HdkExchangeError(
        "EXCHANGE_CONFLICTING_FRAME",
        `Conflicting '${slot}' frame bytes do not match already-recorded canonical frame`,
      );
    }
    return {
      status: "duplicate",
      slot,
      byteLength: cached.byteLength,
      signaturesVerified: this.#status.signaturesVerified,
    };
  }

  /**
   * Canonically re-encode every populated message using the HDK v1 wire codec
   * and produce the exact deterministic `HDKX\x01` transcript plus matching
   * Rust-compatible `Pins` JSON bytes.
   */
  async snapshot(): Promise<ExchangeSnapshot> {
    const slotFrames: Uint8Array[] = [
      await encodeFrame("offer", this.#offer),
      this.#accept !== null ? await encodeFrame("accept", this.#accept) : new Uint8Array(0),
      this.#sign !== null ? await encodeFrame("sign", this.#sign) : new Uint8Array(0),
      this.#borrowerAck !== null
        ? await encodeFrame("ack", this.#borrowerAck)
        : new Uint8Array(0),
      this.#lenderAck !== null
        ? await encodeFrame("ack", this.#lenderAck)
        : new Uint8Array(0),
    ];

    let totalLen = EXCHANGE_TRANSCRIPT_PREFIX.byteLength;
    for (const frame of slotFrames) {
      totalLen += 4 + frame.byteLength;
    }
    if (totalLen > MAX_EXCHANGE_TRANSCRIPT_SIZE) {
      throw new HdkExchangeError(
        "EXCHANGE_LIMIT_EXCEEDED",
        `Encoded exchange transcript size ${totalLen} exceeds maximum ${MAX_EXCHANGE_TRANSCRIPT_SIZE} bytes`,
      );
    }

    const transcript = new Uint8Array(totalLen);
    const view = new DataView(transcript.buffer, transcript.byteOffset, transcript.byteLength);
    transcript.set(EXCHANGE_TRANSCRIPT_PREFIX, 0);
    let offset = EXCHANGE_TRANSCRIPT_PREFIX.byteLength;
    for (const frame of slotFrames) {
      view.setUint32(offset, frame.byteLength, false);
      offset += 4;
      transcript.set(frame, offset);
      offset += frame.byteLength;
    }

    const digest = await sha256(transcript);
    if (!equalBytes(digest, this.#transcriptSha256)) {
      throw new HdkExchangeError(
        "EXCHANGE_DIGEST_MISMATCH",
        "Re-encoded canonical transcript SHA-256 differs from pinned transcript_sha256",
      );
    }

    const pins = this.pins();
    const pinsJson = serializeExchangePinsJson(pins);
    const pinsJsonBytes = utf8EncodeStrict(pinsJson);

    return {
      transcript,
      pins,
      pinsJson,
      pinsJsonBytes,
      transcriptSha256Hex: bytesToHex(digest),
    };
  }
}

/**
 * Restore and strictly validate an HDK v1 local exchange transcript (`HDKX\x01`)
 * against separately stored trusted `ExchangePins`.
 *
 * Without `options.verifier`, performs structural, framing, digest, pin, role,
 * approval, and slot-order inspection ONLY: `signaturesVerified` is `false`,
 * every `verified*` milestone is `false`, and `fundingEligibility` is
 * `"not-verified"`.
 *
 * Supplying `options.verifier` (such as an initialized `hdk-wasm` verifier or
 * module namespace) delegates cryptographic SHRINCS and P2MR verification of
 * every populated slot without duplicating Rust cryptography.
 *
 * Neither mode can detect replay of an older transcript paired with its older
 * pins; rollback protection must be enforced by the application's local store.
 */
export async function restoreExchangeTranscript(
  transcript: Uint8Array,
  pins: ExchangePins | ExchangePinsInput,
  options: RestoreExchangeOptions = {},
): Promise<ExchangeTranscript> {
  return ExchangeTranscript.restore(transcript, pins, options);
}

async function restoreExchangeTranscriptImpl(
  transcript: Uint8Array,
  pins: ExchangePins | ExchangePinsInput,
  options: RestoreExchangeOptions = {},
  construct: (data: ExchangeTranscriptData) => ExchangeTranscript,
): Promise<ExchangeTranscript> {
  assertUint8Array(transcript, "exchange transcript bytes");
  if (transcript.byteLength > MAX_EXCHANGE_TRANSCRIPT_SIZE) {
    throw new HdkExchangeError(
      "EXCHANGE_LIMIT_EXCEEDED",
      `Exchange transcript size ${transcript.byteLength} exceeds maximum ${MAX_EXCHANGE_TRANSCRIPT_SIZE} bytes`,
    );
  }
  if (transcript.byteLength < EXCHANGE_TRANSCRIPT_PREFIX.byteLength) {
    throw new HdkExchangeError(
      "UNSUPPORTED_EXCHANGE_TRANSCRIPT",
      `Exchange transcript is too short (${transcript.byteLength} bytes; expected 5-byte HDKX v1 prefix)`,
    );
  }
  for (let i = 0; i < EXCHANGE_TRANSCRIPT_PREFIX.byteLength; i++) {
    if (transcript[i] !== EXCHANGE_TRANSCRIPT_PREFIX[i]) {
      throw new HdkExchangeError(
        "UNSUPPORTED_EXCHANGE_TRANSCRIPT",
        "Unsupported exchange transcript magic or version (expected HDKX version 1)",
      );
    }
  }

  const normalizedPins = normalizeExchangePins(pins);
  const verifier = options.verifier;
  if (verifier !== undefined) {
    assertValidVerifier(verifier);
  }

  const transcriptCopy = copyBytes(transcript);
  const actualTranscriptSha256 = await sha256(transcriptCopy);
  if (!equalBytes(actualTranscriptSha256, normalizedPins.transcript_sha256)) {
    throw new HdkExchangeError(
      "EXCHANGE_DIGEST_MISMATCH",
      `Transcript SHA-256 ${bytesToHex(actualTranscriptSha256)} differs from pinned transcript_sha256 ${bytesToHex(normalizedPins.transcript_sha256)}`,
    );
  }

  // Parse exact 5 length-prefixed slots
  const view = new DataView(
    transcriptCopy.buffer,
    transcriptCopy.byteOffset,
    transcriptCopy.byteLength,
  );
  let offset = EXCHANGE_TRANSCRIPT_PREFIX.byteLength;
  const rawSlots: (Uint8Array | null)[] = [];

  for (let i = 0; i < EXCHANGE_TRANSCRIPT_SLOT_COUNT; i++) {
    if (offset + 4 > transcriptCopy.byteLength) {
      throw new HdkExchangeError(
        "TRUNCATED_EXCHANGE_TRANSCRIPT",
        `Truncated length prefix for transcript slot ${i} ('${EXCHANGE_TRANSCRIPT_SLOTS[i]!}')`,
      );
    }
    const len = view.getUint32(offset, false);
    offset += 4;
    if (len > MAX_FRAME_SIZE) {
      throw new HdkExchangeError(
        "EXCHANGE_LIMIT_EXCEEDED",
        `Transcript slot ${i} ('${EXCHANGE_TRANSCRIPT_SLOTS[i]!}') length ${len} exceeds maximum frame size ${MAX_FRAME_SIZE}`,
      );
    }
    if (offset + len > transcriptCopy.byteLength) {
      throw new HdkExchangeError(
        "TRUNCATED_EXCHANGE_TRANSCRIPT",
        `Truncated payload for transcript slot ${i} ('${EXCHANGE_TRANSCRIPT_SLOTS[i]!}'): declared ${len} bytes, only ${transcriptCopy.byteLength - offset} available`,
      );
    }
    rawSlots.push(
      len === 0 ? null : copyBytes(transcriptCopy.subarray(offset, offset + len)),
    );
    offset += len;
  }

  if (offset !== transcriptCopy.byteLength) {
    throw new HdkExchangeError(
      "TRAILING_DATA",
      `Unexpected ${transcriptCopy.byteLength - offset} trailing byte(s) after transcript slot 4`,
    );
  }

  const offerFrame = rawSlots[0]!;
  const acceptFrame = rawSlots[1]!;
  const signFrame = rawSlots[2]!;
  const borrowerAckFrame = rawSlots[3]!;
  const lenderAckFrame = rawSlots[4]!;

  // Slot 0: Offer (required)
  if (offerFrame === null) {
    throw new HdkExchangeError(
      "EXCHANGE_SLOT_ORDER",
      "Transcript slot 0 ('offer') is required and cannot be empty",
    );
  }
  const offer = await decodeOffer(offerFrame);
  const expectedLocalParty =
    normalizedPins.role === "borrower" ? offer.borrower : offer.lender;
  if (
    expectedLocalParty.exits !== normalizedPins.party.exits ||
    expectedLocalParty.joint !== normalizedPins.party.joint
  ) {
    throw new HdkExchangeError(
      "EXCHANGE_PARTY_MISMATCH",
      `Offer ${normalizedPins.role} public keys differ from locally pinned party keys`,
    );
  }

  const offerReview = await reviewOffer(offer);
  if (!offerReview.valid) {
    throw new HdkExchangeError(
      "EXCHANGE_INVALID_FRAME",
      `Offer failed structural review: ${offerReview.issues.map((i) => i.message).join("; ")}`,
    );
  }

  // Local approval pin consistency & gating of slots 1..4
  if (normalizedPins.approved !== null) {
    if (!equalBytes(offerReview.offerId, normalizedPins.approved)) {
      throw new HdkExchangeError(
        "EXCHANGE_APPROVAL_MISMATCH",
        `Pinned approved ID ${bytesToHex(normalizedPins.approved)} does not match Offer ID ${offerReview.offerIdHex}`,
      );
    }
  } else if (
    acceptFrame !== null ||
    signFrame !== null ||
    borrowerAckFrame !== null ||
    lenderAckFrame !== null
  ) {
    throw new HdkExchangeError(
      "EXCHANGE_APPROVAL_REQUIRED",
      "Transcript contains reply or acknowledgment slots while pins.approved is null",
    );
  }

  const frames = new Map<ExchangeFrameSlot, Uint8Array>();
  frames.set("offer", offerFrame);

  // Slot 1: Accept (requires approval)
  let accept: Accept | null = null;
  if (acceptFrame !== null) {
    accept = await decodeAccept(acceptFrame, normalizedPins.approved!);
    const acceptReview = await reviewAccept(accept, offer);
    if (!acceptReview.valid) {
      throw new HdkExchangeError(
        "EXCHANGE_INVALID_FRAME",
        `Accept failed structural review: ${acceptReview.issues.map((i) => i.message).join("; ")}`,
      );
    }
    frames.set("accept", acceptFrame);
  }

  // Slot 2: Sign (requires Accept) -> derives canonical Archive frame
  let sign: Sign | null = null;
  let archive: Archive | null = null;
  let archiveFrame: Uint8Array | null = null;
  let archiveSha256: Digest | null = null;

  if (signFrame !== null) {
    if (accept === null) {
      throw new HdkExchangeError(
        "EXCHANGE_SLOT_ORDER",
        "Transcript slot 2 ('sign') requires slot 1 ('accept')",
      );
    }
    sign = await decodeSign(signFrame, normalizedPins.approved!);
    const signReview = await reviewSign(sign, offer);
    if (!signReview.valid) {
      throw new HdkExchangeError(
        "EXCHANGE_INVALID_FRAME",
        `Sign failed structural review: ${signReview.issues.map((i) => i.message).join("; ")}`,
      );
    }

    archive = { offer, accept, sign };
    // Mirrors Rust Exchange::post(Frame::Sign): the 3 individual frames can fit while their archive cannot.
    archiveFrame = await encodeFrame("archive", archive);
    const archiveReview = await reviewArchive(archive);
    if (!archiveReview.valid) {
      throw new HdkExchangeError(
        "EXCHANGE_INVALID_FRAME",
        `Derived archive failed structural review: ${archiveReview.issues.map((i) => i.message).join("; ")}`,
      );
    }
    archiveSha256 = await sha256(archiveFrame);

    frames.set("sign", signFrame);
    frames.set("archive", archiveFrame);
  }

  // Slot 3: Borrower BackupAck (requires Sign / Archive)
  let borrowerAck: BackupAck | null = null;
  if (borrowerAckFrame !== null) {
    if (archive === null || archiveSha256 === null) {
      throw new HdkExchangeError(
        "EXCHANGE_SLOT_ORDER",
        "Transcript slot 3 ('borrower-ack') requires slot 2 ('sign')",
      );
    }
    borrowerAck = await decodeBackupAck(borrowerAckFrame, normalizedPins.approved!);
    if (borrowerAck.role !== "borrower") {
      throw new HdkExchangeError(
        "EXCHANGE_ROLE_MISMATCH",
        `Transcript slot 3 ('borrower-ack') contained a '${borrowerAck.role}' BackupAck`,
      );
    }
    const ackReview = await reviewBackupAck(borrowerAck, {
      offer,
      expectedOfferId: normalizedPins.approved!,
      expectedArchiveSha256: archiveSha256,
    });
    if (!ackReview.valid) {
      throw new HdkExchangeError(
        "EXCHANGE_INVALID_FRAME",
        `Borrower BackupAck failed structural review: ${ackReview.issues.map((i) => i.message).join("; ")}`,
      );
    }
    frames.set("borrower-ack", borrowerAckFrame);
  }

  // Slot 4: Lender BackupAck (requires Sign / Archive)
  let lenderAck: BackupAck | null = null;
  if (lenderAckFrame !== null) {
    if (archive === null || archiveSha256 === null) {
      throw new HdkExchangeError(
        "EXCHANGE_SLOT_ORDER",
        "Transcript slot 4 ('lender-ack') requires slot 2 ('sign')",
      );
    }
    lenderAck = await decodeBackupAck(lenderAckFrame, normalizedPins.approved!);
    if (lenderAck.role !== "lender") {
      throw new HdkExchangeError(
        "EXCHANGE_ROLE_MISMATCH",
        `Transcript slot 4 ('lender-ack') contained a '${lenderAck.role}' BackupAck`,
      );
    }
    const ackReview = await reviewBackupAck(lenderAck, {
      offer,
      expectedOfferId: normalizedPins.approved!,
      expectedArchiveSha256: archiveSha256,
    });
    if (!ackReview.valid) {
      throw new HdkExchangeError(
        "EXCHANGE_INVALID_FRAME",
        `Lender BackupAck failed structural review: ${ackReview.issues.map((i) => i.message).join("; ")}`,
      );
    }
    frames.set("lender-ack", lenderAckFrame);
  }

  if (archive !== null && borrowerAck !== null && lenderAck !== null) {
    const pairReview = await reviewBackupAcks(archive, borrowerAck, lenderAck);
    if (!pairReview.valid) {
      throw new HdkExchangeError(
        "EXCHANGE_INVALID_FRAME",
        `BackupAck pair failed structural review: ${pairReview.issues.map((i) => i.message).join("; ")}`,
      );
    }
  }

  // Optional cryptographic verification via deliberately supplied verifier (e.g., hdk-wasm)
  let signaturesVerified = false;
  if (verifier !== undefined) {
    try {
      if (acceptFrame === null) {
        if (normalizedPins.approved === null) {
          await verifier.verifyOffer(copyBytes(offerFrame));
        } else {
          await verifier.verifyOffer(
            copyBytes(offerFrame),
            copyBytes(normalizedPins.approved),
          );
        }
      } else if (signFrame === null) {
        await verifier.verifyAccept(
          copyBytes(offerFrame),
          copyBytes(acceptFrame),
          copyBytes(normalizedPins.approved!),
        );
      } else {
        await verifier.verifySign(
          copyBytes(offerFrame),
          copyBytes(acceptFrame),
          copyBytes(signFrame),
          copyBytes(normalizedPins.approved!),
        );
        if (borrowerAckFrame !== null && lenderAckFrame !== null) {
          await verifier.verifyBackupAcks(
            copyBytes(archiveFrame!),
            copyBytes(normalizedPins.approved!),
            copyBytes(borrowerAckFrame),
            copyBytes(lenderAckFrame),
          );
        } else if (borrowerAckFrame !== null) {
          await verifier.verifyBackupAck(
            copyBytes(archiveFrame!),
            copyBytes(normalizedPins.approved!),
            copyBytes(borrowerAckFrame),
          );
        } else if (lenderAckFrame !== null) {
          await verifier.verifyBackupAck(
            copyBytes(archiveFrame!),
            copyBytes(normalizedPins.approved!),
            copyBytes(lenderAckFrame),
          );
        } else {
          await verifier.verifyArchive(
            copyBytes(archiveFrame!),
            copyBytes(normalizedPins.approved!),
          );
        }
      }
    } catch (err) {
      const detail = err instanceof Error ? err.message : String(err);
      throw new HdkExchangeError(
        "EXCHANGE_VERIFICATION_FAILED",
        `Cryptographic verifier rejected exchange transcript: ${detail}`,
        undefined,
        { cause: err },
      );
    }
    signaturesVerified = true;
  }

  const hasAcceptSlot = accept !== null;
  const hasSignSlot = sign !== null;
  const hasArchive = archive !== null;
  const hasBorrowerAckSlot = borrowerAck !== null;
  const hasLenderAckSlot = lenderAck !== null;
  const hasFullFundingPlan = offer.funding !== undefined;

  const stage = deriveStage(
    normalizedPins.approved,
    hasAcceptSlot,
    hasSignSlot,
    hasBorrowerAckSlot,
    hasLenderAckSlot,
  );

  const status: ExchangeStatus = {
    stage,
    role: normalizedPins.role,
    verificationMode: signaturesVerified ? "cryptographic-verifier" : "structural-only",
    signaturesVerified,
    localApprovalPinned: normalizedPins.approved !== null,
    hasAcceptSlot,
    hasSignSlot,
    hasArchive,
    hasBorrowerAckSlot,
    hasLenderAckSlot,
    localExitReplyPresent:
      normalizedPins.role === "lender" ? hasAcceptSlot : hasSignSlot,
    localBackupAckPresent:
      normalizedPins.role === "borrower" ? hasBorrowerAckSlot : hasLenderAckSlot,
    verifiedAccept: signaturesVerified && hasAcceptSlot,
    verifiedSign: signaturesVerified && hasSignSlot,
    verifiedLocalExitReply:
      signaturesVerified &&
      (normalizedPins.role === "lender" ? hasAcceptSlot : hasSignSlot),
    verifiedArchive: signaturesVerified && hasArchive,
    verifiedBorrowerAck: signaturesVerified && hasBorrowerAckSlot,
    verifiedLenderAck: signaturesVerified && hasLenderAckSlot,
    verifiedFullyAcknowledgedArchive:
      signaturesVerified && hasBorrowerAckSlot && hasLenderAckSlot,
    fundingPlanMode: offerReview.funding.mode,
    hasFullFundingPlan,
    requiresFundingResolution: !hasFullFundingPlan,
    fundingEligibility: deriveFundingEligibility(
      signaturesVerified,
      stage,
      hasFullFundingPlan,
    ),
  };

  const verificationBoundary = makeExchangeVerificationBoundary(
    signaturesVerified,
    hasAcceptSlot,
    hasSignSlot,
    hasBorrowerAckSlot,
    hasLenderAckSlot,
  );

  return construct({
    pins: normalizedPins,
    offerId: offerReview.offerId,
    transcriptSha256: actualTranscriptSha256,
    archiveSha256,
    offer,
    accept,
    sign,
    archive,
    borrowerAck,
    lenderAck,
    frames,
    stage,
    status,
    verificationBoundary,
  });
}
