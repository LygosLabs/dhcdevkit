export type WireKind = "offer" | "accept" | "sign" | "archive" | "ack";

export type Profile = "typed" | "hash-cover";

export type Role = "borrower" | "lender";

/** 32-byte digest (offer ID, event ID, commitment, archive SHA-256, or opening). */
export type Digest = Uint8Array;

/** Accepted digest inputs for API convenience. */
export type DigestInput = Uint8Array | readonly number[] | string;

/** Accepted unsigned 64-bit integer inputs. Numbers must be non-negative safe integers. */
export type Uint64Input = bigint | number;

/** Accepted label map inputs (plain object or Map). */
export type LabelMapInput<V> = ReadonlyMap<string, V> | Readonly<Record<string, V>>;

export interface FrameHeader {
  readonly version: 1;
  readonly network: 1;
  readonly kind: WireKind;
  readonly kindCode: 1 | 2 | 3 | 4 | 5;
  readonly payloadLength: number;
  readonly totalFrameLength: number;
  readonly offerId: Digest;
  readonly offerIdHex: string;
}

export interface Output {
  readonly value: bigint;
  readonly script_pubkey: string;
}

export interface OutputInput {
  readonly value: Uint64Input;
  readonly script_pubkey: string;
}

export interface Reserve {
  readonly outpoint: string;
  readonly output: Output;
}

export interface ReserveInput {
  readonly outpoint: string;
  readonly output: OutputInput;
}

export interface Timeout {
  readonly height: number;
  readonly outputs: readonly Output[];
}

export interface TimeoutInput {
  readonly height: number;
  readonly outputs: readonly OutputInput[];
}

export interface Party {
  readonly exits: string;
  readonly joint: string;
}

export interface Announcement {
  /** Commitments keyed by label in ascending unescaped UTF-8 byte order. */
  readonly commitments: ReadonlyMap<string, Digest>;
  readonly signature: string;
}

export interface AnnouncementInput {
  readonly commitments: LabelMapInput<Uint8Array | readonly number[]>;
  readonly signature: string;
}

export type AdditionalOracle = readonly [key: string, announcement: Announcement];
export type AdditionalOracleInput = readonly [key: string, announcement: AnnouncementInput];

export interface Policy {
  readonly threshold: number;
  readonly additional: readonly AdditionalOracle[];
  readonly bits: number | null;
}

export interface PolicyInput {
  readonly threshold: number;
  readonly additional: readonly AdditionalOracleInput[];
  readonly bits: number | null;
}

export interface Funding {
  readonly inputs: readonly Reserve[];
  readonly change: readonly Output[];
  readonly fee_sats: bigint;
}

export interface FundingInput {
  readonly inputs: readonly ReserveInput[];
  readonly change: readonly OutputInput[];
  readonly fee_sats: Uint64Input;
}

export interface Terms {
  readonly profile: Profile;
  readonly event_id: Digest;
  readonly oracle: string;
  readonly source: string;
  readonly reserve?: Reserve;
  readonly locked_sats: bigint;
  readonly exit_fee_sats: bigint;
  /** Outcomes keyed by label in ascending unescaped UTF-8 byte order. */
  readonly outcomes: ReadonlyMap<string, readonly Output[]>;
  readonly timeout: Timeout | null;
}

export interface TermsInput {
  readonly profile: Profile;
  readonly event_id: Uint8Array | readonly number[];
  readonly oracle: string;
  readonly source: string;
  readonly reserve?: ReserveInput;
  readonly locked_sats: Uint64Input;
  readonly exit_fee_sats: Uint64Input;
  readonly outcomes: LabelMapInput<readonly OutputInput[]>;
  readonly timeout: TimeoutInput | null;
}

export interface Offer {
  readonly terms: Terms;
  readonly borrower: Party;
  readonly lender: Party;
  readonly announcement: Announcement;
  readonly policy?: Policy;
  readonly funding?: Funding;
  readonly timestamps?: {
    readonly outcome_time: number;
    readonly refund_time: number;
    readonly refund_outputs: readonly Output[];
  };
  readonly dlc?: {
    readonly contract_id: string;
    readonly keys: readonly [string, string];
  };
}

export interface OfferInput {
  readonly terms: TermsInput;
  readonly borrower: Party;
  readonly lender: Party;
  readonly announcement: AnnouncementInput;
  readonly policy?: PolicyInput;
  readonly funding?: FundingInput;
  readonly timestamps?: {
    readonly outcome_time: number;
    readonly refund_time: number;
    readonly refund_outputs: readonly OutputInput[];
  };
  readonly dlc?: {
    readonly contract_id: string;
    readonly keys: readonly [string, string];
  };
}

export interface Accept {
  readonly offer_id: Digest;
  readonly lender: readonly string[];
}

export interface AcceptInput {
  readonly offer_id: Uint8Array | readonly number[];
  readonly lender: readonly string[];
}

export interface Sign {
  readonly offer_id: Digest;
  readonly borrower: readonly string[];
}

export interface SignInput {
  readonly offer_id: Uint8Array | readonly number[];
  readonly borrower: readonly string[];
}

export interface Archive {
  readonly offer: Offer;
  readonly accept: Accept;
  readonly sign: Sign;
}

export interface ArchiveInput {
  readonly offer: OfferInput;
  readonly accept: AcceptInput;
  readonly sign: SignInput;
}

export interface BackupAck {
  readonly offer_id: Digest;
  readonly role: Role;
  readonly archive_sha256: Digest;
  readonly signature: string;
}

export interface BackupAckInput {
  readonly offer_id: Uint8Array | readonly number[];
  readonly role: Role;
  readonly archive_sha256: Uint8Array | readonly number[];
  readonly signature: string;
}

export interface WireMessageMap {
  readonly offer: Offer;
  readonly accept: Accept;
  readonly sign: Sign;
  readonly archive: Archive;
  readonly ack: BackupAck;
}

export interface WireMessageInputMap {
  readonly offer: OfferInput;
  readonly accept: AcceptInput;
  readonly sign: SignInput;
  readonly archive: ArchiveInput;
  readonly ack: BackupAckInput;
}

export type WireMessage = WireMessageMap[WireKind];
export type WireMessageInput = WireMessageInputMap[WireKind];

export interface Observation {
  readonly value: bigint;
  readonly openings: readonly Digest[];
}

export interface ObservationInput {
  readonly value: Uint64Input;
  readonly openings: readonly (Uint8Array | readonly number[])[];
}

export interface EventReceipt {
  readonly kind: "event";
  readonly label: string;
  /** 32-byte SHA-256 preimage. */
  readonly opening: Digest;
}

export interface QuorumReceipt {
  readonly kind: "quorum";
  readonly label: string;
  readonly votes: readonly (readonly [oracleIndex: number, opening: Digest])[];
}

export interface NumericReceipt {
  readonly kind: "numeric";
  readonly votes: readonly (readonly [oracleIndex: number, observation: Observation])[];
}

export interface TimeoutReceipt {
  readonly kind: "timeout";
}

export type Receipt = EventReceipt | QuorumReceipt | NumericReceipt | TimeoutReceipt;

export type ShrincsSignatureInfo =
  | {
      readonly valid: true;
      readonly mode: "stateless";
      readonly byteLength: 5777;
    }
  | {
      readonly valid: true;
      readonly mode: "stateful";
      readonly byteLength: number;
      readonly leafHeight: number;
      readonly leafDepth: number;
      readonly leafIndex: bigint;
    }
  | {
      readonly valid: false;
      readonly mode: "invalid";
      readonly byteLength: number;
      readonly expectedByteLength?: number;
      readonly leafDepth?: number;
      readonly reason: string;
    };

export type ScriptType =
  | "p2mr"
  | "p2tr"
  | "p2wpkh"
  | "p2wsh"
  | "witness-other"
  | "non-witness"
  | "empty";

export interface VerificationBoundary {
  readonly verified: readonly string[];
  readonly notVerified: {
    readonly shrincsSignatures: false;
    readonly bitcoinChainState: false;
    readonly keyAuthentication: false;
    readonly notes: readonly string[];
  };
}

export interface ReviewIssue {
  readonly code: string;
  readonly path: string;
  readonly message: string;
}

export interface ParsedOutpoint {
  readonly outpoint: string;
  readonly txid: string;
  readonly vout: number;
  readonly isNull: boolean;
}

export interface ReviewedOutput {
  readonly index: number;
  readonly value: bigint;
  readonly scriptPubkey: string;
  readonly scriptByteLength: number;
  readonly scriptType: ScriptType;
}

export interface ReviewedReserve {
  readonly outpoint: ParsedOutpoint;
  readonly output: ReviewedOutput;
}

export interface NumericInterval {
  readonly start: bigint;
  readonly end: bigint;
  readonly prefixBits: number;
}

export interface ReviewedOutcome {
  readonly lockTime: number;
  readonly exitIndex: number;
  readonly label: string;
  readonly numericRange: NumericInterval | null;
  readonly outputs: readonly ReviewedOutput[];
  readonly totalPayoutSats: bigint;
  readonly feeSats: bigint;
  readonly payoutsByScript: ReadonlyMap<string, bigint>;
}

export type ReviewedTimeout = (
  | { readonly height: number; readonly timestamp?: never }
  | { readonly timestamp: number; readonly height?: never }
) & {
  readonly exitIndex: number;
  readonly outputs: readonly ReviewedOutput[];
  readonly totalPayoutSats: bigint;
  readonly feeSats: bigint;
  readonly payoutsByScript: ReadonlyMap<string, bigint>;
}

export interface ReviewedOracle {
  readonly index: number;
  readonly isPrimary: boolean;
  readonly key: string;
  readonly commitmentCount: number;
  readonly commitments: ReadonlyMap<string, string>;
  readonly signature: ShrincsSignatureInfo;
}

export interface ReviewedFundingPlan {
  readonly inputs: readonly ReviewedReserve[];
  readonly change: readonly ReviewedOutput[];
  readonly totalInputSats: bigint;
  readonly totalChangeSats: bigint;
  readonly lockedSats: bigint;
  readonly feeSats: bigint;
  readonly balanced: boolean;
}

export interface OfferReview {
  readonly offerId: Digest;
  readonly offerIdHex: string;
  readonly valid: boolean;
  readonly issues: readonly ReviewIssue[];
  readonly verificationBoundary: VerificationBoundary;
  readonly profile: Profile;
  readonly eventIdHex: string;
  readonly parties: {
    readonly borrower: Party;
    readonly lender: Party;
  };
  readonly funding: {
    readonly mode: "explicit-plan" | "source-with-reserve" | "source-only";
    readonly source: ParsedOutpoint;
    readonly reserve: ReviewedReserve | null;
    readonly plan: ReviewedFundingPlan | null;
    readonly lockedSats: bigint;
    readonly exitFeeSats: bigint;
    readonly netExitPayoutSats: bigint;
  };
  readonly exits: {
    readonly exitCount: number;
    readonly outcomes: readonly ReviewedOutcome[];
    readonly timeout: ReviewedTimeout | null;
  };
  readonly oraclePolicy: {
    readonly kind: "enumerated" | "numeric";
    readonly bits: number | null;
    readonly domainSize: bigint | null;
    readonly threshold: number;
    readonly oracleCount: number;
    readonly maxNumericWitnessItems: number | null;
    readonly oracles: readonly ReviewedOracle[];
  };
}

export interface ExitBatchReview {
  readonly role: Role;
  readonly offerId: Digest;
  readonly offerIdHex: string;
  readonly matchesOfferId: boolean;
  readonly signatureCount: number;
  readonly expectedSignatureCount: number;
  readonly signatures: readonly ShrincsSignatureInfo[];
  readonly valid: boolean;
  readonly issues: readonly ReviewIssue[];
  readonly verificationBoundary: VerificationBoundary;
}

export interface ArchiveReview {
  readonly offerId: Digest;
  readonly offerIdHex: string;
  readonly archiveFrameByteLength: number;
  readonly archiveSha256: Digest;
  readonly archiveSha256Hex: string;
  readonly valid: boolean;
  readonly issues: readonly ReviewIssue[];
  readonly verificationBoundary: VerificationBoundary;
  readonly offer: OfferReview;
  readonly accept: ExitBatchReview;
  readonly sign: ExitBatchReview;
}

export interface BackupAckReview {
  readonly offerId: Digest;
  readonly offerIdHex: string;
  readonly role: Role;
  readonly archiveSha256: Digest;
  readonly archiveSha256Hex: string;
  readonly signingContext: "hdk/regtest/backup/v1";
  readonly signingPreimage: Uint8Array;
  readonly signingPreimageHex: string;
  readonly expectedSignerJointKey: string | null;
  readonly offerIdMatches: boolean | null;
  readonly archiveSha256Matches: boolean | null;
  readonly signature: ShrincsSignatureInfo;
  readonly valid: boolean;
  readonly issues: readonly ReviewIssue[];
  readonly verificationBoundary: VerificationBoundary;
}

export interface BackupAckPairReview {
  readonly offerId: Digest;
  readonly offerIdHex: string;
  readonly archiveSha256: Digest;
  readonly archiveSha256Hex: string;
  readonly borrower: BackupAckReview | null;
  readonly lender: BackupAckReview | null;
  readonly valid: boolean;
  readonly issues: readonly ReviewIssue[];
  readonly verificationBoundary: VerificationBoundary;
}

export interface VerifiedOpeningResult {
  readonly kind: "event" | "quorum" | "numeric" | "numeric-prefix" | "timeout";
  readonly label: string | null;
  readonly exitIndex: number;
  readonly outputs: readonly Output[];
  readonly matchedOracles: readonly number[];
  readonly threshold: number;
  readonly numericValues?: readonly (readonly [oracleIndex: number, value: bigint])[];
  readonly revealedPrefixLength?: number;
  readonly revealedPrefixOpenings?: ReadonlyMap<number, readonly Digest[]>;
  readonly timeoutHeight?: number;
  readonly timeoutTimestamp?: number;
  readonly verificationBoundary: VerificationBoundary;
}

export type RecoveryNetwork = "experimental-regtest";

export type RecoveryNetworkCode = 1;

export interface RecoveryFundingTxIn {
  /** Previous transaction ID in standard Bitcoin display hex order (64 lowercase hex chars). */
  readonly prevTxid: string;
  readonly prevVout: number;
  readonly outpoint: string;
  readonly scriptSig: Uint8Array;
  readonly scriptSigHex: string;
  readonly sequence: number;
  readonly witness: readonly Uint8Array[];
}

export interface RecoveryFundingTx {
  readonly version: number;
  readonly lockTime: number;
  readonly hasWitness: boolean;
  /** Transaction ID (non-witness double-SHA-256) in Bitcoin display hex order. */
  readonly txid: string;
  /** Witness transaction ID (full consensus double-SHA-256) in Bitcoin display hex order. */
  readonly wtxid: string;
  readonly byteLength: number;
  readonly inputs: readonly RecoveryFundingTxIn[];
  readonly outputs: readonly Output[];
  /** Collateral outpoint derived from this funding transaction (`<txid>:0`). */
  readonly fundingOutpoint: string;
  /** Collateral output (`outputs[0]`) from this funding transaction. */
  readonly collateral: Output;
}

export interface RecoveryBundleHeader {
  readonly version: 1;
  readonly network: RecoveryNetwork;
  readonly networkCode: RecoveryNetworkCode;
  readonly pinnedId: Digest;
  readonly pinnedIdHex: string;
  readonly archiveLength: number;
  readonly fundingTxLength: number;
  readonly totalBundleLength: number;
}

export interface RecoveryBundleInput {
  readonly network?: RecoveryNetwork;
  /** Raw canonical HDK v1 kind-4 Archive frame (including 42-byte header). */
  readonly archiveFrame?: Uint8Array;
  /** Decoded Archive message (canonically encoded if `archiveFrame` is not supplied). */
  readonly archive?: Archive | ArchiveInput;
  /** Exact canonical Bitcoin consensus-encoded funding transaction bytes or lowercase hex. */
  readonly fundingTx: Uint8Array | string;
  /** Optional Offer ID pin; when supplied, must match the archive's derived Offer ID. */
  readonly pinnedId?: DigestInput;
}

export interface DecodeRecoveryBundleOptions {
  /** Expected network marker (only `"experimental-regtest"` is supported). */
  readonly expectedNetwork?: RecoveryNetwork;
  /** Optional locally approved 32-byte Offer ID pin. */
  readonly expectedOfferId?: DigestInput;
  /**
   * Optional SHA-256 pin of the complete encoded bundle bytes (matching `sha256sum`).
   * Checks byte identity only; does not prove origin, signatures, or chain coin status.
   */
  readonly expectedBundleSha256?: DigestInput;
}

export interface RecoveryBundle {
  readonly version: 1;
  readonly network: RecoveryNetwork;
  readonly networkCode: RecoveryNetworkCode;
  readonly pinnedId: Digest;
  readonly pinnedIdHex: string;
  /** Exact raw canonical HDK v1 kind-4 Archive frame (including 42-byte header). */
  readonly archiveFrame: Uint8Array;
  /** Decoded Archive message structurally validated against `pinnedId`. */
  readonly archive: Archive;
  /** SHA-256 of `archiveFrame` (comparable to `BackupAck.archive_sha256`). */
  readonly archiveSha256: Digest;
  readonly archiveSha256Hex: string;
  /** Exact canonical Bitcoin consensus-encoded funding transaction bytes. */
  readonly fundingTxBytes: Uint8Array;
  /** Parsed summary of `fundingTxBytes` (txid, wtxid, outpoint, inputs, outputs). */
  readonly fundingTx: RecoveryFundingTx;
  /** SHA-256 of the complete encoded bundle bytes (including the 32-byte trailer). */
  readonly bundleSha256: Digest;
  readonly bundleSha256Hex: string;
  readonly verificationBoundary: VerificationBoundary;
}

export interface RecoveryFragmentHeader {
  readonly version: 1;
  readonly network: RecoveryNetwork;
  readonly networkCode: RecoveryNetworkCode;
  readonly pinnedId: Digest;
  readonly pinnedIdHex: string;
  readonly bundleSha256: Digest;
  readonly bundleSha256Hex: string;
  readonly totalBytes: number;
  readonly index: number;
  readonly count: number;
  readonly chunkSize: number;
  readonly payloadLength: number;
  readonly totalFrameLength: number;
}

export interface RecoveryFragment extends RecoveryFragmentHeader {
  readonly payload: Uint8Array;
}

export interface RecoveryFragmentInput {
  readonly network?: RecoveryNetwork;
  readonly pinnedId: DigestInput;
  readonly bundleSha256: DigestInput;
  readonly totalBytes: number;
  readonly index: number;
  readonly count: number;
  readonly chunkSize: number;
  readonly payload: Uint8Array;
}

export interface RecoveryFragmentProgress {
  readonly index: number;
  readonly accepted: boolean;
  readonly received: number;
  readonly total: number;
  readonly complete: boolean;
}

export interface RecoveryReassemblerOptions {
  /** Maximum number of fragments accepted (`1..=4096`, default `4096`). */
  readonly maxFragments?: number;
  /** Maximum total bundle size accepted (`130..=5_242_958`, default `5_242_958`). */
  readonly maxBundleBytes?: number;
  /** Expected network marker (only `"experimental-regtest"` is supported). */
  readonly expectedNetwork?: RecoveryNetwork;
  /** Optional locally approved Offer ID pin enforced on the first fragment. */
  readonly expectedOfferId?: DigestInput;
  /** Optional complete-bundle SHA-256 pin enforced on the first fragment. */
  readonly expectedBundleSha256?: DigestInput;
}

/** Fixed 5-slot order stored in a v1 `HDKX` local exchange transcript. */
export type ExchangeTranscriptSlot =
  | "offer"
  | "accept"
  | "sign"
  | "borrower-ack"
  | "lender-ack";

/**
 * Logical frame slots addressable on a restored exchange, matching Rust
 * `hdk::exchange::Frame` (including the locally derived canonical `"archive"`).
 */
export type ExchangeFrameSlot = ExchangeTranscriptSlot | "archive";

/**
 * Progress derived from local approval and populated transcript slots,
 * matching Rust `hdk::exchange::Stage`.
 */
export type ExchangeStage =
  | { readonly kind: "review" }
  | { readonly kind: "awaiting-accept" }
  | { readonly kind: "awaiting-sign" }
  | {
      readonly kind: "awaiting-backups";
      readonly borrower: boolean;
      readonly lender: boolean;
    }
  | { readonly kind: "backed-up" };

/**
 * Trusted local record kept separate from the portable transcript, matching
 * Rust `hdk::exchange::Pins` (`#[serde(deny_unknown_fields)]`).
 *
 * Applications must store and authenticate `ExchangePins` in a rollback-protected
 * local store. Never load pins from an untrusted courier or derive them from the
 * transcript bytes being checked.
 */
export interface ExchangePins {
  readonly role: Role;
  readonly party: Party;
  readonly approved: Digest | null;
  readonly transcript_sha256: Digest;
}

/** Convenience input accepted by `normalizeExchangePins` and `restoreExchangeTranscript`. */
export interface ExchangePinsInput {
  readonly role: Role;
  readonly party: Party;
  readonly approved: DigestInput | null;
  readonly transcript_sha256: DigestInput;
}

/**
 * Structural interface matching `hdk-wasm`'s public verification functions
 * (both synchronous `HdkWasmVerifier` instances and the async module exports).
 *
 * Deliberately supplied by callers who want cryptographic SHRINCS and P2MR
 * verification during `restoreExchangeTranscript`. `hdk-js` itself never imports
 * `hdk-wasm` or duplicates Rust cryptography.
 */
export interface ExchangeVerifier {
  verifyOffer(offerFrame: Uint8Array, approvedOfferId?: Uint8Array): unknown;
  verifyAccept(
    offerFrame: Uint8Array,
    acceptFrame: Uint8Array,
    approvedOfferId: Uint8Array,
  ): unknown;
  verifySign(
    offerFrame: Uint8Array,
    acceptFrame: Uint8Array,
    signFrame: Uint8Array,
    approvedOfferId: Uint8Array,
  ): unknown;
  verifyArchive(archiveFrame: Uint8Array, approvedOfferId: Uint8Array): unknown;
  verifyBackupAck(
    archiveFrame: Uint8Array,
    approvedOfferId: Uint8Array,
    ackFrame: Uint8Array,
  ): unknown;
  verifyBackupAcks(
    archiveFrame: Uint8Array,
    approvedOfferId: Uint8Array,
    ackAFrame: Uint8Array,
    ackBFrame: Uint8Array,
  ): unknown;
}

export type ExchangeVerificationMode = "structural-only" | "cryptographic-verifier";

/**
 * Explicit funding handoff eligibility derived from verification mode, local
 * approval, backup acknowledgments, and whether the offer embeds a full funding plan.
 *
 * Structural-only inspection ALWAYS reports `"not-verified"`.
 */
export type ExchangeFundingEligibility =
  | "not-verified"
  | "not-approved"
  | "awaiting-signatures"
  | "awaiting-backups"
  | "requires-funding-resolution"
  | "ready-for-wallet-handoff";

export type ExchangeVerificationBoundary =
  | {
      readonly mode: "structural-only";
      readonly signaturesVerified: false;
      readonly verified: readonly string[];
      readonly notVerified: {
        readonly shrincsSignatures: false;
        readonly rollbackProtection: false;
        readonly bitcoinChainState: false;
        readonly keyAuthentication: false;
        readonly backupDurability: false;
        readonly notes: readonly string[];
      };
    }
  | {
      readonly mode: "cryptographic-verifier";
      readonly signaturesVerified: true;
      readonly verified: readonly string[];
      readonly notVerified: {
        readonly rollbackProtection: false;
        readonly bitcoinChainState: false;
        readonly keyAuthentication: false;
        readonly backupDurability: false;
        readonly notes: readonly string[];
      };
    };

/**
 * Unambiguous phase and milestone summary for a restored exchange transcript.
 *
 * All `verified*` milestones are strictly `false` and `fundingEligibility` is
 * strictly `"not-verified"` unless a cryptographic `ExchangeVerifier` was
 * explicitly supplied and succeeded on restore.
 */
export interface ExchangeStatus {
  readonly stage: ExchangeStage;
  readonly role: Role;
  readonly verificationMode: ExchangeVerificationMode;
  readonly signaturesVerified: boolean;
  readonly localApprovalPinned: boolean;
  /** Factual transcript slot presence (does not imply signature verification). */
  readonly hasAcceptSlot: boolean;
  readonly hasSignSlot: boolean;
  /** True when both Accept and Sign slots are present and the canonical Archive frame is derived. */
  readonly hasArchive: boolean;
  readonly hasBorrowerAckSlot: boolean;
  readonly hasLenderAckSlot: boolean;
  /** True when this participant's exit-batch slot is present (`accept` for lender, `sign` for borrower). */
  readonly localExitReplyPresent: boolean;
  /** True when this participant's BackupAck slot is present. */
  readonly localBackupAckPresent: boolean;
  /** Cryptographically verified milestones (all `false` in `"structural-only"` mode). */
  readonly verifiedAccept: boolean;
  readonly verifiedSign: boolean;
  readonly verifiedLocalExitReply: boolean;
  readonly verifiedArchive: boolean;
  readonly verifiedBorrowerAck: boolean;
  readonly verifiedLenderAck: boolean;
  readonly verifiedFullyAcknowledgedArchive: boolean;
  readonly fundingPlanMode: "explicit-plan" | "source-with-reserve" | "source-only";
  readonly hasFullFundingPlan: boolean;
  readonly requiresFundingResolution: boolean;
  readonly fundingEligibility: ExchangeFundingEligibility;
}

export interface ExchangeSnapshot {
  /** Exact canonical HDKX v1 transcript bytes (`HDKX\x01` + 5 u32-be length-prefixed v1 frames). */
  readonly transcript: Uint8Array;
  /** Separate trusted local pins matching Rust `hdk::exchange::Pins`. */
  readonly pins: ExchangePins;
  /** Exact Rust `serde_json`-compatible JSON string for `pins`. */
  readonly pinsJson: string;
  /** Exact UTF-8 bytes of `pinsJson` (compatible with Rust `serde_json::from_slice::<Pins>`). */
  readonly pinsJsonBytes: Uint8Array;
  /** Lowercase 64-character hex SHA-256 of `transcript`. */
  readonly transcriptSha256Hex: string;
}

export interface ExchangeFrameRetryResult {
  readonly status: "duplicate";
  readonly slot: ExchangeFrameSlot;
  readonly byteLength: number;
  readonly signaturesVerified: boolean;
}

export interface RestoreExchangeOptions {
  /**
   * Optional cryptographic verifier (such as `hdk-wasm`'s `HdkWasmVerifier` or
   * module namespace) to verify SHRINCS signatures and P2MR derivation on restore.
   *
   * When omitted, restore performs structural, digest, pin, approval, role, and
   * slot-order checks ONLY and never marks signatures verified or funding eligible.
   */
  readonly verifier?: ExchangeVerifier;
}
