export type Profile = "typed" | "hash-cover";

export type Role = "borrower" | "lender";

export type ReceiptKind = "event" | "quorum" | "numeric" | "timeout";

export type AnchorMode = "explicit-coin" | "funding-tx";

export type RecoveryNetwork = "experimental-regtest";

/** 32-byte digest accepted as raw 32-byte Uint8Array or 64-char lowercase hex string. */
export type DigestInput = Uint8Array | string;

/** Non-negative 64-bit integer accepted as bigint, safe integer number, or canonical decimal string. */
export type Uint64Input = bigint | number | string;

/** Serialized Bitcoin transaction accepted as raw bytes or hex string. */
export type TransactionInput = Uint8Array | string;

/** Receipt JSON accepted as UTF-8 bytes or string. */
export type ReceiptJsonInput = Uint8Array | string;

/** Supported inputs for async WASM initialization. */
export type WasmInitSource =
  | RequestInfo
  | URL
  | Response
  | BufferSource
  | WebAssembly.Module;

/** Supported inputs for synchronous WASM initialization. */
export type WasmSyncInitSource = BufferSource | WebAssembly.Module;

export type HdkWasmErrorCode =
  | "INVALID_INPUT"
  | "WIRE_DECODE_FAILED"
  | "VERIFICATION_FAILED"
  | "RECOVERY_MISMATCH"
  | "RECOVERY_BUNDLE_FAILED"
  | "SETTLEMENT_FAILED"
  | "SPEND_IDENTIFICATION_FAILED"
  | "COOPERATIVE_CLOSE_FAILED"
  | "TX_DECODE_FAILED"
  | "NOT_INITIALIZED"
  | "INTERNAL_SERIALIZATION_ERROR"
  | "WASM_ERROR";

export interface TxOutSummary {
  readonly index: number;
  readonly valueSats: bigint;
  readonly scriptPubkeyHex: string;
}

export interface OutpointSummary {
  readonly txid: string;
  readonly vout: number;
  readonly outpoint: string;
}

export interface PartyKeys {
  readonly exits: string;
  readonly joint: string;
}

export interface PartiesSummary {
  readonly borrower: PartyKeys;
  readonly lender: PartyKeys;
}

export interface OraclePolicySummary {
  readonly kind: "enumerated" | "numeric";
  readonly threshold: number;
  readonly oracleCount: number;
  readonly bits: number | null;
  readonly oracleKeys: readonly string[];
}

export interface PlannedExitSummary {
  readonly index: number;
  readonly kind: "outcome" | "timeout";
  readonly label: string | null;
  readonly lockTime: number;
  readonly unsignedTxid: string;
  readonly signingMessageHex: string;
  readonly outputs: readonly TxOutSummary[];
}

/**
 * Explicit truth table separating offline cryptographic checks performed by `hdk-wasm`
 * from Bitcoin chain, wallet, key-authentication, and durability properties that
 * offline verification cannot establish.
 */
export interface VerificationBoundary {
  readonly verified: {
    readonly canonicalWireFrame: true;
    readonly pinnedOfferId: boolean;
    readonly oracleAnnouncementSignatures: true;
    readonly lenderExitSignatures: boolean;
    readonly borrowerExitSignatures: boolean;
    readonly backupAckSignatures: boolean;
    readonly jointSpendSignatures: boolean;
    readonly p2mrTreeAndSighashes: true;
    readonly externalCoinAnchor: boolean;
    readonly receiptOpenings: boolean;
    readonly consensusTxSerialization: boolean;
  };
  readonly notVerified: {
    readonly bitcoinChainInclusion: false;
    readonly utxoUnspentStatus: false;
    readonly fundingTxSignatures: false;
    readonly timelockMaturity: false;
    readonly relayAndFeePolicy: false;
    readonly keyAuthentication: false;
    readonly backupDurability: false;
  };
  readonly notes: readonly string[];
}

/**
 * Explicit truth table for archive-free HDKC v1 portable claim verification and
 * settlement. Avoids overstating checks that `Claim::open` does not perform
 * (other exits, oracle announcement signatures, chain inclusion, unspent status).
 */
export interface ClaimVerificationBoundary {
  readonly verified: {
    readonly canonicalClaimFormat: true;
    readonly claimSha256Pin: true;
    readonly singleExitSignatures: true;
    readonly p2mrMerklePathAndSighash: true;
    readonly externalCoinAnchor: true;
    readonly receiptOpenings: boolean;
    readonly consensusTxSerialization: true;
  };
  readonly notVerified: {
    readonly otherExits: false;
    readonly oracleAnnouncements: false;
    readonly bitcoinChainInclusion: false;
    readonly utxoUnspentStatus: false;
    readonly fundingTxSignatures: false;
    readonly timelockMaturity: false;
    readonly relayAndFeePolicy: false;
    readonly keyAuthentication: false;
    readonly backupDurability: false;
  };
  readonly notes: readonly string[];
}

/**
 * Explicit truth table for `verifySignedFunding` (`VerifiedContract::verify_signed_funding`).
 * Verifies every joint predecessor and wallet input witness against the approved
 * full funding plan, while separating chain authentication of plan inputs,
 * inclusion, unspent status, and fee policy.
 */
export interface SignedFundingVerificationBoundary {
  readonly verified: {
    readonly canonicalWireFrame: true;
    readonly pinnedOfferId: true;
    readonly oracleAnnouncementSignatures: true;
    readonly lenderExitSignatures: true;
    readonly borrowerExitSignatures: true;
    readonly jointSpendSignatures: boolean;
    readonly dlcFundingSignatures: boolean;
    readonly walletInputWitnesses: boolean;
    readonly fundingTxSignatures: true;
    readonly p2mrTreeAndSighashes: true;
    readonly predecessorCoinAnchors: boolean;
    readonly consensusTxSerialization: true;
  };
  readonly notVerified: {
    readonly bitcoinChainInclusion: false;
    readonly utxoUnspentStatus: false;
    readonly planInputChainAuthentication: false;
    readonly timelockMaturity: false;
    readonly relayAndFeePolicy: false;
    readonly keyAuthentication: false;
    readonly backupDurability: false;
  };
  readonly notes: readonly string[];
}

export interface ExplicitCoinAnchor {
  /** Independently obtained canonical outpoint "<64-char-lowercase-txid>:<vout>". */
  readonly outpoint: string;
  /** Independently obtained collateral output value in satoshis. */
  readonly valueSats: Uint64Input;
  /** Independently obtained collateral scriptPubKey hex. */
  readonly scriptPubkeyHex: string;
  readonly fundingTx?: never;
}

export interface FundingTxAnchor {
  /** Independently obtained serialized funding transaction (raw bytes or hex). Output 0 and txid are extracted via rust-bitcoin. */
  readonly fundingTx: TransactionInput;
  readonly outpoint?: never;
  readonly valueSats?: never;
  readonly scriptPubkeyHex?: never;
}

/** Independently supplied chain anchor for `VerifiedContract::restore_pinned`. */
export type RecoveryAnchor = ExplicitCoinAnchor | FundingTxAnchor;

export interface ExplicitCoinBundleAnchor extends ExplicitCoinAnchor {
  /**
   * Optional SHA-256 pin of the complete encoded recovery bundle bytes (`sha256sum`).
   * Checks byte identity only; does not prove bundle origin or on-chain coin status.
   */
  readonly expectedBundleSha256?: DigestInput;
}

export interface FundingTxBundleAnchor extends FundingTxAnchor {
  /**
   * Optional SHA-256 pin of the complete encoded recovery bundle bytes (`sha256sum`).
   * Checks byte identity only; does not prove bundle origin or on-chain coin status.
   */
  readonly expectedBundleSha256?: DigestInput;
}

/** Independently supplied `OpenAnchor` inputs for `RecoveryBundle::open_bytes`. */
export type RecoveryBundleAnchor = ExplicitCoinBundleAnchor | FundingTxBundleAnchor;

export interface CooperativeCloseOutput {
  /** Independently approved output value in satoshis (must be > 0). */
  readonly valueSats: Uint64Input;
  /** Independently approved output scriptPubKey hex (non-empty even-length hexadecimal). */
  readonly scriptPubkeyHex: string;
}

export interface CooperativeCloseProposal {
  /** Independently approved ordered payout outputs (order is significant and committed to txid). */
  readonly outputs: readonly CooperativeCloseOutput[];
  /** Independently approved close fee in satoshis (`sum(outputs) + feeSats` must equal `lockedSats`). */
  readonly feeSats: Uint64Input;
}

export interface SuccessorArchiveInput {
  /** Raw canonical HDK v1 Archive frame (kind 4) for the successor contract. */
  readonly archiveFrame: Uint8Array;
  /** Locally pinned approved Offer ID (32 bytes or 64-char lowercase hex) for the successor contract. */
  readonly approvedOfferId: DigestInput;
}

export interface VerifiedOffer {
  readonly offerId: string;
  readonly pinnedOfferIdChecked: boolean;
  readonly profile: Profile;
  readonly signingContext: string;
  readonly eventId: string;
  readonly sourceOutpoint: string;
  readonly lockedSats: bigint;
  readonly exitFeeSats: bigint;
  readonly parties: PartiesSummary;
  readonly oraclePolicy: OraclePolicySummary;
  readonly fundingTxid: string;
  readonly fundingTxHex: string;
  readonly fundingTxBytes: Uint8Array;
  readonly collateralOutpoint: OutpointSummary;
  readonly collateralOutput: TxOutSummary;
  readonly exitCount: number;
  readonly outcomeLabels: readonly string[];
  readonly timeoutHeight: number | null;
  /** Unix seconds or zero for immediate oracle exits. */
  readonly outcomeTime: number;
  /** Unix seconds for a timestamped refund, otherwise null. */
  readonly refundTime: number | null;
  readonly dlc: { readonly contract_id: string; readonly keys: readonly [string, string] } | null;
  readonly exits: readonly PlannedExitSummary[];
  readonly verificationBoundary: VerificationBoundary;
}

export interface VerifiedAccept {
  readonly offerId: string;
  readonly profile: Profile;
  readonly signingContext: string;
  readonly eventId: string;
  readonly lockedSats: bigint;
  readonly exitFeeSats: bigint;
  readonly parties: PartiesSummary;
  readonly oraclePolicy: OraclePolicySummary;
  readonly fundingTxid: string;
  readonly fundingTxHex: string;
  readonly fundingTxBytes: Uint8Array;
  readonly collateralOutpoint: OutpointSummary;
  readonly collateralOutput: TxOutSummary;
  readonly exitCount: number;
  readonly outcomeLabels: readonly string[];
  readonly timeoutHeight: number | null;
  /** Unix seconds or zero for immediate oracle exits. */
  readonly outcomeTime: number;
  /** Unix seconds for a timestamped refund, otherwise null. */
  readonly refundTime: number | null;
  readonly dlc: { readonly contract_id: string; readonly keys: readonly [string, string] } | null;
  readonly lenderSignatureCount: number;
  readonly verificationBoundary: VerificationBoundary;
}

export interface VerifiedContract {
  readonly offerId: string;
  readonly archiveSha256: string;
  readonly archiveByteLength: number;
  readonly profile: Profile;
  readonly signingContext: string;
  readonly eventId: string;
  readonly lockedSats: bigint;
  readonly exitFeeSats: bigint;
  readonly parties: PartiesSummary;
  readonly oraclePolicy: OraclePolicySummary;
  readonly fundingTxid: string;
  readonly fundingTxHex: string;
  readonly fundingTxBytes: Uint8Array;
  readonly collateralOutpoint: OutpointSummary;
  readonly collateralOutput: TxOutSummary;
  readonly exitCount: number;
  readonly outcomeLabels: readonly string[];
  readonly timeoutHeight: number | null;
  /** Unix seconds or zero for immediate oracle exits. */
  readonly outcomeTime: number;
  /** Unix seconds for a timestamped refund, otherwise null. */
  readonly refundTime: number | null;
  readonly dlc: { readonly contract_id: string; readonly keys: readonly [string, string] } | null;
  readonly lenderSignatureCount: number;
  readonly borrowerSignatureCount: number;
  readonly verificationBoundary: VerificationBoundary;
}

export interface VerifiedBackupAck {
  readonly offerId: string;
  readonly archiveSha256: string;
  readonly role: Role;
  readonly signerJointKey: string;
  readonly backupContext: "hdk/regtest/backup/v1";
  readonly collateralOutpoint: OutpointSummary;
  readonly verificationBoundary: VerificationBoundary;
}

export interface VerifiedBackupAcks {
  readonly offerId: string;
  readonly archiveSha256: string;
  readonly backupContext: "hdk/regtest/backup/v1";
  readonly borrowerJointKey: string;
  readonly lenderJointKey: string;
  readonly collateralOutpoint: OutpointSummary;
  readonly contract: VerifiedContract;
  readonly verificationBoundary: VerificationBoundary;
}

export interface RestoredContract extends VerifiedContract {
  readonly anchorMode: AnchorMode;
  readonly matchedOutpoint: OutpointSummary;
  readonly matchedCoin: TxOutSummary;
}

/**
 * Verified offline v1 recovery bundle opened against an independent `OpenAnchor`.
 *
 * Exposes `archiveFrame` (raw canonical HDK v1 kind-4 Archive frame) for existing
 * workflows (`identifySpend`, `verifyCooperativeClose`, `verifyBackupAcks`,
 * `verifyLenderPreapproval`, `settleContract`) and `bundleFundingTxBytes` /
 * `bundleFundingTxHex` (exact funding transaction preserved in the bundle,
 * including any witness data) for review with `inspectFundingTx`.
 */
export interface VerifiedRecoveryBundle {
  readonly offerId: string;
  readonly bundleVersion: 1;
  readonly network: RecoveryNetwork;
  /** SHA-256 of the complete encoded recovery bundle bytes (matches `sha256sum`). */
  readonly bundleSha256: string;
  readonly bundleByteLength: number;
  /** `true` when the caller supplied `expectedBundleSha256` and it matched. */
  readonly bundleSha256PinChecked: boolean;
  readonly anchorMode: AnchorMode;
  readonly matchedOutpoint: OutpointSummary;
  readonly matchedCoin: TxOutSummary;
  readonly archiveSha256: string;
  readonly archiveByteLength: number;
  /** Exact raw canonical HDK v1 Archive frame (kind 4) extracted from the verified bundle. */
  readonly archiveFrame: Uint8Array;
  /** Exact consensus-encoded funding transaction stored in the bundle (including any witness data). */
  readonly bundleFundingTxHex: string;
  /** Exact consensus-encoded funding transaction bytes stored in the bundle (pass to `inspectFundingTx`). */
  readonly bundleFundingTxBytes: Uint8Array;
  readonly contract: VerifiedContract;
  readonly verificationBoundary: VerificationBoundary;
}

export interface NumericIntervalSummary {
  readonly prefix: string;
  readonly first: bigint;
  readonly last: bigint;
}

export interface SettledTxInputSummary {
  readonly index: number;
  readonly txid: string;
  readonly vout: number;
  readonly outpoint: string;
  readonly sequence: number;
  readonly witnessItemCount: number;
}

export interface SettledExit {
  readonly offerId: string;
  readonly archiveSha256: string;
  readonly profile: Profile;
  readonly anchorMode: AnchorMode;
  readonly collateralOutpoint: OutpointSummary;
  readonly collateralOutput: TxOutSummary;
  readonly receiptKind: ReceiptKind;
  readonly outcomeLabel: string | null;
  readonly matchedOracles: readonly number[];
  readonly numericInterval: NumericIntervalSummary | null;
  readonly txid: string;
  readonly wtxid: string;
  readonly byteLength: number;
  readonly vbytes: number;
  readonly weight: number;
  readonly lockTime: number;
  readonly feeSats: bigint;
  readonly txHex: string;
  readonly txBytes: Uint8Array;
  readonly inputs: readonly SettledTxInputSummary[];
  readonly outputs: readonly TxOutSummary[];
  readonly verificationBoundary: VerificationBoundary;
}

/**
 * Signed exit transaction assembled offline from a verified v1 recovery bundle
 * via `RecoveryBundle::open_bytes` + `RecoveredContract::settle`.
 */
export interface SettledRecoveryBundle extends SettledExit {
  readonly bundleVersion: 1;
  readonly network: RecoveryNetwork;
  /** SHA-256 of the complete encoded recovery bundle bytes (matches `sha256sum`). */
  readonly bundleSha256: string;
  readonly bundleByteLength: number;
  /** `true` when the caller supplied `expectedBundleSha256` and it matched. */
  readonly bundleSha256PinChecked: boolean;
}

export type SpendClassification =
  | {
      readonly kind: "outcome";
      readonly label: string;
      readonly oracles: readonly number[];
    }
  | {
      readonly kind: "numeric";
      readonly prefix: string;
      readonly first: bigint;
      readonly last: bigint;
      readonly oracles: readonly number[];
    }
  | {
      readonly kind: "timeout";
      readonly height: number;
    }
  | {
      readonly kind: "timeout";
      readonly timestamp: number;
    }
  | {
      readonly kind: "splice";
      readonly successorOfferId: string;
      readonly inputIndex: number;
    };

export interface IdentifiedSpend {
  readonly offerId: string;
  readonly anchorMode: AnchorMode;
  readonly collateralOutpoint: OutpointSummary;
  readonly spendTxid: string;
  readonly spendWtxid: string;
  readonly spend: SpendClassification;
  readonly verificationBoundary: VerificationBoundary;
}

export interface VerifiedCooperativeClose {
  readonly offerId: string;
  readonly archiveSha256: string;
  readonly profile: Profile;
  readonly signingContext: string;
  readonly anchorMode: AnchorMode;
  readonly collateralOutpoint: OutpointSummary;
  readonly collateralOutput: TxOutSummary;
  readonly borrowerJointKey: string;
  readonly lenderJointKey: string;
  readonly txid: string;
  readonly wtxid: string;
  readonly byteLength: number;
  readonly vbytes: number;
  readonly weight: number;
  readonly lockTime: number;
  readonly feeSats: bigint;
  readonly txHex: string;
  readonly txBytes: Uint8Array;
  readonly inputs: readonly SettledTxInputSummary[];
  readonly outputs: readonly TxOutSummary[];
  readonly verificationBoundary: VerificationBoundary;
}

/** A complete option delivered before the lender disconnects. */
export interface LenderPreapproval extends SuccessorArchiveInput {
  /** Two differently signed kind-5 frames for the successor, either order. */
  readonly backupAcks: readonly [Uint8Array, Uint8Array];
  /** Raw BIP174 bytes with only the old lender's joint signature. */
  readonly lenderPsbt: Uint8Array;
}

export interface VerifiedLenderPreapproval {
  readonly previousOfferId: string;
  readonly predecessorInput: number;
  readonly predecessorLenderJointKey: string;
  readonly lenderApprovalVerified: true;
  readonly successor: VerifiedContract;
  /** Ordered funding inputs. Here index is the input index. */
  readonly inputs: readonly (TxOutSummary & { readonly outpoint: OutpointSummary })[];
  /** Every output after collateral, including withdrawals and anchors. */
  readonly change: readonly TxOutSummary[];
  /** Negative for withdrawals. Enforce your approved direction and amount. */
  readonly collateralDeltaSats: bigint;
  readonly feeSats: bigint;
  readonly estimatedWeight: number;
  readonly estimatedVbytes: number;
  readonly verificationBoundary: VerificationBoundary;
}

/** An independently anchored previous contract spent by a finalized funding transaction. */
export interface AnchoredContractInput extends SuccessorArchiveInput {
  /** Independently obtained coin or funding transaction anchoring this previous contract. */
  readonly expectedAnchor: RecoveryAnchor;
}

/** Verified archive-free HDKC v1 portable claim (`Claim::open`). */
export interface VerifiedClaim {
  readonly offerId: string;
  readonly eventId: string;
  /** Verified SHA-256 of the exact claim bytes (matched against the caller's required pin). */
  readonly claimSha256: string;
  readonly claimByteLength: number;
  readonly label: string;
  readonly threshold: number;
  readonly anchorMode: AnchorMode;
  readonly prevout: OutpointSummary;
  readonly matchedCoin: TxOutSummary;
  readonly unsignedTxid: string;
  readonly lockTime: number;
  readonly feeSats: bigint;
  /** Ordered payout outputs committed by this claim; review amounts and scripts independently. */
  readonly outputs: readonly TxOutSummary[];
  readonly verificationBoundary: ClaimVerificationBoundary;
}

/** Settled exit transaction produced from an archive-free HDKC v1 claim (`Claim::open` + `Claim::settle`). */
export interface SettledClaim {
  readonly offerId: string;
  readonly eventId: string;
  /** Verified SHA-256 of the exact claim bytes (matched against the caller's required pin). */
  readonly claimSha256: string;
  readonly claimByteLength: number;
  readonly label: string;
  readonly threshold: number;
  readonly anchorMode: AnchorMode;
  readonly prevout: OutpointSummary;
  readonly matchedCoin: TxOutSummary;
  readonly receiptKind: "event" | "quorum";
  readonly matchedOracles: readonly number[];
  readonly txid: string;
  readonly wtxid: string;
  readonly byteLength: number;
  readonly vbytes: number;
  readonly weight: number;
  readonly lockTime: number;
  readonly feeSats: bigint;
  readonly txHex: string;
  readonly txBytes: Uint8Array;
  readonly inputs: readonly SettledTxInputSummary[];
  readonly outputs: readonly TxOutSummary[];
  readonly verificationBoundary: ClaimVerificationBoundary;
}

export interface VerifiedFundingInput extends SettledTxInputSummary {
  readonly valueSats: bigint;
  readonly scriptPubkeyHex: string;
  readonly kind: "predecessor" | "wallet" | "dlc";
  readonly predecessorOfferId: string | null;
}

export interface VerifiedPredecessorInput {
  readonly inputIndex: number;
  readonly offerId: string;
  readonly archiveSha256: string;
  readonly anchorMode: AnchorMode;
  readonly matchedOutpoint: OutpointSummary;
  readonly matchedCoin: TxOutSummary;
  readonly borrowerJointKey: string;
  readonly lenderJointKey: string;
}

/** Verified finalized funding transaction checked via `VerifiedContract::verify_signed_funding`. */
export interface VerifiedSignedFunding {
  readonly offerId: string;
  readonly archiveSha256: string;
  readonly contract: VerifiedContract;
  readonly txid: string;
  readonly wtxid: string;
  readonly byteLength: number;
  readonly vbytes: number;
  readonly weight: number;
  readonly lockTime: number;
  readonly feeSats: bigint;
  readonly txHex: string;
  readonly txBytes: Uint8Array;
  /** All transaction inputs in order with plan coin details, witness counts, and input kind. */
  readonly inputs: readonly VerifiedFundingInput[];
  /** Ordered transaction outputs (index 0 is collateral; 1.. are change/withdrawals). */
  readonly outputs: readonly TxOutSummary[];
  /** Non-collateral outputs (indices 1..). */
  readonly change: readonly TxOutSummary[];
  /** Verified independently anchored predecessor contracts, sorted by `inputIndex`. */
  readonly predecessors: readonly VerifiedPredecessorInput[];
  readonly walletInputCount: number;
  readonly verificationBoundary: SignedFundingVerificationBoundary;
}

export interface InspectedFundingTx {
  readonly txid: string;
  readonly wtxid: string;
  readonly byteLength: number;
  readonly vbytes: number;
  readonly weight: number;
  readonly inputCount: number;
  readonly outputCount: number;
  readonly collateralOutpoint: OutpointSummary;
  readonly collateralOutput: TxOutSummary;
}

/** Exact output reconstructed by the Rust position reviewer. */
export interface PositionOutput { sats: string; script: string }
export interface LadderReview {
  kind: "ladder"; verdict: "match"; profile: Profile; id: string;
  borrower: string; lender: string; oracle: string; outpoint: string;
  funding: PositionOutput; lotSats: string; splitFeeSats: string; repayFeeSats: string;
  signaturesPerParty: number; limits: string;
  remainingSats: string; uncollected: Array<{outpoint: string; sats: string}>;
  delivery: { mode: "fixed"; feeSats: string; netSats: string; buyers: Record<string, string> }
    | { mode: "registered"; buyers: Record<string, string> };
  stages: Array<{ step: number; collateral: string; eventId: string; winnerEventId: string;
    repayTxid: string; splitTxid: string; repayment: PositionOutput;
    sold: PositionOutput; continuation: PositionOutput | null }>;
  history: Array<{ txid: string; wtxid: string; outputs: PositionOutput[];
    spend: {kind: "repay" | "split"; step: number} | {kind: "delivery"; step: number; buyer: string} }>;
}
export interface DisjointReview {
  kind: "disjoint"; verdict: "match"; profile: Profile; oracle: string;
  before: Record<string, unknown>; after: Record<string, unknown>;
  parentOutpoint: string; outpoint: string; funding: PositionOutput; limits: string;
  rows: Array<{ eventId: string; row: string; label: string; outputs: PositionOutput[] }>;
}

/** Synchronous verification interface available once the WebAssembly module is initialized. */
export interface HdkWasmVerifier {
  /** Use independent policy bytes, an observed funding transaction and optional spends in any order. */
  reviewLadder(archive: Uint8Array, policy: Uint8Array, funding: TransactionInput,
    vout: number, spends?: string[]): LadderReview;
  /** Compare both agreements with their separately pinned policies. */
  reviewDisjoint(parent: Uint8Array, parentPolicy: Uint8Array, successor: Uint8Array,
    policy: Uint8Array): DisjointReview;
  verifyOffer(offerFrame: Uint8Array, approvedOfferId?: DigestInput): VerifiedOffer;
  verifyAccept(
    offerFrame: Uint8Array,
    acceptFrame: Uint8Array,
    approvedOfferId: DigestInput,
  ): VerifiedAccept;
  verifySign(
    offerFrame: Uint8Array,
    acceptFrame: Uint8Array,
    signFrame: Uint8Array,
    approvedOfferId: DigestInput,
  ): VerifiedContract;
  verifyArchive(archiveFrame: Uint8Array, approvedOfferId: DigestInput): VerifiedContract;
  verifyBackupAck(
    archiveFrame: Uint8Array,
    approvedOfferId: DigestInput,
    ackFrame: Uint8Array,
  ): VerifiedBackupAck;
  verifyBackupAcks(
    archiveFrame: Uint8Array,
    approvedOfferId: DigestInput,
    ackAFrame: Uint8Array,
    ackBFrame: Uint8Array,
  ): VerifiedBackupAcks;
  restoreContract(
    archiveFrame: Uint8Array,
    approvedOfferId: DigestInput,
    expectedAnchor: RecoveryAnchor,
  ): RestoredContract;
  settleContract(
    archiveFrame: Uint8Array,
    approvedOfferId: DigestInput,
    expectedAnchor: RecoveryAnchor,
    receiptJson: ReceiptJsonInput,
  ): SettledExit;
  /** Verify an offline v1 recovery bundle against an independent `OpenAnchor` (`RecoveryBundle::open_bytes`). */
  verifyRecoveryBundle(
    bundleBytes: Uint8Array,
    approvedOfferId: DigestInput,
    expectedAnchor: RecoveryBundleAnchor,
  ): VerifiedRecoveryBundle;
  /** Verify an offline v1 recovery bundle against an independent `OpenAnchor` and settle it with a `Receipt`. */
  settleRecoveryBundle(
    bundleBytes: Uint8Array,
    approvedOfferId: DigestInput,
    expectedAnchor: RecoveryBundleAnchor,
    receiptJson: ReceiptJsonInput,
  ): SettledRecoveryBundle;
  identifySpend(
    archiveFrame: Uint8Array,
    approvedOfferId: DigestInput,
    expectedAnchor: RecoveryAnchor,
    spendTx: TransactionInput,
    successor?: SuccessorArchiveInput,
  ): IdentifiedSpend;
  verifyCooperativeClose(
    archiveFrame: Uint8Array,
    approvedOfferId: DigestInput,
    expectedAnchor: RecoveryAnchor,
    proposal: CooperativeCloseProposal,
    signedTx: TransactionInput,
  ): VerifiedCooperativeClose;
  /** Verify a proposed single-predecessor splice with a full funding plan. */
  verifyLenderPreapproval(
    archiveFrame: Uint8Array,
    approvedOfferId: DigestInput,
    expectedAnchor: RecoveryAnchor,
    handoff: LenderPreapproval,
  ): VerifiedLenderPreapproval;
  /** Verify an archive-free HDKC v1 claim file against a required independent SHA-256 pin and coin/funding-tx anchor. */
  verifyClaim(
    claimBytes: Uint8Array,
    expectedClaimSha256: DigestInput,
    expectedAnchor: RecoveryAnchor,
  ): VerifiedClaim;
  /** Verify and settle an archive-free HDKC v1 claim file against a required independent SHA-256 pin, coin/funding-tx anchor, and named oracle receipt. */
  settleClaim(
    claimBytes: Uint8Array,
    expectedClaimSha256: DigestInput,
    expectedAnchor: RecoveryAnchor,
    receiptJson: ReceiptJsonInput,
  ): SettledClaim;
  /** Verify a finalized funding transaction (all wallet and joint predecessor witnesses) against a full archived plan. */
  verifySignedFunding(
    archiveFrame: Uint8Array,
    approvedOfferId: DigestInput,
    signedFundingTx: TransactionInput,
    predecessors?: readonly AnchoredContractInput[],
  ): VerifiedSignedFunding;
  inspectFundingTx(fundingTx: TransactionInput): InspectedFundingTx;
  /**
   * Encode a `scriptPubKey` hex string as a Bitcoin regtest address via
   * `rust-bitcoin`'s `Address::from_script(..., Network::Regtest)`.
   *
   * Supports standard addressable scripts including P2MR (`bcrt1z...`), P2TR
   * (`bcrt1p...`), P2A (`bcrt1pfeesnyr2tx`), and P2WPKH/P2WSH (`bcrt1q...`),
   * returning `null` for valid unaddressable scripts such as `OP_RETURN`.
   *
   * Display-only legacy note: P2PKH (`m...`/`n...`) and P2SH (`2...`) share
   * Base58Check version prefixes across regtest, testnet, and signet, so those
   * encodings are display-only and are explicitly rejected by `regtestScript`.
   */
  regtestAddress(scriptPubkeyHex: string): string | null;
  /**
   * Decode a genuine regtest-specific `bcrt1...` witness address with valid
   * BIP173/BIP350 checksum via `rust-bitcoin`, returning canonical lowercase
   * `scriptPubKey` hex.
   *
   * Explicitly rejects mainnet (`bc1...`, `1...`, `3...`), testnet/signet
   * (`tb1...`), and network-ambiguous legacy Base58Check (`m...`, `n...`,
   * `2...`) addresses.
   */
  regtestScript(address: string): string;
}
