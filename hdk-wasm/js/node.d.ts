import type {
  AnchoredContractInput,
  CooperativeCloseProposal,
  DigestInput,
  HdkWasmVerifier,
  IdentifiedSpend,
  InspectedFundingTx,
  LenderPreapproval,
  VerifiedLenderPreapproval,
  ReceiptJsonInput,
  RecoveryAnchor,
  RecoveryBundleAnchor,
  RestoredContract,
  SettledClaim,
  SettledExit,
  SettledRecoveryBundle,
  SuccessorArchiveInput,
  TransactionInput,
  VerifiedAccept,
  VerifiedBackupAck,
  VerifiedBackupAcks,
  VerifiedClaim,
  VerifiedContract,
  VerifiedCooperativeClose,
  VerifiedOffer,
  VerifiedRecoveryBundle,
  VerifiedSignedFunding,
  WasmInitSource,
  WasmSyncInitSource,
} from "./types.js";

export { HdkWasmError } from "./errors.js";
export type * from "./types.js";

export declare const WASM_URL: URL;
export declare function isInitialized(): boolean;
export declare function init(source?: WasmInitSource): Promise<void>;
export declare function initSync(source?: WasmSyncInitSource): void;
export declare function createVerifier(source?: WasmInitSource): Promise<HdkWasmVerifier>;
export declare function createVerifierSync(source?: WasmSyncInitSource): HdkWasmVerifier;

export declare function verifyOffer(
  offerFrame: Uint8Array,
  approvedOfferId?: DigestInput,
): Promise<VerifiedOffer>;
export declare function verifyAccept(
  offerFrame: Uint8Array,
  acceptFrame: Uint8Array,
  approvedOfferId: DigestInput,
): Promise<VerifiedAccept>;
export declare function verifySign(
  offerFrame: Uint8Array,
  acceptFrame: Uint8Array,
  signFrame: Uint8Array,
  approvedOfferId: DigestInput,
): Promise<VerifiedContract>;
export declare function verifyArchive(
  archiveFrame: Uint8Array,
  approvedOfferId: DigestInput,
): Promise<VerifiedContract>;
export declare function verifyBackupAck(
  archiveFrame: Uint8Array,
  approvedOfferId: DigestInput,
  ackFrame: Uint8Array,
): Promise<VerifiedBackupAck>;
export declare function verifyBackupAcks(
  archiveFrame: Uint8Array,
  approvedOfferId: DigestInput,
  ackAFrame: Uint8Array,
  ackBFrame: Uint8Array,
): Promise<VerifiedBackupAcks>;
export declare function restoreContract(
  archiveFrame: Uint8Array,
  approvedOfferId: DigestInput,
  expectedAnchor: RecoveryAnchor,
): Promise<RestoredContract>;
export declare function settleContract(
  archiveFrame: Uint8Array,
  approvedOfferId: DigestInput,
  expectedAnchor: RecoveryAnchor,
  receiptJson: ReceiptJsonInput,
): Promise<SettledExit>;
export declare function verifyRecoveryBundle(
  bundleBytes: Uint8Array,
  approvedOfferId: DigestInput,
  expectedAnchor: RecoveryBundleAnchor,
): Promise<VerifiedRecoveryBundle>;
export declare function settleRecoveryBundle(
  bundleBytes: Uint8Array,
  approvedOfferId: DigestInput,
  expectedAnchor: RecoveryBundleAnchor,
  receiptJson: ReceiptJsonInput,
): Promise<SettledRecoveryBundle>;
export declare function identifySpend(
  archiveFrame: Uint8Array,
  approvedOfferId: DigestInput,
  expectedAnchor: RecoveryAnchor,
  spendTx: TransactionInput,
  successor?: SuccessorArchiveInput,
): Promise<IdentifiedSpend>;
export declare function verifyCooperativeClose(
  archiveFrame: Uint8Array,
  approvedOfferId: DigestInput,
  expectedAnchor: RecoveryAnchor,
  proposal: CooperativeCloseProposal,
  signedTx: TransactionInput,
): Promise<VerifiedCooperativeClose>;
export declare function verifyLenderPreapproval(
  archiveFrame: Uint8Array,
  approvedOfferId: DigestInput,
  expectedAnchor: RecoveryAnchor,
  handoff: LenderPreapproval,
): Promise<VerifiedLenderPreapproval>;
export declare function verifyClaim(
  claimBytes: Uint8Array,
  expectedClaimSha256: DigestInput,
  expectedAnchor: RecoveryAnchor,
): Promise<VerifiedClaim>;
export declare function settleClaim(
  claimBytes: Uint8Array,
  expectedClaimSha256: DigestInput,
  expectedAnchor: RecoveryAnchor,
  receiptJson: ReceiptJsonInput,
): Promise<SettledClaim>;
export declare function verifySignedFunding(
  archiveFrame: Uint8Array,
  approvedOfferId: DigestInput,
  signedFundingTx: TransactionInput,
  predecessors?: readonly AnchoredContractInput[],
): Promise<VerifiedSignedFunding>;
export declare function inspectFundingTx(
  fundingTx: TransactionInput,
): Promise<InspectedFundingTx>;
/**
 * Encode a `scriptPubKey` hex string as a Bitcoin regtest address via
 * `rust-bitcoin`'s `Address::from_script(..., Network::Regtest)`.
 *
 * Returns `null` for valid unaddressable scripts such as `OP_RETURN`. Legacy
 * P2PKH/P2SH encodings (`m...`/`n...`/`2...`) are display-only because their
 * Base58Check prefixes are shared across regtest, testnet, and signet.
 */
export declare function regtestAddress(scriptPubkeyHex: string): Promise<string | null>;
/**
 * Decode a genuine regtest-specific `bcrt1...` witness address with valid
 * BIP173/BIP350 checksum via `rust-bitcoin`, returning canonical lowercase
 * `scriptPubKey` hex. Explicitly rejects mainnet, testnet/signet, and
 * network-ambiguous legacy Base58Check inputs.
 */
export declare function regtestScript(address: string): Promise<string>;
