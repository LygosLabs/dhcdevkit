import {
  HdkWasmError,
  WASM_URL,
  createVerifier,
  createVerifierSync,
  identifySpend,
  init,
  initSync,
  inspectFundingTx,
  isInitialized,
  regtestAddress,
  regtestScript,
  restoreContract,
  settleClaim,
  settleContract,
  settleRecoveryBundle,
  verifyAccept,
  verifyArchive,
  verifyBackupAck,
  verifyBackupAcks,
  verifyClaim,
  verifyCooperativeClose,
  verifyLenderPreapproval,
  verifyRecoveryBundle,
  verifySignedFunding,
  type AnchoredContractInput,
  type LenderPreapproval,
  type SettledClaim,
  type VerifiedClaim,
  type VerifiedLenderPreapproval,
  type VerifiedSignedFunding,
  verifyOffer,
  verifySign,
  type CooperativeCloseProposal,
  type IdentifiedSpend,
  type RecoveryAnchor,
  type RecoveryBundleAnchor,
  type RestoredContract,
  type SettledExit,
  type SettledRecoveryBundle,
  type VerifiedAccept,
  type VerifiedBackupAck,
  type VerifiedBackupAcks,
  type VerifiedContract,
  type VerifiedCooperativeClose,
  type VerifiedOffer,
  type VerifiedRecoveryBundle,
} from "../dist/browser.js";

export async function typecheckBrowserConsumer(
  offerFrame: Uint8Array,
  acceptFrame: Uint8Array,
  signFrame: Uint8Array,
  archiveFrame: Uint8Array,
  ackA: Uint8Array,
  ackB: Uint8Array,
  offerIdHex: string,
  receiptJson: string,
  fundingTxHex: string,
  wasmBytes: Uint8Array,
  option: LenderPreapproval,
): Promise<SettledExit> {
  const url: URL = WASM_URL;
  void url;
  const readyBefore: boolean = isInitialized();
  void readyBefore;

  await init(wasmBytes);
  initSync(wasmBytes);

  const syncVerifier = createVerifierSync(wasmBytes);
  const asyncVerifier = await createVerifier(wasmBytes);
  void asyncVerifier;

  const offer: VerifiedOffer = await verifyOffer(offerFrame);
  const pinnedOffer: VerifiedOffer = await verifyOffer(offerFrame, offerIdHex);
  const accept: VerifiedAccept = await verifyAccept(offerFrame, acceptFrame, offerIdHex);
  const fromTriplet: VerifiedContract = await verifySign(offerFrame, acceptFrame, signFrame, offerIdHex);
  const archived: VerifiedContract = await verifyArchive(archiveFrame, offerIdHex);
  const oneAck: VerifiedBackupAck = await verifyBackupAck(archiveFrame, offerIdHex, ackA);
  const twoAcks: VerifiedBackupAcks = await verifyBackupAcks(archiveFrame, offerIdHex, ackA, ackB);

  const inspected = await inspectFundingTx(fundingTxHex);
  const collateralAddress: string | null = await regtestAddress(
    inspected.collateralOutput.scriptPubkeyHex,
  );
  const syncCollateralAddress: string | null = syncVerifier.regtestAddress(
    inspected.collateralOutput.scriptPubkeyHex,
  );
  const decodedScript: string = await regtestScript(collateralAddress ?? "bcrt1pfeesnyr2tx");
  const syncDecodedScript: string = syncVerifier.regtestScript(
    syncCollateralAddress ?? "bcrt1pfeesnyr2tx",
  );
  void [decodedScript, syncDecodedScript];
  const coinAnchor: RecoveryAnchor = {
    outpoint: inspected.collateralOutpoint.outpoint,
    valueSats: inspected.collateralOutput.valueSats,
    scriptPubkeyHex: inspected.collateralOutput.scriptPubkeyHex,
  };
  const restored: RestoredContract = await restoreContract(archiveFrame, offerIdHex, coinAnchor);
  const settled: SettledExit = await settleContract(archiveFrame, offerIdHex, coinAnchor, receiptJson);
  const bundleAnchor: RecoveryBundleAnchor = {
    ...coinAnchor,
    expectedBundleSha256: offerIdHex,
  };
  const verifiedBundle: VerifiedRecoveryBundle = await verifyRecoveryBundle(
    archiveFrame,
    offerIdHex,
    bundleAnchor,
  );
  const extractedArchive: Uint8Array = verifiedBundle.archiveFrame;
  const reviewedBundleFunding = await inspectFundingTx(verifiedBundle.bundleFundingTxBytes);
  const settledBundle: SettledRecoveryBundle = await settleRecoveryBundle(
    archiveFrame,
    offerIdHex,
    { fundingTx: fundingTxHex, expectedBundleSha256: offerIdHex },
    receiptJson,
  );
  const syncBundle: VerifiedRecoveryBundle = syncVerifier.verifyRecoveryBundle(
    archiveFrame,
    offerIdHex,
    coinAnchor,
  );
  const syncSettledBundle: SettledRecoveryBundle = syncVerifier.settleRecoveryBundle(
    archiveFrame,
    offerIdHex,
    { fundingTx: fundingTxHex },
    receiptJson,
  );
  const bundleNotOnChain: false = verifiedBundle.verificationBoundary.notVerified.bitcoinChainInclusion;
  const bundleSettleNotOnChain: false = settledBundle.verificationBoundary.notVerified.bitcoinChainInclusion;
  const bundleVersion: 1 = verifiedBundle.bundleVersion;
  void [
    extractedArchive,
    reviewedBundleFunding,
    syncBundle,
    syncSettledBundle,
    bundleNotOnChain,
    bundleSettleNotOnChain,
    bundleVersion,
  ];
  const spent: IdentifiedSpend = await identifySpend(archiveFrame, offerIdHex, coinAnchor, settled.txBytes);
  const closeProposal: CooperativeCloseProposal = {
    outputs: settled.outputs.map((o) => ({
      valueSats: o.valueSats,
      scriptPubkeyHex: o.scriptPubkeyHex,
    })),
    feeSats: settled.feeSats,
  };
  const verifiedClose: VerifiedCooperativeClose = await verifyCooperativeClose(
    archiveFrame,
    offerIdHex,
    coinAnchor,
    closeProposal,
    settled.txBytes,
  );
  const syncClose: VerifiedCooperativeClose = syncVerifier.verifyCooperativeClose(
    archiveFrame,
    offerIdHex,
    { fundingTx: fundingTxHex },
    closeProposal,
    settled.txHex,
  );

  const reviewed: VerifiedLenderPreapproval = await verifyLenderPreapproval(
    archiveFrame, offerIdHex, coinAnchor, option,
  );
  const delta: bigint = syncVerifier.verifyLenderPreapproval(
    archiveFrame, offerIdHex, coinAnchor, option,
  ).collateralDeltaSats;
  const onlyLenderSigned: true = reviewed.lenderApprovalVerified;
  void [delta, onlyLenderSigned];

  const verifiedClaim: VerifiedClaim = await verifyClaim(offerFrame, offerIdHex, coinAnchor);
  const settledClaim: SettledClaim = await settleClaim(
    offerFrame,
    offerIdHex,
    { fundingTx: fundingTxHex },
    receiptJson,
  );
  const syncClaim: VerifiedClaim = syncVerifier.verifyClaim(offerFrame, offerIdHex, coinAnchor);
  const syncSettledClaim: SettledClaim = syncVerifier.settleClaim(
    offerFrame,
    offerIdHex,
    coinAnchor,
    receiptJson,
  );
  const claimOtherExitsNotChecked: false = verifiedClaim.verificationBoundary.notVerified.otherExits;
  const claimOracleNotChecked: false = verifiedClaim.verificationBoundary.notVerified.oracleAnnouncements;
  const claimFee: bigint = verifiedClaim.feeSats;
  const claimPrevout: string = verifiedClaim.prevout.outpoint;
  const claimThreshold: number = settledClaim.threshold;
  const claimEventId: string = settledClaim.eventId;

  const pred: AnchoredContractInput = {
    archiveFrame,
    approvedOfferId: offerIdHex,
    expectedAnchor: coinAnchor,
  };
  const verifiedFunding: VerifiedSignedFunding = await verifySignedFunding(
    archiveFrame,
    offerIdHex,
    fundingTxHex,
    [pred],
  );
  const syncFunding: VerifiedSignedFunding = syncVerifier.verifySignedFunding(
    archiveFrame,
    offerIdHex,
    fundingTxHex,
  );
  const fundingSigsVerified: true = verifiedFunding.verificationBoundary.verified.fundingTxSignatures;
  const fundingPlanInputsNotChainChecked: false =
    verifiedFunding.verificationBoundary.notVerified.planInputChainAuthentication;
  void [
    syncClaim,
    syncSettledClaim,
    claimOtherExitsNotChecked,
    claimOracleNotChecked,
    claimFee,
    claimPrevout,
    claimThreshold,
    claimEventId,
    syncFunding,
    fundingSigsVerified,
    fundingPlanInputsNotChainChecked,
  ];

  // Enforce truthful negative boundary types at compile time
  const notOnChain: false = settled.verificationBoundary.notVerified.bitcoinChainInclusion;
  const notUnspent: false = restored.verificationBoundary.notVerified.utxoUnspentStatus;
  const notKeyAuth: false = archived.verificationBoundary.notVerified.keyAuthentication;
  const notDurable: false = twoAcks.verificationBoundary.notVerified.backupDurability;
  const closeNotOnChain: false = verifiedClose.verificationBoundary.notVerified.bitcoinChainInclusion;
  const closeJointVerified: boolean = verifiedClose.verificationBoundary.verified.jointSpendSignatures;
  const closeFee: bigint = verifiedClose.feeSats;
  const closeTxBytes: Uint8Array = syncClose.txBytes;
  const lockedSats: bigint = archived.lockedSats;
  const txBytes: Uint8Array = syncVerifier.settleContract(
    archiveFrame,
    offerIdHex,
    { fundingTx: fundingTxHex },
    receiptJson,
  ).txBytes;

  void [
    offer,
    pinnedOffer,
    accept,
    fromTriplet,
    oneAck,
    spent,
    verifiedClose,
    syncClose,
    notOnChain,
    notUnspent,
    notKeyAuth,
    notDurable,
    closeNotOnChain,
    closeJointVerified,
    closeFee,
    closeTxBytes,
    lockedSats,
    txBytes,
    HdkWasmError,
  ];

  return settled;
}
