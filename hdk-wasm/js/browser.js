import { createEntrypoint, WASM_URL } from "./core.js";
export { HdkWasmError } from "./errors.js";

const api = createEntrypoint(
  async () => WASM_URL,
  null,
);

export const {
  isInitialized,
  init,
  initSync,
  createVerifier,
  createVerifierSync,
  verifyOffer,
  verifyAccept,
  verifySign,
  verifyArchive,
  verifyBackupAck,
  verifyBackupAcks,
  restoreContract,
  settleContract,
  verifyRecoveryBundle,
  settleRecoveryBundle,
  identifySpend,
  verifyCooperativeClose,
  verifyLenderPreapproval,
  verifyClaim,
  settleClaim,
  verifySignedFunding,
  inspectFundingTx,
  regtestAddress,
  regtestScript,
} = api;

export { WASM_URL };
