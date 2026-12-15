import { readFileSync } from "node:fs";
import { readFile } from "node:fs/promises";
import { fileURLToPath } from "node:url";
import { createEntrypoint, WASM_URL } from "./core.js";
export { HdkWasmError } from "./errors.js";

const api = createEntrypoint(
  async () => new Uint8Array(await readFile(fileURLToPath(WASM_URL))),
  () => new Uint8Array(readFileSync(fileURLToPath(WASM_URL))),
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
