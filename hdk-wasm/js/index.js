import { createEntrypoint, WASM_URL } from "./core.js";
export { HdkWasmError } from "./errors.js";

async function defaultUniversalWasmSource() {
  if (WASM_URL.protocol === "file:") {
    const fsSpec = "node:" + "fs/promises";
    const urlSpec = "node:" + "url";
    const [{ readFile }, { fileURLToPath }] = await Promise.all([
      import(/* @vite-ignore */ fsSpec),
      import(/* @vite-ignore */ urlSpec),
    ]);
    return new Uint8Array(await readFile(fileURLToPath(WASM_URL)));
  }
  return WASM_URL;
}

const api = createEntrypoint(defaultUniversalWasmSource, null);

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
