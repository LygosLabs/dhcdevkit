import type {
  HdkWasmVerifier,
  WasmInitSource,
  WasmSyncInitSource,
} from "./types.js";

export declare const WASM_URL: URL;
export declare function isInitialized(): boolean;
export declare function initWasmSync(source: WasmSyncInitSource): void;
export declare function initWasmAsync(
  defaultSourceProvider: () => Promise<WasmInitSource>,
  source?: WasmInitSource,
): Promise<void>;
export declare const syncVerifier: HdkWasmVerifier;
