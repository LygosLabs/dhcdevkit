import type { HdkWasmErrorCode } from "./types.js";

export declare class HdkWasmError extends Error {
  readonly code: HdkWasmErrorCode;
  constructor(code: HdkWasmErrorCode, message: string, options?: { cause?: unknown });
}

export declare function parseWasmError(raw: unknown): HdkWasmError;
