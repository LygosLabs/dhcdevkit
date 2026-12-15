export class HdkWasmError extends Error {
  /**
   * @param {import("./types.js").HdkWasmErrorCode} code
   * @param {string} message
   * @param {{ cause?: unknown }} [options]
   */
  constructor(code, message, options) {
    super(message, options);
    this.name = "HdkWasmError";
    this.code = code;
  }
}

/**
 * @param {unknown} raw
 * @returns {HdkWasmError}
 */
export function parseWasmError(raw) {
  if (raw instanceof HdkWasmError) {
    return raw;
  }
  const text = typeof raw === "string" ? raw : raw instanceof Error ? raw.message : String(raw);
  try {
    const parsed = JSON.parse(text);
    if (
      parsed !== null &&
      typeof parsed === "object" &&
      typeof parsed.code === "string" &&
      typeof parsed.message === "string"
    ) {
      return new HdkWasmError(
        /** @type {import("./types.js").HdkWasmErrorCode} */ (parsed.code),
        parsed.message,
      );
    }
  } catch {
    // Fall through for non-JSON errors thrown by the WebAssembly runtime.
  }
  return new HdkWasmError("WASM_ERROR", text, { cause: raw });
}
