import { hexToBytes } from "./bytes.js";
import type { ShrincsSignatureInfo } from "./types.js";

/** SHRINCS v0.2.0 wire parameters (structural framing only; no cryptographic verification). */
export const SHRINCS_PUBLIC_KEY_SIZE = 48;
export const SHRINCS_STATELESS_SIGNATURE_SIZE = 5777;
export const SHRINCS_STATEFUL_SIGNATURE_MIN_SIZE = 548;
export const SHRINCS_STATEFUL_SIGNATURE_MAX_SIZE = 4619;

const N = 16;
const FXMSS_HEIGHT = 255;
const FXMSS_INDEX_BITS = 64;
const WOTS_C_SIGNATURE_SIZE = 514;

/**
 * Inspect a raw SHRINCS signature (without Bitcoin sighash suffix) for wire framing,
 * mode (`stateless` vs `stateful`), exact byte length, tree depth, and leaf index bounds.
 *
 * IMPORTANT: This checks wire structure and byte length only. It does NOT perform
 * cryptographic SHRINCS signature verification.
 */
export function inspectShrincsSignature(
  signature: string | Uint8Array,
): ShrincsSignatureInfo {
  let bytes: Uint8Array;
  if (typeof signature === "string") {
    try {
      bytes = hexToBytes(signature);
    } catch {
      return {
        valid: false,
        mode: "invalid",
        byteLength: Math.floor(signature.length / 2),
        reason: "signature is not valid lowercase even-length hex",
      };
    }
  } else if (signature instanceof Uint8Array) {
    bytes = signature;
  } else {
    return {
      valid: false,
      mode: "invalid",
      byteLength: 0,
      reason: "signature must be a lowercase hex string or Uint8Array",
    };
  }

  if (bytes.byteLength === 0) {
    return {
      valid: false,
      mode: "invalid",
      byteLength: 0,
      reason: "empty signature",
    };
  }

  const indicator = bytes[0]!;
  if (indicator === FXMSS_HEIGHT) {
    if (bytes.byteLength !== SHRINCS_STATELESS_SIGNATURE_SIZE) {
      return {
        valid: false,
        mode: "invalid",
        byteLength: bytes.byteLength,
        expectedByteLength: SHRINCS_STATELESS_SIGNATURE_SIZE,
        reason: `stateless SHRINCS signature must be ${SHRINCS_STATELESS_SIGNATURE_SIZE} bytes, got ${bytes.byteLength}`,
      };
    }
    return {
      valid: true,
      mode: "stateless",
      byteLength: SHRINCS_STATELESS_SIGNATURE_SIZE,
    };
  }

  const leafDepth = FXMSS_HEIGHT - indicator;
  const indexSize = Math.ceil(Math.min(leafDepth, FXMSS_INDEX_BITS) / 8);
  const expectedByteLength = 1 + N + indexSize + WOTS_C_SIGNATURE_SIZE + leafDepth * N;
  if (bytes.byteLength !== expectedByteLength) {
    return {
      valid: false,
      mode: "invalid",
      byteLength: bytes.byteLength,
      expectedByteLength,
      leafDepth,
      reason: `stateful SHRINCS signature at depth ${leafDepth} must be ${expectedByteLength} bytes, got ${bytes.byteLength}`,
    };
  }

  let leafIndex = 0n;
  for (let i = 0; i < indexSize; i++) {
    leafIndex = (leafIndex << 8n) | BigInt(bytes[1 + N + i]!);
  }
  if (leafDepth < FXMSS_INDEX_BITS && leafIndex >= 1n << BigInt(leafDepth)) {
    return {
      valid: false,
      mode: "invalid",
      byteLength: bytes.byteLength,
      expectedByteLength,
      leafDepth,
      reason: `stateful leaf index ${leafIndex.toString(10)} exceeds tree depth ${leafDepth}`,
    };
  }

  return {
    valid: true,
    mode: "stateful",
    byteLength: bytes.byteLength,
    leafHeight: indicator,
    leafDepth,
    leafIndex,
  };
}
