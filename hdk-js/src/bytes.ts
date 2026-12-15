import { HdkWireError } from "./errors.js";

const utf8Encoder = new TextEncoder();
const utf8Decoder = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });

const LOWER_HEX_RE = /^[0-9a-f]*$/;

/** SHA-256 of the empty byte string, rejected as an oracle commitment in HDK. */
export const EMPTY_SHA256_HEX =
  "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

export function assertValidUnicode(value: string, path?: string): void {
  for (let i = 0; i < value.length; i++) {
    const code = value.charCodeAt(i);
    if (code >= 0xd800 && code <= 0xdbff) {
      const next = i + 1 < value.length ? value.charCodeAt(i + 1) : 0;
      if (next < 0xdc00 || next > 0xdfff) {
        throw new HdkWireError(
          "INVALID_UNICODE_SURROGATE",
          "Lone high UTF-16 surrogate is not a valid Unicode scalar value",
          path,
        );
      }
      i++;
    } else if (code >= 0xdc00 && code <= 0xdfff) {
      throw new HdkWireError(
        "INVALID_UNICODE_SURROGATE",
        "Lone low UTF-16 surrogate is not a valid Unicode scalar value",
        path,
      );
    }
  }
}

/**
 * Compare two valid Unicode strings in ascending lexicographic order of their
 * unescaped UTF-8 bytes.
 *
 * JavaScript's default `<` / `Array.prototype.sort` compares UTF-16 code units,
 * which orders supplementary characters (U+10000..U+10FFFF, encoded as surrogate
 * pairs starting at 0xD800) before U+E000..U+FFFF. UTF-8 preserves Unicode code
 * point order for all valid scalar values, so comparing scalar code points
 * matches raw UTF-8 byte order exactly.
 */
export function compareUtf8(a: string, b: string): number {
  assertValidUnicode(a, "label");
  assertValidUnicode(b, "label");
  let ia = 0;
  let ib = 0;
  while (ia < a.length && ib < b.length) {
    const ca = a.codePointAt(ia)!;
    const cb = b.codePointAt(ib)!;
    if (ca !== cb) {
      return ca < cb ? -1 : 1;
    }
    ia += ca > 0xffff ? 2 : 1;
    ib += cb > 0xffff ? 2 : 1;
  }
  if (ia < a.length) return 1;
  if (ib < b.length) return -1;
  return 0;
}

export function utf8EncodeStrict(text: string, path?: string): Uint8Array {
  assertValidUnicode(text, path);
  return utf8Encoder.encode(text);
}

export function utf8DecodeStrict(bytes: Uint8Array, path?: string): string {
  if (
    bytes.byteLength >= 3 &&
    bytes[0] === 0xef &&
    bytes[1] === 0xbb &&
    bytes[2] === 0xbf
  ) {
    throw new HdkWireError("UTF8_BOM", "UTF-8 BOM is not allowed", path);
  }
  try {
    return utf8Decoder.decode(bytes);
  } catch {
    throw new HdkWireError("INVALID_UTF8", "Invalid UTF-8 byte sequence", path);
  }
}

export function assertLowercaseHex(
  value: string,
  expectedByteLength?: number,
  path?: string,
): string {
  if (typeof value !== "string") {
    throw new HdkWireError("INVALID_HEX", "Expected lowercase hex string", path);
  }
  if (value.length % 2 !== 0) {
    throw new HdkWireError("INVALID_HEX", "Hex string must have even length", path);
  }
  if (!LOWER_HEX_RE.test(value)) {
    throw new HdkWireError(
      "INVALID_HEX",
      "Hex string must contain only lowercase hexadecimal digits [0-9a-f]",
      path,
    );
  }
  if (expectedByteLength !== undefined && value.length !== expectedByteLength * 2) {
    throw new HdkWireError(
      "INVALID_HEX",
      `Expected ${expectedByteLength} bytes (${expectedByteLength * 2} hex chars), got ${value.length / 2} bytes`,
      path,
    );
  }
  return value;
}

export function hexToBytes(
  hex: string,
  expectedByteLength?: number,
  path?: string,
): Uint8Array {
  assertLowercaseHex(hex, expectedByteLength, path);
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = Number.parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

const HEX_TABLE: readonly string[] = Array.from({ length: 256 }, (_, i) =>
  i.toString(16).padStart(2, "0"),
);

export function bytesToHex(bytes: Uint8Array): string {
  let out = "";
  for (let i = 0; i < bytes.length; i++) {
    out += HEX_TABLE[bytes[i]!]!;
  }
  return out;
}

export function equalBytes(a: Uint8Array, b: Uint8Array): boolean {
  if (a.byteLength !== b.byteLength) {
    return false;
  }
  let diff = 0;
  for (let i = 0; i < a.byteLength; i++) {
    diff |= a[i]! ^ b[i]!;
  }
  return diff === 0;
}

export function concatBytes(...parts: readonly Uint8Array[]): Uint8Array {
  let total = 0;
  for (const part of parts) {
    total += part.byteLength;
  }
  const out = new Uint8Array(total);
  let offset = 0;
  for (const part of parts) {
    out.set(part, offset);
    offset += part.byteLength;
  }
  return out;
}

export async function sha256(data: Uint8Array): Promise<Uint8Array> {
  const subtle = globalThis.crypto?.subtle;
  if (!subtle || typeof subtle.digest !== "function") {
    throw new HdkWireError(
      "WEB_CRYPTO_UNAVAILABLE",
      "Web Crypto SubtleCrypto.digest is unavailable in this environment",
    );
  }
  // Copy into a dedicated ArrayBuffer-backed view for strict BufferSource typing
  // and isolation from SharedArrayBuffer views.
  const copy = new Uint8Array(data.byteLength);
  copy.set(data);
  const digest = await subtle.digest("SHA-256", copy);
  return new Uint8Array(digest);
}
