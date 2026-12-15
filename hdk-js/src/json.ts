import { assertValidUnicode, utf8DecodeStrict, utf8EncodeStrict } from "./bytes.js";
import { HdkWireError } from "./errors.js";
import type {
  Accept,
  Announcement,
  Archive,
  BackupAck,
  Digest,
  Funding,
  Offer,
  Output,
  Party,
  Policy,
  Reserve,
  Sign,
  Terms,
  Timeout,
  WireKind,
  WireMessageMap,
} from "./types.js";

export type JsonIntToken = {
  readonly kind: "int";
  readonly value: bigint;
  readonly raw: string;
};

export type JsonFloatToken = {
  readonly kind: "float";
  readonly raw: string;
};

export interface JsonObjectNode {
  readonly kind: "object";
  readonly entries: readonly (readonly [string, JsonValue])[];
  readonly map: ReadonlyMap<string, JsonValue>;
}

export type JsonValue =
  | null
  | boolean
  | JsonIntToken
  | JsonFloatToken
  | string
  | readonly JsonValue[]
  | JsonObjectNode;

export interface ParseJsonOptions {
  readonly maxDepth?: number;
  readonly maxBytes?: number;
}

const DEFAULT_MAX_DEPTH = 64;

function isJsonWhitespace(code: number): boolean {
  return code === 0x20 || code === 0x09 || code === 0x0a || code === 0x0d;
}

function parseHex4(text: string, pos: number, path: string): number {
  if (pos + 4 > text.length) {
    throw new HdkWireError("INVALID_JSON", "Truncated \\uXXXX escape", path);
  }
  let value = 0;
  for (let i = 0; i < 4; i++) {
    const c = text.charCodeAt(pos + i);
    let digit: number;
    if (c >= 0x30 && c <= 0x39) {
      digit = c - 0x30;
    } else if (c >= 0x61 && c <= 0x66) {
      digit = c - 0x61 + 10;
    } else if (c >= 0x41 && c <= 0x46) {
      digit = c - 0x41 + 10;
    } else {
      throw new HdkWireError("INVALID_JSON", "Invalid hex digit in \\uXXXX escape", path);
    }
    value = (value << 4) | digit;
  }
  return value;
}

/**
 * Strict RFC 8259 JSON parser tailored for HDK v1:
 * - Parses integers directly into exact `bigint` values (zero IEEE-754 rounding)
 * - Distinguishes integers from floats/exponents (`1.0`, `1e2`, `-0`)
 * - Rejects duplicate object keys at every depth
 * - Rejects UTF-8 BOM, invalid UTF-8, lone UTF-16 surrogates, and trailing data
 * - Enforces a maximum nesting depth
 */
export function parseStrictJson(
  input: Uint8Array | string,
  options: ParseJsonOptions = {},
): JsonValue {
  const maxDepth = options.maxDepth ?? DEFAULT_MAX_DEPTH;
  let text: string;

  if (input instanceof Uint8Array) {
    if (options.maxBytes !== undefined && input.byteLength > options.maxBytes) {
      throw new HdkWireError(
        "OVERSIZE_FRAME",
        `JSON input exceeds maximum size of ${options.maxBytes} bytes`,
      );
    }
    text = utf8DecodeStrict(input);
  } else if (typeof input === "string") {
    if (input.length > 0 && input.charCodeAt(0) === 0xfeff) {
      throw new HdkWireError("UTF8_BOM", "UTF-8 BOM is not allowed");
    }
    assertValidUnicode(input);
    if (options.maxBytes !== undefined) {
      const byteLength = utf8EncodeStrict(input).byteLength;
      if (byteLength > options.maxBytes) {
        throw new HdkWireError(
          "OVERSIZE_FRAME",
          `JSON input exceeds maximum size of ${options.maxBytes} bytes`,
        );
      }
    }
    text = input;
  } else {
    throw new HdkWireError("INVALID_TYPE", "Expected Uint8Array or string JSON input");
  }

  let pos = 0;
  const len = text.length;

  function skipWs(): void {
    while (pos < len && isJsonWhitespace(text.charCodeAt(pos))) {
      pos++;
    }
  }

  function parseString(path: string): string {
    if (text.charCodeAt(pos) !== 0x22) {
      throw new HdkWireError("INVALID_JSON", "Expected '\"'", path);
    }
    pos++;
    let out = "";
    let chunkStart = pos;
    while (pos < len) {
      const code = text.charCodeAt(pos);
      if (code === 0x22) {
        out += text.slice(chunkStart, pos);
        pos++;
        return out;
      }
      if (code < 0x20) {
        throw new HdkWireError(
          "INVALID_JSON",
          `Unescaped control character 0x${code.toString(16).padStart(2, "0")} in string`,
          path,
        );
      }
      if (code === 0x5c) {
        out += text.slice(chunkStart, pos);
        pos++;
        if (pos >= len) {
          throw new HdkWireError("INVALID_JSON", "Unterminated escape sequence", path);
        }
        const esc = text.charCodeAt(pos);
        pos++;
        switch (esc) {
          case 0x22:
            out += '"';
            break;
          case 0x5c:
            out += "\\";
            break;
          case 0x2f:
            out += "/";
            break;
          case 0x62:
            out += "\b";
            break;
          case 0x66:
            out += "\f";
            break;
          case 0x6e:
            out += "\n";
            break;
          case 0x72:
            out += "\r";
            break;
          case 0x74:
            out += "\t";
            break;
          case 0x75: {
            const unit = parseHex4(text, pos, path);
            pos += 4;
            if (unit >= 0xd800 && unit <= 0xdbff) {
              if (
                pos + 6 > len ||
                text.charCodeAt(pos) !== 0x5c ||
                text.charCodeAt(pos + 1) !== 0x75
              ) {
                throw new HdkWireError(
                  "INVALID_UNICODE_SURROGATE",
                  "Lone high surrogate escape in JSON string",
                  path,
                );
              }
              const low = parseHex4(text, pos + 2, path);
              if (low < 0xdc00 || low > 0xdfff) {
                throw new HdkWireError(
                  "INVALID_UNICODE_SURROGATE",
                  "Invalid low surrogate escape in JSON string",
                  path,
                );
              }
              pos += 6;
              const codePoint = 0x10000 + ((unit - 0xd800) << 10) + (low - 0xdc00);
              out += String.fromCodePoint(codePoint);
            } else if (unit >= 0xdc00 && unit <= 0xdfff) {
              throw new HdkWireError(
                "INVALID_UNICODE_SURROGATE",
                "Lone low surrogate escape in JSON string",
                path,
              );
            } else {
              out += String.fromCharCode(unit);
            }
            break;
          }
          default:
            throw new HdkWireError("INVALID_JSON", "Invalid JSON escape sequence", path);
        }
        chunkStart = pos;
      } else {
        pos++;
      }
    }
    throw new HdkWireError("INVALID_JSON", "Unterminated JSON string", path);
  }

  function parseNumber(path: string): JsonIntToken | JsonFloatToken {
    const start = pos;
    let negative = false;
    if (text.charCodeAt(pos) === 0x2d) {
      negative = true;
      pos++;
      if (pos >= len) {
        throw new HdkWireError("INVALID_JSON", "Invalid number", path);
      }
    }
    const first = text.charCodeAt(pos);
    if (first === 0x30) {
      pos++;
      if (pos < len) {
        const next = text.charCodeAt(pos);
        if (next >= 0x30 && next <= 0x39) {
          throw new HdkWireError("INVALID_JSON", "Leading zeros are not allowed in JSON numbers", path);
        }
      }
    } else if (first >= 0x31 && first <= 0x39) {
      pos++;
      while (pos < len) {
        const c = text.charCodeAt(pos);
        if (c >= 0x30 && c <= 0x39) {
          pos++;
        } else {
          break;
        }
      }
    } else {
      throw new HdkWireError("INVALID_JSON", "Invalid number", path);
    }

    let isFloat = false;
    if (pos < len && text.charCodeAt(pos) === 0x2e) {
      isFloat = true;
      pos++;
      if (pos >= len || text.charCodeAt(pos) < 0x30 || text.charCodeAt(pos) > 0x39) {
        throw new HdkWireError("INVALID_JSON", "Expected digit after decimal point", path);
      }
      while (pos < len) {
        const c = text.charCodeAt(pos);
        if (c >= 0x30 && c <= 0x39) {
          pos++;
        } else {
          break;
        }
      }
    }

    if (pos < len && (text.charCodeAt(pos) === 0x65 || text.charCodeAt(pos) === 0x45)) {
      isFloat = true;
      pos++;
      if (pos < len && (text.charCodeAt(pos) === 0x2b || text.charCodeAt(pos) === 0x2d)) {
        pos++;
      }
      if (pos >= len || text.charCodeAt(pos) < 0x30 || text.charCodeAt(pos) > 0x39) {
        throw new HdkWireError("INVALID_JSON", "Expected digit in exponent", path);
      }
      while (pos < len) {
        const c = text.charCodeAt(pos);
        if (c >= 0x30 && c <= 0x39) {
          pos++;
        } else {
          break;
        }
      }
    }

    const raw = text.slice(start, pos);
    if (isFloat) {
      return { kind: "float", raw };
    }
    if (negative && raw === "-0") {
      // Preserve -0 as non-unsigned float token so unsigned integer decoders reject it.
      return { kind: "float", raw };
    }
    return { kind: "int", value: BigInt(raw), raw };
  }

  function parseValue(depth: number, path: string): JsonValue {
    if (depth > maxDepth) {
      throw new HdkWireError(
        "MAX_DEPTH_EXCEEDED",
        `JSON nesting depth exceeds maximum of ${maxDepth}`,
        path,
      );
    }
    skipWs();
    if (pos >= len) {
      throw new HdkWireError("INVALID_JSON", "Unexpected end of JSON input", path);
    }
    const c = text.charCodeAt(pos);
    if (c === 0x7b) {
      // Object
      pos++;
      skipWs();
      const entries: [string, JsonValue][] = [];
      const map = new Map<string, JsonValue>();
      if (pos < len && text.charCodeAt(pos) === 0x7d) {
        pos++;
        return { kind: "object", entries, map };
      }
      while (true) {
        skipWs();
        if (pos >= len || text.charCodeAt(pos) !== 0x22) {
          throw new HdkWireError("INVALID_JSON", "Expected string object key", path);
        }
        const key = parseString(path);
        const childPath = `${path}.${key}`;
        if (map.has(key)) {
          throw new HdkWireError("DUPLICATE_KEY", `Duplicate JSON object key ${JSON.stringify(key)}`, childPath);
        }
        skipWs();
        if (pos >= len || text.charCodeAt(pos) !== 0x3a) {
          throw new HdkWireError("INVALID_JSON", "Expected ':' after object key", childPath);
        }
        pos++;
        const value = parseValue(depth + 1, childPath);
        entries.push([key, value]);
        map.set(key, value);
        skipWs();
        if (pos >= len) {
          throw new HdkWireError("INVALID_JSON", "Unterminated JSON object", path);
        }
        const sep = text.charCodeAt(pos);
        if (sep === 0x2c) {
          pos++;
          continue;
        }
        if (sep === 0x7d) {
          pos++;
          return { kind: "object", entries, map };
        }
        throw new HdkWireError("INVALID_JSON", "Expected ',' or '}' in JSON object", path);
      }
    }
    if (c === 0x5b) {
      // Array
      pos++;
      skipWs();
      const items: JsonValue[] = [];
      if (pos < len && text.charCodeAt(pos) === 0x5d) {
        pos++;
        return items;
      }
      let index = 0;
      while (true) {
        const value = parseValue(depth + 1, `${path}[${index}]`);
        items.push(value);
        index++;
        skipWs();
        if (pos >= len) {
          throw new HdkWireError("INVALID_JSON", "Unterminated JSON array", path);
        }
        const sep = text.charCodeAt(pos);
        if (sep === 0x2c) {
          pos++;
          continue;
        }
        if (sep === 0x5d) {
          pos++;
          return items;
        }
        throw new HdkWireError("INVALID_JSON", "Expected ',' or ']' in JSON array", path);
      }
    }
    if (c === 0x22) {
      return parseString(path);
    }
    if (c === 0x2d || (c >= 0x30 && c <= 0x39)) {
      return parseNumber(path);
    }
    if (c === 0x74 && text.startsWith("true", pos)) {
      pos += 4;
      return true;
    }
    if (c === 0x66 && text.startsWith("false", pos)) {
      pos += 5;
      return false;
    }
    if (c === 0x6e && text.startsWith("null", pos)) {
      pos += 4;
      return null;
    }
    throw new HdkWireError("INVALID_JSON", "Unexpected token in JSON", path);
  }

  const root = parseValue(0, "$");
  skipWs();
  if (pos !== len) {
    throw new HdkWireError("TRAILING_DATA", "Trailing data after JSON value");
  }
  return root;
}

/**
 * Canonical HDK v1 / serde_json string escaping:
 * - Quote `\"`, backslash `\\`, and `\b`, `\t`, `\n`, `\f`, `\r`
 * - Lowercase `\u00xx` for other controls U+0000..U+001F
 * - All other Unicode scalar values emitted verbatim, including `/`, DEL (0x7F), and non-ASCII
 * - Rejects lone UTF-16 surrogates
 */
export function escapeCanonicalJsonString(value: string, path?: string): string {
  let out = '"';
  let chunkStart = 0;
  for (let i = 0; i < value.length; i++) {
    const code = value.charCodeAt(i);
    if (code >= 0xd800 && code <= 0xdbff) {
      const next = i + 1 < value.length ? value.charCodeAt(i + 1) : 0;
      if (next < 0xdc00 || next > 0xdfff) {
        throw new HdkWireError(
          "INVALID_UNICODE_SURROGATE",
          "Lone high UTF-16 surrogate cannot be serialized to canonical UTF-8 JSON",
          path,
        );
      }
      i++;
      continue;
    }
    if (code >= 0xdc00 && code <= 0xdfff) {
      throw new HdkWireError(
        "INVALID_UNICODE_SURROGATE",
        "Lone low UTF-16 surrogate cannot be serialized to canonical UTF-8 JSON",
        path,
      );
    }
    let replacement: string | undefined;
    if (code === 0x22) replacement = '\\"';
    else if (code === 0x5c) replacement = "\\\\";
    else if (code === 0x08) replacement = "\\b";
    else if (code === 0x09) replacement = "\\t";
    else if (code === 0x0a) replacement = "\\n";
    else if (code === 0x0c) replacement = "\\f";
    else if (code === 0x0d) replacement = "\\r";
    else if (code < 0x20) replacement = `\\u00${code.toString(16).padStart(2, "0")}`;

    if (replacement !== undefined) {
      out += value.slice(chunkStart, i) + replacement;
      chunkStart = i + 1;
    }
  }
  out += value.slice(chunkStart) + '"';
  return out;
}

export function serializeDigest(digest: Digest): string {
  let out = "[";
  for (let i = 0; i < digest.length; i++) {
    if (i > 0) out += ",";
    out += String(digest[i]!);
  }
  return out + "]";
}

function serializeOutput(output: Output): string {
  return `{"value":${output.value.toString(10)},"script_pubkey":${escapeCanonicalJsonString(output.script_pubkey)}}`;
}

function serializeOutputs(outputs: readonly Output[]): string {
  let out = "[";
  for (let i = 0; i < outputs.length; i++) {
    if (i > 0) out += ",";
    out += serializeOutput(outputs[i]!);
  }
  return out + "]";
}

function serializeReserve(reserve: Reserve): string {
  return `{"outpoint":${escapeCanonicalJsonString(reserve.outpoint)},"output":${serializeOutput(reserve.output)}}`;
}

function serializeTimeout(timeout: Timeout): string {
  return `{"height":${timeout.height.toString(10)},"outputs":${serializeOutputs(timeout.outputs)}}`;
}

export function serializeParty(party: Party): string {
  return `{"exits":${escapeCanonicalJsonString(party.exits)},"joint":${escapeCanonicalJsonString(party.joint)}}`;
}

function serializeAnnouncement(announcement: Announcement): string {
  let commitments = "{";
  let first = true;
  for (const [label, digest] of announcement.commitments) {
    if (!first) commitments += ",";
    first = false;
    commitments += `${escapeCanonicalJsonString(label)}:${serializeDigest(digest)}`;
  }
  commitments += "}";
  return `{"commitments":${commitments},"signature":${escapeCanonicalJsonString(announcement.signature)}}`;
}

function serializePolicy(policy: Policy): string {
  let additional = "[";
  for (let i = 0; i < policy.additional.length; i++) {
    if (i > 0) additional += ",";
    const [key, ann] = policy.additional[i]!;
    additional += `[${escapeCanonicalJsonString(key)},${serializeAnnouncement(ann)}]`;
  }
  additional += "]";
  const bits = policy.bits === null ? "null" : policy.bits.toString(10);
  return `{"threshold":${policy.threshold.toString(10)},"additional":${additional},"bits":${bits}}`;
}

function serializeFunding(funding: Funding): string {
  let inputs = "[";
  for (let i = 0; i < funding.inputs.length; i++) {
    if (i > 0) inputs += ",";
    inputs += serializeReserve(funding.inputs[i]!);
  }
  inputs += "]";
  return `{"inputs":${inputs},"change":${serializeOutputs(funding.change)},"fee_sats":${funding.fee_sats.toString(10)}}`;
}

function serializeTerms(terms: Terms): string {
  let out =
    `{"profile":${escapeCanonicalJsonString(terms.profile)}` +
    `,"event_id":${serializeDigest(terms.event_id)}` +
    `,"oracle":${escapeCanonicalJsonString(terms.oracle)}` +
    `,"source":${escapeCanonicalJsonString(terms.source)}`;
  if (terms.reserve !== undefined) {
    out += `,"reserve":${serializeReserve(terms.reserve)}`;
  }
  out += `,"locked_sats":${terms.locked_sats.toString(10)}`;
  out += `,"exit_fee_sats":${terms.exit_fee_sats.toString(10)}`;
  out += `,"outcomes":{`;
  let first = true;
  for (const [label, outputs] of terms.outcomes) {
    if (!first) out += ",";
    first = false;
    out += `${escapeCanonicalJsonString(label)}:${serializeOutputs(outputs)}`;
  }
  out += "}";
  out += `,"timeout":${terms.timeout === null ? "null" : serializeTimeout(terms.timeout)}}`;
  return out;
}

export function serializeCanonicalOffer(offer: Offer): string {
  let out =
    `{"terms":${serializeTerms(offer.terms)}` +
    `,"borrower":${serializeParty(offer.borrower)}` +
    `,"lender":${serializeParty(offer.lender)}` +
    `,"announcement":${serializeAnnouncement(offer.announcement)}`;
  if (offer.policy !== undefined) {
    out += `,"policy":${serializePolicy(offer.policy)}`;
  }
  if (offer.funding !== undefined) {
    out += `,"funding":${serializeFunding(offer.funding)}`;
  }
  if (offer.timestamps !== undefined) {
    const t = offer.timestamps;
    out += `,"timestamps":{"outcome_time":${t.outcome_time},"refund_time":${t.refund_time},"refund_outputs":${serializeOutputs(t.refund_outputs)}}`;
  }
  if (offer.dlc !== undefined) {
    out += `,"dlc":{"contract_id":"${offer.dlc.contract_id}","keys":${serializeHexArray(offer.dlc.keys)}}`;
  }
  return out + "}";
}

function serializeHexArray(values: readonly string[]): string {
  let out = "[";
  for (let i = 0; i < values.length; i++) {
    if (i > 0) out += ",";
    out += escapeCanonicalJsonString(values[i]!);
  }
  return out + "]";
}

function serializeAccept(accept: Accept): string {
  return `{"offer_id":${serializeDigest(accept.offer_id)},"lender":${serializeHexArray(accept.lender)}}`;
}

function serializeSign(sign: Sign): string {
  return `{"offer_id":${serializeDigest(sign.offer_id)},"borrower":${serializeHexArray(sign.borrower)}}`;
}

function serializeArchive(archive: Archive): string {
  return `{"offer":${serializeCanonicalOffer(archive.offer)},"accept":${serializeAccept(archive.accept)},"sign":${serializeSign(archive.sign)}}`;
}

function serializeBackupAck(ack: BackupAck): string {
  return (
    `{"offer_id":${serializeDigest(ack.offer_id)}` +
    `,"role":${escapeCanonicalJsonString(ack.role)}` +
    `,"archive_sha256":${serializeDigest(ack.archive_sha256)}` +
    `,"signature":${escapeCanonicalJsonString(ack.signature)}}`
  );
}

/**
 * Serialize a normalized HDK v1 message into its exact canonical JSON string.
 * Assumes label maps are already sorted in ascending unescaped UTF-8 byte order.
 */
export function serializeCanonicalMessage<K extends WireKind>(
  kind: K,
  message: WireMessageMap[K],
): string {
  switch (kind) {
    case "offer":
      return serializeCanonicalOffer(message as Offer);
    case "accept":
      return serializeAccept(message as Accept);
    case "sign":
      return serializeSign(message as Sign);
    case "archive":
      return serializeArchive(message as Archive);
    case "ack":
      return serializeBackupAck(message as BackupAck);
  }
}

export function serializeCanonicalMessageBytes<K extends WireKind>(
  kind: K,
  message: WireMessageMap[K],
): Uint8Array {
  return utf8EncodeStrict(serializeCanonicalMessage(kind, message));
}
