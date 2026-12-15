import {
  assertLowercaseHex,
  assertValidUnicode,
  compareUtf8,
  hexToBytes,
} from "./bytes.js";
import { HdkWireError } from "./errors.js";
import type { JsonObjectNode, JsonValue } from "./json.js";
import type {
  Accept,
  AdditionalOracle,
  Announcement,
  Archive,
  BackupAck,
  Digest,
  DigestInput,
  Funding,
  Offer,
  Output,
  ParsedOutpoint,
  Party,
  Policy,
  Profile,
  Reserve,
  Role,
  Sign,
  Terms,
  Timeout,
  WireKind,
  WireMessageInputMap,
  WireMessageMap,
} from "./types.js";

export const U8_MAX = 0xff;
export const U32_MAX = 0xffff_ffff;
export const U64_MAX = 0xffff_ffff_ffff_ffffn;
export const KEY_BYTE_LENGTH = 48;
export const DIGEST_BYTE_LENGTH = 32;
export const NULL_TXID = "0".repeat(64);
export const NULL_OUTPOINT = `${NULL_TXID}:${U32_MAX}`;

const VOUT_RE = /^(?:0|[1-9][0-9]{0,9})$/;

function isJsonObjectNode(value: unknown): value is JsonObjectNode {
  return (
    typeof value === "object" &&
    value !== null &&
    (value as { kind?: unknown }).kind === "object" &&
    (value as { map?: unknown }).map instanceof Map &&
    Array.isArray((value as { entries?: unknown }).entries)
  );
}

function isJsonIntToken(value: unknown): value is { kind: "int"; value: bigint; raw: string } {
  return (
    typeof value === "object" &&
    value !== null &&
    (value as { kind?: unknown }).kind === "int" &&
    typeof (value as { value?: unknown }).value === "bigint"
  );
}

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    return false;
  }
  if (value instanceof Uint8Array || value instanceof Map || value instanceof Set) {
    return false;
  }
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

export function readObjectEntries(
  value: unknown,
  path: string,
  optional: readonly string[] = [],
): ReadonlyMap<string, unknown> {
  if (isJsonObjectNode(value)) {
    return value.map;
  }
  if (isPlainRecord(value)) {
    const optionalSet = new Set(optional);
    const map = new Map<string, unknown>();
    for (const key of Object.keys(value)) {
      const prop = value[key];
      if (prop === undefined && optionalSet.has(key)) {
        continue;
      }
      map.set(key, prop);
    }
    return map;
  }
  throw new HdkWireError("INVALID_TYPE", "Expected JSON object", path);
}

export function checkFields(
  obj: ReadonlyMap<string, unknown>,
  required: readonly string[],
  optional: readonly string[],
  path: string,
): void {
  const allowed = new Set<string>([...required, ...optional]);
  for (const key of obj.keys()) {
    if (!allowed.has(key)) {
      throw new HdkWireError("UNKNOWN_FIELD", `Unknown field ${JSON.stringify(key)}`, `${path}.${key}`);
    }
  }
  for (const key of required) {
    if (!obj.has(key)) {
      throw new HdkWireError("MISSING_FIELD", `Missing required field ${JSON.stringify(key)}`, `${path}.${key}`);
    }
  }
}

export function normalizeUint8(value: unknown, path: string): number {
  if (isJsonIntToken(value)) {
    if (value.value < 0n || value.value > BigInt(U8_MAX)) {
      throw new HdkWireError("INVALID_INTEGER", `Expected u8 (0..255), got ${value.raw}`, path);
    }
    return Number(value.value);
  }
  if (typeof value === "number") {
    if (!Number.isInteger(value) || value < 0 || value > U8_MAX) {
      throw new HdkWireError("INVALID_INTEGER", `Expected u8 (0..255), got ${value}`, path);
    }
    return value;
  }
  throw new HdkWireError("INVALID_INTEGER", "Expected unsigned 8-bit integer", path);
}

export function normalizeUint32(value: unknown, path: string): number {
  if (isJsonIntToken(value)) {
    if (value.value < 0n || value.value > BigInt(U32_MAX)) {
      throw new HdkWireError("INVALID_INTEGER", `Expected u32 (0..4294967295), got ${value.raw}`, path);
    }
    return Number(value.value);
  }
  if (typeof value === "number") {
    if (!Number.isInteger(value) || value < 0 || value > U32_MAX) {
      throw new HdkWireError("INVALID_INTEGER", `Expected u32 (0..4294967295), got ${value}`, path);
    }
    return value;
  }
  throw new HdkWireError("INVALID_INTEGER", "Expected unsigned 32-bit integer", path);
}

export function normalizeUint64(value: unknown, path: string): bigint {
  if (isJsonIntToken(value)) {
    if (value.value < 0n || value.value > U64_MAX) {
      throw new HdkWireError("INVALID_INTEGER", `Expected u64 (0..2^64-1), got ${value.raw}`, path);
    }
    return value.value;
  }
  if (typeof value === "bigint") {
    if (value < 0n || value > U64_MAX) {
      throw new HdkWireError("INVALID_INTEGER", `Expected u64 (0..2^64-1), got ${value.toString()}`, path);
    }
    return value;
  }
  if (typeof value === "number") {
    if (!Number.isSafeInteger(value) || value < 0) {
      throw new HdkWireError(
        "INVALID_INTEGER",
        "Expected bigint or non-negative safe integer for u64 (use bigint for integers > 2^53-1)",
        path,
      );
    }
    return BigInt(value);
  }
  throw new HdkWireError("INVALID_INTEGER", "Expected unsigned 64-bit integer", path);
}

export function normalizeDigest(value: unknown, path: string): Digest {
  if (value instanceof Uint8Array) {
    if (value.byteLength !== DIGEST_BYTE_LENGTH) {
      throw new HdkWireError(
        "INVALID_DIGEST",
        `Expected 32-byte digest, got ${value.byteLength} bytes`,
        path,
      );
    }
    return new Uint8Array(value);
  }
  if (Array.isArray(value)) {
    if (value.length !== DIGEST_BYTE_LENGTH) {
      throw new HdkWireError(
        "INVALID_DIGEST",
        `Expected 32-byte digest array, got length ${value.length}`,
        path,
      );
    }
    const out = new Uint8Array(DIGEST_BYTE_LENGTH);
    for (let i = 0; i < DIGEST_BYTE_LENGTH; i++) {
      out[i] = normalizeUint8(value[i], `${path}[${i}]`);
    }
    return out;
  }
  throw new HdkWireError("INVALID_DIGEST", "Expected 32-byte digest array or Uint8Array", path);
}

export function normalizeDigestInput(value: DigestInput, path = "digest"): Digest {
  if (typeof value === "string") {
    return hexToBytes(value, DIGEST_BYTE_LENGTH, path);
  }
  return normalizeDigest(value, path);
}

export function normalizeHex(
  value: unknown,
  path: string,
  expectedByteLength?: number,
): string {
  if (typeof value !== "string") {
    throw new HdkWireError("INVALID_HEX", "Expected lowercase hex string", path);
  }
  return assertLowercaseHex(value, expectedByteLength, path);
}

export function normalizeKey(value: unknown, path: string): string {
  if (typeof value !== "string") {
    throw new HdkWireError("INVALID_KEY", "Expected 48-byte lowercase hex key", path);
  }
  try {
    return assertLowercaseHex(value, KEY_BYTE_LENGTH, path);
  } catch (err) {
    if (err instanceof HdkWireError) {
      throw new HdkWireError("INVALID_KEY", err.message, path);
    }
    throw err;
  }
}

export function parseOutpoint(value: unknown, path = "outpoint"): ParsedOutpoint {
  if (typeof value !== "string") {
    throw new HdkWireError("INVALID_OUTPOINT", "Expected outpoint string '<txid>:<vout>'", path);
  }
  const colon = value.indexOf(":");
  if (colon !== 64 || value.indexOf(":", colon + 1) !== -1) {
    throw new HdkWireError(
      "INVALID_OUTPOINT",
      "Outpoint must be 64 lowercase hex chars, ':', and decimal u32 vout",
      path,
    );
  }
  const txid = value.slice(0, 64);
  const indexText = value.slice(65);
  try {
    assertLowercaseHex(txid, 32, path);
  } catch {
    throw new HdkWireError("INVALID_OUTPOINT", "Outpoint txid must be 64 lowercase hex digits", path);
  }
  if (!VOUT_RE.test(indexText)) {
    throw new HdkWireError(
      "INVALID_OUTPOINT",
      "Outpoint vout must be a canonical decimal u32 with no leading zeros",
      path,
    );
  }
  const voutBig = BigInt(indexText);
  if (voutBig > BigInt(U32_MAX)) {
    throw new HdkWireError("INVALID_OUTPOINT", "Outpoint vout exceeds u32 max", path);
  }
  const vout = Number(voutBig);
  return {
    outpoint: value,
    txid,
    vout,
    isNull: txid === NULL_TXID && vout === U32_MAX,
  };
}

function normalizeProfile(value: unknown, path: string): Profile {
  if (value === "typed" || value === "hash-cover") {
    return value;
  }
  throw new HdkWireError("INVALID_PROFILE", "Profile must be 'typed' or 'hash-cover'", path);
}

export function normalizeRole(value: unknown, path: string): Role {
  if (value === "borrower" || value === "lender") {
    return value;
  }
  throw new HdkWireError("INVALID_ROLE", "Role must be 'borrower' or 'lender'", path);
}

function normalizeLabelMap<T>(
  value: unknown,
  path: string,
  parseItem: (raw: unknown, itemPath: string) => T,
): Map<string, T> {
  const rawEntries: [string, unknown][] = [];

  if (isJsonObjectNode(value)) {
    for (const [k, v] of value.entries) {
      rawEntries.push([k, v]);
    }
  } else if (value instanceof Map) {
    for (const [k, v] of value.entries()) {
      if (typeof k !== "string") {
        throw new HdkWireError("INVALID_TYPE", "Label map keys must be strings", path);
      }
      assertValidUnicode(k, path);
      rawEntries.push([k, v]);
    }
  } else if (isPlainRecord(value)) {
    for (const k of Object.keys(value)) {
      assertValidUnicode(k, path);
      rawEntries.push([k, value[k]]);
    }
  } else {
    throw new HdkWireError("INVALID_TYPE", "Expected label map object or Map", path);
  }

  rawEntries.sort(([a], [b]) => compareUtf8(a, b));

  const sorted = new Map<string, T>();
  for (const [k, v] of rawEntries) {
    sorted.set(k, parseItem(v, `${path}[${JSON.stringify(k)}]`));
  }
  return sorted;
}

function normalizeOutput(value: unknown, path: string): Output {
  const obj = readObjectEntries(value, path);
  checkFields(obj, ["value", "script_pubkey"], [], path);
  return {
    value: normalizeUint64(obj.get("value"), `${path}.value`),
    script_pubkey: normalizeHex(obj.get("script_pubkey"), `${path}.script_pubkey`),
  };
}

function normalizeOutputs(value: unknown, path: string): readonly Output[] {
  if (!Array.isArray(value)) {
    throw new HdkWireError("INVALID_TYPE", "Expected Output array", path);
  }
  return value.map((item, i) => normalizeOutput(item, `${path}[${i}]`));
}

function normalizeReserve(value: unknown, path: string): Reserve {
  const obj = readObjectEntries(value, path);
  checkFields(obj, ["outpoint", "output"], [], path);
  return {
    outpoint: parseOutpoint(obj.get("outpoint"), `${path}.outpoint`).outpoint,
    output: normalizeOutput(obj.get("output"), `${path}.output`),
  };
}

function normalizeTimeout(value: unknown, path: string): Timeout {
  const obj = readObjectEntries(value, path);
  checkFields(obj, ["height", "outputs"], [], path);
  return {
    height: normalizeUint32(obj.get("height"), `${path}.height`),
    outputs: normalizeOutputs(obj.get("outputs"), `${path}.outputs`),
  };
}

export function normalizeParty(value: unknown, path: string): Party {
  const obj = readObjectEntries(value, path);
  checkFields(obj, ["exits", "joint"], [], path);
  return {
    exits: normalizeKey(obj.get("exits"), `${path}.exits`),
    joint: normalizeKey(obj.get("joint"), `${path}.joint`),
  };
}

function normalizeAnnouncement(value: unknown, path: string): Announcement {
  const obj = readObjectEntries(value, path);
  checkFields(obj, ["commitments", "signature"], [], path);
  return {
    commitments: normalizeLabelMap(
      obj.get("commitments"),
      `${path}.commitments`,
      (raw, itemPath) => normalizeDigest(raw, itemPath),
    ),
    signature: normalizeHex(obj.get("signature"), `${path}.signature`),
  };
}

function normalizeAdditionalOracle(value: unknown, path: string): AdditionalOracle {
  if (!Array.isArray(value) || value.length !== 2) {
    throw new HdkWireError("INVALID_TYPE", "Expected [key, announcement] pair", path);
  }
  return [
    normalizeKey(value[0], `${path}[0]`),
    normalizeAnnouncement(value[1], `${path}[1]`),
  ];
}

function normalizePolicy(value: unknown, path: string): Policy {
  const obj = readObjectEntries(value, path);
  checkFields(obj, ["threshold", "additional", "bits"], [], path);
  const rawAdditional = obj.get("additional");
  if (!Array.isArray(rawAdditional)) {
    throw new HdkWireError("INVALID_TYPE", "Expected additional oracle array", `${path}.additional`);
  }
  const rawBits = obj.get("bits");
  return {
    threshold: normalizeUint8(obj.get("threshold"), `${path}.threshold`),
    additional: rawAdditional.map((item, i) =>
      normalizeAdditionalOracle(item, `${path}.additional[${i}]`),
    ),
    bits: rawBits === null ? null : normalizeUint8(rawBits, `${path}.bits`),
  };
}

function normalizeFunding(value: unknown, path: string): Funding {
  const obj = readObjectEntries(value, path);
  checkFields(obj, ["inputs", "change", "fee_sats"], [], path);
  const rawInputs = obj.get("inputs");
  if (!Array.isArray(rawInputs)) {
    throw new HdkWireError("INVALID_TYPE", "Expected funding inputs array", `${path}.inputs`);
  }
  return {
    inputs: rawInputs.map((item, i) => normalizeReserve(item, `${path}.inputs[${i}]`)),
    change: normalizeOutputs(obj.get("change"), `${path}.change`),
    fee_sats: normalizeUint64(obj.get("fee_sats"), `${path}.fee_sats`),
  };
}

function normalizeTerms(value: unknown, path: string): Terms {
  const obj = readObjectEntries(value, path, ["reserve"]);
  checkFields(
    obj,
    [
      "profile",
      "event_id",
      "oracle",
      "source",
      "locked_sats",
      "exit_fee_sats",
      "outcomes",
      "timeout",
    ],
    ["reserve"],
    path,
  );
  const rawTimeout = obj.get("timeout");
  const base: Terms = {
    profile: normalizeProfile(obj.get("profile"), `${path}.profile`),
    event_id: normalizeDigest(obj.get("event_id"), `${path}.event_id`),
    oracle: normalizeKey(obj.get("oracle"), `${path}.oracle`),
    source: parseOutpoint(obj.get("source"), `${path}.source`).outpoint,
    locked_sats: normalizeUint64(obj.get("locked_sats"), `${path}.locked_sats`),
    exit_fee_sats: normalizeUint64(obj.get("exit_fee_sats"), `${path}.exit_fee_sats`),
    outcomes: normalizeLabelMap(
      obj.get("outcomes"),
      `${path}.outcomes`,
      (raw, itemPath) => normalizeOutputs(raw, itemPath),
    ),
    timeout: rawTimeout === null ? null : normalizeTimeout(rawTimeout, `${path}.timeout`),
  };
  if (obj.has("reserve")) {
    return {
      ...base,
      reserve: normalizeReserve(obj.get("reserve"), `${path}.reserve`),
    };
  }
  return base;
}

export function normalizeOffer(value: unknown, path = "$"): Offer {
  const obj = readObjectEntries(value, path, ["policy", "funding", "timestamps", "dlc"]);
  checkFields(
    obj,
    ["terms", "borrower", "lender", "announcement"],
    ["policy", "funding", "timestamps", "dlc"],
    path,
  );
  let out: Offer = {
    terms: normalizeTerms(obj.get("terms"), `${path}.terms`),
    borrower: normalizeParty(obj.get("borrower"), `${path}.borrower`),
    lender: normalizeParty(obj.get("lender"), `${path}.lender`),
    announcement: normalizeAnnouncement(obj.get("announcement"), `${path}.announcement`),
  };
  if (obj.has("policy")) {
    out = { ...out, policy: normalizePolicy(obj.get("policy"), `${path}.policy`) };
  }
  if (obj.has("funding")) {
    out = { ...out, funding: normalizeFunding(obj.get("funding"), `${path}.funding`) };
  }
  if (obj.has("timestamps")) {
    const at = `${path}.timestamps`;
    const t = readObjectEntries(obj.get("timestamps"), at);
    checkFields(t, ["outcome_time", "refund_time", "refund_outputs"], [], at);
    out = { ...out, timestamps: {
      outcome_time: normalizeUint32(t.get("outcome_time"), `${at}.outcome_time`),
      refund_time: normalizeUint32(t.get("refund_time"), `${at}.refund_time`),
      refund_outputs: normalizeOutputs(t.get("refund_outputs"), `${at}.refund_outputs`),
    } };
  }
  if (obj.has("dlc")) {
    const at = `${path}.dlc`;
    const source = readObjectEntries(obj.get("dlc"), at);
    checkFields(source, ["contract_id", "keys"], [], at);
    const keys = normalizeHexArray(source.get("keys"), `${at}.keys`);
    if (keys.length !== 2 || !keys.every((k) => /^0[23][0-9a-f]{64}$/.test(k)) || keys[0]! >= keys[1]!) {
      throw new HdkWireError("INVALID_KEY", "Expected two distinct sorted compressed DLC keys", at);
    }
    out = { ...out, dlc: {
      contract_id: normalizeHex(source.get("contract_id"), `${at}.contract_id`, 32),
      keys: [keys[0]!, keys[1]!],
    } };
  }
  return out;
}

function normalizeHexArray(value: unknown, path: string): readonly string[] {
  if (!Array.isArray(value)) {
    throw new HdkWireError("INVALID_TYPE", "Expected hex signature array", path);
  }
  return value.map((item, i) => normalizeHex(item, `${path}[${i}]`));
}

export function normalizeAccept(value: unknown, path = "$"): Accept {
  const obj = readObjectEntries(value, path);
  checkFields(obj, ["offer_id", "lender"], [], path);
  return {
    offer_id: normalizeDigest(obj.get("offer_id"), `${path}.offer_id`),
    lender: normalizeHexArray(obj.get("lender"), `${path}.lender`),
  };
}

export function normalizeSign(value: unknown, path = "$"): Sign {
  const obj = readObjectEntries(value, path);
  checkFields(obj, ["offer_id", "borrower"], [], path);
  return {
    offer_id: normalizeDigest(obj.get("offer_id"), `${path}.offer_id`),
    borrower: normalizeHexArray(obj.get("borrower"), `${path}.borrower`),
  };
}

export function normalizeArchive(value: unknown, path = "$"): Archive {
  const obj = readObjectEntries(value, path);
  checkFields(obj, ["offer", "accept", "sign"], [], path);
  return {
    offer: normalizeOffer(obj.get("offer"), `${path}.offer`),
    accept: normalizeAccept(obj.get("accept"), `${path}.accept`),
    sign: normalizeSign(obj.get("sign"), `${path}.sign`),
  };
}

export function normalizeBackupAck(value: unknown, path = "$"): BackupAck {
  const obj = readObjectEntries(value, path);
  checkFields(obj, ["offer_id", "role", "archive_sha256", "signature"], [], path);
  return {
    offer_id: normalizeDigest(obj.get("offer_id"), `${path}.offer_id`),
    role: normalizeRole(obj.get("role"), `${path}.role`),
    archive_sha256: normalizeDigest(obj.get("archive_sha256"), `${path}.archive_sha256`),
    signature: normalizeHex(obj.get("signature"), `${path}.signature`),
  };
}

export function normalizeMessage<K extends WireKind>(
  kind: K,
  value: WireMessageInputMap[K] | JsonValue,
): WireMessageMap[K] {
  switch (kind) {
    case "offer":
      return normalizeOffer(value) as WireMessageMap[K];
    case "accept":
      return normalizeAccept(value) as WireMessageMap[K];
    case "sign":
      return normalizeSign(value) as WireMessageMap[K];
    case "archive":
      return normalizeArchive(value) as WireMessageMap[K];
    case "ack":
      return normalizeBackupAck(value) as WireMessageMap[K];
    default:
      throw new HdkWireError("WRONG_KIND", `Unknown HDK message kind ${String(kind)}`);
  }
}
