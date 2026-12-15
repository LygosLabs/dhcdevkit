import {
  bytesToHex,
  concatBytes,
  equalBytes,
  sha256,
  utf8EncodeStrict,
} from "./bytes.js";
import { HdkWireError } from "./errors.js";
import {
  parseStrictJson,
  serializeCanonicalMessage,
  serializeCanonicalMessageBytes,
  serializeCanonicalOffer,
  type ParseJsonOptions,
} from "./json.js";
import { normalizeDigestInput, normalizeMessage, normalizeOffer } from "./schema.js";
import type {
  Accept,
  Archive,
  BackupAck,
  Digest,
  DigestInput,
  FrameHeader,
  Offer,
  OfferInput,
  Sign,
  WireKind,
  WireMessageInputMap,
  WireMessageMap,
} from "./types.js";

/** ASCII "HDK", version 1, network 1 (experimental SHRINCSnet regtest). */
export const HDK_FRAME_PREFIX = new Uint8Array([0x48, 0x44, 0x4b, 0x01, 0x01]);

export const HEADER_SIZE = 42;
export const MAX_FRAME_SIZE = 4 * 1024 * 1024;
export const MAX_PAYLOAD_SIZE = MAX_FRAME_SIZE - HEADER_SIZE;

export const OFFER_ID_DOMAIN = "hdk/regtest/offer/v1\0";
const OFFER_ID_DOMAIN_BYTES = utf8EncodeStrict(OFFER_ID_DOMAIN);

export const BACKUP_ACK_CONTEXT = "hdk/regtest/backup/v1" as const;

export const WIRE_KIND_CODES = {
  offer: 1,
  accept: 2,
  sign: 3,
  archive: 4,
  ack: 5,
} as const satisfies Record<WireKind, 1 | 2 | 3 | 4 | 5>;

const CODE_TO_KIND: Readonly<Record<number, WireKind>> = {
  1: "offer",
  2: "accept",
  3: "sign",
  4: "archive",
  5: "ack",
};

/**
 * Inspect and validate the 42-byte HDK v1 frame header without parsing the payload.
 * Suitable for stream readers checking header validity and payload length before buffering.
 */
export function parseFrameHeader(bytes: Uint8Array): FrameHeader {
  if (!(bytes instanceof Uint8Array)) {
    throw new HdkWireError("INVALID_TYPE", "Expected Uint8Array frame bytes");
  }
  if (bytes.byteLength < HEADER_SIZE) {
    throw new HdkWireError(
      "INVALID_FRAME_SIZE",
      `HDK frame header requires at least ${HEADER_SIZE} bytes, got ${bytes.byteLength}`,
    );
  }
  for (let i = 0; i < HDK_FRAME_PREFIX.length; i++) {
    if (bytes[i] !== HDK_FRAME_PREFIX[i]) {
      throw new HdkWireError(
        "INVALID_HEADER_PREFIX",
        "Invalid HDK magic, version, or network prefix",
      );
    }
  }
  const kindCode = bytes[5]!;
  const kind = CODE_TO_KIND[kindCode];
  if (kind === undefined) {
    throw new HdkWireError("WRONG_KIND", `Unknown HDK message kind code ${kindCode}`);
  }
  const view = new DataView(bytes.buffer, bytes.byteOffset, HEADER_SIZE);
  const payloadLength = view.getUint32(6, false);
  if (payloadLength > MAX_PAYLOAD_SIZE) {
    throw new HdkWireError(
      "OVERSIZE_FRAME",
      `HDK payload length ${payloadLength} exceeds maximum ${MAX_PAYLOAD_SIZE}`,
    );
  }
  const offerId = new Uint8Array(bytes.subarray(10, HEADER_SIZE));
  return {
    version: 1,
    network: 1,
    kind,
    kindCode: kindCode as 1 | 2 | 3 | 4 | 5,
    payloadLength,
    totalFrameLength: HEADER_SIZE + payloadLength,
    offerId,
    offerIdHex: bytesToHex(offerId),
  };
}

async function hashOfferPayload(canonicalOfferBytes: Uint8Array): Promise<Digest> {
  return sha256(concatBytes(OFFER_ID_DOMAIN_BYTES, canonicalOfferBytes));
}

/**
 * Compute the raw 32-byte HDK v1 Offer ID:
 * `SHA-256("hdk/regtest/offer/v1\\0" || canonical_offer_json_bytes)`.
 */
export async function computeOfferId(offer: Offer | OfferInput): Promise<Digest> {
  const normalized = normalizeOffer(offer);
  const canonicalBytes = utf8EncodeStrict(serializeCanonicalOffer(normalized));
  return hashOfferPayload(canonicalBytes);
}

/** Compute the lowercase 64-character hex Offer ID. */
export async function computeOfferIdHex(offer: Offer | OfferInput): Promise<string> {
  return bytesToHex(await computeOfferId(offer));
}

/**
 * Compute the SHA-256 of the complete canonical Archive wire frame (including its
 * 42-byte header), which is the digest bound by `BackupAck.archive_sha256`.
 */
export async function computeArchiveSha256(
  archive: Archive | WireMessageInputMap["archive"],
): Promise<Digest> {
  const frame = await encodeFrame("archive", archive);
  return sha256(frame);
}

/** Serialize any HDK v1 message into its canonical UTF-8 JSON string. */
export function toCanonicalJson<K extends WireKind>(
  kind: K,
  message: WireMessageInputMap[K] | WireMessageMap[K],
): string {
  const normalized = normalizeMessage(kind, message);
  return serializeCanonicalMessage(kind, normalized);
}

/** Serialize any HDK v1 message into its canonical UTF-8 JSON bytes. */
export function toCanonicalJsonBytes<K extends WireKind>(
  kind: K,
  message: WireMessageInputMap[K] | WireMessageMap[K],
): Uint8Array {
  const normalized = normalizeMessage(kind, message);
  return serializeCanonicalMessageBytes(kind, normalized);
}

/**
 * Parse ordinary (potentially pretty-printed or reordered) UTF-8 JSON into a
 * normalized typed HDK v1 message while preserving exact u64 `bigint`s and
 * rejecting duplicate keys, unknown fields, and invalid types.
 */
export function parseMessageJson<K extends WireKind>(
  kind: K,
  json: Uint8Array | string,
  options: ParseJsonOptions = {},
): WireMessageMap[K] {
  const maxBytes = options.maxBytes ?? MAX_FRAME_SIZE;
  const parsed = parseStrictJson(json, {
    ...options,
    maxBytes,
  });
  return normalizeMessage(kind, parsed);
}

/**
 * Parse ordinary UTF-8 JSON and encode it as a single canonical HDK v1 binary frame.
 */
export async function encodeMessageJson<K extends WireKind>(
  kind: K,
  json: Uint8Array | string,
  options: ParseJsonOptions = {},
): Promise<Uint8Array> {
  const message = parseMessageJson(kind, json, options);
  return encodeFrame(kind, message);
}

/**
 * Validate a typed HDK v1 message and encode it into a single canonical binary frame.
 * Enforces Offer ID consistency across archives and the 4 MiB total frame size limit.
 */
export async function encodeFrame<K extends WireKind>(
  kind: K,
  message: WireMessageInputMap[K] | WireMessageMap[K],
): Promise<Uint8Array> {
  const normalized = normalizeMessage(kind, message);
  const payload = serializeCanonicalMessageBytes(kind, normalized);
  if (payload.byteLength > MAX_PAYLOAD_SIZE) {
    throw new HdkWireError(
      "OVERSIZE_FRAME",
      `Encoded HDK frame size ${HEADER_SIZE + payload.byteLength} exceeds maximum ${MAX_FRAME_SIZE} bytes`,
    );
  }

  let offerId: Digest;
  if (kind === "offer") {
    offerId = await hashOfferPayload(payload);
  } else if (kind === "archive") {
    const archive = normalized as Archive;
    const canonicalOfferBytes = utf8EncodeStrict(serializeCanonicalOffer(archive.offer));
    offerId = await hashOfferPayload(canonicalOfferBytes);
    if (
      !equalBytes(archive.accept.offer_id, offerId) ||
      !equalBytes(archive.sign.offer_id, offerId)
    ) {
      throw new HdkWireError(
        "ARCHIVE_ID_MISMATCH",
        "Archive accept.offer_id and sign.offer_id must match derived offer ID",
      );
    }
  } else {
    offerId = (normalized as Accept | Sign | BackupAck).offer_id;
  }

  const frame = new Uint8Array(HEADER_SIZE + payload.byteLength);
  frame.set(HDK_FRAME_PREFIX, 0);
  frame[5] = WIRE_KIND_CODES[kind];
  new DataView(frame.buffer, frame.byteOffset, HEADER_SIZE).setUint32(
    6,
    payload.byteLength,
    false,
  );
  frame.set(offerId, 10);
  frame.set(payload, HEADER_SIZE);
  return frame;
}

async function decodeFrameInternal<K extends WireKind>(
  kind: K,
  frame: Uint8Array,
  expectedOfferId: DigestInput | undefined,
): Promise<WireMessageMap[K]> {
  if (!(frame instanceof Uint8Array)) {
    throw new HdkWireError("INVALID_TYPE", "Expected Uint8Array frame bytes");
  }
  if (frame.byteLength < HEADER_SIZE) {
    throw new HdkWireError(
      "INVALID_FRAME_SIZE",
      `HDK frame is too short (${frame.byteLength} bytes; minimum ${HEADER_SIZE})`,
    );
  }
  if (frame.byteLength > MAX_FRAME_SIZE) {
    throw new HdkWireError(
      "OVERSIZE_FRAME",
      `HDK frame size ${frame.byteLength} exceeds maximum ${MAX_FRAME_SIZE} bytes`,
    );
  }

  const header = parseFrameHeader(frame);
  if (header.kind !== kind) {
    throw new HdkWireError(
      "WRONG_KIND",
      `Expected HDK kind '${kind}' (${WIRE_KIND_CODES[kind]}), got '${header.kind}' (${header.kindCode})`,
    );
  }
  const actualPayloadLength = frame.byteLength - HEADER_SIZE;
  if (header.payloadLength !== actualPayloadLength) {
    throw new HdkWireError(
      "INVALID_PAYLOAD_LENGTH",
      `Header declares ${header.payloadLength} payload bytes, frame has ${actualPayloadLength}`,
    );
  }

  if (expectedOfferId === undefined) {
    if (kind !== "offer") {
      throw new HdkWireError(
        "OFFER_ID_REQUIRED",
        `Decoding HDK '${kind}' frame requires a locally approved expectedOfferId`,
      );
    }
  } else {
    const pinned = normalizeDigestInput(expectedOfferId, "expectedOfferId");
    if (!equalBytes(header.offerId, pinned)) {
      throw new HdkWireError(
        "OFFER_ID_MISMATCH",
        `Frame header offer ID ${header.offerIdHex} does not match pinned ID ${bytesToHex(pinned)}`,
      );
    }
  }

  const payloadBytes = frame.subarray(HEADER_SIZE);
  const parsed = parseStrictJson(payloadBytes, { maxBytes: MAX_PAYLOAD_SIZE });
  const normalized = normalizeMessage(kind, parsed);

  const canonicalBytes = serializeCanonicalMessageBytes(kind, normalized);
  if (!equalBytes(canonicalBytes, payloadBytes)) {
    throw new HdkWireError(
      "NONCANONICAL_PAYLOAD",
      "Frame payload is not in canonical HDK v1 UTF-8 JSON encoding",
    );
  }

  if (kind === "offer") {
    const derived = await hashOfferPayload(canonicalBytes);
    if (!equalBytes(derived, header.offerId)) {
      throw new HdkWireError(
        "OFFER_ID_MISMATCH",
        `Derived offer ID ${bytesToHex(derived)} does not match header ID ${header.offerIdHex}`,
      );
    }
  } else if (kind === "archive") {
    const archive = normalized as Archive;
    const derived = await hashOfferPayload(
      utf8EncodeStrict(serializeCanonicalOffer(archive.offer)),
    );
    if (!equalBytes(derived, header.offerId)) {
      throw new HdkWireError(
        "OFFER_ID_MISMATCH",
        `Archive nested offer ID ${bytesToHex(derived)} does not match header ID ${header.offerIdHex}`,
      );
    }
    if (
      !equalBytes(archive.accept.offer_id, derived) ||
      !equalBytes(archive.sign.offer_id, derived)
    ) {
      throw new HdkWireError(
        "ARCHIVE_ID_MISMATCH",
        "Archive accept.offer_id and sign.offer_id must match derived offer ID",
      );
    }
  } else {
    const bodyOfferId = (normalized as Accept | Sign | BackupAck).offer_id;
    if (!equalBytes(bodyOfferId, header.offerId)) {
      throw new HdkWireError(
        "OFFER_ID_MISMATCH",
        `Payload offer_id ${bytesToHex(bodyOfferId)} does not match header ID ${header.offerIdHex}`,
      );
    }
  }

  return normalized;
}

/**
 * Decode and strictly verify an HDK v1 Offer frame.
 * For an unsolicited proposal, `expectedOfferId` may be omitted; the self-declared
 * header ID is still recomputed from the canonical Offer payload and verified.
 */
export async function decodeOffer(
  frame: Uint8Array,
  expectedOfferId?: DigestInput,
): Promise<Offer> {
  return decodeFrameInternal("offer", frame, expectedOfferId);
}

/**
 * Decode and strictly verify an HDK v1 frame of the expected kind against a pinned Offer ID.
 * Only `"offer"` may omit `expectedOfferId`; all other kinds require a locally approved ID.
 */
export function decodeFrame(
  kind: "offer",
  frame: Uint8Array,
  expectedOfferId?: DigestInput,
): Promise<Offer>;
export function decodeFrame<K extends Exclude<WireKind, "offer">>(
  kind: K,
  frame: Uint8Array,
  expectedOfferId: DigestInput,
): Promise<WireMessageMap[K]>;
export function decodeFrame<K extends WireKind>(
  kind: K,
  frame: Uint8Array,
  expectedOfferId?: DigestInput,
): Promise<WireMessageMap[K]>;
export async function decodeFrame<K extends WireKind>(
  kind: K,
  frame: Uint8Array,
  expectedOfferId?: DigestInput,
): Promise<WireMessageMap[K]> {
  return decodeFrameInternal(kind, frame, expectedOfferId);
}

export async function decodeAccept(
  frame: Uint8Array,
  expectedOfferId: DigestInput,
): Promise<Accept> {
  return decodeFrameInternal("accept", frame, expectedOfferId);
}

export async function decodeSign(
  frame: Uint8Array,
  expectedOfferId: DigestInput,
): Promise<Sign> {
  return decodeFrameInternal("sign", frame, expectedOfferId);
}

export async function decodeArchive(
  frame: Uint8Array,
  expectedOfferId: DigestInput,
): Promise<Archive> {
  return decodeFrameInternal("archive", frame, expectedOfferId);
}

export async function decodeBackupAck(
  frame: Uint8Array,
  expectedOfferId: DigestInput,
): Promise<BackupAck> {
  return decodeFrameInternal("ack", frame, expectedOfferId);
}
