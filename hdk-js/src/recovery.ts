import {
  bytesToHex,
  concatBytes,
  equalBytes,
  hexToBytes,
  sha256,
} from "./bytes.js";
import { HdkRecoveryError } from "./errors.js";
import { DIGEST_BYTE_LENGTH, normalizeDigestInput } from "./schema.js";
import type {
  DecodeRecoveryBundleOptions,
  Digest,
  Output,
  RecoveryBundle,
  RecoveryBundleHeader,
  RecoveryBundleInput,
  RecoveryFragment,
  RecoveryFragmentHeader,
  RecoveryFragmentInput,
  RecoveryFragmentProgress,
  RecoveryFundingTx,
  RecoveryFundingTxIn,
  RecoveryNetwork,
  RecoveryNetworkCode,
  RecoveryReassemblerOptions,
  VerificationBoundary,
} from "./types.js";
import {
  decodeArchive,
  encodeFrame,
  HEADER_SIZE,
  MAX_FRAME_SIZE,
  parseFrameHeader,
} from "./wire.js";

/** ASCII `"HDKR"` (`48 44 4b 52`) magic for v1 recovery bundles. */
export const RECOVERY_BUNDLE_MAGIC = new Uint8Array([0x48, 0x44, 0x4b, 0x52]);

/** ASCII `"HDKF"` (`48 44 4b 46`) magic for v1 recovery fragments. */
export const RECOVERY_FRAGMENT_MAGIC = new Uint8Array([0x48, 0x44, 0x4b, 0x46]);

/** Binary format version for v1 recovery bundles. */
export const RECOVERY_BUNDLE_VERSION = 1 as const;

/** Binary format version for v1 recovery fragments. */
export const RECOVERY_FRAGMENT_VERSION = 1 as const;

/** Single-byte wire marker for experimental SHRINCSnet regtest (`0x01`). */
export const RECOVERY_NETWORK_CODE: RecoveryNetworkCode = 1;

/** Canonical network identifier for experimental SHRINCSnet regtest. */
export const RECOVERY_NETWORK: RecoveryNetwork = "experimental-regtest";

/** Fixed byte length of a v1 `HDKR` recovery bundle header. */
export const RECOVERY_BUNDLE_HEADER_SIZE = 46;

/** Byte length of the trailing SHA-256 integrity checksum on a v1 bundle. */
export const RECOVERY_BUNDLE_TRAILER_SIZE = 32;

/** Minimum consensus-encoded funding transaction byte length. */
export const MIN_FUNDING_TX_SIZE = 10;

/** Maximum consensus-encoded funding transaction size accepted in a v1 bundle (1 MiB). */
export const MAX_FUNDING_TX_SIZE = 1024 * 1024;

/** Minimum structurally valid byte length of an encoded v1 recovery bundle (`130`). */
export const MIN_RECOVERY_BUNDLE_SIZE =
  RECOVERY_BUNDLE_HEADER_SIZE +
  HEADER_SIZE +
  MIN_FUNDING_TX_SIZE +
  RECOVERY_BUNDLE_TRAILER_SIZE;

/** Maximum byte length of an encoded v1 recovery bundle (`5,242,958`). */
export const MAX_RECOVERY_BUNDLE_SIZE =
  RECOVERY_BUNDLE_HEADER_SIZE +
  MAX_FRAME_SIZE +
  MAX_FUNDING_TX_SIZE +
  RECOVERY_BUNDLE_TRAILER_SIZE;

/** Fixed byte length of a v1 `HDKF` recovery fragment header. */
export const RECOVERY_FRAGMENT_HEADER_SIZE = 82;

/** Byte length of the trailing SHA-256 integrity checksum on a v1 fragment. */
export const RECOVERY_FRAGMENT_TRAILER_SIZE = 32;

/** Minimum nominal payload chunk size allowed when fragmenting a bundle (`64`). */
export const MIN_RECOVERY_FRAGMENT_PAYLOAD = 64;

/** Maximum payload chunk size allowed in a single v1 fragment (`65,535`). */
export const MAX_RECOVERY_FRAGMENT_PAYLOAD = 0xffff;

/** Maximum number of fragments allowed for one v1 recovery bundle (`4,096`). */
export const MAX_RECOVERY_FRAGMENT_COUNT = 4_096;

/** Maximum encoded byte length of one v1 fragment frame (`65,649`). */
export const MAX_RECOVERY_FRAGMENT_FRAME_SIZE =
  RECOVERY_FRAGMENT_HEADER_SIZE +
  MAX_RECOVERY_FRAGMENT_PAYLOAD +
  RECOVERY_FRAGMENT_TRAILER_SIZE;

const BUNDLE_MAGIC_BYTES = [0x48, 0x44, 0x4b, 0x52] as const;
const FRAGMENT_MAGIC_BYTES = [0x48, 0x44, 0x4b, 0x46] as const;

function makeRecoveryVerificationBoundary(verified: readonly string[]): VerificationBoundary {
  return {
    verified,
    notVerified: {
      shrincsSignatures: false,
      bitcoinChainState: false,
      keyAuthentication: false,
      notes: [
        "Embedded SHA-256 trailers and external expectedBundleSha256 pins check transport integrity and byte identity only; they do NOT prove who created the bundle, whether the contract terms were approved, or on-chain UTXO status.",
        "SHRINCS cryptographic signatures (oracle announcements, lender/borrower exit batches) and P2MR funding script/txid derivation are NOT verified by hdk-js. Verify archiveFrame against an independently approved Offer ID and an independently obtained chain coin in hdk-wasm (restoreContract / settleContract) or Rust hdk::recovery::RecoveryBundle::open before relying on terms or settling.",
        "Bitcoin chain inclusion, confirmation depth, UTXO unspent status, funding transaction input witness signatures, and timelock block-height maturity are NOT verified.",
      ],
    },
  };
}

function decodeNetworkByte(byte: number): RecoveryNetwork {
  if (byte === RECOVERY_NETWORK_CODE) {
    return RECOVERY_NETWORK;
  }
  throw new HdkRecoveryError(
    "UNSUPPORTED_RECOVERY_NETWORK",
    `Unsupported recovery network marker 0x${byte.toString(16).padStart(2, "0")}`,
  );
}

function validateNetworkName(network: unknown, path = "network"): RecoveryNetwork {
  if (network === RECOVERY_NETWORK) {
    return RECOVERY_NETWORK;
  }
  throw new HdkRecoveryError(
    "UNSUPPORTED_RECOVERY_NETWORK",
    `Unsupported recovery network ${JSON.stringify(network)}; only ${JSON.stringify(RECOVERY_NETWORK)} is supported`,
    path,
  );
}

function assertUint8Array(value: unknown, label: string): asserts value is Uint8Array {
  if (!(value instanceof Uint8Array)) {
    throw new HdkRecoveryError("INVALID_TYPE", `Expected Uint8Array ${label}`);
  }
}

function matchesMagic(bytes: Uint8Array, expected: readonly [number, number, number, number]): boolean {
  return (
    bytes[0] === expected[0] &&
    bytes[1] === expected[1] &&
    bytes[2] === expected[2] &&
    bytes[3] === expected[3]
  );
}

function reverseBytesToHex(bytes: Uint8Array): string {
  const reversed = new Uint8Array(bytes.byteLength);
  for (let i = 0; i < bytes.byteLength; i++) {
    reversed[i] = bytes[bytes.byteLength - 1 - i]!;
  }
  return bytesToHex(reversed);
}

async function doubleSha256DisplayHex(bytes: Uint8Array): Promise<string> {
  const first = await sha256(bytes);
  const second = await sha256(first);
  return reverseBytesToHex(second);
}

function divCeil(numerator: number, denominator: number): number {
  return Math.floor((numerator + denominator - 1) / denominator);
}

function validateFragmentGeometry(
  totalBytes: number,
  index: number,
  count: number,
  chunkSize: number,
  payloadLength: number,
): void {
  if (!Number.isInteger(totalBytes) || totalBytes < 0 || totalBytes > 0xffff_ffff) {
    throw new HdkRecoveryError(
      "INVALID_FRAGMENT_HEADER",
      `Fragment totalBytes must be a u32 integer, got ${String(totalBytes)}`,
    );
  }
  if (totalBytes > MAX_RECOVERY_BUNDLE_SIZE) {
    throw new HdkRecoveryError(
      "RECOVERY_LIMIT_EXCEEDED",
      `Fragment totalBytes ${totalBytes} exceeds maximum ${MAX_RECOVERY_BUNDLE_SIZE}`,
    );
  }
  if (totalBytes < MIN_RECOVERY_BUNDLE_SIZE) {
    throw new HdkRecoveryError(
      "INVALID_FRAGMENT_HEADER",
      `Fragment totalBytes ${totalBytes} is below minimum bundle size ${MIN_RECOVERY_BUNDLE_SIZE}`,
    );
  }
  if (!Number.isInteger(count) || count <= 0 || count > 0xffff) {
    throw new HdkRecoveryError(
      "INVALID_FRAGMENT_HEADER",
      `Fragment count must be in 1..=${MAX_RECOVERY_FRAGMENT_COUNT}, got ${String(count)}`,
    );
  }
  if (count > MAX_RECOVERY_FRAGMENT_COUNT) {
    throw new HdkRecoveryError(
      "RECOVERY_LIMIT_EXCEEDED",
      `Fragment count ${count} exceeds maximum ${MAX_RECOVERY_FRAGMENT_COUNT}`,
    );
  }
  if (!Number.isInteger(index) || index < 0 || index >= count) {
    throw new HdkRecoveryError(
      "INVALID_FRAGMENT_HEADER",
      `Fragment index ${String(index)} out of bounds for count ${count}`,
    );
  }
  if (
    !Number.isInteger(chunkSize) ||
    chunkSize < MIN_RECOVERY_FRAGMENT_PAYLOAD ||
    chunkSize > MAX_RECOVERY_FRAGMENT_PAYLOAD
  ) {
    throw new HdkRecoveryError(
      "INVALID_FRAGMENT_HEADER",
      `Fragment chunkSize must be in ${MIN_RECOVERY_FRAGMENT_PAYLOAD}..=${MAX_RECOVERY_FRAGMENT_PAYLOAD}, got ${String(chunkSize)}`,
    );
  }
  const expectedCount = divCeil(totalBytes, chunkSize);
  if (expectedCount !== count) {
    throw new HdkRecoveryError(
      "INVALID_FRAGMENT_HEADER",
      `Fragment count ${count} does not match ceil(${totalBytes} / ${chunkSize}) = ${expectedCount}`,
    );
  }
  const offset = index * chunkSize;
  if (offset >= totalBytes) {
    throw new HdkRecoveryError(
      "INVALID_FRAGMENT_HEADER",
      `Fragment offset ${offset} exceeds totalBytes ${totalBytes}`,
    );
  }
  const remaining = totalBytes - offset;
  const expectedPayloadLength = index + 1 < count ? chunkSize : remaining;
  if (
    !Number.isInteger(payloadLength) ||
    payloadLength <= 0 ||
    payloadLength !== expectedPayloadLength
  ) {
    throw new HdkRecoveryError(
      "INVALID_FRAGMENT_HEADER",
      `Fragment payloadLength ${String(payloadLength)} does not match expected ${expectedPayloadLength} for fragment ${index}/${count}`,
    );
  }
}

/**
 * Strictly parse and validate a canonical Bitcoin consensus-encoded funding
 * transaction (legacy or BIP-144 SegWit) and compute its `txid` and `wtxid`.
 *
 * Enforces the same canonical rules as Rust `hdk::recovery`:
 * - byte length in `10..=1_048_576` (`MIN_FUNDING_TX_SIZE..=MAX_FUNDING_TX_SIZE`),
 * - minimal CompactSize varints throughout,
 * - at least one input and at least one output,
 * - SegWit marker `0x00` / flag `0x01` permitted only when at least one input
 *   carries a non-empty witness stack,
 * - exact consumption with no trailing bytes.
 *
 * Does **not** verify funding input witness signatures, script standardness, or
 * on-chain UTXO confirmation/unspent status.
 */
export async function parseCanonicalFundingTx(bytes: Uint8Array): Promise<RecoveryFundingTx> {
  assertUint8Array(bytes, "funding transaction bytes");
  if (bytes.byteLength < MIN_FUNDING_TX_SIZE) {
    throw new HdkRecoveryError(
      "INVALID_FUNDING_TX",
      `Funding transaction too short (${bytes.byteLength} bytes; minimum ${MIN_FUNDING_TX_SIZE})`,
    );
  }
  if (bytes.byteLength > MAX_FUNDING_TX_SIZE) {
    throw new HdkRecoveryError(
      "RECOVERY_LIMIT_EXCEEDED",
      `Funding transaction size ${bytes.byteLength} exceeds maximum ${MAX_FUNDING_TX_SIZE}`,
    );
  }

  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  let offset = 0;

  const ensureAvailable = (count: number): void => {
    if (count < 0 || offset + count > bytes.byteLength) {
      throw new HdkRecoveryError(
        "INVALID_FUNDING_TX",
        "Truncated Bitcoin consensus funding transaction",
      );
    }
  };

  const readCompactSize = (): number => {
    ensureAvailable(1);
    const prefix = bytes[offset++]!;
    if (prefix < 0xfd) {
      return prefix;
    }
    if (prefix === 0xfd) {
      ensureAvailable(2);
      const val = view.getUint16(offset, true);
      offset += 2;
      if (val < 0xfd) {
        throw new HdkRecoveryError(
          "INVALID_FUNDING_TX",
          "Non-minimal CompactSize varint in funding transaction",
        );
      }
      return val;
    }
    if (prefix === 0xfe) {
      ensureAvailable(4);
      const val = view.getUint32(offset, true);
      offset += 4;
      if (val < 0x10000) {
        throw new HdkRecoveryError(
          "INVALID_FUNDING_TX",
          "Non-minimal CompactSize varint in funding transaction",
        );
      }
      return val;
    }
    ensureAvailable(8);
    const val = view.getBigUint64(offset, true);
    offset += 8;
    if (val < 0x1_0000_0000n) {
      throw new HdkRecoveryError(
        "INVALID_FUNDING_TX",
        "Non-minimal CompactSize varint in funding transaction",
      );
    }
    throw new HdkRecoveryError(
      "INVALID_FUNDING_TX",
      "CompactSize integer exceeds maximum funding transaction size",
    );
  };

  ensureAvailable(4);
  const version = view.getInt32(offset, true);
  offset += 4;

  let hasWitness = false;
  let inputCount = readCompactSize();
  if (inputCount === 0) {
    ensureAvailable(1);
    const flag = bytes[offset++]!;
    if (flag !== 0x01) {
      throw new HdkRecoveryError(
        "INVALID_FUNDING_TX",
        "Funding transaction has zero inputs or unsupported SegWit flag",
      );
    }
    hasWitness = true;
    inputCount = readCompactSize();
    if (inputCount === 0) {
      throw new HdkRecoveryError(
        "INVALID_FUNDING_TX",
        "Funding transaction must have at least one input",
      );
    }
  }

  // Every TxIn requires at least 32 (txid) + 4 (vout) + 1 (script len) + 4 (sequence) = 41 bytes.
  if (inputCount * 41 > bytes.byteLength - offset) {
    throw new HdkRecoveryError(
      "INVALID_FUNDING_TX",
      "Funding transaction input count exceeds available bytes",
    );
  }

  const rawInputs: {
    prevTxid: string;
    prevVout: number;
    outpoint: string;
    scriptSig: Uint8Array;
    scriptSigHex: string;
    sequence: number;
    witness: Uint8Array[];
  }[] = [];

  for (let i = 0; i < inputCount; i++) {
    ensureAvailable(36);
    const prevTxid = reverseBytesToHex(bytes.subarray(offset, offset + 32));
    offset += 32;
    const prevVout = view.getUint32(offset, true);
    offset += 4;
    const scriptSigLen = readCompactSize();
    ensureAvailable(scriptSigLen);
    const scriptSig = new Uint8Array(bytes.subarray(offset, offset + scriptSigLen));
    offset += scriptSigLen;
    ensureAvailable(4);
    const sequence = view.getUint32(offset, true);
    offset += 4;
    rawInputs.push({
      prevTxid,
      prevVout,
      outpoint: `${prevTxid}:${prevVout}`,
      scriptSig,
      scriptSigHex: bytesToHex(scriptSig),
      sequence,
      witness: [],
    });
  }

  const outputCount = readCompactSize();
  if (outputCount === 0) {
    throw new HdkRecoveryError(
      "INVALID_FUNDING_TX",
      "Funding transaction must have at least one output",
    );
  }
  // Every TxOut requires at least 8 (value) + 1 (script len) = 9 bytes.
  if (outputCount * 9 > bytes.byteLength - offset) {
    throw new HdkRecoveryError(
      "INVALID_FUNDING_TX",
      "Funding transaction output count exceeds available bytes",
    );
  }

  const outputs: Output[] = [];
  for (let i = 0; i < outputCount; i++) {
    ensureAvailable(8);
    const value = view.getBigUint64(offset, true);
    offset += 8;
    const scriptLen = readCompactSize();
    ensureAvailable(scriptLen);
    const scriptPubkeyHex = bytesToHex(bytes.subarray(offset, offset + scriptLen));
    offset += scriptLen;
    outputs.push({
      value,
      script_pubkey: scriptPubkeyHex,
    });
  }

  const outputsEnd = offset;

  if (hasWitness) {
    let anyWitnessNonEmpty = false;
    for (let i = 0; i < inputCount; i++) {
      const stackCount = readCompactSize();
      if (stackCount > bytes.byteLength - offset) {
        throw new HdkRecoveryError(
          "INVALID_FUNDING_TX",
          "Funding transaction witness stack count exceeds available bytes",
        );
      }
      if (stackCount > 0) {
        anyWitnessNonEmpty = true;
      }
      const stack: Uint8Array[] = [];
      for (let j = 0; j < stackCount; j++) {
        const itemLen = readCompactSize();
        ensureAvailable(itemLen);
        stack.push(new Uint8Array(bytes.subarray(offset, offset + itemLen)));
        offset += itemLen;
      }
      rawInputs[i]!.witness = stack;
    }
    if (!anyWitnessNonEmpty) {
      throw new HdkRecoveryError(
        "INVALID_FUNDING_TX",
        "Non-canonical SegWit funding transaction: witness marker/flag set with all empty witnesses",
      );
    }
  }

  const lockTimeStart = offset;
  ensureAvailable(4);
  const lockTime = view.getUint32(offset, true);
  offset += 4;

  if (offset !== bytes.byteLength) {
    throw new HdkRecoveryError(
      "INVALID_FUNDING_TX",
      `Trailing bytes after funding transaction (${bytes.byteLength - offset} extra)`,
    );
  }

  let txid: string;
  let wtxid: string;
  if (hasWitness) {
    const nonWitnessBytes = concatBytes(
      bytes.subarray(0, 4),
      bytes.subarray(6, outputsEnd),
      bytes.subarray(lockTimeStart, lockTimeStart + 4),
    );
    txid = await doubleSha256DisplayHex(nonWitnessBytes);
    wtxid = await doubleSha256DisplayHex(bytes);
  } else {
    txid = await doubleSha256DisplayHex(bytes);
    wtxid = txid;
  }

  const inputs: readonly RecoveryFundingTxIn[] = rawInputs;
  const collateral = outputs[0]!;

  return {
    version,
    lockTime,
    hasWitness,
    txid,
    wtxid,
    byteLength: bytes.byteLength,
    inputs,
    outputs,
    fundingOutpoint: `${txid}:0`,
    collateral,
  };
}

/**
 * Inspect and validate the 46-byte `HDKR` v1 recovery bundle header without
 * buffering or decoding the archive or funding transaction payloads.
 */
export function parseRecoveryBundleHeader(bytes: Uint8Array): RecoveryBundleHeader {
  assertUint8Array(bytes, "recovery bundle header bytes");
  if (bytes.byteLength < RECOVERY_BUNDLE_HEADER_SIZE) {
    throw new HdkRecoveryError(
      "TRUNCATED_RECOVERY_FRAME",
      `Recovery bundle header requires at least ${RECOVERY_BUNDLE_HEADER_SIZE} bytes, got ${bytes.byteLength}`,
    );
  }
  const version = bytes[4]!;
  if (!matchesMagic(bytes, BUNDLE_MAGIC_BYTES) || version !== RECOVERY_BUNDLE_VERSION) {
    throw new HdkRecoveryError(
      "UNSUPPORTED_RECOVERY_HEADER",
      "Unsupported recovery bundle magic or version",
    );
  }
  const networkCode = bytes[5]!;
  const network = decodeNetworkByte(networkCode);
  const pinnedId = new Uint8Array(bytes.subarray(6, 38));
  const view = new DataView(bytes.buffer, bytes.byteOffset, RECOVERY_BUNDLE_HEADER_SIZE);
  const archiveLength = view.getUint32(38, false);
  const fundingTxLength = view.getUint32(42, false);

  if (archiveLength > MAX_FRAME_SIZE) {
    throw new HdkRecoveryError(
      "RECOVERY_LIMIT_EXCEEDED",
      `Recovery bundle archive length ${archiveLength} exceeds maximum ${MAX_FRAME_SIZE}`,
    );
  }
  if (archiveLength < HEADER_SIZE) {
    throw new HdkRecoveryError(
      "TRUNCATED_RECOVERY_FRAME",
      `Recovery bundle archive length ${archiveLength} is below minimum ${HEADER_SIZE}`,
    );
  }
  if (fundingTxLength > MAX_FUNDING_TX_SIZE) {
    throw new HdkRecoveryError(
      "RECOVERY_LIMIT_EXCEEDED",
      `Recovery bundle funding transaction length ${fundingTxLength} exceeds maximum ${MAX_FUNDING_TX_SIZE}`,
    );
  }
  if (fundingTxLength < MIN_FUNDING_TX_SIZE) {
    throw new HdkRecoveryError(
      "INVALID_FUNDING_TX",
      `Recovery bundle funding transaction length ${fundingTxLength} is below minimum ${MIN_FUNDING_TX_SIZE}`,
    );
  }

  return {
    version: RECOVERY_BUNDLE_VERSION,
    network,
    networkCode: RECOVERY_NETWORK_CODE,
    pinnedId,
    pinnedIdHex: bytesToHex(pinnedId),
    archiveLength,
    fundingTxLength,
    totalBundleLength:
      RECOVERY_BUNDLE_HEADER_SIZE +
      archiveLength +
      fundingTxLength +
      RECOVERY_BUNDLE_TRAILER_SIZE,
  };
}

/**
 * Encode a v1 `HDKR` recovery bundle into its deterministic, bounded binary
 * transport format, including its 32-byte SHA-256 integrity trailer.
 *
 * Strictly validates both the canonical HDK v1 kind-4 Archive frame (and its
 * derived Offer ID) and the canonical Bitcoin consensus-encoded funding
 * transaction before serializing.
 */
export async function encodeRecoveryBundle(input: RecoveryBundleInput): Promise<Uint8Array> {
  if (typeof input !== "object" || input === null) {
    throw new HdkRecoveryError("INVALID_TYPE", "Expected RecoveryBundleInput object");
  }
  const network =
    input.network === undefined ? RECOVERY_NETWORK : validateNetworkName(input.network, "network");
  void network;

  const hasArchiveFrame = input.archiveFrame !== undefined;
  const hasArchive = input.archive !== undefined;
  if (hasArchiveFrame === hasArchive) {
    throw new HdkRecoveryError(
      "INVALID_TYPE",
      "Provide exactly one of archiveFrame or archive when encoding a recovery bundle",
    );
  }

  let archiveFrame: Uint8Array;
  let derivedOfferId: Digest;
  if (hasArchiveFrame) {
    assertUint8Array(input.archiveFrame, "archiveFrame");
    const header = parseFrameHeader(input.archiveFrame);
    const expectedId =
      input.pinnedId !== undefined
        ? normalizeDigestInput(input.pinnedId, "pinnedId")
        : header.offerId;
    await decodeArchive(input.archiveFrame, expectedId);
    archiveFrame = input.archiveFrame;
    derivedOfferId = expectedId;
  } else {
    archiveFrame = await encodeFrame("archive", input.archive!);
    const header = parseFrameHeader(archiveFrame);
    derivedOfferId = header.offerId;
    if (input.pinnedId !== undefined) {
      const pinned = normalizeDigestInput(input.pinnedId, "pinnedId");
      if (!equalBytes(pinned, derivedOfferId)) {
        throw new HdkRecoveryError(
          "OFFER_ID_MISMATCH",
          `Pinned offer ID ${bytesToHex(pinned)} does not match archive offer ID ${header.offerIdHex}`,
          "pinnedId",
        );
      }
    }
  }

  if (archiveFrame.byteLength < HEADER_SIZE || archiveFrame.byteLength > MAX_FRAME_SIZE) {
    throw new HdkRecoveryError(
      "RECOVERY_LIMIT_EXCEEDED",
      `Archive frame length ${archiveFrame.byteLength} exceeds maximum ${MAX_FRAME_SIZE}`,
    );
  }

  const fundingBytes =
    typeof input.fundingTx === "string"
      ? hexToBytes(input.fundingTx, undefined, "fundingTx")
      : input.fundingTx;
  assertUint8Array(fundingBytes, "fundingTx");
  await parseCanonicalFundingTx(fundingBytes);

  const bodyLen =
    RECOVERY_BUNDLE_HEADER_SIZE + archiveFrame.byteLength + fundingBytes.byteLength;
  const totalLen = bodyLen + RECOVERY_BUNDLE_TRAILER_SIZE;
  if (totalLen > MAX_RECOVERY_BUNDLE_SIZE) {
    throw new HdkRecoveryError(
      "RECOVERY_LIMIT_EXCEEDED",
      `Encoded recovery bundle size ${totalLen} exceeds maximum ${MAX_RECOVERY_BUNDLE_SIZE}`,
    );
  }

  const out = new Uint8Array(totalLen);
  out.set(BUNDLE_MAGIC_BYTES, 0);
  out[4] = RECOVERY_BUNDLE_VERSION;
  out[5] = RECOVERY_NETWORK_CODE;
  out.set(derivedOfferId, 6);
  const view = new DataView(out.buffer, out.byteOffset, RECOVERY_BUNDLE_HEADER_SIZE);
  view.setUint32(38, archiveFrame.byteLength, false);
  view.setUint32(42, fundingBytes.byteLength, false);
  out.set(archiveFrame, RECOVERY_BUNDLE_HEADER_SIZE);
  out.set(fundingBytes, RECOVERY_BUNDLE_HEADER_SIZE + archiveFrame.byteLength);
  const trailer = await sha256(out.subarray(0, bodyLen));
  out.set(trailer, bodyLen);
  return out;
}

/**
 * Decode and strictly validate a v1 `HDKR` recovery bundle from `bytes`.
 *
 * Verifies framing, size bounds, trailing bytes, the embedded 32-byte SHA-256
 * integrity trailer, optional caller-supplied `expectedBundleSha256` and
 * `expectedOfferId` pins, canonical HDK v1 kind-4 archive framing against the
 * header's pinned ID, and canonical Bitcoin consensus funding transaction
 * encoding.
 *
 * **Security boundary**: Decoding checks structural integrity and digests only.
 * It does **not** verify oracle or SHRINCS exit signatures, P2MR script
 * derivation, funding input signatures, or on-chain coin status. Pass
 * `bundle.archiveFrame` with an independently approved Offer ID and
 * independently obtained chain coin to `hdk-wasm` (`restoreContract` /
 * `settleContract`) or Rust `hdk::recovery::RecoveryBundle::open` before
 * relying on terms or settling.
 */
export async function decodeRecoveryBundle(
  bytes: Uint8Array,
  options: DecodeRecoveryBundleOptions = {},
): Promise<RecoveryBundle> {
  assertUint8Array(bytes, "recovery bundle bytes");

  const expectedNetwork =
    options.expectedNetwork === undefined
      ? undefined
      : validateNetworkName(options.expectedNetwork, "expectedNetwork");
  const expectedOfferId =
    options.expectedOfferId === undefined
      ? undefined
      : normalizeDigestInput(options.expectedOfferId, "expectedOfferId");
  const expectedBundleSha256 =
    options.expectedBundleSha256 === undefined
      ? undefined
      : normalizeDigestInput(options.expectedBundleSha256, "expectedBundleSha256");

  if (bytes.byteLength > MAX_RECOVERY_BUNDLE_SIZE) {
    throw new HdkRecoveryError(
      "RECOVERY_LIMIT_EXCEEDED",
      `Recovery bundle size ${bytes.byteLength} exceeds maximum ${MAX_RECOVERY_BUNDLE_SIZE}`,
    );
  }

  let bundleSha256: Digest | undefined;
  if (expectedBundleSha256 !== undefined) {
    bundleSha256 = await sha256(bytes);
    if (!equalBytes(bundleSha256, expectedBundleSha256)) {
      throw new HdkRecoveryError(
        "RECOVERY_CHECKSUM_MISMATCH",
        `Recovery bundle SHA-256 ${bytesToHex(bundleSha256)} does not match expected pin ${bytesToHex(expectedBundleSha256)}`,
      );
    }
  }

  const header = parseRecoveryBundleHeader(bytes);
  const restLen = bytes.byteLength - RECOVERY_BUNDLE_HEADER_SIZE;
  const expectedRest =
    header.archiveLength + header.fundingTxLength + RECOVERY_BUNDLE_TRAILER_SIZE;
  if (restLen < expectedRest) {
    throw new HdkRecoveryError(
      "TRUNCATED_RECOVERY_FRAME",
      `Truncated recovery bundle: expected ${header.totalBundleLength} bytes, got ${bytes.byteLength}`,
    );
  }
  if (restLen > expectedRest) {
    throw new HdkRecoveryError(
      "TRAILING_DATA",
      `Trailing bytes after recovery bundle (${restLen - expectedRest} extra)`,
    );
  }

  const bodyEnd =
    RECOVERY_BUNDLE_HEADER_SIZE + header.archiveLength + header.fundingTxLength;
  const expectedTrailer = bytes.subarray(bodyEnd);
  const foundTrailer = await sha256(bytes.subarray(0, bodyEnd));
  if (!equalBytes(foundTrailer, expectedTrailer)) {
    throw new HdkRecoveryError(
      "RECOVERY_CHECKSUM_MISMATCH",
      "Recovery bundle embedded SHA-256 integrity trailer mismatch",
    );
  }

  const archiveSlice = bytes.subarray(
    RECOVERY_BUNDLE_HEADER_SIZE,
    RECOVERY_BUNDLE_HEADER_SIZE + header.archiveLength,
  );
  const fundingSlice = bytes.subarray(
    RECOVERY_BUNDLE_HEADER_SIZE + header.archiveLength,
    bodyEnd,
  );

  const fundingTx = await parseCanonicalFundingTx(fundingSlice);
  const archive = await decodeArchive(archiveSlice, header.pinnedId);

  if (expectedNetwork !== undefined && header.network !== expectedNetwork) {
    throw new HdkRecoveryError(
      "RECOVERY_NETWORK_MISMATCH",
      `Recovery network mismatch: expected ${expectedNetwork}, found ${header.network}`,
    );
  }
  if (expectedOfferId !== undefined && !equalBytes(header.pinnedId, expectedOfferId)) {
    throw new HdkRecoveryError(
      "OFFER_ID_MISMATCH",
      `Recovery bundle offer ID ${header.pinnedIdHex} does not match expected offer ID ${bytesToHex(expectedOfferId)}`,
    );
  }

  const archiveFrame = new Uint8Array(archiveSlice);
  const fundingTxBytes = new Uint8Array(fundingSlice);
  const archiveSha256 = await sha256(archiveFrame);
  const finalBundleSha256 = bundleSha256 ?? (await sha256(bytes));

  const verifiedChecks = [
    "HDKR v1 recovery bundle header (magic, version 1, network 0x01, explicit archive/funding bounds, no trailing bytes)",
    "Embedded 32-byte SHA-256 integrity trailer over bundle header, archive frame, and funding transaction bytes",
    "Canonical HDK v1 kind-4 Archive frame framing, canonical UTF-8 JSON, and derived Offer ID agreement with bundle pinned_id",
    "Canonical Bitcoin consensus funding transaction serialization (minimal CompactSize varints, non-empty inputs/outputs, canonical SegWit witness flag, exact txid/wtxid derivation)",
  ];
  if (expectedOfferId !== undefined) {
    verifiedChecks.push("Caller-supplied expectedOfferId matched bundle pinned_id");
  }
  if (expectedBundleSha256 !== undefined) {
    verifiedChecks.push("Caller-supplied expectedBundleSha256 matched complete encoded bundle SHA-256");
  }

  return {
    version: RECOVERY_BUNDLE_VERSION,
    network: header.network,
    networkCode: header.networkCode,
    pinnedId: header.pinnedId,
    pinnedIdHex: header.pinnedIdHex,
    archiveFrame,
    archive,
    archiveSha256,
    archiveSha256Hex: bytesToHex(archiveSha256),
    fundingTxBytes,
    fundingTx,
    bundleSha256: finalBundleSha256,
    bundleSha256Hex: bytesToHex(finalBundleSha256),
    verificationBoundary: makeRecoveryVerificationBoundary(verifiedChecks),
  };
}

/**
 * Inspect and validate the 82-byte `HDKF` v1 recovery fragment header and chunk
 * geometry without buffering or hashing the fragment payload.
 */
export function parseRecoveryFragmentHeader(bytes: Uint8Array): RecoveryFragmentHeader {
  assertUint8Array(bytes, "recovery fragment header bytes");
  if (bytes.byteLength < RECOVERY_FRAGMENT_HEADER_SIZE) {
    throw new HdkRecoveryError(
      "TRUNCATED_RECOVERY_FRAME",
      `Recovery fragment header requires at least ${RECOVERY_FRAGMENT_HEADER_SIZE} bytes, got ${bytes.byteLength}`,
    );
  }
  const version = bytes[4]!;
  if (!matchesMagic(bytes, FRAGMENT_MAGIC_BYTES) || version !== RECOVERY_FRAGMENT_VERSION) {
    throw new HdkRecoveryError(
      "UNSUPPORTED_RECOVERY_HEADER",
      "Unsupported recovery fragment magic or version",
    );
  }
  const networkCode = bytes[5]!;
  const network = decodeNetworkByte(networkCode);
  const pinnedId = new Uint8Array(bytes.subarray(6, 38));
  const bundleSha256 = new Uint8Array(bytes.subarray(38, 70));
  const view = new DataView(bytes.buffer, bytes.byteOffset, RECOVERY_FRAGMENT_HEADER_SIZE);
  const totalBytes = view.getUint32(70, false);
  const index = view.getUint16(74, false);
  const count = view.getUint16(76, false);
  const chunkSize = view.getUint16(78, false);
  const payloadLength = view.getUint16(80, false);

  validateFragmentGeometry(totalBytes, index, count, chunkSize, payloadLength);

  return {
    version: RECOVERY_FRAGMENT_VERSION,
    network,
    networkCode: RECOVERY_NETWORK_CODE,
    pinnedId,
    pinnedIdHex: bytesToHex(pinnedId),
    bundleSha256,
    bundleSha256Hex: bytesToHex(bundleSha256),
    totalBytes,
    index,
    count,
    chunkSize,
    payloadLength,
    totalFrameLength:
      RECOVERY_FRAGMENT_HEADER_SIZE + payloadLength + RECOVERY_FRAGMENT_TRAILER_SIZE,
  };
}

/**
 * Encode one v1 `HDKF` recovery fragment into its deterministic binary frame,
 * including its 32-byte SHA-256 integrity trailer.
 */
export async function encodeRecoveryFragment(fragment: RecoveryFragmentInput): Promise<Uint8Array> {
  if (typeof fragment !== "object" || fragment === null) {
    throw new HdkRecoveryError("INVALID_TYPE", "Expected RecoveryFragmentInput object");
  }
  if (fragment.network !== undefined) {
    validateNetworkName(fragment.network, "network");
  }
  const pinnedId = normalizeDigestInput(fragment.pinnedId, "pinnedId");
  const bundleSha256 = normalizeDigestInput(fragment.bundleSha256, "bundleSha256");
  assertUint8Array(fragment.payload, "fragment payload");
  if (fragment.payload.byteLength > MAX_RECOVERY_FRAGMENT_PAYLOAD) {
    throw new HdkRecoveryError(
      "RECOVERY_LIMIT_EXCEEDED",
      `Fragment payload length ${fragment.payload.byteLength} exceeds maximum ${MAX_RECOVERY_FRAGMENT_PAYLOAD}`,
    );
  }

  validateFragmentGeometry(
    fragment.totalBytes,
    fragment.index,
    fragment.count,
    fragment.chunkSize,
    fragment.payload.byteLength,
  );

  const bodyLen = RECOVERY_FRAGMENT_HEADER_SIZE + fragment.payload.byteLength;
  const out = new Uint8Array(bodyLen + RECOVERY_FRAGMENT_TRAILER_SIZE);
  out.set(FRAGMENT_MAGIC_BYTES, 0);
  out[4] = RECOVERY_FRAGMENT_VERSION;
  out[5] = RECOVERY_NETWORK_CODE;
  out.set(pinnedId, 6);
  out.set(bundleSha256, 38);
  const view = new DataView(out.buffer, out.byteOffset, RECOVERY_FRAGMENT_HEADER_SIZE);
  view.setUint32(70, fragment.totalBytes, false);
  view.setUint16(74, fragment.index, false);
  view.setUint16(76, fragment.count, false);
  view.setUint16(78, fragment.chunkSize, false);
  view.setUint16(80, fragment.payload.byteLength, false);
  out.set(fragment.payload, RECOVERY_FRAGMENT_HEADER_SIZE);
  const trailer = await sha256(out.subarray(0, bodyLen));
  out.set(trailer, bodyLen);
  return out;
}

/**
 * Decode and strictly validate a single v1 `HDKF` recovery fragment frame,
 * rejecting truncation, trailing bytes, invalid chunk geometry, or a mismatched
 * SHA-256 integrity trailer.
 */
export async function decodeRecoveryFragment(frame: Uint8Array): Promise<RecoveryFragment> {
  assertUint8Array(frame, "recovery fragment frame bytes");
  if (frame.byteLength > MAX_RECOVERY_FRAGMENT_FRAME_SIZE) {
    throw new HdkRecoveryError(
      "RECOVERY_LIMIT_EXCEEDED",
      `Recovery fragment frame size ${frame.byteLength} exceeds maximum ${MAX_RECOVERY_FRAGMENT_FRAME_SIZE}`,
    );
  }
  const header = parseRecoveryFragmentHeader(frame);
  const restLen = frame.byteLength - RECOVERY_FRAGMENT_HEADER_SIZE;
  const expectedRest = header.payloadLength + RECOVERY_FRAGMENT_TRAILER_SIZE;
  if (restLen < expectedRest) {
    throw new HdkRecoveryError(
      "TRUNCATED_RECOVERY_FRAME",
      `Truncated recovery fragment: expected ${header.totalFrameLength} bytes, got ${frame.byteLength}`,
    );
  }
  if (restLen > expectedRest) {
    throw new HdkRecoveryError(
      "TRAILING_DATA",
      `Trailing bytes after recovery fragment (${restLen - expectedRest} extra)`,
    );
  }
  const bodyEnd = RECOVERY_FRAGMENT_HEADER_SIZE + header.payloadLength;
  const expectedTrailer = frame.subarray(bodyEnd);
  const foundTrailer = await sha256(frame.subarray(0, bodyEnd));
  if (!equalBytes(foundTrailer, expectedTrailer)) {
    throw new HdkRecoveryError(
      "RECOVERY_CHECKSUM_MISMATCH",
      "Recovery fragment embedded SHA-256 integrity trailer mismatch",
    );
  }
  return {
    ...header,
    payload: new Uint8Array(frame.subarray(RECOVERY_FRAGMENT_HEADER_SIZE, bodyEnd)),
  };
}

/**
 * Split a validated encoded v1 `HDKR` recovery bundle into bounded,
 * self-describing, reorderable v1 `HDKF` fragments, each carrying at most
 * `maxChunkBytes` (`64..=65,535`) of bundle payload.
 *
 * Validates `bundleBytes` via `decodeRecoveryBundle` before fragmenting.
 */
export async function fragmentRecoveryBundle(
  bundleBytes: Uint8Array,
  maxChunkBytes: number,
): Promise<readonly RecoveryFragment[]> {
  assertUint8Array(bundleBytes, "recovery bundle bytes");
  if (
    typeof maxChunkBytes !== "number" ||
    !Number.isInteger(maxChunkBytes) ||
    maxChunkBytes < MIN_RECOVERY_FRAGMENT_PAYLOAD
  ) {
    throw new HdkRecoveryError(
      "INVALID_FRAGMENT_HEADER",
      `maxChunkBytes must be an integer >= ${MIN_RECOVERY_FRAGMENT_PAYLOAD}, got ${String(maxChunkBytes)}`,
    );
  }
  if (maxChunkBytes > MAX_RECOVERY_FRAGMENT_PAYLOAD) {
    throw new HdkRecoveryError(
      "RECOVERY_LIMIT_EXCEEDED",
      `maxChunkBytes ${maxChunkBytes} exceeds maximum ${MAX_RECOVERY_FRAGMENT_PAYLOAD}`,
    );
  }

  const decoded = await decodeRecoveryBundle(bundleBytes);
  const totalBytes = bundleBytes.byteLength;
  const count = divCeil(totalBytes, maxChunkBytes);
  if (count <= 0 || count > MAX_RECOVERY_FRAGMENT_COUNT) {
    throw new HdkRecoveryError(
      "RECOVERY_LIMIT_EXCEEDED",
      `Fragment count ${count} exceeds maximum ${MAX_RECOVERY_FRAGMENT_COUNT}`,
    );
  }

  const fragments: RecoveryFragment[] = [];
  for (let index = 0; index < count; index++) {
    const start = index * maxChunkBytes;
    const end = Math.min(start + maxChunkBytes, totalBytes);
    const payload = new Uint8Array(bundleBytes.subarray(start, end));
    fragments.push({
      version: RECOVERY_FRAGMENT_VERSION,
      network: decoded.network,
      networkCode: decoded.networkCode,
      pinnedId: new Uint8Array(decoded.pinnedId),
      pinnedIdHex: decoded.pinnedIdHex,
      bundleSha256: new Uint8Array(decoded.bundleSha256),
      bundleSha256Hex: decoded.bundleSha256Hex,
      totalBytes,
      index,
      count,
      chunkSize: maxChunkBytes,
      payloadLength: payload.byteLength,
      totalFrameLength:
        RECOVERY_FRAGMENT_HEADER_SIZE + payload.byteLength + RECOVERY_FRAGMENT_TRAILER_SIZE,
      payload,
    });
  }
  return fragments;
}

interface ReassemblerSession {
  readonly network: RecoveryNetwork;
  readonly pinnedId: Digest;
  readonly pinnedIdHex: string;
  readonly bundleSha256: Digest;
  readonly bundleSha256Hex: string;
  readonly totalBytes: number;
  readonly count: number;
  readonly chunkSize: number;
}

interface ReassemblerPins {
  readonly network: RecoveryNetwork | undefined;
  readonly expectedOfferId: Digest | undefined;
  readonly expectedBundleSha256: Digest | undefined;
}

/**
 * Order-independent, bounded reassembler for piecemeal v1 `HDKF` recovery
 * bundle fragments.
 *
 * Accepts fragments in any order, handles identical duplicate deliveries
 * idempotently (`accepted: false`), rejects conflicting payloads for an already
 * received index (`CONFLICTING_RECOVERY_FRAGMENT`), rejects mixed fragments
 * from different backups or chunk geometries (`MIXED_RECOVERY_BACKUP`), and
 * enforces caller-configured count, byte, and optional Offer ID / SHA-256 pins
 * without mutating state on error.
 */
export class RecoveryReassembler {
  private readonly maxFragments: number;
  private readonly maxBundleBytes: number;
  private readonly pins: ReassemblerPins;
  private session: ReassemblerSession | null = null;
  private slots: (Uint8Array | undefined)[] = [];
  private receivedCount = 0;

  constructor(options: RecoveryReassemblerOptions = {}) {
    const maxFragments = options.maxFragments ?? MAX_RECOVERY_FRAGMENT_COUNT;
    const maxBundleBytes = options.maxBundleBytes ?? MAX_RECOVERY_BUNDLE_SIZE;

    if (typeof maxFragments !== "number" || !Number.isInteger(maxFragments) || maxFragments <= 0) {
      throw new HdkRecoveryError(
        "INVALID_FRAGMENT_HEADER",
        `maxFragments must be a positive integer, got ${String(maxFragments)}`,
      );
    }
    if (maxFragments > MAX_RECOVERY_FRAGMENT_COUNT) {
      throw new HdkRecoveryError(
        "RECOVERY_LIMIT_EXCEEDED",
        `maxFragments ${maxFragments} exceeds maximum ${MAX_RECOVERY_FRAGMENT_COUNT}`,
      );
    }
    if (
      typeof maxBundleBytes !== "number" ||
      !Number.isInteger(maxBundleBytes) ||
      maxBundleBytes < MIN_RECOVERY_BUNDLE_SIZE
    ) {
      throw new HdkRecoveryError(
        "INVALID_FRAGMENT_HEADER",
        `maxBundleBytes must be an integer >= ${MIN_RECOVERY_BUNDLE_SIZE}, got ${String(maxBundleBytes)}`,
      );
    }
    if (maxBundleBytes > MAX_RECOVERY_BUNDLE_SIZE) {
      throw new HdkRecoveryError(
        "RECOVERY_LIMIT_EXCEEDED",
        `maxBundleBytes ${maxBundleBytes} exceeds maximum ${MAX_RECOVERY_BUNDLE_SIZE}`,
      );
    }

    const network =
      options.expectedNetwork === undefined
        ? undefined
        : validateNetworkName(options.expectedNetwork, "expectedNetwork");
    const expectedOfferId =
      options.expectedOfferId === undefined
        ? undefined
        : normalizeDigestInput(options.expectedOfferId, "expectedOfferId");
    const expectedBundleSha256 =
      options.expectedBundleSha256 === undefined
        ? undefined
        : normalizeDigestInput(options.expectedBundleSha256, "expectedBundleSha256");

    this.maxFragments = maxFragments;
    this.maxBundleBytes = maxBundleBytes;
    this.pins = {
      network,
      expectedOfferId,
      expectedBundleSha256,
    };
  }

  /** Decode one raw v1 `HDKF` binary fragment frame and feed it into this reassembler. */
  async push(frame: Uint8Array): Promise<RecoveryFragmentProgress> {
    const fragment = await decodeRecoveryFragment(frame);
    return this.pushFragment(fragment);
  }

  /**
   * Feed a decoded `RecoveryFragment` into this reassembler.
   *
   * State is never mutated on error.
   */
  pushFragment(fragment: RecoveryFragment): RecoveryFragmentProgress {
    if (typeof fragment !== "object" || fragment === null) {
      throw new HdkRecoveryError("INVALID_TYPE", "Expected RecoveryFragment object");
    }
    const network = validateNetworkName(fragment.network, "network");
    assertUint8Array(fragment.pinnedId, "fragment pinnedId");
    assertUint8Array(fragment.bundleSha256, "fragment bundleSha256");
    assertUint8Array(fragment.payload, "fragment payload");
    if (
      fragment.pinnedId.byteLength !== DIGEST_BYTE_LENGTH ||
      fragment.bundleSha256.byteLength !== DIGEST_BYTE_LENGTH
    ) {
      throw new HdkRecoveryError(
        "INVALID_FRAGMENT_HEADER",
        "Fragment pinnedId and bundleSha256 must each be 32 bytes",
      );
    }

    validateFragmentGeometry(
      fragment.totalBytes,
      fragment.index,
      fragment.count,
      fragment.chunkSize,
      fragment.payload.byteLength,
    );

    if (fragment.count > this.maxFragments) {
      throw new HdkRecoveryError(
        "RECOVERY_LIMIT_EXCEEDED",
        `Fragment count ${fragment.count} exceeds reassembler limit ${this.maxFragments}`,
      );
    }
    if (fragment.totalBytes > this.maxBundleBytes) {
      throw new HdkRecoveryError(
        "RECOVERY_LIMIT_EXCEEDED",
        `Fragment totalBytes ${fragment.totalBytes} exceeds reassembler limit ${this.maxBundleBytes}`,
      );
    }

    if (this.pins.network !== undefined && network !== this.pins.network) {
      throw new HdkRecoveryError(
        "RECOVERY_NETWORK_MISMATCH",
        `Recovery network mismatch: expected ${this.pins.network}, found ${network}`,
      );
    }
    if (
      this.pins.expectedOfferId !== undefined &&
      !equalBytes(fragment.pinnedId, this.pins.expectedOfferId)
    ) {
      throw new HdkRecoveryError(
        "OFFER_ID_MISMATCH",
        `Fragment offer ID ${bytesToHex(fragment.pinnedId)} does not match expected offer ID ${bytesToHex(this.pins.expectedOfferId)}`,
      );
    }
    if (
      this.pins.expectedBundleSha256 !== undefined &&
      !equalBytes(fragment.bundleSha256, this.pins.expectedBundleSha256)
    ) {
      throw new HdkRecoveryError(
        "RECOVERY_CHECKSUM_MISMATCH",
        `Fragment bundle SHA-256 ${bytesToHex(fragment.bundleSha256)} does not match expected pin ${bytesToHex(this.pins.expectedBundleSha256)}`,
      );
    }

    if (this.session !== null) {
      if (
        this.session.network !== network ||
        !equalBytes(this.session.pinnedId, fragment.pinnedId) ||
        !equalBytes(this.session.bundleSha256, fragment.bundleSha256) ||
        this.session.totalBytes !== fragment.totalBytes ||
        this.session.count !== fragment.count ||
        this.session.chunkSize !== fragment.chunkSize
      ) {
        throw new HdkRecoveryError(
          "MIXED_RECOVERY_BACKUP",
          "Mixed fragments from different recovery backups or chunk geometries",
        );
      }
    } else {
      const pinnedCopy = new Uint8Array(fragment.pinnedId);
      const bundleShaCopy = new Uint8Array(fragment.bundleSha256);
      this.slots = new Array<Uint8Array | undefined>(fragment.count);
      this.session = {
        network,
        pinnedId: pinnedCopy,
        pinnedIdHex: bytesToHex(pinnedCopy),
        bundleSha256: bundleShaCopy,
        bundleSha256Hex: bytesToHex(bundleShaCopy),
        totalBytes: fragment.totalBytes,
        count: fragment.count,
        chunkSize: fragment.chunkSize,
      };
    }

    const existing = this.slots[fragment.index];
    if (existing !== undefined) {
      if (equalBytes(existing, fragment.payload)) {
        return {
          index: fragment.index,
          accepted: false,
          received: this.receivedCount,
          total: this.session.count,
          complete: this.receivedCount === this.session.count,
        };
      }
      throw new HdkRecoveryError(
        "CONFLICTING_RECOVERY_FRAGMENT",
        `Conflicting payload for recovery fragment ${fragment.index}`,
      );
    }

    this.slots[fragment.index] = new Uint8Array(fragment.payload);
    this.receivedCount += 1;
    return {
      index: fragment.index,
      accepted: true,
      received: this.receivedCount,
      total: this.session.count,
      complete: this.receivedCount === this.session.count,
    };
  }

  /** Number of distinct valid fragments collected so far. */
  get received(): number {
    return this.receivedCount;
  }

  /** Total fragments required once the first valid fragment has been accepted. */
  get total(): number | null {
    return this.session?.count ?? null;
  }

  /** `true` when every fragment for the locked backup has arrived. */
  get complete(): boolean {
    return this.session !== null && this.receivedCount === this.session.count;
  }

  /** Pinned Offer ID of the backup currently being reassembled (or pre-pinned), if known. */
  get pinnedId(): Digest | null {
    const id = this.session?.pinnedId ?? this.pins.expectedOfferId;
    return id === undefined ? null : new Uint8Array(id);
  }

  /** Lowercase hex pinned Offer ID of the backup currently being reassembled, if known. */
  get pinnedIdHex(): string | null {
    if (this.session !== null) {
      return this.session.pinnedIdHex;
    }
    return this.pins.expectedOfferId === undefined
      ? null
      : bytesToHex(this.pins.expectedOfferId);
  }

  /** Complete-bundle SHA-256 of the backup currently being reassembled (or pre-pinned), if known. */
  get bundleSha256(): Digest | null {
    const digest = this.session?.bundleSha256 ?? this.pins.expectedBundleSha256;
    return digest === undefined ? null : new Uint8Array(digest);
  }

  /** Lowercase hex complete-bundle SHA-256, if known. */
  get bundleSha256Hex(): string | null {
    if (this.session !== null) {
      return this.session.bundleSha256Hex;
    }
    return this.pins.expectedBundleSha256 === undefined
      ? null
      : bytesToHex(this.pins.expectedBundleSha256);
  }

  /**
   * Zero-based indices of fragments still missing, in ascending order.
   * Returns an empty array before the first fragment arrives or once complete.
   */
  missingIndices(): number[] {
    const missing: number[] = [];
    for (let i = 0; i < this.slots.length; i++) {
      if (this.slots[i] === undefined) {
        missing.push(i);
      }
    }
    return missing;
  }

  /**
   * Assemble the raw encoded `HDKR` bundle bytes after every fragment arrives
   * and verify that `SHA-256(assembled)` matches the fragments' `bundleSha256`.
   */
  async assembleBytes(): Promise<Uint8Array> {
    const meta = this.session;
    if (meta === null) {
      throw new HdkRecoveryError(
        "INCOMPLETE_RECOVERY_FRAGMENTS",
        "Incomplete recovery fragments: received 0 of 0",
      );
    }
    if (this.receivedCount !== meta.count) {
      throw new HdkRecoveryError(
        "INCOMPLETE_RECOVERY_FRAGMENTS",
        `Incomplete recovery fragments: received ${this.receivedCount} of ${meta.count}`,
      );
    }
    const assembled = new Uint8Array(meta.totalBytes);
    let offset = 0;
    for (let i = 0; i < meta.count; i++) {
      const chunk = this.slots[i];
      if (chunk === undefined) {
        throw new HdkRecoveryError(
          "INCOMPLETE_RECOVERY_FRAGMENTS",
          `Incomplete recovery fragments: received ${this.receivedCount} of ${meta.count}`,
        );
      }
      if (offset + chunk.byteLength > assembled.byteLength) {
        throw new HdkRecoveryError(
          "INVALID_FRAGMENT_HEADER",
          "Assembled fragment payloads exceed declared totalBytes",
        );
      }
      assembled.set(chunk, offset);
      offset += chunk.byteLength;
    }
    if (offset !== meta.totalBytes) {
      throw new HdkRecoveryError(
        "INVALID_FRAGMENT_HEADER",
        `Assembled byte length ${offset} does not match declared totalBytes ${meta.totalBytes}`,
      );
    }
    const found = await sha256(assembled);
    if (!equalBytes(found, meta.bundleSha256)) {
      throw new HdkRecoveryError(
        "RECOVERY_CHECKSUM_MISMATCH",
        `Assembled bundle SHA-256 ${bytesToHex(found)} does not match fragment header bundleSha256 ${meta.bundleSha256Hex}`,
      );
    }
    return assembled;
  }

  /**
   * Reassemble and strictly decode the complete v1 `HDKR` recovery bundle.
   *
   * Verifies fragment completeness, `bundleSha256`, canonical bundle/archive/tx
   * decoding, and agreement between the fragment headers and the decoded
   * bundle's network and pinned Offer ID.
   *
   * Like `decodeRecoveryBundle`, this is structurally verified only; verify
   * SHRINCS signatures and an independently obtained chain coin in `hdk-wasm`
   * (or Rust `hdk::recovery::RecoveryBundle::open`) before relying on terms or
   * settling.
   */
  async finish(options: DecodeRecoveryBundleOptions = {}): Promise<RecoveryBundle> {
    const assembled = await this.assembleBytes();
    const meta = this.session!;
    const mergedOptions: DecodeRecoveryBundleOptions = {
      ...(options.expectedNetwork !== undefined
        ? { expectedNetwork: options.expectedNetwork }
        : this.pins.network !== undefined
          ? { expectedNetwork: this.pins.network }
          : {}),
      ...(options.expectedOfferId !== undefined
        ? { expectedOfferId: options.expectedOfferId }
        : this.pins.expectedOfferId !== undefined
          ? { expectedOfferId: this.pins.expectedOfferId }
          : {}),
      ...(options.expectedBundleSha256 !== undefined
        ? { expectedBundleSha256: options.expectedBundleSha256 }
        : this.pins.expectedBundleSha256 !== undefined
          ? { expectedBundleSha256: this.pins.expectedBundleSha256 }
          : {}),
    };
    const bundle = await decodeRecoveryBundle(assembled, mergedOptions);
    if (bundle.network !== meta.network || !equalBytes(bundle.pinnedId, meta.pinnedId)) {
      throw new HdkRecoveryError(
        "MIXED_RECOVERY_BACKUP",
        "Decoded recovery bundle network or pinnedId disagrees with fragment headers",
      );
    }
    return bundle;
  }
}
