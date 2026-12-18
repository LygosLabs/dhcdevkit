import wasmInit, {
  identify_spend_with_coin,
  identify_spend_with_funding_tx,
  initSync as wasmInitSync,
  inspect_funding_tx,
  review_ladder,
  review_disjoint,
  regtest_address,
  regtest_script,
  restore_with_coin,
  restore_with_funding_tx,
  settle_claim_with_coin,
  settle_claim_with_funding_tx,
  settle_recovery_bundle_with_coin,
  settle_recovery_bundle_with_funding_tx,
  settle_with_coin,
  settle_with_funding_tx,
  verify_accept,
  verify_archive,
  verify_backup_ack,
  verify_backup_acks,
  verify_claim_with_coin,
  verify_claim_with_funding_tx,
  verify_cooperative_close_with_coin,
  verify_cooperative_close_with_funding_tx,
  verify_lender_preapproval,
  verify_offer,
  verify_recovery_bundle_with_coin,
  verify_recovery_bundle_with_funding_tx,
  verify_sign,
  verify_signed_funding,
} from "./wasm/hdk_wasm.js";
import { HdkWasmError, parseWasmError } from "./errors.js";

const U64_MAX = (1n << 64n) - 1n;
const DIGEST_HEX_RE = /^[0-9a-f]{64}$/;
const EVEN_HEX_RE = /^(?:[0-9a-fA-F]{2})+$/;
const DECIMAL_UINT_RE = /^(?:0|[1-9][0-9]*)$/;
const UTF8_ENCODER = new TextEncoder();
const HEX_LUT = Array.from({ length: 256 }, (_, i) => i.toString(16).padStart(2, "0"));

export const WASM_URL = new URL("./wasm/hdk_wasm_bg.wasm", import.meta.url);

let initialized = false;
/** @type {Promise<void> | null} */
let initPromise = null;

/**
 * @returns {boolean}
 */
export function isInitialized() {
  return initialized;
}

/**
 * @param {import("./types.js").WasmSyncInitSource} source
 * @returns {void}
 */
export function initWasmSync(source) {
  if (initialized) {
    return;
  }
  if (source === undefined || source === null) {
    throw new HdkWasmError(
      "INVALID_INPUT",
      "initSync requires a BufferSource or WebAssembly.Module",
    );
  }
  wasmInitSync({ module: source });
  initialized = true;
}

/**
 * @param {() => Promise<import("./types.js").WasmInitSource>} defaultSourceProvider
 * @param {import("./types.js").WasmInitSource} [source]
 * @returns {Promise<void>}
 */
export function initWasmAsync(defaultSourceProvider, source) {
  if (initialized) {
    return Promise.resolve();
  }
  if (initPromise !== null) {
    return initPromise;
  }
  const run = (async () => {
    const resolved = source !== undefined ? source : await defaultSourceProvider();
    await wasmInit({ module_or_path: resolved });
    initialized = true;
  })();
  initPromise = run.catch((err) => {
    initPromise = null;
    throw err;
  });
  return initPromise;
}

function assertInitialized() {
  if (!initialized) {
    throw new HdkWasmError(
      "NOT_INITIALIZED",
      "hdk-wasm is not initialized; await init() or call initSync(...) first",
    );
  }
}

/**
 * @param {unknown} value
 * @param {string} label
 * @returns {Uint8Array}
 */
function requireFrameBytes(value, label) {
  if (!(value instanceof Uint8Array)) {
    throw new HdkWasmError("INVALID_INPUT", `${label} must be a Uint8Array`);
  }
  if (value.byteLength === 0) {
    throw new HdkWasmError("INVALID_INPUT", `${label} must not be empty`);
  }
  return new Uint8Array(value.buffer, value.byteOffset, value.byteLength);
}

/**
 * @param {string} hex
 * @returns {Uint8Array}
 */
function decodeHexBytes(hex) {
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

/**
 * @param {Uint8Array} bytes
 * @returns {string}
 */
function encodeHexBytes(bytes) {
  const parts = new Array(bytes.length);
  for (let i = 0; i < bytes.length; i++) {
    parts[i] = HEX_LUT[bytes[i]];
  }
  return parts.join("");
}

/**
 * @param {unknown} value
 * @param {string} label
 * @returns {Uint8Array}
 */
function normalizeDigest(value, label) {
  if (value instanceof Uint8Array) {
    if (value.byteLength !== 32) {
      throw new HdkWasmError(
        "INVALID_INPUT",
        `${label} must be exactly 32 bytes, received ${value.byteLength}`,
      );
    }
    return new Uint8Array(value.buffer, value.byteOffset, value.byteLength);
  }
  if (typeof value === "string") {
    if (!DIGEST_HEX_RE.test(value)) {
      throw new HdkWasmError(
        "INVALID_INPUT",
        `${label} must be 64 lowercase hex characters or a 32-byte Uint8Array`,
      );
    }
    return decodeHexBytes(value);
  }
  throw new HdkWasmError(
    "INVALID_INPUT",
    `${label} is required and must be a 32-byte Uint8Array or 64-char lowercase hex string`,
  );
}

/**
 * @param {unknown} value
 * @param {string} label
 * @returns {string}
 */
function normalizeUint64Decimal(value, label) {
  if (typeof value === "bigint") {
    if (value < 0n || value > U64_MAX) {
      throw new HdkWasmError("INVALID_INPUT", `${label} is outside u64 range`);
    }
    return value.toString(10);
  }
  if (typeof value === "number") {
    if (!Number.isSafeInteger(value) || value < 0) {
      throw new HdkWasmError(
        "INVALID_INPUT",
        `${label} number must be a non-negative safe integer (use bigint or decimal string for larger values)`,
      );
    }
    return BigInt(value).toString(10);
  }
  if (typeof value === "string") {
    if (!DECIMAL_UINT_RE.test(value)) {
      throw new HdkWasmError(
        "INVALID_INPUT",
        `${label} string must be a canonical unsigned decimal integer`,
      );
    }
    const parsed = BigInt(value);
    if (parsed > U64_MAX) {
      throw new HdkWasmError("INVALID_INPUT", `${label} exceeds u64::MAX`);
    }
    return value;
  }
  throw new HdkWasmError(
    "INVALID_INPUT",
    `${label} must be a bigint, non-negative safe integer, or canonical decimal string`,
  );
}

/**
 * @param {unknown} value
 * @param {string} label
 * @returns {Uint8Array}
 */
function normalizeTransactionBytes(value, label) {
  if (value instanceof Uint8Array) {
    if (value.byteLength === 0) {
      throw new HdkWasmError("INVALID_INPUT", `${label} must not be empty`);
    }
    return new Uint8Array(value.buffer, value.byteOffset, value.byteLength);
  }
  if (typeof value === "string") {
    const trimmed = value.trim();
    if (trimmed.length === 0 || !EVEN_HEX_RE.test(trimmed)) {
      throw new HdkWasmError(
        "INVALID_INPUT",
        `${label} hex string must be non-empty even-length hexadecimal`,
      );
    }
    return decodeHexBytes(trimmed);
  }
  throw new HdkWasmError(
    "INVALID_INPUT",
    `${label} must be raw transaction Uint8Array bytes or a hex string`,
  );
}

/**
 * @param {unknown} value
 * @returns {Uint8Array}
 */
function normalizeReceiptBytes(value) {
  if (value instanceof Uint8Array) {
    if (value.byteLength === 0) {
      throw new HdkWasmError("INVALID_INPUT", "receiptJson must not be empty");
    }
    return new Uint8Array(value.buffer, value.byteOffset, value.byteLength);
  }
  if (typeof value === "string") {
    if (value.trim().length === 0) {
      throw new HdkWasmError("INVALID_INPUT", "receiptJson must not be empty");
    }
    return UTF8_ENCODER.encode(value);
  }
  throw new HdkWasmError(
    "INVALID_INPUT",
    "receiptJson must be a UTF-8 Uint8Array or JSON string",
  );
}

/**
 * @param {unknown} anchor
 * @returns {{ kind: "funding-tx"; txBytes: Uint8Array } | { kind: "explicit-coin"; outpoint: string; valueSats: string; scriptPubkeyHex: string }}
 */
function normalizeRecoveryAnchor(anchor) {
  if (anchor === null || typeof anchor !== "object") {
    throw new HdkWasmError(
      "INVALID_INPUT",
      "expectedAnchor must be { outpoint, valueSats, scriptPubkeyHex } or { fundingTx }",
    );
  }
  const obj = /** @type {Record<string, unknown>} */ (anchor);
  const hasFundingTx = obj.fundingTx !== undefined;
  const hasCoinFields =
    obj.outpoint !== undefined ||
    obj.valueSats !== undefined ||
    obj.scriptPubkeyHex !== undefined;

  if (hasFundingTx && hasCoinFields) {
    throw new HdkWasmError(
      "INVALID_INPUT",
      "expectedAnchor must specify either fundingTx or explicit { outpoint, valueSats, scriptPubkeyHex }, not both",
    );
  }
  if (hasFundingTx) {
    return {
      kind: "funding-tx",
      txBytes: normalizeTransactionBytes(obj.fundingTx, "expectedAnchor.fundingTx"),
    };
  }
  if (typeof obj.outpoint !== "string" || obj.outpoint.length === 0) {
    throw new HdkWasmError(
      "INVALID_INPUT",
      "expectedAnchor.outpoint must be a non-empty '<txid>:<vout>' string",
    );
  }
  const valueSats = normalizeUint64Decimal(obj.valueSats, "expectedAnchor.valueSats");
  if (typeof obj.scriptPubkeyHex !== "string" || !EVEN_HEX_RE.test(obj.scriptPubkeyHex)) {
    throw new HdkWasmError(
      "INVALID_INPUT",
      "expectedAnchor.scriptPubkeyHex must be non-empty even-length hexadecimal",
    );
  }
  return {
    kind: "explicit-coin",
    outpoint: obj.outpoint,
    valueSats,
    scriptPubkeyHex: obj.scriptPubkeyHex.toLowerCase(),
  };
}

/**
 * @param {unknown} anchor
 * @returns {(
 *   | { kind: "funding-tx"; txBytes: Uint8Array }
 *   | { kind: "explicit-coin"; outpoint: string; valueSats: string; scriptPubkeyHex: string }
 * ) & { expectedBundleSha256: Uint8Array | undefined }}
 */
function normalizeRecoveryBundleAnchor(anchor) {
  const base = normalizeRecoveryAnchor(anchor);
  const obj = /** @type {Record<string, unknown>} */ (anchor);
  const expectedBundleSha256 =
    obj.expectedBundleSha256 !== undefined
      ? normalizeDigest(obj.expectedBundleSha256, "expectedAnchor.expectedBundleSha256")
      : undefined;
  return {
    ...base,
    expectedBundleSha256,
  };
}

/**
 * @param {unknown} successor
 * @returns {{ frame: Uint8Array | undefined; id: Uint8Array | undefined }}
 */
function normalizeSuccessor(successor) {
  if (successor === undefined || successor === null) {
    return { frame: undefined, id: undefined };
  }
  if (typeof successor !== "object") {
    throw new HdkWasmError(
      "INVALID_INPUT",
      "successor must be { archiveFrame, approvedOfferId }",
    );
  }
  const obj = /** @type {Record<string, unknown>} */ (successor);
  return {
    frame: requireFrameBytes(obj.archiveFrame, "successor.archiveFrame"),
    id: normalizeDigest(obj.approvedOfferId, "successor.approvedOfferId"),
  };
}

/**
 * @param {unknown} proposal
 * @returns {string}
 */
function normalizeCooperativeCloseProposal(proposal) {
  if (proposal === null || typeof proposal !== "object" || Array.isArray(proposal)) {
    throw new HdkWasmError(
      "INVALID_INPUT",
      "proposal must be { outputs, feeSats } with caller-approved ordered outputs and fee",
    );
  }
  const obj = /** @type {Record<string, unknown>} */ (proposal);
  if (!Array.isArray(obj.outputs) || obj.outputs.length === 0) {
    throw new HdkWasmError(
      "INVALID_INPUT",
      "proposal.outputs must be a non-empty array of { valueSats, scriptPubkeyHex }",
    );
  }
  const feeSats = normalizeUint64Decimal(obj.feeSats, "proposal.feeSats");
  const outputs = obj.outputs.map((entry, index) => {
    if (entry === null || typeof entry !== "object" || Array.isArray(entry)) {
      throw new HdkWasmError(
        "INVALID_INPUT",
        `proposal.outputs[${index}] must be { valueSats, scriptPubkeyHex }`,
      );
    }
    const out = /** @type {Record<string, unknown>} */ (entry);
    const valueSats = normalizeUint64Decimal(
      out.valueSats,
      `proposal.outputs[${index}].valueSats`,
    );
    if (typeof out.scriptPubkeyHex !== "string" || !EVEN_HEX_RE.test(out.scriptPubkeyHex)) {
      throw new HdkWasmError(
        "INVALID_INPUT",
        `proposal.outputs[${index}].scriptPubkeyHex must be non-empty even-length hexadecimal`,
      );
    }
    return {
      value_sats: valueSats,
      script_pubkey_hex: out.scriptPubkeyHex.toLowerCase(),
    };
  });
  return JSON.stringify({ outputs, fee_sats: feeSats });
}

/**
 * @param {unknown} predecessors
 * @returns {string}
 */
function normalizeAnchoredPredecessors(predecessors) {
  if (predecessors === undefined) {
    return "[]";
  }
  if (!Array.isArray(predecessors)) {
    throw new HdkWasmError(
      "INVALID_INPUT",
      "predecessors must be an array of { archiveFrame, approvedOfferId, expectedAnchor }",
    );
  }
  const normalized = predecessors.map((entry, index) => {
    if (entry === null || typeof entry !== "object" || Array.isArray(entry)) {
      throw new HdkWasmError(
        "INVALID_INPUT",
        `predecessors[${index}] must be { archiveFrame, approvedOfferId, expectedAnchor }`,
      );
    }
    const obj = /** @type {Record<string, unknown>} */ (entry);
    const frame = requireFrameBytes(obj.archiveFrame, `predecessors[${index}].archiveFrame`);
    const id = normalizeDigest(obj.approvedOfferId, `predecessors[${index}].approvedOfferId`);
    const anchor = normalizeRecoveryAnchor(obj.expectedAnchor);
    if (anchor.kind === "funding-tx") {
      return {
        anchor_mode: "funding-tx",
        archive_frame_hex: encodeHexBytes(frame),
        approved_offer_id_hex: encodeHexBytes(id),
        funding_tx_hex: encodeHexBytes(anchor.txBytes),
      };
    }
    return {
      anchor_mode: "explicit-coin",
      archive_frame_hex: encodeHexBytes(frame),
      approved_offer_id_hex: encodeHexBytes(id),
      outpoint: anchor.outpoint,
      value_sats: anchor.valueSats,
      script_pubkey_hex: anchor.scriptPubkeyHex,
    };
  });
  return JSON.stringify(normalized);
}

/**
 * @param {{ receiptOpenings: boolean }} opts
 * @returns {import("./types.js").ClaimVerificationBoundary}
 */
function buildClaimBoundary(opts) {
  const notes = [
    "Offline cryptographic verification of a single HDKC v1 named exit only (experimental SHRINCSnet regtest); no archive, network, chain RPC, or key material is used.",
    "The required independent claim SHA-256 pin binds the label and event only because it was authenticated out-of-band; an offer ID alone cannot authenticate the label or event.",
    "Does not check other exits, oracle announcement signatures, Bitcoin chain inclusion, confirmation depth, unspent UTXO status, funding transaction signatures, timelock maturity, or relay fee policy.",
    "Each recipient must independently approve the exact ordered outputs and fee. Revealing an opening on chain is linkable to that oracle receipt.",
  ];
  return {
    verified: {
      canonicalClaimFormat: true,
      claimSha256Pin: true,
      singleExitSignatures: true,
      p2mrMerklePathAndSighash: true,
      externalCoinAnchor: true,
      receiptOpenings: opts.receiptOpenings,
      consensusTxSerialization: true,
    },
    notVerified: {
      otherExits: false,
      oracleAnnouncements: false,
      bitcoinChainInclusion: false,
      utxoUnspentStatus: false,
      fundingTxSignatures: false,
      timelockMaturity: false,
      relayAndFeePolicy: false,
      keyAuthentication: false,
      backupDurability: false,
    },
    notes,
  };
}

/**
 * @param {{ jointSpendSignatures: boolean; dlcFundingSignatures: boolean; walletInputWitnesses: boolean; predecessorCoinAnchors: boolean }} opts
 * @returns {import("./types.js").SignedFundingVerificationBoundary}
 */
function buildSignedFundingBoundary(opts) {
  const notes = [
    "Offline cryptographic verification only (experimental SHRINCSnet regtest); all DLC, joint predecessor and wallet input witnesses in the signed funding transaction were verified against the approved full funding plan.",
    "Predecessor contracts were matched against caller-supplied anchors only; the plan's wallet input amounts and scripts still require independent authentication against the Bitcoin chain.",
    "Does not verify Bitcoin chain inclusion, confirmation depth, unspent UTXO status, backup acknowledgments, timelock maturity, relay fee policy, or out-of-band key ownership.",
  ];
  return {
    verified: {
      canonicalWireFrame: true,
      pinnedOfferId: true,
      oracleAnnouncementSignatures: true,
      lenderExitSignatures: true,
      borrowerExitSignatures: true,
      jointSpendSignatures: opts.jointSpendSignatures,
      dlcFundingSignatures: opts.dlcFundingSignatures,
      walletInputWitnesses: opts.walletInputWitnesses,
      fundingTxSignatures: true,
      p2mrTreeAndSighashes: true,
      predecessorCoinAnchors: opts.predecessorCoinAnchors,
      consensusTxSerialization: true,
    },
    notVerified: {
      bitcoinChainInclusion: false,
      utxoUnspentStatus: false,
      planInputChainAuthentication: false,
      timelockMaturity: false,
      relayAndFeePolicy: false,
      keyAuthentication: false,
      backupDurability: false,
    },
    notes,
  };
}

/**
 * @template T
 * @param {() => string} fn
 * @returns {T}
 */
function callWasmJson(fn) {
  assertInitialized();
  try {
    return /** @type {T} */ (JSON.parse(fn()));
  } catch (err) {
    throw parseWasmError(err);
  }
}

/**
 * @param {{
 *   pinnedOfferId: boolean;
 *   lenderExitSignatures: boolean;
 *   borrowerExitSignatures: boolean;
 *   backupAckSignatures: boolean;
 *   jointSpendSignatures?: boolean;
 *   externalCoinAnchor: boolean;
 *   receiptOpenings: boolean;
 *   consensusTxSerialization: boolean;
 *   extraNotes?: readonly string[];
 * }} opts
 * @returns {import("./types.js").VerificationBoundary}
 */
function buildBoundary(opts) {
  const jointSpendSignatures = opts.jointSpendSignatures ?? false;
  const notes = [
    "Offline cryptographic verification only (experimental SHRINCSnet regtest); no network, chain RPC, or key material is used.",
    "Valid SHRINCS signatures do not establish Bitcoin chain inclusion, confirmation depth, unspent UTXO status, funding transaction signatures, timelock maturity, or relay fee policy.",
    "Counterparty and oracle public keys must be authenticated out-of-band before approving an Offer ID.",
  ];
  if (!opts.pinnedOfferId) {
    notes.push(
      "Unsolicited Offer was checked only against its self-declared Offer ID; review terms and pin offerId locally before verifying Accept, Sign, Archive, or BackupAck frames.",
    );
  }
  if (opts.backupAckSignatures) {
    notes.push(
      "BackupAck signatures prove only what each joint key signed; they do not establish remote storage durability or counterparty honesty.",
    );
  }
  if (opts.externalCoinAnchor) {
    notes.push(
      "Recovery coin matching compares the archive against the caller-supplied outpoint/coin (or funding tx output 0); obtaining and confirming that coin on chain is the caller's responsibility.",
    );
  }
  if (opts.extraNotes) {
    notes.push(...opts.extraNotes);
  }
  return {
    verified: {
      canonicalWireFrame: true,
      pinnedOfferId: opts.pinnedOfferId,
      oracleAnnouncementSignatures: true,
      lenderExitSignatures: opts.lenderExitSignatures,
      borrowerExitSignatures: opts.borrowerExitSignatures,
      backupAckSignatures: opts.backupAckSignatures,
      jointSpendSignatures,
      p2mrTreeAndSighashes: true,
      externalCoinAnchor: opts.externalCoinAnchor,
      receiptOpenings: opts.receiptOpenings,
      consensusTxSerialization: opts.consensusTxSerialization,
    },
    notVerified: {
      bitcoinChainInclusion: false,
      utxoUnspentStatus: false,
      fundingTxSignatures: false,
      timelockMaturity: false,
      relayAndFeePolicy: false,
      keyAuthentication: false,
      backupDurability: false,
    },
    notes,
  };
}

/** @param {any} raw @returns {import("./types.js").TxOutSummary} */
function mapTxOut(raw) {
  return {
    index: raw.index,
    valueSats: BigInt(raw.value_sats),
    scriptPubkeyHex: raw.script_pubkey_hex,
  };
}

/** @param {any} raw @returns {import("./types.js").OutpointSummary} */
function mapOutpoint(raw) {
  return {
    txid: raw.txid,
    vout: raw.vout,
    outpoint: raw.outpoint,
  };
}

/** @param {any} raw @returns {import("./types.js").PartiesSummary} */
function mapParties(raw) {
  return {
    borrower: { exits: raw.borrower.exits, joint: raw.borrower.joint },
    lender: { exits: raw.lender.exits, joint: raw.lender.joint },
  };
}

/** @param {any} raw @returns {import("./types.js").OraclePolicySummary} */
function mapOraclePolicy(raw) {
  return {
    kind: raw.kind,
    threshold: raw.threshold,
    oracleCount: raw.oracle_count,
    bits: raw.bits,
    oracleKeys: raw.oracle_keys,
  };
}

/**
 * @param {any} raw
 * @param {import("./types.js").VerificationBoundary} boundary
 * @returns {import("./types.js").VerifiedContract}
 */
function mapVerifiedContract(raw, boundary) {
  return {
    offerId: raw.offer_id,
    archiveSha256: raw.archive_sha256,
    archiveByteLength: raw.archive_byte_length,
    profile: raw.profile,
    signingContext: raw.signing_context,
    eventId: raw.event_id,
    lockedSats: BigInt(raw.locked_sats),
    exitFeeSats: BigInt(raw.exit_fee_sats),
    parties: mapParties(raw.parties),
    oraclePolicy: mapOraclePolicy(raw.oracle_policy),
    fundingTxid: raw.funding_txid,
    fundingTxHex: raw.funding_tx_hex,
    fundingTxBytes: decodeHexBytes(raw.funding_tx_hex),
    collateralOutpoint: mapOutpoint(raw.collateral_outpoint),
    collateralOutput: mapTxOut(raw.collateral_output),
    exitCount: raw.exit_count,
    outcomeLabels: raw.outcome_labels,
    timeoutHeight: raw.timeout_height,
    outcomeTime: raw.outcome_time,
    refundTime: raw.refund_time,
    dlc: raw.dlc,
    lenderSignatureCount: raw.lender_signature_count,
    borrowerSignatureCount: raw.borrower_signature_count,
    verificationBoundary: boundary,
  };
}

/**
 * @param {any} raw
 * @param {import("./types.js").VerificationBoundary} boundary
 * @returns {import("./types.js").SettledExit}
 */
function mapSettledExit(raw, boundary) {
  return {
    offerId: raw.offer_id,
    archiveSha256: raw.archive_sha256,
    profile: raw.profile,
    anchorMode: raw.anchor_mode,
    collateralOutpoint: mapOutpoint(raw.collateral_outpoint),
    collateralOutput: mapTxOut(raw.collateral_output),
    receiptKind: raw.receipt_kind,
    outcomeLabel: raw.outcome_label,
    matchedOracles: raw.matched_oracles,
    numericInterval: raw.numeric_interval
      ? {
          prefix: raw.numeric_interval.prefix,
          first: BigInt(raw.numeric_interval.first),
          last: BigInt(raw.numeric_interval.last),
        }
      : null,
    txid: raw.txid,
    wtxid: raw.wtxid,
    byteLength: raw.byte_length,
    vbytes: raw.vbytes,
    weight: raw.weight,
    lockTime: raw.lock_time,
    feeSats: BigInt(raw.fee_sats),
    txHex: raw.tx_hex,
    txBytes: decodeHexBytes(raw.tx_hex),
    inputs: raw.inputs.map((/** @type {any} */ input) => ({
      index: input.index,
      txid: input.txid,
      vout: input.vout,
      outpoint: input.outpoint,
      sequence: input.sequence,
      witnessItemCount: input.witness_item_count,
    })),
    outputs: raw.outputs.map(mapTxOut),
    verificationBoundary: boundary,
  };
}

/**
 * Synchronous verifier operating on the initialized WASM module.
 * @type {import("./types.js").HdkWasmVerifier}
 */
export const syncVerifier = {
  verifyOffer(offerFrame, approvedOfferId) {
    const frame = requireFrameBytes(offerFrame, "offerFrame");
    const approved =
      approvedOfferId !== undefined
        ? normalizeDigest(approvedOfferId, "approvedOfferId")
        : undefined;
    const raw = callWasmJson(() => verify_offer(frame, approved));
    return {
      offerId: raw.offer_id,
      pinnedOfferIdChecked: raw.pinned_offer_id_checked,
      profile: raw.profile,
      signingContext: raw.signing_context,
      eventId: raw.event_id,
      sourceOutpoint: raw.source_outpoint,
      lockedSats: BigInt(raw.locked_sats),
      exitFeeSats: BigInt(raw.exit_fee_sats),
      parties: mapParties(raw.parties),
      oraclePolicy: mapOraclePolicy(raw.oracle_policy),
      fundingTxid: raw.funding_txid,
      fundingTxHex: raw.funding_tx_hex,
      fundingTxBytes: decodeHexBytes(raw.funding_tx_hex),
      collateralOutpoint: mapOutpoint(raw.collateral_outpoint),
      collateralOutput: mapTxOut(raw.collateral_output),
      exitCount: raw.exit_count,
      outcomeLabels: raw.outcome_labels,
      timeoutHeight: raw.timeout_height,
      outcomeTime: raw.outcome_time,
      refundTime: raw.refund_time,
      dlc: raw.dlc,
      exits: raw.exits.map((/** @type {any} */ exit) => ({
        index: exit.index,
        kind: exit.kind,
        label: exit.label,
        lockTime: exit.lock_time,
        unsignedTxid: exit.unsigned_txid,
        signingMessageHex: exit.signing_message_hex,
        outputs: exit.outputs.map(mapTxOut),
      })),
      verificationBoundary: buildBoundary({
        pinnedOfferId: raw.pinned_offer_id_checked,
        lenderExitSignatures: false,
        borrowerExitSignatures: false,
        backupAckSignatures: false,
        externalCoinAnchor: false,
        receiptOpenings: false,
        consensusTxSerialization: true,
      }),
    };
  },

  verifyAccept(offerFrame, acceptFrame, approvedOfferId) {
    const offer = requireFrameBytes(offerFrame, "offerFrame");
    const accept = requireFrameBytes(acceptFrame, "acceptFrame");
    const approved = normalizeDigest(approvedOfferId, "approvedOfferId");
    const raw = callWasmJson(() => verify_accept(offer, accept, approved));
    return {
      offerId: raw.offer_id,
      profile: raw.profile,
      signingContext: raw.signing_context,
      eventId: raw.event_id,
      lockedSats: BigInt(raw.locked_sats),
      exitFeeSats: BigInt(raw.exit_fee_sats),
      parties: mapParties(raw.parties),
      oraclePolicy: mapOraclePolicy(raw.oracle_policy),
      fundingTxid: raw.funding_txid,
      fundingTxHex: raw.funding_tx_hex,
      fundingTxBytes: decodeHexBytes(raw.funding_tx_hex),
      collateralOutpoint: mapOutpoint(raw.collateral_outpoint),
      collateralOutput: mapTxOut(raw.collateral_output),
      exitCount: raw.exit_count,
      outcomeLabels: raw.outcome_labels,
      timeoutHeight: raw.timeout_height,
      outcomeTime: raw.outcome_time,
      refundTime: raw.refund_time,
      dlc: raw.dlc,
      lenderSignatureCount: raw.lender_signature_count,
      verificationBoundary: buildBoundary({
        pinnedOfferId: true,
        lenderExitSignatures: true,
        borrowerExitSignatures: false,
        backupAckSignatures: false,
        externalCoinAnchor: false,
        receiptOpenings: false,
        consensusTxSerialization: true,
      }),
    };
  },

  verifySign(offerFrame, acceptFrame, signFrame, approvedOfferId) {
    const offer = requireFrameBytes(offerFrame, "offerFrame");
    const accept = requireFrameBytes(acceptFrame, "acceptFrame");
    const sign = requireFrameBytes(signFrame, "signFrame");
    const approved = normalizeDigest(approvedOfferId, "approvedOfferId");
    const raw = callWasmJson(() => verify_sign(offer, accept, sign, approved));
    return mapVerifiedContract(
      raw,
      buildBoundary({
        pinnedOfferId: true,
        lenderExitSignatures: true,
        borrowerExitSignatures: true,
        backupAckSignatures: false,
        externalCoinAnchor: false,
        receiptOpenings: false,
        consensusTxSerialization: true,
      }),
    );
  },

  reviewLadder(archive, policy, funding, vout, spends = []) {
    if (!Number.isInteger(vout) || vout < 0 || vout > 0xffffffff)
      throw new HdkWasmError("INVALID_INPUT", "Supply the observed output index.");
    if (!Array.isArray(spends) || spends.length > 128 ||
        spends.some(s => typeof s !== "string" || !EVEN_HEX_RE.test(s)))
      throw new HdkWasmError("INVALID_INPUT", "Supply up to 128 hex transactions.");
    return callWasmJson(() => review_ladder(
      requireFrameBytes(archive, "ladder"),
      requireFrameBytes(policy, "policy"),
      normalizeTransactionBytes(funding, "funding"),
      vout,
      spends.join("\n"),
    ));
  },

  reviewDisjoint(parent, parentPolicy, successor, policy) {
    return callWasmJson(() => review_disjoint(
      requireFrameBytes(parent, "parent"),
      requireFrameBytes(parentPolicy, "parentPolicy"),
      requireFrameBytes(successor, "successor"),
      requireFrameBytes(policy, "policy"),
    ));
  },

  verifyArchive(archiveFrame, approvedOfferId) {
    const archive = requireFrameBytes(archiveFrame, "archiveFrame");
    const approved = normalizeDigest(approvedOfferId, "approvedOfferId");
    const raw = callWasmJson(() => verify_archive(archive, approved));
    return mapVerifiedContract(
      raw,
      buildBoundary({
        pinnedOfferId: true,
        lenderExitSignatures: true,
        borrowerExitSignatures: true,
        backupAckSignatures: false,
        externalCoinAnchor: false,
        receiptOpenings: false,
        consensusTxSerialization: true,
      }),
    );
  },

  verifyBackupAck(archiveFrame, approvedOfferId, ackFrame) {
    const archive = requireFrameBytes(archiveFrame, "archiveFrame");
    const approved = normalizeDigest(approvedOfferId, "approvedOfferId");
    const ack = requireFrameBytes(ackFrame, "ackFrame");
    const raw = callWasmJson(() => verify_backup_ack(archive, approved, ack));
    return {
      offerId: raw.offer_id,
      archiveSha256: raw.archive_sha256,
      role: raw.role,
      signerJointKey: raw.signer_joint_key,
      backupContext: raw.backup_context,
      collateralOutpoint: mapOutpoint(raw.collateral_outpoint),
      verificationBoundary: buildBoundary({
        pinnedOfferId: true,
        lenderExitSignatures: true,
        borrowerExitSignatures: true,
        backupAckSignatures: true,
        externalCoinAnchor: false,
        receiptOpenings: false,
        consensusTxSerialization: false,
      }),
    };
  },

  verifyBackupAcks(archiveFrame, approvedOfferId, ackAFrame, ackBFrame) {
    const archive = requireFrameBytes(archiveFrame, "archiveFrame");
    const approved = normalizeDigest(approvedOfferId, "approvedOfferId");
    const ackA = requireFrameBytes(ackAFrame, "ackAFrame");
    const ackB = requireFrameBytes(ackBFrame, "ackBFrame");
    const raw = callWasmJson(() => verify_backup_acks(archive, approved, ackA, ackB));
    const boundary = buildBoundary({
      pinnedOfferId: true,
      lenderExitSignatures: true,
      borrowerExitSignatures: true,
      backupAckSignatures: true,
      externalCoinAnchor: false,
      receiptOpenings: false,
      consensusTxSerialization: true,
    });
    return {
      offerId: raw.offer_id,
      archiveSha256: raw.archive_sha256,
      backupContext: raw.backup_context,
      borrowerJointKey: raw.borrower_joint_key,
      lenderJointKey: raw.lender_joint_key,
      collateralOutpoint: mapOutpoint(raw.collateral_outpoint),
      contract: mapVerifiedContract(raw.contract, boundary),
      verificationBoundary: boundary,
    };
  },

  restoreContract(archiveFrame, approvedOfferId, expectedAnchor) {
    const archive = requireFrameBytes(archiveFrame, "archiveFrame");
    const approved = normalizeDigest(approvedOfferId, "approvedOfferId");
    const anchor = normalizeRecoveryAnchor(expectedAnchor);
    const raw =
      anchor.kind === "funding-tx"
        ? callWasmJson(() => restore_with_funding_tx(archive, approved, anchor.txBytes))
        : callWasmJson(() =>
            restore_with_coin(
              archive,
              approved,
              anchor.outpoint,
              anchor.valueSats,
              anchor.scriptPubkeyHex,
            ),
          );
    const boundary = buildBoundary({
      pinnedOfferId: true,
      lenderExitSignatures: true,
      borrowerExitSignatures: true,
      backupAckSignatures: false,
      externalCoinAnchor: true,
      receiptOpenings: false,
      consensusTxSerialization: true,
    });
    return {
      ...mapVerifiedContract(raw.contract, boundary),
      anchorMode: raw.anchor_mode,
      matchedOutpoint: mapOutpoint(raw.matched_outpoint),
      matchedCoin: mapTxOut(raw.matched_coin),
    };
  },

  settleContract(archiveFrame, approvedOfferId, expectedAnchor, receiptJson) {
    const archive = requireFrameBytes(archiveFrame, "archiveFrame");
    const approved = normalizeDigest(approvedOfferId, "approvedOfferId");
    const anchor = normalizeRecoveryAnchor(expectedAnchor);
    const receipt = normalizeReceiptBytes(receiptJson);
    const raw =
      anchor.kind === "funding-tx"
        ? callWasmJson(() => settle_with_funding_tx(archive, approved, anchor.txBytes, receipt))
        : callWasmJson(() =>
            settle_with_coin(
              archive,
              approved,
              anchor.outpoint,
              anchor.valueSats,
              anchor.scriptPubkeyHex,
              receipt,
            ),
          );
    const boundary = buildBoundary({
      pinnedOfferId: true,
      lenderExitSignatures: true,
      borrowerExitSignatures: true,
      backupAckSignatures: false,
      externalCoinAnchor: true,
      receiptOpenings: true,
      consensusTxSerialization: true,
    });
    return mapSettledExit(raw, boundary);
  },

  verifyRecoveryBundle(bundleBytes, approvedOfferId, expectedAnchor) {
    const bundle = requireFrameBytes(bundleBytes, "bundleBytes");
    const approved = normalizeDigest(approvedOfferId, "approvedOfferId");
    const anchor = normalizeRecoveryBundleAnchor(expectedAnchor);
    const raw =
      anchor.kind === "funding-tx"
        ? callWasmJson(() =>
            verify_recovery_bundle_with_funding_tx(
              bundle,
              approved,
              anchor.txBytes,
              anchor.expectedBundleSha256,
            ),
          )
        : callWasmJson(() =>
            verify_recovery_bundle_with_coin(
              bundle,
              approved,
              anchor.outpoint,
              anchor.valueSats,
              anchor.scriptPubkeyHex,
              anchor.expectedBundleSha256,
            ),
          );
    const extraNotes = [
      "Recovery bundle framing, bounds, embedded SHA-256 trailer, canonical archive frame, and non-witness funding transaction match against the approved plan were verified offline; neither the embedded trailer nor an optional expectedBundleSha256 pin proves bundle origin, local term approval, or on-chain coin status.",
    ];
    if (raw.bundle_sha256_pin_checked) {
      extraNotes.push(
        "Caller-supplied expectedBundleSha256 matched the complete encoded recovery bundle bytes (byte identity only).",
      );
    }
    const boundary = buildBoundary({
      pinnedOfferId: true,
      lenderExitSignatures: true,
      borrowerExitSignatures: true,
      backupAckSignatures: false,
      externalCoinAnchor: true,
      receiptOpenings: false,
      consensusTxSerialization: true,
      extraNotes,
    });
    return {
      offerId: raw.offer_id,
      bundleVersion: raw.bundle_version,
      network: raw.network,
      bundleSha256: raw.bundle_sha256,
      bundleByteLength: raw.bundle_byte_length,
      bundleSha256PinChecked: raw.bundle_sha256_pin_checked,
      anchorMode: raw.anchor_mode,
      matchedOutpoint: mapOutpoint(raw.matched_outpoint),
      matchedCoin: mapTxOut(raw.matched_coin),
      archiveSha256: raw.archive_sha256,
      archiveByteLength: raw.archive_byte_length,
      archiveFrame: decodeHexBytes(raw.archive_frame_hex),
      bundleFundingTxHex: raw.bundle_funding_tx_hex,
      bundleFundingTxBytes: decodeHexBytes(raw.bundle_funding_tx_hex),
      contract: mapVerifiedContract(raw.contract, boundary),
      verificationBoundary: boundary,
    };
  },

  settleRecoveryBundle(bundleBytes, approvedOfferId, expectedAnchor, receiptJson) {
    const bundle = requireFrameBytes(bundleBytes, "bundleBytes");
    const approved = normalizeDigest(approvedOfferId, "approvedOfferId");
    const anchor = normalizeRecoveryBundleAnchor(expectedAnchor);
    const receipt = normalizeReceiptBytes(receiptJson);
    const raw =
      anchor.kind === "funding-tx"
        ? callWasmJson(() =>
            settle_recovery_bundle_with_funding_tx(
              bundle,
              approved,
              anchor.txBytes,
              anchor.expectedBundleSha256,
              receipt,
            ),
          )
        : callWasmJson(() =>
            settle_recovery_bundle_with_coin(
              bundle,
              approved,
              anchor.outpoint,
              anchor.valueSats,
              anchor.scriptPubkeyHex,
              anchor.expectedBundleSha256,
              receipt,
            ),
          );
    const extraNotes = [
      "Recovery bundle framing, bounds, embedded SHA-256 trailer, canonical archive frame, and non-witness funding transaction match against the approved plan were verified offline before settlement; neither the embedded trailer nor an optional expectedBundleSha256 pin proves bundle origin, local term approval, or on-chain coin status.",
    ];
    if (raw.bundle_sha256_pin_checked) {
      extraNotes.push(
        "Caller-supplied expectedBundleSha256 matched the complete encoded recovery bundle bytes (byte identity only).",
      );
    }
    const boundary = buildBoundary({
      pinnedOfferId: true,
      lenderExitSignatures: true,
      borrowerExitSignatures: true,
      backupAckSignatures: false,
      externalCoinAnchor: true,
      receiptOpenings: true,
      consensusTxSerialization: true,
      extraNotes,
    });
    return {
      ...mapSettledExit(raw, boundary),
      bundleVersion: raw.bundle_version,
      network: raw.network,
      bundleSha256: raw.bundle_sha256,
      bundleByteLength: raw.bundle_byte_length,
      bundleSha256PinChecked: raw.bundle_sha256_pin_checked,
    };
  },

  identifySpend(archiveFrame, approvedOfferId, expectedAnchor, spendTx, successor) {
    const archive = requireFrameBytes(archiveFrame, "archiveFrame");
    const approved = normalizeDigest(approvedOfferId, "approvedOfferId");
    const anchor = normalizeRecoveryAnchor(expectedAnchor);
    const spendBytes = normalizeTransactionBytes(spendTx, "spendTx");
    const succ = normalizeSuccessor(successor);
    const raw =
      anchor.kind === "funding-tx"
        ? callWasmJson(() =>
            identify_spend_with_funding_tx(
              archive,
              approved,
              anchor.txBytes,
              spendBytes,
              succ.frame,
              succ.id,
            ),
          )
        : callWasmJson(() =>
            identify_spend_with_coin(
              archive,
              approved,
              anchor.outpoint,
              anchor.valueSats,
              anchor.scriptPubkeyHex,
              spendBytes,
              succ.frame,
              succ.id,
            ),
          );

    /** @type {import("./types.js").SpendClassification} */
    let spend;
    if (raw.spend.kind === "outcome") {
      spend = {
        kind: "outcome",
        label: raw.spend.label,
        oracles: raw.spend.oracles,
      };
    } else if (raw.spend.kind === "numeric") {
      spend = {
        kind: "numeric",
        prefix: raw.spend.prefix,
        first: BigInt(raw.spend.first),
        last: BigInt(raw.spend.last),
        oracles: raw.spend.oracles,
      };
    } else if (raw.spend.kind === "timedrefund") {
      spend = { kind: "timeout", timestamp: raw.spend.timestamp };
    } else if (raw.spend.kind === "timeout") {
      spend = {
        kind: "timeout",
        height: raw.spend.height,
      };
    } else {
      spend = {
        kind: "splice",
        successorOfferId: raw.spend.successor_offer_id,
        inputIndex: raw.spend.input_index,
      };
    }

    return {
      offerId: raw.offer_id,
      anchorMode: raw.anchor_mode,
      collateralOutpoint: mapOutpoint(raw.collateral_outpoint),
      spendTxid: raw.spend_txid,
      spendWtxid: raw.spend_wtxid,
      spend,
      verificationBoundary: buildBoundary({
        pinnedOfferId: true,
        lenderExitSignatures: true,
        borrowerExitSignatures: true,
        backupAckSignatures: false,
        jointSpendSignatures: spend.kind === "splice",
        externalCoinAnchor: true,
        receiptOpenings: spend.kind === "outcome" || spend.kind === "numeric",
        consensusTxSerialization: true,
        extraNotes:
          spend.kind === "splice"
            ? [
                "For a cooperative splice/rollover, only this contract's input witness and successor archive are verified; other inputs require separate verification.",
              ]
            : undefined,
      }),
    };
  },

  verifyCooperativeClose(archiveFrame, approvedOfferId, expectedAnchor, proposal, signedTx) {
    const archive = requireFrameBytes(archiveFrame, "archiveFrame");
    const approved = normalizeDigest(approvedOfferId, "approvedOfferId");
    const anchor = normalizeRecoveryAnchor(expectedAnchor);
    const proposalJson = normalizeCooperativeCloseProposal(proposal);
    const signedTxBytes = normalizeTransactionBytes(signedTx, "signedTx");
    const raw =
      anchor.kind === "funding-tx"
        ? callWasmJson(() =>
            verify_cooperative_close_with_funding_tx(
              archive,
              approved,
              anchor.txBytes,
              proposalJson,
              signedTxBytes,
            ),
          )
        : callWasmJson(() =>
            verify_cooperative_close_with_coin(
              archive,
              approved,
              anchor.outpoint,
              anchor.valueSats,
              anchor.scriptPubkeyHex,
              proposalJson,
              signedTxBytes,
            ),
          );

    return {
      offerId: raw.offer_id,
      archiveSha256: raw.archive_sha256,
      profile: raw.profile,
      signingContext: raw.signing_context,
      anchorMode: raw.anchor_mode,
      collateralOutpoint: mapOutpoint(raw.collateral_outpoint),
      collateralOutput: mapTxOut(raw.collateral_output),
      borrowerJointKey: raw.borrower_joint_key,
      lenderJointKey: raw.lender_joint_key,
      txid: raw.txid,
      wtxid: raw.wtxid,
      byteLength: raw.byte_length,
      vbytes: raw.vbytes,
      weight: raw.weight,
      lockTime: raw.lock_time,
      feeSats: BigInt(raw.fee_sats),
      txHex: raw.tx_hex,
      txBytes: decodeHexBytes(raw.tx_hex),
      inputs: raw.inputs.map((/** @type {any} */ input) => ({
        index: input.index,
        txid: input.txid,
        vout: input.vout,
        outpoint: input.outpoint,
        sequence: input.sequence,
        witnessItemCount: input.witness_item_count,
      })),
      outputs: raw.outputs.map(mapTxOut),
      verificationBoundary: buildBoundary({
        pinnedOfferId: true,
        lenderExitSignatures: true,
        borrowerExitSignatures: true,
        backupAckSignatures: false,
        jointSpendSignatures: true,
        externalCoinAnchor: true,
        receiptOpenings: false,
        consensusTxSerialization: true,
        extraNotes: [
          "Cooperative close verifies both current joint-key SHRINCS signatures and the P2MR joint-leaf proof against the caller-approved ordered outputs and fee without an oracle decision; a joint spend does not establish a business reason or independently validate destination scripts, dust limits, or feerate policy.",
          "Other pre-signed exits or competing joint spends can race a cooperative close until it is confirmed on chain; treat unconfirmed observations as provisional.",
        ],
      }),
    };
  },

  verifyLenderPreapproval(archiveFrame, approvedOfferId, expectedAnchor, handoff) {
    const archive = requireFrameBytes(archiveFrame, "archiveFrame");
    const approved = normalizeDigest(approvedOfferId, "approvedOfferId");
    const anchor = normalizeRecoveryAnchor(expectedAnchor);
    const { frame, id } = normalizeSuccessor(handoff);
    if (!frame || !id || !Array.isArray(handoff.backupAcks) || handoff.backupAcks.length !== 2) {
      throw new HdkWasmError("INVALID_INPUT", "supply the successor and two backup acknowledgments");
    }
    const a = requireFrameBytes(handoff.backupAcks[0], "backupAcks[0]");
    const b = requireFrameBytes(handoff.backupAcks[1], "backupAcks[1]");
    const psbt = requireFrameBytes(handoff.lenderPsbt, "lenderPsbt");
    let coin;
    if (anchor.kind === "funding-tx") {
      const tx = syncVerifier.inspectFundingTx(anchor.txBytes);
      coin = {
        outpoint: tx.collateralOutpoint.outpoint,
        valueSats: tx.collateralOutput.valueSats.toString(),
        scriptPubkeyHex: tx.collateralOutput.scriptPubkeyHex,
      };
    } else {
      coin = anchor;
    }
    const raw = callWasmJson(() => verify_lender_preapproval(
      archive, approved, coin.outpoint, coin.valueSats, coin.scriptPubkeyHex, frame, id, a, b, psbt,
    ));
    const shared = {
      pinnedOfferId: true, lenderExitSignatures: true, borrowerExitSignatures: true,
      backupAckSignatures: true, receiptOpenings: false, consensusTxSerialization: true,
    };
    const successor = mapVerifiedContract(
      raw.successor, buildBoundary({ ...shared, externalCoinAnchor: false }),
    );
    return {
      previousOfferId: raw.previous_offer_id,
      predecessorInput: raw.predecessor_input,
      predecessorLenderJointKey: raw.predecessor_lender_joint,
      lenderApprovalVerified: true,
      successor,
      inputs: raw.inputs.map((/** @type {any} */ v) => ({
        ...mapTxOut(v), outpoint: mapOutpoint(v.outpoint),
      })),
      change: raw.change.map(mapTxOut),
      collateralDeltaSats: successor.lockedSats - BigInt(coin.valueSats),
      feeSats: BigInt(raw.fee_sats),
      estimatedWeight: raw.estimated_weight,
      estimatedVbytes: raw.estimated_vbytes,
      verificationBoundary: buildBoundary({
        ...shared,
        externalCoinAnchor: true,
        extraNotes: [
          "Only the previous lender has signed the splice. The borrower and any wallet signatures are still required.",
          "The supplied coin anchors the predecessor only. Check all wallet inputs, payout rules, changes of participants, fees and the active loan independently.",
          "The weight estimate reflects verified approvals already in lenderPsbt and conservative sizes for missing signatures; retaining the signed PSBT is required to preserve any smaller first-use estimate.",
        ],
      }),
    };
  },

  verifyClaim(claimBytes, expectedClaimSha256, expectedAnchor) {
    const claim = requireFrameBytes(claimBytes, "claimBytes");
    const expected = normalizeDigest(expectedClaimSha256, "expectedClaimSha256");
    const anchor = normalizeRecoveryAnchor(expectedAnchor);
    const raw =
      anchor.kind === "funding-tx"
        ? callWasmJson(() => verify_claim_with_funding_tx(claim, expected, anchor.txBytes))
        : callWasmJson(() =>
            verify_claim_with_coin(
              claim,
              expected,
              anchor.outpoint,
              anchor.valueSats,
              anchor.scriptPubkeyHex,
            ),
          );
    return {
      offerId: raw.offer_id,
      eventId: raw.event_id,
      claimSha256: raw.claim_sha256,
      claimByteLength: raw.claim_byte_length,
      label: raw.label,
      threshold: raw.threshold,
      anchorMode: raw.anchor_mode,
      prevout: mapOutpoint(raw.prevout),
      matchedCoin: mapTxOut(raw.matched_coin),
      unsignedTxid: raw.unsigned_txid,
      lockTime: raw.lock_time,
      feeSats: BigInt(raw.fee_sats),
      outputs: raw.outputs.map(mapTxOut),
      verificationBoundary: buildClaimBoundary({ receiptOpenings: false }),
    };
  },

  settleClaim(claimBytes, expectedClaimSha256, expectedAnchor, receiptJson) {
    const claim = requireFrameBytes(claimBytes, "claimBytes");
    const expected = normalizeDigest(expectedClaimSha256, "expectedClaimSha256");
    const anchor = normalizeRecoveryAnchor(expectedAnchor);
    const receipt = normalizeReceiptBytes(receiptJson);
    const raw =
      anchor.kind === "funding-tx"
        ? callWasmJson(() => settle_claim_with_funding_tx(claim, expected, anchor.txBytes, receipt))
        : callWasmJson(() =>
            settle_claim_with_coin(
              claim,
              expected,
              anchor.outpoint,
              anchor.valueSats,
              anchor.scriptPubkeyHex,
              receipt,
            ),
          );
    return {
      offerId: raw.offer_id,
      eventId: raw.event_id,
      claimSha256: raw.claim_sha256,
      claimByteLength: raw.claim_byte_length,
      label: raw.label,
      threshold: raw.threshold,
      anchorMode: raw.anchor_mode,
      prevout: mapOutpoint(raw.prevout),
      matchedCoin: mapTxOut(raw.matched_coin),
      receiptKind: raw.receipt_kind,
      matchedOracles: raw.matched_oracles,
      txid: raw.txid,
      wtxid: raw.wtxid,
      byteLength: raw.byte_length,
      vbytes: raw.vbytes,
      weight: raw.weight,
      lockTime: raw.lock_time,
      feeSats: BigInt(raw.fee_sats),
      txHex: raw.tx_hex,
      txBytes: decodeHexBytes(raw.tx_hex),
      inputs: raw.inputs.map((/** @type {any} */ input) => ({
        index: input.index,
        txid: input.txid,
        vout: input.vout,
        outpoint: input.outpoint,
        sequence: input.sequence,
        witnessItemCount: input.witness_item_count,
      })),
      outputs: raw.outputs.map(mapTxOut),
      verificationBoundary: buildClaimBoundary({ receiptOpenings: true }),
    };
  },

  verifySignedFunding(archiveFrame, approvedOfferId, signedFundingTx, predecessors) {
    const archive = requireFrameBytes(archiveFrame, "archiveFrame");
    const approved = normalizeDigest(approvedOfferId, "approvedOfferId");
    const txBytes = normalizeTransactionBytes(signedFundingTx, "signedFundingTx");
    const predecessorsJson = normalizeAnchoredPredecessors(predecessors);
    const raw = callWasmJson(() =>
      verify_signed_funding(archive, approved, txBytes, predecessorsJson),
    );
    const contractBoundary = buildBoundary({
      pinnedOfferId: true,
      lenderExitSignatures: true,
      borrowerExitSignatures: true,
      backupAckSignatures: false,
      externalCoinAnchor: false,
      receiptOpenings: false,
      consensusTxSerialization: true,
    });
    const hasPredecessors = raw.predecessors.length > 0;
    return {
      offerId: raw.offer_id,
      archiveSha256: raw.archive_sha256,
      contract: mapVerifiedContract(raw.contract, contractBoundary),
      txid: raw.txid,
      wtxid: raw.wtxid,
      byteLength: raw.byte_length,
      vbytes: raw.vbytes,
      weight: raw.weight,
      lockTime: raw.lock_time,
      feeSats: BigInt(raw.fee_sats),
      txHex: raw.tx_hex,
      txBytes: decodeHexBytes(raw.tx_hex),
      inputs: raw.inputs.map((/** @type {any} */ input) => ({
        index: input.index,
        txid: input.txid,
        vout: input.vout,
        outpoint: input.outpoint,
        sequence: input.sequence,
        witnessItemCount: input.witness_item_count,
        valueSats: BigInt(input.value_sats),
        scriptPubkeyHex: input.script_pubkey_hex,
        kind: input.kind,
        predecessorOfferId: input.predecessor_offer_id,
      })),
      outputs: raw.outputs.map(mapTxOut),
      change: raw.change.map(mapTxOut),
      predecessors: raw.predecessors.map((/** @type {any} */ pred) => ({
        inputIndex: pred.input_index,
        offerId: pred.offer_id,
        archiveSha256: pred.archive_sha256,
        anchorMode: pred.anchor_mode,
        matchedOutpoint: mapOutpoint(pred.matched_outpoint),
        matchedCoin: mapTxOut(pred.matched_coin),
        borrowerJointKey: pred.borrower_joint_key,
        lenderJointKey: pred.lender_joint_key,
      })),
      walletInputCount: raw.wallet_input_count,
      verificationBoundary: buildSignedFundingBoundary({
        jointSpendSignatures: hasPredecessors,
        dlcFundingSignatures: raw.contract.dlc !== null,
        walletInputWitnesses: raw.wallet_input_count > 0,
        predecessorCoinAnchors: hasPredecessors,
      }),
    };
  },

  inspectFundingTx(fundingTx) {
    const txBytes = normalizeTransactionBytes(fundingTx, "fundingTx");
    const raw = callWasmJson(() => inspect_funding_tx(txBytes));
    return {
      txid: raw.txid,
      wtxid: raw.wtxid,
      byteLength: raw.byte_length,
      vbytes: raw.vbytes,
      weight: raw.weight,
      inputCount: raw.input_count,
      outputCount: raw.output_count,
      collateralOutpoint: mapOutpoint(raw.collateral_outpoint),
      collateralOutput: mapTxOut(raw.collateral_output),
    };
  },

  regtestAddress(scriptPubkeyHex) {
    if (typeof scriptPubkeyHex !== "string" || !EVEN_HEX_RE.test(scriptPubkeyHex)) {
      throw new HdkWasmError(
        "INVALID_INPUT",
        "scriptPubkeyHex must be non-empty even-length hexadecimal",
      );
    }
    return callWasmJson(() => regtest_address(scriptPubkeyHex.toLowerCase()));
  },

  regtestScript(address) {
    if (typeof address !== "string" || address.length === 0) {
      throw new HdkWasmError("INVALID_INPUT", "address must be a non-empty string");
    }
    return callWasmJson(() => regtest_script(address));
  },
};

/**
 * Factory creating the standard async + sync exports bound to an environment-specific
 * default WASM source loader.
 *
 * @param {() => Promise<import("./types.js").WasmInitSource>} defaultSourceProvider
 * @param {(() => import("./types.js").WasmSyncInitSource) | null} defaultSyncSourceProvider
 */
export function createEntrypoint(defaultSourceProvider, defaultSyncSourceProvider) {
  /** @param {import("./types.js").WasmInitSource} [source] */
  async function init(source) {
    await initWasmAsync(defaultSourceProvider, source);
  }

  /** @param {import("./types.js").WasmSyncInitSource} [source] */
  function initSync(source) {
    if (source !== undefined) {
      initWasmSync(source);
      return;
    }
    if (defaultSyncSourceProvider !== null) {
      initWasmSync(defaultSyncSourceProvider());
      return;
    }
    throw new HdkWasmError(
      "INVALID_INPUT",
      "initSync in browser mode requires an explicit BufferSource or WebAssembly.Module",
    );
  }

  /** @param {import("./types.js").WasmInitSource} [source] */
  async function createVerifier(source) {
    await init(source);
    return syncVerifier;
  }

  /** @param {import("./types.js").WasmSyncInitSource} [source] */
  function createVerifierSync(source) {
    initSync(source);
    return syncVerifier;
  }

  /**
   * @param {Uint8Array} offerFrame
   * @param {import("./types.js").DigestInput} [approvedOfferId]
   */
  async function verifyOffer(offerFrame, approvedOfferId) {
    await init();
    return syncVerifier.verifyOffer(offerFrame, approvedOfferId);
  }

  /**
   * @param {Uint8Array} offerFrame
   * @param {Uint8Array} acceptFrame
   * @param {import("./types.js").DigestInput} approvedOfferId
   */
  async function verifyAccept(offerFrame, acceptFrame, approvedOfferId) {
    await init();
    return syncVerifier.verifyAccept(offerFrame, acceptFrame, approvedOfferId);
  }

  /**
   * @param {Uint8Array} offerFrame
   * @param {Uint8Array} acceptFrame
   * @param {Uint8Array} signFrame
   * @param {import("./types.js").DigestInput} approvedOfferId
   */
  async function verifySign(offerFrame, acceptFrame, signFrame, approvedOfferId) {
    await init();
    return syncVerifier.verifySign(offerFrame, acceptFrame, signFrame, approvedOfferId);
  }

  /**
   * @param {Uint8Array} archiveFrame
   * @param {import("./types.js").DigestInput} approvedOfferId
   */
  async function verifyArchive(archiveFrame, approvedOfferId) {
    await init();
    return syncVerifier.verifyArchive(archiveFrame, approvedOfferId);
  }

  /**
   * @param {Uint8Array} archiveFrame
   * @param {import("./types.js").DigestInput} approvedOfferId
   * @param {Uint8Array} ackFrame
   */
  async function verifyBackupAck(archiveFrame, approvedOfferId, ackFrame) {
    await init();
    return syncVerifier.verifyBackupAck(archiveFrame, approvedOfferId, ackFrame);
  }

  /**
   * @param {Uint8Array} archiveFrame
   * @param {import("./types.js").DigestInput} approvedOfferId
   * @param {Uint8Array} ackAFrame
   * @param {Uint8Array} ackBFrame
   */
  async function verifyBackupAcks(archiveFrame, approvedOfferId, ackAFrame, ackBFrame) {
    await init();
    return syncVerifier.verifyBackupAcks(archiveFrame, approvedOfferId, ackAFrame, ackBFrame);
  }

  /**
   * @param {Uint8Array} archiveFrame
   * @param {import("./types.js").DigestInput} approvedOfferId
   * @param {import("./types.js").RecoveryAnchor} expectedAnchor
   */
  async function restoreContract(archiveFrame, approvedOfferId, expectedAnchor) {
    await init();
    return syncVerifier.restoreContract(archiveFrame, approvedOfferId, expectedAnchor);
  }

  /**
   * @param {Uint8Array} archiveFrame
   * @param {import("./types.js").DigestInput} approvedOfferId
   * @param {import("./types.js").RecoveryAnchor} expectedAnchor
   * @param {import("./types.js").ReceiptJsonInput} receiptJson
   */
  async function settleContract(archiveFrame, approvedOfferId, expectedAnchor, receiptJson) {
    await init();
    return syncVerifier.settleContract(archiveFrame, approvedOfferId, expectedAnchor, receiptJson);
  }

  /**
   * @param {Uint8Array} bundleBytes
   * @param {import("./types.js").DigestInput} approvedOfferId
   * @param {import("./types.js").RecoveryBundleAnchor} expectedAnchor
   */
  async function verifyRecoveryBundle(bundleBytes, approvedOfferId, expectedAnchor) {
    await init();
    return syncVerifier.verifyRecoveryBundle(bundleBytes, approvedOfferId, expectedAnchor);
  }

  /**
   * @param {Uint8Array} bundleBytes
   * @param {import("./types.js").DigestInput} approvedOfferId
   * @param {import("./types.js").RecoveryBundleAnchor} expectedAnchor
   * @param {import("./types.js").ReceiptJsonInput} receiptJson
   */
  async function settleRecoveryBundle(bundleBytes, approvedOfferId, expectedAnchor, receiptJson) {
    await init();
    return syncVerifier.settleRecoveryBundle(
      bundleBytes,
      approvedOfferId,
      expectedAnchor,
      receiptJson,
    );
  }

  /**
   * @param {Uint8Array} archiveFrame
   * @param {import("./types.js").DigestInput} approvedOfferId
   * @param {import("./types.js").RecoveryAnchor} expectedAnchor
   * @param {import("./types.js").TransactionInput} spendTx
   * @param {import("./types.js").SuccessorArchiveInput} [successor]
   */
  async function identifySpend(archiveFrame, approvedOfferId, expectedAnchor, spendTx, successor) {
    await init();
    return syncVerifier.identifySpend(
      archiveFrame,
      approvedOfferId,
      expectedAnchor,
      spendTx,
      successor,
    );
  }

  /**
   * @param {Uint8Array} archiveFrame
   * @param {import("./types.js").DigestInput} approvedOfferId
   * @param {import("./types.js").RecoveryAnchor} expectedAnchor
   * @param {import("./types.js").CooperativeCloseProposal} proposal
   * @param {import("./types.js").TransactionInput} signedTx
   */
  async function verifyCooperativeClose(
    archiveFrame,
    approvedOfferId,
    expectedAnchor,
    proposal,
    signedTx,
  ) {
    await init();
    return syncVerifier.verifyCooperativeClose(
      archiveFrame,
      approvedOfferId,
      expectedAnchor,
      proposal,
      signedTx,
    );
  }

  /**
   * @param {Uint8Array} archiveFrame
   * @param {import("./types.js").DigestInput} approvedOfferId
   * @param {import("./types.js").RecoveryAnchor} expectedAnchor
   * @param {import("./types.js").LenderPreapproval} handoff
   */
  async function verifyLenderPreapproval(archiveFrame, approvedOfferId, expectedAnchor, handoff) {
    await init();
    return syncVerifier.verifyLenderPreapproval(archiveFrame, approvedOfferId, expectedAnchor, handoff);
  }

  /**
   * @param {Uint8Array} claimBytes
   * @param {import("./types.js").DigestInput} expectedClaimSha256
   * @param {import("./types.js").RecoveryAnchor} expectedAnchor
   */
  async function verifyClaim(claimBytes, expectedClaimSha256, expectedAnchor) {
    await init();
    return syncVerifier.verifyClaim(claimBytes, expectedClaimSha256, expectedAnchor);
  }

  /**
   * @param {Uint8Array} claimBytes
   * @param {import("./types.js").DigestInput} expectedClaimSha256
   * @param {import("./types.js").RecoveryAnchor} expectedAnchor
   * @param {import("./types.js").ReceiptJsonInput} receiptJson
   */
  async function settleClaim(claimBytes, expectedClaimSha256, expectedAnchor, receiptJson) {
    await init();
    return syncVerifier.settleClaim(claimBytes, expectedClaimSha256, expectedAnchor, receiptJson);
  }

  /**
   * @param {Uint8Array} archiveFrame
   * @param {import("./types.js").DigestInput} approvedOfferId
   * @param {import("./types.js").TransactionInput} signedFundingTx
   * @param {readonly import("./types.js").AnchoredContractInput[]} [predecessors]
   */
  async function verifySignedFunding(archiveFrame, approvedOfferId, signedFundingTx, predecessors) {
    await init();
    return syncVerifier.verifySignedFunding(
      archiveFrame,
      approvedOfferId,
      signedFundingTx,
      predecessors,
    );
  }

  /** @param {import("./types.js").TransactionInput} fundingTx */
  async function inspectFundingTx(fundingTx) {
    await init();
    return syncVerifier.inspectFundingTx(fundingTx);
  }

  /** @param {string} scriptPubkeyHex */
  async function regtestAddress(scriptPubkeyHex) {
    await init();
    return syncVerifier.regtestAddress(scriptPubkeyHex);
  }

  /** @param {string} address */
  async function regtestScript(address) {
    await init();
    return syncVerifier.regtestScript(address);
  }

  return {
    WASM_URL,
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
  };
}
