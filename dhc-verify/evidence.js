// Evidence supplied after the two exit signature batches. Keep the checks
// independent so a signed transaction can be inspected even if an ack was lost.
import {
  MAX_FRAME_SIZE,
  decodeAccept,
  decodeArchive,
  decodeSign,
  encodeFrame,
  hexToBytes,
  parseCanonicalFundingTx,
} from "../hdk-js/dist/index.js";

import { describeUpdate } from "./changes.js";
import { readRecord } from "./json.js";
import { checkContractProfile, checkFundingWitnesses } from "./target.js";

function check(condition, error) {
  if (!condition) throw new Error(error);
}

const text = new TextDecoder("utf-8", { fatal: true });
export function hexFile(bytes, name) {
  check(bytes instanceof Uint8Array && bytes.length <= MAX_FRAME_SIZE, "Expected a " + name + " file.");
  const value = text.decode(bytes).trim();
  check(
    value.length > 0 && value.length % 2 === 0 && /^[a-f0-9]+$/.test(value),
    "Expected lowercase hex in " + name + ".",
  );
  return value;
}

// Both clients use the same file interface. All inputs are bytes so no
// path, network or filesystem access is needed here.
function previousContract({ archive, id, funding }) {
  const approvedOfferId = hexFile(id, "previous approval");
  check(approvedOfferId.length === 64, "A previous offer ID must be 32 bytes.");
  return {
    archiveFrame: archive,
    approvedOfferId,
    expectedAnchor: { fundingTx: hexFile(funding, "previous funding transaction") },
  };
}

function summary(tx) {
  return { txid: tx.txid, wtxid: tx.wtxid, weight: tx.weight, vbytes: tx.vbytes };
}

function closeProposal(bytes) {
  // Use the exact independent hdk-peer close-draft input schema.
  const p = readRecord(bytes);
  check(
    p &&
      Object.keys(p).length === 2 &&
      Array.isArray(p.outputs) &&
      p.outputs.length &&
      Number.isSafeInteger(p.fee_sats) &&
      p.fee_sats >= 0,
    "Invalid cooperative close proposal.",
  );
  const outputs = p.outputs.map((o) => {
    check(
      o &&
        Object.keys(o).length === 2 &&
        Number.isSafeInteger(o.value) &&
        o.value > 0 &&
        typeof o.script_pubkey === "string" &&
        /^(?:[a-f0-9]{2})+$/.test(o.script_pubkey),
      "Invalid cooperative close output.",
    );
    return { valueSats: o.value, scriptPubkeyHex: o.script_pubkey };
  });
  return { feeSats: p.fee_sats, outputs };
}

function interval(range) {
  return range ? { first: String(range.first), last: String(range.last) } : null;
}
function publicOutputs(outputs) {
  return outputs.map((o) => ({ sats: String(o.valueSats), script: o.scriptPubkeyHex }));
}

// A transaction ID binds outputs, not the actual branch taken. Always verify
// the witnessed script path before identifying any oracle or joint spend.
function identify(verifier, archive, verifiedOffer, fundingTx, spend, close) {
  const raw = hexFile(spend, "observed spend");
  const id = verifiedOffer.offerId;
  if (close) {
    const joint = verifier.verifyCooperativeClose(
      archive,
      id,
      { fundingTx },
      closeProposal(close),
      raw,
    );
    return {
      ...summary(joint),
      kind: "cooperative",
      receiptKind: null,
      label: null,
      oracleIndices: [],
      lockTime: joint.lockTime,
      feeSats: String(joint.feeSats),
      exactTransactionChecked: true,
      source: "witness",
      numericInterval: null,
      outputs: publicOutputs(joint.outputs),
    };
  }
  const observed = verifier.identifySpend(archive, id, { fundingTx }, raw);
  const branch = observed.spend;
  const label =
    branch.kind === "numeric" ? branch.prefix : branch.kind === "outcome" ? branch.label : null;
  const exit = verifiedOffer.exits.find((e) =>
    branch.kind === "timeout" ? e.kind === "timeout" : e.kind === "outcome" && e.label === label,
  );
  check(exit && exit.unsignedTxid === observed.spendTxid, "Spend does not match a verified exit.");
  const body = verifier.inspectFundingTx(raw);
  check(body.wtxid === observed.spendWtxid, "Witness does not match the identified spend.");
  return {
    ...summary(body),
    kind: branch.kind,
    receiptKind: null,
    label,
    oracleIndices: branch.oracles ?? [],
    numericInterval: interval(branch.kind === "numeric" ? branch : null),
    lockTime: exit.lockTime,
    feeSats: String(verifiedOffer.exitFeeSats),
    exactTransactionChecked: true,
    source: "witness",
    outputs: publicOutputs(exit.outputs),
  };
}

export async function inspectEvidence(verifier, transcript, options) {
  const { offer, accept, sign, acks, id, contract } = transcript;
  const {
    previous = [],
    lenderPsbt,
    funding,
    observed,
    receipt,
    exit,
    spend,
    close,
    requireBackups = false,
    target = null,
  } = options;
  const needArchive =
    acks.length ||
    previous.length ||
    lenderPsbt ||
    funding ||
    observed ||
    receipt ||
    exit ||
    spend ||
    close;
  check(
    contract || !needArchive,
    "Supply the signed archive or all three messages before checking additional evidence.",
  );
  check(!(funding && observed), "Choose signed funding verification or transaction body comparison.");
  check(
    !previous.length || funding || lenderPsbt,
    "Previous contracts require signed funding or a lender PSBT.",
  );
  check(
    !lenderPsbt || (previous.length === 1 && acks.length === 2),
    "A lender PSBT requires exactly one previous contract and both successor acknowledgments.",
  );
  check(!receipt || funding || observed, "Supply a funding transaction with the receipt.");
  check(!exit || receipt, "A proposed exit requires its oracle receipt or timeout record.");

  check(!spend || funding || observed, "Supply a funding transaction with an observed spend.");
  check(!spend || (!receipt && !exit), "Check a receipt or identify a witnessed spend separately.");
  check(!close || spend, "An independent close proposal requires a witnessed spend.");
  let archive = transcript.archive;
  if (needArchive && !archive) {
    archive = await encodeFrame("archive", {
      offer,
      accept: await decodeAccept(accept, id),
      sign: await decodeSign(sign, id),
    });
  }
  const roles = [];
  if (acks.length === 2) {
    verifier.verifyBackupAcks(archive, id, ...acks);
    roles.push("borrower", "lender");
  } else if (acks.length === 1) {
    roles.push(verifier.verifyBackupAck(archive, id, acks[0]).role);
  }
  const evidence = {
    archiveSha256: contract?.archiveSha256 ?? null,
    backups: {
      borrower: roles.includes("borrower"),
      lender: roles.includes("lender"),
      required: Boolean(offer.dlc) || requireBackups || roles.length > 0,
    },
    lenderPreapproval: null,
    funding: null,
    settlement: null,
    chainChecked: false,
  };
  if (options.dlcFunding) {
    check(offer.dlc, "A previous DLC funding transaction requires a DLC upgrade.");
    const previousTx = await parseCanonicalFundingTx(
      hexToBytes(hexFile(options.dlcFunding, "DLC funding transaction")),
    );
    const coin = offer.funding.inputs[0];
    const [txid, index] = coin.outpoint.split(":");
    const output = previousTx.outputs[Number(index)];
    check(
      previousTx.txid === txid && output &&
        output.value === coin.output.value && output.script_pubkey === coin.output.script_pubkey,
      "The original DLC transaction does not match the agreed outpoint, amount and script.",
    );
    evidence.dlcFunding = {
      outpoint: coin.outpoint,
      sats: String(output.value),
      script: output.script_pubkey,
      originalSignaturesVerified: false,
    };
  }
  const predecessors = previous.map(previousContract);
  if (target) {
    for (const old of predecessors) {
      const { offer: oldOffer } = await decodeArchive(old.archiveFrame, old.approvedOfferId);
      const oldVerified = verifier.verifyOffer(
        await encodeFrame("offer", oldOffer),
        old.approvedOfferId,
      );
      checkContractProfile(
        target,
        oldVerified.profile,
        "predecessor contract " + old.approvedOfferId,
      );
      await checkFundingWitnesses(
        target,
        old.expectedAnchor.fundingTx,
        oldVerified.fundingTxid,
        oldOffer,
        "predecessor " + old.approvedOfferId + " funding",
      );
    }
  }
  if (lenderPsbt) {
    const old = predecessors[0];
    const result = verifier.verifyLenderPreapproval(
      old.archiveFrame,
      old.approvedOfferId,
      old.expectedAnchor,
      { archiveFrame: archive, approvedOfferId: id, backupAcks: acks, lenderPsbt },
    );
    evidence.lenderPreapproval = {
      previousOfferId: result.previousOfferId,
      predecessorInput: result.predecessorInput,
      collateralDeltaSats: String(result.collateralDeltaSats),
      feeSats: String(result.feeSats),
      estimatedVbytes: result.estimatedVbytes,
    };
  }
  if (funding || observed) {
    const fundingTx = hexFile(funding ?? observed, "funding transaction");
    await checkFundingWitnesses(target, fundingTx, contract.fundingTxid, offer, "funding");
    if (funding) {
      check(
        offer.funding != null,
        "A compact offer lacks the prevouts needed to verify wallet signatures. Use body comparison explicitly.",
      );
      const signed = verifier.verifySignedFunding(archive, id, fundingTx, predecessors);
      evidence.funding = {
        ...summary(signed),
        witnessesVerified: true,
        feeSats: String(signed.feeSats),
        inputs: signed.inputs.map(({ index, kind, outpoint, predecessorOfferId }) => ({
          index,
          kind,
          outpoint,
          predecessorOfferId,
        })),
      };
    } else {
      const body = verifier.inspectFundingTx(fundingTx);
      verifier.restoreContract(archive, id, { fundingTx });
      check(
        body.txid === contract.fundingTxid,
        "Funding transaction differs from the signed contract.",
      );
      evidence.funding = { ...summary(body), witnessesVerified: false };
    }
    if (spend)
      evidence.settlement = identify(
        verifier,
        archive,
        transcript.verifiedOffer,
        fundingTx,
        spend,
        close,
      );
    if (receipt) {
      const result = verifier.settleContract(archive, id, { fundingTx }, receipt);
      if (exit)
        check(
          result.txHex === hexFile(exit, "settlement transaction"),
          "Settlement transaction differs from the exact receipt, including its witness.",
        );
      evidence.settlement = {
        ...summary(result),
        source: "receipt",
        numericInterval: interval(result.numericInterval),
        kind: ["event", "quorum"].includes(result.receiptKind) ? "outcome" : result.receiptKind,
        receiptKind: result.receiptKind,
        label: result.outcomeLabel,
        oracleIndices: result.matchedOracles,
        lockTime: result.lockTime,
        feeSats: String(result.feeSats),
        exactTransactionChecked: Boolean(exit),
        outputs: publicOutputs(result.outputs),
      };
    }
  }
  evidence.update = await describeUpdate(verifier, predecessors, transcript.verifiedOffer, evidence);
  return evidence;
}
