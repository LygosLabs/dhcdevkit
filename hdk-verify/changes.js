// These are descriptive deltas, never automatic approval of a successor.
// Caller checks the predecessor archive, local pin, funding anchor and link
// through verifySignedFunding or verifyLenderPreapproval before entering here.
import { decodeArchive, encodeFrame } from "../hdk-js/dist/index.js";

function same(a, b) {
  return a.length === b.length && a.every((item, i) => item === b[i]);
}

function compareMenu(previous, next) {
  // The timeout uses a null label. A named exit literally called "timeout"
  // must keep a separate identity. Numeric labels are exact binary prefixes.
  const before = new Map(previous.exits.map((exit) => [exit.label, exit]));
  const added = [],
    changed = [];
  for (const exit of next.exits) {
    const old = before.get(exit.label);
    if (!old) {
      added.push(exit.label);
      continue;
    }
    before.delete(exit.label);
    const scripts = (outputs) => outputs.map((o) => o.scriptPubkeyHex);
    const amounts = (outputs) => outputs.map((o) => String(o.valueSats));
    const destinationsChanged = !same(scripts(old.outputs), scripts(exit.outputs));
    const amountsChanged = !same(amounts(old.outputs), amounts(exit.outputs));
    if (destinationsChanged || amountsChanged || old.lockTime !== exit.lockTime)
      changed.push({
        label: exit.label,
        destinationsChanged,
        amountsChanged,
        lockTimeChanged: old.lockTime !== exit.lockTime,
      });
  }
  return { added, removed: [...before.keys()], changed };
}

export async function describeUpdate(verifier, predecessors, next, evidence) {
  if (!predecessors.length) return null;
  const prior = [];
  let total = 0n;
  for (const { archiveFrame, approvedOfferId } of predecessors) {
    const { offer } = await decodeArchive(archiveFrame, approvedOfferId);
    const old = verifier.verifyOffer(await encodeFrame("offer", offer), approvedOfferId);
    const input =
      evidence.funding?.inputs?.find((i) => i.predecessorOfferId === old.offerId)?.index ??
      (evidence.lenderPreapproval?.previousOfferId === old.offerId
        ? evidence.lenderPreapproval.predecessorInput
        : undefined);
    if (input === undefined) throw new Error("An earlier contract was not linked to the update.");
    total += old.lockedSats;
    const changedSignerKeys = [];
    for (const role of ["borrower", "lender"])
      for (const key of ["exits", "joint"]) {
        if (old.parties[role][key] !== next.parties[role][key])
          changedSignerKeys.push(role + "." + key);
      }
    prior.push({
      input,
      offerId: old.offerId,
      lockedSats: String(old.lockedSats),
      exitFeeSats: String(old.exitFeeSats),
      eventId: old.eventId,
      eventChanged: old.eventId !== next.eventId,
      profile: old.profile,
      oracleKeys: old.oraclePolicy.oracleKeys,
      oracleKeysChanged: !same(old.oraclePolicy.oracleKeys, next.oraclePolicy.oracleKeys),
      threshold: old.oraclePolicy.threshold,
      bits: old.oraclePolicy.bits,
      changedSignerKeys,
      menu: compareMenu(old, next),
    });
  }
  prior.sort((a, b) => a.input - b.input);
  return {
    prior,
    previousSats: String(total),
    nextSats: String(next.lockedSats),
    collateralDeltaSats: String(next.lockedSats - total),
  };
}
