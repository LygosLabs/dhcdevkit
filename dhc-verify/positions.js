// Dedicated review modes have different required trust anchors. Keep the
// ordinary HDK options out so a requested check can never be silently ignored.
import { checkContractProfile, parseTarget, targetReport } from "./target.js";
import { readRecord } from "./json.js";
import { hexFile } from "./evidence.js";

export const LADDER_LIMIT = 32 * 1024 * 1024;
export const positionModes = {
  ladder: ["ladder", "policy", "observed", "vout"],
  disjoint: ["disjoint", "policy", "parent", "parent-policy"],
};

export function reviewPosition(verifier, input) {
  const mode = input.ladder ? "ladder" : "disjoint";
  for (const field of positionModes[mode])
    if (!input[field]) throw new Error("Missing " + field + " for " + mode + " review.");
  const target = parseTarget(input.target);
  const result = verifyAgreement(verifier, input, mode);
  if (target) {
    // Disjoint verification already requires equal profiles for both agreements.
    checkContractProfile(target, result.profile, mode);
    result.target = targetReport(target, mode === "disjoint" ? 1 : 0, false);
  }
  return result;
}

function verifyAgreement(verifier, input, mode) {
  // Reject ambiguous references, including duplicate buyer names.
  readRecord(input.policy);
  if (mode === "disjoint") {
    readRecord(input["parent-policy"]);
    return verifier.reviewDisjoint(
      input.parent, input["parent-policy"], input.disjoint, input.policy,
    );
  }
  if (!/^(0|[1-9][0-9]{0,9})$/.test(input.vout)) throw new Error("Invalid output index.");
  return verifier.reviewLadder(
    input.ladder, input.policy, hexFile(input.observed, "funding"), Number(input.vout),
    input.spend?.map(s => hexFile(s, "spend")),
  );
}

export function positionSummary(r) {
  const dest = o => o.sats + " sats → " + o.script;
  const lines = [
    "Signed " + r.kind + " agreement matches the supplied references.",
    "Oracle " + r.oracle, r.outpoint + " · " + dest(r.funding),
  ];
  if (r.target) lines.push("Target " + r.target.name + " · agreement profile only");
  if (r.kind === "ladder") {
    lines.push(r.delivery.mode === "fixed"
      ? "Fixed payment of " + r.delivery.netSats + " sats to the winning script"
      : "Registered winner signs and chooses a destination and fee");
    for (const [buyer, target] of Object.entries(r.delivery.buyers)) lines.push(buyer + " · " + target);
    for (const s of r.stages)
      lines.push("Step " + (s.step + 1) + " · repay " + s.repayment.sats +
        " or split " + s.sold.sats + " · " + (s.continuation?.sats ?? "0") + " sats remain");
    if (r.history.length)
      lines.push(r.remainingSats + " sats still locked in supplied history · " +
        r.uncollected.length + " lots without a collection");
    for (const {spend, txid} of r.history)
      lines.push(txid + " · " + spend.kind + " " + (spend.step + 1) + " " + (spend.buyer ?? ""));
  } else {
    lines.push("Previous output " + r.parentOutpoint);
    for (const x of r.rows) lines.push(x.row + " · " + x.outputs.map(dest).join(" + "));
  }
  return [...lines, r.limits].join("\n");
}
