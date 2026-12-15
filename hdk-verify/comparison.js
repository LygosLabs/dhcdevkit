// Work only on already authenticated public contract data. The policy and any
// requested recipient are supplied independently, never learned from a report.
const MAX_DETAILS = 24;
function scalar(value) {
  if (value === undefined) return "(missing)";
  if (Array.isArray(value)) return "[array of " + value.length + "]";
  if (value !== null && typeof value === "object") return "{object}";
  return value;
}

// Array indices are transaction positions, including change and split payouts.
// Bound the digest shown in the UI. Full records are preserved in report JSON.
export function compare(policy, actual, checked) {
  const mismatches = [],
    details = [];
  let count = 0;
  function visit(a, b, path) {
    if (a === b) return;
    if (Array.isArray(a) && Array.isArray(b)) {
      for (let i = 0; i < Math.max(a.length, b.length); ++i) visit(a[i], b[i], path + "[" + i + "]");
      return;
    }
    if (
      a &&
      b &&
      typeof a === "object" &&
      typeof b === "object" &&
      !Array.isArray(a) &&
      !Array.isArray(b)
    ) {
      for (const k of new Set([...Object.keys(a), ...Object.keys(b)])) {
        const next = /^[a-zA-Z][a-zA-Z0-9]*$/.test(k) ? "." + k : "[" + JSON.stringify(k) + "]";
        visit(
          Object.hasOwn(a, k) ? a[k] : undefined,
          Object.hasOwn(b, k) ? b[k] : undefined,
          path + next,
        );
      }
      return;
    }
    ++count;
    if (details.length < MAX_DETAILS) details.push({ path, expected: scalar(a), actual: scalar(b) });
  }
  for (const key of checked) {
    const start = count;
    visit(policy[key], actual[key], key);
    if (count !== start) mismatches.push(key);
  }
  return { mismatches, differences: { count, details } };
}

export function destinations(verifier, actual, collateralScript, settlement, options) {
  // Network-ambiguous Base58 encodings are for display only. Strict comparison
  // accepts regtest witness addresses after rust-bitcoin decodes the checksum.
  const addresses = Object.create(null);
  const record = (script) => {
    if (script && !Object.hasOwn(addresses, script))
      addresses[script] = verifier.regtestAddress(script);
  };
  record(collateralScript);
  for (const c of [...actual.funding.inputs, ...actual.funding.change, ...(settlement?.outputs ?? [])])
    record(c.script);
  for (const exit of actual.exits) for (const out of exit.outputs) record(out.script);
  const { address, outcome, payoutSats } = options;
  if (address === undefined) {
    if (outcome !== undefined || payoutSats !== undefined)
      throw new Error("Supply a regtest payout address for the selected outcome or amount.");
    return { addresses, payoutCheck: null };
  }
  if (typeof outcome !== "undefined" && (typeof outcome !== "string" || !outcome))
    throw new Error("Expected a nonempty payout outcome label.");
  if (
    payoutSats !== undefined &&
    (typeof payoutSats !== "string" ||
      !/^[1-9][0-9]{0,15}$/.test(payoutSats) ||
      BigInt(payoutSats) > 2100000000000000n)
  )
    throw new Error("Expected a positive decimal payout amount in sats.");
  const script = verifier.regtestScript(address);
  const matches = [];
  for (const [i, exit] of actual.exits.entries()) {
    if (outcome !== undefined && outcome !== exit.label) continue;
    for (const [index, out] of exit.outputs.entries()) {
      if (out.script !== script || (payoutSats !== undefined && out.sats !== payoutSats)) continue;
      matches.push({
        exit: i,
        label: exit.label,
        output: index,
        sats: out.sats,
        kind: exit.kind,
        lockTime: exit.lockTime,
      });
    }
  }
  return {
    addresses,
    payoutCheck: {
      address: verifier.regtestAddress(script),
      script,
      outcome: outcome ?? null,
      payoutSats: payoutSats ?? null,
      matched: matches.length > 0,
      matches,
    },
  };
}
