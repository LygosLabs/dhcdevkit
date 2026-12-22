const sats = (s) => BigInt(s).toLocaleString("en-US") + " sats";

export function lockDescription(value) {
  if (value === 0) return "Immediate";
  if (value < 500000000) return "Block " + value;
  return "Median time past > " + value + " (" + new Date(value * 1000).toISOString() + ")";
}

export function refundDescription(value) {
  return value < 500000000 ? "Timeout at height " + value : "Refund · " + lockDescription(value);
}

export function overview({ actual, evidence, signatures, target }) {
  const { lockedSats, exitFeeSats, exits, threshold, oracleKeys } = actual;
  const timeout = exits.find((e) => e.kind === "timeout");
  const net = BigInt(lockedSats) - BigInt(exitFeeSats);
  const split = exits.filter((e) => e.outputs.length > 1).length;
  const a = evidence.announcements;
  const { backups } = evidence;
  return [
    ...(target
      ? [
          [
            "Target",
            target.name +
              " (" +
              target.requiredProfile +
              " / " +
              target.requiredLeafVersion +
              " only · bare script roots unverified)",
          ],
        ]
      : []),
    ["Collateral", sats(lockedSats) + " locked · " + sats(exitFeeSats) + " exit fee"],
    ["Net payout", sats(net) + " across the winning outputs"],
    ["Possible exits", exits.length + " total · " + split + " with multiple outputs"],
    ...(actual.dlc
      ? [
          ["Previous DLC", actual.dlc.contract_id],
          ["DLC collateral", actual.funding.inputs[0].outpoint],
          ["Original transaction", evidence.dlcFunding ? "Output matched" : "No transaction supplied"],
          ...actual.dlc.keys.map((k, i) => ["DLC funding key " + (i + 1), k]),
        ]
      : []),
    ...(timeout?.lockTime >= 500000000
      ? [["Oracle exits", lockDescription(exits[0].lockTime)], ["Refund", lockDescription(timeout.lockTime)]]
      : [["Timeout", timeout ? lockDescription(timeout.lockTime) : "No timeout exit"]]),
    ["Oracle threshold", threshold + " of " + oracleKeys.length],
    ["Separate announcements", a ? a.matched + " matched via " + a.source : "None supplied"],
    [
      "Verified participant signatures",
      [signatures.borrower, signatures.lender].filter(Boolean).length + " of 2",
    ],
    ["Backup acknowledgments", [backups.borrower, backups.lender].filter(Boolean).length + " of 2"],
  ];
}

// Keep control characters and bidirectional text out of the terminal.
export function quoteLabel(label) {
  return JSON.stringify(label).replace(
    /[\u007f-\uffff]/g,
    (c) => "\\u" + c.charCodeAt(0).toString(16).padStart(4, "0"),
  );
}

export function summarize(r) {
  const { actual, evidence, addresses } = r;
  const lines = ["DHC Verify · " + r.verdict.toUpperCase() + " · " + r.stage];
  for (const [name, keys] of [
    ["Mismatched", r.mismatches],
    ["Missing", r.missing],
    ["No separate reference", r.unreferenced.filter((k) => !r.missing.includes(k))],
  ])
    if (keys.length) lines.push(name + "  " + keys.join(", "));
  for (const [name, value] of overview(r)) lines.push(name + "  " + value);
  lines.push("Offer  " + actual.offerId, "Event  " + actual.eventId);
  actual.oracleKeys.forEach((key, i) => lines.push("Oracle " + (i + 1) + "  " + key));
  lines.push("Collateral outpoint  " + r.collateralOutpoint);
  for (const e of actual.exits) {
    lines.push(e.kind === "timeout" ? refundDescription(e.lockTime) : quoteLabel(e.label));
    for (const o of e.outputs)
      lines.push("  " + sats(o.sats) + " → " + (addresses[o.script] || o.script));
  }
  if (evidence.funding)
    lines.push(
      "Funding witnesses  " + (evidence.funding.witnessesVerified ? "Verified" : "Unchecked"),
    );
  if (evidence.settlement) lines.push("Settlement  " + evidence.settlement.txid);
  return [...lines, r.limits].join("\n");
}
