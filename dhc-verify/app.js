import { reviewPosition, LADDER_LIMIT } from "./positions.js";
import { createVerifierSync } from "../hdk-wasm/dist/browser.js";
import {
  review,
  MAX_FRAME_SIZE,
  MAX_EXCHANGE_TRANSCRIPT_SIZE,
  PINS_LIMIT,
  required,
} from "./verify.js";

import { overview, quoteLabel, refundDescription } from "./summary.js";
import { stages, bytes, walkthrough, ladderSteps, positionSample } from "./walkthrough.js";

const el = (id) => document.getElementById(id);
const status = el("status"),
  report = el("report");
const names = {
  oracleKeys: "Oracle keys",
  threshold: "Oracle threshold",
  eventId: "Event ID",
  offerId: "Approved offer ID",
  lockedSats: "Collateral",
  exitFeeSats: "Exit fee",
  parties: "Participant keys",
  funding: "Funding plan",
  dlc: "Previous DLC and funding keys",
  exits: "Payouts and locktimes",
  bits: "Numeric bit width",
  profile: "Profile",
  payout: "Requested payout",
};
const sats = (s) => BigInt(s).toLocaleString("en-US") + " sats";
let verifier,
  revision = 0;

function node(tag, text, parent, cls) {
  const n = document.createElement(tag);
  if (text != null) n.textContent = text;
  if (cls) n.className = cls;
  parent.appendChild(n);
  return n;
}
function section(title) {
  const s = node("section", null, report);
  node("h2", title, s);
  return s;
}
function row(parent, title, value, cls) {
  const list = node("dl", null, parent);
  node("dt", title, list);
  node("dd", value, list, cls);
}
function show(kind, message) {
  status.setAttribute("data-kind", kind);
  status.textContent = message;
  report.textContent = "";
}
function invalidate() {
  ++revision;
  el("manual").hidden = el("policy").files.length > 0;
  show("idle", "Verify to review the current files and expectations.");
}
function showWalkthrough(step, steps, label, select) {
  node(
    "p",
    "Step " + (step + 1) + " of " + steps.length + " · " + steps[step][1],
    status,
    "walk-instructions",
  );
  const controls = node("div", null, status, "steps");
  controls.setAttribute("role", "group");
  controls.setAttribute("aria-label", label);
  steps.forEach(([title], i) => {
    const btn = node("button", i + 1 + " " + title, controls);
    btn.type = "button";
    btn.id = "step-" + i;
    if (i === step) btn.setAttribute("aria-current", "step");
    btn.onclick = () => select(i);
  });
}

function destination(addresses, script) {
  const address = addresses[script];
  if (!address) return script;
  const note = address.startsWith("bcrt1") ? "" : " (shared test network encoding)";
  return address + note + "\n" + script;
}

function payoutReview(check) {
  if (!check) return;
  const part = section("Requested payout");
  row(part, "Address", check.address);
  if (check.outcome !== null) row(part, "Selected outcome", quoteLabel(check.outcome));
  if (check.payoutSats !== null) row(part, "Required amount", sats(check.payoutSats));
  if (!check.matched)
    return node("p", "No pre-signed exit output matches this request.", part, "bad");
  node(
    "p",
    check.matches.length +
      " matching output(s) in the pre-signed menu. Check the settlement separately to see which path was taken.",
    part,
    "good",
  );
  for (const match of check.matches.slice(0, 24)) {
    const name =
      match.label === null ? refundDescription(match.lockTime) : quoteLabel(match.label);
    row(part, name + " · output " + match.output, sats(match.sats));
  }
  if (check.matches.length > 24)
    node("p", "Showing the first 24 matches. All matching exits are marked below.", part);
}

function renderDifferences(r) {
  if (!r.differences.count) return;
  const { count, details } = r.differences;
  const box = section("Where the terms differ");
  node(
    "p",
    "Showing " + details.length + " of " + count + " differences. Positions start at zero.",
    box,
  );
  for (const item of details) {
    const index = /^exits\[(\d+)\]/.exec(item.path)?.[1];
    const label = index !== undefined && r.actual.exits[index]?.label;
    const name = quoteLabel(item.path).slice(1, -1) + (label ? " · " + quoteLabel(label) : "");
    row(
      box,
      name,
      "Expected " + quoteLabel(item.expected) + "\nReceived " + quoteLabel(item.actual),
      "bad",
    );
  }
}

function renderUpdate({ prior, previousSats, nextSats, collateralDeltaSats }, actual) {
  const box = section("Changes from the previous agreement");
  row(
    box,
    "Total locked collateral",
    sats(previousSats) +
      " → " +
      sats(nextSats) +
      " (" +
      (BigInt(collateralDeltaSats) > 0n ? "+" : "") +
      sats(collateralDeltaSats) +
      ")",
  );
  const labels = (values) =>
    values.map((x) => (x === null ? "refund" : quoteLabel(x))).join(", ");
  for (const p of prior) {
    row(box, "Previous contract · input " + p.input + " · " + sats(p.lockedSats), p.offerId);
    row(
      box,
      "Oracle keys",
      p.oracleKeysChanged
        ? "Changed. Verify the new keys independently. Previously " + p.oracleKeys.join(", ")
        : "Unchanged, including order",
      p.oracleKeysChanged ? "bad" : "",
    );
    row(box, "Required votes", p.threshold + " → " + actual.threshold);
    row(
      box,
      "Event ID",
      p.eventChanged
        ? "New event. Previously " + p.eventId
        : "Same event. Check opening reuse before signing.",
      p.eventChanged ? "" : "bad",
    );
    row(box, "Exit fee", sats(p.exitFeeSats) + " → " + sats(actual.exitFeeSats));
    row(box, "Script profile", p.profile + " → " + actual.profile);
    row(
      box,
      "Measurement",
      (p.bits === null ? "Named" : p.bits + " bits") +
        " → " +
        (actual.bits === null ? "Named" : actual.bits + " bits"),
    );
    row(box, "Changed participant keys", p.changedSignerKeys.join(", ") || "None");
    if (p.menu.added.length) row(box, "New outcomes", labels(p.menu.added));
    if (p.menu.removed.length) row(box, "Removed outcomes", labels(p.menu.removed));
    const redirects = p.menu.changed.filter((m) => m.destinationsChanged).map((m) => m.label);
    row(
      box,
      "New or reordered destinations on shared outcomes",
      labels(redirects) || "None",
      redirects.length ? "bad" : "",
    );
    row(
      box,
      "Shared outcomes with different payouts",
      String(p.menu.changed.filter((m) => m.amountsChanged).length),
    );
    if (p.menu.changed.some((m) => m.lockTimeChanged))
      node("p", "An exit locktime changed.", box, "bad");
  }
  node(
    "p",
    "These changes describe the linked agreements. Compare the new terms against your own records before approving the update.",
    box,
  );
}

function renderEvidence(e, addresses) {
  const s = section("Backup and funding checks");
  const { backups, funding, lenderPreapproval, settlement } = e;
  if (e.archiveSha256) row(s, "Signed archive · SHA-256", e.archiveSha256);
  for (const role of ["borrower", "lender"]) {
    const name = role === "lender" ? "Lender" : "Borrower";
    row(
      s,
      name + " backup",
      backups[role]
        ? "Acknowledgment verified"
        : backups.required
          ? "Awaiting acknowledgment"
          : "No acknowledgment supplied",
      backups[role] ? "good" : "",
    );
  }
  if (lenderPreapproval) {
    row(
      s,
      "Lender approval for update",
      "Verified for input " + lenderPreapproval.predecessorInput,
      "good",
    );
    row(s, "Previous offer ID", lenderPreapproval.previousOfferId);
    row(s, "Collateral change", sats(lenderPreapproval.collateralDeltaSats));
    row(
      s,
      "Planned update fee",
      sats(lenderPreapproval.feeSats) + " · estimated " + lenderPreapproval.estimatedVbytes + " vB",
    );
  }
  if (funding) {
    row(
      s,
      "Funding transaction",
      funding.witnessesVerified
        ? "All input signatures verified"
        : "Body matches · input signatures unchecked",
      funding.witnessesVerified ? "good" : "",
    );
    row(s, "Transaction ID", funding.txid);
    row(s, "Witness transaction ID", funding.wtxid);
    if (funding.witnessesVerified) {
      row(s, "Funding fee and size", sats(funding.feeSats) + " · " + funding.vbytes + " vB");
      for (const input of funding.inputs)
        row(
          s,
          "Input " +
            input.index +
            " · " +
            ({ wallet: "Wallet", predecessor: "Previous contract", dlc: "DLC 2-of-2" }[input.kind]),
          input.outpoint,
        );
    }
  } else row(s, "Funding transaction", "No transaction supplied");
  node(
    "p",
    "No chain lookup. Check confirmation and unspent status with your node. A signed acknowledgment cannot prove continued storage.",
    s,
    "chain-note",
  );
  if (!settlement) return;
  const result = section("Settlement check");
  row(
    result,
    "Selected exit",
    settlement.kind === "cooperative"
      ? "Cooperative close"
      : settlement.kind === "timeout"
        ? refundDescription(settlement.lockTime)
        : quoteLabel(settlement.label),
  );
  if (settlement.numericInterval)
    row(
      result,
      "Verified range",
      settlement.numericInterval.first + " to " + settlement.numericInterval.last + " inclusive",
    );
  if (settlement.kind === "cooperative")
    row(result, "Joint signatures", "Both verified against the independent close proposal", "good");
  else if (settlement.kind === "timeout")
    node("p", settlement.lockTime >= 500000000
      ? "Check that chain median time past exceeds the refund time."
      : "Check the current block height before relying on a timeout.", result);
  else
    row(
      result,
      "Oracle openings",
      "Verified for oracle indices " + settlement.oracleIndices.join(", "),
      "good",
    );
  if (settlement.source === "witness")
    node(
      "p",
      "The witness identifies this path. Other paths can have the same transaction ID.",
      result,
    );
  row(
    result,
    "Settlement bytes",
    settlement.exactTransactionChecked
      ? "Exact transaction and witness verified"
      : "Reconstructed from receipt only",
    settlement.exactTransactionChecked ? "good" : "",
  );
  settlement.outputs.forEach((out, i) =>
    row(result, "Output " + i + " · " + sats(out.sats), destination(addresses, out.script)),
  );
  row(result, "Exit fee and size", sats(settlement.feeSats) + " · " + settlement.vbytes + " vB");
  row(result, "Transaction ID", settlement.txid);
  row(result, "Witness transaction ID", settlement.wtxid);
}

// Show formatting controls explicitly in labels supplied by either party.
function render(r, demo, wrong, step) {
  const titles = {
    match: "Signed contract matches your reference",
    incomplete: "Review incomplete",
    mismatch: "Contract differs from your reference",
  };
  show(r.verdict, (demo ? "Synthetic example · " : "") + titles[r.verdict]);
  if (r.mismatches.length)
    node("p", "Mismatch in " + r.mismatches.map((k) => names[k]).join(", ") + ".", status);
  if (r.missing.length)
    node(
      "p",
      "Unchecked expectations include " + r.missing.map((k) => names[k]).join(", ") + ".",
      status,
    );
  if (!r.signatures.borrower)
    node("p", "The full set of participant signatures is still pending.", status);
  if (r.evidence.backups.required && (!r.evidence.backups.borrower || !r.evidence.backups.lender))
    node("p", "Both backup acknowledgments are required to complete this review.", status);
  if (demo) {
    if (step !== undefined)
      showWalkthrough(step, stages, "Exchange steps", i => run(true, wrong, i));
    node("p", "This example uses built-in test records. Your own files stay separate.", status);
    const toggle = node(
      "button",
      wrong ? "Restore the expected oracle" : "Try a different trusted oracle",
      status,
    );
    toggle.type = "button";
    toggle.id = "wrong";
    toggle.onclick = () => run(true, !wrong, step);
  }
  const a = r.actual;
  const unchecked = r.unreferenced.filter((k) => !r.missing.includes(k));
  if (unchecked.length)
    node(
      "p",
      "No separate reference for " + unchecked.map((k) => names[k]).join(", ") + ".",
      status,
    );
  const glance = section("Contract at a glance");
  for (const [name, value] of overview(r)) row(glance, name, value);
  if (r.target) {
    const t = r.target;
    const box = section("Target compatibility");
    row(box, "Selected target", t.name, "good");
    row(
      box,
      "Required script profile",
      t.requiredProfile + " (leaf " + t.requiredLeafVersion + "; Typed 0xc2 refused)",
      "good",
    );
    row(
      box,
      "Supplied predecessors checked",
      t.predecessorsChecked ? String(t.predecessorsChecked) : "None supplied",
      t.predecessorsChecked ? "good" : "",
    );
    row(
      box,
      "Funding input proofs",
      t.fundingWitnessesVerified
        ? "Verified (compatible wallet and predecessor witnesses)"
        : "Not verified (supply signed funding transaction to check input proofs)",
      t.fundingWitnessesVerified ? "good" : "",
    );
    node(
      "p",
      "Bare P2MR script roots and addresses (payout, change, backup, or unverified input paths) reveal only a Merkle root. Verify hidden wallet scripts or descriptors independently, and check active node consensus and policy rules separately.",
      box,
    );
  }
  if (r.exchange) {
    const e = r.exchange;
    const box = section("Saved exchange");
    row(box, "Local participant", e.role);
    row(box, "Exchange stage", e.stage.kind);
    row(box, "Locally approved", e.localApprovalPinned ? "Yes" : "No");
    row(box, "Transcript SHA-256", e.transcriptSha256);
    row(box, "Exchange prerequisites", e.fundingEligibility);
    node(
      "p",
      "This checks the saved messages against local pins. An older matching pair can replay an earlier stage. The independent review result above still applies.",
      box,
    );
  }
  renderDifferences(r);
  payoutReview(r.payoutCheck);
  if (r.evidence.update) renderUpdate(r.evidence.update, a);
  const sign = section("Signature checks");
  node("p", r.stage + " · " + a.profile + " · " + a.exits.length + " planned exits", sign);
  for (const [who, title] of [
    ["oracle", "Oracle announcements"],
    ["lender", "Lender exit signatures"],
    ["borrower", "Borrower exit signatures"],
  ]) {
    const count = who === "oracle" ? a.oracleKeys.length : a.exits.length;
    row(
      sign,
      title,
      r.signatures[who] ? count + " of " + count + " verified" : "Awaiting message",
      r.signatures[who] ? "good" : "",
    );
  }
  if (r.evidence.archiveSha256) renderEvidence(r.evidence, r.addresses);
  const comparison = section("Oracle and agreed terms");
  for (const key of [...required, ...r.checked.filter((k) => !required.includes(k))]) {
    const checked = r.checked.includes(key),
      different = r.mismatches.includes(key);
    const field =
      key === "oracleKeys"
        ? a[key].join("\n")
        : key.endsWith("Sats")
          ? sats(a[key])
          : required.includes(key)
            ? String(a[key])
            : different
              ? "See differences above"
              : "Checked in full";
    row(
      comparison,
      names[key] + " · " + (different ? "Mismatch" : checked ? "Matches" : "No reference"),
      field,
      different ? "bad" : checked ? "good" : "",
    );
  }
  const payouts = section("Payouts · " + a.exits.length + " exits");
  node(
    "p",
    a.bits === null
      ? "Named outcomes. Expand each row for ordered destination scripts and transaction ID."
      : "Numeric outcomes use " + a.bits + " bits. Each label is a binary prefix.",
    payouts,
  );
  const matches = new Set(r.payoutCheck?.matches.map((m) => m.exit) ?? []);
  a.exits.forEach((exit, i) => {
    const d = node("details", null, payouts);
    const title =
      exit.kind === "timeout"
        ? refundDescription(exit.lockTime)
        : "Outcome " + quoteLabel(exit.label);
    const summary = node("summary", (matches.has(i) ? "✓ Your payout · " : "") + title, d);
    if (matches.has(i) && matches.size === 1) d.open = true;
    node("span", exit.outputs.map((o) => sats(o.sats)).join(" + "), summary);
    exit.outputs.forEach((o, j) =>
      row(d, "Output " + j + " · " + sats(o.sats), destination(r.addresses, o.script)),
    );
    row(d, "Transaction ID", r.exitTxids[i]);
  });
  const plan = section("Proposed funding");
  row(plan, "Collateral outpoint", r.collateralOutpoint);
  row(plan, "Collateral address and locking script", destination(r.addresses, r.collateralScript));
  row(
    plan,
    "Funding fee",
    a.funding.feeSats === null ? "Unknown in compact offer" : sats(a.funding.feeSats),
  );
  a.funding.inputs.forEach((c, i) =>
    row(
      plan,
      "Input " + i + " · " + (c.sats === null ? "Unknown amount" : sats(c.sats)),
      [c.outpoint, c.script && destination(r.addresses, c.script)].filter(Boolean).join("\n"),
    ),
  );
  a.funding.change.forEach((c, i) =>
    row(plan, "Change " + i + " · " + sats(c.sats), destination(r.addresses, c.script)),
  );
  const parties = section("Participant public keys");
  for (const [role, keys] of Object.entries(a.parties)) {
    row(parties, role + " · exits", keys.exits);
    row(parties, role + " · cooperative", keys.joint);
  }
}
async function load(file) {
  const limit =
    file === el("exchange").files[0]
      ? MAX_EXCHANGE_TRANSCRIPT_SIZE
      : file === el("pins").files[0]
        ? PINS_LIMIT
        : MAX_FRAME_SIZE;
  if (file.size > limit) throw new Error("File exceeds the limit of " + limit + " bytes.");
  return new Uint8Array(await file.arrayBuffer());
}
function manual() {
  const policy = {};
  const get = (id) => el(id).value.trim();
  if (get("keys")) policy.oracleKeys = get("keys").split(/\s+/);
  if (get("threshold")) {
    if (!/^[1-9][0-9]?$/.test(get("threshold")))
      throw new Error("Use a whole number for the required votes.");
    policy.threshold = Number(get("threshold"));
  }
  for (const [id, key] of [
    ["event", "eventId"],
    ["pin", "offerId"],
    ["locked", "lockedSats"],
    ["fee", "exitFeeSats"],
  ]) {
    if (get(id)) policy[key] = get(id);
  }
  return JSON.stringify(policy);
}
async function extraFiles() {
  const options = {
    requireBackups: Boolean(el("requireBackups").checked),
    requireTerms: Boolean(el("requireTerms").checked),
  };
  if (el("target").value) options.target = el("target").value;
  for (const key of ["address", "outcome", "payoutSats"])
    if (el(key).value) options[key] = el(key).value;
  for (const field of [
    "exchange",
    "pins",
    "dlcFunding",
    "funding",
    "receipt",
    "exit",
    "lenderPsbt",
    "spend",
    "close",
  ]) {
    const file = el(field).files[0];
    if (file) options[field] = await load(file);
  }
  const files = Array.from(el("announcements").files);
  if (files.length > 16) throw new Error("At most 16 announcements.");
  if (files.length) options.announcements = await Promise.all(files.map(load));
  if (el("bodyOnly").checked) {
    if (!options.funding) throw new Error("Choose a funding transaction for body comparison.");
    options.observed = options.funding;
    delete options.funding;
  }
  const parts = ["oldArchive", "oldId", "oldFunding"].map((k) => el(k).files[0]);
  if (parts.some(Boolean)) {
    if (!parts.every(Boolean)) throw new Error("Select all three previous contract records.");
    const [archive, id, funding] = await Promise.all(parts.map(load));
    options.previous = [{ archive, id, funding }];
  }
  return options;
}
function switchMode() {
  const mode = el("reviewMode").value;
  const ordinary = mode !== "ladder" && mode !== "disjoint";
  el("standardFiles").hidden = !ordinary;
  el("positionFiles").hidden = ordinary;
  el("positionDemo").textContent = mode === "ladder"
    ? "Replay three sales and repayment" : "Try a two-event top-up";
  el("ladderFiles").hidden = mode !== "ladder";
  el("disjointFiles").hidden = mode !== "disjoint";
  el("submit").textContent = ordinary ? "Verify contract" : "Verify agreement";
  invalidate();
}

async function positionFiles(mode) {
  const selected = (id) => {
    const f = el(id).files[0];
    if (!f) throw new Error("Choose all required agreement and reference files.");
    return f;
  };
  const archive = selected("positionArchive");
  const policy = await load(selected("positionPolicy"));
  if (mode === "disjoint") return {
    disjoint: await load(archive), policy,
    parent: await load(selected("positionParent")),
    "parent-policy": await load(selected("parentPolicy")),
  };
  if (archive.size > LADDER_LIMIT) throw new Error("Ladder exceeds 32 MiB.");
  const spend = Array.from(el("ladderSpends").files);
  if (spend.length > 128 || spend.reduce((total, f) => total + f.size, 0) > MAX_FRAME_SIZE)
    throw new Error("Spend history exceeds the limit.");
  return {
    ladder: new Uint8Array(await archive.arrayBuffer()), policy,
    observed: await load(selected("ladderFunding")), vout: el("ladderVout").value,
    spend: await Promise.all(spend.map(load)),
  };
}

function renderPosition(r, exampleStep) {
  const sample = exampleStep !== undefined;
  show("match", sample
    ? "Synthetic example · Agreement verified against built-in test records."
    : "Signatures and payout rules match the supplied references.");
  if (sample && r.kind === "ladder")
    showWalkthrough(exampleStep, ladderSteps, "Public test loan", i => runPosition(i));
  if (sample && r.kind === "disjoint")
    node("p", "Compare buyer-1 in both events. The old event returns the 20,000,000-sat increase to the borrower.", status);
  const summary = section(r.kind === "ladder" ? "Partial liquidation ladder" : "Top-up agreement");
  node("p", r.limits, summary, "hint");
  row(summary, "Script profile", r.profile);
  if (r.target) row(summary, "Compatibility target", r.target.name + " · agreement profile only");
  row(summary, "Oracle key", r.oracle);
  row(summary, "Output", r.outpoint);
  row(summary, "Locked", sats(r.funding.sats));
  if (r.kind === "disjoint") {
    row(summary, "Previous output", r.parentOutpoint);
    row(summary, "Increase", sats(BigInt(r.after.lockedSats) - BigInt(r.before.lockedSats)));
    for (const [kind, name, policy] of [
      ["old", "Original event", r.before], ["new", "New event", r.after],
    ]) {
      const menu = section(name);
      row(menu, "Event", policy.eventId);
      row(menu, "Agreement", policy.offerId);
      for (const x of r.rows.filter(x => x.row.startsWith(kind + "/"))) {
        const details = node("details", null, menu);
        node("summary", quoteLabel(x.label) + " · " + x.outputs.map(o => sats(o.sats)).join(" + "), details);
        for (const out of x.outputs) row(details, sats(out.sats), out.script);
      }
    }
    return;
  }
  row(summary, "Lot before fees", sats(r.lotSats));
  row(summary, "Signatures per party", r.signaturesPerParty);
  if (r.history.length) {
    const history = section("Verified transactions");
    row(history, "Collateral left in supplied history", sats(r.remainingSats));
    row(history, "Lots without a collection", r.uncollected.length);
    for (const o of r.uncollected) row(history, sats(o.sats), o.outpoint);
    for (const {spend, txid, outputs} of r.history) {
      const action = {split: "Split", repay: "Repayment", delivery: "Collection"}[spend.kind];
      const d = node("details", null, history);
      node("summary", action + " · step " + (spend.step + 1) + (spend.buyer ? " · " + spend.buyer : ""), d);
      row(d, "Transaction", txid);
      for (const o of outputs) row(d, sats(o.sats), o.script);
    }
  }
  const pool = section("Eligible buyers at every step");
  node("p", r.delivery.mode === "fixed"
    ? "The selected buyer receives " + sats(r.delivery.netSats) + " at the listed script."
    : "The selected buyer signs with the listed key and sets the destination and fee.", pool);
  for (const [buyer, target] of Object.entries(r.delivery.buyers)) row(pool, buyer, target);
  const list = section("Repayment or sale");
  row(list, "Return script", r.stages[0].repayment.script);
  for (const s of r.stages) {
    const d = node("details", null, list);
    node("summary", "Step " + (s.step + 1) + " · " + sats(s.continuation?.sats ?? "0") + " left after sale", d);
    row(d, "Loan output", s.collateral);
    row(d, "Decision event", s.eventId);
    row(d, "Buyer event", s.winnerEventId);
    row(d, "Repayment", sats(s.repayment.sats));
    row(d, "Sold output", sats(s.sold.sats));
    row(d, "Split transaction", s.splitTxid);
    if (s.continuation) row(d, "Next script", s.continuation.script);
  }
}

async function runPosition(step) {
  const request = ++revision;
  show("checking", "Checking the signed agreement and payments…");
  try {
    const mode = el("reviewMode").value;
    const input = step === undefined ? await positionFiles(mode) : positionSample(mode, step);
    if (request !== revision) return;
    verifier ??= createVerifierSync(bytes(HDK_WASM));
    const target = el("target").value || undefined;
    renderPosition(reviewPosition(verifier, { ...input, target }), step);
  } catch (error) {
    if (request === revision) show("error", "Verification failed. " + error.message);
  }
  if (request === revision) status.scrollIntoView?.({ block: "nearest" });
}

async function run(demo = false, wrong = false, step = undefined) {
  const request = ++revision;
  show("checking", "Verifying signatures and reconstructing transactions…");
  try {
    let policy, frames, options;
    if (demo) {
      const sample =
        step === undefined
          ? { policy: { ...DEMO_POLICY }, frames: [bytes(DEMO)] }
          : walkthrough(step);
      const example = sample.policy;
      frames = sample.frames;
      options = sample.options;
      if (wrong)
        example.oracleKeys = [
          "28b0feb342becc2773b1084f59c7a92513e81a1ba65729d8c87697f40771a6d188119fe41268a441ced3b3f3a8022e47",
        ];
      policy = JSON.stringify(example);
    } else {
      const files = Array.from(el("docs").files);
      if ((!files.length && !el("exchange").files.length) || files.length > 5)
        throw new Error("Choose one to five HDK files.");
      const reference = el("policy").files[0];
      policy = reference ? await load(reference) : manual();
      frames = await Promise.all(files.map(load));
      options = await extraFiles();
    }
    if (request !== revision) return;
    verifier ??= createVerifierSync(bytes(HDK_WASM));
    const r = await review(verifier, frames, policy, options);
    if (request === revision) render(r, demo, wrong, step);
  } catch (error) {
    if (request === revision) show("error", "Verification failed. " + error.message);
  }
  if (request === revision) status.scrollIntoView?.({ block: "nearest" });
}
el("files").onsubmit = (e) => {
  e.preventDefault();
  if (el("positionFiles").hidden) run();
  else runPosition();
};
el("positionDemo").onclick = () => runPosition(0);
el("files").oninput = invalidate;
el("files").onchange = switchMode;
el("demo").onclick = () => run(true);
el("walk").onclick = () => run(true, false, 0);
el("clear").onclick = () => {
  el("files").reset();
  switchMode();
};
