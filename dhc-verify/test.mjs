import { createServer } from "node:http";
import { localLookups } from "./lookup.js";
import test from "node:test";
import assert from "node:assert/strict";
import { runInNewContext } from "node:vm";
import { readFileSync, readdirSync } from "node:fs";
import { spawnSync } from "node:child_process";
import { setTimeout as wait } from "node:timers/promises";
import domino from "domino";
import {
  encodeFrame,
  decodeArchive,
  parseFrameHeader,
  EXCHANGE_TRANSCRIPT_PREFIX,
  serializeExchangePinsBytes,
  sha256,
  bytesToHex,
  hexToBytes,
  parseCanonicalFundingTx,
} from "../hdk-js/dist/index.js";
import { createVerifierSync } from "../hdk-wasm/dist/node.js";
import { review, MAX_FRAME_SIZE } from "./verify.js";

const sample = readFileSync("example.hdk"),
  reference = readFileSync("example-policy.json");
const expected = JSON.parse(reference),
  verifier = createVerifierSync();
const check = (frames, policy = expected) => review(verifier, frames, JSON.stringify(policy));
const archive = await decodeArchive(sample, expected.offerId);
const [offer, accept, sign] = await Promise.all(
  ["offer", "accept", "sign"].map((k) => encodeFrame(k, archive[k])),
);
const fixtures = "./test/fixtures/";
const fixture = (name) => readFileSync(fixtures + name + "/archive.hdk");
const wrong =
  "28b0feb342becc2773b1084f59c7a92513e81a1ba65729d8c87697f40771a6d188119fe41268a441ced3b3f3a8022e47";
const corrupt = (s) => s.slice(0, -1) + (s.endsWith("a") ? "1" : "a");

test("independent approval, oracle-only review and staged pre-signing", async () => {
  const signed = await check([sample]);
  assert.equal(signed.verdict, "match");
  assert.equal(signed.actual.exits.length, 13);
  assert.equal(signed.actual.exits.at(-1).lockTime, 120);
  assert.equal(signed.actual.funding.feeSats, null);
  assert.equal((await check([sample], {})).verdict, "incomplete");
  const sparse = await check([sample], { oracleKeys: expected.oracleKeys });
  assert.equal(sparse.verdict, "incomplete");
  assert.deepEqual(sparse.checked, ["oracleKeys"]);
  assert.ok(sparse.missing.includes("offerId"));
  for (const [frames, lender] of [
    [[offer], false],
    [[accept, offer], true],
  ]) {
    const partial = await check(frames);
    assert.deepEqual(partial.signatures, { oracle: true, lender, borrower: false });
    assert.equal(partial.verdict, "incomplete");
    assert.deepEqual(partial.actual, signed.actual);
  }
  assert.deepEqual(await check([sign, offer, accept]), {
    ...signed,
    stage: "Offer + Accept + Sign",
  });
});

test("genuine signature from a different oracle and changed agreed fields fail independently", async () => {
  const full = (await check([sample])).actual;
  const changed = (field, mutate) => {
    const value = structuredClone(full[field]);
    mutate(value);
    return value;
  };
  const changes = {
    oracleKeys: [wrong],
    eventId: corrupt(full.eventId),
    offerId: corrupt(full.offerId),
    lockedSats: "9999999",
    exitFeeSats: "10001",
    profile: "hash-cover",
    parties: changed("parties", (p) => (p.lender.joint = p.borrower.joint)),
    funding: changed("funding", (p) => (p.inputs[0].outpoint = "wrong")),
  };
  for (const [key, value] of Object.entries(changes)) {
    const r = await check([sample], { ...expected, [key]: value });
    assert.equal(r.verdict, "mismatch");
    assert.equal(r.signatures.oracle, true);
    assert.deepEqual(r.mismatches, [key]);
  }
  for (const mutate of [
    (x) => x.pop(),
    (x) => x.at(-1).lockTime++,
    (x) => (x[0].label = "other"),
    (x) => x[1].outputs.reverse(),
    (x) => (x[0].outputs[0].sats = "1"),
    (x) => (x[1].outputs[0].script = x[0].outputs[0].script),
  ]) {
    const r = await check([sample], { ...expected, exits: changed("exits", mutate) });
    assert.deepEqual(r.mismatches, ["exits"]);
    assert.equal(r.verdict, "mismatch");
  }
  assert.equal((await check([offer], { oracleKeys: [wrong] })).verdict, "mismatch");
});

test("both profiles, numeric and named quorums, full payout lists, top-ups", async () => {
  const cases = readdirSync(fixtures).filter((f) => f !== "manifest.json");
  assert.equal(cases.length, 11);
  for (const name of cases) {
    const bytes = fixture(name);
    const r = await check([bytes], {});
    assert.equal(r.verdict, "incomplete");
    assert.equal(r.signatures.borrower, true);
    const policy = r.actual; // Round-trip test only, never a trust source.
    assert.equal((await check([bytes], policy)).verdict, "match");
    if (name.includes("multi")) assert.equal(policy.exits.length, 52);
    if (name.includes("topup")) assert.equal(policy.funding.inputs.length, 2);
    if (name.includes("2of3")) {
      assert.equal(policy.oracleKeys.length, 3);
      assert.equal(policy.threshold, 2);
      assert.equal(policy.bits, name.includes("numeric") ? 16 : null);
      assert.equal(policy.funding.feeSats, "10000");
      assert.deepEqual((await check([bytes], { ...policy, threshold: 1 })).mismatches, [
        "threshold",
      ]);
      for (const keys of [policy.oracleKeys.toReversed(), [policy.oracleKeys[0]]]) {
        assert.deepEqual((await check([bytes], { oracleKeys: keys })).mismatches, ["oracleKeys"]);
      }
    }
  }
});

test("missing, duplicated, mixed, damaged or unsigned files cannot pass", async () => {
  const foreign = fixture("hashcover-repay");
  const other = await decodeArchive(foreign, parseFrameHeader(foreign).offerIdHex);
  for (const files of [
    [],
    [sign],
    [accept],
    [offer, sign],
    [offer, offer],
    [sample, accept],
    [sample, foreign],
    [offer, await encodeFrame("accept", other.accept)],
    [sample.subarray(0, -1)],
    [new Uint8Array(MAX_FRAME_SIZE + 1)],
  ]) {
    await assert.rejects(check(files));
  }
  for (const role of ["borrower", "lender", "oracle"]) {
    const a = structuredClone(archive);
    if (role === "oracle") a.offer.announcement.signature = corrupt(a.offer.announcement.signature);
    else {
      const sigs = role === "borrower" ? a.sign.borrower : a.accept.lender;
      sigs[sigs.length - 1] = corrupt(sigs.at(-1));
    }
    const bytes =
      role === "oracle" ? await encodeFrame("offer", a.offer) : await encodeFrame("archive", a);
    await assert.rejects(check([bytes]));
  }
});

test("bad expectations are never silently discarded", async () => {
  for (const p of [
    '{"threshold":1,"threshold":1}',
    '{"threshold":2.0}',
    "null",
    "[]",
    ...[
      { ...expected, oracleKey: wrong },
      { threshold: 0 },
      { oracleKeys: [wrong, wrong] },
      { lockedSats: 1 },
      { lockedSats: "03" },
      { eventId: "" },
      { offerId: "abc" },
      { oracleKeys: ["aa"] },
    ].map((p) => JSON.stringify(p)),
  ]) {
    await assert.rejects(review(verifier, [sample], p));
  }
});

test("the bundled CLI distinguishes failed, incomplete and matching review", () => {
  for (const [args, code, status] of [
    [["example.hdk"], 2, "incomplete"],
    [["--policy", "example-policy.json", "example.hdk"], 0, "match"],
    [["--policy", "example-policy.json", fixtures + "hashcover-repay/archive.hdk"], 1, "mismatch"],
    [["example-policy.json"], 1, "error"],
  ]) {
    const r = spawnSync(process.execPath, ["dist/dhc-verify.mjs", ...args], { encoding: "utf8" });
    assert.equal(r.status, code);
    assert.equal(JSON.parse(r.stdout || r.stderr).verdict, status);
  }
});

function page() {
  const win = domino.createWindow(readFileSync("dist/dhc-verify.html", "utf8"));
  const document = win.document,
    el = (id) => document.getElementById(id);
  for (const id of [
    "docs",
    "positionArchive", "positionPolicy", "ladderFunding", "ladderSpends", "positionParent", "parentPolicy",
    "exchange",
    "pins",
    "policy",
    "announcements",
    "dlcFunding",
    "funding",
    "receipt",
    "exit",
    "lenderPsbt",
    "spend",
    "close",
    "oldArchive",
    "oldId",
    "oldFunding",
  ])
    Object.defineProperty(el(id), "files", { writable: true, value: [] });
  const event = (id, name) =>
    el(id).dispatchEvent(new win.Event(name, { bubbles: true, cancelable: true }));
  const status = () => el("status").getAttribute("data-kind");
  const run = async (id = "files") => {
    event(id, id === "files" ? "submit" : "click");
    for (let i = 0; status() === "checking" && i < 500; i++) await wait(5);
    return status();
  };
  // No fetch, storage, network or wallet objects.
  runInNewContext(el("files").ownerDocument.querySelector("script").textContent, {
    document,
    atob,
    URL,
    TextEncoder,
    TextDecoder,
    WebAssembly,
    Uint8Array,
    ArrayBuffer,
    DataView,
    crypto: globalThis.crypto,
  });
  return { el, event, status, run };
}

test("local HTML verifies a sample and shows an authentic signature plus oracle mismatch", async () => {
  const { el, run } = page();
  assert.equal(await run("demo"), "match", el("status").textContent);
  assert.equal(el("report").querySelectorAll("details").length, 13);
  assert.equal(await run("wrong"), "mismatch");
  assert.ok(el("report").textContent.includes("13 of 13 verified"));
  assert.ok(el("report").textContent.includes("Oracle keys · Mismatch"));
  assert.equal(await run("wrong"), "match");
});

test("local inputs, missing expectations, failure and stale selection clear previous results", async () => {
  const { el, event, run, status } = page();
  el("docs").files = [new File([sample], "a.hdk")];
  assert.equal(await run(), "incomplete");
  el("keys").value = wrong;
  event("keys", "input");
  assert.equal(status(), "idle");
  assert.equal(el("report").textContent, "");
  assert.equal(await run(), "mismatch");
  el("policy").files = [new File([reference], "expect.json")];
  event("policy", "change");
  assert.ok(el("manual").hidden);
  assert.equal(await run(), "match");
  el("docs").files = [new File([sample.subarray(1)], "a.hdk")];
  assert.equal(await run(), "error");
  assert.equal(el("report").textContent, "");
  el("docs").files = [new File([sample], "a.hdk")];
  event("files", "submit");
  event("docs", "change");
  await wait(30);
  assert.equal(status(), "idle");
  assert.equal(el("report").textContent, "");
});

const from = (dir) => (name) => readFileSync("walkthrough/" + dir + "/" + name);
const initial = from("initial"),
  top = from("topup");
const approvedPrevious = {
  archive: initial("archive.hdk"),
  id: initial("approved.id"),
  funding: initial("funding.hex"),
};
const archives = (f) => [f("archive.hdk"), f("borrower.ack"), f("lender.ack")];
const transcripts = (f) =>
  ["offer.hdk", "accept.hdk", "sign.hdk", "borrower.ack", "lender.ack"].map(f);
const topChecks = {
  previous: [approvedPrevious],
  lenderPsbt: top("lender.psbt"),
  funding: top("funding.hex"),
  receipt: top("receipt.json"),
  exit: top("exit.hex"),
};
const topReview = (options, frames = archives(top)) =>
  review(verifier, frames, top("reference.json"), options);
function damagedWitness(bytes) {
  const original = bytes.toString().trim();
  const decoded = Buffer.from(original, "hex");
  decoded[decoded.length - 400] ^= 1;
  const changed = decoded.toString("hex");
  const tx = verifier.inspectFundingTx(original),
    other = verifier.inspectFundingTx(changed);
  assert.equal(tx.txid, other.txid);
  assert.notEqual(tx.wtxid, other.wtxid);
  return Buffer.from(changed);
}

test("both acknowledgments refer to the same archive, regardless of message order", async () => {
  for (const f of [initial, top]) {
    const [a, b, l] = archives(f);
    const checked = (files, options) => review(verifier, files, f("reference.json"), options);
    const reference = await checked([l, a, b]);
    assert.equal(reference.verdict, "match");
    assert.deepEqual(reference.evidence.backups, { required: true, borrower: true, lender: true });
    assert.deepEqual(await checked(transcripts(f).reverse()), {
      ...reference,
      stage: "Offer + Accept + Sign",
    });
    for (const [ack, role] of [
      [b, "borrower"],
      [l, "lender"],
    ]) {
      const partial = await checked([a, ack]);
      assert.equal(partial.verdict, "incomplete");
      assert.equal(partial.evidence.backups[role], true);
      assert.equal(partial.evidence.backups.required, true);
    }
    assert.equal((await checked([a], { requireBackups: true })).verdict, "incomplete");
    const damaged = Buffer.from(l);
    damaged[damaged.length - 6] = damaged.at(-6) === 97 ? 98 : 97;
    const foreign = (f === top ? initial : top)("lender.ack");
    for (const frames of [
      [a, l, l],
      [a, b, b],
      [a, b, l, l],
      [a, b, foreign],
      [a, damaged],
      [f("offer.hdk"), b],
      [b, l],
    ])
      await assert.rejects(checked(frames));
  }
});

test("full funding witnesses and explicit body comparisons convey different facts", async () => {
  const funding = initial("funding.hex");
  const check = (opts) => review(verifier, archives(initial), initial("reference.json"), opts);
  const r = await check({ funding });
  assert.equal(r.verdict, "match");
  assert.equal(r.evidence.chainChecked, false);
  assert.equal(r.evidence.funding.witnessesVerified, true);
  assert.equal(r.evidence.funding.txid + ":0", r.collateralOutpoint);
  assert.equal(r.evidence.funding.feeSats, "10000");
  assert.deepEqual(
    r.evidence.funding.inputs.map((i) => i.kind),
    ["wallet"],
  );
  const damaged = damagedWitness(funding);
  await assert.rejects(check({ funding: damaged }));
  const body = (await check({ observed: damaged })).evidence.funding;
  assert.equal(body.witnessesVerified, false);
  assert.equal(body.txid, r.evidence.funding.txid);
  const unsigned = Buffer.from(verifier.verifyOffer(initial("offer.hdk")).fundingTxHex);
  await assert.rejects(check({ funding: unsigned }));
  for (const opts of [
    { observed: topChecks.funding },
    { funding, observed: funding },
    { funding: Buffer.from(" ") },
    { funding, previous: [approvedPrevious] },
  ])
    await assert.rejects(check(opts));
  const compact = readFileSync(fixtures + "typed-repay/funding.hex");
  await assert.rejects(
    review(verifier, [fixture("typed-repay")], "{}", { funding: compact }),
    /compact offer/,
  );
  const snapshot = await review(verifier, [fixture("typed-repay")], "{}", { observed: compact });
  assert.equal(snapshot.evidence.funding.witnessesVerified, false);
});

test("borrower can check a lender PSBT before signing, then check both witnesses and exact exit", async () => {
  const { previous, lenderPsbt, funding, receipt } = topChecks;
  const proposed = await topReview({ previous, lenderPsbt });
  assert.equal(proposed.verdict, "match");
  const approval = proposed.evidence.lenderPreapproval;
  assert.equal(approval.previousOfferId, approvedPrevious.id.toString());
  assert.equal(approval.collateralDeltaSats, "2000000");
  assert.equal(proposed.evidence.funding, null);
  const complete = await topReview(topChecks);
  const { funding: signed, settlement } = complete.evidence;
  assert.equal(complete.verdict, "match");
  assert.equal(signed.witnessesVerified, true);
  assert.deepEqual(
    signed.inputs.map((i) => i.kind),
    ["predecessor", "wallet"],
  );
  assert.equal(signed.inputs[0].predecessorOfferId, approval.previousOfferId);
  assert.ok(signed.vbytes <= approval.estimatedVbytes);
  assert.equal(settlement.label, "liquidate-07");
  assert.equal(settlement.exactTransactionChecked, true);
  assert.deepEqual(
    settlement.outputs,
    complete.expected.exits.find((e) => e.label === settlement.label).outputs,
  );
  assert.deepEqual(
    settlement.outputs.map((o) => o.sats),
    ["10191500", "1798500"],
  );
  assert.deepEqual((await topReview(topChecks, transcripts(top))).evidence, complete.evidence);
  const reconstructed = (await topReview({ previous, funding, receipt })).evidence.settlement;
  assert.deepEqual(reconstructed, { ...settlement, exactTransactionChecked: false });
  const mismatched = await review(verifier, archives(top), initial("reference.json"), topChecks);
  assert.equal(mismatched.verdict, "mismatch");
  assert.ok(mismatched.mismatches.includes("funding"));
  assert.ok(mismatched.mismatches.includes("eventId"));
});

test("incomplete update evidence, foreign approvals and mismatched exit witnesses are refused", async () => {
  const { previous, lenderPsbt, funding, exit, receipt } = topChecks;
  const psbt = Buffer.from(lenderPsbt);
  psbt[psbt.length - 400] ^= 1;
  const wrongReceipt = JSON.parse(receipt);
  wrongReceipt.opening = corrupt(wrongReceipt.opening);
  for (const change of [
    { id: top("approved.id") },
    { funding },
    { archive: top("archive.hdk") },
    { id: Buffer.from("") },
  ])
    await assert.rejects(
      topReview({ ...topChecks, previous: [{ ...approvedPrevious, ...change }] }),
    );
  for (const options of [
    { funding },
    { previous },
    { lenderPsbt },
    { previous, lenderPsbt: psbt },
    { previous: [...previous, ...previous], funding },
    { funding, previous, exit },
    { receipt, exit },
    { ...topChecks, receipt: Buffer.from(JSON.stringify(wrongReceipt)) },
    { ...topChecks, exit: damagedWitness(exit) },
    { ...topChecks, funding: damagedWitness(funding) },
  ])
    await assert.rejects(topReview(options));
  await assert.rejects(topReview({ previous, lenderPsbt }, [top("archive.hdk")]));
});

test("standalone CLI reads a preapproval and an exact proposed settlement from disk", () => {
  const path = "walkthrough/",
    d = path + "topup/",
    old = path + "initial/";
  const base = ["--policy", d + "reference.json", d + "archive.hdk", "--require-backups"];
  const ready = [
    ...base,
    d + "lender.ack",
    d + "borrower.ack",
    "--previous",
    old + "archive.hdk",
    old + "approved.id",
    old + "funding.hex",
    "--lender-psbt",
    d + "lender.psbt",
  ];
  const signed = [
    ...ready,
    "--funding",
    d + "funding.hex",
    "--receipt",
    d + "receipt.json",
    "--exit",
    d + "exit.hex",
  ];
  for (const [args, code] of [
    [base, 2],
    [ready, 0],
    [signed, 0],
    [[...signed, "--funding", d + "funding.hex"], 1],
    [[...base, "--previous"], 1],
    [[...ready, "--policy", d + "reference.json"], 1],
  ]) {
    const cmd = spawnSync(process.execPath, ["dist/dhc-verify.mjs", ...args], { encoding: "utf8" });
    assert.equal(cmd.status, code, cmd.stderr);
    const data = JSON.parse(cmd.stdout || cmd.stderr);
    if (args === signed) {
      assert.equal(data.evidence.settlement.exactTransactionChecked, true);
      assert.equal(data.evidence.funding.witnessesVerified, true);
      assert.ok(!cmd.stdout.includes(JSON.parse(topChecks.receipt).opening));
    }
  }
});

test("embedded walkthrough advances through eight real checks and keeps the wrong-key warning", async () => {
  const { el, run } = page();
  assert.equal(await run("walk"), "incomplete", el("status").textContent);
  assert.ok(el("report").textContent.includes("Awaiting message"));
  assert.equal(await run("step-1"), "incomplete");
  for (let n = 2; n < 8; n++) {
    assert.equal(await run("step-" + n), "match", el("status").textContent);
    const text = el("report").textContent;
    if (n === 2) assert.ok(text.includes("No acknowledgment supplied"));
    else assert.ok(text.includes("Acknowledgment verified"));
    if (n === 5)
      assert.ok(text.includes("Verified for input 0") && text.includes("No transaction supplied"));
    if (n === 7)
      assert.ok(
        text.includes("Exact transaction and witness verified") && text.includes("10,191,500 sats"),
      );
  }
  assert.equal(await run("wrong"), "mismatch");
  assert.equal(await run("step-2"), "mismatch");
  assert.equal(await run("wrong"), "match");
});

test("local HTML checks a full user-supplied top-up and refuses a changed witness", async () => {
  const { el, run } = page();
  const upload = (id, ...files) => {
    el(id).files = files.map((f) => new File([f], id));
  };
  upload("docs", ...transcripts(top));
  upload("policy", top("reference.json"));
  upload("oldArchive", approvedPrevious.archive);
  upload("oldId", approvedPrevious.id);
  upload("oldFunding", approvedPrevious.funding);
  for (const key of ["lenderPsbt", "funding", "receipt", "exit"]) upload(key, topChecks[key]);
  assert.equal(await run(), "match", el("status").textContent);
  assert.ok(el("report").textContent.includes("All input signatures verified"));
  upload("dlcFunding", approvedPrevious.funding);
  assert.equal(await run(), "error");
  assert.match(el("status").textContent, /requires a DLC upgrade/);
  upload("dlcFunding");
  upload("exit", damagedWitness(topChecks.exit));
  assert.equal(await run(), "error");
  assert.equal(el("report").textContent, "");
  upload("oldId");
  assert.equal(await run(), "error");
  assert.match(el("status").textContent, /three previous/);
});

test("equal txid and payments do not identify the outcome, even for a joint close", async () => {
  const f = from("comparison"),
    frames = archives(f),
    reference = f("reference.json");
  const withSpend = (opts) =>
    review(verifier, frames, reference, { funding: f("funding.hex"), ...opts });
  const close = f("close.json"),
    joint = f("joint.hex"),
    oracle = f("exit.hex");
  const repayment = await withSpend({ spend: oracle });
  const seen = repayment.evidence.settlement;
  assert.equal(seen.kind, "outcome");
  assert.equal(seen.label, "repay");
  assert.deepEqual(seen.oracleIndices, [0]);
  assert.deepEqual(
    repayment.actual.exits
      .filter((_, i) => repayment.exitTxids[i] === seen.txid)
      .map((e) => e.label),
    ["cancel", "repay"],
  );
  const cooperative = await withSpend({ spend: joint, close });
  const other = cooperative.evidence.settlement;
  assert.equal(other.kind, "cooperative");
  assert.deepEqual(other.oracleIndices, []);
  assert.deepEqual(other.outputs, seen.outputs);
  assert.equal(other.txid, seen.txid);
  assert.notEqual(other.wtxid, seen.wtxid);
  const changed = JSON.parse(close);
  changed.fee_sats++;
  changed.outputs[0].value--;
  for (const opts of [
    { spend: joint },
    { spend: oracle, close },
    { close },
    { spend: joint, close: Buffer.from(JSON.stringify(changed)) },
    { spend: joint, close: Buffer.from('{"fee_sats":2,"fee_sats":1,"outputs":[]}') },
    { spend: damagedWitness(joint), close },
    { spend: damagedWitness(oracle) },
    { exit: joint, receipt: f("receipt.json") },
    { spend: oracle, receipt: f("receipt.json") },
  ])
    await assert.rejects(withSpend(opts));
  const { el, run } = page();
  for (const [key, name] of [
    ["policy", "reference.json"],
    ["docs", "archive.hdk"],
    ["funding", "funding.hex"],
    ["spend", "joint.hex"],
    ["close", "close.json"],
  ])
    el(key).files = [new File([f(name)], name)];
  assert.equal(await run(), "match");
  assert.ok(
    el("report").textContent.includes("Both verified against the independent close proposal"),
  );
});

test("witness-only verification identifies numeric ranges, oracle subsets and timeouts", async () => {
  for (const name of ["hashcover-numeric-2of3", "typed-quorum-2of3", "typed-timeout"]) {
    const read = (file) => readFileSync(fixtures + name + "/" + file);
    const go = (opts) =>
      review(verifier, [read("archive.hdk")], "{}", { observed: read("funding.hex"), ...opts });
    const evidence = (await go({ spend: read("exit.hex") })).evidence.settlement;
    const byReceipt = (await go({ receipt: read("receipt.json"), exit: read("exit.hex") })).evidence
      .settlement;
    assert.equal(byReceipt.kind, evidence.kind);
    assert.equal(evidence.receiptKind, null);
    assert.equal(
      byReceipt.receiptKind,
      name.includes("numeric") ? "numeric" : name.includes("timeout") ? "timeout" : "quorum",
    );
    assert.deepEqual(
      { ...evidence, receiptKind: byReceipt.receiptKind, source: "receipt" },
      byReceipt,
    );
    if (name.includes("numeric")) {
      assert.equal(evidence.kind, "numeric");
      assert.deepEqual(evidence.oracleIndices, [0, 2]);
      assert.deepEqual(evidence.numericInterval, { first: "19968", last: "19999" });
    } else if (name.includes("timeout")) {
      assert.equal(evidence.kind, "timeout");
      assert.equal(evidence.lockTime, 125);
    } else assert.equal(evidence.oracleIndices.length, 2);
  }
});

test("strict references require all fields and do not auto-approve an offer", async () => {
  const opts = { requireTerms: true };
  const r = await review(verifier, [sample], reference, opts);
  assert.equal(r.verdict, "incomplete");
  assert.deepEqual(r.unreferenced, ["profile", "bits", "parties", "funding", "exits"]);
  assert.deepEqual(r.missing, r.unreferenced);
  const exact = await topReview({ ...opts, requireBackups: true });
  assert.equal(exact.checked.length, 11);
  assert.equal(exact.verdict, "match");
  assert.deepEqual(exact.differences, { count: 0, details: [] });
  const { el, run } = page();
  await run("walk");
  assert.ok(el("report").textContent.includes("Approved offer ID · No reference"));
  await run("step-1");
  assert.ok(el("report").textContent.includes("Approved offer ID · No reference"));
  await run("step-2");
  assert.ok(el("report").textContent.includes("Approved offer ID · Matches"));
  assert.ok(el("status").textContent.includes("backup acknowledgments"));
  el("docs").files = [new File([sample], "demo.hdk")];
  el("policy").files = [new File([reference], "expected.json")];
  el("requireTerms").checked = true;
  assert.equal(await run(), "incomplete");
  assert.ok(el("status").textContent.includes("Payouts and locktimes"));
});

test("lookup is scoped to pre-signed exit outputs, never collateral, change or wallet inputs", async () => {
  const terms = JSON.parse(top("reference.json"));
  const named = terms.exits.find((e) => e.label === "liquidate-07");
  const address = verifier.regtestAddress(named.outputs[1].script);
  const target = { address, outcome: named.label, payoutSats: named.outputs[1].sats };
  const full = await topReview({
    ...target,
    address: address.toUpperCase(),
    requireTerms: true,
    ...topChecks,
  });
  assert.equal(full.verdict, "match");
  assert.equal(full.payoutCheck.address, address);
  assert.deepEqual(full.payoutCheck.matches, [
    {
      exit: terms.exits.indexOf(named),
      label: named.label,
      output: 1,
      sats: "1798500",
      kind: "outcome",
      lockTime: 0,
    },
  ]);
  assert.equal(full.evidence.settlement.kind, "outcome");
  assert.equal(full.evidence.settlement.receiptKind, "event");
  assert.equal(full.addresses[full.evidence.settlement.outputs[1].script], address);
  assert.equal((await topReview({ address })).payoutCheck.matches.length, 13);
  for (const opts of [
    { ...target, payoutSats: "1798501" },
    { ...target, outcome: "repay" },
    { address: verifier.regtestAddress(terms.funding.change[0].script) },
    { address: verifier.regtestAddress(full.collateralScript) },
  ]) {
    const miss = await topReview(opts);
    assert.equal(miss.verdict, "mismatch");
    assert.deepEqual(miss.mismatches, ["payout"]);
    assert.equal(miss.payoutCheck.matched, false);
  }
  for (const opts of [
    { address: corrupt(address) },
    { address: "" },
    { outcome: "repay" },
    { payoutSats: "1" },
    { address, payoutSats: "0" },
    { address, payoutSats: "01" },
    { address, payoutSats: "2e2" },
  ])
    await assert.rejects(topReview(opts));
  const partial = await review(verifier, [top("offer.hdk")], "{}", target);
  assert.equal(partial.verdict, "incomplete");
  assert.equal(partial.payoutCheck.matched, true);
  const { el, run } = page();
  el("docs").files = [new File([top("archive.hdk")], "contract.hdk")];
  el("policy").files = [new File([top("reference.json")], "reference.json")];
  for (const [k, v] of Object.entries(target)) el(k).value = v;
  assert.equal(await run(), "match", el("status").textContent);
  assert.ok(el("report").textContent.includes(address));
  assert.ok(el("report").textContent.includes("✓ Your payout"));
  el("payoutSats").value = "1798501";
  assert.equal(await run(), "mismatch");
  assert.ok(el("report").textContent.includes("No pre-signed exit output"));
  const cli = (sats) =>
    spawnSync(
      "node",
      [
        "dist/dhc-verify.mjs",
        "--policy",
        "walkthrough/topup/reference.json",
        "--require-terms",
        "--address",
        address,
        "--outcome",
        target.outcome,
        "--payout-sats",
        sats,
        "walkthrough/topup/archive.hdk",
      ],
      { encoding: "utf8" },
    );
  assert.deepEqual(JSON.parse(cli(target.payoutSats).stdout).payoutCheck, full.payoutCheck);
  assert.equal(cli("1798501").status, 1);
});

test("show the exact changed destination and amount, and bound the number of differences displayed", async () => {
  const terms = JSON.parse(top("reference.json"));
  const outputs = terms.exits[2].outputs;
  outputs[1].script = outputs[0].script;
  outputs[1].sats = "1798499";
  const changed = await check([top("archive.hdk")], terms);
  assert.equal(changed.differences.count, 2);
  assert.deepEqual(
    changed.differences.details.map((d) => d.path),
    ["exits[2].outputs[1].sats", "exits[2].outputs[1].script"],
  );
  const { el, run } = page();
  el("docs").files = [new File([top("archive.hdk")], "update.hdk")];
  el("policy").files = [new File([JSON.stringify(terms)], "local.json")];
  assert.equal(await run(), "mismatch");
  assert.ok(el("report").textContent.includes('exits[2].outputs[1].sats · "liquidate-01"'));
  for (const exit of terms.exits)
    for (const o of exit.outputs) {
      o.script = "6a";
      o.sats = "10";
    }
  const many = await check([top("archive.hdk")], terms);
  assert.equal(many.differences.count, 48);
  assert.equal(many.differences.details.length, 24);
  assert.deepEqual(many.mismatches, ["exits"]);
});

test("the six exported Rust restarts preserve local progress without supplying policy approval", async () => {
  const input = from("restart");
  const states = [
    ["review", "borrower", "review", false],
    ["approved", "borrower", "awaiting-accept", true],
    ["accepted", "lender", "awaiting-sign", true],
    ["signed", "borrower", "awaiting-backups", true],
    ["one-backup", "borrower", "awaiting-backups", true],
    ["complete", "lender", "backed-up", true],
  ];
  const files = (name) => ({ exchange: input(name + ".hdkx"), pins: input(name + ".pins.json") });
  const policy = input("approved.json");
  const run = (opts, reference = policy, frames = []) =>
    review(verifier, frames, reference, { requireTerms: true, requireBackups: true, ...opts });
  const { el, run: submit } = page();
  for (const [name, role, stage, approved] of states) {
    const opts = files(name);
    const report = await run(opts);
    const complete = stage === "backed-up";
    assert.equal(report.exchange.stage.kind, stage);
    assert.equal(report.exchange.role, role);
    assert.equal(report.exchange.localApprovalPinned, approved);
    assert.equal(report.exchange.signaturesVerified, true);
    assert.equal(report.exchange.verifiedFullyAcknowledgedArchive, complete);
    assert.equal(report.exchange.rollbackProtection, false);
    assert.equal(report.verdict, complete ? "match" : "incomplete");
    const path = "walkthrough/restart/" + name;
    const flags = [
      "--exchange",
      path + ".hdkx",
      "--pins",
      path + ".pins.json",
      "--policy",
      "walkthrough/restart/approved.json",
      "--require-terms",
      "--require-backups",
    ];
    const cli = spawnSync("node", ["dist/dhc-verify.mjs", ...flags], { encoding: "utf8" });
    assert.equal(cli.status, complete ? 0 : 2, cli.stderr);
    assert.deepEqual(JSON.parse(cli.stdout).exchange, report.exchange);
    for (const [key, file] of Object.entries({ ...opts, policy }))
      el(key).files = [new File([file], key)];
    el("requireBackups").checked = true;
    el("requireTerms").checked = true;
    assert.equal(await submit(), report.verdict, el("status").textContent);
    assert.ok(el("report").textContent.includes(report.exchange.transcriptSha256));
  }
  const ready = files("complete");
  const unpinned = await run(ready, input("pre-sign.json"));
  assert.deepEqual(unpinned.missing, ["offerId"]);
  assert.equal(unpinned.verdict, "incomplete");
  assert.equal(unpinned.exchange.localApprovalPinned, true);
  assert.deepEqual(unpinned.actual, (await check([input("Lender.hdk")], {})).actual);
  const changed = JSON.parse(ready.pins);
  changed.role = "borrower";
  for (const opts of [
    { pins: ready.pins },
    { exchange: ready.exchange },
    { ...ready, pins: files("approved").pins },
    { ...ready, pins: Buffer.from(JSON.stringify(changed)) },
  ])
    await assert.rejects(run(opts));
  await assert.rejects(run(ready, policy, [input("Lender.hdk")]));
  el("exchange").files = [new File([files("signed").exchange], "stale")];
  assert.equal(await submit(), "error");
  assert.equal(el("report").textContent, "");
});

test("a linked lender approval and fully signed splice reveal the same changed payment destination", async () => {
  const pre = await topReview({ previous: topChecks.previous, lenderPsbt: topChecks.lenderPsbt });
  const after = await topReview({ previous: topChecks.previous, funding: topChecks.funding });
  assert.deepEqual(after.evidence.update, pre.evidence.update);
  const { previousSats, nextSats, collateralDeltaSats, prior } = after.evidence.update;
  assert.deepEqual(
    [previousSats, nextSats, collateralDeltaSats],
    ["10000000", "12000000", "2000000"],
  );
  assert.equal(prior.length, 1);
  const [old] = prior;
  assert.equal(old.offerId, JSON.parse(initial("reference.json")).offerId);
  assert.equal(old.input, 0);
  assert.equal(old.oracleKeysChanged, false);
  assert.equal(old.eventChanged, true);
  assert.equal(old.menu.changed.filter((c) => c.amountsChanged).length, 13);
  assert.deepEqual(
    old.menu.changed.filter((c) => c.destinationsChanged).map((c) => c.label),
    ["liquidate"],
  );
  assert.equal(old.changedSignerKeys.length, 4);
  assert.deepEqual(old.menu.added, []);
  assert.deepEqual(old.menu.removed, []);
  assert.equal((await topReview({})).evidence.update, null);
  const { el, run } = page();
  await run("walk");
  assert.equal(await run("step-5"), "match");
  assert.ok(
    el("report").textContent.includes("10,000,000 sats → 12,000,000 sats (+2,000,000 sats)"),
  );
  assert.ok(
    el("report").textContent.includes(
      'New or reordered destinations on shared outcomes"liquidate"',
    ),
  );
});

test("separate announcement copies must cover exactly the independently pinned signers", async () => {
  for (const name of ["typed-repay", "typed-numeric-2of3", "hashcover-quorum-2of3"]) {
    const bytes = fixture(name);
    const { offer: raw } = JSON.parse(bytes.subarray(42));
    const refs = [raw.announcement, ...(raw.policy?.additional ?? []).map(([, a]) => a)];
    // Synthetic test records only. The live rehearsal pins the key before the offer.
    const policy = JSON.stringify((await review(verifier, [bytes])).actual);
    const files = refs.map((a) => JSON.stringify(a));
    const run = (announcements) => review(verifier, [bytes], policy, { announcements });
    const r = await run(files.toReversed());
    assert.equal(r.verdict, "match");
    assert.deepEqual(r.evidence.announcements, { matched: files.length, source: "files" });
    await assert.rejects(run(files.slice(1)), /one announcement/);
    if (files.length > 1) await assert.rejects(run(files.with(1, files[0])), /duplicate/);
    await assert.rejects(run(files.with(0, files[0].replace("{", '{"signature":"wrong",'))));
    await assert.rejects(run(files.with(0, JSON.stringify({ ...refs[0], unsigned: [] }))));
    Object.values(refs[0].commitments)[0][0] ^= 1;
    await assert.rejects(run(files.with(0, JSON.stringify(refs[0]))), /commitments/);
  }
  let contacted = false;
  for (const p of [
    {},
    { ...expected, oracleKeys: [wrong] },
    { ...expected, threshold: undefined },
    { ...expected, eventId: "00".repeat(32) },
  ]) {
    await assert.rejects(
      review(verifier, [sample], JSON.stringify(p), {
        lookupAnnouncements: async () => {
          contacted = true;
        },
      }),
      /matching independent/,
    );
  }
  assert.equal(contacted, false);
});

test("local HTML and CLI summarize contract coverage, including optional announcement files", async () => {
  const { el, run } = page();
  const raw = JSON.parse(sample.subarray(42)).offer.announcement;
  el("docs").files = [new File([sample], "archive.hdk")];
  el("policy").files = [new File([reference], "reference.json")];
  el("announcements").files = [new File([JSON.stringify(raw)], "signed.json")];
  assert.equal(await run(), "match", el("status").textContent);
  assert.match(el("report").textContent, /1 matched via files/);
  el("announcements").files = [new File(["{}"], "bad.json")];
  assert.equal(await run(), "error");
  assert.doesNotMatch(el("report").textContent, /1 matched via files/);
  const cli = (...args) =>
    spawnSync(
      process.execPath,
      [
        "dist/dhc-verify.mjs",
        "--summary",
        "--policy",
        "example-policy.json",
        "example.hdk",
        ...args,
      ],
      { encoding: "utf8" },
    );
  const complete = cli();
  assert.equal(complete.status, 0);
  assert.match(complete.stdout, /9,990,000 sats/);
  assert.match(complete.stdout, /Timeout at height 120/);
  assert.match(complete.stdout, /profile, bits, parties, funding, exits/);
  assert.equal(cli("--require-backups").status, 2);
  for (const url of [
    "https://example.com",
    "http://127.0.0.1:0",
    "http://127.0.0.1:80/path",
    "http://user@127.0.0.1:1",
    "http://127.0.0.1:65536",
  ]) {
    const r = cli("--oracle-url", url);
    assert.equal(r.status, 1);
    assert.match(r.stderr, /loopback/);
  }
});

test("loopback reads check pinned identity first and never follow redirects", async () => {
  const seen = [];
  const key = expected.oracleKeys[0];
  const announcement = JSON.parse(sample.subarray(42)).offer.announcement;
  let response = "wrong-key";
  const server = createServer((req, res) => {
    seen.push([req.method, req.url, req.headers.authorization]);
    if (req.url === "/v1/key")
      return res.end(JSON.stringify(response === "wrong-key" ? wrong : key));
    if (response === "redirect") return res.writeHead(302, { location: "/x" }).end();
    if (response === "oversize") return res.end(" ".repeat(MAX_FRAME_SIZE + 1));
    return res.end(JSON.stringify(announcement));
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  try {
    const url = "http://127.0.0.1:" + server.address().port;
    const run = () =>
      review(verifier, [sample], reference, { lookupAnnouncements: localLookups([url]) });
    await assert.rejects(run(), /trusted key/);
    assert.deepEqual(seen, [["GET", "/v1/key", undefined]]);
    for (const [mode, reason] of [
      ["redirect", /HTTP 302/],
      ["oversize", /size limit/],
    ]) {
      response = mode;
      await assert.rejects(run(), reason);
    }
    response = "ok";
    const report = await run();
    assert.deepEqual(report.evidence.announcements, { matched: 1, source: "loopback" });
    assert.deepEqual(
      seen.slice(1),
      Array(3)
        .fill([
          ["GET", "/v1/key", undefined],
          ["GET", "/v1/events/" + expected.eventId + "/announcement", undefined],
        ])
        .flat(),
    );
  } finally {
    server.close();
  }
});

async function withP2mrControlByte(fundingBytes, controlByte) {
  const original = fundingBytes.toString().trim();
  const decoded = Buffer.from(original, "hex");
  // Input 0's 33-byte P2MR control block sits immediately before the 4-byte lockTime.
  const controlStart = decoded.length - 4 - 33;
  assert.equal(decoded[controlStart], 0xc1);
  decoded[controlStart] = controlByte;
  const changed = decoded.toString("hex");
  const before = await parseCanonicalFundingTx(hexToBytes(original));
  const after = await parseCanonicalFundingTx(hexToBytes(changed));
  assert.equal(before.txid, after.txid);
  assert.equal(after.inputs[0].witness.at(-1)[0], controlByte);
  return Buffer.from(changed);
}

async function withP2mrAnnex(fundingBytes) {
  const original = fundingBytes.toString().trim();
  const decoded = Buffer.from(original, "hex");
  const before = await parseCanonicalFundingTx(hexToBytes(original));
  assert.equal(before.inputs.length, 1);
  assert.equal(before.inputs[0].witness.length, 3);
  // Locate input 0's witness stack count byte directly by walking back over the 3 items.
  let pos = decoded.length - 4;
  for (let i = before.inputs[0].witness.length - 1; i >= 0; i--) {
    const len = before.inputs[0].witness[i].length;
    pos -= len + (len < 0xfd ? 1 : 3);
  }
  const stackCountPos = pos - 1;
  assert.equal(decoded[stackCountPos], 3);
  const mutated = Buffer.concat([
    decoded.subarray(0, stackCountPos),
    Buffer.from([4]),
    decoded.subarray(stackCountPos + 1, decoded.length - 4),
    Buffer.from([0x01, 0x50]),
    decoded.subarray(decoded.length - 4),
  ]);
  const changed = mutated.toString("hex");
  const after = await parseCanonicalFundingTx(hexToBytes(changed));
  assert.equal(before.txid, after.txid);
  assert.equal(after.inputs[0].witness.at(-1)[0], 0x50);
  return Buffer.from(changed);
}

async function buildExchange(frames, role, party, approvedHex) {
  const parts = [EXCHANGE_TRANSCRIPT_PREFIX];
  for (let i = 0; i < 5; i++) {
    const slot = frames[i] ?? new Uint8Array(0);
    const len = new Uint8Array(4);
    new DataView(len.buffer).setUint32(0, slot.length, false);
    parts.push(len, slot);
  }
  const exchange = Buffer.concat(parts);
  const transcript_sha256 = bytesToHex(await sha256(exchange));
  const pins = serializeExchangePinsBytes({
    role,
    party,
    approved: approvedHex,
    transcript_sha256,
  });
  return { exchange, pins };
}

test("hashstone target accepts HashCover contracts, top-ups and exchanges while documenting bare root limits", async () => {
  const noTarget = await review(verifier, [sample], reference);
  assert.equal(noTarget.verdict, "match");
  assert.equal(noTarget.target, null);

  const initialMatch = await review(verifier, archives(initial), initial("reference.json"), {
    requireTerms: true,
    requireBackups: true,
    funding: initial("funding.hex"),
    target: "hashstone",
  });
  assert.equal(initialMatch.verdict, "match");
  assert.deepEqual(initialMatch.target, {
    name: "hashstone",
    requiredProfile: "hash-cover",
    requiredLeafVersion: "0xc0",
    contractChecked: true,
    predecessorsChecked: 0,
    fundingWitnessesVerified: true,
    bareScriptRootsChecked: false,
    nodeRulesChecked: false,
  });
  assert.match(initialMatch.limits, /bare P2MR script roots and addresses/i);
  assert.match(initialMatch.limits, /active node consensus or policy rules/i);

  const topupMatch = await topReview({ ...topChecks, requireTerms: true, target: "hashstone" });
  assert.equal(topupMatch.verdict, "match");
  assert.deepEqual(topupMatch.target, {
    name: "hashstone",
    requiredProfile: "hash-cover",
    requiredLeafVersion: "0xc0",
    contractChecked: true,
    predecessorsChecked: 1,
    fundingWitnessesVerified: true,
    bareScriptRootsChecked: false,
    nodeRulesChecked: false,
  });

  // Compact HashCover fixtures pass with --observed, honestly leaving funding witnesses unverified.
  for (const name of ["hashcover-repay", "hashcover-numeric-2of3", "hashcover-topup-repay"]) {
    const observed = readFileSync(fixtures + name + "/funding.hex");
    const r = await review(verifier, [fixture(name)], "{}", { observed, target: "hashstone" });
    assert.equal(r.verdict, "incomplete");
    assert.equal(r.target.name, "hashstone");
    assert.equal(r.target.fundingWitnessesVerified, false);
    assert.equal(r.target.bareScriptRootsChecked, false);
  }

  // Bare P2MR address check succeeds without asserting hidden leaf compatibility.
  const initialTerms = JSON.parse(initial("reference.json"));
  const payoutAddr = verifier.regtestAddress(initialTerms.exits[0].outputs[0].script);
  const addrCheck = await review(verifier, archives(initial), initial("reference.json"), {
    address: payoutAddr,
    target: "hashstone",
  });
  assert.equal(addrCheck.verdict, "match");
  assert.equal(addrCheck.payoutCheck.matched, true);
  assert.equal(addrCheck.target.bareScriptRootsChecked, false);

  // Saved HashCover exchange restores cleanly under hashstone.
  const saved = await buildExchange(
    transcripts(initial),
    "borrower",
    initialTerms.parties.borrower,
    initialTerms.offerId,
  );
  const restored = await review(verifier, [], initial("reference.json"), {
    ...saved,
    requireTerms: true,
    requireBackups: true,
    target: "hashstone",
  });
  assert.equal(restored.verdict, "match");
  assert.equal(restored.target.name, "hashstone");
  assert.equal(restored.target.fundingWitnessesVerified, false);

  // HashCover contract paired with a user policy expecting "typed" mismatches instead of matching.
  const typedPolicy = { ...initialTerms, profile: "typed" };
  const profileMismatch = await review(
    verifier,
    archives(initial),
    JSON.stringify(typedPolicy),
    { target: "hashstone" },
  );
  assert.equal(profileMismatch.verdict, "mismatch");
  assert.deepEqual(profileMismatch.mismatches, ["profile"]);
});

test("hashstone target refuses Typed contracts, exchanges, predecessors, wallet proofs and bad targets", async () => {
  // Typed contract refused at every stage and even when user policy says "typed".
  for (const [frames, policy] of [
    [[sample], reference],
    [[sample], "{}"],
    [[sample], JSON.stringify({ ...expected, profile: "typed" })],
    [[offer], "{}"],
    [[offer, accept], reference],
    [[fixture("typed-repay")], "{}"],
    [[fixture("typed-quorum-2of3")], "{}"],
  ]) {
    await assert.rejects(
      review(verifier, frames, policy, { target: "hashstone" }),
      /hashstone.*Typed \(0xc2\)/,
    );
  }

  // Typed saved exchanges refused even when approved.json explicitly sets profile: "typed".
  const restart = from("restart");
  for (const stage of ["review", "complete"]) {
    await assert.rejects(
      review(verifier, [], restart("approved.json"), {
        exchange: restart(stage + ".hdkx"),
        pins: restart(stage + ".pins.json"),
        requireTerms: true,
        requireBackups: true,
        target: "hashstone",
      }),
      /hashstone.*Typed \(0xc2\)/,
    );
  }

  // Incompatible Typed predecessor refused before lender preapproval or funding verification.
  const typedPrevArchive = fixture("typed-quorum-2of3");
  const typedPrevId = Buffer.from(parseFrameHeader(typedPrevArchive).offerIdHex);
  const typedPrevFunding = readFileSync(fixtures + "typed-quorum-2of3/funding.hex");
  const typedPrev = { archive: typedPrevArchive, id: typedPrevId, funding: typedPrevFunding };
  for (const opts of [
    { previous: [typedPrev], lenderPsbt: topChecks.lenderPsbt },
    { previous: [typedPrev], funding: topChecks.funding },
  ]) {
    await assert.rejects(
      topReview({ ...opts, target: "hashstone" }),
      /predecessor contract.*Typed \(0xc2\)/,
    );
  }

  // Incompatible 0xc2 P2MR wallet input proof refused for --funding, --observed and --previous.
  const typedWalletFunding = await withP2mrControlByte(initial("funding.hex"), 0xc3);
  const unknownLeafFunding = await withP2mrControlByte(initial("funding.hex"), 0xc5);
  const annexWalletFunding = await withP2mrAnnex(initial("funding.hex"));

  // Without target, legacy --observed still accepts matching body without checking witnesses.
  const legacyObserved = await review(verifier, archives(initial), initial("reference.json"), {
    observed: typedWalletFunding,
  });
  assert.equal(legacyObserved.verdict, "match");
  assert.equal(legacyObserved.target, null);

  for (const [opts, pattern] of [
    [{ observed: await withP2mrControlByte(initial("funding.hex"), 0xc0) }, /Malformed P2MR/],
    [{ funding: typedWalletFunding }, /funding input 0 uses Typed \(0xc2\)/],
    [{ observed: typedWalletFunding }, /funding input 0 uses Typed \(0xc2\)/],
    [{ funding: unknownLeafFunding }, /unsupported leaf version 0xc4/],
    [{ observed: unknownLeafFunding }, /unsupported leaf version 0xc4/],
    [{ funding: annexWalletFunding }, /non-standard annex/],
    [{ observed: annexWalletFunding }, /non-standard annex/],
  ]) {
    await assert.rejects(
      review(verifier, archives(initial), initial("reference.json"), {
        ...opts,
        target: "hashstone",
      }),
      pattern,
    );
  }

  // Predecessor funding tx with a 0xc2 wallet input proof is also refused.
  await assert.rejects(
    topReview({
      ...topChecks,
      previous: [{ ...approvedPrevious, funding: typedWalletFunding }],
      target: "hashstone",
    }),
    /predecessor .* funding input 0 uses Typed \(0xc2\)/,
  );

  // Invalid target values always fail.
  for (const badTarget of ["", "HASHSTONE", "typed", "shrincsnet", "unknown", null, 123]) {
    await assert.rejects(
      review(verifier, archives(initial), initial("reference.json"), { target: badTarget }),
      /Unsupported target/,
    );
  }
});

test("CLI and browser enforce --target hashstone and preserve legacy default", async () => {
  const cli = (...args) =>
    spawnSync(process.execPath, ["dist/dhc-verify.mjs", ...args], { encoding: "utf8" });

  // Positive CLI JSON & --summary for HashCover under --target hashstone.
  const a = "walkthrough/initial/";
  const okArgs = [
    "--target",
    "hashstone",
    "--require-terms",
    "--require-backups",
    "--policy",
    a + "reference.json",
    "--funding",
    a + "funding.hex",
    a + "archive.hdk",
    a + "borrower.ack",
    a + "lender.ack",
  ];
  const ok = cli(...okArgs);
  assert.equal(ok.status, 0, ok.stderr);
  const okJson = JSON.parse(ok.stdout);
  assert.equal(okJson.verdict, "match");
  assert.equal(okJson.target.name, "hashstone");
  assert.equal(okJson.target.fundingWitnessesVerified, true);
  assert.equal(okJson.target.bareScriptRootsChecked, false);

  const summary = cli("--summary", ...okArgs);
  assert.equal(summary.status, 0, summary.stderr);
  assert.match(summary.stdout, /Target\s+hashstone \(hash-cover \/ 0xc0 only/);
  assert.match(summary.stdout, /bare P2MR script roots and addresses/i);

  // CLI refuses Typed archive and Typed exchange (even with policy profile: "typed").
  for (const args of [
    ["--target", "hashstone", "--policy", "example-policy.json", "example.hdk"],
    [
      "--target",
      "hashstone",
      "--policy",
      "walkthrough/restart/approved.json",
      "--exchange",
      "walkthrough/restart/complete.hdkx",
      "--pins",
      "walkthrough/restart/complete.pins.json",
    ],
  ]) {
    const r = cli(...args);
    assert.equal(r.status, 1);
    const err = JSON.parse(r.stderr);
    assert.equal(err.verdict, "error");
    assert.match(err.message, /Typed \(0xc2\)/);
  }

  // CLI rejects bad, missing, empty, or duplicate --target flags.
  for (const args of [
    ["--target", "bogus", "example.hdk"],
    ["--target", "", "example.hdk"],
    ["--target"],
    ["--target", "hashstone", "--target", "hashstone", a + "archive.hdk"],
  ]) {
    const r = cli(...args);
    assert.equal(r.status, 1);
    assert.equal(JSON.parse(r.stderr).verdict, "error");
  }

  // Browser UI: target selector enforces Hashstone, reports limits, refuses Typed, and resets cleanly.
  const { el, event, run, status } = page();
  el("docs").files = archives(initial).map((f, i) => new File([f], "f" + i));
  el("policy").files = [new File([initial("reference.json")], "reference.json")];
  el("funding").files = [new File([initial("funding.hex")], "funding.hex")];
  el("target").value = "hashstone";
  assert.equal(await run(), "match", el("status").textContent);
  assert.ok(el("report").textContent.includes("Target compatibility"));
  assert.ok(el("report").textContent.includes("hash-cover (leaf 0xc0; Typed 0xc2 refused)"));
  assert.ok(el("report").textContent.includes("Bare P2MR script roots and addresses"));

  // Changing target invalidates previous report.
  el("target").value = "";
  event("target", "change");
  assert.equal(status(), "idle");
  assert.equal(el("report").textContent, "");

  // Browser refuses Typed contract and Typed exchange when Hashstone is selected.
  el("docs").files = [new File([sample], "example.hdk")];
  el("policy").files = [new File([reference], "example-policy.json")];
  el("funding").files = [];
  el("target").value = "hashstone";
  assert.equal(await run(), "error");
  assert.match(el("status").textContent, /Typed \(0xc2\)/);
  assert.equal(el("report").textContent, "");

  const restart = from("restart");
  el("docs").files = [];
  el("exchange").files = [new File([restart("complete.hdkx")], "complete.hdkx")];
  el("pins").files = [new File([restart("complete.pins.json")], "complete.pins.json")];
  el("policy").files = [new File([restart("approved.json")], "approved.json")];
  assert.equal(await run(), "error");
  assert.match(el("status").textContent, /Typed \(0xc2\)/);

  // Returning target to default restores legacy Typed verification without Target compatibility.
  el("target").value = "";
  event("target", "change");
  assert.equal(status(), "idle");
  el("docs").files = [new File([sample], "example.hdk")];
  el("policy").files = [new File([reference], "example-policy.json")];
  el("exchange").files = [];
  el("pins").files = [];
  assert.equal(await run(), "match", el("status").textContent);
  assert.ok(!el("report").textContent.includes("Target compatibility"));
});

const ladderInput = (file) => readFileSync("test/ladder/" + file);
const pairInput = (file) => readFileSync("test/disjoint/" + file);
const positionCli = (...args) =>
  spawnSync(process.execPath, ["dist/dhc-verify.mjs", ...args], { encoding: "utf8" });
const replay = (...args) =>
  spawnSync("bash", ["test/ladder/replay.sh", ...args], { encoding: "utf8" });

test("public ladder replay checks three isolated lots including collection after repayment", () => {
  const result = replay();
  assert.equal(result.status, 0, result.stderr);
  const r = JSON.parse(result.stdout);
  assert.equal(r.verdict, "match");
  assert.equal(r.outpoint, "8e36f9a5c6447197cf6a06bcc5781ba5721b8ef0d61a54e17ec06ddcdbfa44e9:0");
  assert.equal(r.signaturesPerParty, 50);
  assert.equal(r.stages.length, 10);
  assert.equal(r.stages[9].continuation, null);
  assert.equal(r.stages[2].continuation.sats, "140000");
  assert.deepEqual(r.history.map(({ txid }) => txid), [
    "43242e410770175c64011ccf70507dac7768efa1bc1be3fc8f5558d987c04587",
    "1ff78787ac3ba1afd344cc3ef72ec8c4d62c59f7add8b7f063e34ad5e691aeb8",
    "7a003b5f807cf0fc027bc791270c92102273d788a2de67b11d56e32d5e057f47",
    "2bd3d41e23e3ac4c77cba8d50447722677ca023eaadb9341365a08a4e444ff34",
    "8b14136fa57494600bec35c83b076786ebf8fda83c42781e8f2c8597dbbc467e",
    "75cb3a44f6939418eb9df43433d56b35bf8b1a917c3288c57de226816afc7ce6",
    "e2b8cd33c5c701283796fa9facfb177a142cd9a765d6b4f15241b8dae18ae3a2",
  ]);
  assert.deepEqual(r.history.filter(h => h.spend.kind === "delivery")
    .map(h => [h.spend.buyer, h.outputs[0].sats]),
    [["north", "17600"], ["west", "17600"], ["east", "17600"]]);
  assert.equal(r.history[5].outputs[0].sats, "138800");
  assert.deepEqual([r.remainingSats, r.uncollected], ["0", []]);
  assert.match(replay("--summary").stdout, /delivery 3 east/);
  const checked = JSON.parse(replay("--target", "hashstone").stdout);
  assert.equal(checked.target.name, "hashstone");
  assert.equal(checked.target.fundingWitnessesVerified, false);
  for (const flags of [["--target"], ["--target", "other"], ["--target", "hashstone", "--target", "hashstone"]])
    assert.equal(replay(...flags).status, 1);
  for (const option of [["--vout", "1"], ["--require-backups"], ["--parent", "example.hdk"]])
    assert.equal(replay(...option).status, 1);
});

test("ladder review rejects substituted terms, disconnected histories and bad witnesses", () => {
  const signed = ladderInput("ladder.json"), policy = ladderInput("policy.json");
  const tx = (name) => ladderInput(name + ".hex").toString().trim();
  const verify = (history = [], reference = policy, coin = tx("funding"), vout = 0) =>
    verifier.reviewLadder(signed, reference, coin, vout, history);
  assert.equal(verify().remainingSats, "200000");
  const split = tx("split-0"), next = tx("split-1");
  assert.equal(verify([next, split]).remainingSats, "160000");
  assert.throws(() => verify([], policy, tx("repay")));
  assert.throws(() => verify([], policy, tx("funding"), 1));
  for (const spends of [[split, split], [next], [tx("payout-0")], [split, corrupt(next.slice(0, -8)) + next.slice(-8)]])
    assert.throws(() => verify(spends));
  for (const mutate of [
    p => p.oracle = wrong,
    p => p.repay_fee_sat++,
    p => p.borrower = wrong,
    p => p.delivery.buyers.north = corrupt(p.delivery.buyers.north),
    p => delete p.delivery.buyers.east,
  ]) {
    const changed = JSON.parse(policy);
    mutate(changed);
    assert.throws(() => verify([], Buffer.from(JSON.stringify(changed))));
  }
});

test("two-event top-up review binds both approved policies and preserves each old payment", () => {
  const original = pairInput("parent.hdk"), updated = pairInput("successor.hdk");
  const before = pairInput("parent.json"), after = pairInput("successor.json");
  const r = verifier.reviewDisjoint(original, before, updated, after);
  assert.deepEqual(r.rows.find(x => x.row === "old/buyer-1").outputs.map(o => o.sats),
    ["100000000", "20000000"]);
  assert.equal(r.rows.find(x => x.row === "new/buyer-1").outputs[0].sats, "120000000");
  assert.notEqual(r.before.eventId, r.after.eventId);
  assert.throws(() => verifier.reviewDisjoint(updated, before, original, after));
  for (const field of ["offerId", "eventId", "lockedSats"]) {
    const changed = JSON.parse(before);
    changed[field] = corrupt(changed[field]);
    assert.throws(() => verifier.reviewDisjoint(original, Buffer.from(JSON.stringify(changed)), updated, after));
  }
  const args = ["--disjoint", "test/disjoint/successor.hdk", "--policy", "test/disjoint/successor.json",
    "--parent", "test/disjoint/parent.hdk", "--parent-policy", "test/disjoint/parent.json"];
  assert.deepEqual(JSON.parse(positionCli(...args).stdout), r);
  const typed = positionCli(...args, "--target", "hashstone");
  assert.equal(typed.status, 1);
  assert.match(typed.stderr, /hashstone.*Typed/);
  assert.equal(positionCli(...args.slice(0, -2)).status, 1);
  assert.equal(positionCli(...args, "--spend", "test/ladder/repay.hex").status, 1);
});

test("offline HTML keeps outstanding lots visible across repayment and clears stale agreement results", async () => {
  const { el, event, run, status } = page();
  // Domino does not implement HTMLSelectElement.value in all releases.
  Object.defineProperty(el("reviewMode"), "value", { writable: true, value: "ladder" });
  event("reviewMode", "change");
  const attach = (id, input, ...names) => {
    el(id).files = names.map(name => new File([input(name)], name));
    event(id, "change");
  };
  el("ladderVout").value = "0";
  attach("positionArchive", ladderInput, "ladder.json");
  attach("positionPolicy", ladderInput, "policy.json");
  attach("ladderFunding", ladderInput, "funding.hex");
  attach("ladderSpends", ladderInput, "repay.hex", "split-2.hex", "split-0.hex", "split-1.hex");
  assert.equal(await run(), "match", el("status").textContent);
  assert.match(el("report").textContent, /Lots without a collection3/);
  assert.match(el("report").textContent, /138,800 sats/);
  el("reviewMode").value = "disjoint";
  event("reviewMode", "change");
  assert.equal(status(), "idle");
  assert.equal(el("report").textContent, "");
  attach("positionArchive", pairInput, "successor.hdk");
  attach("positionPolicy", pairInput, "successor.json");
  attach("positionParent", pairInput, "parent.hdk");
  attach("parentPolicy", pairInput, "parent.json");
  assert.equal(await run(), "match", el("status").textContent);
  assert.match(el("report").textContent, /100,000,000 sats \+ 20,000,000 sats/);
  attach("parentPolicy", pairInput, "successor.json");
  assert.equal(await run(), "error");
  assert.equal(el("report").textContent, "");
});

test("the embedded ladder walks from a funded balance through a late collection using no user files", async () => {
  const { el, event, run } = page();
  Object.defineProperty(el("reviewMode"), "value", { writable: true, value: "ladder" });
  event("reviewMode", "change");
  assert.equal(await run("positionDemo"), "match", el("status").textContent);
  assert.match(el("status").textContent, /Synthetic example/);
  for (const [step, balance, lots] of [
    [1, "180,000", 0], [2, "160,000", 0], [3, "140,000", 1], [4, "0", 1], [5, "0", 0],
  ]) {
    assert.equal(await run("step-" + step), "match", el("status").textContent);
    assert.ok(el("report").textContent.includes("Collateral left in supplied history" + balance + " sats"));
    assert.ok(el("report").textContent.includes("Lots without a collection" + lots));
  }
  assert.match(el("report").textContent, /Collection · step 3 · east/);
  assert.equal(await run(), "error"); // The example cannot stand in for a missing file.
  el("reviewMode").value = "disjoint";
  event("reviewMode", "change");
  assert.equal(await run("positionDemo"), "match", el("status").textContent);
  assert.match(el("report").textContent, /Original event/);
  el("target").value = "hashstone";
  event("target", "change");
  assert.equal(await run("positionDemo"), "error");
  assert.match(el("status").textContent, /hashstone.*Typed/);
});
