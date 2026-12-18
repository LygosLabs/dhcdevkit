import { LADDER_LIMIT, positionModes, reviewPosition, positionSummary } from "./positions.js";
import { localLookups } from "./lookup.js";
import { summarize } from "./summary.js";
import { readFileSync, statSync } from "node:fs";
import { createVerifierSync } from "../hdk-wasm/dist/browser.js";
import { review, MAX_FRAME_SIZE, MAX_EXCHANGE_TRANSCRIPT_SIZE, PINS_LIMIT } from "./verify.js";

const usage = [
  "node dhc-verify.mjs [options] archive.hdk | offer.hdk [accept.hdk [sign.hdk]]",
  "node dhc-verify.mjs [options] --exchange state.hdkx --pins local-pins.json",
  "node dhc-verify.mjs --ladder signed.json --policy terms.json --observed funding.hex --vout 0 [--spend tx.hex ...]",
  "node dhc-verify.mjs --disjoint new.hdk --policy new.json --parent old.hdk --parent-policy old.json",
  "Use --ladder or --disjoint first. These reviews also support --summary and --target hashstone.",
  "",
  "Append borrower.ack and lender.ack in either order to verify backups.",
  "",
  "--exchange state.hdkx      Restore a saved exchange instead of individual frames.",
  "--pins local-pins.json     Separate trusted local record. Never take it from a courier.",
  "--policy expected.json     Compare with your own reference.",
  "--target TARGET            Use hashstone to require HashCover (0xc0) and reject Typed (0xc2).",
  "--summary                 Print a plain-language review instead of JSON.",
  "--announcement file.json  Compare one raw signed announcement per oracle, in any order.",
  "--oracle-url URL           Query http://127.0.0.1:PORT in trusted oracle order. Repeat per key.",
  "--require-terms            Also require profile, bits, both parties, funding and every exit.",
  "--address bcrt1...         Require at least one pre-signed exit output to this address.",
  "--outcome LABEL            Limit the address check to this exact outcome label or prefix.",
  "--payout-sats SATS         Require this exact amount for a matching output.",
  "--require-backups          Require signatures from both backup holders.",
  "--dlc-funding old.hex      Match the previous DLC output to input zero of the upgrade.",
  "--funding funding.hex      Verify every input signature against the archived funding plan.",
  "--observed funding.hex     Compare transaction body only. No witness checks.",
  "--previous old.hdk approved.id previous.hex",
  "                           Supply an earlier archive, independently saved offer ID file",
  "                           and earlier funding transaction. Repeat for multiple inputs.",
  "--lender-psbt lender.psbt  Check a preapproved update before the borrower signs.",
  "--receipt receipt.json     Verify the outcome against a supplied funding transaction.",
  "--spend tx.hex            Identify an observed HDK exit from its witness without a receipt.",
  "--close close.json        Require a cooperative spend of the ordered outputs and fee with --spend.",
  "--exit exit.hex            Compare all settlement bytes, including the witness.",
  "",
  "Exit 0 means the signed agreement matches the required expectations and supplied evidence.",
  "Exit 2 means incomplete. Exit 1 means mismatch or invalid input. No chain lookup.",
].join("\n");

function read(path, limit = MAX_FRAME_SIZE) {
  if (!path || path.startsWith("--")) throw new Error("Expected a file. Use --help.");
  const info = statSync(path);
  if (!info.isFile() || info.size > limit)
    throw new Error("Expected a regular file up to " + limit + " bytes.");
  return readFileSync(path);
}

function parse(args) {
  const options = { previous: [] },
    frames = [],
    urls = [],
    used = new Set();
  const files = new Map([
    ["--dlc-funding", "dlcFunding"],
    ["--funding", "funding"],
    ["--observed", "observed"],
    ["--exit", "exit"],
    ["--receipt", "receipt"],
    ["--spend", "spend"],
    ["--close", "close"],
    ["--lender-psbt", "lenderPsbt"],
  ]);
  let policy;
  while (args.length) {
    const arg = args.shift();
    if (!arg.startsWith("--")) {
      if (frames.length === 5) throw new Error("At most five message files are accepted.");
      frames.push(read(arg));
      continue;
    }
    if (used.has(arg) && !["--previous", "--announcement", "--oracle-url"].includes(arg))
      throw new Error("Duplicate option " + arg);
    used.add(arg);
    if (arg === "--announcement") {
      options.announcements ??= [];
      if (options.announcements.length >= 16) throw new Error("At most 16 announcements.");
      options.announcements.push(read(args.shift()));
    } else if (arg === "--oracle-url") urls.push(args.shift());
    else if (arg === "--summary") options.summary = true;
    else if (arg === "--exchange")
      options.exchange = read(args.shift(), MAX_EXCHANGE_TRANSCRIPT_SIZE);
    else if (arg === "--pins") options.pins = read(args.shift(), PINS_LIMIT);
    else if (arg === "--policy") policy = read(args.shift());
    else if (arg === "--require-terms") options.requireTerms = true;
    else if (["--address", "--outcome", "--payout-sats", "--target"].includes(arg)) {
      const val = args.shift();
      if (!val || val.startsWith("--")) throw new Error("Missing value for " + arg);
      options[arg === "--payout-sats" ? "payoutSats" : arg.slice(2)] = val;
    } else if (arg === "--require-backups") options.requireBackups = true;
    else if (arg === "--previous") {
      options.previous.push({
        archive: read(args.shift()),
        id: read(args.shift()),
        funding: read(args.shift()),
      });
    } else if (files.has(arg)) options[files.get(arg)] = read(args.shift());
    else throw new Error("Unknown option " + arg + ". Use --help.");
  }
  if (urls.length) options.lookupAnnouncements = localLookups(urls);
  return { frames, policy, options };
}
function parsePosition(args) {
  const mode = args[0].slice(2);
  const fields = positionModes[mode];
  const input = Object.create(null);
  let summary = false, size = 0;
  while (args.length) {
    const flag = args.shift();
    if (flag === "--summary" && !summary) {
      summary = true;
      continue;
    }
    const key = flag.slice(2);
    if (flag === "--target" && !("target" in input) && args.length) {
      input.target = args.shift();
      continue;
    }
    if (flag === "--spend" && mode === "ladder") {
      const raw = read(args.shift());
      size += raw.byteLength;
      input.spend ??= [];
      if (size > MAX_FRAME_SIZE || input.spend.length >= 128)
        throw new Error("Spend history exceeds the limit.");
      input.spend.push(raw);
      continue;
    }
    if (!flag.startsWith("--") || !fields.includes(key) || key in input)
      throw new Error("Unexpected or duplicate option for " + mode + " review.");
    input[key] = key === "vout" ? args.shift() : read(args.shift(),
      key === "ladder" ? LADDER_LIMIT : MAX_FRAME_SIZE);
  }
  return { input, summary };
}

const args = process.argv.slice(2);
if (args.length === 1 && args[0] === "--help") {
  console.log(usage);
} else {
  try {
    const verifier = createVerifierSync(Buffer.from(HDK_WASM, "base64"));
    if (["--ladder", "--disjoint"].includes(args[0])) {
      const { input, summary } = parsePosition(args);
      const report = reviewPosition(verifier, input);
      console.log(summary ? positionSummary(report) : JSON.stringify(report, null, 2));
    } else {
      const { frames, policy, options } = parse(args);
      const report = await review(verifier, frames, policy, options);
      console.log(options.summary ? summarize(report) : JSON.stringify(report, null, 2));
      process.exitCode = { match: 0, incomplete: 2, mismatch: 1 }[report.verdict];
    }
  } catch (error) {
    console.error(JSON.stringify({ verdict: "error", message: error.message }));
    process.exitCode = 1;
  }
}
