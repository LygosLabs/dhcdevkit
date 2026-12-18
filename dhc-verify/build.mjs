import { createHash } from "node:crypto";
import { readFileSync, writeFileSync, mkdirSync, copyFileSync } from "node:fs";
import { build } from "esbuild";
import assert from "node:assert/strict";

const base64 = (path) => readFileSync(path).toString("base64");
const wasm = base64("../hdk-wasm/dist/wasm/hdk_wasm_bg.wasm");
const read = (path) => readFileSync(path, "utf8");
// Explicit allowlist of synthetic public records for the embedded walkthrough.
const common = ["archive.hdk", "reference.json", "borrower.ack", "lender.ack", "funding.hex"];
const walkthrough = Object.fromEntries(
  [
    ...[...common, "approved.id", "offer.hdk", "accept.hdk", "sign.hdk"].map((f) => "initial/" + f),
    ...[...common, "lender.psbt", "receipt.json", "exit.hex"].map((f) => "topup/" + f),
  ].map((f) => [f, base64("walkthrough/" + f)]),
);
const positionSamples = Object.fromEntries(
  [
    ...["ladder.json", "policy.json", "funding.hex", "split-0.hex", "payout-0.hex",
      "split-1.hex", "payout-1.hex", "split-2.hex", "repay.hex", "payout-2.hex"]
      .map(f => "ladder/" + f),
    ...["parent.hdk", "parent.json", "successor.hdk", "successor.json"].map(f => "disjoint/" + f),
  ].map(f => [f, base64("test/" + f)]),
);
const buildFile = async (file, node = false) => {
  const result = await build({
    entryPoints: [file],
    bundle: true,
    platform: node ? "node" : "browser",
    write: false,
    format: node ? "esm" : "iife",
    target: "es2022",
    minify: true,
    legalComments: "inline",
    define: {
      "import.meta.url": JSON.stringify("file:///offline/"),
      WALKTHROUGH: JSON.stringify(walkthrough),
      POSITION_SAMPLES: JSON.stringify(positionSamples),
      HDK_WASM: JSON.stringify(wasm),
      DEMO: JSON.stringify(base64("example.hdk")),
      DEMO_POLICY: JSON.stringify(JSON.parse(read("example-policy.json"))),
    },
  });
  return result.outputFiles[0].text;
};
const app = await buildFile("app.js");
assert.ok(!app.toLowerCase().includes("</script"));
const html = read("index.html")
  .replace("<!-- STYLE -->", () => "<style>" + read("style.css") + "</style>")
  .replace("<!-- APP -->", () => "<script>" + app + "</script>");
mkdirSync("dist", { recursive: true });
writeFileSync("dist/dhc-verify.html", html);
writeFileSync("dist/dhc-verify.mjs", await buildFile("cli.js", true));
const notices = ["LICENSE", "THIRD_PARTY_NOTICES.txt"];
for (const name of notices) copyFileSync("../hdk-wasm/dist/" + name, "dist/" + name);
const sums = ["dhc-verify.html", "dhc-verify.mjs", ...notices].map((name) => {
  const digest = createHash("sha256")
    .update(readFileSync("dist/" + name))
    .digest("hex");
  return digest + "  " + name + "\n";
});
writeFileSync("dist/SHA256SUMS", sums.join(""));
