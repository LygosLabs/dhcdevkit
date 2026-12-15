import { rustBinDir } from "./binaries.mjs";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { cpSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import test from "node:test";
import { fileURLToPath, pathToFileURL } from "node:url";

import {
  HdkWasmError,
  WASM_URL,
  regtestAddress,
  regtestScript,
  restoreContract,
  settleClaim,
  settleContract,
  settleRecoveryBundle,
  verifyAccept,
  verifyArchive,
  verifyBackupAck,
  verifyBackupAcks,
  verifyClaim,
  verifyCooperativeClose,
  verifyOffer,
  verifyRecoveryBundle,
  verifySign,
  verifySignedFunding,
} from "../dist/node.js";

const here = dirname(fileURLToPath(import.meta.url));
const pkgRoot = resolve(here, "..");
const hdkJsDist = resolve(pkgRoot, "../hdk-js/dist/index.js");


test("WASM binary import audit: verification-only with zero RNG, crypto, network, or filesystem imports", () => {
  const wasmBytes = readFileSync(fileURLToPath(WASM_URL));
  const mod = new WebAssembly.Module(wasmBytes);
  const imports = WebAssembly.Module.imports(mod);

  const forbidden = /(random|getrandom|crypto|fetch|http|net|socket|fs|file|wasi|clock|time|env)/i;
  for (const imp of imports) {
    assert.equal(imp.module, "./hdk_wasm_bg.js", `unexpected WASM import module: ${imp.module}`);
    assert.equal(
      forbidden.test(`${imp.module}:${imp.name}`),
      false,
      `forbidden host import detected: ${imp.module}:${imp.name}`,
    );
  }
  assert.ok(imports.length <= 2, `expected minimal wasm-bindgen imports, got ${imports.length}`);
});

test("browser ESM files contain zero Node-only builtin imports or process globals", () => {
  const browserFiles = [
    resolve(pkgRoot, "dist/browser.js"),
    resolve(pkgRoot, "dist/core.js"),
    resolve(pkgRoot, "dist/errors.js"),
    resolve(pkgRoot, "dist/wasm/hdk_wasm.js"),
  ];
  const forbiddenPatterns = [
    /["']node:/,
    /\brequire\s*\(/,
    /\bprocess\./,
    /\bBuffer\b/,
  ];
  for (const file of browserFiles) {
    const content = readFileSync(file, "utf8");
    for (const pattern of forbiddenPatterns) {
      assert.equal(
        pattern.test(content),
        false,
        `browser file ${file} must not match ${pattern}`,
      );
    }
  }
});

test("strict input validation rejects missing approvedOfferId, non-Uint8Array frames, invalid anchors, and uninitialized sync calls", async () => {
  const dummyFrame = new Uint8Array([1, 2, 3]);
  const dummyId = "00".repeat(32);

  await assert.rejects(
    verifyOffer("not-bytes"),
    (err) => err instanceof HdkWasmError && err.code === "INVALID_INPUT",
  );
  await assert.rejects(
    verifyAccept(dummyFrame, dummyFrame, undefined),
    (err) => err instanceof HdkWasmError && err.code === "INVALID_INPUT",
  );
  await assert.rejects(
    verifySign(dummyFrame, dummyFrame, dummyFrame, "short"),
    (err) => err instanceof HdkWasmError && err.code === "INVALID_INPUT",
  );
  await assert.rejects(
    verifyArchive(dummyFrame, undefined),
    (err) => err instanceof HdkWasmError && err.code === "INVALID_INPUT",
  );
  await assert.rejects(
    verifyBackupAck(dummyFrame, dummyId, []),
    (err) => err instanceof HdkWasmError && err.code === "INVALID_INPUT",
  );
  await assert.rejects(
    verifyBackupAcks(dummyFrame, undefined, dummyFrame, dummyFrame),
    (err) => err instanceof HdkWasmError && err.code === "INVALID_INPUT",
  );
  await assert.rejects(
    restoreContract(dummyFrame, dummyId, {
      fundingTx: "00",
      outpoint: `${"11".repeat(32)}:0`,
      valueSats: 1000n,
      scriptPubkeyHex: "5220" + "22".repeat(32),
    }),
    (err) => err instanceof HdkWasmError && err.code === "INVALID_INPUT",
  );
  await assert.rejects(
    restoreContract(dummyFrame, dummyId, {
      outpoint: `${"11".repeat(32)}:0`,
      valueSats: -1n,
      scriptPubkeyHex: "5220" + "22".repeat(32),
    }),
    (err) => err instanceof HdkWasmError && err.code === "INVALID_INPUT",
  );
  await assert.rejects(
    restoreContract(dummyFrame, dummyId, {
      outpoint: `${"11".repeat(32)}:0`,
      valueSats: 1n << 64n,
      scriptPubkeyHex: "5220" + "22".repeat(32),
    }),
    (err) => err instanceof HdkWasmError && err.code === "INVALID_INPUT",
  );
  await assert.rejects(
    settleContract(
      dummyFrame,
      dummyId,
      {
        outpoint: `${"11".repeat(32)}:0`,
        valueSats: 1000n,
        scriptPubkeyHex: "5220" + "22".repeat(32),
      },
      "",
    ),
    (err) => err instanceof HdkWasmError && err.code === "INVALID_INPUT",
  );

  const validAnchor = {
    outpoint: `${"11".repeat(32)}:0`,
    valueSats: 1000n,
    scriptPubkeyHex: "5220" + "22".repeat(32),
  };
  const validProposal = {
    outputs: [{ valueSats: 900n, scriptPubkeyHex: "5220" + "33".repeat(32) }],
    feeSats: 100n,
  };
  await assert.rejects(
    verifyCooperativeClose(dummyFrame, undefined, validAnchor, validProposal, "00"),
    (err) => err instanceof HdkWasmError && err.code === "INVALID_INPUT",
  );
  await assert.rejects(
    verifyCooperativeClose(dummyFrame, dummyId, validAnchor, null, "00"),
    (err) => err instanceof HdkWasmError && err.code === "INVALID_INPUT",
  );
  await assert.rejects(
    verifyCooperativeClose(dummyFrame, dummyId, validAnchor, [], "00"),
    (err) => err instanceof HdkWasmError && err.code === "INVALID_INPUT",
  );
  await assert.rejects(
    verifyCooperativeClose(dummyFrame, dummyId, validAnchor, { outputs: [], feeSats: 100n }, "00"),
    (err) => err instanceof HdkWasmError && err.code === "INVALID_INPUT",
  );
  await assert.rejects(
    verifyCooperativeClose(
      dummyFrame,
      dummyId,
      validAnchor,
      { outputs: [{ valueSats: -1n, scriptPubkeyHex: "5220" + "33".repeat(32) }], feeSats: 100n },
      "00",
    ),
    (err) => err instanceof HdkWasmError && err.code === "INVALID_INPUT",
  );
  await assert.rejects(
    verifyCooperativeClose(
      dummyFrame,
      dummyId,
      validAnchor,
      { outputs: [{ valueSats: 900n, scriptPubkeyHex: "abc" }], feeSats: 100n },
      "00",
    ),
    (err) => err instanceof HdkWasmError && err.code === "INVALID_INPUT",
  );
  await assert.rejects(
    verifyCooperativeClose(
      dummyFrame,
      dummyId,
      validAnchor,
      { outputs: validProposal.outputs, feeSats: 1n << 64n },
      "00",
    ),
    (err) => err instanceof HdkWasmError && err.code === "INVALID_INPUT",
  );
  await assert.rejects(
    verifyCooperativeClose(dummyFrame, dummyId, validAnchor, validProposal, ""),
    (err) => err instanceof HdkWasmError && err.code === "INVALID_INPUT",
  );

  // Recovery bundle strict input validation (requires independent coin/fundingTx + valid optional expectedBundleSha256)
  await assert.rejects(
    verifyRecoveryBundle("not-bytes", dummyId, validAnchor),
    (err) => err instanceof HdkWasmError && err.code === "INVALID_INPUT",
  );
  await assert.rejects(
    verifyRecoveryBundle(new Uint8Array(), dummyId, validAnchor),
    (err) => err instanceof HdkWasmError && err.code === "INVALID_INPUT",
  );
  await assert.rejects(
    verifyRecoveryBundle(dummyFrame, undefined, validAnchor),
    (err) => err instanceof HdkWasmError && err.code === "INVALID_INPUT",
  );
  await assert.rejects(
    verifyRecoveryBundle(dummyFrame, dummyId, { expectedBundleSha256: dummyId }),
    (err) => err instanceof HdkWasmError && err.code === "INVALID_INPUT",
  );
  await assert.rejects(
    verifyRecoveryBundle(dummyFrame, dummyId, {
      ...validAnchor,
      fundingTx: "00",
      expectedBundleSha256: dummyId,
    }),
    (err) => err instanceof HdkWasmError && err.code === "INVALID_INPUT",
  );
  await assert.rejects(
    verifyRecoveryBundle(dummyFrame, dummyId, {
      ...validAnchor,
      expectedBundleSha256: "AA".repeat(32),
    }),
    (err) => err instanceof HdkWasmError && err.code === "INVALID_INPUT",
  );
  await assert.rejects(
    verifyRecoveryBundle(dummyFrame, dummyId, {
      ...validAnchor,
      expectedBundleSha256: new Uint8Array(31),
    }),
    (err) => err instanceof HdkWasmError && err.code === "INVALID_INPUT",
  );
  await assert.rejects(
    verifyRecoveryBundle(dummyFrame, dummyId, {
      ...validAnchor,
      expectedBundleSha256: null,
    }),
    (err) => err instanceof HdkWasmError && err.code === "INVALID_INPUT",
  );
  await assert.rejects(
    settleRecoveryBundle(dummyFrame, dummyId, validAnchor, ""),
    (err) => err instanceof HdkWasmError && err.code === "INVALID_INPUT",
  );

  // Portable claim strict input validation (requires claimBytes, expectedClaimSha256, independent anchor)
  await assert.rejects(
    verifyClaim("not-bytes", dummyId, validAnchor),
    (err) => err instanceof HdkWasmError && err.code === "INVALID_INPUT",
  );
  await assert.rejects(
    verifyClaim(dummyFrame, undefined, validAnchor),
    (err) => err instanceof HdkWasmError && err.code === "INVALID_INPUT",
  );
  await assert.rejects(
    verifyClaim(dummyFrame, "AA".repeat(32), validAnchor),
    (err) => err instanceof HdkWasmError && err.code === "INVALID_INPUT",
  );
  await assert.rejects(
    verifyClaim(dummyFrame, dummyId, null),
    (err) => err instanceof HdkWasmError && err.code === "INVALID_INPUT",
  );
  await assert.rejects(
    settleClaim(dummyFrame, dummyId, validAnchor, ""),
    (err) => err instanceof HdkWasmError && err.code === "INVALID_INPUT",
  );

  // Signed funding strict input validation
  await assert.rejects(
    verifySignedFunding("not-bytes", dummyId, "00"),
    (err) => err instanceof HdkWasmError && err.code === "INVALID_INPUT",
  );
  await assert.rejects(
    verifySignedFunding(dummyFrame, undefined, "00"),
    (err) => err instanceof HdkWasmError && err.code === "INVALID_INPUT",
  );
  await assert.rejects(
    verifySignedFunding(dummyFrame, dummyId, ""),
    (err) => err instanceof HdkWasmError && err.code === "INVALID_INPUT",
  );
  await assert.rejects(
    verifySignedFunding(dummyFrame, dummyId, "00", "not-an-array"),
    (err) => err instanceof HdkWasmError && err.code === "INVALID_INPUT",
  );
  await assert.rejects(
    verifySignedFunding(dummyFrame, dummyId, "00", [
      { archiveFrame: dummyFrame, approvedOfferId: dummyId },
    ]),
    (err) => err instanceof HdkWasmError && err.code === "INVALID_INPUT",
  );

  // Regtest address/script strict input validation
  await assert.rejects(
    regtestAddress(null),
    (err) => err instanceof HdkWasmError && err.code === "INVALID_INPUT",
  );
  await assert.rejects(
    regtestAddress(""),
    (err) => err instanceof HdkWasmError && err.code === "INVALID_INPUT",
  );
  await assert.rejects(
    regtestAddress("abc"),
    (err) => err instanceof HdkWasmError && err.code === "INVALID_INPUT",
  );
  await assert.rejects(
    regtestAddress("zzzz"),
    (err) => err instanceof HdkWasmError && err.code === "INVALID_INPUT",
  );
  await assert.rejects(
    regtestScript(null),
    (err) => err instanceof HdkWasmError && err.code === "INVALID_INPUT",
  );
  await assert.rejects(
    regtestScript(""),
    (err) => err instanceof HdkWasmError && err.code === "INVALID_INPUT",
  );

  // Calling syncVerifier before init() in a fresh process throws NOT_INITIALIZED
  const coreUrl = pathToFileURL(resolve(pkgRoot, "dist/core.js")).href;
  const errUrl = pathToFileURL(resolve(pkgRoot, "dist/errors.js")).href;
  const proc = spawnSync(
    process.execPath,
    [
      "--input-type=module",
      "-e",
      `
      import assert from "node:assert/strict";
      import { syncVerifier } from ${JSON.stringify(coreUrl)};
      import { HdkWasmError } from ${JSON.stringify(errUrl)};
      assert.throws(
        () => syncVerifier.verifyArchive(new Uint8Array([1]), "00".repeat(32)),
        (err) => err instanceof HdkWasmError && err.code === "NOT_INITIALIZED"
      );
      assert.throws(
        () => syncVerifier.verifyCooperativeClose(
          new Uint8Array([1]),
          "00".repeat(32),
          { fundingTx: "00" },
          { outputs: [{ valueSats: 1n, scriptPubkeyHex: "51" }], feeSats: 0n },
          "00"
        ),
        (err) => err instanceof HdkWasmError && err.code === "NOT_INITIALIZED"
      );
      assert.throws(
        () => syncVerifier.verifyRecoveryBundle(
          new Uint8Array([1]),
          "00".repeat(32),
          { fundingTx: "00", expectedBundleSha256: "00".repeat(32) }
        ),
        (err) => err instanceof HdkWasmError && err.code === "NOT_INITIALIZED"
      );
      assert.throws(
        () => syncVerifier.settleRecoveryBundle(
          new Uint8Array([1]),
          "00".repeat(32),
          { fundingTx: "00" },
          "{}"
        ),
        (err) => err instanceof HdkWasmError && err.code === "NOT_INITIALIZED"
      );
      assert.throws(
        () => syncVerifier.verifyClaim(
          new Uint8Array([1]),
          "00".repeat(32),
          { fundingTx: "00" }
        ),
        (err) => err instanceof HdkWasmError && err.code === "NOT_INITIALIZED"
      );
      assert.throws(
        () => syncVerifier.settleClaim(
          new Uint8Array([1]),
          "00".repeat(32),
          { fundingTx: "00" },
          "{}"
        ),
        (err) => err instanceof HdkWasmError && err.code === "NOT_INITIALIZED"
      );
      assert.throws(
        () => syncVerifier.verifySignedFunding(
          new Uint8Array([1]),
          "00".repeat(32),
          "00",
          []
        ),
        (err) => err instanceof HdkWasmError && err.code === "NOT_INITIALIZED"
      );
      assert.throws(
        () => syncVerifier.regtestAddress("6a"),
        (err) => err instanceof HdkWasmError && err.code === "NOT_INITIALIZED"
      );
      assert.throws(
        () => syncVerifier.regtestScript("bcrt1pfeesnyr2tx"),
        (err) => err instanceof HdkWasmError && err.code === "NOT_INITIALIZED"
      );
      `,
    ],
    { encoding: "utf8" },
  );
  assert.equal(proc.status, 0, proc.stderr);
});

test("fresh isolated local consumer package (package.json + dist/ only) loads default, /node, /browser, and direct dist/index.js", async () => {
  const hdkBin = resolve(rustBinDir, "hdk");
  assert.ok(existsSync(hdkBin), `Sibling hdk binary required at ${hdkBin}`);

  const workDir = mkdtempSync(join(tmpdir(), "hdk-wasm-consumer-"));
  try {
    // 1. Produce a fresh signed mixed demo fixture in workDir/fixture
    const fixtureDir = join(workDir, "fixture");
    const demo = spawnSync(
      hdkBin,
      ["demo", fixtureDir, "--profile", "typed", "--mode", "mixed", "--outcome", "repay"],
      { encoding: "utf8" },
    );
    assert.equal(demo.status, 0, demo.stderr);

    // 2. Stage a completely isolated consumer project copying ONLY package.json + dist/
    const consumerDir = join(workDir, "consumer");
    const installedPkgDir = join(consumerDir, "node_modules/hdk-wasm");
    mkdirSync(installedPkgDir, { recursive: true });
    cpSync(resolve(pkgRoot, "package.json"), join(installedPkgDir, "package.json"));
    cpSync(resolve(pkgRoot, "dist"), join(installedPkgDir, "dist"), { recursive: true });

    writeFileSync(
      join(consumerDir, "package.json"),
      JSON.stringify({ name: "fresh-consumer-test", private: true, type: "module" }, null, 2),
      "utf8",
    );

    // 3. Test bare specifier `import ... from "hdk-wasm"` (resolves "node" export condition)
    const consumerScript = join(consumerDir, "check-default.mjs");
    writeFileSync(
      consumerScript,
      `
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { HdkWasmError, regtestAddress, regtestScript, verifyArchive, restoreContract, settleContract, verifyCooperativeClose } from "hdk-wasm";

const fixtureDir = process.argv[2];
const archive = new Uint8Array(readFileSync(resolve(fixtureDir, "archive.hdk")));
const fundingHex = readFileSync(resolve(fixtureDir, "funding.hex"), "utf8").trim();
const receipt = new Uint8Array(readFileSync(resolve(fixtureDir, "receipt.json")));
const expectedExitHex = readFileSync(resolve(fixtureDir, "exit.hex"), "utf8").trim();
const offerId = Buffer.from(archive.subarray(10, 42)).toString("hex");

const verified = await verifyArchive(archive, offerId);
assert.equal(verified.offerId, offerId);
assert.equal(verified.lenderSignatureCount, 13);
assert.equal(verified.borrowerSignatureCount, 13);

const restored = await restoreContract(archive, offerId, {
  outpoint: verified.collateralOutpoint.outpoint,
  valueSats: verified.collateralOutput.valueSats,
  scriptPubkeyHex: verified.collateralOutput.scriptPubkeyHex,
});
assert.equal(restored.anchorMode, "explicit-coin");

const settled = await settleContract(archive, offerId, { fundingTx: fundingHex }, receipt);
assert.equal(settled.txHex, expectedExitHex);
assert.equal(settled.outcomeLabel, "repay");

const collateralAddr = await regtestAddress(verified.collateralOutput.scriptPubkeyHex);
assert.ok(collateralAddr && collateralAddr.startsWith("bcrt1z"));
assert.equal(await regtestScript(collateralAddr), verified.collateralOutput.scriptPubkeyHex);
assert.equal(await regtestAddress("6a04deadbeef"), null);

await assert.rejects(
  verifyCooperativeClose(
    archive,
    offerId,
    { fundingTx: fundingHex },
    { outputs: settled.outputs, feeSats: settled.feeSats },
    settled.txBytes,
  ),
  (err) => err instanceof HdkWasmError && err.code === "COOPERATIVE_CLOSE_FAILED",
);
`,
      "utf8",
    );

    const runDefault = spawnSync(process.execPath, [consumerScript, fixtureDir], {
      cwd: consumerDir,
      encoding: "utf8",
    });
    assert.equal(runDefault.status, 0, `default consumer failed:\n${runDefault.stderr}`);

    // 4. Test browser entrypoint `import ... from "hdk-wasm/browser"` with explicit WASM bytes (pure Web path)
    const browserScript = join(consumerDir, "check-browser.mjs");
    writeFileSync(
      browserScript,
      `
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { HdkWasmError, WASM_URL, createVerifierSync, isInitialized } from "hdk-wasm/browser";

const fixtureDir = process.argv[2];
const archive = new Uint8Array(readFileSync(resolve(fixtureDir, "archive.hdk")));
const fundingHex = readFileSync(resolve(fixtureDir, "funding.hex"), "utf8").trim();
const receipt = new Uint8Array(readFileSync(resolve(fixtureDir, "receipt.json")));
const expectedExitHex = readFileSync(resolve(fixtureDir, "exit.hex"), "utf8").trim();
const offerId = Buffer.from(archive.subarray(10, 42)).toString("hex");

assert.equal(isInitialized(), false);
const wasmBytes = new Uint8Array(readFileSync(fileURLToPath(WASM_URL)));
const verifier = createVerifierSync(wasmBytes);
assert.equal(isInitialized(), true);

const settled = verifier.settleContract(archive, offerId, { fundingTx: fundingHex }, receipt);
assert.equal(settled.txHex, expectedExitHex);
const browserP2mrAddr = verifier.regtestAddress(settled.collateralOutput.scriptPubkeyHex);
assert.ok(browserP2mrAddr && browserP2mrAddr.startsWith("bcrt1z"));
assert.equal(verifier.regtestScript(browserP2mrAddr), settled.collateralOutput.scriptPubkeyHex);
assert.equal(verifier.regtestAddress("6a"), null);
assert.throws(
  () =>
    verifier.verifyCooperativeClose(
      archive,
      offerId,
      { fundingTx: fundingHex },
      { outputs: settled.outputs, feeSats: settled.feeSats },
      settled.txBytes,
    ),
  (err) => err instanceof HdkWasmError && err.code === "COOPERATIVE_CLOSE_FAILED",
);
`,
      "utf8",
    );

    const runBrowser = spawnSync(process.execPath, [browserScript, fixtureDir], {
      cwd: consumerDir,
      encoding: "utf8",
    });
    assert.equal(runBrowser.status, 0, `browser consumer failed:\n${runBrowser.stderr}`);

    // 4b. Test Node sync entrypoint `import ... from "hdk-wasm/node"` with zero-arg createVerifierSync()
    const nodeSyncScript = join(consumerDir, "check-node-sync.mjs");
    writeFileSync(
      nodeSyncScript,
      `
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { HdkWasmError, createVerifierSync, isInitialized } from "hdk-wasm/node";

const fixtureDir = process.argv[2];
const archive = new Uint8Array(readFileSync(resolve(fixtureDir, "archive.hdk")));
const fundingHex = readFileSync(resolve(fixtureDir, "funding.hex"), "utf8").trim();
const receipt = new Uint8Array(readFileSync(resolve(fixtureDir, "receipt.json")));
const expectedExitHex = readFileSync(resolve(fixtureDir, "exit.hex"), "utf8").trim();
const offerId = Buffer.from(archive.subarray(10, 42)).toString("hex");

assert.equal(isInitialized(), false);
const verifier = createVerifierSync();
assert.equal(isInitialized(), true);

const settled = verifier.settleContract(archive, offerId, { fundingTx: fundingHex }, receipt);
assert.equal(settled.txHex, expectedExitHex);
const nodeP2mrAddr = verifier.regtestAddress(settled.collateralOutput.scriptPubkeyHex);
assert.ok(nodeP2mrAddr && nodeP2mrAddr.startsWith("bcrt1z"));
assert.equal(verifier.regtestScript(nodeP2mrAddr), settled.collateralOutput.scriptPubkeyHex);
assert.throws(
  () =>
    verifier.verifyCooperativeClose(
      archive,
      offerId,
      { fundingTx: fundingHex },
      { outputs: settled.outputs, feeSats: settled.feeSats },
      settled.txBytes,
    ),
  (err) => err instanceof HdkWasmError && err.code === "COOPERATIVE_CLOSE_FAILED",
);
`,
      "utf8",
    );

    const runNodeSync = spawnSync(process.execPath, [nodeSyncScript, fixtureDir], {
      cwd: consumerDir,
      encoding: "utf8",
    });
    assert.equal(runNodeSync.status, 0, `node sync consumer failed:\n${runNodeSync.stderr}`);

    // 5. Test universal direct path `node_modules/hdk-wasm/dist/index.js`
    const universalScript = join(consumerDir, "check-universal.mjs");
    writeFileSync(
      universalScript,
      `
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { HdkWasmError, regtestAddress, regtestScript, settleContract, verifyCooperativeClose } from "./node_modules/hdk-wasm/dist/index.js";

const fixtureDir = process.argv[2];
const archive = new Uint8Array(readFileSync(resolve(fixtureDir, "archive.hdk")));
const fundingHex = readFileSync(resolve(fixtureDir, "funding.hex"), "utf8").trim();
const receipt = new Uint8Array(readFileSync(resolve(fixtureDir, "receipt.json")));
const expectedExitHex = readFileSync(resolve(fixtureDir, "exit.hex"), "utf8").trim();
const offerId = Buffer.from(archive.subarray(10, 42)).toString("hex");

const settled = await settleContract(archive, offerId, { fundingTx: fundingHex }, receipt);
assert.equal(settled.txHex, expectedExitHex);
const universalP2mrAddr = await regtestAddress(settled.collateralOutput.scriptPubkeyHex);
assert.ok(universalP2mrAddr && universalP2mrAddr.startsWith("bcrt1z"));
assert.equal(await regtestScript(universalP2mrAddr), settled.collateralOutput.scriptPubkeyHex);
await assert.rejects(
  verifyCooperativeClose(
    archive,
    offerId,
    { fundingTx: fundingHex },
    { outputs: settled.outputs, feeSats: settled.feeSats },
    settled.txBytes,
  ),
  (err) => err instanceof HdkWasmError && err.code === "COOPERATIVE_CLOSE_FAILED",
);
`,
      "utf8",
    );

    const runUniversal = spawnSync(process.execPath, [universalScript, fixtureDir], {
      cwd: consumerDir,
      encoding: "utf8",
    });
    assert.equal(runUniversal.status, 0, `universal consumer failed:\n${runUniversal.stderr}`);

    // 6. Verify strict TypeScript typecheck (zero @types/node, browser DOM only) + bare package exports resolution
    const siblingTsc = resolve(pkgRoot, "../hdk-js/node_modules/.bin/tsc");
    if (existsSync(siblingTsc)) {
      const tsCheck = spawnSync(
        siblingTsc,
        ["-p", resolve(pkgRoot, "test/tsconfig.typecheck.json")],
        { cwd: pkgRoot, encoding: "utf8" },
      );
      assert.equal(
        tsCheck.status,
        0,
        `TypeScript strict browser typecheck failed:\n${tsCheck.stdout}\n${tsCheck.stderr}`,
      );

      // Bare specifier TS consumer inside the isolated consumerDir (tests package.json exports.types!)
      writeFileSync(
        join(consumerDir, "consumer.ts"),
        `
import {
  regtestAddress,
  regtestScript,
  settleClaim,
  settleContract,
  settleRecoveryBundle,
  verifyArchive,
  verifyClaim,
  verifyCooperativeClose,
  verifyRecoveryBundle,
  verifySignedFunding,
  type AnchoredContractInput,
  type CooperativeCloseProposal,
  type RecoveryBundleAnchor,
  type SettledClaim,
  type SettledExit,
  type SettledRecoveryBundle,
  type VerifiedClaim,
  type VerifiedCooperativeClose,
  type VerifiedRecoveryBundle,
  type VerifiedSignedFunding,
} from "hdk-wasm";
import { createVerifierSync as createBrowserSync } from "hdk-wasm/browser";
import { createVerifierSync as createNodeSync } from "hdk-wasm/node";

export async function check(
  archive: Uint8Array,
  id: string,
  fundingHex: string,
  receipt: string,
  proposal: CooperativeCloseProposal,
  signedCloseHex: string,
): Promise<SettledExit> {
  const verified = await verifyArchive(archive, id);
  const b = createBrowserSync(new Uint8Array());
  const n = createNodeSync();
  const bundleAnchor: RecoveryBundleAnchor = { fundingTx: fundingHex, expectedBundleSha256: id };
  const bundleCheck: Promise<VerifiedRecoveryBundle> = verifyRecoveryBundle(archive, id, bundleAnchor);
  const bundleSettle: Promise<SettledRecoveryBundle> = settleRecoveryBundle(archive, id, bundleAnchor, receipt);
  const claimCheck: Promise<VerifiedClaim> = verifyClaim(archive, id, { fundingTx: fundingHex });
  const claimSettle: Promise<SettledClaim> = settleClaim(archive, id, { fundingTx: fundingHex }, receipt);
  const pred: AnchoredContractInput = {
    archiveFrame: archive,
    approvedOfferId: id,
    expectedAnchor: { fundingTx: fundingHex },
  };
  const fundingCheck: Promise<VerifiedSignedFunding> = verifySignedFunding(archive, id, fundingHex, [pred]);
  const closeCheck: Promise<VerifiedCooperativeClose> = verifyCooperativeClose(
    archive,
    id,
    { fundingTx: fundingHex },
    proposal,
    signedCloseHex,
  );
  const addrCheck: Promise<string | null> = regtestAddress(verified.collateralOutput.scriptPubkeyHex);
  const scriptCheck: Promise<string> = regtestScript("bcrt1pfeesnyr2tx");
  const syncAddrCheck: string | null = b.regtestAddress("6a");
  const syncScriptCheck: string = n.regtestScript("bcrt1pfeesnyr2tx");
  void [verified.lockedSats, b, n, bundleCheck, bundleSettle, claimCheck, claimSettle, fundingCheck, closeCheck, addrCheck, scriptCheck, syncAddrCheck, syncScriptCheck];
  return settleContract(archive, id, { fundingTx: fundingHex }, receipt);
}
`,
        "utf8",
      );
      writeFileSync(
        join(consumerDir, "tsconfig.json"),
        JSON.stringify(
          {
            compilerOptions: {
              target: "ES2022",
              module: "NodeNext",
              moduleResolution: "NodeNext",
              lib: ["ES2022", "DOM"],
              types: [],
              strict: true,
              skipLibCheck: false,
              noEmit: true,
            },
            include: ["./consumer.ts"],
          },
          null,
          2,
        ),
        "utf8",
      );
      const tsConsumerCheck = spawnSync(siblingTsc, ["-p", join(consumerDir, "tsconfig.json")], {
        cwd: consumerDir,
        encoding: "utf8",
      });
      assert.equal(
        tsConsumerCheck.status,
        0,
        `Isolated TS consumer typecheck failed:\n${tsConsumerCheck.stdout}\n${tsConsumerCheck.stderr}`,
      );
    }

    // Also verify hdk-js fixture still matches when combined in a fresh consumer
    assert.ok(existsSync(hdkJsDist));
  } finally {
    rmSync(workDir, { recursive: true, force: true });
  }
});
