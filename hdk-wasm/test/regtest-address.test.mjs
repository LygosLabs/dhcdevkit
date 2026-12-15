import { rustBinDir } from "./binaries.mjs";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import {
  HdkWasmError,
  WASM_URL,
  regtestAddress,
  regtestScript,
  settleContract,
  verifyArchive,
  verifyOffer,
} from "../dist/node.js";
import { createVerifierSync as createBrowserVerifierSync } from "../dist/browser.js";

const here = dirname(fileURLToPath(import.meta.url));
const pkgRoot = resolve(here, "..");
const hdkRoot = resolve(pkgRoot, "../hdk");
const hdkJsDist = resolve(pkgRoot, "../hdk-js/dist/index.js");
const hdkBin = resolve(rustBinDir, "hdk");

const browserSync = createBrowserVerifierSync(new Uint8Array(readFileSync(fileURLToPath(WASM_URL))));

// Independent known vectors verified against BIP173 / BIP350 / rust-bitcoin reference vectors.
const WITNESS_VECTORS = [
  {
    name: "P2WPKH (rust-bitcoin known regtest vector)",
    scriptPubkeyHex: "001454d26dddb59c7073c6a197946ea1841951fa7a74",
    address: "bcrt1q2nfxmhd4n3c8834pj72xagvyr9gl57n5r94fsl",
  },
  {
    name: "P2WPKH (BIP173 test program on bcrt)",
    scriptPubkeyHex: "0014751e76e8199196d454941c45d1b3a323f1433bd6",
    address: "bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080",
  },
  {
    name: "P2WSH (BIP173 32-byte witness v0 program on bcrt)",
    scriptPubkeyHex: "00201863143c14c5166804bd19203356da136c985678cd4d27a1b8c6329604903262",
    address: "bcrt1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3qzf4jry",
  },
  {
    name: "P2TR (BIP86/BIP350 32-byte witness v1 program on bcrt)",
    scriptPubkeyHex: "5120a60869f0dbcf1dc659c9cecbaf8050135ea9e8cdc487053f1dc6880949dc684c",
    address: "bcrt1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqvg32hk",
  },
  {
    name: "P2A (Bitcoin Core / rust-bitcoin known regtest Pay-to-Anchor vector)",
    scriptPubkeyHex: "51024e73",
    address: "bcrt1pfeesnyr2tx",
  },
  {
    name: "P2MR (segwit v2 32-byte WIRE.md repay payout on bcrt)",
    scriptPubkeyHex: "52203bde3cb6378cea0ee215678a4d6a5ee4c61ee23b2d5835c0d6d3a4636774a434",
    address: "bcrt1z800red3h3n4qacs4v79y66j7unrpac3m94vrtsxk6wjxxem55s6q3909vd",
  },
  {
    name: "P2MR (segwit v2 all-zero 32-byte merkle root on bcrt)",
    scriptPubkeyHex: "52200000000000000000000000000000000000000000000000000000000000000000",
    address: "bcrt1zqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqnv9lj9",
  },
];

test("regtestAddress and regtestScript match independent known vectors across Node async and Browser sync", async () => {
  for (const vec of WITNESS_VECTORS) {
    // Lowercase hex -> canonical lowercase bcrt1... address
    assert.equal(await regtestAddress(vec.scriptPubkeyHex), vec.address, `${vec.name} (async)`);
    assert.equal(
      browserSync.regtestAddress(vec.scriptPubkeyHex),
      vec.address,
      `${vec.name} (browser sync)`,
    );

    // Uppercase hex is accepted and produces the same canonical lowercase address
    assert.equal(
      await regtestAddress(vec.scriptPubkeyHex.toUpperCase()),
      vec.address,
      `${vec.name} (uppercase hex)`,
    );

    // Canonical lowercase bcrt1... address -> canonical lowercase script hex
    assert.equal(await regtestScript(vec.address), vec.scriptPubkeyHex, `${vec.name} decode (async)`);
    assert.equal(
      browserSync.regtestScript(vec.address),
      vec.scriptPubkeyHex,
      `${vec.name} decode (browser sync)`,
    );

    // All-uppercase BIP173/BIP350 QR encoding -> canonical lowercase script hex
    assert.equal(
      await regtestScript(vec.address.toUpperCase()),
      vec.scriptPubkeyHex,
      `${vec.name} uppercase QR decode`,
    );
    assert.equal(
      browserSync.regtestScript(vec.address.toUpperCase()),
      vec.scriptPubkeyHex,
      `${vec.name} uppercase QR decode (browser sync)`,
    );
  }
});

test("regtestAddress returns null for valid unaddressable scripts (OP_RETURN, bare scripts, invalid v0 program lengths)", async () => {
  const unaddressableScripts = [
    "6a", // bare OP_RETURN
    "6a04deadbeef", // OP_RETURN with 4-byte data push
    "6a20" + "ab".repeat(32), // OP_RETURN with 32-byte commitment
    "51", // OP_TRUE
    "00", // OP_FALSE
    "21" + "02" + "11".repeat(32) + "ac", // bare P2PK
    "5121" + "02" + "11".repeat(32) + "21" + "03" + "22".repeat(32) + "52ae", // bare 1-of-2 multisig
    "0011" + "aa".repeat(17), // invalid segwit v0 length (17 != 20 or 32)
    "0021" + "bb".repeat(33), // invalid segwit v0 length (33 != 20 or 32)
    "0014" + "cc".repeat(19), // truncated P2WPKH push (19 bytes instead of 20)
    "5220" + "dd".repeat(31), // truncated P2MR push (31 bytes instead of 32)
  ];

  for (const scriptHex of unaddressableScripts) {
    assert.equal(await regtestAddress(scriptHex), null, `async regtestAddress(${scriptHex})`);
    assert.equal(
      browserSync.regtestAddress(scriptHex),
      null,
      `browserSync regtestAddress(${scriptHex})`,
    );
  }
});

test("display-only legacy P2PKH/P2SH scripts format via regtestAddress but are explicitly rejected by regtestScript", async () => {
  const legacyVectors = [
    {
      name: "P2PKH (test-network Base58Check prefix 0x6f -> m.../n...)",
      scriptPubkeyHex: "76a914162c5ea71c0b23f5b9022ef047c4a86470a5b07088ac",
      expectedPrefix: /^[mn]/,
    },
    {
      name: "P2SH (test-network Base58Check prefix 0xc4 -> 2...)",
      scriptPubkeyHex: "a914162c5ea71c0b23f5b9022ef047c4a86470a5b07087",
      expectedPrefix: /^2/,
    },
  ];

  for (const vec of legacyVectors) {
    const displayed = await regtestAddress(vec.scriptPubkeyHex);
    assert.equal(typeof displayed, "string", `${vec.name} should format for display`);
    assert.match(displayed, vec.expectedPrefix, `${vec.name} prefix`);
    assert.equal(browserSync.regtestAddress(vec.scriptPubkeyHex), displayed);

    // Must NOT roundtrip through regtestScript because legacy prefixes are shared across regtest/testnet/signet.
    await assert.rejects(
      regtestScript(displayed),
      (err) =>
        err instanceof HdkWasmError &&
        err.code === "INVALID_INPUT" &&
        /legacy|network-ambiguous/i.test(err.message),
      `${vec.name} must be rejected by async regtestScript`,
    );
    assert.throws(
      () => browserSync.regtestScript(displayed),
      (err) =>
        err instanceof HdkWasmError &&
        err.code === "INVALID_INPUT" &&
        /legacy|network-ambiguous/i.test(err.message),
      `${vec.name} must be rejected by browser sync regtestScript`,
    );
  }
});

test("regtestScript explicitly rejects mainnet, testnet/signet, legacy, bad checksum, wrong bech32 variant, mixed case, and malformed inputs", async () => {
  const rejectedAddresses = [
    // Mainnet witness addresses
    { label: "mainnet P2WPKH", addr: "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4" },
    {
      label: "mainnet P2TR",
      addr: "bc1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqkedrcr",
    },
    { label: "mainnet P2MR v2", addr: "bc1z800red3h3n4qacs4v79y66j7unrpac3m94vrtsxk6wjxxem55s6qt5nvrc" },
    { label: "mainnet v2 short", addr: "bc1zw508d6qejxtdg4y5r3zarvaryvaxxpcs" },
    // Testnet / signet witness addresses
    { label: "testnet P2WPKH", addr: "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx" },
    {
      label: "testnet P2WSH",
      addr: "tb1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3q0sl5k7",
    },
    {
      label: "testnet P2TR",
      addr: "tb1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqp3mvzv",
    },
    { label: "testnet P2MR v2", addr: "tb1z800red3h3n4qacs4v79y66j7unrpac3m94vrtsxk6wjxxem55s6quu9reh" },
    // Mainnet legacy Base58Check
    { label: "mainnet P2PKH", addr: "132F25rTsvBdp9JzLLBHP5mvGY66i1xdiM" },
    { label: "mainnet P2SH", addr: "33iFwdLuRpW1uK1RTRqsoi8rR4NpDzk66k" },
    // Network-ambiguous testnet/signet/regtest legacy Base58Check
    { label: "ambiguous legacy P2PKH", addr: "mqkhEMH6NCeYjFybv7pvFC22MFeaNT9AQC" },
    { label: "ambiguous legacy P2SH", addr: "2N3zXjbwdTcPsJiy8sUK9FhWJhqQCxA8Jjr" },
    // Invalid checksums (1-char flip)
    { label: "bad checksum P2WPKH", addr: "bcrt1q2nfxmhd4n3c8834pj72xagvyr9gl57n5r94fsx" },
    {
      label: "bad checksum P2TR",
      addr: "bcrt1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqvg32hl",
    },
    {
      label: "bad checksum P2MR",
      addr: "bcrt1z800red3h3n4qacs4v79y66j7unrpac3m94vrtsxk6wjxxem55s6q3909vx",
    },
    // Wrong BIP350 Bech32/Bech32m checksum constant
    { label: "v0 with Bech32m checksum", addr: "bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7k35mrzd" },
    {
      label: "v1 P2TR with Bech32 checksum",
      addr: "bcrt1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqe5pxj5",
    },
    {
      label: "v2 P2MR with Bech32 checksum",
      addr: "bcrt1z800red3h3n4qacs4v79y66j7unrpac3m94vrtsxk6wjxxem55s6qyelff0",
    },
    // Mixed case (invalid per BIP173/BIP350)
    { label: "mixed case HRP", addr: "Bcrt1q2nfxmhd4n3c8834pj72xagvyr9gl57n5r94fsl" },
    { label: "mixed case data", addr: "bcrt1Q2nfxmhd4n3c8834pj72xagvyr9gl57n5r94fsl" },
    // Whitespace, URI wrapper, unknown HRP, empty, garbage
    { label: "leading whitespace", addr: " bcrt1pfeesnyr2tx" },
    { label: "trailing whitespace", addr: "bcrt1pfeesnyr2tx " },
    { label: "BIP21 URI", addr: "bitcoin:bcrt1pfeesnyr2tx" },
    { label: "unknown HRP", addr: "xx1pfeesnyr2tx" },
    { label: "empty", addr: "" },
    { label: "garbage", addr: "not-a-bitcoin-address" },
  ];

  for (const { label, addr } of rejectedAddresses) {
    await assert.rejects(
      regtestScript(addr),
      (err) => err instanceof HdkWasmError && err.code === "INVALID_INPUT",
      `async regtestScript should reject ${label}`,
    );
    assert.throws(
      () => browserSync.regtestScript(addr),
      (err) => err instanceof HdkWasmError && err.code === "INVALID_INPUT",
      `browserSync regtestScript should reject ${label}`,
    );
  }
});

test("real HDK WIRE.md fixture contract outputs (collateral + every planned exit + settled exit) encode as bcrt1z... and roundtrip", async () => {
  assert.ok(existsSync(hdkJsDist), `Sibling hdk-js dist required at ${hdkJsDist}`);
  const hdkJs = await import(hdkJsDist);

  const archiveJsonBytes = new Uint8Array(
    readFileSync(resolve(hdkRoot, "fixtures/wire-archive.json")),
  );
  const receiptJsonBytes = new Uint8Array(
    readFileSync(resolve(hdkRoot, "fixtures/wire-receipt.json")),
  );

  const parsedArchive = hdkJs.parseMessageJson("archive", archiveJsonBytes);
  const offerFrame = await hdkJs.encodeFrame("offer", parsedArchive.offer);
  const archiveFrame = await hdkJs.encodeFrame("archive", parsedArchive);
  const offerId = "e8be5e03ca17f4556aaa8c7b5ac00405c27aea013c62e4823be5fc6a79184697";

  const verifiedOffer = await verifyOffer(offerFrame, offerId);
  const verifiedArchive = await verifyArchive(archiveFrame, offerId);
  const settled = await settleContract(
    archiveFrame,
    offerId,
    { fundingTx: verifiedArchive.fundingTxBytes },
    receiptJsonBytes,
  );

  // Collateral output (P2MR witness v2)
  const collateralScript = verifiedArchive.collateralOutput.scriptPubkeyHex;
  assert.match(collateralScript, /^5220[0-9a-f]{64}$/);
  const collateralAddr = await regtestAddress(collateralScript);
  assert.ok(collateralAddr && collateralAddr.startsWith("bcrt1z"));
  assert.equal(browserSync.regtestAddress(collateralScript), collateralAddr);
  assert.equal(await regtestScript(collateralAddr), collateralScript);
  assert.equal(browserSync.regtestScript(collateralAddr), collateralScript);

  // Every planned exit output across all outcomes and timeout
  let checkedOutputs = 0;
  for (const exit of verifiedOffer.exits) {
    for (const out of exit.outputs) {
      const addr = await regtestAddress(out.scriptPubkeyHex);
      assert.ok(addr && addr.startsWith("bcrt1z"), `planned exit ${exit.index} output should be P2MR bcrt1z`);
      assert.equal(browserSync.regtestAddress(out.scriptPubkeyHex), addr);
      assert.equal(await regtestScript(addr), out.scriptPubkeyHex);
      assert.equal(browserSync.regtestScript(addr), out.scriptPubkeyHex);
      checkedOutputs += 1;
    }
  }
  assert.ok(checkedOutputs >= 12, `expected >= 12 real HDK exit outputs, checked ${checkedOutputs}`);

  // Settled exit outputs
  for (const out of settled.outputs) {
    const addr = await regtestAddress(out.scriptPubkeyHex);
    assert.ok(addr && addr.startsWith("bcrt1z"));
    assert.equal(await regtestScript(addr), out.scriptPubkeyHex);
  }
});

test("real fresh HDK demo contract outputs (collateral P2MR + settled exit payouts) roundtrip across Node async and Browser sync", async () => {
  assert.ok(existsSync(hdkBin), `Sibling hdk binary required at ${hdkBin}`);

  const workDir = mkdtempSync(join(tmpdir(), "hdk-wasm-addr-demo-"));
  try {
    const fixtureDir = join(workDir, "fixture");
    const demo = spawnSync(
      hdkBin,
      ["demo", fixtureDir, "--profile", "hashcover", "--mode", "mixed", "--outcome", "liquidate-02"],
      { encoding: "utf8" },
    );
    assert.equal(demo.status, 0, demo.stderr);

    const archive = new Uint8Array(readFileSync(join(fixtureDir, "archive.hdk")));
    const fundingHex = readFileSync(join(fixtureDir, "funding.hex"), "utf8").trim();
    const receipt = new Uint8Array(readFileSync(join(fixtureDir, "receipt.json")));
    const offerId = Buffer.from(archive.subarray(10, 42)).toString("hex");

    const settled = await settleContract(archive, offerId, { fundingTx: fundingHex }, receipt);
    assert.equal(settled.outcomeLabel, "liquidate-02");
    assert.ok(settled.outputs.length >= 2, "expected multi-output liquidation exit");

    const allScripts = [
      settled.collateralOutput.scriptPubkeyHex,
      ...settled.outputs.map((o) => o.scriptPubkeyHex),
    ];

    for (const scriptHex of allScripts) {
      const addrAsync = await regtestAddress(scriptHex);
      const addrSync = browserSync.regtestAddress(scriptHex);
      assert.equal(addrAsync, addrSync);
      assert.ok(addrAsync && addrAsync.startsWith("bcrt1z"), `expected bcrt1z for ${scriptHex}, got ${addrAsync}`);
      assert.equal(await regtestScript(addrAsync), scriptHex);
      assert.equal(browserSync.regtestScript(addrSync), scriptHex);
    }
  } finally {
    rmSync(workDir, { recursive: true, force: true });
  }
});
