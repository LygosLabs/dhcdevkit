import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import {
  cpSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import * as browserApi from "../dist/browser.js";
import {
  HdkWasmError,
  WASM_URL,
  identifySpend,
  inspectFundingTx,
  restoreContract,
  settleContract,
  settleRecoveryBundle,
  verifyArchive,
  verifyRecoveryBundle,
} from "../dist/node.js";

const here = dirname(fileURLToPath(import.meta.url));
const pkgRoot = resolve(here, "..");
const hdkRoot = resolve(pkgRoot, "../hdk");

const BUNDLE_HEADER_LEN = 46;
const BUNDLE_TRAILER_LEN = 32;
const MAX_BUNDLE_SIZE = 46 + 4 * 1024 * 1024 + 1024 * 1024 + 32;

function sha256(bytes) {
  return new Uint8Array(createHash("sha256").update(bytes).digest());
}

function sha256Hex(bytes) {
  return createHash("sha256").update(bytes).digest("hex");
}

function bytesToHex(bytes) {
  return Buffer.from(bytes).toString("hex");
}

function hexToBytes(hex) {
  return new Uint8Array(Buffer.from(hex, "hex"));
}

function flipFirstByteHex(hexStr) {
  const firstByte = parseInt(hexStr.slice(0, 2), 16) ^ 0x01;
  return firstByte.toString(16).padStart(2, "0") + hexStr.slice(2);
}

function flipMiddleByteHex(hexStr) {
  const mid = Math.floor(hexStr.length / 4) * 2;
  const byteVal = parseInt(hexStr.slice(mid, mid + 2), 16) ^ 0x01;
  return hexStr.slice(0, mid) + byteVal.toString(16).padStart(2, "0") + hexStr.slice(mid + 2);
}

function recomputeBundleTrailer(bundleBytes) {
  const out = new Uint8Array(bundleBytes);
  const bodyEnd = out.byteLength - BUNDLE_TRAILER_LEN;
  out.set(sha256(out.subarray(0, bodyEnd)), bodyEnd);
  return out;
}

function parseBundleParts(bundleBytes) {
  const view = new DataView(bundleBytes.buffer, bundleBytes.byteOffset, bundleBytes.byteLength);
  const archiveLen = view.getUint32(38, false);
  const fundingLen = view.getUint32(42, false);
  const archiveStart = BUNDLE_HEADER_LEN;
  const archiveEnd = archiveStart + archiveLen;
  const fundingStart = archiveEnd;
  const fundingEnd = fundingStart + fundingLen;
  return {
    header: bundleBytes.slice(0, BUNDLE_HEADER_LEN),
    archiveFrame: bundleBytes.slice(archiveStart, archiveEnd),
    fundingTxBytes: bundleBytes.slice(fundingStart, fundingEnd),
    trailer: bundleBytes.slice(fundingEnd),
  };
}

function buildRawBundle(header, archiveFrame, fundingTxBytes) {
  const out = new Uint8Array(
    BUNDLE_HEADER_LEN + archiveFrame.byteLength + fundingTxBytes.byteLength + BUNDLE_TRAILER_LEN,
  );
  out.set(header, 0);
  const view = new DataView(out.buffer, out.byteOffset, out.byteLength);
  view.setUint32(38, archiveFrame.byteLength, false);
  view.setUint32(42, fundingTxBytes.byteLength, false);
  out.set(archiveFrame, BUNDLE_HEADER_LEN);
  out.set(fundingTxBytes, BUNDLE_HEADER_LEN + archiveFrame.byteLength);
  return recomputeBundleTrailer(out);
}

function assertRecoveryBoundary(boundary, { receiptOpenings, pinChecked }) {
  assert.equal(boundary.verified.canonicalWireFrame, true);
  assert.equal(boundary.verified.pinnedOfferId, true);
  assert.equal(boundary.verified.oracleAnnouncementSignatures, true);
  assert.equal(boundary.verified.lenderExitSignatures, true);
  assert.equal(boundary.verified.borrowerExitSignatures, true);
  assert.equal(boundary.verified.backupAckSignatures, false);
  assert.equal(boundary.verified.jointSpendSignatures, false);
  assert.equal(boundary.verified.p2mrTreeAndSighashes, true);
  assert.equal(boundary.verified.externalCoinAnchor, true);
  assert.equal(boundary.verified.receiptOpenings, receiptOpenings);
  assert.equal(boundary.verified.consensusTxSerialization, true);

  assert.equal(boundary.notVerified.bitcoinChainInclusion, false);
  assert.equal(boundary.notVerified.utxoUnspentStatus, false);
  assert.equal(boundary.notVerified.fundingTxSignatures, false);
  assert.equal(boundary.notVerified.timelockMaturity, false);
  assert.equal(boundary.notVerified.relayAndFeePolicy, false);
  assert.equal(boundary.notVerified.keyAuthentication, false);
  assert.equal(boundary.notVerified.backupDurability, false);

  assert.ok(boundary.notes.some((n) => /embedded trailer/i.test(n)));
  assert.equal(
    boundary.notes.some((n) => /Caller-supplied expectedBundleSha256 matched/i.test(n)),
    pinChecked,
  );
}

/**
 * Build and run an ephemeral offline native Rust crate depending on `../hdk`
 * with `default-features = false` to produce real `RecoveryBundle` fixtures and
 * exact native `RecoveredContract::settle` outputs for byte-for-byte parity checks.
 */
function generateNativeRecoveryFixtures(workDir) {
  const crateDir = join(workDir, "native-recovery-parity");
  const outDir = join(workDir, "fixtures");
  mkdirSync(join(crateDir, "src"), { recursive: true });
  mkdirSync(outDir, { recursive: true });

  writeFileSync(
    join(crateDir, "Cargo.toml"),
    `[package]
name = "hdk-recovery-parity-helper"
version = "0.1.0"
edition = "2024"

[dependencies]
anyhow = "1"
hdk = { package = "discreet-hash-contracts", path = ${JSON.stringify(hdkRoot)}, default-features = false }
hex = "0.4"
serde = { version = "1", features = ["derive"] }
serde_json = "1"
sha2 = "0.10"

[profile.dev.package."*"]
opt-level = 2
`,
    "utf8",
  );

  // Use the existing Cargo.lock from hdk so Cargo resolves entirely offline without updating indices.
  if (existsSync(resolve(hdkRoot, "Cargo.lock"))) {
    cpSync(resolve(hdkRoot, "Cargo.lock"), join(crateDir, "Cargo.lock"));
  }

  writeFileSync(
    join(crateDir, "src/main.rs"),
    `#![forbid(unsafe_code)]

use anyhow::Result;
use hdk::{
    bitcoin::{
        Amount, OutPoint, ScriptBuf, TxOut, Txid,
        consensus::encode::serialize as consensus_serialize,
        hashes::Hash,
    },
    contract::{
        self, Archive, CreateOfferParams, PartyKeys, Reserve, Terms, Timeout, VerifiedContract,
        events::{Policy, Receipt},
        funding::Funding,
    },
    numeric::{self, Band},
    oracle::{self, Digest},
    p2mr::{self, Profile},
    recovery::{Network, OpenAnchor, RecoveryBundle},
    signing::{ExitSigner, Mode, StatelessKey},
    wire,
};
use serde::Serialize;
use std::{env, fs, path::Path};

#[derive(Serialize)]
struct ReceiptCase {
    name: String,
    receipt_json: String,
    native_exit_hex: String,
    native_exit_txid: String,
}

#[derive(Serialize)]
struct BundleFixture {
    name: String,
    bundle_file: String,
    archive_file: String,
    offer_id: String,
    bundle_sha256: String,
    archive_sha256: String,
    funding_tx_hex: String,
    funding_txid: String,
    funding_wtxid: String,
    unsigned_funding_wtxid: String,
    outpoint: String,
    value_sats: String,
    script_pubkey_hex: String,
    receipts: Vec<ReceiptCase>,
}

fn payout_script(profile: Profile) -> Result<ScriptBuf> {
    p2mr::payout(
        profile,
        StatelessKey::fresh()?.public_key(),
        StatelessKey::fresh()?.public_key(),
    )
}

fn single_payout(profile: Profile, sats: u64) -> Result<Vec<TxOut>> {
    Ok(vec![TxOut {
        value: Amount::from_sat(sats),
        script_pubkey: payout_script(profile)?,
    }])
}

fn emit_fixture(
    out_dir: &Path,
    name: &str,
    bundle: &RecoveryBundle,
    ready: &VerifiedContract,
    receipts: Vec<(&str, Receipt)>,
) -> Result<BundleFixture> {
    let encoded = bundle.encode()?;
    let bundle_sha256 = bundle.sha256()?;
    let anchor = OpenAnchor::from_funding_tx(
        Network::ExperimentalRegtest,
        ready.id(),
        bundle.funding_tx(),
    )?
    .with_sha256(bundle_sha256);
    let opened = RecoveryBundle::open_bytes(&encoded, &anchor)?;
    assert_eq!(opened.offer_id(), ready.id());

    let bundle_file = format!("{name}.hdkr");
    let archive_file = format!("{name}.archive.hdk");
    fs::write(out_dir.join(&bundle_file), &encoded)?;
    fs::write(out_dir.join(&archive_file), bundle.archive_frame())?;

    let mut receipt_cases = Vec::new();
    for (label, receipt) in receipts {
        let tx = opened.settle(&receipt)?;
        receipt_cases.push(ReceiptCase {
            name: label.to_owned(),
            receipt_json: serde_json::to_string(&receipt)?,
            native_exit_hex: hex::encode(consensus_serialize(&tx)),
            native_exit_txid: tx.compute_txid().to_string(),
        });
    }

    let funding_tx = bundle.funding_tx();
    let coin = opened.collateral();
    Ok(BundleFixture {
        name: name.to_owned(),
        bundle_file,
        archive_file,
        offer_id: hex::encode(ready.id()),
        bundle_sha256: hex::encode(bundle_sha256),
        archive_sha256: hex::encode(bundle.archive_sha256()),
        funding_tx_hex: hex::encode(consensus_serialize(funding_tx)),
        funding_txid: funding_tx.compute_txid().to_string(),
        funding_wtxid: funding_tx.compute_wtxid().to_string(),
        unsigned_funding_wtxid: ready.funding().compute_wtxid().to_string(),
        outpoint: opened.outpoint().to_string(),
        value_sats: coin.value.to_sat().to_string(),
        script_pubkey_hex: hex::encode(coin.script_pubkey.as_bytes()),
        receipts: receipt_cases,
    })
}

fn main() -> Result<()> {
    let args: Vec<String> = env::args().collect();
    let hdk_root = Path::new(&args[1]);
    let out_dir = Path::new(&args[2]);

    let mut fixtures = Vec::new();

    // 1. WIRE.md canonical fixture archive bundle
    {
        let archive_json = fs::read(hdk_root.join("fixtures/wire-archive.json"))?;
        let receipt_json = fs::read(hdk_root.join("fixtures/wire-receipt.json"))?;
        let archive: Archive = serde_json::from_slice(&archive_json)?;
        let receipt: Receipt = serde_json::from_slice(&receipt_json)?;
        let id = archive.offer.id()?;
        let archive_frame = wire::encode(&archive)?;
        let ready = contract::verify_signed_contract(archive, id)?;
        let bundle = RecoveryBundle::from_archive_frame(
            archive_frame,
            id,
            ready.funding().clone(),
            Network::ExperimentalRegtest,
        )?;
        fixtures.push(emit_fixture(
            out_dir,
            "wire-fixture",
            &bundle,
            &ready,
            vec![("repay", receipt)],
        )?);
    }

    // 2. Witnessed funding tx + named event & timeout exits (typed)
    {
        let profile = Profile::Typed;
        let wallet_primary = StatelessKey::fresh()?;
        let wallet_backup = StatelessKey::fresh()?;
        let wallet_coin = Reserve {
            outpoint: OutPoint::new(Txid::from_byte_array([0x11; 32]), 0),
            output: TxOut {
                value: Amount::from_sat(120_000),
                script_pubkey: p2mr::payout(
                    profile,
                    wallet_primary.public_key(),
                    wallet_backup.public_key(),
                )?,
            },
        };
        let event_id: Digest = [0x22; 32];
        let opening_key: Digest = [0x33; 32];
        let oracle_key = StatelessKey::fresh()?;
        let terms = Terms {
            profile,
            event_id,
            oracle: oracle_key.public_key(),
            source: wallet_coin.outpoint,
            reserve: None,
            locked_sats: 100_000,
            exit_fee_sats: 1_000,
            outcomes: [
                ("repay".into(), single_payout(profile, 99_000)?),
                ("default".into(), single_payout(profile, 99_000)?),
            ]
            .into(),
            timeout: Some(Timeout {
                height: 300_000,
                outputs: single_payout(profile, 99_000)?,
            }),
        };
        let ann = oracle::announce(&opening_key, &oracle_key, &event_id, terms.outcomes.keys())?;
        let borrower = ExitSigner::fresh(Mode::Stateful, terms.exit_count())?;
        let lender = ExitSigner::fresh(Mode::Stateful, terms.exit_count())?;
        let offer = contract::create_offer(CreateOfferParams {
            terms,
            borrower: PartyKeys::new(&borrower, &StatelessKey::fresh()?),
            lender: PartyKeys::new(&lender, &StatelessKey::fresh()?),
            announcement: ann,
            policy: None,
        })?
        .with_funding(Funding {
            inputs: vec![wallet_coin],
            change: single_payout(profile, 19_000)?,
            fee_sats: 1_000,
        })?;
        let id = offer.id()?;
        let accept = contract::accept_offer(&offer, id, lender)?;
        let sign = contract::sign_accept(&offer, id, &accept, borrower)?;
        let ready = contract::verify_signed_contract(Archive { offer, accept, sign }, id)?;

        let mut psbt = ready.create_funding_psbt()?;
        ready.sign_payout_input(
            &mut psbt,
            0,
            profile,
            &wallet_primary,
            wallet_backup.public_key(),
        )?;
        let funding_tx = ready.finalize_funding(&psbt, &[])?;
        assert!(!funding_tx.input[0].witness.is_empty());

        let bundle = RecoveryBundle::from_ready(&ready, funding_tx, Network::ExperimentalRegtest)?;
        let repay_receipt = Receipt::Event {
            label: "repay".into(),
            opening: oracle::opening(&opening_key, &event_id, "repay"),
        };
        fixtures.push(emit_fixture(
            out_dir,
            "witnessed-named-timeout",
            &bundle,
            &ready,
            vec![("repay", repay_receipt), ("timeout", Receipt::Timeout)],
        )?);
    }

    // 3. 2-of-3 Quorum + hash-cover profile
    {
        let profile = Profile::HashCover;
        let event_id: Digest = [0x44; 32];
        let opening_keys: [Digest; 3] = [[0x51; 32], [0x52; 32], [0x53; 32]];
        let oracle_keys = [
            StatelessKey::fresh()?,
            StatelessKey::fresh()?,
            StatelessKey::fresh()?,
        ];
        let terms = Terms {
            profile,
            event_id,
            oracle: oracle_keys[0].public_key(),
            source: OutPoint::new(Txid::from_byte_array([0x45; 32]), 0),
            reserve: None,
            locked_sats: 100_000,
            exit_fee_sats: 1_000,
            outcomes: [
                ("repay".into(), single_payout(profile, 99_000)?),
                ("liquidate".into(), single_payout(profile, 99_000)?),
            ]
            .into(),
            timeout: Some(Timeout {
                height: 310_000,
                outputs: single_payout(profile, 99_000)?,
            }),
        };
        let primary_ann =
            oracle::announce(&opening_keys[0], &oracle_keys[0], &event_id, terms.outcomes.keys())?;
        let additional = (1..3)
            .map(|i| {
                Ok((
                    oracle_keys[i].public_key(),
                    oracle::announce(
                        &opening_keys[i],
                        &oracle_keys[i],
                        &event_id,
                        terms.outcomes.keys(),
                    )?,
                ))
            })
            .collect::<Result<Vec<_>>>()?;
        let policy = Policy {
            threshold: 2,
            additional,
            bits: None,
        };
        let borrower = ExitSigner::fresh(Mode::Stateful, terms.exit_count())?;
        let lender = ExitSigner::fresh(Mode::Stateful, terms.exit_count())?;
        let offer = contract::create_offer(CreateOfferParams {
            terms,
            borrower: PartyKeys::new(&borrower, &StatelessKey::fresh()?),
            lender: PartyKeys::new(&lender, &StatelessKey::fresh()?),
            announcement: primary_ann,
            policy: Some(policy),
        })?;
        let id = offer.id()?;
        let accept = contract::accept_offer(&offer, id, lender)?;
        let sign = contract::sign_accept(&offer, id, &accept, borrower)?;
        let ready = contract::verify_signed_contract(Archive { offer, accept, sign }, id)?;
        let bundle = RecoveryBundle::from_ready(
            &ready,
            ready.funding().clone(),
            Network::ExperimentalRegtest,
        )?;
        let quorum_receipt = Receipt::Quorum {
            label: "liquidate".into(),
            votes: vec![
                (0, oracle::opening(&opening_keys[0], &event_id, "liquidate")),
                (2, oracle::opening(&opening_keys[2], &event_id, "liquidate")),
            ],
        };
        fixtures.push(emit_fixture(
            out_dir,
            "quorum-hashcover",
            &bundle,
            &ready,
            vec![("quorum-liquidate", quorum_receipt), ("timeout", Receipt::Timeout)],
        )?);
    }

    // 4. 8-bit 2-of-3 Numeric contract
    {
        let profile = Profile::Typed;
        let bits = 8u8;
        let event_id: Digest = [0x66; 32];
        let opening_keys: [Digest; 3] = [[0x61; 32], [0x62; 32], [0x63; 32]];
        let oracle_keys = [
            StatelessKey::fresh()?,
            StatelessKey::fresh()?,
            StatelessKey::fresh()?,
        ];
        let outcomes = numeric::payouts(
            bits,
            &[
                Band {
                    through: 127,
                    outputs: single_payout(profile, 99_000)?,
                },
                Band {
                    through: 255,
                    outputs: single_payout(profile, 99_000)?,
                },
            ],
        )?;
        let terms = Terms {
            profile,
            event_id,
            oracle: oracle_keys[0].public_key(),
            source: OutPoint::new(Txid::from_byte_array([0x67; 32]), 0),
            reserve: None,
            locked_sats: 100_000,
            exit_fee_sats: 1_000,
            outcomes,
            timeout: Some(Timeout {
                height: 320_000,
                outputs: single_payout(profile, 99_000)?,
            }),
        };
        let primary_ann = numeric::announce(&opening_keys[0], &oracle_keys[0], &event_id, bits)?;
        let additional = (1..3)
            .map(|i| {
                Ok((
                    oracle_keys[i].public_key(),
                    numeric::announce(&opening_keys[i], &oracle_keys[i], &event_id, bits)?,
                ))
            })
            .collect::<Result<Vec<_>>>()?;
        let policy = Policy {
            threshold: 2,
            additional,
            bits: Some(bits),
        };
        let borrower = ExitSigner::fresh(Mode::Stateful, terms.exit_count())?;
        let lender = ExitSigner::fresh(Mode::Stateful, terms.exit_count())?;
        let offer = contract::create_offer(CreateOfferParams {
            terms,
            borrower: PartyKeys::new(&borrower, &StatelessKey::fresh()?),
            lender: PartyKeys::new(&lender, &StatelessKey::fresh()?),
            announcement: primary_ann,
            policy: Some(policy),
        })?;
        let id = offer.id()?;
        let accept = contract::accept_offer(&offer, id, lender)?;
        let sign = contract::sign_accept(&offer, id, &accept, borrower)?;
        let ready = contract::verify_signed_contract(Archive { offer, accept, sign }, id)?;

        let o0_dir = out_dir.join("num-o0");
        let o1_dir = out_dir.join("num-o1");
        fs::create_dir_all(&o0_dir)?;
        fs::create_dir_all(&o1_dir)?;
        let (_, ann0) = ready.offer().oracles().nth(0).expect("oracle 0");
        let (_, ann1) = ready.offer().oracles().nth(1).expect("oracle 1");
        let obs0 = numeric::decide(&o0_dir, &opening_keys[0], &event_id, bits, 140, ann0)?;
        let obs1 = numeric::decide(&o1_dir, &opening_keys[1], &event_id, bits, 250, ann1)?;
        let numeric_receipt = Receipt::Numeric {
            votes: vec![(0, obs0), (1, obs1)],
        };
        let bundle = RecoveryBundle::from_ready(
            &ready,
            ready.funding().clone(),
            Network::ExperimentalRegtest,
        )?;
        fixtures.push(emit_fixture(
            out_dir,
            "numeric-quorum",
            &bundle,
            &ready,
            vec![("numeric-band", numeric_receipt), ("timeout", Receipt::Timeout)],
        )?);
    }

    fs::write(
        out_dir.join("manifest.json"),
        serde_json::to_vec_pretty(&fixtures)?,
    )?;
    Ok(())
}
`,
    "utf8",
  );

  const cargoTargetDir = join(workDir, "native-target");
  const proc = spawnSync(
    "cargo",
    ["run", "--offline", "--manifest-path", join(crateDir, "Cargo.toml"), "--", hdkRoot, outDir],
    {
      env: {
        ...process.env,
        CARGO_TARGET_DIR: cargoTargetDir,
      },
      encoding: "utf8",
      maxBuffer: 16 * 1024 * 1024,
    },
  );
  assert.equal(
    proc.status,
    0,
    `offline native recovery parity crate failed:\nSTDOUT:\n${proc.stdout}\nSTDERR:\n${proc.stderr}`,
  );

  const manifest = JSON.parse(readFileSync(join(outDir, "manifest.json"), "utf8"));
  return { outDir, manifest };
}

test("offline recovery bundles: exact native parity (default-features=false), workflow extraction, tamper/anchor matrix, limits, and clean consumer", async (t) => {
  const workDir = mkdtempSync(join(tmpdir(), "hdk-wasm-recovery-"));
  t.after(() => rmSync(workDir, { recursive: true, force: true }));

  const { outDir, manifest } = generateNativeRecoveryFixtures(workDir);
  const wasmBytes = new Uint8Array(readFileSync(WASM_URL));
  const browserSync = browserApi.createVerifierSync(wasmBytes);

  // 1. Exact native parity across all 4 contract classes (fixture, witnessed named+timeout, hash-cover quorum, numeric quorum)
  for (const fx of manifest) {
    const bundleBytes = new Uint8Array(readFileSync(join(outDir, fx.bundle_file)));
    const expectedArchiveBytes = new Uint8Array(readFileSync(join(outDir, fx.archive_file)));
    const coinAnchor = {
      outpoint: fx.outpoint,
      valueSats: BigInt(fx.value_sats),
      scriptPubkeyHex: fx.script_pubkey_hex,
    };
    const fundingAnchor = { fundingTx: fx.funding_tx_hex };

    // Verify with explicit coin (unpinned bundle digest) via Node async
    const verifiedUnpinned = await verifyRecoveryBundle(bundleBytes, fx.offer_id, coinAnchor);
    assert.equal(verifiedUnpinned.offerId, fx.offer_id);
    assert.equal(verifiedUnpinned.bundleVersion, 1);
    assert.equal(verifiedUnpinned.network, "experimental-regtest");
    assert.equal(verifiedUnpinned.bundleSha256, fx.bundle_sha256);
    assert.equal(verifiedUnpinned.bundleSha256, sha256Hex(bundleBytes));
    assert.equal(verifiedUnpinned.bundleByteLength, bundleBytes.byteLength);
    assert.equal(verifiedUnpinned.bundleSha256PinChecked, false);
    assert.equal(verifiedUnpinned.anchorMode, "explicit-coin");
    assert.equal(verifiedUnpinned.matchedOutpoint.outpoint, fx.outpoint);
    assert.equal(verifiedUnpinned.matchedCoin.valueSats, BigInt(fx.value_sats));
    assert.equal(verifiedUnpinned.matchedCoin.scriptPubkeyHex, fx.script_pubkey_hex);
    assert.equal(verifiedUnpinned.archiveSha256, fx.archive_sha256);
    assert.equal(verifiedUnpinned.archiveByteLength, expectedArchiveBytes.byteLength);
    assert.deepEqual(verifiedUnpinned.archiveFrame, expectedArchiveBytes);
    assert.equal(verifiedUnpinned.bundleFundingTxHex, fx.funding_tx_hex);
    assert.equal(bytesToHex(verifiedUnpinned.bundleFundingTxBytes), fx.funding_tx_hex);
    assert.equal(verifiedUnpinned.contract.offerId, fx.offer_id);
    assert.equal(verifiedUnpinned.contract.archiveSha256, fx.archive_sha256);
    assertRecoveryBoundary(verifiedUnpinned.verificationBoundary, {
      receiptOpenings: false,
      pinChecked: false,
    });

    // Verify with fundingTx + expectedBundleSha256 (Uint8Array + hex) across Browser sync & Node async
    const verifiedPinnedSync = browserSync.verifyRecoveryBundle(
      bundleBytes,
      hexToBytes(fx.offer_id),
      {
        fundingTx: hexToBytes(fx.funding_tx_hex),
        expectedBundleSha256: hexToBytes(fx.bundle_sha256),
      },
    );
    assert.equal(verifiedPinnedSync.anchorMode, "funding-tx");
    assert.equal(verifiedPinnedSync.bundleSha256PinChecked, true);
    assert.equal(verifiedPinnedSync.bundleSha256, fx.bundle_sha256);
    assert.deepEqual(verifiedPinnedSync.archiveFrame, expectedArchiveBytes);
    assertRecoveryBoundary(verifiedPinnedSync.verificationBoundary, {
      receiptOpenings: false,
      pinChecked: true,
    });

    // Reuse existing `inspectFundingTx` for transaction review of the bundle's funding transaction
    const reviewedFunding = await inspectFundingTx(verifiedUnpinned.bundleFundingTxBytes);
    assert.equal(reviewedFunding.txid, fx.funding_txid);
    assert.equal(reviewedFunding.wtxid, fx.funding_wtxid);
    assert.equal(reviewedFunding.collateralOutpoint.outpoint, fx.outpoint);
    assert.equal(reviewedFunding.collateralOutput.valueSats, BigInt(fx.value_sats));
    assert.equal(reviewedFunding.collateralOutput.scriptPubkeyHex, fx.script_pubkey_hex);

    if (fx.name === "witnessed-named-timeout") {
      // Witnessed funding tx preserved verbatim: same txid, different wtxid from unsigned template!
      assert.notEqual(fx.funding_wtxid, fx.unsigned_funding_wtxid);
      const unsignedReview = await inspectFundingTx(verifiedUnpinned.contract.fundingTxBytes);
      assert.equal(unsignedReview.txid, reviewedFunding.txid);
      assert.notEqual(unsignedReview.wtxid, reviewedFunding.wtxid);
      assert.ok(reviewedFunding.byteLength > unsignedReview.byteLength);
    }

    // Extracted canonical HDK archive frame works directly with existing workflows
    const reVerifiedArchive = await verifyArchive(verifiedUnpinned.archiveFrame, fx.offer_id);
    assert.equal(reVerifiedArchive.archiveSha256, fx.archive_sha256);
    const reRestored = await restoreContract(
      verifiedUnpinned.archiveFrame,
      fx.offer_id,
      coinAnchor,
    );
    assert.equal(reRestored.matchedOutpoint.outpoint, fx.outpoint);

    // Exact byte-for-byte settlement parity for every receipt case
    for (const rc of fx.receipts) {
      const settledNode = await settleRecoveryBundle(
        bundleBytes,
        fx.offer_id,
        { ...coinAnchor, expectedBundleSha256: fx.bundle_sha256 },
        rc.receipt_json,
      );
      assert.equal(settledNode.txHex, rc.native_exit_hex);
      assert.equal(bytesToHex(settledNode.txBytes), rc.native_exit_hex);
      assert.equal(settledNode.txid, rc.native_exit_txid);
      assert.equal(settledNode.bundleVersion, 1);
      assert.equal(settledNode.network, "experimental-regtest");
      assert.equal(settledNode.bundleSha256, fx.bundle_sha256);
      assert.equal(settledNode.bundleByteLength, bundleBytes.byteLength);
      assert.equal(settledNode.bundleSha256PinChecked, true);
      assert.equal(settledNode.anchorMode, "explicit-coin");
      assertRecoveryBoundary(settledNode.verificationBoundary, {
        receiptOpenings: true,
        pinChecked: true,
      });

      const settledBrowser = browserSync.settleRecoveryBundle(
        bundleBytes,
        fx.offer_id,
        fundingAnchor,
        new TextEncoder().encode(rc.receipt_json),
      );
      assert.equal(settledBrowser.txHex, rc.native_exit_hex);
      assert.equal(settledBrowser.bundleSha256PinChecked, false);
      assert.equal(settledBrowser.anchorMode, "funding-tx");

      // Extracted archiveFrame + settleContract + identifySpend agree identically
      const settledFromExtracted = await settleContract(
        verifiedUnpinned.archiveFrame,
        fx.offer_id,
        coinAnchor,
        rc.receipt_json,
      );
      assert.equal(settledFromExtracted.txHex, rc.native_exit_hex);

      const spend = await identifySpend(
        verifiedUnpinned.archiveFrame,
        fx.offer_id,
        coinAnchor,
        settledNode.txBytes,
      );
      assert.equal(spend.spendTxid, rc.native_exit_txid);
    }
  }

  // 2. Comprehensive tamper, changed-anchor, recomputed-trailer, and limit rejection matrix
  const primary = manifest.find((f) => f.name === "witnessed-named-timeout");
  const primaryBundle = new Uint8Array(readFileSync(join(outDir, primary.bundle_file)));
  const primaryCoinAnchor = {
    outpoint: primary.outpoint,
    valueSats: BigInt(primary.value_sats),
    scriptPubkeyHex: primary.script_pubkey_hex,
  };
  const primaryReceipt = primary.receipts[0].receipt_json;

  // 2a. Wrong expectedBundleSha256 pin -> RECOVERY_MISMATCH
  const wrongBundleSha = flipFirstByteHex(primary.bundle_sha256);
  await assert.rejects(
    verifyRecoveryBundle(primaryBundle, primary.offer_id, {
      ...primaryCoinAnchor,
      expectedBundleSha256: wrongBundleSha,
    }),
    (err) => err instanceof HdkWasmError && err.code === "RECOVERY_MISMATCH",
  );
  await assert.rejects(
    settleRecoveryBundle(
      primaryBundle,
      primary.offer_id,
      { fundingTx: primary.funding_tx_hex, expectedBundleSha256: wrongBundleSha },
      primaryReceipt,
    ),
    (err) => err instanceof HdkWasmError && err.code === "RECOVERY_MISMATCH",
  );

  // 2b. Corrupted embedded SHA-256 trailer -> RECOVERY_MISMATCH
  const badTrailer = new Uint8Array(primaryBundle);
  badTrailer[badTrailer.byteLength - 1] ^= 0x01;
  await assert.rejects(
    verifyRecoveryBundle(badTrailer, primary.offer_id, primaryCoinAnchor),
    (err) => err instanceof HdkWasmError && err.code === "RECOVERY_MISMATCH",
  );

  // 2c. Corrupted body byte without recomputing trailer -> RECOVERY_MISMATCH
  const badBody = new Uint8Array(primaryBundle);
  badBody[BUNDLE_HEADER_LEN + 50] ^= 0x01;
  await assert.rejects(
    settleRecoveryBundle(badBody, primary.offer_id, primaryCoinAnchor, primaryReceipt),
    (err) => err instanceof HdkWasmError && err.code === "RECOVERY_MISMATCH",
  );

  // 2d. Changed approvedOfferId -> RECOVERY_MISMATCH
  await assert.rejects(
    verifyRecoveryBundle(primaryBundle, flipFirstByteHex(primary.offer_id), primaryCoinAnchor),
    (err) => err instanceof HdkWasmError && err.code === "RECOVERY_MISMATCH",
  );

  // 2e. Changed independent coin anchor (txid, vout, valueSats, scriptPubkeyHex, fundingTx) -> RECOVERY_MISMATCH
  await assert.rejects(
    verifyRecoveryBundle(primaryBundle, primary.offer_id, {
      ...primaryCoinAnchor,
      outpoint: `${flipFirstByteHex(primary.funding_txid)}:0`,
    }),
    (err) => err instanceof HdkWasmError && err.code === "RECOVERY_MISMATCH",
  );
  await assert.rejects(
    settleRecoveryBundle(
      primaryBundle,
      primary.offer_id,
      { ...primaryCoinAnchor, outpoint: `${primary.funding_txid}:1` },
      primaryReceipt,
    ),
    (err) => err instanceof HdkWasmError && err.code === "RECOVERY_MISMATCH",
  );
  await assert.rejects(
    verifyRecoveryBundle(primaryBundle, primary.offer_id, {
      ...primaryCoinAnchor,
      valueSats: BigInt(primary.value_sats) - 1n,
    }),
    (err) => err instanceof HdkWasmError && err.code === "RECOVERY_MISMATCH",
  );
  await assert.rejects(
    verifyRecoveryBundle(primaryBundle, primary.offer_id, {
      ...primaryCoinAnchor,
      scriptPubkeyHex: flipMiddleByteHex(primary.script_pubkey_hex),
    }),
    (err) => err instanceof HdkWasmError && err.code === "RECOVERY_MISMATCH",
  );
  const badAnchorFunding = hexToBytes(primary.funding_tx_hex);
  badAnchorFunding[badAnchorFunding.byteLength - 1] ^= 0x01;
  await assert.rejects(
    settleRecoveryBundle(
      primaryBundle,
      primary.offer_id,
      { fundingTx: badAnchorFunding },
      primaryReceipt,
    ),
    (err) => err instanceof HdkWasmError && err.code === "RECOVERY_MISMATCH",
  );
  await assert.rejects(
    verifyRecoveryBundle(primaryBundle, primary.offer_id, { fundingTx: "deadbeef" }),
    (err) => err instanceof HdkWasmError && err.code === "TX_DECODE_FAILED",
  );

  // 2f. Attacker recomputes trailer after mutating inner contents:
  const parts = parseBundleParts(primaryBundle);
  const archivePayloadStr = new TextDecoder().decode(parts.archiveFrame.subarray(42));
  const archiveObj = JSON.parse(archivePayloadStr);

  // Tampered borrower exit signature + recomputed trailer -> VERIFICATION_FAILED
  {
    const badObj = structuredClone(archiveObj);
    badObj.sign.borrower[0] = flipMiddleByteHex(badObj.sign.borrower[0]);
    const badJsonBytes = new TextEncoder().encode(JSON.stringify(badObj));
    const badArchiveFrame = new Uint8Array(42 + badJsonBytes.byteLength);
    badArchiveFrame.set(parts.archiveFrame.subarray(0, 42), 0);
    new DataView(badArchiveFrame.buffer).setUint32(6, badJsonBytes.byteLength, false);
    badArchiveFrame.set(badJsonBytes, 42);
    const tamperedBundle = buildRawBundle(parts.header, badArchiveFrame, parts.fundingTxBytes);
    await assert.rejects(
      verifyRecoveryBundle(tamperedBundle, primary.offer_id, primaryCoinAnchor),
      (err) => err instanceof HdkWasmError && err.code === "VERIFICATION_FAILED",
    );
    await assert.rejects(
      settleRecoveryBundle(tamperedBundle, primary.offer_id, primaryCoinAnchor, primaryReceipt),
      (err) => err instanceof HdkWasmError && err.code === "VERIFICATION_FAILED",
    );
  }

  // Tampered lender exit signature + recomputed trailer -> VERIFICATION_FAILED
  {
    const badObj = structuredClone(archiveObj);
    badObj.accept.lender[0] = flipMiddleByteHex(badObj.accept.lender[0]);
    const badJsonBytes = new TextEncoder().encode(JSON.stringify(badObj));
    const badArchiveFrame = new Uint8Array(42 + badJsonBytes.byteLength);
    badArchiveFrame.set(parts.archiveFrame.subarray(0, 42), 0);
    new DataView(badArchiveFrame.buffer).setUint32(6, badJsonBytes.byteLength, false);
    badArchiveFrame.set(badJsonBytes, 42);
    const tamperedBundle = buildRawBundle(parts.header, badArchiveFrame, parts.fundingTxBytes);
    await assert.rejects(
      verifyRecoveryBundle(tamperedBundle, primary.offer_id, primaryCoinAnchor),
      (err) => err instanceof HdkWasmError && err.code === "VERIFICATION_FAILED",
    );
  }

  // Noncanonical inner archive JSON (trailing space) + recomputed trailer -> WIRE_DECODE_FAILED (typed wire::Error!)
  {
    const nonCanonJson = new TextEncoder().encode(`${archivePayloadStr} `);
    const nonCanonFrame = new Uint8Array(42 + nonCanonJson.byteLength);
    nonCanonFrame.set(parts.archiveFrame.subarray(0, 42), 0);
    new DataView(nonCanonFrame.buffer).setUint32(6, nonCanonJson.byteLength, false);
    nonCanonFrame.set(nonCanonJson, 42);
    const tamperedBundle = buildRawBundle(parts.header, nonCanonFrame, parts.fundingTxBytes);
    await assert.rejects(
      verifyRecoveryBundle(tamperedBundle, primary.offer_id, primaryCoinAnchor),
      (err) => err instanceof HdkWasmError && err.code === "WIRE_DECODE_FAILED",
    );
  }

  // Wrong inner archive kind byte + recomputed trailer -> WIRE_DECODE_FAILED (typed wire::Error!)
  {
    const wrongKindFrame = new Uint8Array(parts.archiveFrame);
    wrongKindFrame[5] = 1; // Offer instead of Archive (4)
    const tamperedBundle = buildRawBundle(parts.header, wrongKindFrame, parts.fundingTxBytes);
    await assert.rejects(
      verifyRecoveryBundle(tamperedBundle, primary.offer_id, primaryCoinAnchor),
      (err) => err instanceof HdkWasmError && err.code === "WIRE_DECODE_FAILED",
    );
  }

  // Tampered embedded funding tx (locktime byte flipped so non-witness disagrees with VerifiedContract::funding) + recomputed trailer -> RECOVERY_MISMATCH
  {
    const badEmbeddedFunding = new Uint8Array(parts.fundingTxBytes);
    badEmbeddedFunding[badEmbeddedFunding.byteLength - 1] ^= 0x01;
    const tamperedBundle = buildRawBundle(parts.header, parts.archiveFrame, badEmbeddedFunding);
    await assert.rejects(
      verifyRecoveryBundle(tamperedBundle, primary.offer_id, primaryCoinAnchor),
      (err) => err instanceof HdkWasmError && err.code === "RECOVERY_MISMATCH",
    );
  }

  // Corrupted non-Bitcoin embedded funding tx bytes + recomputed trailer -> RECOVERY_MISMATCH (RecoveryError::InvalidFundingTx)
  {
    const garbageFunding = new Uint8Array(32).fill(0xff);
    const tamperedBundle = buildRawBundle(parts.header, parts.archiveFrame, garbageFunding);
    await assert.rejects(
      verifyRecoveryBundle(tamperedBundle, primary.offer_id, primaryCoinAnchor),
      (err) => err instanceof HdkWasmError && err.code === "RECOVERY_MISMATCH",
    );
  }

  // Mutated oracle announcement signature without updating header offer ID + recomputed trailer -> WIRE_DECODE_FAILED (wire::Error::OfferIdMismatch)
  {
    const badObj = structuredClone(archiveObj);
    badObj.offer.announcement.signature = flipMiddleByteHex(badObj.offer.announcement.signature);
    const badJsonBytes = new TextEncoder().encode(JSON.stringify(badObj));
    const badArchiveFrame = new Uint8Array(42 + badJsonBytes.byteLength);
    badArchiveFrame.set(parts.archiveFrame.subarray(0, 42), 0);
    new DataView(badArchiveFrame.buffer).setUint32(6, badJsonBytes.byteLength, false);
    badArchiveFrame.set(badJsonBytes, 42);
    const tamperedBundle = buildRawBundle(parts.header, badArchiveFrame, parts.fundingTxBytes);
    await assert.rejects(
      verifyRecoveryBundle(tamperedBundle, primary.offer_id, primaryCoinAnchor),
      (err) => err instanceof HdkWasmError && err.code === "WIRE_DECODE_FAILED",
    );
  }

  // Cross-bundle substitution (different valid bundle against primary anchor / offerId / bundleSha256) -> RECOVERY_MISMATCH
  {
    const other = manifest.find((f) => f.name === "quorum-hashcover");
    const otherBundle = new Uint8Array(readFileSync(join(outDir, other.bundle_file)));
    await assert.rejects(
      verifyRecoveryBundle(otherBundle, primary.offer_id, primaryCoinAnchor),
      (err) => err instanceof HdkWasmError && err.code === "RECOVERY_MISMATCH",
    );
    await assert.rejects(
      verifyRecoveryBundle(otherBundle, other.offer_id, primaryCoinAnchor),
      (err) => err instanceof HdkWasmError && err.code === "RECOVERY_MISMATCH",
    );
    await assert.rejects(
      verifyRecoveryBundle(otherBundle, other.offer_id, {
        fundingTx: other.funding_tx_hex,
        expectedBundleSha256: primary.bundle_sha256,
      }),
      (err) => err instanceof HdkWasmError && err.code === "RECOVERY_MISMATCH",
    );
  }

  // 2g. Bundle framing, header, network, and limit rejections -> RECOVERY_BUNDLE_FAILED
  // Raw HDK archive frame (magic HDK\x01 instead of HDKR)
  await assert.rejects(
    verifyRecoveryBundle(parts.archiveFrame, primary.offer_id, primaryCoinAnchor),
    (err) => err instanceof HdkWasmError && err.code === "RECOVERY_BUNDLE_FAILED",
  );
  // Unsupported version (v2)
  {
    const badVersion = new Uint8Array(primaryBundle);
    badVersion[4] = 2;
    await assert.rejects(
      verifyRecoveryBundle(recomputeBundleTrailer(badVersion), primary.offer_id, primaryCoinAnchor),
      (err) => err instanceof HdkWasmError && err.code === "RECOVERY_BUNDLE_FAILED",
    );
  }
  // Unsupported network byte (0x00 mainnet)
  {
    const badNetwork = new Uint8Array(primaryBundle);
    badNetwork[5] = 0x00;
    await assert.rejects(
      verifyRecoveryBundle(recomputeBundleTrailer(badNetwork), primary.offer_id, primaryCoinAnchor),
      (err) => err instanceof HdkWasmError && err.code === "RECOVERY_BUNDLE_FAILED",
    );
  }
  // Truncated header & truncated body
  await assert.rejects(
    verifyRecoveryBundle(primaryBundle.subarray(0, 20), primary.offer_id, primaryCoinAnchor),
    (err) => err instanceof HdkWasmError && err.code === "RECOVERY_BUNDLE_FAILED",
  );
  await assert.rejects(
    verifyRecoveryBundle(
      primaryBundle.subarray(0, primaryBundle.byteLength - 1),
      primary.offer_id,
      primaryCoinAnchor,
    ),
    (err) => err instanceof HdkWasmError && err.code === "RECOVERY_BUNDLE_FAILED",
  );
  // Trailing byte
  {
    const withTrailing = new Uint8Array(primaryBundle.byteLength + 1);
    withTrailing.set(primaryBundle, 0);
    withTrailing[primaryBundle.byteLength] = 0x00;
    await assert.rejects(
      verifyRecoveryBundle(withTrailing, primary.offer_id, primaryCoinAnchor),
      (err) => err instanceof HdkWasmError && err.code === "RECOVERY_BUNDLE_FAILED",
    );
  }
  // Oversize bundle (> MAX_BUNDLE_SIZE = 5,242,958 bytes)
  {
    const oversize = new Uint8Array(MAX_BUNDLE_SIZE + 1);
    oversize.set(primaryBundle.subarray(0, BUNDLE_HEADER_LEN), 0);
    await assert.rejects(
      verifyRecoveryBundle(oversize, primary.offer_id, primaryCoinAnchor),
      (err) => err instanceof HdkWasmError && err.code === "RECOVERY_BUNDLE_FAILED",
    );
  }
  // Declared archive_len > wire::MAX_FRAME_SIZE in header
  {
    const badDeclaredArchive = new Uint8Array(primaryBundle);
    new DataView(badDeclaredArchive.buffer).setUint32(38, 4 * 1024 * 1024 + 1, false);
    await assert.rejects(
      verifyRecoveryBundle(badDeclaredArchive, primary.offer_id, primaryCoinAnchor),
      (err) => err instanceof HdkWasmError && err.code === "RECOVERY_BUNDLE_FAILED",
    );
  }
  // Declared funding_len > MAX_FUNDING_TX_SIZE in header
  {
    const badDeclaredFunding = new Uint8Array(primaryBundle);
    new DataView(badDeclaredFunding.buffer).setUint32(42, 1024 * 1024 + 1, false);
    await assert.rejects(
      verifyRecoveryBundle(badDeclaredFunding, primary.offer_id, primaryCoinAnchor),
      (err) => err instanceof HdkWasmError && err.code === "RECOVERY_BUNDLE_FAILED",
    );
  }

  // 2h. Tampered receipt on settleRecoveryBundle -> SETTLEMENT_FAILED
  const receiptObj = JSON.parse(primaryReceipt);
  await assert.rejects(
    settleRecoveryBundle(
      primaryBundle,
      primary.offer_id,
      primaryCoinAnchor,
      JSON.stringify({ ...receiptObj, opening: flipFirstByteHex(receiptObj.opening) }),
    ),
    (err) => err instanceof HdkWasmError && err.code === "SETTLEMENT_FAILED",
  );
  await assert.rejects(
    settleRecoveryBundle(
      primaryBundle,
      primary.offer_id,
      primaryCoinAnchor,
      JSON.stringify({ ...receiptObj, label: "default" }),
    ),
    (err) => err instanceof HdkWasmError && err.code === "SETTLEMENT_FAILED",
  );
  await assert.rejects(
    settleRecoveryBundle(primaryBundle, primary.offer_id, primaryCoinAnchor, "{not-json"),
    (err) => err instanceof HdkWasmError && err.code === "SETTLEMENT_FAILED",
  );

  // 3. Clean isolated consumer package (package.json + dist/ only) across default, /node, /browser, and direct dist/index.js
  const consumerDir = join(workDir, "clean-consumer");
  const installedPkgDir = join(consumerDir, "node_modules/hdk-wasm");
  mkdirSync(installedPkgDir, { recursive: true });
  cpSync(resolve(pkgRoot, "package.json"), join(installedPkgDir, "package.json"));
  cpSync(resolve(pkgRoot, "dist"), join(installedPkgDir, "dist"), { recursive: true });
  writeFileSync(
    join(consumerDir, "package.json"),
    JSON.stringify({ name: "clean-recovery-consumer", private: true, type: "module" }, null, 2),
    "utf8",
  );

  const consumerScript = join(consumerDir, "verify-recovery-clean.mjs");
  writeFileSync(
    consumerScript,
    `
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

import {
  HdkWasmError,
  identifySpend,
  inspectFundingTx,
  settleRecoveryBundle,
  verifyRecoveryBundle,
} from "hdk-wasm";
import { WASM_URL, createVerifierSync as createBrowserSync } from "hdk-wasm/browser";
import { createVerifierSync as createNodeSync } from "hdk-wasm/node";
import {
  verifyRecoveryBundle as verifyUniversal,
  settleRecoveryBundle as settleUniversal,
} from "./node_modules/hdk-wasm/dist/index.js";

const outDir = process.argv[2];
const manifest = JSON.parse(readFileSync(join(outDir, "manifest.json"), "utf8"));
const fx = manifest.find((f) => f.name === "witnessed-named-timeout");
const bundle = new Uint8Array(readFileSync(join(outDir, fx.bundle_file)));
const expectedArchive = new Uint8Array(readFileSync(join(outDir, fx.archive_file)));
const anchor = {
  outpoint: fx.outpoint,
  valueSats: BigInt(fx.value_sats),
  scriptPubkeyHex: fx.script_pubkey_hex,
  expectedBundleSha256: fx.bundle_sha256,
};

const verified = await verifyRecoveryBundle(bundle, fx.offer_id, anchor);
assert.equal(verified.bundleSha256PinChecked, true);
assert.deepEqual(verified.archiveFrame, expectedArchive);

const txReview = await inspectFundingTx(verified.bundleFundingTxBytes);
assert.equal(txReview.txid, fx.funding_txid);
assert.equal(txReview.wtxid, fx.funding_wtxid);

const settled = await settleRecoveryBundle(bundle, fx.offer_id, anchor, fx.receipts[0].receipt_json);
assert.equal(settled.txHex, fx.receipts[0].native_exit_hex);

const spend = await identifySpend(verified.archiveFrame, fx.offer_id, { fundingTx: fx.funding_tx_hex }, settled.txBytes);
assert.deepEqual(spend.spend, { kind: "outcome", label: "repay", oracles: [0] });

// Browser sync entrypoint with explicit WASM bytes
const browserV = createBrowserSync(new Uint8Array(readFileSync(fileURLToPath(WASM_URL))));
const browserSettled = browserV.settleRecoveryBundle(
  bundle,
  fx.offer_id,
  { fundingTx: fx.funding_tx_hex, expectedBundleSha256: fx.bundle_sha256 },
  fx.receipts[1].receipt_json,
);
assert.equal(browserSettled.txHex, fx.receipts[1].native_exit_hex);
assert.equal(browserSettled.receiptKind, "timeout");

// Node sync entrypoint
const nodeV = createNodeSync();
assert.equal(
  nodeV.verifyRecoveryBundle(bundle, fx.offer_id, { fundingTx: fx.funding_tx_hex }).bundleSha256,
  fx.bundle_sha256,
);

// Universal dist/index.js entrypoint
assert.equal((await verifyUniversal(bundle, fx.offer_id, anchor)).offerId, fx.offer_id);
assert.equal(
  (await settleUniversal(bundle, fx.offer_id, anchor, fx.receipts[0].receipt_json)).txHex,
  fx.receipts[0].native_exit_hex,
);

// Reject wrong bundle pin in clean consumer
await assert.rejects(
  verifyRecoveryBundle(bundle, fx.offer_id, { ...anchor, expectedBundleSha256: "00".repeat(32) }),
  (err) => err instanceof HdkWasmError && err.code === "RECOVERY_MISMATCH",
);
`,
    "utf8",
  );

  const runConsumer = spawnSync(process.execPath, [consumerScript, outDir], {
    cwd: consumerDir,
    encoding: "utf8",
  });
  assert.equal(runConsumer.status, 0, `clean recovery consumer failed:\n${runConsumer.stderr}`);
});
