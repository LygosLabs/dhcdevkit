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
  settleClaim,
  verifyClaim,
  verifyLenderPreapproval,
  verifySignedFunding,
} from "../dist/node.js";

const here = dirname(fileURLToPath(import.meta.url));
const pkgRoot = resolve(here, "..");
const hdkRoot = resolve(pkgRoot, "../hdk");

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

function assertClaimBoundary(boundary, { receiptOpenings }) {
  assert.equal(boundary.verified.canonicalClaimFormat, true);
  assert.equal(boundary.verified.claimSha256Pin, true);
  assert.equal(boundary.verified.singleExitSignatures, true);
  assert.equal(boundary.verified.p2mrMerklePathAndSighash, true);
  assert.equal(boundary.verified.externalCoinAnchor, true);
  assert.equal(boundary.verified.receiptOpenings, receiptOpenings);
  assert.equal(boundary.verified.consensusTxSerialization, true);

  assert.equal(boundary.notVerified.otherExits, false);
  assert.equal(boundary.notVerified.oracleAnnouncements, false);
  assert.equal(boundary.notVerified.bitcoinChainInclusion, false);
  assert.equal(boundary.notVerified.utxoUnspentStatus, false);
  assert.equal(boundary.notVerified.fundingTxSignatures, false);
  assert.equal(boundary.notVerified.timelockMaturity, false);
  assert.equal(boundary.notVerified.relayAndFeePolicy, false);
  assert.equal(boundary.notVerified.keyAuthentication, false);
  assert.equal(boundary.notVerified.backupDurability, false);
  assert.ok(boundary.notes.some((n) => /offer ID alone cannot authenticate/i.test(n)));
}

function assertSignedFundingBoundary(
  boundary,
  { jointSpendSignatures, walletInputWitnesses, predecessorCoinAnchors },
) {
  assert.equal(boundary.verified.canonicalWireFrame, true);
  assert.equal(boundary.verified.pinnedOfferId, true);
  assert.equal(boundary.verified.oracleAnnouncementSignatures, true);
  assert.equal(boundary.verified.lenderExitSignatures, true);
  assert.equal(boundary.verified.borrowerExitSignatures, true);
  assert.equal(boundary.verified.jointSpendSignatures, jointSpendSignatures);
  assert.equal(boundary.verified.walletInputWitnesses, walletInputWitnesses);
  assert.equal(boundary.verified.fundingTxSignatures, true);
  assert.equal(boundary.verified.p2mrTreeAndSighashes, true);
  assert.equal(boundary.verified.predecessorCoinAnchors, predecessorCoinAnchors);
  assert.equal(boundary.verified.consensusTxSerialization, true);

  assert.equal(boundary.notVerified.bitcoinChainInclusion, false);
  assert.equal(boundary.notVerified.utxoUnspentStatus, false);
  assert.equal(boundary.notVerified.planInputChainAuthentication, false);
  assert.equal(boundary.notVerified.timelockMaturity, false);
  assert.equal(boundary.notVerified.relayAndFeePolicy, false);
  assert.equal(boundary.notVerified.keyAuthentication, false);
  assert.equal(boundary.notVerified.backupDurability, false);
}

/**
 * Build and run an ephemeral offline native Rust crate depending on `../hdk`
 * (`default-features = false`, `features = ["first-use"]`) to generate genuine
 * HDKC portable claims, signed funding transactions (P2WPKH + Taproot + P2MR
 * wallet inputs, single- and multi-predecessor splices, pure rollover, compact
 * archive), and both FirstUse and Stateless lender preapproval PSBTs.
 */
function generateNativeFixtures(workDir) {
  const crateDir = join(workDir, "native-claim-funding-helper");
  const outDir = join(workDir, "fixtures");
  mkdirSync(join(crateDir, "src"), { recursive: true });
  mkdirSync(outDir, { recursive: true });

  writeFileSync(
    join(crateDir, "Cargo.toml"),
    `[package]
name = "hdk-claim-funding-helper"
version = "0.1.0"
edition = "2024"

[dependencies]
anyhow = "1"
hdk = { package = "discreet-hash-contracts", path = ${JSON.stringify(hdkRoot)}, default-features = false, features = ["first-use"] }
hex = "0.4"
serde = { version = "1", features = ["derive"] }
serde_json = "1"

[profile.dev.package."*"]
opt-level = 2
`,
    "utf8",
  );

  if (existsSync(resolve(hdkRoot, "Cargo.lock"))) {
    cpSync(resolve(hdkRoot, "Cargo.lock"), join(crateDir, "Cargo.lock"));
  }

  writeFileSync(
    join(crateDir, "src/main.rs"),
    `#![forbid(unsafe_code)]

use anyhow::Result;
use hdk::{
    bitcoin::{
        Amount, EcdsaSighashType, Network, OutPoint, PrivateKey, ScriptBuf, TapSighashType, TxOut,
        Txid,
        consensus::encode::serialize as consensus_serialize,
        hashes::Hash,
        secp256k1::Secp256k1,
    },
    contract::{
        self, Archive, CreateOfferParams, PartyKeys, Reserve, Terms, Timeout, VerifiedContract,
        claim::Claim,
        delivery::{BackupAck, Role},
        events::{Policy, Receipt},
        external,
        funding::{Funding, create_dhc_splice_input},
    },
    oracle::{self, Digest},
    p2mr::{self, Profile},
    signing::{
        ExitSigner, Mode, StatelessKey,
        first_use::{FirstUse, savings_wu},
    },
    wire,
};
use serde::Serialize;
use std::{collections::BTreeMap, env, fs, path::Path};

#[derive(Serialize)]
struct OutputExpectation {
    value_sats: String,
    script_pubkey_hex: String,
}

#[derive(Serialize)]
struct ClaimFixture {
    name: String,
    claim_file: String,
    claim_sha256: String,
    offer_id: String,
    event_id: String,
    label: String,
    threshold: usize,
    outpoint: String,
    value_sats: String,
    script_pubkey_hex: String,
    funding_tx_hex: String,
    unsigned_txid: String,
    fee_sats: String,
    outputs: Vec<OutputExpectation>,
    receipt_json: String,
    wrong_label_receipt_json: String,
    native_claim_exit_hex: String,
    native_ready_exit_hex: String,
    native_exit_txid: String,
    expected_oracles: Vec<usize>,
}

#[derive(Serialize)]
struct AnchoredContractFixture {
    archive_file: String,
    offer_id: String,
    outpoint: String,
    value_sats: String,
    script_pubkey_hex: String,
    funding_tx_hex: String,
}

#[derive(Serialize)]
struct SignedFundingCase {
    name: String,
    archive_file: String,
    offer_id: String,
    signed_tx_hex: String,
    unsigned_tx_hex: String,
    txid: String,
    wtxid: String,
    weight: u64,
    fee_sats: String,
    predecessors: Vec<AnchoredContractFixture>,
    tampered_witness_txs: Vec<(String, String)>,
    modified_output_tx_hex: String,
}

#[derive(Serialize)]
struct PreapprovalWeightCase {
    previous: AnchoredContractFixture,
    successor_archive_file: String,
    successor_offer_id: String,
    ack_a_file: String,
    ack_b_file: String,
    first_use_psbt_file: String,
    stateless_psbt_file: String,
    first_use_weight: u64,
    stateless_weight: u64,
    savings_wu: u64,
    predecessor_input: usize,
}

#[derive(Serialize)]
struct Manifest {
    claims: Vec<ClaimFixture>,
    signed_funding: Vec<SignedFundingCase>,
    compact_archive_file: String,
    compact_offer_id: String,
    compact_funding_tx_hex: String,
    unrelated_contract: AnchoredContractFixture,
    preapproval_weight: PreapprovalWeightCase,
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

fn write_anchored(
    out_dir: &Path,
    prefix: &str,
    ready: &VerifiedContract,
    funding_tx: &hdk::bitcoin::Transaction,
) -> Result<AnchoredContractFixture> {
    let archive_file = format!("{prefix}.archive.hdk");
    fs::write(out_dir.join(&archive_file), wire::encode(ready.archive())?)?;
    let coin = ready.collateral();
    Ok(AnchoredContractFixture {
        archive_file,
        offer_id: hex::encode(ready.id()),
        outpoint: ready.outpoint().to_string(),
        value_sats: coin.value.to_sat().to_string(),
        script_pubkey_hex: hex::encode(coin.script_pubkey.as_bytes()),
        funding_tx_hex: hex::encode(consensus_serialize(funding_tx)),
    })
}

fn fresh_first_use() -> Result<FirstUse> {
    FirstUse::create(|_, _| Ok(()))
}

fn negotiate_full_plan(
    profile: Profile,
    b_joint: &StatelessKey,
    l_joint: &StatelessKey,
    inputs: Vec<Reserve>,
    change: Vec<TxOut>,
    fee_sats: u64,
    nonce: u8,
) -> Result<VerifiedContract> {
    let total_in: u64 = inputs.iter().map(|i| i.output.value.to_sat()).sum();
    let total_change: u64 = change.iter().map(|c| c.value.to_sat()).sum();
    let locked_sats = total_in - total_change - fee_sats;
    let oracle_key = StatelessKey::fresh()?;
    let event_id: Digest = [nonce; 32];
    let terms = Terms {
        profile,
        event_id,
        oracle: oracle_key.public_key(),
        source: inputs[0].outpoint,
        reserve: None,
        locked_sats,
        exit_fee_sats: 1_500,
        outcomes: [
            ("repay".into(), single_payout(profile, locked_sats - 1_500)?),
            ("default".into(), single_payout(profile, locked_sats - 1_500)?),
        ]
        .into(),
        timeout: None,
    };
    let ann = oracle::announce(&[nonce.wrapping_add(50); 32], &oracle_key, &event_id, terms.outcomes.keys())?;
    let b_exit = ExitSigner::fresh(Mode::Stateful, terms.exit_count())?;
    let l_exit = ExitSigner::fresh(Mode::Stateful, terms.exit_count())?;
    let offer = contract::create_offer(CreateOfferParams {
        terms,
        borrower: PartyKeys::new(&b_exit, b_joint),
        lender: PartyKeys::new(&l_exit, l_joint),
        announcement: ann,
        policy: None,
    })?
    .with_funding(Funding {
        inputs,
        change,
        fee_sats,
    })?;
    let id = offer.id()?;
    let accept = contract::accept_offer(&offer, id, l_exit)?;
    let sign = contract::sign_accept(&offer, id, &accept, b_exit)?;
    Ok(contract::verify_signed_contract(Archive { offer, accept, sign }, id)?)
}

fn main() -> Result<()> {
    let args: Vec<String> = env::args().collect();
    let out_dir = Path::new(&args[1]);

    // -------------------------------------------------------------------------
    // 1. Portable HDKC Claims (single-oracle typed multi-output + 2-of-3 hash-cover quorum)
    // -------------------------------------------------------------------------
    let mut claims = Vec::new();
    {
        let profile = Profile::Typed;
        let event_id: Digest = [0x11; 32];
        let opening_key: Digest = [0x12; 32];
        let oracle_key = StatelessKey::fresh()?;
        let out_a = TxOut {
            value: Amount::from_sat(65_000),
            script_pubkey: payout_script(profile)?,
        };
        let out_b = TxOut {
            value: Amount::from_sat(33_500),
            script_pubkey: payout_script(profile)?,
        };
        let terms = Terms {
            profile,
            event_id,
            oracle: oracle_key.public_key(),
            source: OutPoint::new(Txid::from_byte_array([0x13; 32]), 0),
            reserve: None,
            locked_sats: 100_000,
            exit_fee_sats: 1_500,
            outcomes: [
                ("repay".into(), vec![out_a.clone(), out_b.clone()]),
                ("default".into(), single_payout(profile, 98_500)?),
            ]
            .into(),
            timeout: Some(Timeout {
                height: 300_000,
                outputs: single_payout(profile, 98_500)?,
            }),
        };
        let ann = oracle::announce(&opening_key, &oracle_key, &event_id, terms.outcomes.keys())?;
        let borrower = ExitSigner::fresh(Mode::Stateless, terms.exit_count())?;
        let lender = ExitSigner::fresh(Mode::Stateful, terms.exit_count())?;
        let offer = contract::create_offer(CreateOfferParams {
            terms,
            borrower: PartyKeys::new(&borrower, &StatelessKey::fresh()?),
            lender: PartyKeys::new(&lender, &StatelessKey::fresh()?),
            announcement: ann,
            policy: None,
        })?;
        let id = offer.id()?;
        let accept = contract::accept_offer(&offer, id, lender)?;
        let sign = contract::sign_accept(&offer, id, &accept, borrower)?;
        let ready = contract::verify_signed_contract(Archive { offer, accept, sign }, id)?;

        let claim = ready.claim("repay")?;
        let encoded = claim.encode();
        let sha256 = claim.sha256();
        let reopened = Claim::open(&encoded, sha256, ready.outpoint(), ready.collateral())?;
        let receipt = Receipt::Event {
            label: "repay".into(),
            opening: oracle::opening(&opening_key, &event_id, "repay"),
        };
        let wrong_label_receipt = Receipt::Event {
            label: "default".into(),
            opening: oracle::opening(&opening_key, &event_id, "default"),
        };
        let claim_tx = reopened.settle(&receipt)?;
        let ready_tx = receipt.settle(&ready)?;
        assert_eq!(consensus_serialize(&claim_tx), consensus_serialize(&ready_tx));

        let claim_file = "typed-repay.hdkc".to_owned();
        fs::write(out_dir.join(&claim_file), &encoded)?;
        claims.push(ClaimFixture {
            name: "typed-single-multi-output".into(),
            claim_file,
            claim_sha256: hex::encode(sha256),
            offer_id: hex::encode(ready.id()),
            event_id: hex::encode(event_id),
            label: "repay".into(),
            threshold: 1,
            outpoint: ready.outpoint().to_string(),
            value_sats: ready.collateral().value.to_sat().to_string(),
            script_pubkey_hex: hex::encode(ready.collateral().script_pubkey.as_bytes()),
            funding_tx_hex: hex::encode(consensus_serialize(ready.funding())),
            unsigned_txid: reopened.transaction().compute_txid().to_string(),
            fee_sats: reopened.fee_sats().to_string(),
            outputs: vec![out_a, out_b]
                .into_iter()
                .map(|o| OutputExpectation {
                    value_sats: o.value.to_sat().to_string(),
                    script_pubkey_hex: hex::encode(o.script_pubkey.as_bytes()),
                })
                .collect(),
            receipt_json: serde_json::to_string(&receipt)?,
            wrong_label_receipt_json: serde_json::to_string(&wrong_label_receipt)?,
            native_claim_exit_hex: hex::encode(consensus_serialize(&claim_tx)),
            native_ready_exit_hex: hex::encode(consensus_serialize(&ready_tx)),
            native_exit_txid: claim_tx.compute_txid().to_string(),
            expected_oracles: vec![0],
        });
    }

    // 2-of-3 quorum hash-cover claim
    {
        let profile = Profile::HashCover;
        let event_id: Digest = [0x21; 32];
        let opening_keys: [Digest; 3] = [[0x22; 32], [0x23; 32], [0x24; 32]];
        let oracle_keys = [
            StatelessKey::fresh()?,
            StatelessKey::fresh()?,
            StatelessKey::fresh()?,
        ];
        let payout_out = TxOut {
            value: Amount::from_sat(198_000),
            script_pubkey: payout_script(profile)?,
        };
        let terms = Terms {
            profile,
            event_id,
            oracle: oracle_keys[0].public_key(),
            source: OutPoint::new(Txid::from_byte_array([0x25; 32]), 0),
            reserve: None,
            locked_sats: 200_000,
            exit_fee_sats: 2_000,
            outcomes: [
                ("liquidate".into(), vec![payout_out.clone()]),
                ("repay".into(), single_payout(profile, 198_000)?),
            ]
            .into(),
            timeout: None,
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

        let claim = ready.claim("liquidate")?;
        let encoded = claim.encode();
        let sha256 = claim.sha256();
        let reopened = Claim::open(&encoded, sha256, ready.outpoint(), ready.collateral())?;
        // Deliberately supply votes in descending oracle index order (2, 0) to verify canonical sorting.
        let receipt = Receipt::Quorum {
            label: "liquidate".into(),
            votes: vec![
                (2, oracle::opening(&opening_keys[2], &event_id, "liquidate")),
                (0, oracle::opening(&opening_keys[0], &event_id, "liquidate")),
            ],
        };
        let wrong_label_receipt = Receipt::Quorum {
            label: "repay".into(),
            votes: vec![
                (0, oracle::opening(&opening_keys[0], &event_id, "repay")),
                (1, oracle::opening(&opening_keys[1], &event_id, "repay")),
            ],
        };
        let claim_tx = reopened.settle(&receipt)?;
        let ready_tx = receipt.settle(&ready)?;
        assert_eq!(consensus_serialize(&claim_tx), consensus_serialize(&ready_tx));

        let claim_file = "hashcover-quorum.hdkc".to_owned();
        fs::write(out_dir.join(&claim_file), &encoded)?;
        claims.push(ClaimFixture {
            name: "hashcover-quorum-2of3".into(),
            claim_file,
            claim_sha256: hex::encode(sha256),
            offer_id: hex::encode(ready.id()),
            event_id: hex::encode(event_id),
            label: "liquidate".into(),
            threshold: 2,
            outpoint: ready.outpoint().to_string(),
            value_sats: ready.collateral().value.to_sat().to_string(),
            script_pubkey_hex: hex::encode(ready.collateral().script_pubkey.as_bytes()),
            funding_tx_hex: hex::encode(consensus_serialize(ready.funding())),
            unsigned_txid: reopened.transaction().compute_txid().to_string(),
            fee_sats: reopened.fee_sats().to_string(),
            outputs: vec![OutputExpectation {
                value_sats: payout_out.value.to_sat().to_string(),
                script_pubkey_hex: hex::encode(payout_out.script_pubkey.as_bytes()),
            }],
            receipt_json: serde_json::to_string(&receipt)?,
            wrong_label_receipt_json: serde_json::to_string(&wrong_label_receipt)?,
            native_claim_exit_hex: hex::encode(consensus_serialize(&claim_tx)),
            native_ready_exit_hex: hex::encode(consensus_serialize(&ready_tx)),
            native_exit_txid: claim_tx.compute_txid().to_string(),
            expected_oracles: vec![0, 2],
        });
    }

    // -------------------------------------------------------------------------
    // 2. Signed Funding Cases (wallet-only mixed types, single splice w/ FirstUse,
    //    multi-predecessor consolidation, pure rollover) + FirstUse vs Stateless Preapproval
    // -------------------------------------------------------------------------
    let mut signed_funding = Vec::new();
    let secp = Secp256k1::new();

    // Case 2a: Wallet-only initial funding spending P2WPKH + Taproot key-path + HDK P2MR payout
    let (wallet_only_ready, wallet_only_tx) = {
        let p2wpkh_priv = PrivateKey::from_slice(&[0x31; 32], Network::Regtest)?;
        let p2tr_priv = PrivateKey::from_slice(&[0x32; 32], Network::Regtest)?;
        let p2wpkh_pub = p2wpkh_priv.public_key(&secp);
        let p2tr_internal = p2tr_priv.public_key(&secp).into();
        let p2mr_primary = StatelessKey::fresh()?;
        let p2mr_backup = StatelessKey::fresh()?;

        let coin_wpkh = Reserve {
            outpoint: OutPoint::new(Txid::from_byte_array([0x41; 32]), 0),
            output: TxOut {
                value: Amount::from_sat(100_000),
                script_pubkey: ScriptBuf::new_p2wpkh(&p2wpkh_pub.wpubkey_hash()?),
            },
        };
        let coin_tr = Reserve {
            outpoint: OutPoint::new(Txid::from_byte_array([0x42; 32]), 1),
            output: TxOut {
                value: Amount::from_sat(120_000),
                script_pubkey: ScriptBuf::new_p2tr(&secp, p2tr_internal, None),
            },
        };
        let coin_mr = Reserve {
            outpoint: OutPoint::new(Txid::from_byte_array([0x43; 32]), 0),
            output: TxOut {
                value: Amount::from_sat(150_000),
                script_pubkey: p2mr::payout(
                    Profile::Typed,
                    p2mr_primary.public_key(),
                    p2mr_backup.public_key(),
                )?,
            },
        };
        let change = single_payout(Profile::Typed, 65_000)?;
        let ready = negotiate_full_plan(
            Profile::Typed,
            &StatelessKey::fresh()?,
            &StatelessKey::fresh()?,
            vec![coin_wpkh, coin_tr, coin_mr],
            change,
            5_000,
            0x44,
        )?;
        let mut psbt = ready.create_funding_psbt()?;
        psbt.inputs[0]
            .bip32_derivation
            .insert(p2wpkh_pub.inner, Default::default());
        psbt.inputs[0].sighash_type = Some(EcdsaSighashType::All.into());
        psbt.inputs[1].tap_internal_key = Some(p2tr_internal);
        psbt.inputs[1]
            .tap_key_origins
            .insert(p2tr_internal, Default::default());
        psbt.inputs[1].sighash_type = Some(TapSighashType::All.into());
        let keys = BTreeMap::from([
            (p2wpkh_pub, p2wpkh_priv),
            (p2tr_priv.public_key(&secp), p2tr_priv),
        ]);
        let _ = psbt.sign(&keys, &secp);
        ready.sign_payout_input(
            &mut psbt,
            2,
            Profile::Typed,
            &p2mr_primary,
            p2mr_backup.public_key(),
        )?;
        let tx = ready.finalize_funding(&psbt, &[])?;
        ready.verify_signed_funding(&tx, &[])?;

        let mut tampered = Vec::new();
        for (idx, name) in [(0, "p2wpkh-cleared"), (1, "p2tr-cleared"), (2, "p2mr-cleared")] {
            let mut bad = tx.clone();
            bad.input[idx].witness.clear();
            tampered.push((name.to_owned(), hex::encode(consensus_serialize(&bad))));
        }
        {
            let mut bad = tx.clone();
            let mut w0 = bad.input[0].witness.to_vec();
            w0[0][10] ^= 1;
            bad.input[0].witness = hdk::bitcoin::Witness::from_slice(&w0);
            tampered.push(("p2wpkh-flipped".to_owned(), hex::encode(consensus_serialize(&bad))));
        }
        {
            let mut bad = tx.clone();
            let mut w1 = bad.input[1].witness.to_vec();
            w1[0][10] ^= 1;
            bad.input[1].witness = hdk::bitcoin::Witness::from_slice(&w1);
            tampered.push(("p2tr-flipped".to_owned(), hex::encode(consensus_serialize(&bad))));
        }
        {
            let mut bad = tx.clone();
            let mut w2 = bad.input[2].witness.to_vec();
            w2[0][10] ^= 1;
            bad.input[2].witness = hdk::bitcoin::Witness::from_slice(&w2);
            tampered.push(("p2mr-flipped".to_owned(), hex::encode(consensus_serialize(&bad))));
        }
        let mut modified = tx.clone();
        modified.output[0].value -= Amount::ONE_SAT;

        let archive_file = "wallet-only.archive.hdk".to_owned();
        fs::write(out_dir.join(&archive_file), wire::encode(ready.archive())?)?;
        signed_funding.push(SignedFundingCase {
            name: "wallet-only-wpkh-tr-p2mr".into(),
            archive_file,
            offer_id: hex::encode(ready.id()),
            signed_tx_hex: hex::encode(consensus_serialize(&tx)),
            unsigned_tx_hex: hex::encode(consensus_serialize(ready.funding())),
            txid: tx.compute_txid().to_string(),
            wtxid: tx.compute_wtxid().to_string(),
            weight: tx.weight().to_wu(),
            fee_sats: "5000".into(),
            predecessors: vec![],
            tampered_witness_txs: tampered,
            modified_output_tx_hex: hex::encode(consensus_serialize(&modified)),
        });
        (ready, tx)
    };

    // Case 2b: Single-predecessor splice + wallet input using FirstUse short signatures
    // PLUS FirstUse vs Stateless lender preapproval weight check!
    let (preapproval_weight, splice_pred_ready, splice_pred_tx) = {
        let b_old = fresh_first_use()?;
        let l_old = fresh_first_use()?;
        let init_wallet = StatelessKey::fresh()?;
        let init_backup = StatelessKey::fresh()?;
        let init_coin = Reserve {
            outpoint: OutPoint::new(Txid::from_byte_array([0x51; 32]), 0),
            output: TxOut {
                value: Amount::from_sat(210_000),
                script_pubkey: p2mr::payout(
                    Profile::Typed,
                    init_wallet.public_key(),
                    init_backup.public_key(),
                )?,
            },
        };
        let old = negotiate_full_plan(
            Profile::HashCover,
            b_old.stateless(),
            l_old.stateless(),
            vec![init_coin],
            vec![],
            10_000,
            0x52,
        )?;
        let mut old_psbt = old.create_funding_psbt()?;
        old.sign_payout_input(
            &mut old_psbt,
            0,
            Profile::Typed,
            &init_wallet,
            init_backup.public_key(),
        )?;
        let old_tx = old.finalize_funding(&old_psbt, &[])?;
        let old_anchored = write_anchored(out_dir, "first-use-old", &old, &old_tx)?;

        // Top-up wallet coin (FirstUse) at input 0, predecessor contract at input 1
        let top_wallet = fresh_first_use()?;
        let top_backup = StatelessKey::fresh()?;
        let top_coin = Reserve {
            outpoint: OutPoint::new(Txid::from_byte_array([0x53; 32]), 1),
            output: TxOut {
                value: Amount::from_sat(200_000),
                script_pubkey: p2mr::payout(
                    Profile::Typed,
                    top_wallet.public_key(),
                    top_backup.public_key(),
                )?,
            },
        };
        let b_new = StatelessKey::fresh()?;
        let l_new = StatelessKey::fresh()?;
        let next = negotiate_full_plan(
            Profile::HashCover,
            &b_new,
            &l_new,
            vec![top_coin, create_dhc_splice_input(&old)],
            single_payout(Profile::HashCover, 50_000)?,
            10_000,
            0x54,
        )?;

        // Build BackupAcks for next (needed for verifyLenderPreapproval)
        let next_archive = wire::encode(next.archive())?;
        let ack_b = BackupAck::request_after_readback(&next, Role::Borrower, &next_archive)?
            .sign(&b_new)?;
        let ack_l = BackupAck::request_after_readback(&next, Role::Lender, &next_archive)?
            .sign(&l_new)?;
        let ack_a_file = "first-use-next.borrower.ack".to_owned();
        let ack_b_file = "first-use-next.lender.ack".to_owned();
        fs::write(out_dir.join(&ack_a_file), wire::encode(&ack_b)?)?;
        fs::write(out_dir.join(&ack_b_file), wire::encode(&ack_l)?)?;

        // Exercise the same backup gate as an external wallet before handing off a PSBT.
        assert!(matches!(
            external::finalize_request(&next, &ack_b, &ack_b),
            Err(contract::ContractError::InvalidBackup(_))
        ));
        let request = external::finalize_request(&next, &ack_b, &ack_l)?;

        // 1) Lender PSBT with FirstUse short signature
        let mut psbt_first_use = request.funding().clone();
        l_old.sign(next.splice_input_request(&mut psbt_first_use, &old, l_old.public_key())?)?;
        let pred_idx = next.verify_lender_preapproval(&psbt_first_use, &old)?;
        let first_use_weight = next
            .estimate_approved_funding_weight(&psbt_first_use, &[&old])?
            .to_wu();

        // 2) Lender PSBT with Stateless full signature (same successor, same predecessor)
        let mut psbt_stateless = request.funding().clone();
        next.sign_splice_input(&mut psbt_stateless, &old, l_old.stateless())?;
        assert_eq!(next.verify_lender_preapproval(&psbt_stateless, &old)?, pred_idx);
        let stateless_weight = next
            .estimate_approved_funding_weight(&psbt_stateless, &[&old])?
            .to_wu();
        assert_eq!(stateless_weight, next.estimate_funding_weight(&[&old])?.to_wu());
        assert_eq!(first_use_weight, stateless_weight - savings_wu());

        let first_use_psbt_file = "first-use-lender.psbt".to_owned();
        let stateless_psbt_file = "stateless-lender.psbt".to_owned();
        fs::write(out_dir.join(&first_use_psbt_file), psbt_first_use.serialize())?;
        fs::write(out_dir.join(&stateless_psbt_file), psbt_stateless.serialize())?;

        // Finalize the FirstUse splice funding transaction (all 3 signatures short!)
        b_old.sign(next.splice_input_request(&mut psbt_first_use, &old, b_old.public_key())?)?;
        top_wallet.sign(next.payout_input_request(
            &mut psbt_first_use,
            0,
            Profile::Typed,
            top_wallet.public_key(),
            top_backup.public_key(),
        )?)?;
        let next_tx = external::complete_finalize(request, &psbt_first_use, &[&old])?;
        assert_eq!(next_tx, next.finalize_funding(&psbt_first_use, &[&old])?);
        next.verify_signed_funding(&next_tx, &[&old])?;

        let mut tampered = Vec::new();
        {
            let mut bad = next_tx.clone();
            bad.input[1].witness.clear();
            tampered.push(("joint-cleared".to_owned(), hex::encode(consensus_serialize(&bad))));
        }
        {
            let mut bad = next_tx.clone();
            let mut w = bad.input[1].witness.to_vec();
            w[0][10] ^= 1;
            bad.input[1].witness = hdk::bitcoin::Witness::from_slice(&w);
            tampered.push(("joint-lender-flipped".to_owned(), hex::encode(consensus_serialize(&bad))));
        }
        {
            let mut bad = next_tx.clone();
            let mut w = bad.input[0].witness.to_vec();
            w[0][10] ^= 1;
            bad.input[0].witness = hdk::bitcoin::Witness::from_slice(&w);
            tampered.push(("wallet-firstuse-flipped".to_owned(), hex::encode(consensus_serialize(&bad))));
        }
        let mut modified = next_tx.clone();
        modified.output[1].value -= Amount::ONE_SAT;

        let next_archive_file = "first-use-next.archive.hdk".to_owned();
        fs::write(out_dir.join(&next_archive_file), &next_archive)?;

        signed_funding.push(SignedFundingCase {
            name: "single-splice-first-use".into(),
            archive_file: next_archive_file.clone(),
            offer_id: hex::encode(next.id()),
            signed_tx_hex: hex::encode(consensus_serialize(&next_tx)),
            unsigned_tx_hex: hex::encode(consensus_serialize(next.funding())),
            txid: next_tx.compute_txid().to_string(),
            wtxid: next_tx.compute_wtxid().to_string(),
            weight: next_tx.weight().to_wu(),
            fee_sats: "10000".into(),
            predecessors: vec![AnchoredContractFixture {
                archive_file: old_anchored.archive_file.clone(),
                offer_id: old_anchored.offer_id.clone(),
                outpoint: old_anchored.outpoint.clone(),
                value_sats: old_anchored.value_sats.clone(),
                script_pubkey_hex: old_anchored.script_pubkey_hex.clone(),
                funding_tx_hex: old_anchored.funding_tx_hex.clone(),
            }],
            tampered_witness_txs: tampered,
            modified_output_tx_hex: hex::encode(consensus_serialize(&modified)),
        });

        let pw = PreapprovalWeightCase {
            previous: old_anchored,
            successor_archive_file: next_archive_file,
            successor_offer_id: hex::encode(next.id()),
            ack_a_file,
            ack_b_file,
            first_use_psbt_file,
            stateless_psbt_file,
            first_use_weight,
            stateless_weight,
            savings_wu: savings_wu(),
            predecessor_input: pred_idx,
        };
        (pw, next, next_tx)
    };

    // Case 2c: Multi-predecessor consolidation (2 predecessors + 1 Taproot wallet input)
    {
        let b1 = StatelessKey::fresh()?;
        let l1 = StatelessKey::fresh()?;
        let b2 = StatelessKey::fresh()?;
        let l2 = StatelessKey::fresh()?;
        let w1 = StatelessKey::fresh()?;
        let wb1 = StatelessKey::fresh()?;
        let p1 = negotiate_full_plan(
            Profile::Typed,
            &b1,
            &l1,
            vec![Reserve {
                outpoint: OutPoint::new(Txid::from_byte_array([0x61; 32]), 0),
                output: TxOut {
                    value: Amount::from_sat(150_000),
                    script_pubkey: p2mr::payout(Profile::Typed, w1.public_key(), wb1.public_key())?,
                },
            }],
            vec![],
            5_000,
            0x62,
        )?;
        let p2 = negotiate_full_plan(
            Profile::HashCover,
            &b2,
            &l2,
            vec![Reserve {
                outpoint: OutPoint::new(Txid::from_byte_array([0x63; 32]), 0),
                output: TxOut {
                    value: Amount::from_sat(180_000),
                    script_pubkey: p2mr::payout(Profile::Typed, w1.public_key(), wb1.public_key())?,
                },
            }],
            vec![],
            5_000,
            0x64,
        )?;
        let p1_anchored = write_anchored(out_dir, "multi-pred-1", &p1, p1.funding())?;
        let p2_anchored = write_anchored(out_dir, "multi-pred-2", &p2, p2.funding())?;

        let tr_priv = PrivateKey::from_slice(&[0x65; 32], Network::Regtest)?;
        let tr_internal = tr_priv.public_key(&secp).into();
        let wallet_tr = Reserve {
            outpoint: OutPoint::new(Txid::from_byte_array([0x66; 32]), 0),
            output: TxOut {
                value: Amount::from_sat(90_000),
                script_pubkey: ScriptBuf::new_p2tr(&secp, tr_internal, None),
            },
        };
        let consolidated = negotiate_full_plan(
            Profile::Typed,
            &StatelessKey::fresh()?,
            &StatelessKey::fresh()?,
            vec![
                create_dhc_splice_input(&p1),
                wallet_tr,
                create_dhc_splice_input(&p2),
            ],
            single_payout(Profile::Typed, 30_000)?,
            10_000,
            0x67,
        )?;
        let mut psbt = consolidated.create_funding_psbt()?;
        consolidated.sign_splice_input(&mut psbt, &p1, &b1)?;
        consolidated.sign_splice_input(&mut psbt, &p1, &l1)?;
        consolidated.sign_splice_input(&mut psbt, &p2, &b2)?;
        consolidated.sign_splice_input(&mut psbt, &p2, &l2)?;
        psbt.inputs[1].tap_internal_key = Some(tr_internal);
        psbt.inputs[1]
            .tap_key_origins
            .insert(tr_internal, Default::default());
        psbt.inputs[1].sighash_type = Some(TapSighashType::All.into());
        let keys = BTreeMap::from([(tr_priv.public_key(&secp), tr_priv)]);
        let _ = psbt.sign(&keys, &secp);
        let tx = consolidated.finalize_funding(&psbt, &[&p1, &p2])?;
        consolidated.verify_signed_funding(&tx, &[&p2, &p1])?;

        let mut modified = tx.clone();
        modified.output[0].value -= Amount::ONE_SAT;
        let archive_file = "multi-consolidated.archive.hdk".to_owned();
        fs::write(out_dir.join(&archive_file), wire::encode(consolidated.archive())?)?;
        signed_funding.push(SignedFundingCase {
            name: "multi-predecessor-consolidation".into(),
            archive_file,
            offer_id: hex::encode(consolidated.id()),
            signed_tx_hex: hex::encode(consensus_serialize(&tx)),
            unsigned_tx_hex: hex::encode(consensus_serialize(consolidated.funding())),
            txid: tx.compute_txid().to_string(),
            wtxid: tx.compute_wtxid().to_string(),
            weight: tx.weight().to_wu(),
            fee_sats: "10000".into(),
            predecessors: vec![p1_anchored, p2_anchored],
            tampered_witness_txs: vec![],
            modified_output_tx_hex: hex::encode(consensus_serialize(&modified)),
        });
    }

    // Case 2d: Pure predecessor-only rollover (0 wallet inputs)
    {
        let b_old = StatelessKey::fresh()?;
        let l_old = StatelessKey::fresh()?;
        let w = StatelessKey::fresh()?;
        let wb = StatelessKey::fresh()?;
        let old = negotiate_full_plan(
            Profile::Typed,
            &b_old,
            &l_old,
            vec![Reserve {
                outpoint: OutPoint::new(Txid::from_byte_array([0x71; 32]), 0),
                output: TxOut {
                    value: Amount::from_sat(150_000),
                    script_pubkey: p2mr::payout(Profile::Typed, w.public_key(), wb.public_key())?,
                },
            }],
            vec![],
            5_000,
            0x72,
        )?;
        let old_anchored = write_anchored(out_dir, "pure-roll-old", &old, old.funding())?;
        let next = negotiate_full_plan(
            Profile::Typed,
            &StatelessKey::fresh()?,
            &StatelessKey::fresh()?,
            vec![create_dhc_splice_input(&old)],
            vec![],
            5_000,
            0x73,
        )?;
        let mut psbt = next.create_funding_psbt()?;
        next.sign_splice_input(&mut psbt, &old, &b_old)?;
        next.sign_splice_input(&mut psbt, &old, &l_old)?;
        let tx = next.finalize_funding(&psbt, &[&old])?;
        next.verify_signed_funding(&tx, &[&old])?;
        let mut modified = tx.clone();
        modified.output[0].value -= Amount::ONE_SAT;
        let archive_file = "pure-roll-next.archive.hdk".to_owned();
        fs::write(out_dir.join(&archive_file), wire::encode(next.archive())?)?;
        signed_funding.push(SignedFundingCase {
            name: "pure-predecessor-rollover".into(),
            archive_file,
            offer_id: hex::encode(next.id()),
            signed_tx_hex: hex::encode(consensus_serialize(&tx)),
            unsigned_tx_hex: hex::encode(consensus_serialize(next.funding())),
            txid: tx.compute_txid().to_string(),
            wtxid: tx.compute_wtxid().to_string(),
            weight: tx.weight().to_wu(),
            fee_sats: "5000".into(),
            predecessors: vec![old_anchored],
            tampered_witness_txs: vec![],
            modified_output_tx_hex: hex::encode(consensus_serialize(&modified)),
        });
    }

    // Compact archive (no explicit funding plan) for rejection test
    let (compact_archive_file, compact_offer_id, compact_funding_tx_hex) = {
        let profile = Profile::Typed;
        let oracle_key = StatelessKey::fresh()?;
        let event_id: Digest = [0x81; 32];
        let terms = Terms {
            profile,
            event_id,
            oracle: oracle_key.public_key(),
            source: OutPoint::new(Txid::from_byte_array([0x82; 32]), 0),
            reserve: None,
            locked_sats: 100_000,
            exit_fee_sats: 1_000,
            outcomes: [
                ("a".into(), single_payout(profile, 99_000)?),
                ("b".into(), single_payout(profile, 99_000)?),
            ]
            .into(),
            timeout: None,
        };
        let ann = oracle::announce(&[0x83; 32], &oracle_key, &event_id, terms.outcomes.keys())?;
        let b = ExitSigner::fresh(Mode::Stateful, 2)?;
        let l = ExitSigner::fresh(Mode::Stateful, 2)?;
        let offer = contract::create_offer(CreateOfferParams {
            terms,
            borrower: PartyKeys::new(&b, &StatelessKey::fresh()?),
            lender: PartyKeys::new(&l, &StatelessKey::fresh()?),
            announcement: ann,
            policy: None,
        })?;
        let id = offer.id()?;
        let accept = contract::accept_offer(&offer, id, l)?;
        let sign = contract::sign_accept(&offer, id, &accept, b)?;
        let ready = contract::verify_signed_contract(Archive { offer, accept, sign }, id)?;
        let file = "compact.archive.hdk".to_owned();
        fs::write(out_dir.join(&file), wire::encode(ready.archive())?)?;
        (
            file,
            hex::encode(ready.id()),
            hex::encode(consensus_serialize(ready.funding())),
        )
    };

    let unrelated_contract =
        write_anchored(out_dir, "unrelated", &wallet_only_ready, &wallet_only_tx)?;
    let _ = (splice_pred_ready, splice_pred_tx);

    let manifest = Manifest {
        claims,
        signed_funding,
        compact_archive_file,
        compact_offer_id,
        compact_funding_tx_hex,
        unrelated_contract,
        preapproval_weight,
    };
    fs::write(
        out_dir.join("manifest.json"),
        serde_json::to_vec_pretty(&manifest)?,
    )?;
    Ok(())
}
`,
    "utf8",
  );

  const cargoTargetDir = join(workDir, "native-target");
  const proc = spawnSync(
    "cargo",
    [
      "run",
      "--offline",
      "--manifest-path",
      join(crateDir, "Cargo.toml"),
      "--",
      outDir,
    ],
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
    `offline native helper crate failed:\nSTDOUT:\n${proc.stdout}\nSTDERR:\n${proc.stderr}`,
  );

  return {
    outDir,
    manifest: JSON.parse(readFileSync(join(outDir, "manifest.json"), "utf8")),
  };
}

test("HDKC portable claims (verifyClaim / settleClaim), verifySignedFunding, and FirstUse verifyLenderPreapproval weight parity", async (t) => {
  const workDir = mkdtempSync(join(tmpdir(), "hdk-wasm-claim-funding-"));
  t.after(() => rmSync(workDir, { recursive: true, force: true }));

  const { outDir, manifest } = generateNativeFixtures(workDir);
  const wasmBytes = new Uint8Array(readFileSync(WASM_URL));
  const browserSync = browserApi.createVerifierSync(wasmBytes);

  // =========================================================================
  // 1. Archive-free HDKC Portable Claims: verifyClaim + settleClaim
  // =========================================================================
  for (const fx of manifest.claims) {
    const claimBytes = new Uint8Array(readFileSync(join(outDir, fx.claim_file)));
    assert.equal(sha256Hex(claimBytes), fx.claim_sha256);

    const coinAnchor = {
      outpoint: fx.outpoint,
      valueSats: BigInt(fx.value_sats),
      scriptPubkeyHex: fx.script_pubkey_hex,
    };
    const fundingAnchor = { fundingTx: fx.funding_tx_hex };

    // Verify without any archive via Node async (explicit-coin) and Browser sync (funding-tx)
    const verifiedNode = await verifyClaim(claimBytes, fx.claim_sha256, coinAnchor);
    const verifiedBrowser = browserSync.verifyClaim(
      claimBytes,
      hexToBytes(fx.claim_sha256),
      fundingAnchor,
    );

    assert.equal(verifiedNode.offerId, fx.offer_id);
    assert.equal(verifiedNode.eventId, fx.event_id);
    assert.equal(verifiedNode.claimSha256, fx.claim_sha256);
    assert.equal(verifiedNode.claimByteLength, claimBytes.byteLength);
    assert.equal(verifiedNode.label, fx.label);
    assert.equal(verifiedNode.threshold, fx.threshold);
    assert.equal(verifiedNode.anchorMode, "explicit-coin");
    assert.equal(verifiedNode.prevout.outpoint, fx.outpoint);
    assert.equal(verifiedNode.matchedCoin.valueSats, BigInt(fx.value_sats));
    assert.equal(verifiedNode.matchedCoin.scriptPubkeyHex, fx.script_pubkey_hex);
    assert.equal(verifiedNode.unsignedTxid, fx.unsigned_txid);
    assert.equal(verifiedNode.lockTime, 0);
    assert.equal(verifiedNode.feeSats, BigInt(fx.fee_sats));
    assert.deepEqual(
      verifiedNode.outputs,
      fx.outputs.map((o, index) => ({
        index,
        valueSats: BigInt(o.value_sats),
        scriptPubkeyHex: o.script_pubkey_hex,
      })),
    );
    assertClaimBoundary(verifiedNode.verificationBoundary, { receiptOpenings: false });

    assert.equal(verifiedBrowser.anchorMode, "funding-tx");
    assert.equal(verifiedBrowser.offerId, verifiedNode.offerId);
    assert.equal(verifiedBrowser.eventId, verifiedNode.eventId);
    assert.equal(verifiedBrowser.label, verifiedNode.label);
    assert.equal(verifiedBrowser.threshold, verifiedNode.threshold);
    assert.deepEqual(verifiedBrowser.prevout, verifiedNode.prevout);
    assert.deepEqual(verifiedBrowser.outputs, verifiedNode.outputs);
    assert.equal(verifiedBrowser.feeSats, verifiedNode.feeSats);

    // Settle without any archive via Node async (funding-tx) and Browser sync (explicit-coin)
    const settledNode = await settleClaim(
      claimBytes,
      fx.claim_sha256,
      fundingAnchor,
      fx.receipt_json,
    );
    const settledBrowser = browserSync.settleClaim(
      claimBytes,
      hexToBytes(fx.claim_sha256),
      coinAnchor,
      new TextEncoder().encode(fx.receipt_json),
    );

    assert.equal(settledNode.txHex, fx.native_claim_exit_hex);
    assert.equal(settledNode.txHex, fx.native_ready_exit_hex);
    assert.equal(bytesToHex(settledNode.txBytes), fx.native_claim_exit_hex);
    assert.equal(settledNode.txid, fx.native_exit_txid);
    assert.equal(settledNode.txid, fx.unsigned_txid);
    assert.equal(settledNode.offerId, fx.offer_id);
    assert.equal(settledNode.eventId, fx.event_id);
    assert.equal(settledNode.label, fx.label);
    assert.equal(settledNode.threshold, fx.threshold);
    assert.equal(settledNode.prevout.outpoint, fx.outpoint);
    assert.equal(settledNode.feeSats, BigInt(fx.fee_sats));
    assert.deepEqual(settledNode.outputs, verifiedNode.outputs);
    assert.deepEqual(settledNode.matchedOracles, fx.expected_oracles);
    assert.equal(settledNode.receiptKind, fx.threshold > 1 ? "quorum" : "event");
    assert.equal(settledNode.anchorMode, "funding-tx");
    assertClaimBoundary(settledNode.verificationBoundary, { receiptOpenings: true });

    assert.equal(settledBrowser.txHex, fx.native_claim_exit_hex);
    assert.equal(settledBrowser.anchorMode, "explicit-coin");
    assert.deepEqual(settledBrowser.matchedOracles, fx.expected_oracles);
    assertClaimBoundary(settledBrowser.verificationBoundary, { receiptOpenings: true });

    // Negative cases for this claim:
    // Wrong SHA-256 pin
    await assert.rejects(
      verifyClaim(claimBytes, flipFirstByteHex(fx.claim_sha256), coinAnchor),
      (err) => err instanceof HdkWasmError && err.code === "VERIFICATION_FAILED",
    );
    // Tampered claim byte even with matching recomputed SHA-256 pin
    const tamperedSig = new Uint8Array(claimBytes);
    tamperedSig[tamperedSig.byteLength - 40] ^= 0x01;
    await assert.rejects(
      verifyClaim(tamperedSig, sha256Hex(tamperedSig), coinAnchor),
      (err) => err instanceof HdkWasmError && err.code === "VERIFICATION_FAILED",
    );
    // Trailing byte even with matching SHA-256 pin
    const withTrailing = new Uint8Array(claimBytes.byteLength + 1);
    withTrailing.set(claimBytes);
    withTrailing[claimBytes.byteLength] = 0;
    await assert.rejects(
      verifyClaim(withTrailing, sha256Hex(withTrailing), coinAnchor),
      (err) => err instanceof HdkWasmError && err.code === "VERIFICATION_FAILED",
    );
    // Wrong coin anchor (txid, vout, value, scriptPubkey)
    await assert.rejects(
      verifyClaim(claimBytes, fx.claim_sha256, {
        ...coinAnchor,
        outpoint: `${flipFirstByteHex(fx.outpoint.split(":")[0])}:0`,
      }),
      (err) => err instanceof HdkWasmError && err.code === "VERIFICATION_FAILED",
    );
    await assert.rejects(
      verifyClaim(claimBytes, fx.claim_sha256, {
        ...coinAnchor,
        outpoint: `${fx.outpoint.split(":")[0]}:1`,
      }),
      (err) => err instanceof HdkWasmError && err.code === "VERIFICATION_FAILED",
    );
    await assert.rejects(
      verifyClaim(claimBytes, fx.claim_sha256, {
        ...coinAnchor,
        valueSats: BigInt(fx.value_sats) - 1n,
      }),
      (err) => err instanceof HdkWasmError && err.code === "VERIFICATION_FAILED",
    );
    await assert.rejects(
      verifyClaim(claimBytes, fx.claim_sha256, {
        ...coinAnchor,
        scriptPubkeyHex: flipFirstByteHex(fx.script_pubkey_hex),
      }),
      (err) => err instanceof HdkWasmError && err.code === "VERIFICATION_FAILED",
    );
    // Wrong label receipt
    await assert.rejects(
      settleClaim(claimBytes, fx.claim_sha256, coinAnchor, fx.wrong_label_receipt_json),
      (err) => err instanceof HdkWasmError && err.code === "SETTLEMENT_FAILED",
    );
    // Timeout and numeric receipts rejected on named HDKC claim
    await assert.rejects(
      settleClaim(claimBytes, fx.claim_sha256, coinAnchor, JSON.stringify({ kind: "timeout" })),
      (err) => err instanceof HdkWasmError && err.code === "SETTLEMENT_FAILED",
    );
    await assert.rejects(
      settleClaim(
        claimBytes,
        fx.claim_sha256,
        coinAnchor,
        JSON.stringify({ kind: "numeric", votes: [] }),
      ),
      (err) => err instanceof HdkWasmError && err.code === "SETTLEMENT_FAILED",
    );
    // Tampered receipt opening
    const parsedReceipt = JSON.parse(fx.receipt_json);
    if (parsedReceipt.kind === "event") {
      parsedReceipt.opening = flipFirstByteHex(parsedReceipt.opening);
    } else {
      parsedReceipt.votes[0][1] = flipFirstByteHex(parsedReceipt.votes[0][1]);
    }
    await assert.rejects(
      settleClaim(claimBytes, fx.claim_sha256, coinAnchor, JSON.stringify(parsedReceipt)),
      (err) => err instanceof HdkWasmError && err.code === "SETTLEMENT_FAILED",
    );
    // Insufficient / duplicate quorum votes
    if (fx.threshold > 1) {
      const orig = JSON.parse(fx.receipt_json);
      await assert.rejects(
        settleClaim(
          claimBytes,
          fx.claim_sha256,
          coinAnchor,
          JSON.stringify({ kind: "quorum", label: orig.label, votes: [orig.votes[0]] }),
        ),
        (err) => err instanceof HdkWasmError && err.code === "SETTLEMENT_FAILED",
      );
      await assert.rejects(
        settleClaim(
          claimBytes,
          fx.claim_sha256,
          coinAnchor,
          JSON.stringify({
            kind: "quorum",
            label: orig.label,
            votes: [orig.votes[0], orig.votes[0]],
          }),
        ),
        (err) => err instanceof HdkWasmError && err.code === "SETTLEMENT_FAILED",
      );
    }
  }

  // =========================================================================
  // 2. Signed Funding Verification: verifySignedFunding
  // =========================================================================
  const loadAnchored = (fx, mode = "explicit-coin") => ({
    archiveFrame: new Uint8Array(readFileSync(join(outDir, fx.archive_file))),
    approvedOfferId: fx.offer_id,
    expectedAnchor:
      mode === "funding-tx"
        ? { fundingTx: fx.funding_tx_hex }
        : {
            outpoint: fx.outpoint,
            valueSats: BigInt(fx.value_sats),
            scriptPubkeyHex: fx.script_pubkey_hex,
          },
  });

  for (const fx of manifest.signed_funding) {
    const archive = new Uint8Array(readFileSync(join(outDir, fx.archive_file)));
    const predsExplicit = fx.predecessors.map((p) => loadAnchored(p, "explicit-coin"));
    const predsFundingTx = fx.predecessors.map((p) => loadAnchored(p, "funding-tx"));

    const verified = await verifySignedFunding(
      archive,
      fx.offer_id,
      fx.signed_tx_hex,
      predsExplicit.length === 0 ? undefined : predsExplicit,
    );
    assert.equal(verified.offerId, fx.offer_id);
    assert.equal(verified.txid, fx.txid);
    assert.equal(verified.wtxid, fx.wtxid);
    assert.equal(verified.weight, fx.weight);
    assert.equal(verified.feeSats, BigInt(fx.fee_sats));
    assert.equal(verified.txHex, fx.signed_tx_hex);
    assert.equal(bytesToHex(verified.txBytes), fx.signed_tx_hex);
    assert.equal(verified.predecessors.length, fx.predecessors.length);
    assert.equal(
      verified.walletInputCount + verified.predecessors.length,
      verified.inputs.length,
    );

    const hasPreds = fx.predecessors.length > 0;
    const hasWallets = verified.walletInputCount > 0;
    assertSignedFundingBoundary(verified.verificationBoundary, {
      jointSpendSignatures: hasPreds,
      walletInputWitnesses: hasWallets,
      predecessorCoinAnchors: hasPreds,
    });

    // Browser sync parity with funding-tx predecessor anchors (and reversed order when >= 2)
    const reversedPreds = [...predsFundingTx].reverse();
    const verifiedSync = browserSync.verifySignedFunding(
      archive,
      hexToBytes(fx.offer_id),
      hexToBytes(fx.signed_tx_hex),
      reversedPreds,
    );
    assert.equal(verifiedSync.txid, verified.txid);
    assert.equal(verifiedSync.wtxid, verified.wtxid);
    assert.deepEqual(
      verifiedSync.predecessors.map((p) => [p.inputIndex, p.offerId]),
      verified.predecessors.map((p) => [p.inputIndex, p.offerId]),
    );
    for (const pred of verifiedSync.predecessors) {
      assert.equal(pred.anchorMode, "funding-tx");
    }

    // Unsigned funding tx rejected
    await assert.rejects(
      verifySignedFunding(archive, fx.offer_id, fx.unsigned_tx_hex, predsExplicit),
      (err) => err instanceof HdkWasmError && err.code === "VERIFICATION_FAILED",
    );
    // Modified output tx rejected
    await assert.rejects(
      verifySignedFunding(archive, fx.offer_id, fx.modified_output_tx_hex, predsExplicit),
      (err) => err instanceof HdkWasmError && err.code === "VERIFICATION_FAILED",
    );
    // Trailing byte on funding tx rejected
    await assert.rejects(
      verifySignedFunding(archive, fx.offer_id, `${fx.signed_tx_hex}00`, predsExplicit),
      (err) => err instanceof HdkWasmError && err.code === "TX_DECODE_FAILED",
    );
    // Wrong successor approvedOfferId rejected
    await assert.rejects(
      verifySignedFunding(archive, flipFirstByteHex(fx.offer_id), fx.signed_tx_hex, predsExplicit),
      (err) => err instanceof HdkWasmError && err.code === "WIRE_DECODE_FAILED",
    );
    // Tampered witnesses rejected
    for (const [label, badHex] of fx.tampered_witness_txs) {
      await assert.rejects(
        verifySignedFunding(archive, fx.offer_id, badHex, predsExplicit),
        (err) => err instanceof HdkWasmError && err.code === "VERIFICATION_FAILED",
        `expected tampered witness case ${fx.name}/${label} to fail`,
      );
    }

    if (hasPreds) {
      // Missing predecessor rejected
      await assert.rejects(
        verifySignedFunding(archive, fx.offer_id, fx.signed_tx_hex, []),
        (err) => err instanceof HdkWasmError && err.code === "VERIFICATION_FAILED",
      );
      // Duplicate predecessor rejected
      await assert.rejects(
        verifySignedFunding(archive, fx.offer_id, fx.signed_tx_hex, [
          predsExplicit[0],
          predsExplicit[0],
        ]),
        (err) => err instanceof HdkWasmError && err.code === "VERIFICATION_FAILED",
      );
      // Wrong predecessor approvedOfferId -> WIRE_DECODE_FAILED
      await assert.rejects(
        verifySignedFunding(archive, fx.offer_id, fx.signed_tx_hex, [
          { ...predsExplicit[0], approvedOfferId: flipFirstByteHex(predsExplicit[0].approvedOfferId) },
          ...predsExplicit.slice(1),
        ]),
        (err) => err instanceof HdkWasmError && err.code === "WIRE_DECODE_FAILED",
      );
      // Wrong predecessor coin anchor -> RECOVERY_MISMATCH
      await assert.rejects(
        verifySignedFunding(archive, fx.offer_id, fx.signed_tx_hex, [
          {
            ...predsExplicit[0],
            expectedAnchor: {
              ...predsExplicit[0].expectedAnchor,
              valueSats: predsExplicit[0].expectedAnchor.valueSats - 1n,
            },
          },
          ...predsExplicit.slice(1),
        ]),
        (err) => err instanceof HdkWasmError && err.code === "RECOVERY_MISMATCH",
      );
      // Unrelated predecessor rejected
      const unrelated = loadAnchored(manifest.unrelated_contract, "explicit-coin");
      await assert.rejects(
        verifySignedFunding(archive, fx.offer_id, fx.signed_tx_hex, [
          ...predsExplicit,
          unrelated,
        ]),
        (err) => err instanceof HdkWasmError && err.code === "VERIFICATION_FAILED",
      );
    }
  }

  // Compact archive without explicit funding plan rejected
  const compactArchive = new Uint8Array(readFileSync(join(outDir, manifest.compact_archive_file)));
  await assert.rejects(
    verifySignedFunding(compactArchive, manifest.compact_offer_id, manifest.compact_funding_tx_hex),
    (err) => err instanceof HdkWasmError && err.code === "INVALID_INPUT",
  );

  // =========================================================================
  // 3. verifyLenderPreapproval: estimate_approved_funding_weight (FirstUse vs Stateless)
  // =========================================================================
  const pw = manifest.preapproval_weight;
  const prevArchive = new Uint8Array(readFileSync(join(outDir, pw.previous.archive_file)));
  const succArchive = new Uint8Array(readFileSync(join(outDir, pw.successor_archive_file)));
  const ackA = new Uint8Array(readFileSync(join(outDir, pw.ack_a_file)));
  const ackB = new Uint8Array(readFileSync(join(outDir, pw.ack_b_file)));
  const firstUsePsbt = new Uint8Array(readFileSync(join(outDir, pw.first_use_psbt_file)));
  const statelessPsbt = new Uint8Array(readFileSync(join(outDir, pw.stateless_psbt_file)));
  const prevAnchor = {
    outpoint: pw.previous.outpoint,
    valueSats: BigInt(pw.previous.value_sats),
    scriptPubkeyHex: pw.previous.script_pubkey_hex,
  };

  const reviewedFirstUse = await verifyLenderPreapproval(
    prevArchive,
    pw.previous.offer_id,
    prevAnchor,
    {
      archiveFrame: succArchive,
      approvedOfferId: pw.successor_offer_id,
      backupAcks: [ackA, ackB],
      lenderPsbt: firstUsePsbt,
    },
  );
  const reviewedStateless = browserSync.verifyLenderPreapproval(
    prevArchive,
    pw.previous.offer_id,
    { fundingTx: pw.previous.funding_tx_hex },
    {
      archiveFrame: succArchive,
      approvedOfferId: pw.successor_offer_id,
      backupAcks: [ackB, ackA],
      lenderPsbt: statelessPsbt,
    },
  );

  assert.equal(reviewedFirstUse.predecessorInput, pw.predecessor_input);
  assert.equal(reviewedFirstUse.estimatedWeight, pw.first_use_weight);
  assert.equal(reviewedFirstUse.estimatedVbytes, Math.ceil(pw.first_use_weight / 4));
  assert.equal(reviewedStateless.estimatedWeight, pw.stateless_weight);
  assert.equal(reviewedStateless.estimatedVbytes, Math.ceil(pw.stateless_weight / 4));
  assert.equal(reviewedStateless.estimatedWeight - reviewedFirstUse.estimatedWeight, pw.savings_wu);
  assert.ok(reviewedFirstUse.estimatedWeight < reviewedStateless.estimatedWeight);
});
