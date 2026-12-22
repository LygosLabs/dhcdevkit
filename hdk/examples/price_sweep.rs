//! Exhaustive 16-bit numeric price contract sweep using the public HDK library.
//!
//! Synthetic counterfactual observations and test coins only. Never broadcast on mainnet.
//!
//! Run with no arguments for an offline sweep across both `Profile::Typed` and
//! `Profile::HashCover`, verifying all 65,536 unsigned 16-bit prices across every
//! 2-of-3 threshold vote pair (`{0,1}`, `{0,2}`, `{1,2}`) and threshold+extra
//! (`{0,1,2}`), plus same-prefix, cross-prefix, boundary-straddling, collector,
//! estimate, and negative checks. HDK_TARGET=hashstone restricts the sweep to HashCover.
//!
//! Pass `--node --profile typed|hashcover` for the isolated SHRINCSnet regtest
//! harness (`tools/price_sweep.py`), or `--verify-mined` to independently restore
//! an archived contract and identify a confirmed raw spending transaction.
#[path = "../src/bin/common/mod.rs"]
mod cli;
use anyhow::{Context, Result, bail, ensure};
use bitcoin::{
    Amount, OutPoint, ScriptBuf, Transaction, TxOut, Txid, Witness,
    consensus::encode::{deserialize_hex, serialize, serialize_hex},
    hashes::Hash,
};
use hdk::{
    contract::{
        self, Archive, PartyKeys, Reserve, Terms, VerifiedContract,
        collector::{Delivery, Status},
        events::{Policy, Receipt},
        funding::Funding,
        spend::Spend,
    },
    numeric::{self, Band, Observation},
    oracle::Digest,
    p2mr::{self, Profile, Target},
    signing::{ExitSigner, Mode, StatelessKey},
    wire,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use std::{
    collections::BTreeMap,
    io::{self, Read, Write},
    time::Instant,
};

const BITS: u8 = 16;
const PRICE_COUNT: u64 = 1 << BITS;
const WALLET_COIN_SATS: u64 = 10_500_000;
const LOCKED_SATS: u64 = 10_000_000;
const FUNDING_FEE_SATS: u64 = 10_000;
const WALLET_CHANGE_SATS: u64 = WALLET_COIN_SATS - LOCKED_SATS - FUNDING_FEE_SATS;
const EXIT_FEE_SATS: u64 = 10_000;
const NET_PAYOUT_SATS: u64 = LOCKED_SATS - EXIT_FEE_SATS;

const SPLIT_HIGH_SATS: u64 = 6_993_000; // 70% of 9,990,000
const SPLIT_LOW_SATS: u64 = 2_997_000; // 30% of 9,990,000

const VOTE_SUBSETS: [&[usize]; 4] = [&[0, 1], &[0, 2], &[1, 2], &[0, 1, 2]];

#[derive(Clone, Copy, Debug)]
struct BandSpec {
    name: &'static str,
    start: u64,
    through: u64,
}

/// Nontrivial 4-band 16-bit price schedule preserving the `19_999 / 20_000`
/// liquidation boundary from `examples/splice.rs`, adding two 2-output partial
/// margin bands, and exercising prefix depths from 1 bit (`32_768..=65_535`)
/// through exact 16-bit single-price leaves (`30_000` and `30_001`).
const BAND_SPECS: [BandSpec; 4] = [
    BandSpec {
        name: "sell",
        start: 0,
        through: 19_999,
    },
    BandSpec {
        name: "margin_70_30",
        start: 20_000,
        through: 24_999,
    },
    BandSpec {
        name: "margin_30_70",
        start: 25_000,
        through: 30_000,
    },
    BandSpec {
        name: "repay",
        start: 30_001,
        through: 65_535,
    },
];

fn fresh_bytes() -> Result<Digest> {
    let mut bytes = [0u8; 32];
    getrandom::fill(&mut bytes)?;
    Ok(bytes)
}

fn tx_out(sats: u64, script: &ScriptBuf) -> TxOut {
    TxOut {
        value: Amount::from_sat(sats),
        script_pubkey: script.clone(),
    }
}

fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

fn profile_name(profile: Profile) -> &'static str {
    match profile {
        Profile::Typed => "typed",
        Profile::HashCover => "hashcover",
    }
}

fn subset_label(oracles: &[usize]) -> String {
    oracles
        .iter()
        .map(usize::to_string)
        .collect::<Vec<_>>()
        .join("+")
}

/// Independent payout specification used both to construct the contract bands
/// and to verify every settled transaction's outputs before interpreting spends.
fn intended_band(
    price: u64,
    liquidator: &ScriptBuf,
    borrower: &ScriptBuf,
) -> Result<(&'static str, Vec<TxOut>)> {
    ensure!(price < PRICE_COUNT, "price out of 16-bit range");
    let (name, outputs) = if price <= 19_999 {
        ("sell", vec![tx_out(NET_PAYOUT_SATS, liquidator)])
    } else if price <= 24_999 {
        (
            "margin_70_30",
            vec![
                tx_out(SPLIT_HIGH_SATS, liquidator),
                tx_out(SPLIT_LOW_SATS, borrower),
            ],
        )
    } else if price <= 30_000 {
        (
            "margin_30_70",
            vec![
                tx_out(SPLIT_LOW_SATS, liquidator),
                tx_out(SPLIT_HIGH_SATS, borrower),
            ],
        )
    } else {
        ("repay", vec![tx_out(NET_PAYOUT_SATS, borrower)])
    };
    let sum: u64 = outputs.iter().map(|o| o.value.to_sat()).sum();
    ensure!(
        sum + EXIT_FEE_SATS == LOCKED_SATS,
        "intended payout does not balance collateral"
    );
    Ok((name, outputs))
}

fn build_bands(liquidator: &ScriptBuf, borrower: &ScriptBuf) -> Result<Vec<Band>> {
    BAND_SPECS
        .iter()
        .map(|spec| {
            let (name, outputs) = intended_band(spec.start, liquidator, borrower)?;
            ensure!(name == spec.name, "band spec mismatch");
            let (end_name, end_outputs) = intended_band(spec.through, liquidator, borrower)?;
            ensure!(
                end_name == spec.name && end_outputs == outputs,
                "band endpoint mismatch"
            );
            Ok(Band {
                through: spec.through,
                outputs,
            })
        })
        .collect()
}

/// Synthetic counterfactual observation assembled in memory from the two
/// extreme 16-bit openings (`0` and `65_535`) of one simulated oracle.
///
/// Only valid for synthetic counterfactual testing: a real oracle must never
/// disclose both bit choices for the same event.
fn counterfactual_observation(
    bit_openings: &[[Digest; 2]; BITS as usize],
    value: u64,
) -> Observation {
    let openings = (0..usize::from(BITS))
        .map(|pos| {
            let bit = ((value >> (usize::from(BITS) - 1 - pos)) & 1) as usize;
            bit_openings[pos][bit]
        })
        .collect();
    Observation { value, openings }
}

#[derive(Serialize)]
struct NodePrompt {
    funding_script: String,
    funding_amount: u64,
}

#[derive(Deserialize)]
struct NodeReply {
    funding_outpoint: OutPoint,
}

#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
struct OutputSpec {
    sats: u64,
    script_hex: String,
}

impl OutputSpec {
    fn from_txout(out: &TxOut) -> Self {
        Self {
            sats: out.value.to_sat(),
            script_hex: hex::encode(out.script_pubkey.as_bytes()),
        }
    }
}

#[derive(Serialize)]
struct BandReport {
    name: &'static str,
    start: u64,
    through: u64,
    outputs: Vec<OutputSpec>,
}

#[derive(Serialize)]
struct VariantReport {
    prefix: String,
    prefix_bits: usize,
    band: &'static str,
    first: u64,
    last: u64,
    price_count: u64,
    oracles: Vec<usize>,
    oracles_label: String,
    vote_count: usize,
    estimate_vbytes: usize,
    vsize: usize,
    weight: u64,
    witness_items: usize,
    txid: String,
    wtxid: String,
    signed_sha256: String,
    expected_outputs: Vec<OutputSpec>,
    #[serde(skip_serializing_if = "Option::is_none")]
    tx_hex: Option<String>,
}

#[derive(Serialize)]
struct SampleReport {
    category: &'static str,
    case_id: String,
    prices: String,
    oracles: String,
    expected_outcome: String,
    observed_outcome: String,
    detail: String,
}

#[derive(Serialize)]
struct NegativeTxReport {
    case_id: &'static str,
    description: &'static str,
    prefix: String,
    sdk_rejected: bool,
    tx_hex: String,
}

#[derive(Serialize)]
struct MinedChoiceReport {
    price: u64,
    band: &'static str,
    prefix: String,
    prefix_bits: usize,
    first: u64,
    last: u64,
    oracles: Vec<usize>,
    oracles_label: String,
    txid: String,
    wtxid: String,
    vsize: usize,
    weight: u64,
    signed_sha256: String,
    expected_outputs: Vec<OutputSpec>,
    tx_hex: String,
}

#[derive(Serialize)]
struct ProfileReport {
    profile: &'static str,
    bits: u8,
    threshold: usize,
    oracle_count: usize,
    offer_id: String,
    event_id: String,
    locked_sats: u64,
    exit_fee_sats: u64,
    net_payout_sats: u64,
    archive_bytes: usize,
    estimated_archive_bytes: usize,
    funding_txid: String,
    funding_vsize: usize,
    funding_weight: u64,
    collateral_script_hex: String,
    band_count: usize,
    prefix_count: usize,
    distinct_witness_count: usize,
    prices_verified: u64,
    settlements_verified: u64,
    setup_ms: u64,
    sweep_ms: u64,
    samples_ms: u64,
    bands: Vec<BandReport>,
    variants: Vec<VariantReport>,
    samples: Vec<SampleReport>,
    mined_choice: MinedChoiceReport,
    negative_txs: Vec<NegativeTxReport>,
    #[serde(skip_serializing_if = "Option::is_none")]
    funding_hex: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    archive_hdk_hex: Option<String>,
}

#[derive(Deserialize)]
struct VerifyMinedRequest {
    archive_hdk_hex: String,
    offer_id: String,
    funding_outpoint: OutPoint,
    collateral_sats: u64,
    collateral_script_hex: String,
    mined_tx_hex: String,
}

#[derive(Serialize)]
struct VerifyMinedResponse {
    spend: Spend,
    txid: String,
    wtxid: String,
    vsize: usize,
    weight: u64,
    signed_sha256: String,
    outputs: Vec<OutputSpec>,
}

struct DeduplicatedVariant {
    prefix: String,
    band: &'static str,
    first: u64,
    last: u64,
    oracles: Vec<usize>,
    estimate_vbytes: usize,
    tx: Transaction,
    raw_bytes: Vec<u8>,
    signed_sha256: String,
    expected_outputs: Vec<TxOut>,
    hits: u64,
}

fn replace_witness_items(
    tx: &Transaction,
    mut mutate: impl FnMut(&mut Vec<Vec<u8>>),
) -> Transaction {
    let mut cloned = tx.clone();
    let mut items: Vec<Vec<u8>> = cloned.input[0]
        .witness
        .iter()
        .map(|item| item.to_vec())
        .collect();
    mutate(&mut items);
    let mut witness = Witness::new();
    for item in items {
        witness.push(item);
    }
    cloned.input[0].witness = witness;
    cloned
}

fn verify_mined_from_stdin() -> Result<()> {
    let mut input = String::new();
    io::stdin().read_to_string(&mut input)?;
    let req: VerifyMinedRequest = serde_json::from_str(&input)?;
    let archive_bytes = hex::decode(&req.archive_hdk_hex).context("decode archive_hdk_hex")?;
    let offer_id_vec = hex::decode(&req.offer_id).context("decode offer_id")?;
    let offer_id: Digest = offer_id_vec
        .try_into()
        .map_err(|_| anyhow::anyhow!("offer_id must be 32 bytes"))?;
    let collateral_script = ScriptBuf::from_bytes(hex::decode(&req.collateral_script_hex)?);
    let collateral = TxOut {
        value: Amount::from_sat(req.collateral_sats),
        script_pubkey: collateral_script,
    };
    let ready = VerifiedContract::restore_pinned(
        &archive_bytes,
        offer_id,
        req.funding_outpoint,
        &collateral,
    )?
    .for_target(cli::target()?)?;
    let tx: Transaction = deserialize_hex(&req.mined_tx_hex).context("decode mined_tx_hex")?;
    let spend = ready.identify_spend(&tx, None)?;
    let raw = serialize(&tx);
    let response = VerifyMinedResponse {
        spend,
        txid: tx.compute_txid().to_string(),
        wtxid: tx.compute_wtxid().to_string(),
        vsize: tx.vsize(),
        weight: tx.weight().to_wu(),
        signed_sha256: sha256_hex(&raw),
        outputs: tx.output.iter().map(OutputSpec::from_txout).collect(),
    };
    println!("{}", serde_json::to_string(&response)?);
    Ok(())
}

fn run_profile(profile: Profile, node_mode: bool) -> Result<ProfileReport> {
    let setup_start = Instant::now();

    let wallet_primary = StatelessKey::fresh()?;
    let wallet_backup = StatelessKey::fresh()?;
    let wallet_script = p2mr::payout(
        profile,
        wallet_primary.public_key(),
        wallet_backup.public_key(),
    )?;

    let funding_outpoint = if node_mode {
        println!(
            "{}",
            serde_json::to_string(&NodePrompt {
                funding_script: hex::encode(wallet_script.as_bytes()),
                funding_amount: WALLET_COIN_SATS,
            })?
        );
        io::stdout().flush()?;
        let mut line = String::new();
        io::stdin().read_line(&mut line)?;
        let reply: NodeReply =
            serde_json::from_str(&line).context("expected JSON funding_outpoint on stdin")?;
        reply.funding_outpoint
    } else {
        OutPoint::new(Txid::from_byte_array(fresh_bytes()?), 0)
    };

    let liquidator_script = p2mr::payout(
        profile,
        StatelessKey::fresh()?.public_key(),
        StatelessKey::fresh()?.public_key(),
    )?;
    let borrower_script = p2mr::payout(
        profile,
        StatelessKey::fresh()?.public_key(),
        StatelessKey::fresh()?.public_key(),
    )?;
    ensure!(
        liquidator_script != borrower_script
            && liquidator_script != wallet_script
            && borrower_script != wallet_script,
        "payout and wallet scripts must be distinct"
    );

    let bands = build_bands(&liquidator_script, &borrower_script)?;
    let outcomes = numeric::payouts(BITS, &bands)?;
    let event_id = fresh_bytes()?;

    let mut oracle_keys = Vec::with_capacity(3);
    let mut announcements = Vec::with_capacity(3);
    for _ in 0..3 {
        let key = fresh_bytes()?;
        let signer = StatelessKey::fresh()?;
        let announcement = numeric::announce(&key, &signer, &event_id, BITS)?;
        oracle_keys.push(key);
        announcements.push((signer.public_key(), announcement));
    }
    let (primary_oracle, primary_announcement) = announcements.remove(0);

    let terms = Terms {
        profile,
        event_id,
        oracle: primary_oracle,
        source: funding_outpoint,
        reserve: None,
        locked_sats: LOCKED_SATS,
        exit_fee_sats: EXIT_FEE_SATS,
        outcomes,
        timeout: None,
    };

    let borrower_exits = ExitSigner::fresh(Mode::Stateful, terms.exit_count())?;
    let lender_exits = ExitSigner::fresh(Mode::Stateful, terms.exit_count())?;
    let borrower_joint = StatelessKey::fresh()?;
    let lender_joint = StatelessKey::fresh()?;

    let offer = contract::create_offer(contract::CreateOfferParams {
        terms,
        borrower: PartyKeys::new(&borrower_exits, &borrower_joint),
        lender: PartyKeys::new(&lender_exits, &lender_joint),
        announcement: primary_announcement,
        policy: Some(Policy {
            threshold: 2,
            additional: announcements,
            bits: Some(BITS),
        }),
    })?
    .with_funding(Funding {
        inputs: vec![Reserve {
            outpoint: funding_outpoint,
            output: tx_out(WALLET_COIN_SATS, &wallet_script),
        }],
        change: vec![tx_out(WALLET_CHANGE_SATS, &wallet_script)],
        fee_sats: FUNDING_FEE_SATS,
    })?;

    let offer_id = offer.id()?;
    let estimate = offer.estimate(Mode::Stateful, Mode::Stateful)?;
    estimate.require_fit()?;

    let accept = contract::accept_offer(&offer, offer_id, lender_exits)?;
    let sign = contract::sign_accept(&offer, offer_id, &accept, borrower_exits)?;
    let archive = Archive {
        offer,
        accept,
        sign,
    };
    let frame = wire::encode(&archive)?;
    ensure!(
        frame.len() == estimate.archive_bytes,
        "archive byte count mismatch: actual={} estimated={}",
        frame.len(),
        estimate.archive_bytes
    );

    let ready_initial =
        contract::verify_signed_contract(wire::decode(&frame, offer_id)?, offer_id)?;
    let expected_outpoint = ready_initial.outpoint();
    let expected_collateral = ready_initial.collateral().clone();
    let ready = VerifiedContract::restore_pinned(
        &frame,
        offer_id,
        expected_outpoint,
        &expected_collateral,
    )?;

    let mut funding_psbt = ready.create_funding_psbt()?;
    ready.sign_payout_input(
        &mut funding_psbt,
        0,
        profile,
        &wallet_primary,
        wallet_backup.public_key(),
    )?;
    let funding_tx = ready.finalize_funding(&funding_psbt, &[])?;
    ensure!(
        funding_tx.compute_txid() == ready.outpoint().txid
            && funding_tx.output[0] == *ready.collateral(),
        "finalized funding transaction mismatch"
    );

    // Pre-extract the 16 zero-bit and 16 one-bit openings per simulated oracle using
    // only public HDK `numeric::decide` on isolated temporary directories. This avoids
    // repeated setup and disk fsyncs during the 65,536-price counterfactual sweep.
    let temp_root = std::env::temp_dir().join(format!(
        "hdk-price-sweep-{}-{:016x}",
        profile_name(profile),
        getrandom::u64()?
    ));
    std::fs::create_dir(&temp_root)?;
    let oracle_bits_result = (|| -> Result<Vec<[[Digest; 2]; BITS as usize]>> {
        let mut all_bits = Vec::with_capacity(3);
        let oracle_announcements: Vec<_> = ready.offer().oracles().map(|(_, a)| a).collect();
        for (i, key) in oracle_keys.iter().enumerate() {
            let obs_zero = numeric::decide(
                &temp_root.join(format!("extract-{i}-zero")),
                key,
                &event_id,
                BITS,
                0,
                oracle_announcements[i],
            )?;
            let obs_ones = numeric::decide(
                &temp_root.join(format!("extract-{i}-ones")),
                key,
                &event_id,
                BITS,
                PRICE_COUNT - 1,
                oracle_announcements[i],
            )?;
            let mut pairs = [[[0u8; 32]; 2]; BITS as usize];
            for (pos, pair) in pairs.iter_mut().enumerate() {
                *pair = [obs_zero.openings[pos], obs_ones.openings[pos]];
            }
            all_bits.push(pairs);
        }
        Ok(all_bits)
    })();
    let _ = std::fs::remove_dir_all(&temp_root);
    let oracle_bits = oracle_bits_result?;

    let estimate_map: BTreeMap<String, (usize, usize)> = estimate
        .exits
        .iter()
        .filter_map(|e| {
            e.label
                .as_ref()
                .map(|l| (l.clone(), (e.threshold_vbytes, e.all_vbytes)))
        })
        .collect();
    let prefix_count = ready.offer().terms.outcomes.len();
    ensure!(
        estimate_map.len() == prefix_count,
        "estimate map size mismatch"
    );

    let setup_ms = setup_start.elapsed().as_millis() as u64;

    // -------------------------------------------------------------------------
    // Exhaustive 65,536-price sweep across all 4 valid 2-of-3 / 3-of-3 subsets
    // -------------------------------------------------------------------------
    let sweep_start = Instant::now();
    let mut variants: BTreeMap<(String, Vec<usize>), DeduplicatedVariant> = BTreeMap::new();
    let mut price_to_prefix: Vec<String> = Vec::with_capacity(PRICE_COUNT as usize);
    let mut settlements_verified: u64 = 0;

    for price in 0..PRICE_COUNT {
        let (expected_band, expected_outputs) =
            intended_band(price, &liquidator_script, &borrower_script)?;
        let binary = format!("{price:016b}");
        let obs = [
            counterfactual_observation(&oracle_bits[0], price),
            counterfactual_observation(&oracle_bits[1], price),
            counterfactual_observation(&oracle_bits[2], price),
        ];

        let mut expected_prefix_for_price: Option<String> = None;

        for subset in VOTE_SUBSETS {
            let votes: Vec<(usize, Observation)> =
                subset.iter().map(|&idx| (idx, obs[idx].clone())).collect();
            let tx = Receipt::Numeric { votes }.settle(&ready)?;

            // Verify independent intended outputs BEFORE interpreting the spend.
            ensure!(
                tx.output == expected_outputs,
                "price {price} subset {subset:?} output mismatch"
            );
            ensure!(
                tx.input.len() == 1 && tx.input[0].previous_output == ready.outpoint(),
                "price {price} subset {subset:?} input mismatch"
            );

            let spend = ready.identify_spend(&tx, None)?;
            let Spend::Numeric {
                prefix,
                first,
                last,
                oracles,
            } = spend
            else {
                bail!("expected Spend::Numeric for price {price}");
            };
            ensure!(
                first <= price && price <= last,
                "price {price} outside identified range {first}..={last}"
            );
            ensure!(
                binary.starts_with(&prefix),
                "price {price} binary {binary} does not start with {prefix}"
            );
            ensure!(
                oracles == subset,
                "identified oracles {oracles:?} != expected {subset:?}"
            );

            if let Some(ref prev_prefix) = expected_prefix_for_price {
                ensure!(
                    prev_prefix == &prefix,
                    "price {price} mapped to different prefixes across subsets"
                );
            } else {
                expected_prefix_for_price = Some(prefix.clone());
            }

            let raw_bytes = serialize(&tx);
            let key = (prefix.clone(), oracles.clone());
            if let Some(existing) = variants.get_mut(&key) {
                ensure!(
                    existing.raw_bytes == raw_bytes,
                    "deduplication mismatch for prefix {prefix} oracles {oracles:?} at price {price}"
                );
                ensure!(
                    existing.band == expected_band
                        && existing.first == first
                        && existing.last == last,
                    "band/range mismatch for prefix {prefix} at price {price}"
                );
                existing.hits += 1;
            } else {
                let (threshold_vb, all_vb) = estimate_map[&prefix];
                let expected_vb = if oracles.len() == 2 {
                    threshold_vb
                } else {
                    all_vb
                };
                ensure!(
                    tx.vsize() == expected_vb,
                    "vsize mismatch for {prefix} {oracles:?}: actual={} estimated={}",
                    tx.vsize(),
                    expected_vb
                );
                ensure!(
                    tx.input[0].witness.len() == 4 + 3 * prefix.len(),
                    "unexpected witness item count for {prefix}"
                );
                let signed_sha256 = sha256_hex(&raw_bytes);
                variants.insert(
                    key,
                    DeduplicatedVariant {
                        prefix,
                        band: expected_band,
                        first,
                        last,
                        oracles,
                        estimate_vbytes: expected_vb,
                        tx,
                        raw_bytes,
                        signed_sha256,
                        expected_outputs: expected_outputs.clone(),
                        hits: 1,
                    },
                );
            }
            settlements_verified += 1;
        }
        price_to_prefix.push(expected_prefix_for_price.context("missing prefix")?);
    }

    ensure!(
        variants.len() == prefix_count * VOTE_SUBSETS.len(),
        "expected {} distinct variants, found {}",
        prefix_count * VOTE_SUBSETS.len(),
        variants.len()
    );

    // Verify exact prefix coverage and cross-subset invariants for every prefix.
    let mut covered_prices: u64 = 0;
    for prefix in ready.offer().terms.outcomes.keys() {
        let v01 = &variants[&(prefix.clone(), vec![0, 1])];
        let v02 = &variants[&(prefix.clone(), vec![0, 2])];
        let v12 = &variants[&(prefix.clone(), vec![1, 2])];
        let v012 = &variants[&(prefix.clone(), vec![0, 1, 2])];

        let expected_hits = v01.last - v01.first + 1;
        for v in [v01, v02, v12, v012] {
            ensure!(
                v.hits == expected_hits,
                "prefix {prefix} hits {} != expected {expected_hits}",
                v.hits
            );
        }
        covered_prices += expected_hits;

        // All 4 subsets for one prefix share the exact same pre-witness txid and outputs.
        let txid = v01.tx.compute_txid();
        ensure!(
            v02.tx.compute_txid() == txid
                && v12.tx.compute_txid() == txid
                && v012.tx.compute_txid() == txid,
            "txid diverged across vote subsets for prefix {prefix}"
        );
        // Distinct oracle subsets always produce distinct wtxids and signed bytes.
        let wtxids = [
            v01.tx.compute_wtxid(),
            v02.tx.compute_wtxid(),
            v12.tx.compute_wtxid(),
            v012.tx.compute_wtxid(),
        ];
        for i in 0..wtxids.len() {
            for j in (i + 1)..wtxids.len() {
                ensure!(
                    wtxids[i] != wtxids[j],
                    "wtxid collision between subsets for prefix {prefix}"
                );
            }
        }
        // All 2-of-3 pairs have identical weight/vsize; 3-of-3 adds exact 32 WU per prefix bit.
        ensure!(
            v01.tx.weight() == v02.tx.weight() && v01.tx.weight() == v12.tx.weight(),
            "2-of-3 pair weight mismatch for prefix {prefix}"
        );
        let expected_extra_wu = 32 * prefix.len() as u64;
        ensure!(
            v012.tx.weight().to_wu() == v01.tx.weight().to_wu() + expected_extra_wu,
            "3-of-3 weight delta mismatch for prefix {prefix}: {} vs {} + {}",
            v012.tx.weight().to_wu(),
            v01.tx.weight().to_wu(),
            expected_extra_wu
        );
        ensure!(
            v012.tx.vsize() == v01.tx.vsize() + 8 * prefix.len(),
            "3-of-3 vsize delta mismatch for prefix {prefix}"
        );
    }
    ensure!(
        covered_prices == PRICE_COUNT,
        "covered prices {covered_prices} != {PRICE_COUNT}"
    );
    let sweep_ms = sweep_start.elapsed().as_millis() as u64;

    // -------------------------------------------------------------------------
    // Counterfactual multi-oracle comparisons, boundary & disagreement samples
    // -------------------------------------------------------------------------
    let samples_start = Instant::now();
    let mut samples: Vec<SampleReport> = Vec::new();

    // 1. Order invariance & Collector canonical selection across every prefix.
    let mut order_invariant_checks = 0usize;
    let mut collector_pair_checks = 0usize;
    let mut same_prefix_disagreement_checks = 0usize;

    for prefix in ready.offer().terms.outcomes.keys() {
        let v01 = &variants[&(prefix.clone(), vec![0, 1])];
        let v02 = &variants[&(prefix.clone(), vec![0, 2])];
        let v12 = &variants[&(prefix.clone(), vec![1, 2])];
        let v012 = &variants[&(prefix.clone(), vec![0, 1, 2])];

        let p0 = v01.first;
        let p1 = v01.last;
        let p2 = v01.first + (v01.last - v01.first) / 2;

        let obs0 = counterfactual_observation(&oracle_bits[0], p0);
        let obs1 = counterfactual_observation(&oracle_bits[1], p1);
        let obs2 = counterfactual_observation(&oracle_bits[2], p2);

        // Reversed vote order in settle_numeric must yield identical signed bytes.
        let rev_pair = ready.settle_numeric(&[(1, obs1.clone()), (0, obs0.clone())])?;
        ensure!(serialize(&rev_pair) == v01.raw_bytes);
        let rev_triple =
            ready.settle_numeric(&[(2, obs2.clone()), (0, obs0.clone()), (1, obs1.clone())])?;
        ensure!(serialize(&rev_triple) == v012.raw_bytes);
        order_invariant_checks += 2;

        // Same-prefix disagreement (p0 != p1 when prefix width > 0) produces byte-identical spends.
        let s02 = ready.settle_numeric(&[(0, obs0.clone()), (2, obs2.clone())])?;
        let s12 = ready.settle_numeric(&[(1, obs1.clone()), (2, obs2.clone())])?;
        ensure!(serialize(&s02) == v02.raw_bytes);
        ensure!(serialize(&s12) == v12.raw_bytes);
        if p0 < p1 {
            same_prefix_disagreement_checks += 1;
        }

        // Collector picks minimal sufficient quorum ({0,1} when all 3 support, or exact 2-oracle pair).
        for &(subset, expected_raw) in &[
            (&[0usize, 1][..], &v01.raw_bytes),
            (&[0, 2][..], &v02.raw_bytes),
            (&[1, 2][..], &v12.raw_bytes),
        ] {
            let mut col = ready.collector();
            // Feed in reverse order plus a duplicate to check order independence and idempotency.
            for &idx in subset.iter().rev() {
                let o = match idx {
                    0 => obs0.clone(),
                    1 => obs1.clone(),
                    _ => obs2.clone(),
                };
                ensure!(matches!(
                    col.record_numeric(idx, o.clone())?,
                    Delivery::Accepted { ref outcome } if outcome == prefix
                ));
                ensure!(matches!(
                    col.record_numeric(idx, o)?,
                    Delivery::Duplicate { ref outcome } if outcome == prefix
                ));
            }
            let Status::Ready(sel) = col.status() else {
                bail!("expected VerifiedContract for prefix {prefix} subset {subset:?}");
            };
            ensure!(
                sel.outcome == *prefix
                    && sel.selected_oracles == subset
                    && !sel.competing_quorum_still_possible
            );
            ensure!(serialize(&col.settle(&ready)?) == *expected_raw);
            collector_pair_checks += 1;
        }

        // Collector with all 3 oracles settles to the minimal {0,1} pair (strictly smaller than {0,1,2}).
        let mut col_all = ready.collector();
        col_all.record_numeric(2, obs2)?;
        col_all.record_numeric(1, obs1)?;
        col_all.record_numeric(0, obs0)?;
        let Status::Ready(sel_all) = col_all.status() else {
            bail!("expected VerifiedContract for 3-of-3 collector on prefix {prefix}");
        };
        ensure!(
            sel_all.selected_oracles == vec![0, 1]
                && sel_all.supporting_oracles == vec![0, 1, 2]
                && !sel_all.competing_quorum_still_possible
        );
        ensure!(serialize(&col_all.settle(&ready)?) == v01.raw_bytes);
    }

    samples.push(SampleReport {
        category: "same_prefix_all",
        case_id: "all_multi_value_prefixes_disagree".into(),
        prices: "first/mid/last per prefix".into(),
        oracles: "0+1,0+2,1+2,0+1+2".into(),
        expected_outcome: "byte_identical_to_unanimous".into(),
        observed_outcome: "verified".into(),
        detail: format!(
            "{same_prefix_disagreement_checks} multi-value prefixes, {order_invariant_checks} reversed-order checks, {collector_pair_checks} collector pair checks + 3-of-3 minimal selection"
        ),
    });

    // 2. Highlighted same-prefix disagreement examples (wide 1-bit prefix and narrow 11-bit boundary prefix).
    for (case_id, p0, p1, p2) in [
        ("same_prefix_wide_repay", 32_768u64, 65_535u64, 49_152u64),
        ("same_prefix_narrow_sell_edge", 19_968, 19_999, 19_984),
        ("same_prefix_narrow_margin_edge", 20_000, 20_031, 20_015),
    ] {
        let pref = &price_to_prefix[p0 as usize];
        ensure!(
            pref == &price_to_prefix[p1 as usize] && pref == &price_to_prefix[p2 as usize],
            "expected identical prefix for {case_id}"
        );
        let tx_pair = ready.settle_numeric(&[
            (0, counterfactual_observation(&oracle_bits[0], p0)),
            (1, counterfactual_observation(&oracle_bits[1], p1)),
        ])?;
        let tx_triple = ready.settle_numeric(&[
            (0, counterfactual_observation(&oracle_bits[0], p0)),
            (1, counterfactual_observation(&oracle_bits[1], p1)),
            (2, counterfactual_observation(&oracle_bits[2], p2)),
        ])?;
        ensure!(serialize(&tx_pair) == variants[&(pref.clone(), vec![0, 1])].raw_bytes);
        ensure!(serialize(&tx_triple) == variants[&(pref.clone(), vec![0, 1, 2])].raw_bytes);
        samples.push(SampleReport {
            category: "same_prefix_disagreement",
            case_id: case_id.into(),
            prices: format!("{p0},{p1},{p2}"),
            oracles: "0+1 vs 0+1+2".into(),
            expected_outcome: format!("prefix:{pref}"),
            observed_outcome: format!(
                "pair={}vB,triple={}vB",
                tx_pair.vsize(),
                tx_triple.vsize()
            ),
            detail: format!(
                "distinct raw prices within prefix {pref} collapse to byte-identical signed exits; delta=+{}vB for 3rd oracle",
                tx_triple.vsize() - tx_pair.vsize()
            ),
        });
    }

    // 3. Cross-band boundary-straddling samples at every band transition.
    for (case_id, low, high, tie_low, tie_high) in [
        (
            "boundary_sell_to_margin70",
            19_999u64,
            20_000u64,
            19_968u64,
            20_031u64,
        ),
        (
            "boundary_margin70_to_margin30",
            24_999,
            25_000,
            24_992,
            25_007,
        ),
        (
            "boundary_margin30_to_repay_16bit",
            30_000,
            30_001,
            30_000,
            30_001,
        ),
    ] {
        let pref_low = &price_to_prefix[low as usize];
        let pref_high = &price_to_prefix[high as usize];
        ensure!(pref_low != pref_high, "boundary must cross prefixes");

        let o0 = counterfactual_observation(&oracle_bits[0], low);
        let o1 = counterfactual_observation(&oracle_bits[1], high);
        ensure!(
            ready
                .settle_numeric(&[(0, o0.clone()), (1, o1.clone())])
                .is_err(),
            "straddling boundary must fail settle_numeric"
        );

        let mut col = ready.collector();
        col.record_numeric(0, o0.clone())?;
        col.record_numeric(1, o1.clone())?;
        ensure!(matches!(
            col.status(),
            Status::Pending { needed: 1, ref pending_oracles } if pending_oracles == &[2]
        ));

        // Oracle 2 breaks tie toward low prefix (even with different raw price `tie_low`).
        let mut col_low = col.clone();
        col_low.record_numeric(2, counterfactual_observation(&oracle_bits[2], tie_low))?;
        let Status::Ready(sel_low) = col_low.status() else {
            bail!("expected low tie-break VerifiedContract for {case_id}");
        };
        ensure!(sel_low.outcome == *pref_low && sel_low.selected_oracles == vec![0, 2]);
        ensure!(
            serialize(&col_low.settle(&ready)?)
                == variants[&(pref_low.clone(), vec![0, 2])].raw_bytes
        );

        // Oracle 2 breaks tie toward high prefix (even with different raw price `tie_high`).
        let mut col_high = col;
        col_high.record_numeric(2, counterfactual_observation(&oracle_bits[2], tie_high))?;
        let Status::Ready(sel_high) = col_high.status() else {
            bail!("expected high tie-break VerifiedContract for {case_id}");
        };
        ensure!(sel_high.outcome == *pref_high && sel_high.selected_oracles == vec![1, 2]);
        ensure!(
            serialize(&col_high.settle(&ready)?)
                == variants[&(pref_high.clone(), vec![1, 2])].raw_bytes
        );

        samples.push(SampleReport {
            category: "boundary_straddle",
            case_id: case_id.into(),
            prices: format!("{low}|{high} (tie:{tie_low}/{tie_high})"),
            oracles: "0+1->pending; +2->ready".into(),
            expected_outcome: format!("reject_pair;tie->{pref_low}|{pref_high}"),
            observed_outcome: "verified".into(),
            detail: format!(
                "pair ({low},{high}) rejected by settle_numeric & Pending in Collector; oracle 2 resolves cleanly to {pref_low} ({{0,2}}) or {pref_high} ({{1,2}})"
            ),
        });
    }

    // 4. Same-band, different-prefix disagreement samples (identical payouts cannot mix prefixes).
    for (case_id, p0, p1, p2_third_prefix, expected_band) in [
        (
            "same_band_sell_diff_prefix",
            16_383u64,
            16_384u64,
            18_432u64,
            "sell",
        ),
        (
            "same_band_margin70_diff_prefix",
            20_031,
            20_032,
            20_480,
            "margin_70_30",
        ),
        (
            "same_band_margin30_16bit_split",
            29_999,
            30_000,
            25_000,
            "margin_30_70",
        ),
        (
            "same_band_repay_diff_prefix",
            32_767,
            32_768,
            30_001,
            "repay",
        ),
    ] {
        let (b0, out0) = intended_band(p0, &liquidator_script, &borrower_script)?;
        let (b1, out1) = intended_band(p1, &liquidator_script, &borrower_script)?;
        let (b2, out2) = intended_band(p2_third_prefix, &liquidator_script, &borrower_script)?;
        ensure!(
            b0 == expected_band
                && b1 == expected_band
                && b2 == expected_band
                && out0 == out1
                && out1 == out2,
            "expected identical band outputs for {case_id}"
        );
        let pref0 = &price_to_prefix[p0 as usize];
        let pref1 = &price_to_prefix[p1 as usize];
        let pref2 = &price_to_prefix[p2_third_prefix as usize];
        ensure!(pref0 != pref1 && pref1 != pref2 && pref0 != pref2);

        let o0 = counterfactual_observation(&oracle_bits[0], p0);
        let o1 = counterfactual_observation(&oracle_bits[1], p1);
        let o2 = counterfactual_observation(&oracle_bits[2], p2_third_prefix);

        // Even though all three pay identical outputs, distinct P2MR leaves never mix.
        ensure!(
            ready
                .settle_numeric(&[(0, o0.clone()), (1, o1.clone())])
                .is_err()
        );

        // Three-way split across 3 prefixes in the SAME band -> Collector Unreachable.
        let mut col = ready.collector();
        col.record_numeric(0, o0)?;
        col.record_numeric(1, o1)?;
        ensure!(matches!(
            col.status(),
            Status::Pending { needed: 1, ref pending_oracles } if pending_oracles == &[2]
        ));
        col.record_numeric(2, o2)?;
        ensure!(matches!(
            col.status(),
            Status::Unreachable { ref pending_oracles } if pending_oracles.is_empty()
        ));
        ensure!(col.receipt().is_err());

        samples.push(SampleReport {
            category: "same_band_diff_prefix",
            case_id: case_id.into(),
            prices: format!("{p0},{p1},{p2_third_prefix}"),
            oracles: "0,1,2".into(),
            expected_outcome: "unreachable".into(),
            observed_outcome: "Unreachable".into(),
            detail: format!(
                "all 3 prices pay identical `{expected_band}` outputs but hit distinct prefixes ({pref0}, {pref1}, {pref2}); settle_numeric rejects pair and 3-way split is Unreachable"
            ),
        });
    }

    // 5. Three-way straddle around exact 16-bit leaves: 29_999 (12-bit), 30_000 (16-bit), 30_001 (16-bit).
    {
        let mut col = ready.collector();
        col.record_numeric(0, counterfactual_observation(&oracle_bits[0], 29_999))?;
        col.record_numeric(1, counterfactual_observation(&oracle_bits[1], 30_000))?;
        col.record_numeric(2, counterfactual_observation(&oracle_bits[2], 30_001))?;
        ensure!(matches!(
            col.status(),
            Status::Unreachable { ref pending_oracles } if pending_oracles.is_empty()
        ));
        samples.push(SampleReport {
            category: "boundary_3way_split",
            case_id: "three_way_split_29999_30000_30001".into(),
            prices: "29999,30000,30001".into(),
            oracles: "0,1,2".into(),
            expected_outcome: "unreachable".into(),
            observed_outcome: "Unreachable".into(),
            detail: "adjacent values straddling 12-bit and two 16-bit single-price leaves yield no 2-of-3 prefix quorum".into(),
        });
    }

    // 6. Negative SDK checks: insufficient votes, duplicate oracle, tampered prefix & non-prefix digits.
    {
        let o0 = counterfactual_observation(&oracle_bits[0], 19_999);
        let o1 = counterfactual_observation(&oracle_bits[1], 19_999);
        ensure!(ready.settle_numeric(&[(0, o0.clone())]).is_err());
        ensure!(
            ready
                .settle_numeric(&[(0, o0.clone()), (0, o0.clone())])
                .is_err()
        );

        let mut bad_prefix_bit = o0.clone();
        bad_prefix_bit.openings[0][0] ^= 0x01;
        ensure!(
            ready
                .settle_numeric(&[(0, bad_prefix_bit), (1, o1.clone())])
                .is_err()
        );

        // Bit 15 is outside the 11-bit prefix of 19_999, yet Observation::verify checks all 16 digits.
        let mut bad_tail_bit = o0;
        bad_tail_bit.openings[15][0] ^= 0x01;
        ensure!(ready.settle_numeric(&[(0, bad_tail_bit), (1, o1)]).is_err());

        samples.push(SampleReport {
            category: "sdk_negative",
            case_id: "insufficient_duplicate_and_tampered_digits".into(),
            prices: "19999".into(),
            oracles: "0; 0+0; bad_bit0; bad_bit15".into(),
            expected_outcome: "all_rejected".into(),
            observed_outcome: "all_rejected".into(),
            detail: "settle_numeric rejected 1-of-3, duplicate oracle 0+0, flipped prefix bit 0, and flipped non-prefix bit 15".into(),
        });
    }

    // 7. Oracle equivocation & bit-recombination competing quorum detection in Collector.
    {
        let mut col = ready.collector();
        col.record_numeric(0, counterfactual_observation(&oracle_bits[0], 0))?;
        ensure!(matches!(
            col.record_numeric(0, counterfactual_observation(&oracle_bits[0], 65_535))?,
            Delivery::Conflicted { .. }
        ));
        // Oracle 0 exposed both bit choices at every position -> can satisfy ANY prefix!
        col.record_numeric(1, counterfactual_observation(&oracle_bits[1], 19_999))?;
        col.record_numeric(2, counterfactual_observation(&oracle_bits[2], 20_000))?;
        let Status::Competing { outcomes } = col.status() else {
            bail!("expected Competing status after bit-recombination equivocation");
        };
        let labels: Vec<&str> = outcomes.iter().map(|t| t.outcome.as_str()).collect();
        ensure!(
            labels == vec!["01001110000", "01001110001"],
            "unexpected competing prefixes: {labels:?}"
        );
        let diag = col.diagnostics();
        ensure!(diag.conflicts.len() == 1 && diag.conflicts[0].oracle == 0);
        // Also verify Collector snapshot export/import round-trip preserves Competing state.
        let snap = col.export_json()?;
        let restored = contract::collector::Collector::import_json(&ready, &snap)?;
        ensure!(restored.status() == col.status() && restored.diagnostics() == diag);

        samples.push(SampleReport {
            category: "equivocation_recombination",
            case_id: "oracle0_0_and_65535_competing".into(),
            prices: "o0:{0,65535},o1:19999,o2:20000".into(),
            oracles: "0(conflicted),1,2".into(),
            expected_outcome: "Competing[01001110000,01001110001]".into(),
            observed_outcome: format!("Competing[{}]", labels.join(",")),
            detail: "Collector detected digit-recombination equivocation, refused silent selection, and preserved state across JSON snapshot export/import".into(),
        });
    }

    // 8. Durable single-decision `numeric::decide` check and mined exit construction.
    let (mined_price, mined_oracles): (u64, Vec<usize>) = match profile {
        // Typed: splice.rs boundary price 19_999 (11-bit sell prefix) with threshold pair {0, 2}.
        Profile::Typed => (19_999, vec![0, 2]),
        // HashCover: exact 16-bit single-price leaf 30_000 (2-output margin_30_70) with threshold+extra {0, 1, 2}.
        Profile::HashCover => (30_000, vec![0, 1, 2]),
    };
    let mined_dir = std::env::temp_dir().join(format!(
        "hdk-price-mined-{}-{:016x}",
        profile_name(profile),
        getrandom::u64()?
    ));
    std::fs::create_dir(&mined_dir)?;
    let mined_result = (|| -> Result<Transaction> {
        let oracle_announcements: Vec<_> = ready.offer().oracles().map(|(_, a)| a).collect();
        let mut votes = Vec::with_capacity(mined_oracles.len());
        for &idx in &mined_oracles {
            let dir = mined_dir.join(format!("oracle-{idx}"));
            let obs = numeric::decide(
                &dir,
                &oracle_keys[idx],
                &event_id,
                BITS,
                mined_price,
                oracle_announcements[idx],
            )?;
            // Idempotent retry succeeds with identical openings.
            let retry = numeric::decide(
                &dir,
                &oracle_keys[idx],
                &event_id,
                BITS,
                mined_price,
                oracle_announcements[idx],
            )?;
            ensure!(retry == obs, "numeric::decide retry diverged");
            // Conflicting second price on the same oracle directory must fail closed.
            ensure!(
                numeric::decide(
                    &dir,
                    &oracle_keys[idx],
                    &event_id,
                    BITS,
                    mined_price ^ 1,
                    oracle_announcements[idx],
                )
                .is_err(),
                "numeric::decide allowed conflicting decision"
            );
            votes.push((idx, obs));
        }
        Ok(Receipt::Numeric { votes }.settle(&ready)?)
    })();
    let _ = std::fs::remove_dir_all(&mined_dir);
    let mined_tx = mined_result?;

    let mined_prefix = price_to_prefix[mined_price as usize].clone();
    let canonical_mined = &variants[&(mined_prefix.clone(), mined_oracles.clone())];
    ensure!(
        serialize(&mined_tx) == canonical_mined.raw_bytes,
        "durable numeric::decide settlement differed from sweep canonical variant"
    );

    samples.push(SampleReport {
        category: "durable_decide",
        case_id: format!("mined_choice_{mined_price}"),
        prices: mined_price.to_string(),
        oracles: subset_label(&mined_oracles),
        expected_outcome: format!("prefix:{mined_prefix},conflict_rejected"),
        observed_outcome: "verified".into(),
        detail: "real numeric::decide persisted decision, passed idempotent retry, rejected conflicting value, and matched sweep bytes exactly".into(),
    });

    // 9. Build 3 negative raw witness transactions on the same locked outpoint for on-chain
    //    `testmempoolaccept` rejection checks (using the 11-bit `19_999` {0,1} exit).
    let base_prefix = price_to_prefix[19_999].clone();
    let base_variant = &variants[&(base_prefix.clone(), vec![0, 1])];
    let d = base_prefix.len();
    let w_len = base_variant.tx.input[0].witness.len();
    ensure!(w_len == 4 + 3 * d);

    // Negative 1: zero out oracle 1's `d` openings -> only oracle 0 remains (1-of-3 < 2).
    let neg_insufficient = replace_witness_items(&base_variant.tx, |items| {
        for slot in d..(2 * d) {
            items[w_len - 3 - slot].clear();
        }
    });
    ensure!(ready.identify_spend(&neg_insufficient, None).is_err());

    // Negative 2: corrupt 1 byte in oracle 0's first opening -> only oracle 1 valid (1-of-3 < 2).
    let neg_tampered = replace_witness_items(&base_variant.tx, |items| {
        items[w_len - 3][0] ^= 0x01;
    });
    ensure!(ready.identify_spend(&neg_tampered, None).is_err());

    // Negative 3: splice oracle 1's bit-10 opening from `20_000` ('1') into `19_999`'s ('0') leaf ->
    //             tests boundary-straddling `(19_999, 20_000)` directly at Bitcoin Script consensus.
    let neg_boundary_mix = replace_witness_items(&base_variant.tx, |items| {
        let bit10_one_opening = oracle_bits[1][10][1];
        let slot = d + 10; // oracle 1, digit 10
        items[w_len - 3 - slot] = bit10_one_opening.to_vec();
    });
    ensure!(ready.identify_spend(&neg_boundary_mix, None).is_err());

    let negative_txs = vec![
        NegativeTxReport {
            case_id: "insufficient_1_of_3",
            description: "only oracle 0 openings supplied on 2-of-3 numeric leaf",
            prefix: base_prefix.clone(),
            sdk_rejected: true,
            tx_hex: serialize_hex(&neg_insufficient),
        },
        NegativeTxReport {
            case_id: "tampered_preimage",
            description: "1 bit flipped in oracle 0 digit-0 preimage leaving only 1 valid oracle",
            prefix: base_prefix.clone(),
            sdk_rejected: true,
            tx_hex: serialize_hex(&neg_tampered),
        },
        NegativeTxReport {
            case_id: "boundary_straddle_script_mix",
            description: "oracle 0 opens 19_999 and oracle 1 supplies 20_000 bit-10 preimage on 01001110000 leaf",
            prefix: base_prefix,
            sdk_rejected: true,
            tx_hex: serialize_hex(&neg_boundary_mix),
        },
    ];

    let samples_ms = samples_start.elapsed().as_millis() as u64;

    let band_reports = BAND_SPECS
        .iter()
        .map(|spec| {
            let (_, outs) = intended_band(spec.start, &liquidator_script, &borrower_script)?;
            Ok(BandReport {
                name: spec.name,
                start: spec.start,
                through: spec.through,
                outputs: outs.iter().map(OutputSpec::from_txout).collect(),
            })
        })
        .collect::<Result<Vec<_>>>()?;

    let variant_reports: Vec<VariantReport> = variants
        .values()
        .map(|v| VariantReport {
            prefix: v.prefix.clone(),
            prefix_bits: v.prefix.len(),
            band: v.band,
            first: v.first,
            last: v.last,
            price_count: v.hits,
            oracles: v.oracles.clone(),
            oracles_label: subset_label(&v.oracles),
            vote_count: v.oracles.len(),
            estimate_vbytes: v.estimate_vbytes,
            vsize: v.tx.vsize(),
            weight: v.tx.weight().to_wu(),
            witness_items: v.tx.input[0].witness.len(),
            txid: v.tx.compute_txid().to_string(),
            wtxid: v.tx.compute_wtxid().to_string(),
            signed_sha256: v.signed_sha256.clone(),
            expected_outputs: v
                .expected_outputs
                .iter()
                .map(OutputSpec::from_txout)
                .collect(),
            tx_hex: node_mode.then(|| hex::encode(&v.raw_bytes)),
        })
        .collect();

    let mined_choice = MinedChoiceReport {
        price: mined_price,
        band: canonical_mined.band,
        prefix: canonical_mined.prefix.clone(),
        prefix_bits: canonical_mined.prefix.len(),
        first: canonical_mined.first,
        last: canonical_mined.last,
        oracles: canonical_mined.oracles.clone(),
        oracles_label: subset_label(&canonical_mined.oracles),
        txid: canonical_mined.tx.compute_txid().to_string(),
        wtxid: canonical_mined.tx.compute_wtxid().to_string(),
        vsize: canonical_mined.tx.vsize(),
        weight: canonical_mined.tx.weight().to_wu(),
        signed_sha256: canonical_mined.signed_sha256.clone(),
        expected_outputs: canonical_mined
            .expected_outputs
            .iter()
            .map(OutputSpec::from_txout)
            .collect(),
        tx_hex: hex::encode(&canonical_mined.raw_bytes),
    };

    Ok(ProfileReport {
        profile: profile_name(profile),
        bits: BITS,
        threshold: 2,
        oracle_count: 3,
        offer_id: hex::encode(offer_id),
        event_id: hex::encode(event_id),
        locked_sats: LOCKED_SATS,
        exit_fee_sats: EXIT_FEE_SATS,
        net_payout_sats: NET_PAYOUT_SATS,
        archive_bytes: frame.len(),
        estimated_archive_bytes: estimate.archive_bytes,
        funding_txid: funding_tx.compute_txid().to_string(),
        funding_vsize: funding_tx.vsize(),
        funding_weight: funding_tx.weight().to_wu(),
        collateral_script_hex: hex::encode(ready.collateral().script_pubkey.as_bytes()),
        band_count: BAND_SPECS.len(),
        prefix_count,
        distinct_witness_count: variant_reports.len(),
        prices_verified: PRICE_COUNT,
        settlements_verified,
        setup_ms,
        sweep_ms,
        samples_ms,
        bands: band_reports,
        variants: variant_reports,
        samples,
        mined_choice,
        negative_txs,
        funding_hex: node_mode.then(|| serialize_hex(&funding_tx)),
        archive_hdk_hex: node_mode.then(|| hex::encode(&frame)),
    })
}

fn parse_profile(raw: &str) -> Result<Vec<Profile>> {
    match raw {
        "typed" => Ok(vec![Profile::Typed]),
        "hashcover" => Ok(vec![Profile::HashCover]),
        "both" => Ok(vec![Profile::Typed, Profile::HashCover]),
        other => bail!("unknown --profile {other:?} (expected typed, hashcover, or both)"),
    }
}

fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.iter().any(|a| a == "--verify-mined") {
        return verify_mined_from_stdin();
    }

    let node_mode = args.iter().any(|a| a == "--node");
    let json_mode = args.iter().any(|a| a == "--json");
    let target = cli::target()?;
    let profiles = if let Some(i) = args.iter().position(|a| a == "--profile") {
        let raw = args
            .get(i + 1)
            .context("expected typed, hashcover, or both after --profile")?;
        parse_profile(raw)?
    } else if !node_mode && target == Target::Hashstone {
        vec![Profile::HashCover]
    } else {
        parse_profile("both")?
    };
    for &profile in &profiles {
        target.check_profile(profile)?;
    }

    if node_mode {
        ensure!(
            profiles.len() == 1,
            "--node requires exactly one --profile (typed or hashcover)"
        );
        let report = run_profile(profiles[0], true)?;
        println!("{}", serde_json::to_string(&report)?);
        return Ok(());
    }

    let mut reports = Vec::with_capacity(profiles.len());
    for profile in profiles {
        reports.push(run_profile(profile, false)?);
    }

    if json_mode {
        println!("{}", serde_json::to_string_pretty(&reports)?);
    } else {
        for r in &reports {
            let min_vb = r.variants.iter().map(|v| v.vsize).min().unwrap_or(0);
            let max_vb = r.variants.iter().map(|v| v.vsize).max().unwrap_or(0);
            println!(
                "Synthetic {} 16-bit 2-of-3 sweep: {} bands, {} prefixes, {} prices x 4 subsets = {} settlements -> {} distinct witnesses ({}..={} vB), archive {} B, setup {} ms, sweep {} ms, samples {} ms. No broadcast.",
                r.profile,
                r.band_count,
                r.prefix_count,
                r.prices_verified,
                r.settlements_verified,
                r.distinct_witness_count,
                min_vb,
                max_vb,
                r.archive_bytes,
                r.setup_ms,
                r.sweep_ms,
                r.samples_ms,
            );
        }
    }
    Ok(())
}
