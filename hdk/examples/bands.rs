//! Comparison of `hdk::bands` vs `hdk::numeric` on the 16-bit 2-of-3
//! four-band schedule from `PRICE-SWEEP.md`, plus one-outcome `Claim`
//! redemption and optional SHRINCSnet regtest node driving (`--node`,
//! `--redeem-claim`, `--verify-mined`).
//!
//! Synthetic keys, synthetic coins, and temporary directories only. No mainnet
//! transactions or production keys.
#[path = "../src/bin/common/mod.rs"]
mod cli;
use anyhow::{Context, Result, bail, ensure};
use bitcoin::{
    Amount, OutPoint, ScriptBuf, Transaction, TxOut, Txid, Witness,
    consensus::encode::{deserialize_hex, serialize, serialize_hex},
    hashes::Hash,
};
use hdk::{
    bands::{self, Range, Schedule},
    contract::{
        self, Archive, PartyKeys, Reserve, Terms, VerifiedContract,
        claim::Claim,
        collector::{Collector, Delivery, Status},
        events::{Policy, Receipt},
        funding::Funding,
        spend::Spend,
    },
    numeric::{self, Band},
    oracle::Digest,
    p2mr::{self, Profile, Target},
    signing::{ExitSigner, Mode, StatelessKey},
    wire,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use std::{
    collections::BTreeMap,
    fs,
    io::{self, Read, Write},
    path::{Path, PathBuf},
};

const BITS: u8 = 16;
const PRICE_COUNT: u64 = 1 << BITS;
const WALLET_COIN_SATS: u64 = 10_500_000;
const LOCKED_SATS: u64 = 10_000_000;
const FUNDING_FEE_SATS: u64 = 10_000;
const WALLET_CHANGE_SATS: u64 = WALLET_COIN_SATS - LOCKED_SATS - FUNDING_FEE_SATS;
const EXIT_FEE_SATS: u64 = 10_000;
const NET_PAYOUT_SATS: u64 = LOCKED_SATS - EXIT_FEE_SATS;
const SPLIT_HIGH_SATS: u64 = 6_993_000;
const SPLIT_LOW_SATS: u64 = 2_997_000;
const ENDS: [u64; 4] = [19_999, 24_999, 30_000, 65_535];
const BAND_NAMES: [&str; 4] = ["sell", "margin_70_30", "margin_30_70", "repay"];
const BAND_PRICES: [[u64; 3]; 4] = [
    [16_383, 16_384, 18_432],
    [20_000, 22_500, 24_999],
    [25_000, 29_999, 30_000],
    [35_000, 35_000, 35_000],
];
const EQUAL_PRICES: [u64; 3] = [35_000, 35_000, 35_000];
const INBAND_DIFF_PREFIX_PRICES: [u64; 3] = [16_383, 16_384, 18_432];
const THREE_WAY_SPLIT_PRICES: [u64; 3] = [19_999, 20_000, 25_000];
const VOTE_SUBSETS: [&[usize]; 4] = [&[0, 1], &[0, 2], &[1, 2], &[0, 1, 2]];

fn fresh_bytes() -> Result<Digest> {
    let mut bytes = [0u8; 32];
    getrandom::fill(&mut bytes)?;
    Ok(bytes)
}

fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

fn decode_digest(raw: &str, name: &str) -> Result<Digest> {
    hex::decode(raw)
        .with_context(|| format!("decode {name}"))?
        .try_into()
        .map_err(|_| anyhow::anyhow!("{name} must be 32 bytes"))
}

fn tx_out(sats: u64, script: &ScriptBuf) -> TxOut {
    TxOut {
        value: Amount::from_sat(sats),
        script_pubkey: script.clone(),
    }
}

fn payout_script(profile: Profile) -> Result<ScriptBuf> {
    p2mr::payout(
        profile,
        StatelessKey::fresh()?.public_key(),
        StatelessKey::fresh()?.public_key(),
    )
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

fn external_event_digest(nonce: &Digest) -> Digest {
    // Caller-side agreement binding unit, scale, observation time, feed/source, and fresh nonce.
    Sha256::new()
        .chain_update(b"example/btc-usd/scale-1/2026-12-13T00:00:00Z/synthetic-feed\0")
        .chain_update(nonce)
        .finalize()
        .into()
}

fn price_sweep_payouts(liquidator: &ScriptBuf, borrower: &ScriptBuf) -> Vec<Vec<TxOut>> {
    vec![
        vec![tx_out(NET_PAYOUT_SATS, liquidator)],
        vec![
            tx_out(SPLIT_HIGH_SATS, liquidator),
            tx_out(SPLIT_LOW_SATS, borrower),
        ],
        vec![
            tx_out(SPLIT_LOW_SATS, liquidator),
            tx_out(SPLIT_HIGH_SATS, borrower),
        ],
        vec![tx_out(NET_PAYOUT_SATS, borrower)],
    ]
}

fn build_numeric_bands(payouts: &[Vec<TxOut>]) -> Vec<Band> {
    ENDS.iter()
        .zip(payouts)
        .map(|(&through, outputs)| Band {
            through,
            outputs: outputs.clone(),
        })
        .collect()
}

struct ContractSetup {
    ready: VerifiedContract,
    frame: Vec<u8>,
    oracle_keys: Vec<Digest>,
    estimate_offer_bytes: usize,
    estimate_accept_bytes: usize,
    estimate_archive_bytes: usize,
    exit_estimates: BTreeMap<String, (usize, usize)>,
    min_2_of_3_vbytes: usize,
    max_2_of_3_vbytes: usize,
    min_3_of_3_vbytes: usize,
    max_3_of_3_vbytes: usize,
}

fn build_contract(
    profile: Profile,
    event_id: Digest,
    outcomes: BTreeMap<String, Vec<TxOut>>,
    bits: Option<u8>,
    schedule: Option<(&Schedule, &Digest)>,
    funding: Option<(OutPoint, Funding)>,
) -> Result<ContractSetup> {
    let mut oracle_keys = Vec::with_capacity(3);
    let mut announcements = Vec::with_capacity(3);
    for _ in 0..3 {
        let key = fresh_bytes()?;
        let signer = StatelessKey::fresh()?;
        let announcement = match (bits, schedule) {
            (Some(b), None) => numeric::announce(&key, &signer, &event_id, b)?,
            (None, Some((sched, ext))) => {
                let a = bands::announce(&key, &signer, ext, sched)?;
                sched.verify_announcement(signer.public_key(), ext, &a)?;
                a
            }
            _ => bail!("invalid setup mode"),
        };
        oracle_keys.push(key);
        announcements.push((signer.public_key(), announcement));
    }
    let (primary_key, primary_announcement) = announcements.remove(0);
    let (source, funding_plan) = match funding {
        Some((outpoint, plan)) => (outpoint, Some(plan)),
        None => (
            OutPoint::new(Txid::from_byte_array(fresh_bytes()?), 0),
            None,
        ),
    };
    let terms = Terms {
        profile,
        event_id,
        oracle: primary_key,
        source,
        reserve: None,
        locked_sats: LOCKED_SATS,
        exit_fee_sats: EXIT_FEE_SATS,
        outcomes,
        timeout: None,
    };
    let borrower = ExitSigner::fresh(Mode::Stateful, terms.exit_count())?;
    let lender = ExitSigner::fresh(Mode::Stateful, terms.exit_count())?;
    let mut offer = contract::create_offer(contract::CreateOfferParams {
        terms,
        borrower: PartyKeys::new(&borrower, &StatelessKey::fresh()?),
        lender: PartyKeys::new(&lender, &StatelessKey::fresh()?),
        announcement: primary_announcement,
        policy: Some(Policy {
            threshold: 2,
            additional: announcements,
            bits,
        }),
    })?;
    if let Some(plan) = funding_plan {
        offer = offer.with_funding(plan)?;
    }
    if let Some((sched, ext)) = schedule {
        sched.verify_offer(ext, &offer)?;
    }
    let estimate = offer.estimate(Mode::Stateful, Mode::Stateful)?;
    estimate.require_fit()?;
    let id = offer.id()?;
    let accept = contract::accept_offer(&offer, id, lender)?;
    let sign = contract::sign_accept(&offer, id, &accept, borrower)?;
    let frame = wire::encode(&Archive {
        offer,
        accept,
        sign,
    })?;
    ensure!(
        frame.len() == estimate.archive_bytes,
        "archive estimate mismatch"
    );
    let ready_initial = contract::verify_signed_contract(wire::decode(&frame, id)?, id)?;
    let ready = VerifiedContract::restore_pinned(
        &frame,
        id,
        ready_initial.outpoint(),
        ready_initial.collateral(),
    )?;
    let exit_estimates: BTreeMap<String, (usize, usize)> = estimate
        .exits
        .iter()
        .filter_map(|e| {
            e.label
                .as_ref()
                .map(|l| (l.clone(), (e.threshold_vbytes, e.all_vbytes)))
        })
        .collect();
    let min_2_of_3_vbytes = estimate
        .exits
        .iter()
        .map(|e| e.threshold_vbytes)
        .min()
        .context("missing exits")?;
    let max_2_of_3_vbytes = estimate
        .exits
        .iter()
        .map(|e| e.threshold_vbytes)
        .max()
        .context("missing exits")?;
    let min_3_of_3_vbytes = estimate
        .exits
        .iter()
        .map(|e| e.all_vbytes)
        .min()
        .context("missing exits")?;
    let max_3_of_3_vbytes = estimate
        .exits
        .iter()
        .map(|e| e.all_vbytes)
        .max()
        .context("missing exits")?;
    Ok(ContractSetup {
        ready,
        frame,
        oracle_keys,
        estimate_offer_bytes: estimate.offer_bytes,
        estimate_accept_bytes: estimate.accept_bytes,
        estimate_archive_bytes: estimate.archive_bytes,
        exit_estimates,
        min_2_of_3_vbytes,
        max_2_of_3_vbytes,
        min_3_of_3_vbytes,
        max_3_of_3_vbytes,
    })
}

fn oracle_announcement(ready: &VerifiedContract, i: usize) -> &hdk::oracle::Announcement {
    ready
        .offer()
        .oracles()
        .nth(i)
        .expect("oracle index in range")
        .1
}

struct TempDir(PathBuf);

impl TempDir {
    fn new(prefix: &str) -> Result<Self> {
        let path = std::env::temp_dir().join(format!("{prefix}-{:016x}", getrandom::u64()?));
        fs::create_dir(&path)?;
        Ok(Self(path))
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn verify_all_65536_prices(
    schedule: &Schedule,
    band_menu: &BTreeMap<String, Vec<TxOut>>,
    numeric_menu: &BTreeMap<String, Vec<TxOut>>,
) -> Result<()> {
    for price in 0..PRICE_COUNT {
        let band_label = schedule.label_for(price)?;
        let band_outputs = band_menu
            .get(&band_label)
            .context("missing band menu entry")?;
        let binary = format!("{price:016b}");
        let numeric_outputs = numeric_menu
            .iter()
            .find(|(prefix, _)| binary.starts_with(prefix.as_str()))
            .map(|(_, outs)| outs)
            .context("missing numeric prefix")?;
        ensure!(
            band_outputs == numeric_outputs,
            "payout mismatch at price {price}"
        );
    }
    Ok(())
}

#[derive(Serialize)]
struct ComparisonCase {
    case_id: &'static str,
    prices: [u64; 3],
    numeric_status: &'static str,
    bands_status: &'static str,
    numeric_outcome: Option<String>,
    bands_outcome: Option<String>,
    bands_oracles: Vec<usize>,
    outputs_match: bool,
}

fn run_price_comparison(
    work: &Path,
    case_id: &'static str,
    prices: [u64; 3],
    schedule: &Schedule,
    external_event: &Digest,
    band_setup: &ContractSetup,
    numeric_setup: &ContractSetup,
) -> Result<(ComparisonCase, Option<Transaction>, Collector)> {
    let numeric_event = numeric_setup.ready.offer().terms.event_id;
    let mut num_collector = numeric_setup.ready.collector();
    for (i, price) in prices.into_iter().enumerate() {
        let obs = numeric::decide(
            &work.join(format!("{case_id}-num-{i}")),
            &numeric_setup.oracle_keys[i],
            &numeric_event,
            BITS,
            price,
            oracle_announcement(&numeric_setup.ready, i),
        )?;
        num_collector.record_numeric(i, obs)?;
    }
    let mut band_collector = band_setup.ready.collector();
    for (i, price) in prices.into_iter().enumerate() {
        let vote = bands::decide(
            &work.join(format!("{case_id}-band-{i}")),
            &band_setup.oracle_keys[i],
            external_event,
            schedule,
            price,
            oracle_announcement(&band_setup.ready, i),
        )?;
        band_collector.record_named(i, &vote.label, vote.opening)?;
    }

    let (numeric_status, numeric_outcome, num_tx) = match num_collector.status() {
        Status::Ready(sel) => {
            let tx = sel.receipt.settle(&numeric_setup.ready)?;
            ("ready", Some(sel.outcome), Some(tx))
        }
        Status::Pending { .. } => ("pending", None, None),
        Status::Unreachable { pending_oracles } => {
            ensure!(pending_oracles.is_empty(), "expected no pending oracles");
            ("unreachable", None, None)
        }
        Status::Competing { .. } => ("competing", None, None),
    };
    let (bands_status, bands_outcome, bands_oracles, band_tx) = match band_collector.status() {
        Status::Ready(sel) => {
            let tx = sel.receipt.settle(&band_setup.ready)?;
            ("ready", Some(sel.outcome), sel.selected_oracles, Some(tx))
        }
        Status::Pending { .. } => ("pending", None, Vec::new(), None),
        Status::Unreachable { pending_oracles } => {
            ensure!(pending_oracles.is_empty(), "expected no pending oracles");
            ("unreachable", None, Vec::new(), None)
        }
        Status::Competing { .. } => ("competing", None, Vec::new(), None),
    };
    let outputs_match = match (&num_tx, &band_tx) {
        (Some(nt), Some(bt)) => nt.output == bt.output,
        _ => false,
    };
    Ok((
        ComparisonCase {
            case_id,
            prices,
            numeric_status,
            bands_status,
            numeric_outcome,
            bands_outcome,
            bands_oracles,
            outputs_match,
        },
        band_tx,
        band_collector,
    ))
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
struct NodePrompt {
    funding_script: String,
    funding_amount: u64,
}

#[derive(Deserialize)]
struct NodeReply {
    funding_outpoint: OutPoint,
}

#[derive(Serialize)]
struct SubsetReport {
    oracles: Vec<usize>,
    oracles_label: String,
    vote_count: usize,
    estimate_vbytes: usize,
    vsize: usize,
    weight: u64,
    txid: String,
    wtxid: String,
    signed_sha256: String,
    ready_tx_hex: String,
    receipt: Receipt,
}

#[derive(Serialize)]
struct BandReport {
    name: &'static str,
    label: String,
    start: u64,
    through: u64,
    prices: [u64; 3],
    outputs: Vec<OutputSpec>,
    claim_bytes: usize,
    claim_sha256: String,
    claim_hex: String,
    insufficient_receipt: Receipt,
    subsets: Vec<SubsetReport>,
}

#[derive(Serialize)]
struct NegativeTxReport {
    case_id: &'static str,
    description: &'static str,
    sdk_rejected: bool,
    tx_hex: String,
}

#[derive(Serialize)]
struct NodeProfileReport {
    profile: &'static str,
    bits: u8,
    threshold: usize,
    oracle_count: usize,
    offer_id: String,
    event_id: String,
    external_event: String,
    locked_sats: u64,
    exit_fee_sats: u64,
    net_payout_sats: u64,
    archive_bytes: usize,
    estimated_archive_bytes: usize,
    numeric_archive_bytes: usize,
    bands_exits: usize,
    numeric_exits: usize,
    funding_txid: String,
    funding_vsize: usize,
    funding_hex: String,
    collateral_script_hex: String,
    archive_hdk_hex: String,
    comparisons: Vec<ComparisonCase>,
    boundary_tiebreak_oracles: Vec<usize>,
    changed_schedule_replay_rejected: bool,
    bands: Vec<BandReport>,
    negative_txs: Vec<NegativeTxReport>,
}

#[derive(Deserialize)]
struct RedeemClaimRequest {
    claim_hex: String,
    claim_sha256: String,
    funding_outpoint: OutPoint,
    collateral_sats: u64,
    collateral_script_hex: String,
    receipt: Receipt,
}

#[derive(Serialize)]
struct RedeemClaimResponse {
    offer_id: String,
    event_id: String,
    label: String,
    threshold: usize,
    fee_sats: u64,
    txid: String,
    wtxid: String,
    vsize: usize,
    weight: u64,
    tx_hex: String,
    outputs: Vec<OutputSpec>,
}

/// Standalone recipient settlement using ONLY `hdk::contract::claim::Claim`.
/// Receives no archive, no payer/borrower key, no lender key, and no other outcomes.
fn redeem_claim_from_stdin() -> Result<()> {
    let mut input = String::new();
    io::stdin().read_to_string(&mut input)?;
    let req: RedeemClaimRequest = serde_json::from_str(&input)?;
    let claim_bytes = hex::decode(&req.claim_hex).context("decode claim_hex")?;
    let approved = decode_digest(&req.claim_sha256, "claim_sha256")?;
    let coin = TxOut {
        value: Amount::from_sat(req.collateral_sats),
        script_pubkey: ScriptBuf::from_bytes(hex::decode(&req.collateral_script_hex)?),
    };
    let claim = Claim::open(&claim_bytes, approved, req.funding_outpoint, &coin)?;
    cli::target()?.check_profile(claim.profile())?;
    let tx = claim.settle(&req.receipt)?;
    ensure!(
        tx.output == claim.transaction().output,
        "settled outputs differ from unsigned claim transaction"
    );
    let response = RedeemClaimResponse {
        offer_id: hex::encode(claim.offer_id()),
        event_id: hex::encode(claim.event_id()),
        label: claim.label().to_owned(),
        threshold: claim.threshold(),
        fee_sats: claim.fee_sats(),
        txid: tx.compute_txid().to_string(),
        wtxid: tx.compute_wtxid().to_string(),
        vsize: tx.vsize(),
        weight: tx.weight().to_wu(),
        tx_hex: serialize_hex(&tx),
        outputs: tx.output.iter().map(OutputSpec::from_txout).collect(),
    };
    println!("{}", serde_json::to_string(&response)?);
    Ok(())
}

#[derive(Deserialize)]
struct VerifyMinedRequest {
    archive_hdk_hex: String,
    offer_id: String,
    external_event: String,
    funding_outpoint: OutPoint,
    collateral_sats: u64,
    collateral_script_hex: String,
    mined_tx_hex: String,
}

#[derive(Serialize)]
struct VerifyMinedResponse {
    label: String,
    first: u64,
    last: u64,
    oracles: Vec<usize>,
    txid: String,
    wtxid: String,
    vsize: usize,
    weight: u64,
    signed_sha256: String,
    outputs: Vec<OutputSpec>,
}

fn verify_mined_from_stdin() -> Result<()> {
    let mut input = String::new();
    io::stdin().read_to_string(&mut input)?;
    let req: VerifyMinedRequest = serde_json::from_str(&input)?;
    let archive_bytes = hex::decode(&req.archive_hdk_hex).context("decode archive_hdk_hex")?;
    let offer_id = decode_digest(&req.offer_id, "offer_id")?;
    let external_event = decode_digest(&req.external_event, "external_event")?;
    let collateral = TxOut {
        value: Amount::from_sat(req.collateral_sats),
        script_pubkey: ScriptBuf::from_bytes(hex::decode(&req.collateral_script_hex)?),
    };
    let schedule = Schedule::new(BITS, &ENDS)?;
    let ready = VerifiedContract::restore_pinned(
        &archive_bytes,
        offer_id,
        req.funding_outpoint,
        &collateral,
    )?
    .for_target(cli::target()?)?;
    schedule.verify_offer(&external_event, ready.offer())?;
    let tx: Transaction = deserialize_hex(&req.mined_tx_hex).context("decode mined_tx_hex")?;
    let Spend::Outcome { label, oracles } = ready.identify_spend(&tx, None)? else {
        bail!("expected Spend::Outcome for banded exit");
    };
    let range = schedule
        .range_for_label(&label)
        .context("label not in band schedule")?;
    let raw = serialize(&tx);
    let response = VerifyMinedResponse {
        label,
        first: range.first,
        last: range.last,
        oracles,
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

fn run_node_profile(profile: Profile) -> Result<NodeProfileReport> {
    let work = TempDir::new(&format!("hdk-bands-node-{}", profile_name(profile)))?;
    let schedule = Schedule::new(BITS, &ENDS)?;
    let external_event = external_event_digest(&fresh_bytes()?);
    let band_event_id = schedule.event_id(&external_event);

    let wallet_primary = StatelessKey::fresh()?;
    let wallet_backup = StatelessKey::fresh()?;
    let wallet_script = p2mr::payout(
        profile,
        wallet_primary.public_key(),
        wallet_backup.public_key(),
    )?;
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

    let liquidator = payout_script(profile)?;
    let borrower = payout_script(profile)?;
    ensure!(
        liquidator != borrower && liquidator != wallet_script && borrower != wallet_script,
        "payout and wallet scripts must be distinct"
    );
    let payouts = price_sweep_payouts(&liquidator, &borrower);
    let numeric_bands = build_numeric_bands(&payouts);
    ensure!(
        Schedule::from_numeric(BITS, &numeric_bands)? == schedule,
        "Schedule::from_numeric mismatch"
    );
    let band_menu = schedule.payouts(&payouts)?;
    let numeric_menu = numeric::payouts(BITS, &numeric_bands)?;
    verify_all_65536_prices(&schedule, &band_menu, &numeric_menu)?;

    let funding_plan = Funding {
        inputs: vec![Reserve {
            outpoint: reply.funding_outpoint,
            output: tx_out(WALLET_COIN_SATS, &wallet_script),
        }],
        change: vec![tx_out(WALLET_CHANGE_SATS, &wallet_script)],
        fee_sats: FUNDING_FEE_SATS,
    };
    let band_setup = build_contract(
        profile,
        band_event_id,
        band_menu,
        None,
        Some((&schedule, &external_event)),
        Some((reply.funding_outpoint, funding_plan)),
    )?;
    let numeric_setup = build_contract(
        profile,
        fresh_bytes()?,
        numeric_menu,
        Some(BITS),
        None,
        None,
    )?;

    let mut funding_psbt = band_setup.ready.create_funding_psbt()?;
    band_setup.ready.sign_payout_input(
        &mut funding_psbt,
        0,
        profile,
        &wallet_primary,
        wallet_backup.public_key(),
    )?;
    let funding_tx = band_setup.ready.finalize_funding(&funding_psbt, &[])?;
    ensure!(
        funding_tx.compute_txid() == band_setup.ready.outpoint().txid
            && funding_tx.output[0] == *band_setup.ready.collateral(),
        "finalized funding transaction mismatch"
    );

    // Compare equal prices, honest same-band/different-prefix 16383/16384/18432, and 3-way split.
    let (eq_case, _, _) = run_price_comparison(
        work.path(),
        "equal_prices",
        EQUAL_PRICES,
        &schedule,
        &external_event,
        &band_setup,
        &numeric_setup,
    )?;
    ensure!(
        eq_case.numeric_status == "ready"
            && eq_case.bands_status == "ready"
            && eq_case.outputs_match,
        "equal prices should reach VerifiedContract with identical payouts in both modes"
    );

    let (inband_case, _, _) = run_price_comparison(
        work.path(),
        "same_band_diff_prefix",
        INBAND_DIFF_PREFIX_PRICES,
        &schedule,
        &external_event,
        &band_setup,
        &numeric_setup,
    )?;
    ensure!(
        inband_case.numeric_status == "unreachable" && inband_case.bands_status == "ready",
        "16383/16384/18432 must be Unreachable in numeric and VerifiedContract in bands"
    );

    let (split_case, _, _) = run_price_comparison(
        work.path(),
        "three_way_split",
        THREE_WAY_SPLIT_PRICES,
        &schedule,
        &external_event,
        &band_setup,
        &numeric_setup,
    )?;
    ensure!(
        split_case.numeric_status == "unreachable" && split_case.bands_status == "unreachable",
        "true 3-way split must be Unreachable in both modes"
    );

    // Economic boundary straddle (19,999 vs 20,000 -> Pending; +24,999 -> VerifiedContract margin_70_30 [1,2]).
    let mut boundary_collector = band_setup.ready.collector();
    for (i, price) in [19_999u64, 20_000].into_iter().enumerate() {
        let vote = bands::decide(
            &work.path().join(format!("boundary-{i}")),
            &band_setup.oracle_keys[i],
            &external_event,
            &schedule,
            price,
            oracle_announcement(&band_setup.ready, i),
        )?;
        boundary_collector.record_named(i, &vote.label, vote.opening)?;
    }
    ensure!(matches!(
        boundary_collector.status(),
        Status::Pending {
            needed: 1,
            ref pending_oracles
        } if pending_oracles == &[2]
    ));
    let v2 = bands::decide(
        &work.path().join("boundary-2"),
        &band_setup.oracle_keys[2],
        &external_event,
        &schedule,
        24_999,
        oracle_announcement(&band_setup.ready, 2),
    )?;
    boundary_collector.record_named(2, &v2.label, v2.opening)?;
    let Status::Ready(boundary_sel) = boundary_collector.status() else {
        bail!("expected VerifiedContract after boundary tie-break");
    };
    ensure!(
        boundary_sel.outcome == schedule.label(1).unwrap()
            && boundary_sel.selected_oracles == [1, 2],
        "unexpected boundary tie-break outcome"
    );

    // Generate all 4 bands, their standalone Claims, and all 4 valid oracle subsets (3 pairs + 3-of-3).
    let mut band_reports = Vec::with_capacity(4);
    let mut sell_openings = Vec::new();
    let mut sell_base_tx: Option<Transaction> = None;
    for idx in 0..4 {
        let label = schedule.label(idx).context("missing band label")?;
        let range = schedule.range(idx).context("missing band range")?;
        let prices = BAND_PRICES[idx];
        let mut openings = Vec::with_capacity(3);
        let mut collector = band_setup.ready.collector();
        for (o, price) in prices.into_iter().enumerate() {
            let dir = work.path().join(format!("band-{idx}-oracle-{o}"));
            let vote = bands::decide(
                &dir,
                &band_setup.oracle_keys[o],
                &external_event,
                &schedule,
                price,
                oracle_announcement(&band_setup.ready, o),
            )?;
            ensure!(vote.label == label, "unexpected band label");
            if idx == 0 && o == 0 {
                // Verify durable single-decision idempotency (same band) and conflict rejection.
                let retry = bands::decide(
                    &dir,
                    &band_setup.oracle_keys[o],
                    &external_event,
                    &schedule,
                    19_999,
                    oracle_announcement(&band_setup.ready, o),
                )?;
                ensure!(retry == vote, "in-band retry must be idempotent");
                ensure!(
                    bands::decide(
                        &dir,
                        &band_setup.oracle_keys[o],
                        &external_event,
                        &schedule,
                        20_000,
                        oracle_announcement(&band_setup.ready, o),
                    )
                    .is_err(),
                    "cross-band retry must be rejected"
                );
            }
            ensure!(matches!(
                collector.record_named(o, &vote.label, vote.opening)?,
                Delivery::Accepted { ref outcome } if outcome == &label
            ));
            openings.push(vote);
        }
        let Status::Ready(col_sel) = collector.status() else {
            bail!("expected VerifiedContract collector for band {label}");
        };
        ensure!(col_sel.outcome == label && col_sel.selected_oracles == [0, 1]);

        let claim = band_setup.ready.claim(&label)?;
        let claim_bytes = claim.encode();
        let claim_sha256 = hex::encode(claim.sha256());
        let (threshold_vb, all_vb) = band_setup.exit_estimates[&label];

        let mut subsets = Vec::with_capacity(VOTE_SUBSETS.len());
        for &subset in &VOTE_SUBSETS {
            let votes: Vec<(usize, Digest)> =
                subset.iter().map(|&o| (o, openings[o].opening)).collect();
            let receipt = Receipt::Quorum {
                label: label.clone(),
                votes,
            };
            let tx = receipt.settle(&band_setup.ready)?;
            let expected_vb = if subset.len() == 2 {
                threshold_vb
            } else {
                all_vb
            };
            ensure!(
                tx.vsize() == expected_vb,
                "vsize mismatch for {label} {subset:?}"
            );
            ensure!(
                tx.output == payouts[idx],
                "payout mismatch for {label} {subset:?}"
            );
            if subset == [0, 1] {
                let col_tx = col_sel.receipt.settle(&band_setup.ready)?;
                ensure!(
                    serialize(&col_tx) == serialize(&tx),
                    "collector receipt diverged from 0+1 quorum receipt"
                );
                if idx == 0 {
                    sell_base_tx = Some(tx.clone());
                }
            }
            let raw = serialize(&tx);
            subsets.push(SubsetReport {
                oracles: subset.to_vec(),
                oracles_label: subset_label(subset),
                vote_count: subset.len(),
                estimate_vbytes: expected_vb,
                vsize: tx.vsize(),
                weight: tx.weight().to_wu(),
                txid: tx.compute_txid().to_string(),
                wtxid: tx.compute_wtxid().to_string(),
                signed_sha256: sha256_hex(&raw),
                ready_tx_hex: hex::encode(&raw),
                receipt,
            });
        }
        let insufficient_receipt = Receipt::Quorum {
            label: label.clone(),
            votes: vec![(0, openings[0].opening)],
        };
        if idx == 0 {
            sell_openings = openings;
        }
        band_reports.push(BandReport {
            name: BAND_NAMES[idx],
            label,
            start: range.first,
            through: range.last,
            prices,
            outputs: payouts[idx].iter().map(OutputSpec::from_txout).collect(),
            claim_bytes: claim_bytes.len(),
            claim_sha256,
            claim_hex: hex::encode(&claim_bytes),
            insufficient_receipt,
            subsets,
        });
    }

    // Replay rejection across a changed schedule sharing range 0..=19,999.
    let shifted_schedule = Schedule::new(BITS, &[19_999, 25_000, 30_000, 65_535])?;
    let shifted_menu = shifted_schedule.payouts(&payouts)?;
    let shifted_setup = build_contract(
        profile,
        shifted_schedule.event_id(&external_event),
        shifted_menu,
        None,
        Some((&shifted_schedule, &external_event)),
        None,
    )?;
    let mut shifted_collector = shifted_setup.ready.collector();
    let replay_rejected = shifted_collector
        .record_named(0, &sell_openings[0].label, sell_openings[0].opening)
        .is_err()
        && shifted_setup
            .ready
            .settle_quorum(
                &sell_openings[0].label,
                &[(0, sell_openings[0].opening), (1, sell_openings[1].opening)],
            )
            .is_err();
    ensure!(replay_rejected, "changed-schedule replay must be rejected");

    // Two raw witness negatives on the sell leaf for bitcoind script rejection.
    let base_tx = sell_base_tx.context("missing sell base tx")?;
    let w_len = base_tx.input[0].witness.len();
    ensure!(
        w_len == 7,
        "expected 7 witness items on 3-oracle named leaf"
    );
    let neg_insufficient = replace_witness_items(&base_tx, |items| {
        items[w_len - 4].clear();
    });
    let neg_tampered = replace_witness_items(&base_tx, |items| {
        items[w_len - 3][0] ^= 0x01;
    });
    ensure!(
        band_setup
            .ready
            .identify_spend(&neg_insufficient, None)
            .is_err()
    );
    ensure!(
        band_setup
            .ready
            .identify_spend(&neg_tampered, None)
            .is_err()
    );
    let negative_txs = vec![
        NegativeTxReport {
            case_id: "insufficient_1_of_3",
            description: "only oracle 0 opening supplied on 2-of-3 named band leaf",
            sdk_rejected: true,
            tx_hex: serialize_hex(&neg_insufficient),
        },
        NegativeTxReport {
            case_id: "tampered_preimage",
            description: "1 bit flipped in oracle 0 opening leaving only 1 valid oracle",
            sdk_rejected: true,
            tx_hex: serialize_hex(&neg_tampered),
        },
    ];

    Ok(NodeProfileReport {
        profile: profile_name(profile),
        bits: BITS,
        threshold: 2,
        oracle_count: 3,
        offer_id: hex::encode(band_setup.ready.id()),
        event_id: hex::encode(band_event_id),
        external_event: hex::encode(external_event),
        locked_sats: LOCKED_SATS,
        exit_fee_sats: EXIT_FEE_SATS,
        net_payout_sats: NET_PAYOUT_SATS,
        archive_bytes: band_setup.frame.len(),
        estimated_archive_bytes: band_setup.estimate_archive_bytes,
        numeric_archive_bytes: numeric_setup.frame.len(),
        bands_exits: band_setup.ready.offer().terms.outcomes.len(),
        numeric_exits: numeric_setup.ready.offer().terms.outcomes.len(),
        funding_txid: funding_tx.compute_txid().to_string(),
        funding_vsize: funding_tx.vsize(),
        funding_hex: serialize_hex(&funding_tx),
        collateral_script_hex: hex::encode(band_setup.ready.collateral().script_pubkey.as_bytes()),
        archive_hdk_hex: hex::encode(&band_setup.frame),
        comparisons: vec![eq_case, inband_case, split_case],
        boundary_tiebreak_oracles: boundary_sel.selected_oracles,
        changed_schedule_replay_rejected: replay_rejected,
        bands: band_reports,
        negative_txs,
    })
}

fn run_offline() -> Result<()> {
    let work = TempDir::new("hdk-bands-example")?;
    let schedule = Schedule::new(BITS, &ENDS)?;
    let external_event = external_event_digest(&fresh_bytes()?);
    let band_event_id = schedule.event_id(&external_event);

    println!("HDK bands vs numeric comparison (16-bit, 2-of-3, 4-band PRICE-SWEEP.md schedule)");
    println!(
        "Band schedule labels ({}): {:?}",
        schedule.len(),
        schedule.labels()
    );

    let compare = |profile| -> Result<_> {
        let liquidator = payout_script(profile)?;
        let borrower = payout_script(profile)?;
        let payouts = price_sweep_payouts(&liquidator, &borrower);
        let numeric_bands = build_numeric_bands(&payouts);
        ensure!(
            Schedule::from_numeric(BITS, &numeric_bands)? == schedule,
            "Schedule::from_numeric mismatch"
        );

        let band_menu = schedule.payouts(&payouts)?;
        let numeric_menu = numeric::payouts(BITS, &numeric_bands)?;
        verify_all_65536_prices(&schedule, &band_menu, &numeric_menu)?;

        let band_setup = build_contract(
            profile,
            band_event_id,
            band_menu,
            None,
            Some((&schedule, &external_event)),
            None,
        )?;
        let numeric_setup = build_contract(
            profile,
            fresh_bytes()?,
            numeric_menu,
            Some(BITS),
            None,
            None,
        )?;

        println!(
            "{:>9} | bands:   {:>2} exits ({:>2} P2MR leaves), offer {:>6} B, accept {:>6} B, archive {:>7} B, 2-of-3 {}..={} vB, 3-of-3 {}..={} vB",
            profile_name(profile),
            band_setup.ready.offer().terms.outcomes.len(),
            band_setup.ready.offer().terms.outcomes.len() + 1,
            band_setup.estimate_offer_bytes,
            band_setup.estimate_accept_bytes,
            band_setup.estimate_archive_bytes,
            band_setup.min_2_of_3_vbytes,
            band_setup.max_2_of_3_vbytes,
            band_setup.min_3_of_3_vbytes,
            band_setup.max_3_of_3_vbytes,
        );
        println!(
            "{:>9} | numeric: {:>2} exits ({:>2} P2MR leaves), offer {:>6} B, accept {:>6} B, archive {:>7} B, 2-of-3 {}..={} vB, 3-of-3 {}..={} vB",
            profile_name(profile),
            numeric_setup.ready.offer().terms.outcomes.len(),
            numeric_setup.ready.offer().terms.outcomes.len() + 1,
            numeric_setup.estimate_offer_bytes,
            numeric_setup.estimate_accept_bytes,
            numeric_setup.estimate_archive_bytes,
            numeric_setup.min_2_of_3_vbytes,
            numeric_setup.max_2_of_3_vbytes,
            numeric_setup.min_3_of_3_vbytes,
            numeric_setup.max_3_of_3_vbytes,
        );

        Ok((band_setup, numeric_setup))
    };
    if cli::target()? == Target::Shrincsnet {
        compare(Profile::Typed)?;
    }
    let profile = Profile::HashCover;
    let (band_setup, numeric_setup) = compare(profile)?;

    println!(
        "Verified all {PRICE_COUNT} prices (0..=65,535): 100% payout parity with numeric::payouts."
    );

    // 0. Equal prices (35,000 / 35,000 / 35,000): both numeric and bands reach VerifiedContract with identical payouts.
    let (eq_case, eq_tx, _) = run_price_comparison(
        work.path(),
        "equal_prices",
        EQUAL_PRICES,
        &schedule,
        &external_event,
        &band_setup,
        &numeric_setup,
    )?;
    ensure!(
        eq_case.numeric_status == "ready"
            && eq_case.bands_status == "ready"
            && eq_case.outputs_match,
        "equal prices should reach VerifiedContract with matching payouts in both modes"
    );
    println!(
        "0. Equal prices (35,000 / 35,000 / 35,000): numeric=Ready({:?}), bands=Ready({:?}, oracles={:?}, {} vB)",
        eq_case.numeric_outcome.as_deref().unwrap_or(""),
        eq_case.bands_outcome.as_deref().unwrap_or(""),
        eq_case.bands_oracles,
        eq_tx.context("missing eq tx")?.vsize(),
    );

    // 1. Real 2-of-3 disagreement resolved inside one band (16,383 / 16,384 / 18,432 all in sell).
    let (inband_case, inband_tx, band_collector) = run_price_comparison(
        work.path(),
        "same_band_diff_prefix",
        INBAND_DIFF_PREFIX_PRICES,
        &schedule,
        &external_event,
        &band_setup,
        &numeric_setup,
    )?;
    ensure!(
        inband_case.numeric_status == "unreachable" && inband_case.bands_status == "ready",
        "numeric should hit Unreachable and bands VerifiedContract on 16,383 / 16,384 / 18,432"
    );
    let Status::Ready(selection) = band_collector.status() else {
        bail!("expected VerifiedContract in bands mode for 16,383 / 16,384 / 18,432");
    };
    let settled = inband_tx.context("missing inband settled tx")?;
    let spend = band_setup.ready.identify_spend(&settled, None)?;
    ensure!(
        matches!(
            spend,
            Spend::Outcome { ref label, ref oracles }
                if schedule.range_for_label(label) == Some(Range { first: 0, last: 19_999 })
                && oracles == &[0, 1]
        ),
        "unexpected spend classification: {spend:?}"
    );
    println!(
        "1. In-band disagreement (16,383 / 16,384 / 18,432): numeric=Unreachable, bands=Ready({:?}, oracles={:?}, {} vB)",
        selection.outcome,
        selection.selected_oracles,
        settled.vsize(),
    );

    // 2. Snapshot + restore + settlement parity.
    let snapshot_json = band_collector.export_json()?;
    let restored_ready = VerifiedContract::restore_pinned(
        &band_setup.frame,
        band_setup.ready.id(),
        band_setup.ready.outpoint(),
        band_setup.ready.collateral(),
    )?;
    let restored_collector = Collector::import_json(&restored_ready, &snapshot_json)?;
    let Status::Ready(restored_selection) = restored_collector.status() else {
        bail!("expected VerifiedContract after snapshot import");
    };
    ensure!(
        restored_selection == selection,
        "selection mismatch after snapshot"
    );
    let restored_tx = restored_selection.receipt.settle(&restored_ready)?;
    ensure!(
        serialize(&restored_tx) == serialize(&settled),
        "settled bytes differ after snapshot restore"
    );
    println!(
        "2. Snapshot + restore parity: snapshot={} B, byte-identical settled exit ({} B)",
        snapshot_json.len(),
        serialize(&restored_tx).len(),
    );

    // 3. True economic boundary disagreement (19,999 vs 20,000, resolved by oracle 2 at 24,999).
    let mut boundary_collector = band_setup.ready.collector();
    let v0 = bands::decide(
        &work.path().join("boundary-0"),
        &band_setup.oracle_keys[0],
        &external_event,
        &schedule,
        19_999,
        oracle_announcement(&band_setup.ready, 0),
    )?;
    let v1 = bands::decide(
        &work.path().join("boundary-1"),
        &band_setup.oracle_keys[1],
        &external_event,
        &schedule,
        20_000,
        oracle_announcement(&band_setup.ready, 1),
    )?;
    boundary_collector.record_named(0, &v0.label, v0.opening)?;
    boundary_collector.record_named(1, &v1.label, v1.opening)?;
    ensure!(matches!(
        boundary_collector.status(),
        Status::Pending {
            needed: 1,
            ref pending_oracles
        } if pending_oracles == &[2]
    ));
    let v2 = bands::decide(
        &work.path().join("boundary-2"),
        &band_setup.oracle_keys[2],
        &external_event,
        &schedule,
        24_999,
        oracle_announcement(&band_setup.ready, 2),
    )?;
    boundary_collector.record_named(2, &v2.label, v2.opening)?;
    let Status::Ready(boundary_sel) = boundary_collector.status() else {
        bail!("expected VerifiedContract after oracle 2 resolved boundary straddle");
    };
    ensure!(
        schedule.range_for_label(&boundary_sel.outcome)
            == Some(Range {
                first: 20_000,
                last: 24_999,
            })
            && boundary_sel.selected_oracles == [1, 2],
        "unexpected boundary resolution"
    );
    println!(
        "3. Economic boundary (19,999 vs 20,000 -> Pending; +24,999 -> VerifiedContract {:?}, oracles={:?})",
        boundary_sel.outcome, boundary_sel.selected_oracles,
    );

    // 4. True 3-way economic split (19,999 / 20,000 / 25,000 -> Unreachable in both numeric and bands).
    let (split_case, _, _) = run_price_comparison(
        work.path(),
        "three_way_split",
        THREE_WAY_SPLIT_PRICES,
        &schedule,
        &external_event,
        &band_setup,
        &numeric_setup,
    )?;
    ensure!(
        split_case.numeric_status == "unreachable" && split_case.bands_status == "unreachable",
        "3-way split must be Unreachable in both modes"
    );
    println!(
        "4. 3-way economic split (19,999 / 20,000 / 25,000): numeric=Unreachable, bands=Unreachable as expected."
    );

    // 5. Replay across a changed schedule (same external_event, same first range 0..=19,999).
    let sell_openings: Vec<_> = INBAND_DIFF_PREFIX_PRICES
        .into_iter()
        .enumerate()
        .map(|(i, price)| {
            bands::decide(
                &work.path().join(format!("replay-src-{i}")),
                &band_setup.oracle_keys[i],
                &external_event,
                &schedule,
                price,
                oracle_announcement(&band_setup.ready, i),
            )
        })
        .collect::<Result<Vec<_>>>()?;
    let shifted_schedule = Schedule::new(BITS, &[19_999, 25_000, 30_000, 65_535])?;
    ensure!(
        shifted_schedule.event_id(&external_event) != band_event_id,
        "changed schedule must derive a distinct event_id"
    );
    ensure!(
        shifted_schedule.label(0) == schedule.label(0),
        "first range label is intentionally shared"
    );
    let liquidator = payout_script(profile)?;
    let borrower = payout_script(profile)?;
    let shifted_menu = shifted_schedule.payouts(&price_sweep_payouts(&liquidator, &borrower))?;
    let shifted_setup = build_contract(
        profile,
        shifted_schedule.event_id(&external_event),
        shifted_menu,
        None,
        Some((&shifted_schedule, &external_event)),
        None,
    )?;
    let mut shifted_collector = shifted_setup.ready.collector();
    ensure!(
        shifted_collector
            .record_named(0, &sell_openings[0].label, sell_openings[0].opening)
            .is_err(),
        "replayed opening from original schedule must be rejected"
    );
    ensure!(
        shifted_setup
            .ready
            .settle_quorum(
                &sell_openings[0].label,
                &[(0, sell_openings[0].opening), (1, sell_openings[1].opening)],
            )
            .is_err(),
        "replayed quorum from original schedule must be rejected"
    );
    println!(
        "5. Replay across changed schedule ([19,999, 25,000, 30,000, 65,535]): rejected on collector and settle_quorum."
    );

    // 6. One-outcome Claim parity across all 4 bands (payer/lender/archive absent).
    let mut claim_sizes = Vec::with_capacity(4);
    for (idx, prices) in BAND_PRICES.iter().enumerate() {
        let label = schedule.label(idx).context("missing label")?;
        let claim = band_setup.ready.claim(&label)?;
        let encoded = claim.encode();
        let pin = claim.sha256();
        let opened = Claim::open(
            &encoded,
            pin,
            band_setup.ready.outpoint(),
            band_setup.ready.collateral(),
        )?;
        let mut votes = Vec::with_capacity(2);
        for (o, &price) in prices.iter().enumerate().take(2) {
            let vote = bands::decide(
                &work.path().join(format!("claim-{idx}-{o}")),
                &band_setup.oracle_keys[o],
                &external_event,
                &schedule,
                price,
                oracle_announcement(&band_setup.ready, o),
            )?;
            votes.push((o, vote.opening));
        }
        let receipt = Receipt::Quorum { label, votes };
        let from_claim = opened.settle(&receipt)?;
        let from_ready = receipt.settle(&band_setup.ready)?;
        ensure!(
            serialize(&from_claim) == serialize(&from_ready),
            "Claim settlement bytes differed from VerifiedContract settlement"
        );
        claim_sizes.push(encoded.len());
    }
    println!(
        "6. One-outcome Claim parity across all 4 bands (payer/lender absent): claim bytes {:?} vs archive {} B, byte-identical to VerifiedContract.",
        claim_sizes,
        band_setup.frame.len(),
    );

    Ok(())
}

fn parse_profile(raw: &str) -> Result<Profile> {
    match raw {
        "typed" => Ok(Profile::Typed),
        "hashcover" => Ok(Profile::HashCover),
        other => bail!("unknown --profile {other:?} (expected typed or hashcover)"),
    }
}

fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.iter().any(|a| a == "--redeem-claim") {
        return redeem_claim_from_stdin();
    }
    if args.iter().any(|a| a == "--verify-mined") {
        return verify_mined_from_stdin();
    }
    if args.iter().any(|a| a == "--node") {
        let i = args
            .iter()
            .position(|a| a == "--profile")
            .context("--node requires --profile typed|hashcover")?;
        let raw = args
            .get(i + 1)
            .context("expected typed or hashcover after --profile")?;
        let profile = parse_profile(raw)?;
        cli::target()?.check_profile(profile)?;
        let report = run_node_profile(profile)?;
        println!("{}", serde_json::to_string(&report)?);
        return Ok(());
    }
    run_offline()
}
