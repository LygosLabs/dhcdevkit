//! Standalone experiment driver for CPFP fee sponsorship, rising targets,
//! parent txid immutability, recovery, and mempool policy limits on chains of
//! pre-signed DHC split transactions.
#![forbid(unsafe_code)]

mod chain;

use anyhow::{Context, Result, bail, ensure};
use bitcoin::{OutPoint, ScriptBuf, transaction};
use chain::{
    AnchorKindConfig, ChainSpec, DEFAULT_MIN_RELAY_KVB, KEYED_P2MR_ANCHOR_SATS, PackageReport,
    PreparedChain, SplitChain, SponsorGoal, SponsorKind, SponsorWallet, TxInfo, raw_p2mr_wallet,
};
use hdk::{
    contract::fees::{ANCHOR_DUST_SATS, FeeRate},
    p2mr::Profile,
};
use serde::Deserialize;
use serde_json::{Value, json};
use std::io::{self, Write};

const DEFAULT_LOT_SATS: u64 = 200_000;
const DEFAULT_REMAINDER_SATS: u64 = 1_000_000;
const DEFAULT_SPONSOR_SATS: u64 = 500_000;

fn parse_profile(s: &str) -> Result<Profile> {
    match s {
        "typed" => Ok(Profile::Typed),
        "hash-cover" | "hashcover" => Ok(Profile::HashCover),
        other => bail!("unknown profile '{other}' (expected 'typed' or 'hash-cover')"),
    }
}

fn parse_sponsor_kind(s: &str) -> Result<SponsorKind> {
    match s {
        "p2tr" => Ok(SponsorKind::P2tr),
        "p2mr" => Ok(SponsorKind::P2mr),
        other => bail!("unknown sponsor kind '{other}' (expected 'p2tr' or 'p2mr')"),
    }
}

fn exchange_json(prompt: Value) -> Result<String> {
    println!("{prompt}");
    io::stdout().flush()?;
    let mut line = String::new();
    io::stdin().read_line(&mut line)?;
    Ok(line)
}

#[derive(Deserialize)]
struct CoinsReply {
    funding: Vec<OutPoint>,
    sponsors: Vec<OutPoint>,
}

fn request_coins(
    funding_requests: &[(ScriptBuf, u64)],
    sponsor_requests: &[(ScriptBuf, u64)],
) -> Result<CoinsReply> {
    let funding_json: Vec<Value> = funding_requests
        .iter()
        .map(|(spk, sats)| json!({"script": hex::encode(spk.as_bytes()), "amount": sats}))
        .collect();
    let sponsor_json: Vec<Value> = sponsor_requests
        .iter()
        .map(|(spk, sats)| json!({"script": hex::encode(spk.as_bytes()), "amount": sats}))
        .collect();
    let line = exchange_json(json!({
        "funding": funding_json,
        "sponsors": sponsor_json,
    }))?;
    serde_json::from_str(&line).context("failed to parse funding reply JSON")
}

fn run_offline_self_check() -> Result<()> {
    let mut reports = Vec::new();
    for (name, profile) in [
        ("typed", Profile::Typed),
        ("hash-cover", Profile::HashCover),
    ] {
        let funding_outpoint: OutPoint =
            "1111111111111111111111111111111111111111111111111111111111111111:0".parse()?;
        let sponsor_op_1: OutPoint =
            "2222222222222222222222222222222222222222222222222222222222222222:0".parse()?;
        let sponsor_op_2: OutPoint =
            "3333333333333333333333333333333333333333333333333333333333333333:0".parse()?;
        let spec = ChainSpec {
            profile,
            steps: 2,
            tx_version: transaction::Version::TWO,
            anchor: AnchorKindConfig::P2a(ANCHOR_DUST_SATS),
            step_fees: vec![0, 0],
            lot_sats: DEFAULT_LOT_SATS,
            final_remainder_sats: DEFAULT_REMAINDER_SATS,
            stateless_splits: false,
        };
        let chain = SplitChain::build(funding_outpoint, &spec)?;
        let sponsor = SponsorWallet::fresh(SponsorKind::P2mr, profile)?;
        let rate_base = FeeRate::from_sat_per_kvb(DEFAULT_MIN_RELAY_KVB)?;
        let rate_15k = FeeRate::from_sat_per_vb(15)?;
        let rate_30k = FeeRate::from_sat_per_vb(30)?;

        let p1_base = chain.sponsor_step(
            0,
            &sponsor,
            sponsor_op_1,
            DEFAULT_SPONSOR_SATS,
            SponsorGoal::Rate(rate_base),
        )?;
        let p1_15k = chain.sponsor_step(
            0,
            &sponsor,
            sponsor_op_1,
            DEFAULT_SPONSOR_SATS,
            SponsorGoal::Rate(rate_15k),
        )?;
        let p1_30k = chain.sponsor_step(
            0,
            &sponsor,
            sponsor_op_1,
            DEFAULT_SPONSOR_SATS,
            SponsorGoal::Rate(rate_30k),
        )?;
        let p2_base = chain.sponsor_step(
            1,
            &sponsor,
            sponsor_op_2,
            DEFAULT_SPONSOR_SATS,
            SponsorGoal::Rate(rate_base),
        )?;
        ensure!(p1_base.metrics().excess_fee_sats == 0);
        ensure!(p1_15k.metrics().excess_fee_sats == 0);
        ensure!(p1_30k.metrics().excess_fee_sats == 0);
        ensure!(p2_base.metrics().excess_fee_sats == 0);
        ensure!(p1_base.parent().compute_txid() == p1_15k.parent().compute_txid());
        ensure!(p1_base.parent().compute_txid() == p1_30k.parent().compute_txid());
        ensure!(
            chain.steps[1].split_tx.input[0].previous_output.txid
                == p1_base.parent().compute_txid()
        );

        ensure!(chain.steps[0].repay_tx.compute_txid() != p1_base.parent().compute_txid());
        let alt_s1 = chain.build_changed_parent_s1(10_000)?;
        ensure!(alt_s1.compute_txid() != p1_base.parent().compute_txid());
        ensure!(alt_s1.output[0] == chain.steps[0].split_tx.output[0]);

        reports.push(json!({
            "profile": name,
            "s1_vsize": p1_base.metrics().parent_vsize,
            "s1_weight": p1_base.metrics().parent_weight,
            "s2_vsize": p2_base.metrics().parent_vsize,
            "s2_weight": p2_base.metrics().parent_weight,
            "p2mr_child_vsize": p1_base.metrics().child_vsize,
            "p2mr_child_weight": p1_base.metrics().child_weight,
            "base_pkg_fee_sats": p1_base.metrics().package_fee_sats,
            "bump_15k_pkg_fee_sats": p1_15k.metrics().package_fee_sats,
            "bump_30k_pkg_fee_sats": p1_30k.metrics().package_fee_sats,
            "changed_parent_breaks_txid": alt_s1.compute_txid() != p1_base.parent().compute_txid(),
        }));
    }
    println!("{}", serde_json::to_string_pretty(&reports)?);
    Ok(())
}

/// Scenario 1: 2-step 0-fee pre-signed split chain with 240-sat P2A anchors,
/// exact 1-sat boundary, multi-hop package rejections, and rising targets (5.123 -> 15 -> 30 sat/vB).
fn scenario_chain_rising(profile: Profile, sponsor_kind: SponsorKind) -> Result<Value> {
    let spec = ChainSpec {
        profile,
        steps: 2,
        tx_version: transaction::Version::TWO,
        anchor: AnchorKindConfig::P2a(ANCHOR_DUST_SATS),
        step_fees: vec![0, 0],
        lot_sats: DEFAULT_LOT_SATS,
        final_remainder_sats: DEFAULT_REMAINDER_SATS,
        stateless_splits: false,
    };
    let prepared = PreparedChain::prepare(&spec)?;
    let sponsor = SponsorWallet::fresh(sponsor_kind, profile)?;
    let joint_sponsor = SponsorWallet::fresh(SponsorKind::P2tr, profile)?;

    let funding_req = vec![(
        prepared.funding_output.script_pubkey.clone(),
        prepared.funding_output.value.to_sat(),
    )];
    let sponsor_req = vec![
        (sponsor.script().clone(), DEFAULT_SPONSOR_SATS),
        (sponsor.script().clone(), DEFAULT_SPONSOR_SATS),
        (joint_sponsor.script().clone(), DEFAULT_SPONSOR_SATS),
    ];
    let reply = request_coins(&funding_req, &sponsor_req)?;
    let chain = prepared.sign(reply.funding[0])?;

    let rate_base = FeeRate::from_sat_per_kvb(DEFAULT_MIN_RELAY_KVB)?;
    let rate_15k = FeeRate::from_sat_per_vb(15)?;
    let rate_30k = FeeRate::from_sat_per_vb(30)?;

    let p1_base = chain.sponsor_step(
        0,
        &sponsor,
        reply.sponsors[0],
        DEFAULT_SPONSOR_SATS,
        SponsorGoal::Rate(rate_base),
    )?;
    let p1_short = chain.sponsor_step(
        0,
        &sponsor,
        reply.sponsors[0],
        DEFAULT_SPONSOR_SATS,
        SponsorGoal::ExactPackageFee(p1_base.metrics().exact_target_fee_sats - 1),
    )?;
    // Insufficient RBF increment (+1 sat over base; fails incremental relay fee).
    let p1_bad_rbf = chain.sponsor_step(
        0,
        &sponsor,
        reply.sponsors[0],
        DEFAULT_SPONSOR_SATS,
        SponsorGoal::ExactPackageFee(p1_base.metrics().package_fee_sats + 1),
    )?;
    let p1_15k = chain.sponsor_step(
        0,
        &sponsor,
        reply.sponsors[0],
        DEFAULT_SPONSOR_SATS,
        SponsorGoal::Rate(rate_15k),
    )?;
    let p1_30k = chain.sponsor_step(
        0,
        &sponsor,
        reply.sponsors[0],
        DEFAULT_SPONSOR_SATS,
        SponsorGoal::Rate(rate_30k),
    )?;

    let p2_base = chain.sponsor_step(
        1,
        &sponsor,
        reply.sponsors[1],
        DEFAULT_SPONSOR_SATS,
        SponsorGoal::Rate(rate_base),
    )?;
    let p2_short = chain.sponsor_step(
        1,
        &sponsor,
        reply.sponsors[1],
        DEFAULT_SPONSOR_SATS,
        SponsorGoal::ExactPackageFee(p2_base.metrics().exact_target_fee_sats - 1),
    )?;
    let p2_15k = chain.sponsor_step(
        1,
        &sponsor,
        reply.sponsors[1],
        DEFAULT_SPONSOR_SATS,
        SponsorGoal::Rate(rate_15k),
    )?;
    let p2_30k = chain.sponsor_step(
        1,
        &sponsor,
        reply.sponsors[1],
        DEFAULT_SPONSOR_SATS,
        SponsorGoal::Rate(rate_30k),
    )?;

    // Single child spending BOTH S1's anchor AND S2's anchor (with generous fee) to test
    // Bitcoin Core's IsChildWithParentsTree rejection when parents depend on each other.
    let joint_child = chain.build_joint_anchor_child(
        &joint_sponsor,
        reply.sponsors[2],
        DEFAULT_SPONSOR_SATS,
        50_000,
    )?;

    Ok(json!({
        "s1_expected_continuing_sats": chain.steps[0].continuing_sats,
        "s1_expected_sold_sats": chain.steps[0].sold_sats,
        "s2_expected_remainder_sats": chain.steps[1].continuing_sats,
        "s2_expected_sold_sats": chain.steps[1].sold_sats,
        "p1_short": PackageReport::from_pkg(&p1_short, chain.steps[0].anchor_vout),
        "p1_base": PackageReport::from_pkg(&p1_base, chain.steps[0].anchor_vout),
        "p1_bad_rbf": PackageReport::from_pkg(&p1_bad_rbf, chain.steps[0].anchor_vout),
        "p1_15k": PackageReport::from_pkg(&p1_15k, chain.steps[0].anchor_vout),
        "p1_30k": PackageReport::from_pkg(&p1_30k, chain.steps[0].anchor_vout),
        "p2_short": PackageReport::from_pkg(&p2_short, chain.steps[1].anchor_vout),
        "p2_base": PackageReport::from_pkg(&p2_base, chain.steps[1].anchor_vout),
        "p2_15k": PackageReport::from_pkg(&p2_15k, chain.steps[1].anchor_vout),
        "p2_30k": PackageReport::from_pkg(&p2_30k, chain.steps[1].anchor_vout),
        "joint_anchor_child": TxInfo::from_tx(&joint_child),
    }))
}

/// Scenario 2: Single-descendant tip CPFP over a 2-step unconfirmed chain (`S1` low baseline
/// fee enters mempool alone; `S2` 0-fee + `C2` lifts all 3 txs `{S1, S2, C2}` to 15 -> 30 sat/vB).
fn scenario_tip_cpfp(profile: Profile, sponsor_kind: SponsorKind) -> Result<Value> {
    let spec = ChainSpec {
        profile,
        steps: 2,
        tx_version: transaction::Version::TWO,
        anchor: AnchorKindConfig::P2a(ANCHOR_DUST_SATS),
        step_fees: vec![3_000, 0],
        lot_sats: DEFAULT_LOT_SATS,
        final_remainder_sats: DEFAULT_REMAINDER_SATS,
        stateless_splits: false,
    };
    let prepared = PreparedChain::prepare(&spec)?;
    let sponsor = SponsorWallet::fresh(sponsor_kind, profile)?;
    let reply = request_coins(
        &[(
            prepared.funding_output.script_pubkey.clone(),
            prepared.funding_output.value.to_sat(),
        )],
        &[(sponsor.script().clone(), DEFAULT_SPONSOR_SATS)],
    )?;
    let chain = prepared.sign(reply.funding[0])?;

    let tip_15k = chain.sponsor_chain_tip(
        1,
        &sponsor,
        reply.sponsors[0],
        DEFAULT_SPONSOR_SATS,
        FeeRate::from_sat_per_vb(15)?,
    )?;
    let tip_30k = chain.sponsor_chain_tip(
        1,
        &sponsor,
        reply.sponsors[0],
        DEFAULT_SPONSOR_SATS,
        FeeRate::from_sat_per_vb(30)?,
    )?;

    Ok(json!({
        "s1": TxInfo::from_tx(&chain.steps[0].split_tx),
        "s1_fee_sats": chain.steps[0].baseline_fee_sats,
        "s1_expected_sold_sats": chain.steps[0].sold_sats,
        "s2_expected_remainder_sats": chain.steps[1].continuing_sats,
        "s2_expected_sold_sats": chain.steps[1].sold_sats,
        "tip_15k": {
            "package": PackageReport::from_pkg(&tip_15k.package, chain.steps[1].anchor_vout),
            "ancestor_count": tip_15k.ancestor_count,
            "chain_vsize": tip_15k.chain_vsize,
            "chain_fee_sats": tip_15k.chain_fee_sats,
            "target_feerate_kvb": tip_15k.target_feerate_kvb,
        },
        "tip_30k": {
            "package": PackageReport::from_pkg(&tip_30k.package, chain.steps[1].anchor_vout),
            "ancestor_count": tip_30k.ancestor_count,
            "chain_vsize": tip_30k.chain_vsize,
            "chain_fee_sats": tip_30k.chain_fee_sats,
            "target_feerate_kvb": tip_30k.target_feerate_kvb,
        },
    }))
}

/// Scenario 3: Fixed parent txid (CPFP preserves descendant `S2`) vs changed parent (`S1_alt`
/// direct RBF evicts `{S1, C1, S2, C2}`, breaks pre-signed `S2`, rejects rewritten outpoint
/// without re-signing, and requires cooperative recovery).
fn scenario_parent_replace(profile: Profile) -> Result<Value> {
    let spec = ChainSpec {
        profile,
        steps: 2,
        tx_version: transaction::Version::TWO,
        anchor: AnchorKindConfig::P2a(ANCHOR_DUST_SATS),
        step_fees: vec![3_000, 3_000],
        lot_sats: DEFAULT_LOT_SATS,
        final_remainder_sats: DEFAULT_REMAINDER_SATS,
        stateless_splits: false,
    };
    let prepared = PreparedChain::prepare(&spec)?;
    let sponsor = SponsorWallet::fresh(SponsorKind::P2tr, profile)?;
    let reply = request_coins(
        &[(
            prepared.funding_output.script_pubkey.clone(),
            prepared.funding_output.value.to_sat(),
        )],
        &[
            (sponsor.script().clone(), DEFAULT_SPONSOR_SATS),
            (sponsor.script().clone(), DEFAULT_SPONSOR_SATS),
        ],
    )?;
    let chain = prepared.sign(reply.funding[0])?;

    let p1_15k = chain.sponsor_step(
        0,
        &sponsor,
        reply.sponsors[0],
        DEFAULT_SPONSOR_SATS,
        SponsorGoal::Rate(FeeRate::from_sat_per_vb(15)?),
    )?;
    let p2_15k = chain.sponsor_step(
        1,
        &sponsor,
        reply.sponsors[1],
        DEFAULT_SPONSOR_SATS,
        SponsorGoal::Rate(FeeRate::from_sat_per_vb(15)?),
    )?;

    // Replacement S1_alt spends the same F:0 via the cooperative joint leaf, pays enough
    // direct fee (baseline 3,000 + 80,000 = 83,000 sats) to strictly outbid {S1, C1, S2, C2}
    // in feerate diagram + anti-DoS RBF rules, and keeps State 1 scriptPubKey + value IDENTICAL.
    let s1_alt = chain.build_changed_parent_s1(80_000)?;
    let s2_rewritten = chain.rewrite_s2_without_resign(s1_alt.compute_txid())?;
    let s2_recovered = chain.build_cooperative_recovery_s2(&s1_alt, 20_000)?;

    Ok(json!({
        "p1_15k": PackageReport::from_pkg(&p1_15k, chain.steps[0].anchor_vout),
        "p2_15k": PackageReport::from_pkg(&p2_15k, chain.steps[1].anchor_vout),
        "s1_alt": TxInfo::from_tx(&s1_alt),
        "s1_alt_same_continuing_output": s1_alt.output[0] == chain.steps[0].split_tx.output[0],
        "s2_rewritten": TxInfo::from_tx(&s2_rewritten),
        "s2_recovered": TxInfo::from_tx(&s2_recovered),
        "s2_recovered_remainder_sats": s2_recovered.output[0].value.to_sat(),
        "s2_recovered_sold_sats": s2_recovered.output[1].value.to_sat(),
    }))
}

/// Scenario 4: Keyed 330-sat P2MR anchor (pinning mitigation on v2 txs) + P2MR stateless sponsor.
fn scenario_keyed_anchor(profile: Profile) -> Result<Value> {
    let spec = ChainSpec {
        profile,
        steps: 2,
        tx_version: transaction::Version::TWO,
        anchor: AnchorKindConfig::KeyedP2mr(KEYED_P2MR_ANCHOR_SATS),
        step_fees: vec![0, 0],
        lot_sats: DEFAULT_LOT_SATS,
        final_remainder_sats: DEFAULT_REMAINDER_SATS,
        stateless_splits: false,
    };
    let prepared = PreparedChain::prepare(&spec)?;
    let sponsor = SponsorWallet::fresh(SponsorKind::P2mr, profile)?;
    let reply = request_coins(
        &[(
            prepared.funding_output.script_pubkey.clone(),
            prepared.funding_output.value.to_sat(),
        )],
        &[
            (sponsor.script().clone(), DEFAULT_SPONSOR_SATS),
            (sponsor.script().clone(), DEFAULT_SPONSOR_SATS),
        ],
    )?;
    let chain = prepared.sign(reply.funding[0])?;

    let rate_base = FeeRate::from_sat_per_kvb(DEFAULT_MIN_RELAY_KVB)?;
    let p1_base = chain.sponsor_step(
        0,
        &sponsor,
        reply.sponsors[0],
        DEFAULT_SPONSOR_SATS,
        SponsorGoal::Rate(rate_base),
    )?;
    let p1_short = chain.sponsor_step(
        0,
        &sponsor,
        reply.sponsors[0],
        DEFAULT_SPONSOR_SATS,
        SponsorGoal::ExactPackageFee(p1_base.metrics().exact_target_fee_sats - 1),
    )?;
    let p2_base = chain.sponsor_step(
        1,
        &sponsor,
        reply.sponsors[1],
        DEFAULT_SPONSOR_SATS,
        SponsorGoal::Rate(rate_base),
    )?;
    let p2_short = chain.sponsor_step(
        1,
        &sponsor,
        reply.sponsors[1],
        DEFAULT_SPONSOR_SATS,
        SponsorGoal::ExactPackageFee(p2_base.metrics().exact_target_fee_sats - 1),
    )?;

    Ok(json!({
        "p1_short": PackageReport::from_pkg(&p1_short, chain.steps[0].anchor_vout),
        "p1_base": PackageReport::from_pkg(&p1_base, chain.steps[0].anchor_vout),
        "p2_short": PackageReport::from_pkg(&p2_short, chain.steps[1].anchor_vout),
        "p2_base": PackageReport::from_pkg(&p2_base, chain.steps[1].anchor_vout),
    }))
}

/// Scenario 5: Ephemeral dust anchor (`1`-sat P2A) on split chains.
/// Proves: (a) 1-sat P2A + non-zero fee rejected as `dust`; (b) 0-fee `[S1, C1]` accepted;
/// (c) continuing pre-signed successor `[S2, C2]` spending unconfirmed `S1:0` is REJECTED with
/// `missing-ephemeral-spends` until `S1` confirms in a block!
fn scenario_ephemeral_dust(profile: Profile) -> Result<Value> {
    let spec_zero = ChainSpec {
        profile,
        steps: 2,
        tx_version: transaction::Version::TWO,
        anchor: AnchorKindConfig::P2a(1),
        step_fees: vec![0, 0],
        lot_sats: DEFAULT_LOT_SATS,
        final_remainder_sats: DEFAULT_REMAINDER_SATS,
        stateless_splits: false,
    };
    let spec_bad = ChainSpec {
        profile,
        steps: 1,
        tx_version: transaction::Version::TWO,
        anchor: AnchorKindConfig::P2a(1),
        step_fees: vec![500],
        lot_sats: DEFAULT_LOT_SATS,
        final_remainder_sats: DEFAULT_REMAINDER_SATS,
        stateless_splits: false,
    };
    let prep_zero = PreparedChain::prepare(&spec_zero)?;
    let prep_bad = PreparedChain::prepare(&spec_bad)?;
    let sponsor = SponsorWallet::fresh(SponsorKind::P2tr, profile)?;

    let reply = request_coins(
        &[
            (
                prep_zero.funding_output.script_pubkey.clone(),
                prep_zero.funding_output.value.to_sat(),
            ),
            (
                prep_bad.funding_output.script_pubkey.clone(),
                prep_bad.funding_output.value.to_sat(),
            ),
        ],
        &[
            (sponsor.script().clone(), DEFAULT_SPONSOR_SATS),
            (sponsor.script().clone(), DEFAULT_SPONSOR_SATS),
        ],
    )?;
    let chain_zero = prep_zero.sign(reply.funding[0])?;
    let chain_bad = prep_bad.sign(reply.funding[1])?;

    let rate_base = FeeRate::from_sat_per_kvb(DEFAULT_MIN_RELAY_KVB)?;
    let p1 = chain_zero.sponsor_step(
        0,
        &sponsor,
        reply.sponsors[0],
        DEFAULT_SPONSOR_SATS,
        SponsorGoal::Rate(rate_base),
    )?;
    let p2 = chain_zero.sponsor_step(
        1,
        &sponsor,
        reply.sponsors[1],
        DEFAULT_SPONSOR_SATS,
        SponsorGoal::Rate(rate_base),
    )?;

    Ok(json!({
        "p1": PackageReport::from_pkg(&p1, chain_zero.steps[0].anchor_vout),
        "p2": PackageReport::from_pkg(&p2, chain_zero.steps[1].anchor_vout),
        "bad_nonzero_dust_s1": TxInfo::from_tx(&chain_bad.steps[0].split_tx),
    }))
}

/// Scenario 6: BIP 431 TRUC (`version = 3`) limits on pre-signed split chains.
/// Proves: (a) 0-fee `[S1_v3, C1_v3_p2tr]` succeeds, then `[S2_v3, C2_v3_p2tr]` fails TRUC
/// descendant limit; (b) stateless P2MR child on `S1_v3` (~1,603 vB > 1,000 vB) fails TRUC
/// child vsize limit; (c) self-paying `S1_v3` + `[S2_v3, C2_v3]` fails TRUC ancestor limit.
fn scenario_truc_v3(profile: Profile) -> Result<Value> {
    let v3 = transaction::Version::non_standard(3);
    let spec_zero = ChainSpec {
        profile,
        steps: 2,
        tx_version: v3,
        anchor: AnchorKindConfig::P2a(ANCHOR_DUST_SATS),
        step_fees: vec![0, 0],
        lot_sats: DEFAULT_LOT_SATS,
        final_remainder_sats: DEFAULT_REMAINDER_SATS,
        stateless_splits: false,
    };
    let spec_paid = ChainSpec {
        profile,
        steps: 2,
        tx_version: v3,
        anchor: AnchorKindConfig::P2a(ANCHOR_DUST_SATS),
        step_fees: vec![5_000, 0],
        lot_sats: DEFAULT_LOT_SATS,
        final_remainder_sats: DEFAULT_REMAINDER_SATS,
        stateless_splits: false,
    };
    let prep_zero = PreparedChain::prepare(&spec_zero)?;
    let prep_paid = PreparedChain::prepare(&spec_paid)?;
    let sponsor_p2tr = SponsorWallet::fresh(SponsorKind::P2tr, profile)?;
    let p2mr_wallet = raw_p2mr_wallet(profile)?;

    let reply = request_coins(
        &[
            (
                prep_zero.funding_output.script_pubkey.clone(),
                prep_zero.funding_output.value.to_sat(),
            ),
            (
                prep_paid.funding_output.script_pubkey.clone(),
                prep_paid.funding_output.value.to_sat(),
            ),
        ],
        &[
            (sponsor_p2tr.script().clone(), DEFAULT_SPONSOR_SATS),
            (sponsor_p2tr.script().clone(), DEFAULT_SPONSOR_SATS),
            (p2mr_wallet.script.clone(), DEFAULT_SPONSOR_SATS),
            (sponsor_p2tr.script().clone(), DEFAULT_SPONSOR_SATS),
        ],
    )?;
    let chain_zero = prep_zero.sign(reply.funding[0])?;
    let chain_paid = prep_paid.sign(reply.funding[1])?;

    let c1_v3_p2tr = chain_zero.build_v3_child(
        0,
        &sponsor_p2tr,
        reply.sponsors[0],
        DEFAULT_SPONSOR_SATS,
        10_000,
    )?;
    let c2_v3_p2tr = chain_zero.build_v3_child(
        1,
        &sponsor_p2tr,
        reply.sponsors[1],
        DEFAULT_SPONSOR_SATS,
        10_000,
    )?;
    let c1_v3_p2mr_oversized = chain_zero.build_v3_p2mr_oversized_child(
        0,
        &p2mr_wallet,
        reply.sponsors[2],
        DEFAULT_SPONSOR_SATS,
        25_000,
    )?;
    let c2_v3_paid = chain_paid.build_v3_child(
        1,
        &sponsor_p2tr,
        reply.sponsors[3],
        DEFAULT_SPONSOR_SATS,
        10_000,
    )?;

    Ok(json!({
        "zero_chain": {
            "s1": TxInfo::from_tx(&chain_zero.steps[0].split_tx),
            "c1_p2tr": TxInfo::from_tx(&c1_v3_p2tr),
            "c1_p2mr_oversized": TxInfo::from_tx(&c1_v3_p2mr_oversized),
            "s2": TxInfo::from_tx(&chain_zero.steps[1].split_tx),
            "c2_p2tr": TxInfo::from_tx(&c2_v3_p2tr),
        },
        "paid_chain": {
            "s1": TxInfo::from_tx(&chain_paid.steps[0].split_tx),
            "s2": TxInfo::from_tx(&chain_paid.steps[1].split_tx),
            "c2_p2tr": TxInfo::from_tx(&c2_v3_paid),
        },
    }))
}

/// Scenario 7: Stock cluster mempool count (64 txs) and size (101 kvB) limit probe.
fn scenario_cluster_limit(
    profile: Profile,
    steps: usize,
    sponsor_kind: SponsorKind,
    anchor_arg: &str,
) -> Result<Value> {
    let anchor = match anchor_arg {
        "p2a" => AnchorKindConfig::P2a(ANCHOR_DUST_SATS),
        "keyed" => AnchorKindConfig::KeyedP2mr(KEYED_P2MR_ANCHOR_SATS),
        other => bail!("unknown --anchor '{other}' (expected 'p2a' or 'keyed')"),
    };
    let spec = ChainSpec {
        profile,
        steps,
        tx_version: transaction::Version::TWO,
        anchor,
        step_fees: vec![0; steps],
        lot_sats: 10_000,
        final_remainder_sats: 100_000,
        stateless_splits: false,
    };
    let prepared = PreparedChain::prepare(&spec)?;
    let sponsor = SponsorWallet::fresh(sponsor_kind, profile)?;
    let sponsor_req = vec![(sponsor.script().clone(), 100_000); steps];
    let reply = request_coins(
        &[(
            prepared.funding_output.script_pubkey.clone(),
            prepared.funding_output.value.to_sat(),
        )],
        &sponsor_req,
    )?;
    let chain = prepared.sign(reply.funding[0])?;

    let rate_base = FeeRate::from_sat_per_kvb(DEFAULT_MIN_RELAY_KVB)?;
    let mut packages = Vec::with_capacity(steps);
    for idx in 0..steps {
        let pkg = chain.sponsor_step(
            idx,
            &sponsor,
            reply.sponsors[idx],
            100_000,
            SponsorGoal::Rate(rate_base),
        )?;
        packages.push(PackageReport::from_pkg(&pkg, chain.steps[idx].anchor_vout));
    }

    Ok(json!({
        "steps": steps,
        "anchor": anchor_arg,
        "packages": packages,
    }))
}

fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() || args[0] == "--offline" {
        return run_offline_self_check();
    }
    ensure!(
        args[0] == "--node",
        "usage: dhc-chain-fees [--offline | --node <scenario> <profile> ...]"
    );
    let scenario = args.get(1).context("missing scenario")?.as_str();
    let profile = parse_profile(args.get(2).context("missing profile")?)?;
    let mut sponsor_kind = SponsorKind::P2tr;
    let mut steps_arg: usize = 2;
    let mut anchor_arg = "p2a".to_string();
    let mut i = 3;
    while i < args.len() {
        match args[i].as_str() {
            "--sponsor" => {
                i += 1;
                sponsor_kind = parse_sponsor_kind(args.get(i).context("missing --sponsor value")?)?;
            }
            "--steps" => {
                i += 1;
                steps_arg = args.get(i).context("missing --steps value")?.parse()?;
            }
            "--anchor" => {
                i += 1;
                anchor_arg = args.get(i).context("missing --anchor value")?.clone();
            }
            other => bail!("unknown flag '{other}'"),
        }
        i += 1;
    }

    let out = match scenario {
        "chain-rising" => scenario_chain_rising(profile, sponsor_kind)?,
        "tip-cpfp" => scenario_tip_cpfp(profile, sponsor_kind)?,
        "parent-replace" => scenario_parent_replace(profile)?,
        "keyed-anchor" => scenario_keyed_anchor(profile)?,
        "ephemeral-dust" => scenario_ephemeral_dust(profile)?,
        "truc-v3" => scenario_truc_v3(profile)?,
        "cluster-limit" => scenario_cluster_limit(profile, steps_arg, sponsor_kind, &anchor_arg)?,
        other => bail!("unknown scenario '{other}'"),
    };
    println!("{}", serde_json::to_string(&out)?);
    Ok(())
}
