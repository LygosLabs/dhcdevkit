//! Independent CPFP fee sponsorship example for precommitted HDK exits.
//!
//! Test coins only. Run with no arguments for an offline demonstration. The
//! regtest runner (`tools/sponsor_regtest.py`) invokes this binary with `--node`.
//! HashCover is the default. Use --typed only on legacy SHRINCSnet.
mod common;
use anyhow::{Context, Result, bail, ensure};
use bitcoin::{
    Amount, EcdsaSighashType, Network, OutPoint, PrivateKey, Psbt, ScriptBuf, TapSighashType,
    Transaction, TxOut, Txid, Witness,
    consensus::encode::{deserialize_hex, serialize, serialize_hex},
    hashes::Hash,
    secp256k1::{Secp256k1, SecretKey},
};
use hdk::{
    contract::{
        self, Archive, PartyKeys, Reserve, Terms, Timeout, VerifiedContract,
        fees::{
            ANCHOR_DUST_SATS, ChangePolicy, FeeRate, PackageMetrics, ParentExit, SponsorInput,
            SponsorPlan, WitnessKind, anchor_output, find_anchor_vout, sponsor_with_signer,
            verify_package, with_anchor,
        },
        funding::Funding,
    },
    oracle,
    p2mr::{self, Profile},
    signing::{ExitSigner, Mode, StatelessKey},
    wire,
};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    io::{self, Write},
};

const FUNDING_FEE_SATS: u64 = 20_000;
const LOCKED_BENEFICIARIES_SATS: u64 = 10_000_000;
const FUNDING_CHANGE_SATS: u64 = 500_000;
const DEFAULT_SPONSOR_SATS: u64 = 500_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SponsorKind {
    P2mr,
    P2tr,
    P2wpkh,
}

struct Config {
    profile: Profile,
    sponsor_kind: SponsorKind,
    exit_fee_sats: u64,
    anchor_sats: u64,
    keyed_anchor: bool,
    target_kvb: u64,
    bump_kvb: Option<u64>,
    timeout_height: Option<u32>,
    drop_dust: bool,
    stateless_exit: bool,
    invalid_dust_nonzero: bool,
    node: bool,
}

impl Config {
    fn parse() -> Result<Self> {
        let mut args: Vec<String> = std::env::args().skip(1).collect();
        let profile = common::take_profile(&mut args)?;
        let mut sponsor_kind = SponsorKind::P2mr;
        let mut exit_fee_sats = 0u64;
        let mut anchor_sats: Option<u64> = None;
        let mut keyed_anchor = false;
        let mut target_kvb = 5_123u64;
        let mut bump_kvb = None;
        let mut timeout_height = None;
        let mut drop_dust = false;
        let mut stateless_exit = false;
        let mut invalid_dust_nonzero = false;
        let mut node = false;

        let mut i = 0;
        while i < args.len() {
            match args[i].as_str() {
                "--keyed-anchor" => keyed_anchor = true,
                "--drop-dust" => drop_dust = true,
                "--stateless-exit" => stateless_exit = true,
                "--invalid-dust-nonzero" => invalid_dust_nonzero = true,
                "--node" => node = true,
                "--sponsor-kind" => {
                    i += 1;
                    let val = args.get(i).context("expected value after --sponsor-kind")?;
                    sponsor_kind = match val.as_str() {
                        "p2mr" => SponsorKind::P2mr,
                        "p2tr" => SponsorKind::P2tr,
                        "p2wpkh" => SponsorKind::P2wpkh,
                        other => bail!("unknown --sponsor-kind {other}"),
                    };
                }
                "--exit-fee" => {
                    i += 1;
                    exit_fee_sats = args
                        .get(i)
                        .context("expected value after --exit-fee")?
                        .parse()?;
                }
                "--anchor-sats" => {
                    i += 1;
                    anchor_sats = Some(
                        args.get(i)
                            .context("expected value after --anchor-sats")?
                            .parse()?,
                    );
                }
                "--target-kvb" => {
                    i += 1;
                    target_kvb = args
                        .get(i)
                        .context("expected value after --target-kvb")?
                        .parse()?;
                }
                "--bump-kvb" => {
                    i += 1;
                    bump_kvb = Some(
                        args.get(i)
                            .context("expected value after --bump-kvb")?
                            .parse()?,
                    );
                }
                "--timeout" => {
                    i += 1;
                    timeout_height = Some(
                        args.get(i)
                            .context("expected value after --timeout")?
                            .parse()?,
                    );
                }
                other => bail!("unknown argument {other}"),
            }
            i += 1;
        }
        let anchor_sats = anchor_sats.unwrap_or(if keyed_anchor { 330 } else { ANCHOR_DUST_SATS });
        Ok(Self {
            profile,
            sponsor_kind,
            exit_fee_sats,
            anchor_sats,
            keyed_anchor,
            target_kvb,
            bump_kvb,
            timeout_height,
            drop_dust,
            stateless_exit,
            invalid_dust_nonzero,
            node,
        })
    }
}

enum SponsorWallet {
    P2mr {
        profile: Profile,
        primary: Box<StatelessKey>,
        backup: Box<StatelessKey>,
        script: ScriptBuf,
    },
    P2tr {
        privkey: PrivateKey,
        script: ScriptBuf,
    },
    P2wpkh {
        privkey: PrivateKey,
        script: ScriptBuf,
    },
}

impl SponsorWallet {
    fn fresh(kind: SponsorKind, profile: Profile) -> Result<Self> {
        let mut seed = [0u8; 32];
        getrandom::fill(&mut seed)?;
        let secp = Secp256k1::new();
        match kind {
            SponsorKind::P2mr => {
                let primary = StatelessKey::fresh()?;
                let backup = StatelessKey::fresh()?;
                let script = p2mr::payout(profile, primary.public_key(), backup.public_key())?;
                Ok(Self::P2mr {
                    profile,
                    primary: Box::new(primary),
                    backup: Box::new(backup),
                    script,
                })
            }
            SponsorKind::P2tr => {
                let privkey = PrivateKey::new(SecretKey::from_slice(&seed)?, Network::Regtest);
                let internal = privkey.public_key(&secp).into();
                let script = ScriptBuf::new_p2tr(&secp, internal, None);
                Ok(Self::P2tr { privkey, script })
            }
            SponsorKind::P2wpkh => {
                let privkey = PrivateKey::new(SecretKey::from_slice(&seed)?, Network::Regtest);
                let pubkey = privkey.public_key(&secp);
                let script = ScriptBuf::new_p2wpkh(&pubkey.wpubkey_hash()?);
                Ok(Self::P2wpkh { privkey, script })
            }
        }
    }

    fn script(&self) -> &ScriptBuf {
        match self {
            Self::P2mr { script, .. } | Self::P2tr { script, .. } | Self::P2wpkh { script, .. } => {
                script
            }
        }
    }

    fn input(&self, outpoint: OutPoint, sats: u64) -> Result<SponsorInput> {
        let coin = Reserve {
            outpoint,
            output: TxOut {
                value: Amount::from_sat(sats),
                script_pubkey: self.script().clone(),
            },
        };
        match self {
            Self::P2mr { profile, .. } => SponsorInput::p2mr(coin, *profile),
            Self::P2tr { .. } => SponsorInput::p2tr(coin),
            Self::P2wpkh { .. } => SponsorInput::p2wpkh(coin),
        }
    }

    fn sign_in_psbt(&self, plan: &SponsorPlan, psbt: &mut Psbt, index: usize) -> Result<()> {
        match self {
            Self::P2mr {
                profile,
                primary,
                backup,
                ..
            } => plan.sign_payout_input(psbt, index, *profile, primary, backup.public_key()),
            Self::P2tr { privkey, .. } => sign_secp(psbt, index, *privkey, false),
            Self::P2wpkh { privkey, .. } => sign_secp(psbt, index, *privkey, true),
        }
    }
}

fn sign_secp(psbt: &mut Psbt, index: usize, privkey: PrivateKey, is_wpkh: bool) -> Result<()> {
    let secp = Secp256k1::new();
    let pubkey = privkey.public_key(&secp);
    if is_wpkh {
        psbt.inputs[index]
            .bip32_derivation
            .insert(pubkey.inner, Default::default());
        psbt.inputs[index].sighash_type = Some(EcdsaSighashType::All.into());
    } else {
        let internal = pubkey.into();
        psbt.inputs[index].tap_internal_key = Some(internal);
        psbt.inputs[index]
            .tap_key_origins
            .insert(internal, Default::default());
        psbt.inputs[index].sighash_type = Some(TapSighashType::All.into());
    }
    let keys = BTreeMap::from([(pubkey, privkey)]);
    let _ = psbt.sign(&keys, &secp);
    Ok(())
}

#[derive(Serialize)]
struct NodePrompt {
    funding_script: String,
    funding_amount: u64,
    sponsor_script: String,
    sponsor_amount: u64,
}

#[derive(Deserialize)]
struct NodeCoins {
    funding_outpoint: String,
    sponsor_outpoint: String,
}

#[derive(Serialize)]
struct NodeOutput {
    funding_hex: String,
    parent_hex: String,
    wrong_parent_hex: String,
    child_hex: Option<String>,
    underfunded_child_hex: Option<String>,
    bump_child_hex: Option<String>,
    metrics: Option<PackageMetrics>,
    bump_metrics: Option<PackageMetrics>,
    parent_unsigned_txid: String,
    child_unsigned_txid: Option<String>,
    anchor_vout: u32,
    expected_beneficiary_sats: Vec<u64>,
    expected_anchor_sats: u64,
    expected_change_sats: Option<u64>,
}

fn parse_outpoint(s: &str) -> Result<OutPoint> {
    let (txid, vout) = s.split_once(':').context("expected txid:vout")?;
    Ok(OutPoint::new(txid.parse()?, vout.parse()?))
}

struct BuiltContract {
    ready: VerifiedContract,
    funding_tx: Transaction,
    parent_exit: Transaction,
    wrong_exit: Transaction,
    anchor_vout: u32,
    beneficiary_sats: Vec<u64>,
}

fn build_contract_and_exits(
    cfg: &Config,
    funding_key: &StatelessKey,
    funding_backup: &StatelessKey,
    funding_script: &ScriptBuf,
    funding_outpoint: OutPoint,
    funding_amount: u64,
    anchor: TxOut,
) -> Result<BuiltContract> {
    let mut event_id = [0u8; 32];
    let mut opening_key = [0u8; 32];
    getrandom::fill(&mut event_id)?;
    getrandom::fill(&mut opening_key)?;

    let pay = |sats: u64| -> Result<TxOut> {
        Ok(TxOut {
            value: Amount::from_sat(sats),
            script_pubkey: p2mr::payout(
                cfg.profile,
                StatelessKey::fresh()?.public_key(),
                StatelessKey::fresh()?.public_key(),
            )?,
        })
    };

    let net = LOCKED_BENEFICIARIES_SATS
        .checked_sub(cfg.exit_fee_sats)
        .context("exit fee exceeds collateral")?;
    let sold = net * 85 / 100;
    let liquidate = vec![pay(sold)?, pay(net - sold)?];
    let repay = vec![pay(net)?];
    let cancel = vec![pay(net)?];

    let outcomes = BTreeMap::from([
        ("cancel".to_owned(), cancel),
        ("liquidate".to_owned(), liquidate.clone()),
        ("repay".to_owned(), repay.clone()),
    ]);
    let timeout = cfg.timeout_height.map(|height| Timeout {
        height,
        outputs: repay,
    });

    let terms = if cfg.invalid_dust_nonzero {
        // Bypass `with_anchor` intentionally to construct a contract whose exit
        // has a sub-dust P2A output with exit_fee_sats > 0, then verify both
        // Rust (`with_anchor`, `ParentExit`) and bitcoind reject it.
        let mut raw_outcomes = outcomes;
        for outs in raw_outcomes.values_mut() {
            outs.push(anchor.clone());
        }
        let raw_timeout = timeout.map(|mut t| {
            t.outputs.push(anchor.clone());
            t
        });
        Terms {
            profile: cfg.profile,
            event_id,
            oracle: StatelessKey::fresh()?.public_key(), // replaced below
            source: funding_outpoint,
            reserve: None,
            locked_sats: LOCKED_BENEFICIARIES_SATS + anchor.value.to_sat(),
            exit_fee_sats: cfg.exit_fee_sats,
            outcomes: raw_outcomes,
            timeout: raw_timeout,
        }
    } else {
        with_anchor(
            Terms {
                profile: cfg.profile,
                event_id,
                oracle: StatelessKey::fresh()?.public_key(), // replaced below
                source: funding_outpoint,
                reserve: None,
                locked_sats: LOCKED_BENEFICIARIES_SATS,
                exit_fee_sats: cfg.exit_fee_sats,
                outcomes,
                timeout,
            },
            anchor,
        )?
    };

    let oracle_key = StatelessKey::fresh()?;
    let mut terms = terms;
    terms.oracle = oracle_key.public_key();

    let announcement =
        oracle::announce(&opening_key, &oracle_key, &event_id, terms.outcomes.keys())?;
    let mode = if cfg.stateless_exit {
        Mode::Stateless
    } else {
        Mode::Stateful
    };
    let borrower = ExitSigner::fresh(mode, terms.exit_count())?;
    let lender = ExitSigner::fresh(mode, terms.exit_count())?;

    let locked_sats = terms.locked_sats;
    let funding_change = funding_amount
        .checked_sub(locked_sats + FUNDING_FEE_SATS)
        .context("funding amount too small")?;

    let offer = contract::create_offer(contract::CreateOfferParams {
        terms,
        borrower: PartyKeys::new(&borrower, &StatelessKey::fresh()?),
        lender: PartyKeys::new(&lender, &StatelessKey::fresh()?),
        announcement,
        policy: None,
    })?
    .with_funding(Funding {
        inputs: vec![Reserve {
            outpoint: funding_outpoint,
            output: TxOut {
                value: Amount::from_sat(funding_amount),
                script_pubkey: funding_script.clone(),
            },
        }],
        change: vec![TxOut {
            value: Amount::from_sat(funding_change),
            script_pubkey: funding_script.clone(),
        }],
        fee_sats: FUNDING_FEE_SATS,
    })?;

    let id = offer.id()?;
    let accept = contract::accept_offer(&offer, id, lender)?;
    let sign = contract::sign_accept(&offer, id, &accept, borrower)?;
    let archive = Archive {
        offer,
        accept,
        sign,
    };

    // Round-trip through canonical HDK v1 wire format and restore from scratch.
    let frame = wire::encode(&archive)?;
    let initial_ready = contract::verify_signed_contract(wire::decode(&frame, id)?, id)?;
    let mut psbt = initial_ready.create_funding_psbt()?;
    initial_ready.sign_payout_input(
        &mut psbt,
        0,
        cfg.profile,
        funding_key,
        funding_backup.public_key(),
    )?;
    let funding_tx = initial_ready.finalize_funding(&psbt, &[])?;
    let outpoint = initial_ready.outpoint();
    let coin = funding_tx.output[0].clone();
    drop(initial_ready);

    let ready = VerifiedContract::restore(&frame, outpoint, &coin)?;
    let (parent_exit, wrong_exit, beneficiary_sats) = if cfg.timeout_height.is_some() {
        let timeout_tx = ready.timeout()?;
        let alt_tx = ready.settle(
            "liquidate",
            oracle::opening(&opening_key, &event_id, "liquidate"),
        )?;
        (timeout_tx, alt_tx, vec![net])
    } else {
        let liq_tx = ready.settle(
            "liquidate",
            oracle::opening(&opening_key, &event_id, "liquidate"),
        )?;
        let alt_tx = ready.settle("repay", oracle::opening(&opening_key, &event_id, "repay"))?;
        (liq_tx, alt_tx, vec![sold, net - sold])
    };
    let anchor_vout = (parent_exit.output.len() - 1) as u32;
    Ok(BuiltContract {
        ready,
        funding_tx,
        parent_exit,
        wrong_exit,
        anchor_vout,
        beneficiary_sats,
    })
}

/// Build an intentionally underfunded child transaction paying exactly
/// `exact_target_fee_sats - 1` (1 satoshi short of `target_feerate`) for the
/// exact same child vsize, used to verify bitcoind's exact integer fee boundary.
fn build_one_sat_short_child(
    parent: &ParentExit,
    sponsor_input: &SponsorInput,
    sponsor_wallet: &SponsorWallet,
    anchor_keys: Option<(&StatelessKey, &StatelessKey)>,
    change_script: &ScriptBuf,
    exact_metrics: PackageMetrics,
) -> Result<Option<Transaction>> {
    if exact_metrics.excess_fee_sats != 0 || exact_metrics.child_fee_sats <= 1 {
        return Ok(None);
    }
    let short_total = exact_metrics.exact_target_fee_sats - 1;
    let Ok(short_plan) = SponsorPlan::with_exact_package_fee(
        parent.clone(),
        vec![sponsor_input.clone()],
        ChangePolicy::RequireChange(change_script.clone()),
        short_total,
    ) else {
        return Ok(None);
    };
    let mut psbt = short_plan.create_psbt()?;
    if let Some((ak, ab)) = anchor_keys {
        let profile = parent
            .anchor_kind()
            .p2mr_profile()
            .context("expected P2MR anchor")?;
        short_plan.sign_payout_input(&mut psbt, 0, profile, ak, ab.public_key())?;
    }
    sponsor_wallet.sign_in_psbt(&short_plan, &mut psbt, 1)?;
    let short_pkg = short_plan.finalize(&psbt)?;
    if short_pkg.metrics().child_vsize == exact_metrics.child_vsize
        && short_pkg.metrics().package_fee_sats == short_total
    {
        Ok(Some(short_pkg.child().clone()))
    } else {
        Ok(None)
    }
}

fn main() -> Result<()> {
    let cfg = Config::parse()?;

    let funding_key = StatelessKey::fresh()?;
    let funding_backup = StatelessKey::fresh()?;
    let funding_script = p2mr::payout(
        cfg.profile,
        funding_key.public_key(),
        funding_backup.public_key(),
    )?;
    let sponsor_wallet = SponsorWallet::fresh(cfg.sponsor_kind, cfg.profile)?;

    let keyed_anchor_keys = if cfg.keyed_anchor {
        Some((StatelessKey::fresh()?, StatelessKey::fresh()?))
    } else {
        None
    };
    let (anchor, anchor_kind) = if let Some((ak, ab)) = &keyed_anchor_keys {
        (
            TxOut {
                value: Amount::from_sat(cfg.anchor_sats),
                script_pubkey: p2mr::payout(cfg.profile, ak.public_key(), ab.public_key())?,
            },
            WitnessKind::for_p2mr_profile(cfg.profile),
        )
    } else {
        (anchor_output(cfg.anchor_sats)?, WitnessKind::P2A)
    };

    let funding_amount =
        LOCKED_BENEFICIARIES_SATS + cfg.anchor_sats + FUNDING_FEE_SATS + FUNDING_CHANGE_SATS;
    let target = FeeRate::from_sat_per_kvb(cfg.target_kvb)?;

    // If `--drop-dust` is requested, size the sponsor coin so anchor + sponsor
    // covers the exact OP_RETURN sweep fee with 0 excess sats!
    let sponsor_amount = if cfg.drop_dust && !cfg.invalid_dust_nonzero {
        let probe = build_contract_and_exits(
            &cfg,
            &funding_key,
            &funding_backup,
            &funding_script,
            OutPoint::new(Txid::from_byte_array([1; 32]), 0),
            funding_amount,
            anchor.clone(),
        )?;
        let probe_parent = ParentExit::from_ready_at(
            &probe.ready,
            probe.parent_exit,
            probe.anchor_vout,
            anchor_kind,
        )?;
        let probe_sponsor =
            sponsor_wallet.input(OutPoint::new(Txid::from_byte_array([2; 32]), 0), 500_000)?;
        let probe_plan = SponsorPlan::new(
            probe_parent.clone(),
            vec![probe_sponsor],
            ChangePolicy::RequireChange(sponsor_wallet.script().clone()),
            target,
        )?;
        // Measure OP_RETURN child by probing with a coin smaller than change + dust.
        let approx_fee = probe_plan.planned_metrics().child_fee_sats;
        let sweep_probe_in = sponsor_wallet.input(
            OutPoint::new(Txid::from_byte_array([2; 32]), 0),
            approx_fee.saturating_sub(cfg.anchor_sats) + 100,
        )?;
        let sweep_plan = SponsorPlan::new(
            probe_parent,
            vec![sweep_probe_in],
            ChangePolicy::DropDustToFee(sponsor_wallet.script().clone()),
            target,
        )?;
        let exact_sweep_child_fee =
            sweep_plan.planned_metrics().exact_target_fee_sats - cfg.exit_fee_sats;
        exact_sweep_child_fee
            .checked_sub(cfg.anchor_sats)
            .context("anchor alone exceeds sweep fee")?
    } else {
        DEFAULT_SPONSOR_SATS
    };

    let (funding_outpoint, sponsor_outpoint) = if cfg.node {
        println!(
            "{}",
            serde_json::to_string(&NodePrompt {
                funding_script: hex::encode(funding_script.as_bytes()),
                funding_amount,
                sponsor_script: hex::encode(sponsor_wallet.script().as_bytes()),
                sponsor_amount,
            })?
        );
        io::stdout().flush()?;
        let mut line = String::new();
        io::stdin().read_line(&mut line)?;
        let coins: NodeCoins = serde_json::from_str(&line)?;
        (
            parse_outpoint(&coins.funding_outpoint)?,
            parse_outpoint(&coins.sponsor_outpoint)?,
        )
    } else {
        (
            OutPoint::new(Txid::from_byte_array([11; 32]), 0),
            OutPoint::new(Txid::from_byte_array([22; 32]), 0),
        )
    };

    let built = build_contract_and_exits(
        &cfg,
        &funding_key,
        &funding_backup,
        &funding_script,
        funding_outpoint,
        funding_amount,
        anchor.clone(),
    )?;

    let mut stripped_parent = built.parent_exit.clone();
    stripped_parent.input[0].witness = Witness::new();
    let parent_unsigned_txid = stripped_parent.compute_txid();
    ensure!(
        parent_unsigned_txid == built.parent_exit.compute_txid(),
        "parent txid changed after witness"
    );

    if cfg.invalid_dust_nonzero {
        // Confirm our Rust library rejects this policy-invalid parent before passing it to bitcoind.
        ensure!(
            ParentExit::from_ready(&built.ready, built.parent_exit.clone()).is_err(),
            "expected ParentExit::from_ready to reject sub-dust anchor with non-zero parent fee"
        );
        if cfg.node {
            println!(
                "{}",
                serde_json::to_string(&NodeOutput {
                    funding_hex: serialize_hex(&built.funding_tx),
                    parent_hex: serialize_hex(&built.parent_exit),
                    wrong_parent_hex: serialize_hex(&built.wrong_exit),
                    child_hex: None,
                    underfunded_child_hex: None,
                    bump_child_hex: None,
                    metrics: None,
                    bump_metrics: None,
                    parent_unsigned_txid: parent_unsigned_txid.to_string(),
                    child_unsigned_txid: None,
                    anchor_vout: built.anchor_vout,
                    expected_beneficiary_sats: built.beneficiary_sats,
                    expected_anchor_sats: cfg.anchor_sats,
                    expected_change_sats: None,
                })?
            );
        }
        return Ok(());
    }

    let parent = if cfg.keyed_anchor {
        ParentExit::from_ready_at(
            &built.ready,
            built.parent_exit.clone(),
            built.anchor_vout,
            anchor_kind,
        )?
    } else {
        let detected = find_anchor_vout(&built.parent_exit)?;
        ensure!(detected == built.anchor_vout, "unexpected anchor vout");
        ParentExit::from_ready(&built.ready, built.parent_exit.clone())?
    };

    let sponsor_input = sponsor_wallet.input(sponsor_outpoint, sponsor_amount)?;
    let change_policy = if cfg.drop_dust {
        ChangePolicy::DropDustToFee(sponsor_wallet.script().clone())
    } else {
        ChangePolicy::RequireChange(sponsor_wallet.script().clone())
    };

    let sign_cb = |plan: &SponsorPlan, psbt: &mut Psbt| -> Result<()> {
        if let Some((ak, ab)) = &keyed_anchor_keys {
            plan.sign_payout_input(psbt, 0, cfg.profile, ak, ab.public_key())?;
        }
        sponsor_wallet.sign_in_psbt(plan, psbt, 1)
    };

    let pkg = sponsor_with_signer(
        parent.clone(),
        vec![sponsor_input.clone()],
        change_policy.clone(),
        target,
        sign_cb,
    )?;

    // Check unsigned child txid == signed child txid and parent bytes untouched.
    let mut stripped_child = pkg.child().clone();
    for txin in &mut stripped_child.input {
        txin.witness = Witness::new();
    }
    let child_unsigned_txid = stripped_child.compute_txid();
    ensure!(
        child_unsigned_txid == pkg.child().compute_txid(),
        "child txid changed after witness"
    );
    ensure!(
        serialize(pkg.parent()) == serialize(&built.parent_exit),
        "parent exit bytes changed"
    );

    // Independently verify the serialized package without VerifiedContract (archive-free check).
    let round_trip_parent: Transaction = deserialize_hex(&serialize_hex(pkg.parent()))?;
    let round_trip_child: Transaction = deserialize_hex(&serialize_hex(pkg.child()))?;
    let verified_metrics = verify_package(
        &round_trip_parent,
        &round_trip_child,
        std::slice::from_ref(&built.funding_tx.output[0]),
        std::slice::from_ref(&sponsor_input),
        built.anchor_vout,
        anchor_kind,
        target,
    )?;
    ensure!(verified_metrics == pkg.metrics(), "metrics mismatch");

    let underfunded_child = if cfg.drop_dust {
        None
    } else {
        build_one_sat_short_child(
            &parent,
            &sponsor_input,
            &sponsor_wallet,
            keyed_anchor_keys.as_ref().map(|(a, b)| (a, b)),
            sponsor_wallet.script(),
            pkg.metrics(),
        )?
    };

    let bump_pkg = if let Some(bump_kvb) = cfg.bump_kvb {
        let bump_rate = FeeRate::from_sat_per_kvb(bump_kvb)?;
        let bumped = sponsor_with_signer(
            parent,
            vec![sponsor_input],
            change_policy,
            bump_rate,
            sign_cb,
        )?;
        ensure!(
            serialize(bumped.parent()) == serialize(&built.parent_exit),
            "bump altered parent exit"
        );
        Some(bumped)
    } else {
        None
    };

    let expected_change_sats = if pkg.child().output[0].script_pubkey.is_op_return() {
        Some(0)
    } else {
        Some(pkg.child().output[0].value.to_sat())
    };

    if cfg.node {
        println!(
            "{}",
            serde_json::to_string(&NodeOutput {
                funding_hex: serialize_hex(&built.funding_tx),
                parent_hex: serialize_hex(pkg.parent()),
                wrong_parent_hex: serialize_hex(&built.wrong_exit),
                child_hex: Some(serialize_hex(pkg.child())),
                underfunded_child_hex: underfunded_child.as_ref().map(serialize_hex),
                bump_child_hex: bump_pkg.as_ref().map(|b| serialize_hex(b.child())),
                metrics: Some(pkg.metrics()),
                bump_metrics: bump_pkg.as_ref().map(|b| b.metrics()),
                parent_unsigned_txid: parent_unsigned_txid.to_string(),
                child_unsigned_txid: Some(child_unsigned_txid.to_string()),
                anchor_vout: built.anchor_vout,
                expected_beneficiary_sats: built.beneficiary_sats,
                expected_anchor_sats: cfg.anchor_sats,
                expected_change_sats,
            })?
        );
    } else {
        let m = pkg.metrics();
        println!(
            "Synthetic {:?} {:?} sponsor: parent {} vB ({} sats) + child {} vB ({} sats) = {} vB, package fee {} sats (target {} sat/kvB, exact {} sats, excess {} sats). No broadcast.",
            cfg.profile,
            cfg.sponsor_kind,
            m.parent_vsize,
            m.parent_fee_sats,
            m.child_vsize,
            m.child_fee_sats,
            m.package_vsize,
            m.package_fee_sats,
            m.target_feerate.sat_per_kvb(),
            m.exact_target_fee_sats,
            m.excess_fee_sats,
        );
    }
    Ok(())
}
