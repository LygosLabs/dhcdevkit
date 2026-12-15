//! Integration tests for CPFP fee sponsorship of precommitted HDK exits.
use anyhow::Result;
use bitcoin::{
    Amount, EcdsaSighashType, Network, OutPoint, PrivateKey, Psbt, ScriptBuf, TapSighashType,
    TxOut, Txid, Witness,
    hashes::Hash,
    secp256k1::{Secp256k1, SecretKey},
};
use hdk::{
    contract::{
        self, Archive, PartyKeys, Reserve, Terms, Timeout, VerifiedContract,
        events::{Policy, Receipt},
        fees::{
            ANCHOR_DUST_SATS, ChangePolicy, DEFAULT_DUST_RELAY_FEE_SAT_PER_KVB, FeeRate,
            ParentExit, SponsorInput, SponsorPlan, WitnessKind, anchor_output, anchor_script,
            dust_threshold_sats, find_anchor_vout, is_anchor_script, sponsor_with_signer,
            standard_anchor_output, verify_package, with_anchor,
        },
    },
    numeric::{self, Band},
    oracle,
    p2mr::{self, Profile},
    signing::{ExitSigner, Mode, StatelessKey},
    wire,
};
use std::collections::BTreeMap;

struct ContractFixture {
    ready: VerifiedContract,
    backup: Vec<u8>,
    opening_key: [u8; 32],
    event_id: [u8; 32],
    beneficiaries: BTreeMap<String, Vec<TxOut>>,
}

fn p2mr_coin(
    profile: Profile,
    sats: u64,
    tag: u8,
) -> Result<(Reserve, StatelessKey, StatelessKey)> {
    let primary = StatelessKey::fresh()?;
    let backup = StatelessKey::fresh()?;
    let script = p2mr::payout(profile, primary.public_key(), backup.public_key())?;
    let reserve = Reserve {
        outpoint: OutPoint::new(Txid::from_byte_array([tag; 32]), 0),
        output: TxOut {
            value: Amount::from_sat(sats),
            script_pubkey: script,
        },
    };
    Ok((reserve, primary, backup))
}

fn p2wpkh_coin(sats: u64, seed: u8) -> Result<(Reserve, PrivateKey)> {
    let secp = Secp256k1::new();
    let privkey = PrivateKey::new(SecretKey::from_slice(&[seed; 32])?, Network::Regtest);
    let pubkey = privkey.public_key(&secp);
    let reserve = Reserve {
        outpoint: OutPoint::new(Txid::from_byte_array([seed; 32]), 1),
        output: TxOut {
            value: Amount::from_sat(sats),
            script_pubkey: ScriptBuf::new_p2wpkh(&pubkey.wpubkey_hash()?),
        },
    };
    Ok((reserve, privkey))
}

fn p2tr_coin(sats: u64, seed: u8) -> Result<(Reserve, PrivateKey)> {
    let secp = Secp256k1::new();
    let privkey = PrivateKey::new(SecretKey::from_slice(&[seed; 32])?, Network::Regtest);
    let internal = privkey.public_key(&secp).into();
    let reserve = Reserve {
        outpoint: OutPoint::new(Txid::from_byte_array([seed; 32]), 2),
        output: TxOut {
            value: Amount::from_sat(sats),
            script_pubkey: ScriptBuf::new_p2tr(&secp, internal, None),
        },
    };
    Ok((reserve, privkey))
}

fn sign_secp_psbt(
    psbt: &mut Psbt,
    index: usize,
    privkey: PrivateKey,
    ecdsa_sighash: Option<EcdsaSighashType>,
    tap_sighash: Option<TapSighashType>,
) -> Result<()> {
    let secp = Secp256k1::new();
    let pubkey = privkey.public_key(&secp);
    let script = &psbt.inputs[index]
        .witness_utxo
        .as_ref()
        .expect("witness_utxo set")
        .script_pubkey;
    if script.is_p2wpkh() {
        psbt.inputs[index]
            .bip32_derivation
            .insert(pubkey.inner, Default::default());
        if let Some(ty) = ecdsa_sighash {
            psbt.inputs[index].sighash_type = Some(ty.into());
        }
    } else if script.is_p2tr() {
        let internal = pubkey.into();
        psbt.inputs[index].tap_internal_key = Some(internal);
        psbt.inputs[index]
            .tap_key_origins
            .insert(internal, Default::default());
        if let Some(ty) = tap_sighash {
            psbt.inputs[index].sighash_type = Some(ty.into());
        }
    }
    let keys = BTreeMap::from([(pubkey, privkey)]);
    // Input 0 may be P2A or P2MR, which rust-bitcoin's Psbt::sign skips with UnknownOutputType.
    let _ = psbt.sign(&keys, &secp);
    Ok(())
}

fn build_contract(
    profile: Profile,
    mode: Mode,
    exit_fee_sats: u64,
    anchor: TxOut,
    with_timeout: bool,
    tag: u8,
) -> Result<ContractFixture> {
    let oracle_key = StatelessKey::fresh()?;
    let opening_key = [tag.wrapping_add(10); 32];
    let event_id = [tag.wrapping_add(20); 32];
    let pay = |sats: u64| -> Result<TxOut> {
        Ok(TxOut {
            value: Amount::from_sat(sats),
            script_pubkey: p2mr::payout(
                profile,
                StatelessKey::fresh()?.public_key(),
                StatelessKey::fresh()?.public_key(),
            )?,
        })
    };
    let locked_before_anchor = 1_000_000u64;
    let net = locked_before_anchor - exit_fee_sats;
    let repay = vec![pay(net)?];
    let cancel = vec![pay(net)?];
    let liquidate = vec![pay(net * 85 / 100)?, pay(net - net * 85 / 100)?];
    let beneficiaries = BTreeMap::from([
        ("cancel".to_owned(), cancel.clone()),
        ("liquidate".to_owned(), liquidate.clone()),
        ("repay".to_owned(), repay.clone()),
    ]);
    let base_terms = Terms {
        profile,
        event_id,
        oracle: oracle_key.public_key(),
        source: OutPoint::new(Txid::from_byte_array([tag; 32]), 0),
        reserve: None,
        locked_sats: locked_before_anchor,
        exit_fee_sats,
        outcomes: beneficiaries.clone(),
        timeout: with_timeout.then_some(Timeout {
            height: 500,
            outputs: repay,
        }),
    };
    let terms = with_anchor(base_terms, anchor)?;
    let announcement =
        oracle::announce(&opening_key, &oracle_key, &event_id, terms.outcomes.keys())?;
    let borrower = ExitSigner::fresh(mode, terms.exit_count())?;
    let lender = ExitSigner::fresh(mode, terms.exit_count())?;
    let offer = contract::create_offer(contract::CreateOfferParams {
        terms,
        borrower: PartyKeys::new(&borrower, &StatelessKey::fresh()?),
        lender: PartyKeys::new(&lender, &StatelessKey::fresh()?),
        announcement,
        policy: None,
    })?;
    let id = offer.id()?;
    let accept = contract::accept_offer(&offer, id, lender)?;
    let sign = contract::sign_accept(&offer, id, &accept, borrower)?;
    let archive = Archive {
        offer,
        accept,
        sign,
    };
    let backup = wire::encode(&archive)?;
    let ready = contract::verify_signed_contract(wire::decode(&backup, id)?, id)?;
    Ok(ContractFixture {
        ready,
        backup,
        opening_key,
        event_id,
        beneficiaries,
    })
}

#[test]
fn dust_thresholds_and_exact_integer_feerate_math() -> Result<()> {
    let secp = Secp256k1::new();
    let p2a = anchor_script();
    assert!(is_anchor_script(&p2a));
    assert_eq!(
        dust_threshold_sats(&p2a, DEFAULT_DUST_RELAY_FEE_SAT_PER_KVB)?,
        ANCHOR_DUST_SATS
    );
    assert_eq!(ANCHOR_DUST_SATS, 240);

    let key = PrivateKey::new(SecretKey::from_slice(&[7; 32])?, Network::Regtest).public_key(&secp);
    let p2wpkh = ScriptBuf::new_p2wpkh(&key.wpubkey_hash()?);
    let p2tr = ScriptBuf::new_p2tr(&secp, key.into(), None);
    let p2pkh = ScriptBuf::new_p2pkh(&key.pubkey_hash());
    let p2mr = p2mr::payout(
        Profile::Typed,
        StatelessKey::fresh()?.public_key(),
        StatelessKey::fresh()?.public_key(),
    )?;
    assert_eq!(
        dust_threshold_sats(&p2wpkh, DEFAULT_DUST_RELAY_FEE_SAT_PER_KVB)?,
        294
    );
    assert_eq!(
        dust_threshold_sats(&p2tr, DEFAULT_DUST_RELAY_FEE_SAT_PER_KVB)?,
        330
    );
    assert_eq!(
        dust_threshold_sats(&p2mr, DEFAULT_DUST_RELAY_FEE_SAT_PER_KVB)?,
        330
    );
    assert_eq!(
        dust_threshold_sats(&p2pkh, DEFAULT_DUST_RELAY_FEE_SAT_PER_KVB)?,
        546
    );
    assert_eq!(
        dust_threshold_sats(
            &ScriptBuf::new_op_return([]),
            DEFAULT_DUST_RELAY_FEE_SAT_PER_KVB
        )?,
        0
    );

    assert!(FeeRate::from_sat_per_kvb(0).is_err());
    assert!(FeeRate::from_sat_per_vb(0).is_err());
    assert!(anchor_output(0).is_err());

    let rate = FeeRate::from_sat_per_kvb(5_123)?;
    // 612 * 5123 = 3_135_276 -> ceil(/1000) = 3_136.
    assert_eq!(rate.fee_for_vsize(612)?, 3_136);
    assert!(rate.is_met_by(3_136, 612));
    assert!(!rate.is_met_by(3_135, 612));
    assert_eq!(rate.package_deficit_sats(500, 460, 152)?, 2_636);
    assert_eq!(rate.package_deficit_sats(4_000, 460, 152)?, 0);
    Ok(())
}

#[test]
fn both_profiles_p2mr_sponsor_preserves_beneficiaries_txids_and_exact_witness_sizes() -> Result<()>
{
    let mut child_weights = BTreeMap::new();
    for (idx, profile) in [Profile::Typed, Profile::HashCover].into_iter().enumerate() {
        let fix = build_contract(
            profile,
            Mode::Stateful,
            0,
            standard_anchor_output(),
            true,
            (idx as u8) + 1,
        )?;
        let outpoint = fix.ready.outpoint();
        let coin = fix.ready.funding().output[0].clone();
        // Restore from canonical HDK v1 wire backup (no wire format change).
        let restored = VerifiedContract::restore(&fix.backup, outpoint, &coin)?;
        let opening = oracle::opening(&fix.opening_key, &fix.event_id, "liquidate");
        let exit = restored.settle("liquidate", opening)?;

        // Check beneficiary amounts and order are untouched before anchor.
        let anchor_vout = find_anchor_vout(&exit)?;
        assert_eq!(anchor_vout, 2);
        assert_eq!(exit.output[..2], fix.beneficiaries["liquidate"]);
        assert_eq!(exit.output[2], standard_anchor_output());

        // Check unsigned exit txid == signed exit txid.
        let mut stripped_parent = exit.clone();
        stripped_parent.input[0].witness = Witness::new();
        assert_eq!(exit.compute_txid(), stripped_parent.compute_txid());
        assert_ne!(exit.compute_wtxid(), stripped_parent.compute_wtxid());

        let (sponsor_coin, sponsor_key, sponsor_backup) =
            p2mr_coin(profile, 500_000, (idx as u8) + 50)?;
        let change_script = p2mr::payout(
            profile,
            StatelessKey::fresh()?.public_key(),
            StatelessKey::fresh()?.public_key(),
        )?;
        let sponsor_input = SponsorInput::p2mr(sponsor_coin.clone(), profile)?;
        let target = FeeRate::from_sat_per_kvb(5_123)?;

        // Verify both contract-aware (from_ready) and archive-free (from_transaction) paths agree.
        let parent_from_ready = ParentExit::from_ready(&restored, exit.clone())?;
        let parent_independent = ParentExit::from_transaction(
            exit.clone(),
            std::slice::from_ref(&coin),
            anchor_vout,
            WitnessKind::P2A,
        )?;
        assert_eq!(parent_from_ready, parent_independent);

        let plan = SponsorPlan::new(
            parent_from_ready,
            vec![sponsor_input.clone()],
            ChangePolicy::RequireChange(change_script.clone()),
            target,
        )?;
        let unsigned_child_txid = plan.unsigned_child().compute_txid();
        let mut psbt = plan.create_psbt()?;
        plan.sign_payout_input(
            &mut psbt,
            1,
            profile,
            &sponsor_key,
            sponsor_backup.public_key(),
        )?;
        let pkg = plan.finalize(&psbt)?;

        // Exact txid preservation before/after witness and untouched parent bytes.
        assert_eq!(pkg.parent(), &exit);
        assert_eq!(pkg.child().compute_txid(), unsigned_child_txid);
        assert_ne!(
            pkg.child().compute_wtxid(),
            plan.unsigned_child().compute_wtxid()
        );
        assert!(pkg.child().input[0].witness.is_empty());

        // Exact integer math: zero slack, exact planned == finalized weight, 1 sat less fails.
        let m = pkg.metrics();
        assert_eq!(m, plan.planned_metrics());
        assert_eq!(m.excess_fee_sats, 0);
        assert_eq!(m.parent_fee_sats, 0);
        assert_eq!(m.package_fee_sats, m.exact_target_fee_sats);
        assert_eq!(m.package_vsize, m.parent_vsize + m.child_vsize);
        assert!(target.is_met_by(m.package_fee_sats, m.package_vsize));
        assert!(!target.is_met_by(m.package_fee_sats - 1, m.package_vsize));
        assert_eq!(
            pkg.child().output[0].value.to_sat(),
            ANCHOR_DUST_SATS + 500_000 - m.child_fee_sats
        );
        assert_eq!(pkg.child().output[0].script_pubkey, change_script);

        // Standalone package verification and VerifiedContract-bound verification both pass.
        assert_eq!(
            pkg.verify_against_ready(
                &restored,
                std::slice::from_ref(&sponsor_input),
                anchor_vout,
                WitnessKind::P2A,
                target,
            )?,
            m
        );
        assert_eq!(
            verify_package(
                pkg.parent(),
                pkg.child(),
                std::slice::from_ref(&coin),
                std::slice::from_ref(&sponsor_input),
                anchor_vout,
                WitnessKind::P2A,
                target,
            )?,
            m
        );

        child_weights.insert(format!("{profile:?}"), m.child_weight);
    }
    // Typed two-leaf P2MR leaf script is 51 bytes vs HashCover's 50 bytes -> exact 1 WU difference.
    assert_eq!(child_weights["Typed"], child_weights["HashCover"] + 1);
    Ok(())
}

#[test]
fn taproot_and_p2wpkh_sponsors_reuse_old_signed_exit_across_rising_feerates() -> Result<()> {
    let fix = build_contract(
        Profile::Typed,
        Mode::Stateless,
        500,
        standard_anchor_output(),
        false,
        30,
    )?;
    let opening = oracle::opening(&fix.opening_key, &fix.event_id, "repay");
    let exit = fix.ready.settle("repay", opening)?;
    let original_exit_bytes = bitcoin::consensus::encode::serialize(&exit);

    // 1. Taproot key-path sponsor: exact 65-byte witness across multiple feerates.
    let (tr_coin, tr_key) = p2tr_coin(1_000_000, 61)?;
    let tr_input = SponsorInput::p2tr(tr_coin.clone())?;
    let tr_change = tr_coin.output.script_pubkey.clone();
    let mut prev_child_fee = 0u64;
    for rate_kvb in [1_500u64, 7_777, 25_000] {
        let target = FeeRate::from_sat_per_kvb(rate_kvb)?;
        let parent = ParentExit::from_ready(&fix.ready, exit.clone())?;
        let pkg = sponsor_with_signer(
            parent,
            vec![tr_input.clone()],
            ChangePolicy::RequireChange(tr_change.clone()),
            target,
            |_plan, psbt| sign_secp_psbt(psbt, 1, tr_key, None, Some(TapSighashType::All)),
        )?;
        assert_eq!(
            bitcoin::consensus::encode::serialize(pkg.parent()),
            original_exit_bytes
        );
        assert_eq!(pkg.metrics().excess_fee_sats, 0);
        assert_eq!(pkg.metrics().parent_fee_sats, 500);
        assert!(pkg.metrics().child_fee_sats > prev_child_fee);
        prev_child_fee = pkg.metrics().child_fee_sats;
    }

    // 2. P2WPKH sponsor: variable low-S DER signature handled safely without underpaying.
    let (wpkh_coin, wpkh_key) = p2wpkh_coin(1_000_000, 62)?;
    let wpkh_input = SponsorInput::p2wpkh(wpkh_coin.clone())?;
    let target = FeeRate::from_sat_per_kvb(6_250)?;
    let parent = ParentExit::from_ready(&fix.ready, exit.clone())?;
    let pkg = sponsor_with_signer(
        parent,
        vec![wpkh_input.clone()],
        ChangePolicy::RequireChange(wpkh_coin.output.script_pubkey.clone()),
        target,
        |_plan, psbt| sign_secp_psbt(psbt, 1, wpkh_key, Some(EcdsaSighashType::All), None),
    )?;
    let m = pkg.metrics();
    assert!(target.is_met_by(m.package_fee_sats, m.package_vsize));
    assert!(m.excess_fee_sats <= target.fee_for_vsize(1)?);
    assert_eq!(
        pkg.verify_against_ready(
            &fix.ready,
            &[wpkh_input],
            find_anchor_vout(&exit)?,
            WitnessKind::P2A,
            target,
        )?,
        m
    );
    Ok(())
}

#[test]
fn keyed_p2mr_anchor_timeout_quorum_numeric_and_op_return_sweep() -> Result<()> {
    // 1. Keyed P2MR anchor on a HashCover timeout exit + P2MR sponsor coin.
    let anchor_key = StatelessKey::fresh()?;
    let anchor_backup = StatelessKey::fresh()?;
    let keyed_anchor = TxOut {
        value: Amount::from_sat(330),
        script_pubkey: p2mr::payout(
            Profile::HashCover,
            anchor_key.public_key(),
            anchor_backup.public_key(),
        )?,
    };
    let fix = build_contract(
        Profile::HashCover,
        Mode::Stateful,
        0,
        keyed_anchor.clone(),
        true,
        40,
    )?;
    let timeout_exit = fix.ready.timeout()?;
    let (sponsor_coin, sponsor_key, sponsor_backup) = p2mr_coin(Profile::HashCover, 200_000, 41)?;
    let sponsor_input = SponsorInput::p2mr(sponsor_coin.clone(), Profile::HashCover)?;
    let parent = ParentExit::from_ready_at(
        &fix.ready,
        timeout_exit.clone(),
        1,
        WitnessKind::P2mrHashCover,
    )?;
    let target = FeeRate::from_sat_per_vb(4)?;
    let plan = SponsorPlan::new(
        parent,
        vec![sponsor_input.clone()],
        ChangePolicy::RequireChange(sponsor_coin.output.script_pubkey.clone()),
        target,
    )?;
    let mut psbt = plan.create_psbt()?;
    plan.sign_payout_input(
        &mut psbt,
        0,
        Profile::HashCover,
        &anchor_key,
        anchor_backup.public_key(),
    )?;
    plan.sign_payout_input(
        &mut psbt,
        1,
        Profile::HashCover,
        &sponsor_key,
        sponsor_backup.public_key(),
    )?;
    let pkg = plan.finalize(&psbt)?;
    assert_eq!(pkg.metrics().excess_fee_sats, 0);
    assert_eq!(
        pkg.verify_against_ready(
            &fix.ready,
            &[sponsor_input],
            1,
            WitnessKind::P2mrHashCover,
            target,
        )?,
        pkg.metrics()
    );

    // 2. 2-of-3 quorum numeric contract with 1-sat ephemeral P2A + exact DropDustToFee OP_RETURN sweep.
    let event = [88u8; 32];
    let beneficiary = TxOut {
        value: Amount::from_sat(100_000),
        script_pubkey: p2mr::payout(
            Profile::Typed,
            StatelessKey::fresh()?.public_key(),
            StatelessKey::fresh()?.public_key(),
        )?,
    };
    let bands = numeric::payouts(
        8,
        &[
            Band {
                through: 100,
                outputs: vec![beneficiary.clone()],
            },
            Band {
                through: 255,
                outputs: vec![beneficiary],
            },
        ],
    )?;
    let mut oracles = Vec::new();
    for i in 1..=3u8 {
        let signer = StatelessKey::fresh()?;
        let a = numeric::announce(&[i; 32], &signer, &event, 8)?;
        oracles.push((signer.public_key(), a));
    }
    let (oracle0, ann0) = oracles.remove(0);
    let terms = with_anchor(
        Terms {
            profile: Profile::Typed,
            event_id: event,
            oracle: oracle0,
            source: OutPoint::new(Txid::from_byte_array([89; 32]), 0),
            reserve: None,
            locked_sats: 100_000,
            exit_fee_sats: 0,
            outcomes: bands,
            timeout: None,
        },
        anchor_output(1)?,
    )?;
    let b = ExitSigner::fresh(Mode::Stateful, terms.exit_count())?;
    let l = ExitSigner::fresh(Mode::Stateful, terms.exit_count())?;
    let offer = contract::create_offer(contract::CreateOfferParams {
        terms,
        borrower: PartyKeys::new(&b, &StatelessKey::fresh()?),
        lender: PartyKeys::new(&l, &StatelessKey::fresh()?),
        announcement: ann0,
        policy: Some(Policy {
            threshold: 2,
            additional: oracles,
            bits: Some(8),
        }),
    })?;
    let id = offer.id()?;
    let accept = contract::accept_offer(&offer, id, l)?;
    let sign = contract::sign_accept(&offer, id, &accept, b)?;
    let ready = contract::verify_signed_contract(
        Archive {
            offer,
            accept,
            sign,
        },
        id,
    )?;
    let dir = std::env::temp_dir().join(format!("hdk-fees-num-{:016x}", getrandom::u64()?));
    let v0 = numeric::decide(
        &dir.join("0"),
        &[1; 32],
        &event,
        8,
        42,
        &ready.archive().offer.announcement,
    )?;
    let v2 = numeric::decide(
        &dir.join("2"),
        &[3; 32],
        &event,
        8,
        43,
        &ready.archive().offer.policy.as_ref().unwrap().additional[1].1,
    )?;
    std::fs::remove_dir_all(&dir)?;
    let exit = Receipt::Numeric {
        votes: vec![(0, v0), (2, v2)],
    }
    .settle(&ready)?;

    // RequireChange rejects when sponsor coin cannot cover fee + dust change; DropDustToFee succeeds with OP_RETURN.
    let parent = ParentExit::from_ready(&ready, exit)?;
    let target = FeeRate::from_sat_per_vb(10)?;
    // Probe with a large coin first to learn the exact OP_RETURN sweep fee.
    let (probe_coin, tr_key) = p2tr_coin(50_000, 91)?;
    let change_script = probe_coin.output.script_pubkey.clone();
    let probe_plan = SponsorPlan::new(
        parent.clone(),
        vec![SponsorInput::p2tr(probe_coin.clone())?],
        ChangePolicy::RequireChange(change_script.clone()),
        target,
    )?;
    // Compute exact coin value that leaves 100 sats (< 330 dust) for RequireChange, triggering DropDustToFee.
    let tight_sats = probe_plan.planned_metrics().child_fee_sats + 100 - 1;
    let mut tight_coin = probe_coin;
    tight_coin.output.value = Amount::from_sat(tight_sats);
    assert!(
        SponsorPlan::new(
            parent.clone(),
            vec![SponsorInput::p2tr(tight_coin.clone())?],
            ChangePolicy::RequireChange(change_script.clone()),
            target,
        )
        .is_err()
    );
    let sweep = sponsor_with_signer(
        parent,
        vec![SponsorInput::p2tr(tight_coin)?],
        ChangePolicy::DropDustToFee(change_script),
        target,
        |_plan, psbt| sign_secp_psbt(psbt, 1, tr_key, None, Some(TapSighashType::All)),
    )?;
    assert_eq!(sweep.child().output.len(), 1);
    assert!(sweep.child().output[0].script_pubkey.is_op_return());
    assert_eq!(sweep.child().output[0].value, Amount::ZERO);
    assert!(target.is_met_by(
        sweep.metrics().package_fee_sats,
        sweep.metrics().package_vsize
    ));
    Ok(())
}

#[test]
fn rejects_missing_wrong_unsigned_mutated_parent_and_policy_violations() -> Result<()> {
    let fix = build_contract(
        Profile::Typed,
        Mode::Stateful,
        0,
        standard_anchor_output(),
        true,
        70,
    )?;
    let other_fix = build_contract(
        Profile::Typed,
        Mode::Stateful,
        0,
        standard_anchor_output(),
        false,
        71,
    )?;
    let coin = fix.ready.funding().output[0].clone();
    let repay_exit = fix.ready.settle(
        "repay",
        oracle::opening(&fix.opening_key, &fix.event_id, "repay"),
    )?;
    let liquidate_exit = fix.ready.settle(
        "liquidate",
        oracle::opening(&fix.opening_key, &fix.event_id, "liquidate"),
    )?;
    let foreign_exit = other_fix.ready.settle(
        "repay",
        oracle::opening(&other_fix.opening_key, &other_fix.event_id, "repay"),
    )?;

    // 1. Unsigned parent rejected by both from_ready and from_transaction.
    let mut unsigned_parent = repay_exit.clone();
    unsigned_parent.input[0].witness = Witness::new();
    assert!(ParentExit::from_ready(&fix.ready, unsigned_parent.clone()).is_err());
    assert!(
        ParentExit::from_transaction(
            unsigned_parent,
            std::slice::from_ref(&coin),
            1,
            WitnessKind::P2A,
        )
        .is_err()
    );

    // 2. Foreign contract's exit rejected by from_ready.
    assert!(ParentExit::from_ready(&fix.ready, foreign_exit).is_err());

    // 3. Mutated beneficiary output on parent rejected by from_ready.
    let mut altered_beneficiary = repay_exit.clone();
    altered_beneficiary.output[0].value -= Amount::ONE_SAT;
    assert!(ParentExit::from_ready(&fix.ready, altered_beneficiary).is_err());

    // 4. Corrupted oracle opening or corrupted counterparty signature rejected by from_ready.
    let mut bad_opening = repay_exit.clone();
    let mut items: Vec<Vec<u8>> = bad_opening.input[0]
        .witness
        .iter()
        .map(|x| x.to_vec())
        .collect();
    items[2][0] ^= 1;
    bad_opening.input[0].witness = Witness::from_slice(&items);
    assert!(ParentExit::from_ready(&fix.ready, bad_opening).is_err());

    let mut bad_sig = repay_exit.clone();
    let mut items: Vec<Vec<u8>> = bad_sig.input[0]
        .witness
        .iter()
        .map(|x| x.to_vec())
        .collect();
    items[0][0] ^= 1;
    bad_sig.input[0].witness = Witness::from_slice(&items);
    assert!(ParentExit::from_ready(&fix.ready, bad_sig).is_err());

    // Do not prepare an ambiguous exit for a sponsor that discovers P2A by script.
    let mut duplicate = fix.ready.archive().offer.terms.clone();
    assert!(with_anchor(duplicate.clone(), standard_anchor_output()).is_err());
    for outputs in duplicate.outcomes.values_mut() {
        outputs.retain(|o| o.script_pubkey != standard_anchor_output().script_pubkey);
    }
    duplicate.timeout = Some(Timeout {
        height: 500,
        outputs: repay_exit.output.clone(),
    });
    assert!(with_anchor(duplicate, standard_anchor_output()).is_err());

    // 5. Sub-dust anchor with non-zero exit_fee_sats rejected by with_anchor and from_transaction.
    let bad_terms_res = build_contract(
        Profile::Typed,
        Mode::Stateful,
        500,
        anchor_output(1)?,
        false,
        72,
    );
    assert!(bad_terms_res.is_err());
    let mut dust_nonzero_fee = repay_exit.clone();
    dust_nonzero_fee.output[1].value = Amount::from_sat(1); // fee becomes 239 > 0 with 1-sat dust!
    assert!(
        ParentExit::from_transaction(
            dust_nonzero_fee,
            std::slice::from_ref(&coin),
            1,
            WitnessKind::P2A,
        )
        .is_err()
    );

    // Build a valid package for repay_exit, then test wrong-parent & PSBT attacks.
    let (tr_coin, tr_key) = p2tr_coin(500_000, 75)?;
    let tr_input = SponsorInput::p2tr(tr_coin.clone())?;
    let target = FeeRate::from_sat_per_vb(10)?;
    let parent = ParentExit::from_ready(&fix.ready, repay_exit.clone())?;
    let plan = SponsorPlan::new(
        parent.clone(),
        vec![tr_input.clone()],
        ChangePolicy::RequireChange(tr_coin.output.script_pubkey.clone()),
        target,
    )?;
    let mut psbt = plan.create_psbt()?;
    sign_secp_psbt(&mut psbt, 1, tr_key, None, Some(TapSighashType::All))?;
    let pkg = plan.finalize(&psbt)?;

    // 6. Wrong parent (liquidate_exit instead of repay_exit) rejected by verify_package!
    assert!(
        verify_package(
            &liquidate_exit,
            pkg.child(),
            std::slice::from_ref(&coin),
            std::slice::from_ref(&tr_input),
            find_anchor_vout(&liquidate_exit)?,
            WitnessKind::P2A,
            target,
        )
        .is_err()
    );

    // 7. Wrong non_witness_utxo in PSBT rejected by finalize.
    let mut bad_psbt = psbt.clone();
    bad_psbt.inputs[0].non_witness_utxo = Some(liquidate_exit.clone());
    assert!(plan.finalize(&bad_psbt).is_err());

    // 8. Witness stuffing on P2A anchor rejected by finalize and verify_package.
    let mut stuffed_psbt = psbt.clone();
    stuffed_psbt.inputs[0].final_script_witness = Some(Witness::from_slice(&[&[0x01]]));
    assert!(plan.finalize(&stuffed_psbt).is_err());
    let mut stuffed_child = pkg.child().clone();
    stuffed_child.input[0].witness = Witness::from_slice(&[&[0x01]]);
    assert!(
        verify_package(
            &repay_exit,
            &stuffed_child,
            std::slice::from_ref(&coin),
            std::slice::from_ref(&tr_input),
            1,
            WitnessKind::P2A,
            target,
        )
        .is_err()
    );

    // 9. Wrong sighash (TapSighashType::Default instead of All) rejected.
    let mut default_sighash_psbt = plan.create_psbt()?;
    sign_secp_psbt(
        &mut default_sighash_psbt,
        1,
        tr_key,
        None,
        Some(TapSighashType::Default),
    )?;
    assert!(plan.finalize(&default_sighash_psbt).is_err());

    // 10. Higher target feerate than package paid rejected by verify_package.
    assert!(
        verify_package(
            &repay_exit,
            pkg.child(),
            std::slice::from_ref(&coin),
            std::slice::from_ref(&tr_input),
            1,
            WitnessKind::P2A,
            FeeRate::from_sat_per_kvb(target.sat_per_kvb() + 1)?,
        )
        .is_err()
    );

    // 11. Wrong P2MR profile rejected during signing and finalization.
    let (p2mr_typed_coin, k1, k2) = p2mr_coin(Profile::Typed, 500_000, 76)?;
    let wrong_profile_plan = SponsorPlan::new(
        parent.clone(),
        vec![SponsorInput::p2mr(
            p2mr_typed_coin.clone(),
            Profile::HashCover,
        )?],
        ChangePolicy::RequireChange(tr_coin.output.script_pubkey.clone()),
        target,
    )?;
    let mut wrong_psbt = wrong_profile_plan.create_psbt()?;
    assert!(
        wrong_profile_plan
            .sign_payout_input(&mut wrong_psbt, 1, Profile::Typed, &k1, k2.public_key())
            .is_err()
    );

    // 12. Conflicting sponsor coin (same as funding collateral outpoint) & invalid change scripts rejected.
    let conflict = SponsorInput::p2mr(
        Reserve {
            outpoint: fix.ready.outpoint(),
            output: coin,
        },
        Profile::Typed,
    )?;
    assert!(
        SponsorPlan::new(
            parent.clone(),
            vec![conflict],
            ChangePolicy::RequireChange(tr_coin.output.script_pubkey.clone()),
            target,
        )
        .is_err()
    );
    assert!(
        SponsorPlan::new(
            parent.clone(),
            vec![tr_input.clone(), tr_input.clone()],
            ChangePolicy::RequireChange(tr_coin.output.script_pubkey.clone()),
            target,
        )
        .is_err()
    );
    assert!(
        SponsorPlan::new(
            parent.clone(),
            vec![tr_input.clone()],
            ChangePolicy::RequireChange(anchor_script()),
            target,
        )
        .is_err()
    );
    assert!(
        SponsorPlan::new(
            parent,
            vec![tr_input],
            ChangePolicy::RequireChange(ScriptBuf::new_op_return([])),
            target,
        )
        .is_err()
    );

    // 13. Parent already meeting target feerate rejected.
    let rich_fix = build_contract(
        Profile::Typed,
        Mode::Stateful,
        50_000,
        standard_anchor_output(),
        false,
        79,
    )?;
    let rich_exit = rich_fix.ready.settle(
        "repay",
        oracle::opening(&rich_fix.opening_key, &rich_fix.event_id, "repay"),
    )?;
    let rich_parent = ParentExit::from_ready(&rich_fix.ready, rich_exit)?;
    assert!(
        SponsorPlan::new(
            rich_parent,
            vec![SponsorInput::p2tr(tr_coin.clone())?],
            ChangePolicy::RequireChange(tr_coin.output.script_pubkey),
            FeeRate::from_sat_per_vb(10)?,
        )
        .is_err()
    );
    Ok(())
}

#[test]
fn multi_input_sponsor_combines_taproot_and_p2mr_coins_exactly() -> Result<()> {
    let fix = build_contract(
        Profile::HashCover,
        Mode::Stateful,
        0,
        standard_anchor_output(),
        false,
        95,
    )?;
    let exit = fix.ready.settle(
        "liquidate",
        oracle::opening(&fix.opening_key, &fix.event_id, "liquidate"),
    )?;
    let (tr_coin, tr_key) = p2tr_coin(15_000, 96)?;
    let (mr_coin, mr_key, mr_backup) = p2mr_coin(Profile::HashCover, 25_000, 97)?;
    let inputs = vec![
        SponsorInput::p2tr(tr_coin.clone())?,
        SponsorInput::p2mr(mr_coin.clone(), Profile::HashCover)?,
    ];
    let target = FeeRate::from_sat_per_kvb(12_345)?;
    let parent = ParentExit::from_ready(&fix.ready, exit)?;
    let pkg = sponsor_with_signer(
        parent,
        inputs.clone(),
        ChangePolicy::RequireChange(tr_coin.output.script_pubkey.clone()),
        target,
        |plan, psbt| {
            sign_secp_psbt(psbt, 1, tr_key, None, Some(TapSighashType::All))?;
            plan.sign_payout_input(psbt, 2, Profile::HashCover, &mr_key, mr_backup.public_key())?;
            Ok(())
        },
    )?;
    let m = pkg.metrics();
    assert_eq!(m.excess_fee_sats, 0);
    assert_eq!(m.package_fee_sats, m.exact_target_fee_sats);
    assert_eq!(
        pkg.verify_against_ready(
            &fix.ready,
            &inputs,
            find_anchor_vout(pkg.parent())?,
            WitnessKind::P2A,
            target,
        )?,
        m
    );

    // Exact-package-fee constructor supports single-satoshi fee pinning and RBF increments.
    let exact_total = m.exact_target_fee_sats + 1;
    let exact_plan = SponsorPlan::with_exact_package_fee(
        ParentExit::from_ready(&fix.ready, pkg.parent().clone())?,
        inputs,
        ChangePolicy::RequireChange(tr_coin.output.script_pubkey),
        exact_total,
    )?;
    let mut exact_psbt = exact_plan.create_psbt()?;
    sign_secp_psbt(&mut exact_psbt, 1, tr_key, None, Some(TapSighashType::All))?;
    exact_plan.sign_payout_input(
        &mut exact_psbt,
        2,
        Profile::HashCover,
        &mr_key,
        mr_backup.public_key(),
    )?;
    let exact_pkg = exact_plan.finalize(&exact_psbt)?;
    assert_eq!(exact_pkg.metrics().package_fee_sats, exact_total);
    assert_eq!(exact_pkg.metrics().excess_fee_sats, 0);
    assert_eq!(exact_pkg.metrics().child_vsize, m.child_vsize);
    Ok(())
}

#[cfg(feature = "first-use")]
#[test]
fn replan_the_child_on_restore_without_changing_any_exit_byte() -> Result<()> {
    use hdk::signing::first_use::{FirstUse, savings_wu};
    for profile in [Profile::Typed, Profile::HashCover] {
        let contract = build_contract(
            profile,
            Mode::Stateful,
            0,
            standard_anchor_output(),
            false,
            17,
        )?;
        let opening = oracle::opening(&contract.opening_key, &contract.event_id, "liquidate");
        let exit = contract.ready.settle("liquidate", opening)?;
        let parent = ParentExit::from_ready(&contract.ready, exit.clone())?;
        let mut seed = [0; 48];
        let signer = FirstUse::create(|_, s| {
            seed = *s;
            Ok(())
        })?;
        let primary = signer.public_key();
        let other = StatelessKey::fresh()?.public_key();
        let (mut coin, _, _) = p2mr_coin(profile, 100_000, 90)?;
        let change = ChangePolicy::RequireChange(coin.output.script_pubkey.clone());
        coin.output.script_pubkey = p2mr::payout(profile, primary, other)?;
        let short = SponsorInput::new(coin.clone(), WitnessKind::P2mrFirstUse(profile))?;
        let long = SponsorInput::p2mr(coin, profile)?;
        let rate = FeeRate::from_sat_per_kvb(5123)?;
        let plan = |input| SponsorPlan::new(parent.clone(), vec![input], change.clone(), rate);
        let compact = plan(short.clone())?;
        let mut p = compact.create_psbt()?;
        signer.sign(compact.payout_input_request(&mut p, 1, profile, primary, other)?)?;
        let first = compact.finalize(&p)?;
        assert_eq!(first.metrics(), compact.planned_metrics());
        drop(signer);
        let restored = StatelessKey::restore(&seed, primary)?;
        let mut mismatched = compact.create_psbt()?;
        compact.sign_payout_input(&mut mismatched, 1, profile, &restored, other)?;
        assert!(compact.finalize(&mismatched).is_err());
        let fallback = plan(long.clone())?;
        let mut revised = fallback.create_psbt()?;
        fallback.sign_payout_input(&mut revised, 1, profile, &restored, other)?;
        let second = fallback.finalize(&revised)?;
        assert_eq!(second.metrics(), fallback.planned_metrics());
        assert_eq!(
            second.metrics().child_weight - first.metrics().child_weight,
            savings_wu()
        );
        assert_ne!(first.child().compute_txid(), second.child().compute_txid());
        for (pkg, input, wrong) in [(&first, &short, &long), (&second, &long, &short)] {
            assert_eq!(pkg.parent(), &exit);
            assert_eq!(pkg.metrics().excess_fee_sats, 0);
            let verify = |input: &SponsorInput| {
                pkg.verify_against_ready(
                    &contract.ready,
                    std::slice::from_ref(input),
                    2,
                    WitnessKind::P2A,
                    rate,
                )
            };
            assert_eq!(verify(input)?, pkg.metrics());
            assert!(verify(wrong).is_err());
        }
    }
    Ok(())
}
