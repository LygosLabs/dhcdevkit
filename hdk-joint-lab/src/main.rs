//! Isolated joint signature size experiment using fresh, disposable test coins.
#![forbid(unsafe_code)]
use anyhow::{Context, Result, ensure};
use hdk::{
    bitcoin::{
        Amount, OutPoint, Psbt, ScriptBuf, Transaction, TxOut, consensus::encode::serialize_hex,
    },
    contract::{
        self, Archive, PartyKeys, Reserve, Terms, VerifiedContract,
        delivery::{BackupAck, Role},
        fees::{
            ANCHOR_DUST_SATS, ChangePolicy, FeeRate, ParentExit, SponsorInput, SponsorPlan,
            WitnessKind, find_anchor_vout, standard_anchor_output, verify_package,
        },
        funding::{Funding, InputPath, SpendMode, SpliceApprovals, create_dhc_splice_input},
        spend::Spend,
    },
    oracle,
    p2mr::{self, Profile},
    signing::{
        ExitSigner, Key, Mode, StatelessKey,
        first_use::{self, FirstUse, Retired},
    },
    wire,
};
use serde_json::{Value, json};
use std::{
    fs,
    io::{self, Write},
};

const LOCK: u64 = 10_000_000;
const FEE: u64 = 10_000;
const SPONSOR_SATS: u64 = 500_000;
const PARENT_FEE: u64 = 1;
const DEFAULT_TARGET_KVB: u64 = 5_123;
const DEFAULT_BUMP_KVB: u64 = 15_000;

struct FixtureKey {
    live: FirstUse,
    key: Key,
    seed: [u8; 48],
}

impl FixtureKey {
    fn fresh() -> Result<Self> {
        let mut backed_up = None;
        let live = FirstUse::create(|key, seed| {
            backed_up = Some((key, *seed));
            Ok(())
        })?;
        let (key, seed) = backed_up.context("missing first-use backup")?;
        ensure!(key == live.public_key(), "unexpected first-use public key");
        Ok(Self { live, key, seed })
    }

    fn public_key(&self) -> Key {
        self.key
    }

    fn live(&self) -> &FirstUse {
        &self.live
    }

    // Drop the only live one-use capability and reconstruct stateless-only
    // signing from the saved backup seed. No short signing ability is imported.
    fn restore_stateless(self) -> Result<StatelessKey> {
        let Self { live, key, seed } = self;
        drop(live);
        let restored = StatelessKey::restore(&seed, key)?;
        ensure!(
            StatelessKey::from_seed(&seed)?.public_key() != key,
            "depth-one key matched depth-zero recovery"
        );
        Ok(restored)
    }
}

struct Wallet {
    profile: Profile,
    script: ScriptBuf,
    primary: FixtureKey,
    backup: Key,
}

impl Wallet {
    fn new(profile: Profile) -> Result<Self> {
        let primary = FixtureKey::fresh()?;
        let backup = StatelessKey::fresh()?.public_key();
        let script = p2mr::payout(profile, primary.public_key(), backup)?;
        Ok(Self {
            profile,
            script,
            primary,
            backup,
        })
    }

    fn output(&self, sats: u64) -> TxOut {
        TxOut {
            value: Amount::from_sat(sats),
            script_pubkey: self.script.clone(),
        }
    }

    fn path(&self, mode: SpendMode) -> InputPath<'static> {
        InputPath::Payout {
            profile: self.profile,
            keys: [self.primary.public_key(), self.backup],
            mode,
        }
    }

    // Produce two independently signed PSBTs for the same wallet input: one
    // short first-use PSBT via HDK's FirstUse signer, then a stateless PSBT
    // after retiring the live capability and restoring stateless-only signing.
    fn approve_psbts(
        self,
        ready: &VerifiedContract,
        base: &Psbt,
        index: usize,
    ) -> Result<(Psbt, Psbt)> {
        let key = self.primary.public_key();
        let mut short_psbt = base.clone();
        self.primary.live().sign(ready.payout_input_request(
            &mut short_psbt,
            index,
            self.profile,
            key,
            self.backup,
        )?)?;
        let mut retry_psbt = base.clone();
        self.primary.live().sign(ready.payout_input_request(
            &mut retry_psbt,
            index,
            self.profile,
            key,
            self.backup,
        )?)?;
        ensure!(
            retry_psbt.inputs[index].final_script_witness
                == short_psbt.inputs[index].final_script_witness,
            "first-use wallet retry differed"
        );
        let fallback = self.primary.restore_stateless()?;
        let mut long_psbt = base.clone();
        ready.sign_payout_input(&mut long_psbt, index, self.profile, &fallback, self.backup)?;
        Ok((short_psbt, long_psbt))
    }
}

struct Loan {
    ready: VerifiedContract,
    opening: [u8; 32],
    psbt: Psbt,
}

fn prepare(
    name: &str,
    wallet: &Wallet,
    inputs: Vec<Reserve>,
    amount: u64,
    change: Vec<TxOut>,
    funding_fee: u64,
    keys: [&FirstUse; 2],
) -> Result<Loan> {
    let mut event_id = [0u8; 32];
    let mut secret = [0u8; 32];
    getrandom::fill(&mut event_id)?;
    getrandom::fill(&mut secret)?;
    let attester = StatelessKey::fresh()?;
    let mut outcomes = std::collections::BTreeMap::new();
    for label in ["repay", "cancel"] {
        outcomes.insert(label.to_string(), vec![wallet.output(amount - FEE)]);
    }
    for i in 1..=10 {
        let liquidator = Wallet::new(wallet.profile)?;
        outcomes.insert(
            format!("liquidate-{i:02}"),
            vec![liquidator.output(amount - FEE)],
        );
    }
    let terms = Terms {
        profile: wallet.profile,
        event_id,
        oracle: attester.public_key(),
        source: inputs[0].outpoint,
        reserve: None,
        locked_sats: amount,
        exit_fee_sats: FEE,
        outcomes,
        timeout: None,
    };
    let announcement = oracle::announce(&secret, &attester, &event_id, terms.outcomes.keys())?;
    let signer = || ExitSigner::fresh(Mode::Stateful, terms.exit_count());
    let (b, l) = (signer()?, signer()?);
    let offer = contract::create_offer(contract::CreateOfferParams {
        terms,
        borrower: PartyKeys {
            exits: b.public_key(),
            joint: keys[0].public_key(),
        },
        lender: PartyKeys {
            exits: l.public_key(),
            joint: keys[1].public_key(),
        },
        announcement,
        policy: None,
    })?
    .with_funding(Funding {
        inputs,
        change,
        fee_sats: funding_fee,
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
    let frame = wire::encode(ready.archive())?;
    let save = |role: Role, key: &FirstUse| -> Result<BackupAck> {
        let path = format!("{name}-{role:?}.hdk");
        let mut file = fs::File::create_new(&path)?;
        file.write_all(&frame)?;
        file.sync_all()?;
        let saved = fs::read(path)?;
        let request = BackupAck::request_after_readback(&ready, role, &saved)?;
        ensure!(
            !request.is_spend() && key.approve(&request).is_err(),
            "backup acknowledgment must reject short signing"
        );
        request.sign(key.stateless())
    };
    let psbt = ready.funding_after_backups(
        &save(Role::Borrower, keys[0])?,
        &save(Role::Lender, keys[1])?,
    )?;
    Ok(Loan {
        ready,
        opening: oracle::opening(&secret, &event_id, "repay"),
        psbt,
    })
}

fn verify_backup_acks(
    ready: &VerifiedContract,
    borrower: &StatelessKey,
    lender: &StatelessKey,
) -> Result<()> {
    let ack_b = BackupAck::after_readback(
        ready,
        Role::Borrower,
        borrower,
        &fs::read("old-Borrower.hdk")?,
    )?;
    let ack_l =
        BackupAck::after_readback(ready, Role::Lender, lender, &fs::read("old-Lender.hdk")?)?;
    Ok(ready.verify_backups(&ack_b, &ack_l)?)
}

fn check_retired(signer: &FixtureKey, close: &contract::close::CooperativeClose<'_>) -> Result<()> {
    let request = close.request(close.transaction().compute_txid(), signer.public_key())?;
    let err = signer
        .live()
        .approve(&request)
        .expect_err("retired first-use key must reject a different transaction");
    ensure!(err.is::<Retired>(), "expected Retired error, got: {err:#}");
    Ok(())
}

fn check_savings(txs: &[Transaction]) -> Result<()> {
    let saved = first_use::savings_wu();
    ensure!(txs.len() == 4, "expected four joint witness combinations");
    let base = txs[0].weight().to_wu();
    ensure!(
        txs[1].weight().to_wu() - base == saved
            && txs[2].weight().to_wu() - base == saved
            && txs[3].weight().to_wu() - base == 2 * saved,
        "unexpected joint witness savings"
    );
    Ok(())
}

fn render(tx: &Transaction) -> Value {
    json!({"raw":serialize_hex(tx), "vbytes":tx.vsize(),"weight":tx.weight().to_wu()})
}

fn run_sponsored(profile: Profile) -> Result<()> {
    let parent_mode = std::env::args()
        .nth(3)
        .context("expected short-short or stateless-stateless")?;
    ensure!(
        matches!(parent_mode.as_str(), "short-short" | "stateless-stateless"),
        "unknown parent mode {parent_mode}"
    );
    let child_mode = std::env::args()
        .nth(4)
        .context("expected first-use, stateless or first-use-rbf-stateless")?;
    ensure!(
        matches!(
            child_mode.as_str(),
            "first-use" | "stateless" | "first-use-rbf-stateless"
        ),
        "unknown child mode {child_mode}"
    );
    let target_kvb: u64 = match std::env::args().nth(5) {
        Some(v) => v.parse()?,
        None => DEFAULT_TARGET_KVB,
    };
    let bump_kvb: u64 = match std::env::args().nth(6) {
        Some(v) => v.parse()?,
        None => DEFAULT_BUMP_KVB,
    };

    let wallet = Wallet::new(profile)?;
    let source = Wallet::new(profile)?;
    let sponsor = Wallet::new(profile)?;
    println!(
        "{}",
        json!([&source.script, &sponsor.script, &wallet.script])
    );
    io::stdout().flush()?;
    let mut line = String::new();
    io::stdin().read_line(&mut line)?;
    let coins: Vec<OutPoint> = serde_json::from_str(&line)?;
    ensure!(coins.len() == 2, "expected funding and sponsor coins");

    let b = FixtureKey::fresh()?;
    let l = FixtureKey::fresh()?;
    let original = prepare(
        "old",
        &wallet,
        vec![Reserve {
            outpoint: coins[0],
            output: source.output(10_500_000),
        }],
        LOCK,
        vec![wallet.output(490_000)],
        FEE,
        [b.live(), l.live()],
    )?;
    let old = &original.ready;
    let (short_lock_psbt, _) = source.approve_psbts(old, &original.psbt, 0)?;
    let short_lock = old.finalize_funding(&short_lock_psbt, &[])?;
    old.verify_signed_funding(&short_lock, &[])?;

    // One-input authorized rollover committing successor plus 240-sat P2A anchor,
    // with 1-sat baseline parent fee and no ordinary change or beneficiary output.
    let locked_sats = LOCK - ANCHOR_DUST_SATS - PARENT_FEE;
    let n1 = FixtureKey::fresh()?;
    let n2 = FixtureKey::fresh()?;
    let next = prepare(
        "new",
        &wallet,
        vec![create_dhc_splice_input(old)],
        locked_sats,
        vec![standard_anchor_output()],
        PARENT_FEE,
        [n1.live(), n2.live()],
    )?;
    ensure!(
        next.ready.funding().input.len() == 1
            && next.ready.funding().output.len() == 2
            && find_anchor_vout(next.ready.funding())? == 1,
        "unexpected one-input anchored rollover structure"
    );

    let mode = if parent_mode == "short-short" {
        SpendMode::FirstUse
    } else {
        SpendMode::Stateless
    };
    let quote = next.ready.estimate_funding_paths(&[InputPath::Splice {
        previous: old,
        borrower: mode,
        lender: mode,
    }])?;
    let est_unsigned_wu = next.ready.estimate_funding_weight(&[old])?.to_wu();
    ensure!(
        next.ready
            .estimate_approved_funding_weight(&next.psbt, &[old])?
            .to_wu()
            == est_unsigned_wu,
        "empty PSBT estimate differed from estimate_funding_weight"
    );

    let (combined, est_after_lender_wu, est_approved_wu) = if parent_mode == "short-short" {
        let mut l_psbt = next.psbt.clone();
        l.live().sign(
            next.ready
                .splice_input_request(&mut l_psbt, old, l.public_key())?,
        )?;
        ensure!(
            next.ready.verify_lender_preapproval(&l_psbt, old)? == 0,
            "unexpected lender preapproval input"
        );
        let after_lender = next
            .ready
            .estimate_approved_funding_weight(&l_psbt, &[old])?
            .to_wu();
        ensure!(
            after_lender == est_unsigned_wu - first_use::savings_wu(),
            "lender short preapproval weight estimate mismatch"
        );
        let mut b_psbt = next.psbt.clone();
        b.live().sign(
            next.ready
                .splice_input_request(&mut b_psbt, old, b.public_key())?,
        )?;
        let mut merged = l_psbt;
        next.ready.combine_funding_psbt(&mut merged, b_psbt)?;
        let approved = next
            .ready
            .estimate_approved_funding_weight(&merged, &[old])?
            .to_wu();
        ensure!(
            approved == est_unsigned_wu - 2 * first_use::savings_wu(),
            "short-short approved weight estimate mismatch"
        );
        (merged, after_lender, approved)
    } else {
        let b_stateless = b.restore_stateless()?;
        let l_stateless = l.restore_stateless()?;
        let mut l_psbt = next.psbt.clone();
        next.ready
            .sign_splice_input(&mut l_psbt, old, &l_stateless)?;
        ensure!(
            next.ready.verify_lender_preapproval(&l_psbt, old)? == 0,
            "unexpected stateless lender preapproval input"
        );
        let after_lender = next
            .ready
            .estimate_approved_funding_weight(&l_psbt, &[old])?
            .to_wu();
        ensure!(
            after_lender == est_unsigned_wu,
            "stateless lender preapproval estimate changed"
        );
        let mut b_psbt = next.psbt.clone();
        next.ready
            .sign_splice_input(&mut b_psbt, old, &b_stateless)?;
        let mut merged = l_psbt;
        next.ready.combine_funding_psbt(&mut merged, b_psbt)?;
        let approved = next
            .ready
            .estimate_approved_funding_weight(&merged, &[old])?
            .to_wu();
        ensure!(
            approved == est_unsigned_wu,
            "stateless-stateless approved estimate changed"
        );
        (merged, after_lender, approved)
    };

    ensure!(
        next.ready.verify_splice_approvals(&combined, &[old])?
            == [SpliceApprovals {
                input: 0,
                borrower: true,
                lender: true,
            }],
        "unexpected rollover approvals"
    );
    let signed_parent = next.ready.finalize_funding(&combined, &[old])?;
    ensure!(
        signed_parent.weight() == quote.planned && quote.stateless.to_wu() == est_unsigned_wu,
        "pre-sign funding quote differed from sponsored parent"
    );
    ensure!(
        signed_parent.weight().to_wu() == est_approved_wu,
        "approved preflight parent weight differed from actual"
    );
    next.ready.verify_signed_funding(&signed_parent, &[old])?;
    let mut bad_parent = signed_parent.clone();
    bad_parent.input[0].witness = hdk::bitcoin::Witness::new();
    ensure!(
        next.ready
            .verify_signed_funding(&bad_parent, &[old])
            .is_err(),
        "verify_signed_funding accepted stripped witness"
    );
    ensure!(
        old.identify_spend(&signed_parent, Some(&next.ready))?
            == Spend::Splice {
                successor: next.ready.id(),
                input: 0,
            },
        "unrecognized anchored rollover"
    );

    let parent_exit = ParentExit::from_signed_funding(&next.ready, signed_parent.clone(), &[old])?;
    ensure!(
        parent_exit.anchor_vout() == 1
            && parent_exit.fee_sats() == PARENT_FEE
            && parent_exit.weight() == signed_parent.weight().to_wu()
            && parent_exit.vsize() == signed_parent.vsize() as u64,
        "unexpected ParentExit metrics"
    );

    let sponsor_coin = Reserve {
        outpoint: coins[1],
        output: sponsor.output(SPONSOR_SATS),
    };
    let sponsor_script = sponsor.script.clone();
    let sponsor_key = sponsor.primary.public_key();
    let sponsor_backup = sponsor.backup;
    let change_policy = ChangePolicy::RequireChange(sponsor_script);
    let target_rate = FeeRate::from_sat_per_kvb(target_kvb)?;
    let bump_rate = FeeRate::from_sat_per_kvb(bump_kvb)?;

    let short_input = SponsorInput::new(sponsor_coin.clone(), WitnessKind::P2mrFirstUse(profile))?;
    let long_input = SponsorInput::new(sponsor_coin, WitnessKind::for_p2mr_profile(profile))?;

    let (planned_metrics, pkg, underfunded_child, bump_json) = if child_mode == "stateless" {
        let restored = sponsor.primary.restore_stateless()?;
        let plan = SponsorPlan::new(
            parent_exit.clone(),
            vec![long_input.clone()],
            change_policy.clone(),
            target_rate,
        )?;
        let planned = plan.planned_metrics();
        let mut psbt = plan.create_psbt()?;
        plan.sign_payout_input(&mut psbt, 1, profile, &restored, sponsor_backup)?;
        let pkg = plan.finalize(&psbt)?;
        ensure!(
            pkg.metrics() == planned && pkg.metrics().excess_fee_sats == 0,
            "stateless child metrics mismatch"
        );
        ensure!(
            verify_package(
                pkg.parent(),
                pkg.child(),
                std::slice::from_ref(old.collateral()),
                std::slice::from_ref(&long_input),
                1,
                WitnessKind::P2A,
                target_rate,
            )? == pkg.metrics(),
            "stateless package verification mismatch"
        );
        ensure!(
            verify_package(
                pkg.parent(),
                pkg.child(),
                std::slice::from_ref(old.collateral()),
                std::slice::from_ref(&short_input),
                1,
                WitnessKind::P2A,
                target_rate,
            )
            .is_err(),
            "stateless child accepted as first-use"
        );

        // Exact integer boundary: 1 satoshi short of target_rate must fail on node.
        let short_total = pkg.metrics().exact_target_fee_sats - 1;
        let short_plan = SponsorPlan::with_exact_package_fee(
            parent_exit,
            vec![long_input],
            change_policy,
            short_total,
        )?;
        let mut short_psbt = short_plan.create_psbt()?;
        short_plan.sign_payout_input(&mut short_psbt, 1, profile, &restored, sponsor_backup)?;
        let short_pkg = short_plan.finalize(&short_psbt)?;
        ensure!(
            short_pkg.metrics().child_vsize == pkg.metrics().child_vsize
                && short_pkg.metrics().package_fee_sats == short_total,
            "unexpected 1-sat-short child metrics"
        );
        (planned, pkg, Some(render(short_pkg.child())), Value::Null)
    } else {
        let plan = SponsorPlan::new(
            parent_exit.clone(),
            vec![short_input.clone()],
            change_policy.clone(),
            target_rate,
        )?;
        let planned = plan.planned_metrics();
        let mut psbt = plan.create_psbt()?;
        sponsor.primary.live().sign(plan.payout_input_request(
            &mut psbt,
            1,
            profile,
            sponsor_key,
            sponsor_backup,
        )?)?;
        let mut retry_psbt = plan.create_psbt()?;
        sponsor.primary.live().sign(plan.payout_input_request(
            &mut retry_psbt,
            1,
            profile,
            sponsor_key,
            sponsor_backup,
        )?)?;
        ensure!(
            retry_psbt.inputs[1].final_script_witness == psbt.inputs[1].final_script_witness,
            "first-use sponsor retry differed"
        );
        let pkg = plan.finalize(&psbt)?;
        ensure!(
            pkg.metrics() == planned && pkg.metrics().excess_fee_sats == 0,
            "first-use child metrics mismatch"
        );
        ensure!(
            verify_package(
                pkg.parent(),
                pkg.child(),
                std::slice::from_ref(old.collateral()),
                std::slice::from_ref(&short_input),
                1,
                WitnessKind::P2A,
                target_rate,
            )? == pkg.metrics(),
            "first-use package verification mismatch"
        );
        ensure!(
            verify_package(
                pkg.parent(),
                pkg.child(),
                std::slice::from_ref(old.collateral()),
                std::slice::from_ref(&long_input),
                1,
                WitnessKind::P2A,
                target_rate,
            )
            .is_err(),
            "first-use child accepted as stateless"
        );

        // Once the first-use sponsor key signed child1, a different child plan must fail with Retired.
        let diff_plan = SponsorPlan::new(
            parent_exit.clone(),
            vec![short_input],
            change_policy.clone(),
            bump_rate,
        )?;
        let mut diff_psbt = diff_plan.create_psbt()?;
        let err = sponsor
            .primary
            .live()
            .sign(diff_plan.payout_input_request(
                &mut diff_psbt,
                1,
                profile,
                sponsor_key,
                sponsor_backup,
            )?)
            .expect_err("retired sponsor first-use key must reject a different child");
        ensure!(err.is::<Retired>(), "expected Retired error, got: {err:#}");

        // Drop the live first-use sponsor key and restore stateless-only capability.
        let restored = sponsor.primary.restore_stateless()?;
        let mut mismatched = plan.create_psbt()?;
        plan.sign_payout_input(&mut mismatched, 1, profile, &restored, sponsor_backup)?;
        ensure!(
            plan.finalize(&mismatched).is_err(),
            "P2mrFirstUse plan accepted stateless signature"
        );

        let bump = if child_mode == "first-use-rbf-stateless" {
            let bump_plan = SponsorPlan::new(
                parent_exit,
                vec![long_input.clone()],
                change_policy,
                bump_rate,
            )?;
            let bump_planned = bump_plan.planned_metrics();
            let mut bump_psbt = bump_plan.create_psbt()?;
            bump_plan.sign_payout_input(&mut bump_psbt, 1, profile, &restored, sponsor_backup)?;
            let bump_pkg = bump_plan.finalize(&bump_psbt)?;
            ensure!(
                bump_pkg.metrics() == bump_planned && bump_pkg.metrics().excess_fee_sats == 0,
                "RBF bump child metrics mismatch"
            );
            ensure!(
                bump_pkg.parent() == pkg.parent()
                    && bump_pkg.child().compute_txid() != pkg.child().compute_txid()
                    && bump_pkg.metrics().child_weight - pkg.metrics().child_weight
                        == first_use::savings_wu(),
                "unexpected RBF bump relationship"
            );
            ensure!(
                verify_package(
                    bump_pkg.parent(),
                    bump_pkg.child(),
                    std::slice::from_ref(old.collateral()),
                    std::slice::from_ref(&long_input),
                    1,
                    WitnessKind::P2A,
                    bump_rate,
                )? == bump_pkg.metrics(),
                "RBF bump package verification mismatch"
            );
            json!({
                "planned_metrics": bump_planned,
                "actual_metrics": bump_pkg.metrics(),
                "child": render(bump_pkg.child()),
                "expected_change_sats": bump_pkg.child().output[0].value.to_sat(),
            })
        } else {
            Value::Null
        };
        (planned, pkg, None, bump)
    };

    let predecessor = hex::encode(old.id());
    let next_id = next.ready.id();
    let (outpoint, coin) = (next.ready.outpoint(), next.ready.collateral().clone());
    let opening = next.opening;
    drop(next);
    let restored_loan =
        VerifiedContract::restore_pinned(&fs::read("new-Borrower.hdk")?, next_id, outpoint, &coin)?;
    let repay = restored_loan.settle("repay", opening)?;
    let repay_sats = locked_sats - FEE;
    ensure!(
        repay.output == [wallet.output(repay_sats)],
        "unexpected successor repay output"
    );

    println!(
        "{}",
        json!({
            "old": predecessor,
            "lock": render(&short_lock),
            "parent": render(pkg.parent()),
            "parent_preflight": {
                "unsigned_weight": est_unsigned_wu,
                "unsigned_vbytes": est_unsigned_wu.div_ceil(4),
                "after_lender_weight": est_after_lender_wu,
                "approved_weight": est_approved_wu,
                "approved_vbytes": est_approved_wu.div_ceil(4),
            },
            "planned_metrics": planned_metrics,
            "actual_metrics": pkg.metrics(),
            "child": render(pkg.child()),
            "expected_change_sats": pkg.child().output[0].value.to_sat(),
            "underfunded_child": underfunded_child,
            "bump": bump_json,
            "next": {
                "id": hex::encode(next_id),
                "locked_sats": locked_sats,
                "repay_sats": repay_sats,
                "repay": render(&repay),
            },
        })
    );
    Ok(())
}

fn main() -> Result<()> {
    let profile = match std::env::args().nth(1).as_deref() {
        Some("typed") => Profile::Typed,
        Some("hash-cover") => Profile::HashCover,
        _ => anyhow::bail!("expected typed or hash-cover"),
    };
    let action = std::env::args()
        .nth(2)
        .context("expected renewal, add, close or sponsored")?;
    if action == "sponsored" {
        return run_sponsored(profile);
    }
    ensure!(
        matches!(action.as_str(), "renewal" | "add" | "close"),
        "unknown action"
    );
    let wallet = Wallet::new(profile)?;
    let source = Wallet::new(profile)?;
    let extra = Wallet::new(profile)?;
    println!("{}", json!([&source.script, &extra.script, &wallet.script]));
    io::stdout().flush()?;
    let mut line = String::new();
    io::stdin().read_line(&mut line)?;
    let coins: Vec<OutPoint> = serde_json::from_str(&line)?;
    ensure!(
        coins.len() == 1 + usize::from(action == "add"),
        "wrong coin count"
    );
    let input = |i: usize, output| Reserve {
        outpoint: coins[i],
        output,
    };
    let b = FixtureKey::fresh()?;
    let l = FixtureKey::fresh()?;
    let original = prepare(
        "old",
        &wallet,
        vec![input(0, source.output(10_500_000))],
        LOCK,
        vec![wallet.output(490_000)],
        FEE,
        [b.live(), l.live()],
    )?;
    let old = &original.ready;
    let lock_quote = old.estimate_funding_paths(&[source.path(SpendMode::FirstUse)])?;
    let (short_lock_psbt, long_lock_psbt) = source.approve_psbts(old, &original.psbt, 0)?;
    let short_lock = old.finalize_funding(&short_lock_psbt, &[])?;
    let lock = old.finalize_funding(&long_lock_psbt, &[])?;
    ensure!(
        short_lock.compute_txid() == lock.compute_txid(),
        "changed lock"
    );
    ensure!(
        lock.weight().to_wu() - short_lock.weight().to_wu() == first_use::savings_wu(),
        "unexpected lock witness savings"
    );
    ensure!(
        lock_quote.planned == short_lock.weight() && lock_quote.stateless == lock.weight(),
        "pre-sign wallet quote differed"
    );
    let mut wallet_psbts = None;
    let mut quotes = Vec::new();
    let next = if action == "close" {
        None
    } else {
        let mut inputs = vec![create_dhc_splice_input(old)];
        let n1 = FixtureKey::fresh()?;
        let n2 = FixtureKey::fresh()?;
        let keys = [n1.live(), n2.live()];
        let loan = if action == "add" {
            inputs.push(input(1, extra.output(3_000_000)));
            prepare(
                "new",
                &wallet,
                inputs,
                12_000_000,
                vec![wallet.output(990_000)],
                FEE,
                keys,
            )?
        } else {
            prepare("new", &wallet, inputs, LOCK - FEE, vec![], FEE, keys)?
        };
        use SpendMode::{FirstUse as Short, Stateless as Long};
        for (borrower, lender) in [(Short, Short), (Long, Short), (Short, Long), (Long, Long)] {
            let joint = InputPath::Splice {
                previous: old,
                borrower,
                lender,
            };
            let estimate = |wallet| {
                if action == "add" {
                    loan.ready
                        .estimate_funding_paths(&[joint, extra.path(wallet)])
                } else {
                    loan.ready.estimate_funding_paths(&[joint])
                }
            };
            quotes.push((estimate(Short)?, estimate(Long)?));
        }
        if action == "add" {
            wallet_psbts = Some(extra.approve_psbts(&loan.ready, &loan.psbt, 1)?);
        }
        Some(loan)
    };
    let counterparty = Wallet::new(profile)?;
    let close = |amount| {
        old.cooperative_close(
            vec![
                wallet.output(amount),
                counterparty.output(LOCK - FEE - amount),
            ],
            FEE,
        )
    };
    let first = close(6_000_000)?;
    let changed = close(7_000_000)?;
    let mut candidate_txs = Vec::new();
    let mut long_wallet_txs = Vec::new();
    let (b_stateless, l_stateless) = if let Some(n) = &next {
        // Short PSBT approvals via standard HDK splice requests + complete_spend.
        let mut b_short_psbt = n.psbt.clone();
        b.live().sign(
            n.ready
                .splice_input_request(&mut b_short_psbt, old, b.public_key())?,
        )?;
        let b_short_sig = b
            .live()
            .approve(&old.rollover_request(&n.ready, b.public_key())?)?;
        ensure!(
            b_short_sig.is_first_use(),
            "expected short borrower splice signature"
        );
        let mut l_short_psbt = n.psbt.clone();
        l.live().sign(
            n.ready
                .splice_input_request(&mut l_short_psbt, old, l.public_key())?,
        )?;
        let l_short_sig = l
            .live()
            .approve(&old.rollover_request(&n.ready, l.public_key())?)?;
        ensure!(
            l_short_sig.is_first_use(),
            "expected short lender splice signature"
        );
        ensure!(
            n.ready.verify_lender_preapproval(&l_short_psbt, old)? == 0,
            "unexpected short lender preapproval input"
        );
        // Once spent on the first proposal, a different proposal fails with Retired,
        // while stateless backup acknowledgments remain available.
        check_retired(&b, &changed)?;
        check_retired(&l, &changed)?;
        verify_backup_acks(old, b.live().stateless(), l.live().stateless())?;
        // Drop live one-use capabilities and restore stateless-only keys from seed.
        let b_stateless = b.restore_stateless()?;
        let l_stateless = l.restore_stateless()?;
        verify_backup_acks(old, &b_stateless, &l_stateless)?;
        // Stateless PSBT approvals using restored stateless-only keys.
        let mut b_long_psbt = n.psbt.clone();
        n.ready
            .sign_splice_input(&mut b_long_psbt, old, &b_stateless)?;
        let mut l_long_psbt = n.psbt.clone();
        n.ready
            .sign_splice_input(&mut l_long_psbt, old, &l_stateless)?;
        ensure!(
            n.ready.verify_lender_preapproval(&l_long_psbt, old)? == 0,
            "unexpected stateless lender preapproval input"
        );
        // Combining an identical approval succeeds; conflicting short vs long fails.
        let mut retry_merge = b_short_psbt.clone();
        n.ready
            .combine_funding_psbt(&mut retry_merge, b_short_psbt.clone())?;
        ensure!(
            n.ready
                .combine_funding_psbt(&mut b_short_psbt.clone(), b_long_psbt.clone())
                .is_err(),
            "conflicting short and stateless PSBT approvals must fail"
        );
        let b_psbts = [&b_short_psbt, &b_long_psbt];
        let l_psbts = [&l_short_psbt, &l_long_psbt];
        let finalize_combo = |base: &Psbt, bi: usize, li: usize| -> Result<Transaction> {
            let mut combined = base.clone();
            n.ready
                .combine_funding_psbt(&mut combined, l_psbts[li].clone())?;
            n.ready
                .combine_funding_psbt(&mut combined, b_psbts[bi].clone())?;
            let approvals = n.ready.verify_splice_approvals(&combined, &[old])?;
            ensure!(
                approvals
                    == [SpliceApprovals {
                        input: 0,
                        borrower: true,
                        lender: true,
                    }],
                "unexpected splice approvals"
            );
            let tx = n.ready.finalize_funding(&combined, &[old])?;
            ensure!(
                old.identify_spend(&tx, Some(&n.ready))?
                    == Spend::Splice {
                        successor: n.ready.id(),
                        input: 0,
                    },
                "unrecognized update"
            );
            Ok(tx)
        };
        for (bi, li) in [(0, 0), (1, 0), (0, 1), (1, 1)] {
            if let Some((short_wallet_psbt, long_wallet_psbt)) = &wallet_psbts {
                let tx = finalize_combo(short_wallet_psbt, bi, li)?;
                let alt = finalize_combo(long_wallet_psbt, bi, li)?;
                ensure!(
                    tx.compute_txid() == alt.compute_txid(),
                    "wallet signature mode changed txid"
                );
                ensure!(
                    alt.weight().to_wu() - tx.weight().to_wu() == first_use::savings_wu(),
                    "unexpected wallet witness savings"
                );
                candidate_txs.push(tx);
                long_wallet_txs.push(alt);
            } else {
                let tx = finalize_combo(&n.psbt, bi, li)?;
                if (bi, li) == (0, 0) {
                    let direct = old.rollover(&n.ready, &b_short_sig, &l_short_sig)?;
                    ensure!(
                        direct == tx,
                        "PSBT finalization differed from direct rollover"
                    );
                }
                candidate_txs.push(tx);
            }
        }
        for (i, (quote, restored)) in quotes.iter().enumerate() {
            ensure!(
                candidate_txs[i].weight() == quote.planned,
                "short wallet update estimate differed"
            );
            let all_long = if long_wallet_txs.is_empty() {
                &candidate_txs
            } else {
                &long_wallet_txs
            };
            ensure!(
                all_long[i].weight() == restored.planned && all_long[3].weight() == quote.stateless,
                "restored update estimate differed"
            );
        }
        check_savings(&candidate_txs)?;
        if !long_wallet_txs.is_empty() {
            check_savings(&long_wallet_txs)?;
        }
        (b_stateless, l_stateless)
    } else {
        let txid = first.transaction().compute_txid();
        let b_short = b.live().sign(first.request(txid, b.public_key())?)?;
        let l_short = l.live().sign(first.request(txid, l.public_key())?)?;
        ensure!(
            b.live().sign(first.request(txid, b.public_key())?)? == b_short,
            "first-use close retry differed"
        );
        check_retired(&b, &changed)?;
        check_retired(&l, &changed)?;
        verify_backup_acks(old, b.live().stateless(), l.live().stateless())?;
        let b_stateless = b.restore_stateless()?;
        let l_stateless = l.restore_stateless()?;
        verify_backup_acks(old, &b_stateless, &l_stateless)?;
        let b_long = first
            .request(txid, b_stateless.public_key())?
            .sign(&b_stateless)?;
        let l_long = first
            .request(txid, l_stateless.public_key())?
            .sign(&l_stateless)?;
        let bs = [&b_short, &b_long];
        let ls = [&l_short, &l_long];
        for (bi, li) in [(0, 0), (1, 0), (0, 1), (1, 1)] {
            let tx = first.finalize(bs[bi], ls[li])?;
            first.verify(&tx)?;
            candidate_txs.push(tx);
        }
        check_savings(&candidate_txs)?;
        (b_stateless, l_stateless)
    };
    // After abandoning the first proposal only explicit stateless signing is available.
    let approve = |k: &StatelessKey| {
        changed
            .request(changed.transaction().compute_txid(), k.public_key())?
            .sign(k)
    };
    let revised = changed.finalize(&approve(&b_stateless)?, &approve(&l_stateless)?)?;
    changed.verify(&revised)?;
    let candidates: Vec<Value> = candidate_txs.iter().map(render).collect();
    let long_wallet: Vec<Value> = long_wallet_txs.iter().map(render).collect();
    let predecessor = hex::encode(old.id());
    let successor = if let Some(n) = next {
        let id = n.ready.id();
        let (outpoint, coin) = (n.ready.outpoint(), n.ready.collateral().clone());
        let opening = n.opening;
        drop(n);
        let restored =
            VerifiedContract::restore_pinned(&fs::read("new-Borrower.hdk")?, id, outpoint, &coin)?;
        let repay = restored.settle("repay", opening)?;
        Some(json!({"id":hex::encode(id),"repay":render(&repay)}))
    } else {
        None
    };
    println!(
        "{}",
        json!({"old":predecessor,"lock":render(&lock),"short_lock":render(&short_lock),"cases":candidates,"long_wallet":long_wallet,"changed":render(&revised),"next":successor})
    );
    Ok(())
}
