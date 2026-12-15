//! A numeric exit and a cooperative close can share a txid. Follow the witness.
use anyhow::Result;
use bitcoin::{
    Amount, BlockHash, OutPoint, ScriptBuf, Transaction, TxOut, Txid, WPubkeyHash, Witness,
    hashes::Hash,
};
use hdk::{
    contract::{
        self, Archive, PartyKeys, Terms, VerifiedContract,
        events::Policy,
        spend::{ObservedSpend, Spend, SpendClassification},
        tracker::{Balance, BlockRecord, BlockRef, ContractUtxoTracker, SpendInfo, TxStatus},
    },
    numeric::{self, Band},
    p2mr::Profile,
    signing::{ExitSigner, Mode, StatelessKey},
};

const PREFIX: &str = "01001110001";
// The openings are stacked in reverse oracle and digit order above two signatures.
fn first_digit(oracle: usize) -> usize {
    2 + (3 - oracle) * PREFIX.len() - 1
}

struct Scenario {
    loan: VerifiedContract,
    exit: Transaction,
    unanimous: Transaction,
    partial: Transaction,
    joint: Transaction,
}

fn with_witness(tx: &Transaction, edit: impl FnOnce(&mut Vec<Vec<u8>>)) -> Transaction {
    let mut changed = tx.clone();
    let mut stack = tx.input[0].witness.to_vec();
    edit(&mut stack);
    changed.input[0].witness = Witness::from_slice(&stack);
    changed
}

fn scenario(profile: Profile) -> Result<Scenario> {
    let event_id = [42; 32];
    let dir = std::env::temp_dir().join(format!("hdk-observed-{:016x}", getrandom::u64()?));
    let mut oracles = Vec::new();
    let mut votes = Vec::new();
    for (i, value) in [20_000, 20_015, 20_031].into_iter().enumerate() {
        let signer = StatelessKey::fresh()?;
        let secret = [i as u8 + 1; 32];
        let a = numeric::announce(&secret, &signer, &event_id, 16)?;
        let vote = numeric::decide(&dir.join(i.to_string()), &secret, &event_id, 16, value, &a)?;
        oracles.push((signer.public_key(), a));
        votes.push((i, vote));
    }
    std::fs::remove_dir_all(dir)?;
    let (oracle, announcement) = oracles.remove(0);
    let band = |through, tag| Band {
        through,
        outputs: vec![TxOut {
            value: Amount::from_sat(99_000),
            script_pubkey: ScriptBuf::new_p2wpkh(&WPubkeyHash::from_byte_array([tag; 20])),
        }],
    };
    let terms = Terms {
        profile,
        event_id,
        oracle,
        source: OutPoint::new(Txid::from_byte_array([7; 32]), 0),
        reserve: None,
        locked_sats: 100_000,
        exit_fee_sats: 1_000,
        outcomes: numeric::payouts(16, &[band(19_999, 1), band(65_535, 2)])?,
        timeout: None,
    };
    let b = ExitSigner::fresh(Mode::Stateful, terms.exit_count())?;
    let l = ExitSigner::fresh(Mode::Stateful, terms.exit_count())?;
    let borrower = StatelessKey::fresh()?;
    let lender = StatelessKey::fresh()?;
    let offer = contract::create_offer(contract::CreateOfferParams {
        terms,
        borrower: PartyKeys::new(&b, &borrower),
        lender: PartyKeys::new(&l, &lender),
        announcement,
        policy: Some(Policy {
            threshold: 2,
            additional: oracles,
            bits: Some(16),
        }),
    })?;
    let id = offer.id()?;
    let accept = contract::accept_offer(&offer, id, l)?;
    let sign = contract::sign_accept(&offer, id, &accept, b)?;
    let loan = contract::verify_signed_contract(
        Archive {
            offer,
            accept,
            sign,
        },
        id,
    )?;

    // Two complete rows plus just the first committed digit from oracle 1.
    let unanimous = loan.settle_numeric(&votes)?;
    let (_, middle) = votes.remove(1);
    let exit = loan.settle_numeric(&votes)?;
    let partial = with_witness(&exit, |w| w[first_digit(1)] = middle.openings[0].to_vec());
    let close = loan.cooperative_close(exit.output.clone(), 1_000)?;
    let approve = |key: &StatelessKey| {
        close
            .request(exit.compute_txid(), key.public_key())?
            .sign(key)
    };
    let joint = close.finalize(&approve(&borrower)?, &approve(&lender)?)?;
    for other in [&partial, &joint] {
        assert_eq!(other.compute_txid(), exit.compute_txid());
        assert_ne!(other.compute_wtxid(), exit.compute_wtxid());
    }
    Ok(Scenario {
        loan,
        exit,
        unanimous,
        partial,
        joint,
    })
}

fn observe(
    tracker: &ContractUtxoTracker,
    loan: &VerifiedContract,
    expected: &Transaction,
    status: TxStatus,
) -> Result<SpendClassification> {
    let observed: ObservedSpend<'_> = tracker
        .observed_spend(loan, None)?
        .expect("tracked spender");
    assert_eq!(
        observed.info,
        SpendInfo {
            txid: expected.compute_txid(),
            input_index: 0,
            status
        }
    );
    assert_eq!(observed.wtxid, expected.compute_wtxid());
    assert_eq!(observed.transaction, expected);
    let summary = serde_json::to_value(&observed)?;
    assert!(summary.get("transaction").is_none());
    assert_eq!(summary["wtxid"], expected.compute_wtxid().to_string());
    if let SpendClassification::Canonical { spend } = &observed.classification {
        assert_eq!(observed.classification.canonical(), Some(spend));
        assert_eq!(tracker.identify_spend(loan, None)?.as_ref(), Some(spend));
    } else {
        assert!(observed.classification.canonical().is_none());
        assert!(tracker.identify_spend(loan, None).is_err());
    }
    Ok(observed.classification)
}

#[test]
fn witness_replacements_follow_the_active_chain() -> Result<()> {
    for profile in [Profile::Typed, Profile::HashCover] {
        let Scenario {
            loan,
            exit,
            partial,
            joint,
            ..
        } = scenario(profile)?;
        let spend = Spend::Numeric {
            prefix: PREFIX.into(),
            first: 20_000,
            last: 20_031,
            oracles: vec![0, 2],
        };
        let canonical = SpendClassification::Canonical {
            spend: spend.clone(),
        };
        let noncanonical = SpendClassification::Noncanonical {
            spend,
            partial_oracles: vec![1],
        };
        let funded = BlockRef::new(10, BlockHash::from_byte_array([10; 32]));
        let mined = BlockRef::new(11, BlockHash::from_byte_array([11; 32]));
        let alternate = BlockRef::new(11, BlockHash::from_byte_array([12; 32]));
        let confirmed = |block, confirmations| TxStatus::Confirmed {
            block,
            confirmations,
        };
        let mut tracker = ContractUtxoTracker::new();
        assert!(tracker.observed_spend(&loan, None).is_err());
        tracker.register(&loan)?;
        assert!(tracker.observed_spend(&loan, None)?.is_none());
        tracker.apply_block_txs(
            funded,
            BlockHash::all_zeros(),
            std::slice::from_ref(loan.funding()),
        )?;
        let collateral = loan.collateral().value;
        assert!(tracker.observed_spend(&loan, None)?.is_none());
        assert_eq!(tracker.balance().confirmed, collateral);

        tracker.observe_mempool_tx(&exit)?;
        assert_eq!(
            observe(&tracker, &loan, &exit, TxStatus::Unconfirmed)?,
            canonical
        );
        tracker.observe_mempool_tx(&joint)?;
        assert!(matches!(
            observe(&tracker, &loan, &joint, TxStatus::Unconfirmed)?,
            SpendClassification::Unclassified { reason } if !reason.is_empty()
        ));
        assert_eq!(tracker.balance().spending, collateral);

        tracker.apply_block_txs(mined, funded.hash, std::slice::from_ref(&partial))?;
        assert_eq!(
            observe(&tracker, &loan, &partial, confirmed(mined, 1))?,
            noncanonical
        );
        assert_eq!(tracker.balance(), Balance::default());
        assert_eq!(
            loan.identify_spend(&partial, None).unwrap_err().to_string(),
            "partial oracle vote"
        );

        // Keep the spend disconnectable, then compact it on the replacement branch.
        tracker.checkpoint_block(funded)?;
        let mut tracker = ContractUtxoTracker::import_json(&tracker.export_json()?)?;
        assert_eq!(
            observe(&tracker, &loan, &partial, confirmed(mined, 1))?,
            noncanonical
        );
        assert_eq!(tracker.disconnect_tip()?, mined);
        assert!(tracker.observed_spend(&loan, None)?.is_none());
        assert_eq!(tracker.balance().confirmed, collateral);
        tracker.apply_block_txs(alternate, funded.hash, std::slice::from_ref(&exit))?;
        assert_eq!(
            observe(&tracker, &loan, &exit, confirmed(alternate, 1))?,
            canonical
        );
        let replacement = BlockRecord::new(mined, funded.hash, vec![partial.clone()]);
        tracker.reorg_records(funded, &[replacement])?;
        tracker.checkpoint_block(mined)?;
        let tip = BlockRef::new(12, BlockHash::from_byte_array([13; 32]));
        tracker.apply_block_txs(tip, mined.hash, &[])?;
        let restored = ContractUtxoTracker::import_json(&tracker.export_json()?)?;
        assert_eq!(
            observe(&restored, &loan, &partial, confirmed(mined, 2))?,
            noncanonical
        );
        assert_eq!(restored.balance(), Balance::default());
    }
    Ok(())
}

#[test]
fn every_subset_of_one_oracles_eleven_digits_preserves_the_voting_boundary() -> Result<()> {
    let full = (1 << PREFIX.len()) - 1;
    for profile in [Profile::HashCover, Profile::Typed] {
        let Scenario {
            loan, unanimous, ..
        } = scenario(profile)?;
        let mut tracker = ContractUtxoTracker::new();
        tracker.register(&loan)?;
        tracker.observe_mempool_tx(loan.funding())?;
        // Rotate the row under test. With both other rows complete it is
        // surplus. With just one complete it must supply the final vote.
        for varied in 0..3 {
            for other_votes in [1, 2] {
                for mask in 0..=full {
                    let candidate = with_witness(&unanimous, |stack| {
                        for bit in 0..PREFIX.len() {
                            if mask & (1 << bit) == 0 {
                                stack[first_digit(varied) - bit].clear();
                            }
                            if other_votes == 1 {
                                stack[first_digit((varied + 1) % 3) - bit].clear();
                            }
                        }
                    });
                    tracker.observe_mempool_tx(&candidate)?;
                    let seen = tracker.observed_spend(&loan, None)?.unwrap();
                    assert_eq!(seen.transaction, &candidate);
                    let voters: Vec<_> = (0..3)
                        .filter(|&i| {
                            (i != varied || mask == full)
                                && (other_votes == 2 || i != (varied + 1) % 3)
                        })
                        .collect();
                    let partial = mask != 0 && mask != full;
                    assert_eq!(
                        loan.identify_spend(&candidate, None).is_ok(),
                        voters.len() >= 2 && !partial
                    );
                    if voters.len() < 2 {
                        assert!(matches!(
                            seen.classification,
                            SpendClassification::Unclassified { .. }
                        ));
                        continue;
                    }
                    let spend = Spend::Numeric {
                        prefix: PREFIX.into(),
                        first: 20_000,
                        last: 20_031,
                        oracles: voters,
                    };
                    let expected = if partial {
                        SpendClassification::Noncanonical {
                            spend,
                            partial_oracles: vec![varied],
                        }
                    } else {
                        SpendClassification::Canonical { spend }
                    };
                    assert_eq!(seen.classification, expected);
                }
            }
        }
    }
    Ok(())
}

#[test]
fn a_partial_row_never_excuses_a_missing_vote_or_an_invalid_exit() -> Result<()> {
    for profile in [Profile::Typed, Profile::HashCover] {
        let Scenario { loan, partial, .. } = scenario(profile)?;
        let mut tracker = ContractUtxoTracker::new();
        tracker.register(&loan)?;
        tracker.observe_mempool_tx(loan.funding())?;
        let mut changed_output = partial.clone();
        changed_output.output[0].value -= Amount::ONE_SAT;
        for tx in [
            // Every digit still has two openings, but only oracle 2 is complete.
            with_witness(&partial, |w| w[first_digit(0)].clear()),
            with_witness(&partial, |w| w[first_digit(1)][0] ^= 1),
            with_witness(&partial, |w| w[first_digit(1)].truncate(31)),
            with_witness(&partial, |w| w.insert(2, Vec::new())),
            with_witness(&partial, |w| w[2][0] ^= 1),
            with_witness(&partial, |w| w[0][0] ^= 1),
            with_witness(&partial, |w| w.last_mut().unwrap()[0] ^= 1),
            changed_output,
        ] {
            tracker.observe_mempool_tx(&tx)?;
            assert!(matches!(
                observe(&tracker, &loan, &tx, TxStatus::Unconfirmed)?,
                SpendClassification::Unclassified { reason } if !reason.is_empty()
            ));
            assert_eq!(
                tracker.balance().unconfirmed_spending,
                loan.collateral().value
            );
        }
    }
    Ok(())
}
