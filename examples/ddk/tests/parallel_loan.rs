//! Integration and negative tests for the parallel DDK vs HDK synthetic loan.
#![forbid(unsafe_code)]

use ddk::contract as dlc;
use ddk_dlc::secp256k1_zkp::SecretKey as ZkpSecretKey;
use hdk::bitcoin::absolute::LockTime;
use hdk::bitcoin::{Amount, OutPoint, Txid, hashes::Hash};
use hdk::contract as dhc;
use hdk::contract::CoinMismatch;
use hdk::contract::delivery::{BackupAck, Role};
use hdk::contract::events::Receipt;
use hdk::wire;
use hdk_ddk_example::parallel_loan::{
    ALL_OUTCOMES, DdkLoanRun, HdkLoanRun, LoanSpec, OUTCOME_DEFAULT, OUTCOME_LIQUIDATED,
    OUTCOME_REPAID, ParallelLoanComparison, ddk_sign_contract_external, normalized_outputs,
    sign_p2wpkh_psbt,
};

#[test]
fn parallel_loan_matches_agreed_economics_and_surfaces_protocol_differences() {
    let cmp = ParallelLoanComparison::run().expect("parallel synthetic loan succeeds");

    // 1. Both engines deliver identical net satoshi payouts to identical scripts for all outcomes
    //    and for the timeout/refund path.
    for outcome in ALL_OUTCOMES {
        let expected = cmp.spec.expected_net_payouts(outcome).unwrap();
        assert_eq!(normalized_outputs(&cmp.ddk.settled_cets[outcome]), expected);
        assert_eq!(
            normalized_outputs(&cmp.hdk.settled_exits[outcome]),
            expected
        );
    }
    let expected_timeout = cmp.spec.expected_timeout_payouts();
    assert_eq!(normalized_outputs(&cmp.ddk.refund_tx), expected_timeout);
    assert_eq!(normalized_outputs(&cmp.hdk.timeout_tx), expected_timeout);

    // 2. Honest fee, locked-amount, and locktime differences:
    //    DDK adds a fee-rate-computed CET closing fee onto total_collateral.
    assert_eq!(
        cmp.ddk.funding_output.value.to_sat(),
        cmp.spec.principal_sats + cmp.ddk.cet_fee_sats
    );
    //    HDK locks explicit principal + exit_fee_sats and deducts exit_fee_sats on exit.
    assert_eq!(
        cmp.hdk.funding_output.value.to_sat(),
        cmp.spec.principal_sats + cmp.spec.hdk_exit_fee_sats
    );
    //    DDK CETs carry Unix-timestamp cet_locktime; HDK outcome exits have LockTime::ZERO.
    assert_eq!(
        cmp.ddk.settled_cets[OUTCOME_LIQUIDATED].lock_time,
        LockTime::from_time(cmp.spec.ddk_cet_locktime).unwrap()
    );
    assert_eq!(
        cmp.hdk.settled_exits[OUTCOME_LIQUIDATED].lock_time,
        LockTime::ZERO
    );
    //    DDK refund uses mandatory Unix-time locktime; HDK timeout uses optional block height.
    assert_eq!(
        cmp.ddk.refund_tx.lock_time,
        LockTime::from_time(cmp.spec.ddk_refund_locktime).unwrap()
    );
    assert_eq!(
        cmp.hdk.timeout_tx.lock_time,
        LockTime::from_height(cmp.spec.hdk_timeout_height).unwrap()
    );

    // 3. Combined watch list collects both trackers' scripts and HDK's deterministic outpoint.
    assert_eq!(cmp.combined_watch_spks.len(), 2);
    assert_eq!(cmp.combined_watch_outpoints.len(), 1);
    assert_eq!(cmp.combined_watch_outpoints[0], cmp.hdk.funding_outpoint);

    // 4. Verify the top-level paired compile-check helpers actually execute cleanly on real data.
    assert_eq!(
        hdk_ddk_example::ddk_check(&cmp.ddk.offer, &cmp.ddk.accept, &cmp.ddk.sign)
            .unwrap()
            .compute_txid(),
        cmp.ddk.funding_tx.compute_txid()
    );
    assert_eq!(
        hdk_ddk_example::hdk_check(cmp.hdk.verified.archive().clone(), cmp.hdk.approved_id)
            .unwrap()
            .compute_txid(),
        cmp.hdk.funding_tx.compute_txid()
    );
    let hdk_psbt = hdk_ddk_example::hdk_psbt(
        &cmp.hdk.verified,
        &cmp.hdk.borrower_ack,
        &cmp.hdk.lender_ack,
    )
    .unwrap();
    let hdk_signed = sign_p2wpkh_psbt(
        &hdk_psbt,
        &cmp.spec.borrower_wallet_sk,
        &cmp.spec.borrower_wallet_spk,
    )
    .unwrap();
    let hdk_final = hdk_ddk_example::hdk_complete_finalize(
        &cmp.hdk.verified,
        &cmp.hdk.borrower_ack,
        &cmp.hdk.lender_ack,
        &hdk_signed,
        &[],
    )
    .unwrap();
    assert_eq!(hdk_final, cmp.hdk.funding_tx);

    let ddk_psbt = hdk_ddk_example::ddk_psbt(&cmp.ddk.offer, &cmp.ddk.accept).unwrap();
    let ddk_final = hdk_ddk_example::ddk_complete_finalize(
        &cmp.ddk.offer,
        &cmp.ddk.accept,
        &cmp.ddk.sign,
        &ddk_psbt,
    )
    .unwrap();
    assert_eq!(ddk_final, cmp.ddk.funding_tx);
}

// ============================================================================
// HDK Invalid Cases
// ============================================================================

#[test]
fn hdk_rejects_unapproved_offer_id_at_accept_sign_and_verify() {
    let spec = LoanSpec::synthetic().unwrap();
    let run = HdkLoanRun::execute(&spec).unwrap();
    let mut wrong_id = run.approved_id;
    wrong_id[0] ^= 0xff;

    assert!(matches!(
        dhc::external::accept_request(&run.offer, wrong_id),
        Err(dhc::ContractError::UnapprovedOffer)
    ));
    assert!(matches!(
        dhc::external::sign_request(&run.offer, wrong_id, &run.accept),
        Err(dhc::ContractError::UnapprovedOffer)
    ));
    assert!(matches!(
        dhc::verify_signed_contract(run.verified.archive().clone(), wrong_id),
        Err(dhc::ContractError::UnapprovedOffer)
    ));
}

#[test]
fn hdk_rejects_tampered_accept_and_sign_exit_signatures() {
    let spec = LoanSpec::synthetic().unwrap();
    let run = HdkLoanRun::execute(&spec).unwrap();

    // Tamper one byte in lender's Accept signature -> borrower's sign_request rejects it.
    let mut bad_accept = run.accept.clone();
    bad_accept.lender[0].0[0] ^= 0x01;
    assert!(matches!(
        dhc::external::sign_request(&run.offer, run.approved_id, &bad_accept),
        Err(dhc::ContractError::InvalidAccept(_))
    ));

    // Tamper one byte in borrower's Sign signature -> complete_sign and verify_signed_contract reject it.
    let mut bad_sign = run.sign.clone();
    bad_sign.borrower[0].0[0] ^= 0x01;
    let sign_req = dhc::external::sign_request(&run.offer, run.approved_id, &run.accept).unwrap();
    assert!(matches!(
        dhc::external::complete_sign(sign_req, bad_sign.clone()),
        Err(dhc::ContractError::InvalidSign(_))
    ));
    assert!(matches!(
        dhc::verify_signed_contract(
            dhc::Archive {
                offer: run.offer.clone(),
                accept: run.accept.clone(),
                sign: bad_sign,
            },
            run.approved_id,
        ),
        Err(dhc::ContractError::InvalidSign(_))
    ));
}

#[test]
fn hdk_rejects_missing_or_duplicate_role_or_mismatched_backup_acks() {
    let spec = LoanSpec::synthetic().unwrap();
    let run = HdkLoanRun::execute(&spec).unwrap();

    // Passing the same role's BackupAck twice (only one party backed up) must fail.
    assert!(matches!(
        dhc::external::finalize_request(&run.verified, &run.borrower_ack, &run.borrower_ack),
        Err(dhc::ContractError::InvalidBackup(_))
    ));
    assert!(matches!(
        dhc::external::finalize_request(&run.verified, &run.lender_ack, &run.lender_ack),
        Err(dhc::ContractError::InvalidBackup(_))
    ));

    // Corrupted archive bytes read back from storage cannot produce a BackupAck.
    let mut corrupted_archive = run.saved_archive_wire.clone();
    corrupted_archive[0] ^= 0x80;
    assert!(
        BackupAck::request_after_readback(&run.verified, Role::Borrower, &corrupted_archive)
            .is_err()
    );

    // Tampered BackupAck signature or archive hash is rejected by finalize_request.
    let mut bad_ack = run.lender_ack.clone();
    bad_ack.archive_sha256[0] ^= 0x42;
    assert!(matches!(
        dhc::external::finalize_request(&run.verified, &run.borrower_ack, &bad_ack),
        Err(dhc::ContractError::InvalidBackup(_))
    ));
}

#[test]
fn hdk_rejects_corrupted_saved_messages_on_restart() {
    let spec = LoanSpec::synthetic().unwrap();
    let run = HdkLoanRun::execute(&spec).unwrap();

    // Corrupting the persisted Accept or Sign frame fails wire decoding against the pinned ID.
    let mut bad_accept_wire = run.saved_accept_wire.clone();
    let last = bad_accept_wire.len() - 1;
    bad_accept_wire[last] ^= 0x01;
    assert!(wire::decode::<dhc::Accept>(&bad_accept_wire, run.approved_id).is_err());

    let mut bad_sign_wire = run.saved_sign_wire.clone();
    let last = bad_sign_wire.len() - 1;
    bad_sign_wire[last] ^= 0x01;
    assert!(wire::decode::<dhc::Sign>(&bad_sign_wire, run.approved_id).is_err());
}

#[test]
fn hdk_rejects_unsigned_or_mutated_funding_psbt() {
    let spec = LoanSpec::synthetic().unwrap();
    let run = HdkLoanRun::execute(&spec).unwrap();

    // Unsigned PSBT must be rejected by complete_finalize.
    let fin_req =
        dhc::external::finalize_request(&run.verified, &run.borrower_ack, &run.lender_ack).unwrap();
    let unsigned_psbt = fin_req.funding().clone();
    assert!(matches!(
        dhc::external::complete_finalize(fin_req, &unsigned_psbt, &[]),
        Err(dhc::ContractError::InvalidFundingWitness(_))
    ));

    // Mutating an output amount in the PSBT must be rejected even if re-signed by the wallet.
    let fin_req =
        dhc::external::finalize_request(&run.verified, &run.borrower_ack, &run.lender_ack).unwrap();
    let mut mutated_psbt = fin_req.funding().clone();
    mutated_psbt.unsigned_tx.output[1].value -= Amount::from_sat(1);
    let signed_mutated = sign_p2wpkh_psbt(
        &mutated_psbt,
        &spec.borrower_wallet_sk,
        &spec.borrower_wallet_spk,
    )
    .unwrap();
    assert!(matches!(
        dhc::external::complete_finalize(fin_req, &signed_mutated, &[]),
        Err(dhc::ContractError::PsbtMismatch(_))
    ));
}

#[test]
fn hdk_rejects_wrong_oracle_opening_and_wrong_recovery_coin() {
    let spec = LoanSpec::synthetic().unwrap();
    let run = HdkLoanRun::execute(&spec).unwrap();

    // Wrong preimage opening must be rejected.
    let mut bad_opening = run.oracle.opening(OUTCOME_REPAID);
    bad_opening[0] ^= 0x01;
    let bad_receipt = Receipt::Event {
        label: OUTCOME_REPAID.to_string(),
        opening: bad_opening,
    };
    assert!(bad_receipt.settle(&run.verified).is_err());

    // Opening for a different label presented under "repaid" must be rejected.
    let swapped_receipt = Receipt::Event {
        label: OUTCOME_REPAID.to_string(),
        opening: run.oracle.opening(OUTCOME_DEFAULT),
    };
    assert!(swapped_receipt.settle(&run.verified).is_err());

    // Cold recovery against the wrong collateral outpoint must fail with CoinMismatch.
    let wrong_outpoint = OutPoint::new(Txid::from_byte_array([0xee; 32]), 0);
    let err = dhc::VerifiedContract::restore_pinned(
        &run.saved_archive_wire,
        run.approved_id,
        wrong_outpoint,
        &run.funding_output,
    )
    .err()
    .expect("wrong outpoint must fail");
    assert!(err.is::<CoinMismatch>());

    // Cold recovery against the wrong collateral value must also fail with CoinMismatch.
    let mut wrong_coin = run.funding_output.clone();
    wrong_coin.value -= Amount::from_sat(1);
    let err = dhc::VerifiedContract::restore_pinned(
        &run.saved_archive_wire,
        run.approved_id,
        run.funding_outpoint,
        &wrong_coin,
    )
    .err()
    .expect("wrong coin must fail");
    assert!(err.is::<CoinMismatch>());
}

// ============================================================================
// DDK Invalid Cases
// ============================================================================

#[test]
fn ddk_rejects_expired_offer_and_timeout_policy_violations() {
    let spec = LoanSpec::synthetic().unwrap();
    let run = DdkLoanRun::execute(&spec).unwrap();

    // Clock at or past oracle event maturity must be rejected by validate_offer.
    assert!(matches!(
        dlc::validate_offer(
            &run.offer,
            spec.ddk_min_timeout_interval,
            spec.ddk_max_timeout_interval,
            u64::from(spec.ddk_event_maturity_unix),
        ),
        Err(dlc::ContractError::InvalidOffer(_))
    ));

    // Refund locktime outside the accepting party's [min, max] timeout window must be rejected.
    let too_tight_max = (spec.ddk_refund_locktime - spec.ddk_event_maturity_unix) - 1;
    assert!(matches!(
        dlc::validate_offer(
            &run.offer,
            spec.ddk_min_timeout_interval,
            too_tight_max,
            spec.ddk_now_unix,
        ),
        Err(dlc::ContractError::InvalidOffer(_))
    ));
}

#[test]
fn ddk_rejects_tampered_accept_and_sign_messages() {
    let spec = LoanSpec::synthetic().unwrap();
    let run = DdkLoanRun::execute(&spec).unwrap();

    // Tamper Accept refund signature -> borrower's sign_request and verify_signed_contract fail.
    let mut bad_accept = run.accept.clone();
    bad_accept.refund_signature = run.sign.refund_signature; // wrong key's signature
    assert!(matches!(
        dlc::external::sign_request(&run.offer, &bad_accept),
        Err(dlc::ContractError::InvalidAccept(_))
    ));
    assert!(matches!(
        dlc::verify_signed_contract(&run.offer, &bad_accept, &run.sign),
        Err(dlc::ContractError::InvalidAccept(_))
    ));

    // Tamper Sign funding witness -> verify_signed_contract and finalize_request fail.
    let mut bad_sign = run.sign.clone();
    bad_sign.funding_signatures.funding_signatures[0].witness_elements[0].witness[5] ^= 0x01;
    assert!(matches!(
        dlc::verify_signed_contract(&run.offer, &run.accept, &bad_sign),
        Err(dlc::ContractError::InvalidSign(_))
    ));
    assert!(matches!(
        dlc::external::finalize_request(&run.offer, &run.accept, &bad_sign),
        Err(dlc::ContractError::InvalidSign(_))
    ));
}

#[test]
fn ddk_rejects_unsigned_or_mutated_funding_psbt_on_external_sign() {
    let spec = LoanSpec::synthetic().unwrap();
    let run = DdkLoanRun::execute(&spec).unwrap();

    // Unsigned funding PSBT at borrower complete_sign must fail.
    let sign_req = dlc::external::sign_request(&run.offer, &run.accept).unwrap();
    let sigs = ddk_sign_contract_external(sign_req.contract(), &run.borrower_funding_sk).unwrap();
    let unsigned_psbt = sign_req.funding().psbt.clone();
    assert!(dlc::external::complete_sign(sign_req, sigs, &unsigned_psbt).is_err());

    // Mutating the funding PSBT output must fail with PsbtMismatch even if re-signed.
    let sign_req = dlc::external::sign_request(&run.offer, &run.accept).unwrap();
    let sigs = ddk_sign_contract_external(sign_req.contract(), &run.borrower_funding_sk).unwrap();
    let mut mutated_psbt = sign_req.funding().psbt.clone();
    mutated_psbt.unsigned_tx.output[0].value -= Amount::from_sat(1);
    let signed_mutated = sign_p2wpkh_psbt(
        &mutated_psbt,
        &spec.borrower_wallet_sk,
        &spec.borrower_wallet_spk,
    )
    .unwrap();
    assert!(matches!(
        dlc::external::complete_sign(sign_req, sigs, &signed_mutated),
        Err(dlc::ContractError::PsbtMismatch(_))
    ));
}

#[test]
fn ddk_rejects_forged_attestation_and_wrong_settlement_key() {
    let spec = LoanSpec::synthetic().unwrap();
    let run = DdkLoanRun::execute(&spec).unwrap();

    // Attestation claiming an outcome that does not match its Schnorr signature must fail.
    let mut forged = run.oracle.attest(OUTCOME_REPAID);
    forged.outcomes = vec![OUTCOME_DEFAULT.to_string()];
    assert!(matches!(
        dlc::sign_cet(
            &run.offer,
            &run.accept,
            &run.sign,
            &run.borrower_funding_sk,
            &[(0, forged)],
        ),
        Err(dlc::ContractError::InvalidAttestation(_))
    ));

    // Unrelated secret key cannot settle CET or refund in DDK rc.11.
    let unrelated_sk = ZkpSecretKey::from_slice(&[0x77; 32]).unwrap();
    let valid_att = run.oracle.attest(OUTCOME_REPAID);
    assert!(matches!(
        dlc::sign_cet(
            &run.offer,
            &run.accept,
            &run.sign,
            &unrelated_sk,
            &[(0, valid_att)],
        ),
        Err(dlc::ContractError::Key(_))
    ));
    assert!(matches!(
        dlc::sign_refund(&run.offer, &run.accept, &run.sign, &unrelated_sk),
        Err(dlc::ContractError::Key(_))
    ));
}

#[test]
fn wallet_can_report_a_shortfall_before_anyone_signs() {
    let mut spec = LoanSpec::synthetic().unwrap();
    spec.hdk_funding_fee_sats = 49_001;
    let Err(error) = HdkLoanRun::execute(&spec) else {
        panic!("one satoshi short");
    };
    assert!(matches!(error.downcast_ref::<dhc::ContractError>(),
        Some(dhc::ContractError::InsufficientFunds {required, available})
        if required.to_sat() == 150_001 && available.to_sat() == 150_000
    ));
}
