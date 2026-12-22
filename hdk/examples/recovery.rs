//! Wallet-independent offline recovery from a fragmented HDK recovery bundle.
//!
//! Creates a synthetic contract with a witnessed funding transaction, exports a
//! versioned v1 recovery bundle, discards all signers and local state, transfers
//! the bundle as out-of-order binary fragments with a duplicate retry, reopens
//! it via `VerifiedContract::restore_pinned` with an independent anchor, and settles both
//! an oracle outcome and a timeout using `Receipt`. Uses test data only.
#![forbid(unsafe_code)]

use anyhow::Result;
use hdk::{
    bitcoin::{Amount, OutPoint, TxOut, Txid, hashes::Hash},
    contract::{
        self, Archive, PartyKeys, Reserve, Terms, Timeout, events::Receipt, funding::Funding,
    },
    oracle,
    p2mr::{self, Profile},
    recovery::{Network, OpenAnchor, Reassembler, RecoveryBundle},
    signing::{ExitSigner, Mode, StatelessKey},
};

fn main() -> Result<()> {
    let profile = Profile::HashCover;

    // Build a synthetic wallet coin and contract terms (test-only, keys discarded).
    let wallet_primary = StatelessKey::fresh()?;
    let wallet_backup = StatelessKey::fresh()?;
    let wallet_coin = Reserve {
        outpoint: OutPoint::new(Txid::from_byte_array([7; 32]), 0),
        output: TxOut {
            value: Amount::from_sat(120_000),
            script_pubkey: p2mr::payout(
                profile,
                wallet_primary.public_key(),
                wallet_backup.public_key(),
            )?,
        },
    };
    let payout = |sats: u64| -> Result<Vec<TxOut>> {
        let script_pubkey = p2mr::payout(
            profile,
            StatelessKey::fresh()?.public_key(),
            StatelessKey::fresh()?.public_key(),
        )?;
        Ok(vec![TxOut {
            value: Amount::from_sat(sats),
            script_pubkey,
        }])
    };

    let mut event_id = [0u8; 32];
    let mut opening_key = [0u8; 32];
    getrandom::fill(&mut event_id)?;
    getrandom::fill(&mut opening_key)?;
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
            ("repay".into(), payout(99_000)?),
            ("default".into(), payout(99_000)?),
        ]
        .into(),
        timeout: Some(Timeout {
            height: 250_000,
            outputs: payout(99_000)?,
        }),
    };
    let announcement =
        oracle::announce(&opening_key, &oracle_key, &event_id, terms.outcomes.keys())?;

    let borrower_exits = ExitSigner::fresh(Mode::Stateful, terms.exit_count())?;
    let lender_exits = ExitSigner::fresh(Mode::Stateful, terms.exit_count())?;
    let borrower_joint = StatelessKey::fresh()?;
    let lender_joint = StatelessKey::fresh()?;

    let offer = contract::create_offer(contract::CreateOfferParams {
        terms,
        borrower: PartyKeys::new(&borrower_exits, &borrower_joint),
        lender: PartyKeys::new(&lender_exits, &lender_joint),
        announcement,
        policy: None,
    })?
    .with_funding(Funding {
        inputs: vec![wallet_coin],
        change: payout(19_000)?,
        fee_sats: 1_000,
    })?;

    // Each participant independently approves the offer ID before signing.
    let approved_id = offer.id()?;
    let accept = contract::accept_offer(&offer, approved_id, lender_exits)?;
    let sign = contract::sign_accept(&offer, approved_id, &accept, borrower_exits)?;
    let ready = contract::verify_signed_contract(
        Archive {
            offer,
            accept,
            sign,
        },
        approved_id,
    )?;

    // Produce a real witnessed funding transaction.
    let mut psbt = ready.create_funding_psbt()?;
    ready.sign_payout_input(
        &mut psbt,
        0,
        profile,
        &wallet_primary,
        wallet_backup.public_key(),
    )?;
    let funding_tx = ready.finalize_funding(&psbt, &[])?;

    // Package the wallet-independent recovery bundle and split into binary frames.
    let bundle =
        RecoveryBundle::from_ready(&ready, funding_tx.clone(), Network::ExperimentalRegtest)?;
    let bundle_pin = bundle.sha256()?;
    let frames: Vec<Vec<u8>> = bundle
        .fragment(2048)?
        .into_iter()
        .map(|fragment| fragment.encode())
        .collect();

    // Independently recorded anchor (offer ID + confirmed chain coin + optional SHA-256 pin).
    // Note: the SHA-256 pin checks byte identity only, not origin or current coin status.
    let anchor =
        OpenAnchor::from_funding_tx(Network::ExperimentalRegtest, approved_id, &funding_tx)?
            .with_sha256(bundle_pin);

    // Discard all local contract state and signing keys to simulate offline recovery.
    drop((
        ready,
        borrower_joint,
        lender_joint,
        wallet_primary,
        wallet_backup,
        bundle,
    ));

    // Deliver fragments out of order with an idempotent duplicate retry.
    let mut reassembler = Reassembler::for_anchor(&anchor);
    for frame in frames.iter().rev() {
        reassembler.push(frame)?;
    }
    let duplicate = reassembler.push(&frames[0])?;
    assert!(!duplicate.accepted && duplicate.is_complete());

    // Open and verify through VerifiedContract::restore_pinned with no signing keys.
    let recovered = reassembler.finish_and_open(&anchor)?;

    // Settle using an oracle opening receipt, and also verify the timeout exit.
    let event_receipt = Receipt::Event {
        label: "repay".into(),
        opening: oracle::opening(&opening_key, &event_id, "repay"),
    };
    let exit_tx = recovered.settle(&event_receipt)?;
    let timeout_tx = recovered.settle(&Receipt::Timeout)?;
    let spend = recovered.ready().identify_spend(&exit_tx, None)?;

    println!(
        "Recovered {} from {} fragments; funding txid {}, settled {:?} ({} sats), timeout locktime {}",
        hex::encode(recovered.offer_id()),
        frames.len(),
        recovered.funding_tx().compute_txid(),
        spend,
        exit_tx.output[0].value.to_sat(),
        timeout_tx.lock_time,
    );
    Ok(())
}
