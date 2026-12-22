//! Minimal synthetic contract. Does not connect to a wallet or broadcast.
use anyhow::Result;
use hdk::{
    bitcoin::{Amount, OutPoint, TxOut, Txid, hashes::Hash},
    contract::{self, Archive, PartyKeys, Terms, VerifiedContract},
    oracle,
    p2mr::{self, Profile},
    signing::{ExitSigner, Mode, StatelessKey},
    wire,
};
fn main() -> Result<()> {
    let profile = Profile::HashCover;
    let payout = || -> Result<Vec<TxOut>> {
        let script_pubkey = p2mr::payout(
            profile,
            StatelessKey::fresh()?.public_key(),
            StatelessKey::fresh()?.public_key(),
        )?;
        Ok(vec![TxOut {
            value: Amount::from_sat(99_000),
            script_pubkey,
        }])
    };
    // Public examples discard all wallet keys and only use test data.
    let mut event = [0; 32];
    let mut opening_key = [0; 32];
    getrandom::fill(&mut event)?;
    getrandom::fill(&mut opening_key)?;
    let oracle_key = StatelessKey::fresh()?;
    let terms = Terms {
        profile,
        event_id: event,
        oracle: oracle_key.public_key(),
        source: OutPoint::new(Txid::from_byte_array([1; 32]), 0),
        reserve: None,
        locked_sats: 100_000,
        exit_fee_sats: 1_000,
        outcomes: [("paid".into(), payout()?), ("default".into(), payout()?)].into(),
        timeout: None,
    };
    let announcement = oracle::announce(&opening_key, &oracle_key, &event, terms.outcomes.keys())?;
    let borrower = ExitSigner::fresh(Mode::Stateful, terms.exit_count())?;
    let lender = ExitSigner::fresh(Mode::Stateful, terms.exit_count())?;
    let offer = contract::create_offer(contract::CreateOfferParams {
        terms,
        borrower: PartyKeys::new(&borrower, &StatelessKey::fresh()?),
        lender: PartyKeys::new(&lender, &StatelessKey::fresh()?),
        announcement,
        policy: None,
    })?;
    // Each application must independently authenticate keys and approve its terms.
    let id = offer.id()?;
    let accept = contract::accept_offer(&offer, id, lender)?;
    let sign = contract::sign_accept(&offer, id, &accept, borrower)?;
    let ready = contract::verify_signed_contract(
        Archive {
            offer,
            accept,
            sign,
        },
        id,
    )?;
    let backup = wire::encode(ready.archive())?;
    // Both participants must confirm durable backups before funding.
    // A real observer supplies these two values from a trusted chain source.
    let outpoint = ready.outpoint();
    let coin = ready.funding().output[0].clone();
    drop(ready);
    let restored = VerifiedContract::restore_pinned(&backup, id, outpoint, &coin)?;
    // Only the simulated oracle knows the opening key. See oracle::decide for
    // durable, one-label selection. The claimant receives only its opening.
    let x = oracle::opening(&opening_key, &event, "paid");
    let exit = restored.settle("paid", x)?;
    println!(
        "Test-only recovery paid {} sats from {}",
        exit.output[0].value.to_sat(),
        outpoint
    );
    Ok(())
}
