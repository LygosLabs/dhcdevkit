//! Synthetic two-outcome proposal. Shared local expectations, no chain.
use anyhow::Result;
use hdk::{
    bitcoin::{Amount, OutPoint, ScriptBuf, TxOut, Txid, WPubkeyHash, hashes::Hash},
    contract::{self, Offer, PartyKeys, Reserve, Terms, funding::Funding, review::VerifyPolicy},
    oracle,
    p2mr::Profile,
    signing::StatelessKey,
};
pub fn proposal(borrower: PartyKeys, lender: PartyKeys) -> Result<(Offer, VerifyPolicy)> {
    let output = |tag, sats| TxOut {
        value: Amount::from_sat(sats),
        script_pubkey: ScriptBuf::new_p2wpkh(&WPubkeyHash::from_byte_array([tag; 20])),
    };
    let source = OutPoint::new(Txid::from_byte_array([9; 32]), 0);
    let oracle = StatelessKey::fresh()?;
    let mut event_id = [0; 32];
    let mut secret = [0; 32];
    getrandom::fill(&mut event_id)?;
    getrandom::fill(&mut secret)?;
    let terms = Terms {
        profile: Profile::Typed,
        event_id,
        oracle: oracle.public_key(),
        source,
        reserve: None,
        locked_sats: 100_000,
        exit_fee_sats: 1_000,
        outcomes: [
            ("paid".into(), vec![output(1, 99_000)]),
            ("default".into(), vec![output(2, 99_000)]),
        ]
        .into(),
        timeout: None,
    };
    let announcement = oracle::announce(&secret, &oracle, &event_id, terms.outcomes.keys())?;
    let funding = Funding {
        inputs: vec![Reserve {
            outpoint: source,
            output: output(3, 100_500),
        }],
        change: vec![],
        fee_sats: 500,
    };
    let expected = VerifyPolicy::from_terms(
        &terms,
        Some(&funding),
        Some((borrower, lender)),
        &[],
        1,
        None,
    )?;
    let offer = contract::create_offer(contract::CreateOfferParams {
        terms,
        borrower,
        lender,
        announcement,
        policy: None,
    })?
    .with_funding(funding)?;
    Ok((offer, expected))
}
