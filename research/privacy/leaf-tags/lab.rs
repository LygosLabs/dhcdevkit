use crate::{
    contract::{self, Archive, CreateOfferParams, PartyKeys, Terms, Timeout},
    oracle::{self, Digest},
    p2mr::{self, Profile},
    signing::{ExitSigner, Mode, StatelessKey},
};
use anyhow::{Result, ensure};
use bitcoin::{
    Amount, TxOut,
    consensus::{encode::serialize_hex, serialize},
};
use sha2::{Digest as _, Sha256};
use std::{collections::BTreeSet, sync::OnceLock};

// Exactly one contract per process. The experiment has no salt transport or backup format.
static SALT: OnceLock<Digest> = OnceLock::new();

fn fresh() -> Result<Digest> {
    let mut bytes = [0; 32];
    getrandom::fill(&mut bytes)?;
    Ok(bytes)
}

pub(crate) fn tag(id: Digest, body: &[u8]) -> Digest {
    Sha256::new()
        .chain_update(b"dhc/leaf-tag/lab-v1")
        .chain_update(SALT.get().unwrap())
        .chain_update(id)
        .chain_update(Sha256::digest(body))
        .finalize()
        .into()
}

/// Build one contract, sign three competing spends and check their serialized witnesses.
pub fn run() -> Result<()> {
    ensure!(SALT.set(fresh()?).is_ok());
    let mut args = std::env::args().skip(1);
    let profile = match args.next().as_deref() {
        Some("typed") => Profile::Typed,
        Some("hash-cover") => Profile::HashCover,
        _ => anyhow::bail!("expected typed or hash-cover"),
    };
    let source = args.next();
    let payout = || -> Result<_> {
        Ok(vec![TxOut {
            value: Amount::from_sat(90_000),
            script_pubkey: p2mr::payout(
                profile,
                StatelessKey::fresh()?.public_key(),
                StatelessKey::fresh()?.public_key(),
            )?,
        }])
    };
    let paid = payout()?;
    let refund = payout()?;
    let event_id = fresh()?;
    let secret = fresh()?;
    let oracle = StatelessKey::fresh()?;
    let terms = Terms {
        profile,
        event_id,
        oracle: oracle.public_key(),
        source: source
            .clone()
            .unwrap_or_else(|| format!("{}:0", "11".repeat(32)))
            .parse()?,
        reserve: None,
        locked_sats: 100_000,
        exit_fee_sats: 10_000,
        outcomes: [("paid".into(), paid.clone()), ("default".into(), payout()?)].into(),
        timeout: Some(Timeout {
            height: 110,
            outputs: refund.clone(),
        }),
    };
    let announcement = oracle::announce(&secret, &oracle, &event_id, terms.outcomes.keys())?;
    let opening = oracle::opening(&secret, &event_id, "paid");
    let commitment = announcement.commitments["paid"];
    ensure!(oracle::commitment(&opening) == commitment);
    let borrower = ExitSigner::fresh(Mode::Stateful, terms.exit_count())?;
    let lender = ExitSigner::fresh(Mode::Stateful, terms.exit_count())?;
    let b = StatelessKey::fresh()?;
    let l = StatelessKey::fresh()?;
    let offer = contract::create_offer(CreateOfferParams {
        terms,
        borrower: PartyKeys::new(&borrower, &b),
        lender: PartyKeys::new(&lender, &l),
        announcement,
        policy: None,
    })?;
    let id = offer.id()?;
    let accept = contract::accept_offer(&offer, id, lender)?;
    let sign = contract::sign_accept(&offer, id, &accept, borrower)?;
    let loan = contract::verify_signed_contract(
        Archive {
            offer,
            accept,
            sign,
        },
        id,
    )?;
    let unilateral = loan.settle("paid", opening)?;
    let timeout = loan.timeout()?;
    loan.identify_spend(&unilateral, None)?;
    loan.identify_spend(&timeout, None)?;
    let close = loan.cooperative_close(paid.clone(), 10_000)?;
    let approve = |key: &StatelessKey| {
        close
            .request(unilateral.compute_txid(), key.public_key())?
            .sign(key)
    };
    let joint = close.finalize(&approve(&b)?, &approve(&l)?)?;
    close.verify(&joint)?;
    ensure!(joint.compute_txid() == unilateral.compute_txid());
    ensure!(joint.compute_wtxid() != unilateral.compute_wtxid());
    ensure!(joint.output == paid && unilateral.output == paid && timeout.output == refund);

    let mut tags = BTreeSet::new();
    if source.is_some() {
        println!("{}", serialize_hex(loan.funding()));
    }
    for (path, tx, public) in [
        ("joint", joint, false),
        ("timeout", timeout, false),
        ("unilateral", unilateral, true),
    ] {
        let witness = &tx.input[0].witness;
        let raw = serialize(witness);
        let contains = |value: &Digest| raw.windows(32).any(|w| w == value);
        ensure!(!contains(&id) && !contains(SALT.get().unwrap()));
        ensure!(contains(&opening) == public && contains(&commitment) == public);
        let script = &witness[witness.len() - 2];
        let expected = tag(id, &script[34..]);
        ensure!(script[0] == 32 && script[1..33] == expected && script[33] == 0x75);
        ensure!(tags.insert(expected));
        if public {
            ensure!(witness[2] == opening && script.windows(32).any(|w| w == commitment));
        }
        if source.is_some() {
            println!("{}", serialize_hex(&tx));
        } else {
            println!(
                "{profile:?} {path}: {} script bytes, ID/salt absent, public opening and commitment={public}",
                script.len()
            );
        }
    }
    Ok(())
}
