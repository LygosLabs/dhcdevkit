//! Shared synthetic contract and line protocol for the two disposable wallets.
use anyhow::{Result, ensure};
use hdk::{
    bitcoin::{
        Amount, OutPoint, Psbt, ScriptBuf, Transaction, TxIn, TxOut, Witness,
        absolute::LockTime,
        consensus::{deserialize, encode::serialize_hex, serialize},
        transaction::Version,
    },
    contract::{self, Archive, PartyKeys, Reserve, Terms, VerifiedContract, funding::Funding},
    oracle,
    p2mr::{Profile, Target},
    signing::{ExitSigner, Mode, StatelessKey},
};

pub fn fresh_bytes<const N: usize>() -> Result<[u8; N]> {
    let mut bytes = [0; N];
    getrandom::fill(&mut bytes)?;
    Ok(bytes)
}

fn regtest() -> bool {
    std::env::args().nth(1).as_deref() == Some("--regtest")
}

pub fn parent(script: &ScriptBuf) -> Result<Transaction> {
    if regtest() {
        println!("{}", hex::encode(script));
        let mut line = String::new();
        std::io::stdin().read_line(&mut line)?;
        return Ok(deserialize(&hex::decode(line.trim())?)?);
    }
    Ok(Transaction {
        version: Version::TWO,
        lock_time: LockTime::ZERO,
        input: vec![TxIn {
            previous_output: OutPoint {
                vout: 0,
                ..Default::default()
            },
            ..Default::default()
        }],
        output: vec![TxOut {
            value: Amount::from_sat(110_000),
            script_pubkey: script.clone(),
        }],
    })
}

pub fn negotiate(
    target: Target,
    profile: Profile,
    coin: Reserve,
) -> Result<(VerifiedContract, Transaction)> {
    target.check_profile(profile)?;
    ensure!(coin.output.value == Amount::from_sat(110_000));
    let event = fresh_bytes()?;
    let opening_key = fresh_bytes()?;
    let oracle = StatelessKey::fresh()?;
    let payout = |script_pubkey| {
        vec![TxOut {
            value: Amount::from_sat(90_000),
            script_pubkey,
        }]
    };
    let other = hdk::p2mr::payout(
        profile,
        StatelessKey::fresh()?.public_key(),
        StatelessKey::fresh()?.public_key(),
    )?;
    let terms = Terms {
        profile,
        event_id: event,
        oracle: oracle.public_key(),
        source: coin.outpoint,
        reserve: None,
        locked_sats: 100_000,
        exit_fee_sats: 10_000,
        outcomes: [
            ("paid".into(), payout(coin.output.script_pubkey.clone())),
            ("default".into(), payout(other)),
        ]
        .into(),
        timeout: None,
    };
    let announcement = oracle::announce(&opening_key, &oracle, &event, terms.outcomes.keys())?;
    let borrower = ExitSigner::fresh(Mode::Stateful, terms.exit_count())?;
    let lender = ExitSigner::fresh(Mode::Stateful, terms.exit_count())?;
    let offer = contract::create_offer(contract::CreateOfferParams {
        terms,
        borrower: PartyKeys::new(&borrower, &StatelessKey::fresh()?),
        lender: PartyKeys::new(&lender, &StatelessKey::fresh()?),
        announcement,
        policy: None,
    })?
    .with_funding(Funding {
        inputs: vec![coin],
        change: vec![],
        fee_sats: 10_000,
    })?;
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
    )?
    .for_target(target)?;
    let exit = ready.settle("paid", oracle::opening(&opening_key, &event, "paid"))?;
    Ok((ready, exit))
}

pub fn finalize(ready: &VerifiedContract, signed: Psbt) -> Result<Transaction> {
    let funding = ready.finalize_funding(&signed, &[])?;
    ensure!(serialize(&funding) == serialize(&signed.extract_tx()?));
    ready.verify_signed_funding(&funding, &[])?;
    Ok(funding)
}

pub fn finish(
    ready: &VerifiedContract,
    funding: Transaction,
    exit: Transaction,
    sweep: Transaction,
) -> Result<()> {
    // A txid comparison alone misses changes to the witness.
    let mut bad = funding.clone();
    let mut witness = bad.input[0].witness.to_vec();
    witness[0][10] ^= 1;
    bad.input[0].witness = Witness::from_slice(&witness);
    ensure!(bad.compute_txid() == funding.compute_txid());
    ensure!(ready.verify_signed_funding(&bad, &[]).is_err());

    ensure!(exit.input[0].previous_output == ready.outpoint());
    ensure!(exit.output[0].value == Amount::from_sat(90_000));
    ensure!(sweep.input[0].previous_output == OutPoint::new(exit.compute_txid(), 0));
    ensure!(sweep.output[0].script_pubkey == exit.output[0].script_pubkey);
    ensure!(sweep.output[0].value == Amount::from_sat(89_000));

    if regtest() {
        for tx in [bad, funding, exit, sweep] {
            println!("{}", serialize_hex(&tx));
        }
    } else {
        println!(
            "{:?} funding bytes matched, altered witness rejected, swept 89,000 sats after settlement ({})",
            ready.offer().terms.profile,
            sweep.compute_txid()
        );
    }
    Ok(())
}
