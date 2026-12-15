//! Disposable regtest round trip. No persistent wallet or network connections.
use anyhow::{Context, Result, ensure};
use bdk_wallet::{
    KeychainKind, Wallet, p2mr,
    shrincs::{FileStateStore, ShrincsSigner, Structure},
};
use hdk::{
    bitcoin::{
        Amount, Network, Psbt, Transaction, TxIn, TxOut,
        consensus::{deserialize, encode::serialize_hex, serialize},
    },
    contract::{self, Archive, PartyKeys, Reserve, Terms, VerifiedContract, funding::Funding},
    oracle,
    p2mr::Profile,
    signing::{ExitSigner, Mode, StatelessKey},
};

fn fresh_bytes<const N: usize>() -> Result<[u8; N]> {
    let mut bytes = [0; N];
    getrandom::fill(&mut bytes)?;
    Ok(bytes)
}

fn negotiate(coin: Reserve) -> Result<(VerifiedContract, Transaction)> {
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
        Profile::Typed,
        StatelessKey::fresh()?.public_key(),
        StatelessKey::fresh()?.public_key(),
    )?;
    let terms = Terms {
        profile: Profile::Typed,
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
    )?;
    let exit = ready.settle("paid", oracle::opening(&opening_key, &event, "paid"))?;
    Ok((ready, exit))
}

fn sign(
    wallet: &Wallet,
    signer: &mut ShrincsSigner<FileStateStore>,
    mut psbt: Psbt,
) -> Result<Psbt> {
    ensure!(p2mr::sign_pqc(&mut psbt, signer, None, None)?.len() == 1);
    ensure!(wallet.finalize_psbt(&mut psbt)?);
    let spend = p2mr::verify_finalized_psbt_input(&psbt, 0)?;
    ensure!(spend.leaf.leaf_version() == p2mr::MrLeafVersion::Pqc);
    Ok(psbt)
}

fn main() -> Result<()> {
    let state = tempfile::tempdir()?;
    let mut signer = ShrincsSigner::generate(
        &fresh_bytes()?,
        Structure::unbalanced(4),
        FileStateStore::open(state.path())?,
    )?;
    let mut wallet = Wallet::create_single(p2mr::shrincs_descriptor(&signer.public_key()))
        .network(Network::Regtest)
        .create_wallet_no_persist()?;
    let script = wallet
        .reveal_next_address(KeychainKind::External)
        .script_pubkey();
    let node = std::env::args().nth(1).as_deref() == Some("--regtest");
    let parent: Transaction = if node {
        println!("{}", hex::encode(&script));
        let mut line = String::new();
        std::io::stdin().read_line(&mut line)?;
        deserialize(&hex::decode(line.trim())?)?
    } else {
        Transaction {
            version: hdk::bitcoin::transaction::Version::TWO,
            lock_time: hdk::bitcoin::absolute::LockTime::ZERO,
            input: vec![TxIn {
                previous_output: hdk::bitcoin::OutPoint {
                    vout: 0,
                    ..Default::default()
                },
                ..Default::default()
            }],
            output: vec![TxOut {
                value: Amount::from_sat(110_000),
                script_pubkey: script.clone(),
            }],
        }
    };
    wallet.apply_unconfirmed_txs([(parent, 1)]);
    let coin = wallet
        .list_unspent()
        .next()
        .context("wallet did not recognize parent")?;
    ensure!(coin.txout.value == Amount::from_sat(110_000));
    let (ready, exit) = negotiate(Reserve {
        outpoint: coin.outpoint,
        output: coin.txout.clone(),
    })?;
    // Keep HDK’s exact transaction and sighash. BDK supplies its own descriptor proof.
    let mut psbt = ready.create_funding_psbt()?;
    let input = wallet.get_psbt_input(coin, psbt.inputs[0].sighash_type, true)?;
    ensure!(input.witness_utxo == psbt.inputs[0].witness_utxo);
    psbt.inputs[0] = input;
    let signed = sign(&wallet, &mut signer, psbt)?;
    let funding = ready.finalize_funding(&signed, &[])?;
    ensure!(serialize(&funding) == serialize(&signed.extract_tx()?));
    ready.verify_signed_funding(&funding, &[])?;

    // A txid comparison alone misses changes to the witness.
    let mut bad = funding.clone();
    let mut witness = bad.input[0].witness.to_vec();
    witness[0][10] ^= 1;
    bad.input[0].witness = hdk::bitcoin::Witness::from_slice(&witness);
    ensure!(bad.compute_txid() == funding.compute_txid());
    ensure!(ready.verify_signed_funding(&bad, &[]).is_err());

    wallet.apply_unconfirmed_txs([(funding.clone(), 2), (exit.clone(), 3)]);
    let received = wallet.list_unspent().next().context("missing payout")?;
    ensure!(received.outpoint.txid == exit.compute_txid() && received.txout == exit.output[0]);
    let mut builder = wallet.build_tx();
    builder
        .drain_wallet()
        .drain_to(script)
        .fee_absolute(Amount::from_sat(1_000))
        .shrincs_signature_size(signer.max_next_signature_size(1)?);
    let sweep = builder.finish()?;
    let sweep = sign(&wallet, &mut signer, sweep)?.extract_tx()?;
    ensure!(sweep.input[0].previous_output == received.outpoint);
    if node {
        for tx in [bad, funding, exit, sweep] {
            println!("{}", serialize_hex(&tx));
        }
    } else {
        println!(
            "BDK → HDK funding bytes matched, altered witness rejected, payout spent by BDK ({})",
            sweep.compute_txid()
        );
    }
    Ok(())
}
