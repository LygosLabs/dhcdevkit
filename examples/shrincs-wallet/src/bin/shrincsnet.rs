//! Legacy Typed wallet for the pinned SHRINCSnet node only.
use anyhow::{Context, Result, ensure};
use bdk_wallet::{
    KeychainKind, Wallet, p2mr,
    shrincs::{FileStateStore, ShrincsSigner, Structure},
};
use hdk::{
    bitcoin::{Amount, Network, Psbt},
    contract::Reserve,
    p2mr::{Profile, Target},
};
use hdk_shrincs_wallet::{finalize, finish, fresh_bytes, negotiate, parent};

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
    let parent = parent(&script)?;
    wallet.apply_unconfirmed_txs([(parent, 1)]);
    let coin = wallet
        .list_unspent()
        .next()
        .context("wallet did not recognize parent")?;
    let prevouts = [coin.txout.clone()];
    let (ready, exit) = negotiate(
        Target::Shrincsnet,
        Profile::Typed,
        Reserve {
            outpoint: coin.outpoint,
            output: coin.txout.clone(),
        },
    )?;
    // Keep HDK’s exact transaction and sighash. BDK supplies its own descriptor proof.
    let mut psbt = ready.create_funding_psbt()?;
    let input = wallet.get_psbt_input(coin, psbt.inputs[0].sighash_type, true)?;
    ensure!(input.witness_utxo == psbt.inputs[0].witness_utxo);
    psbt.inputs[0] = input;
    let signed = sign(&wallet, &mut signer, psbt)?;
    let funding = finalize(&ready, signed)?;

    // The same verified BDK spend uses a leaf reserved for upgrades on Hashstone.
    Target::Shrincsnet.check_inputs(&funding, &prevouts)?;
    ensure!(Target::Hashstone.check_inputs(&funding, &prevouts).is_err());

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
    finish(&ready, funding, exit, sweep)
}
