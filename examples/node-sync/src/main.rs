//! End-to-end live SHRINCSnet regtest RPC sync example for a BDK descriptor wallet and `hdk-bdk`.
//!
//! Reads connection and local workspace settings from environment variables so no credentials
//! or host paths ever appear in CLI arguments or logs:
//! - `HDK_RPC_URL`: loopback bitcoind JSON-RPC URL (e.g. `http://127.0.0.1:20768`)
//! - `HDK_RPC_COOKIE`: path to bitcoind's regtest `.cookie` file
//! - `HDK_STATE_DIR`: private temporary directory for the example SQLite store

use anyhow::{Context, Result, ensure};
use bdk_chain::CheckPoint;
use bdk_wallet::{KeychainKind, SignOptions, Wallet};
use bitcoincore_rpc::RpcApi;
use hdk::{
    bitcoin::{
        Address, Amount, BlockHash, Network, ScriptBuf, Transaction, TxOut,
        bip32::Xpriv,
        consensus::encode::serialize_hex,
        hashes::{Hash, sha256},
        psbt::Psbt,
    },
    contract::{
        self, Archive, CreateOfferParams, PartyKeys, Reserve, Terms, VerifiedContract,
        delivery::{BackupAck, Role},
        external,
        funding::Funding,
        spend::{Spend, SpendClassification},
    },
    oracle,
    p2mr::Profile,
    signing::{ExitSigner, Mode, StatelessKey},
    wire,
};
use hdk_bdk::{ContractUtxoTracker, Error as AdapterError};
use hdk_node_sync::{RpcConfig, RpcSync, ScanBundle, Store, shared_sync};
use serde_json::{Value, json};
use std::{env, path::PathBuf, sync::Arc};

const SEED_TAG: &str = "hdk-node-sync-regtest-seed-3722";
const COIN_VALUE_SATS: u64 = 1_500_000;
const LOCKED_SATS: u64 = 1_000_000;
const EXIT_FEE_SATS: u64 = 10_000;
const PAYOUT_SATS: u64 = LOCKED_SATS - EXIT_FEE_SATS;

struct PreparedContract {
    verified: VerifiedContract,
    funding: Transaction,
    repay: Transaction,
    joint: Transaction,
}

fn main() -> Result<()> {
    let rpc_url = env::var("HDK_RPC_URL").context("set HDK_RPC_URL to local loopback regtest RPC")?;
    let cookie_file =
        PathBuf::from(env::var_os("HDK_RPC_COOKIE").context("set HDK_RPC_COOKIE to .cookie path")?);
    let state_dir =
        PathBuf::from(env::var_os("HDK_STATE_DIR").context("set HDK_STATE_DIR to temp state dir")?);
    std::fs::create_dir_all(&state_dir)?;
    let db_path = state_dir.join("wallet-and-contracts.sqlite");

    let rpc = RpcSync::connect(&RpcConfig {
        url: rpc_url,
        cookie_file,
    })?;
    let client = rpc.client();
    let initial_height = client.get_block_count()?;
    ensure!(
        initial_height == 0,
        "expected a fresh regtest chain at height 0, got height {initial_height}"
    );
    println!("[1/7] Connected to isolated local SHRINCSnet regtest node via cookie auth (height 0)");

    // Derive deterministic synthetic regtest descriptors from seed 3722.
    let (wallet_xpriv, ext_desc, int_desc, miner_address) = synthetic_descriptors()?;
    let mut wallet = Wallet::create(ext_desc, int_desc)
        .network(Network::Regtest)
        .create_wallet_no_persist()?;
    let mut contracts = ContractUtxoTracker::new(wallet.local_chain());
    let mut store = Store::open(&db_path)?;

    // Reveal the wallet addresses used across funding, RBF sweep, change, and payout.
    let coinbase_addr = wallet.reveal_next_address(KeychainKind::External).address;
    let evict_coin_addr = wallet.reveal_next_address(KeychainKind::External).address;
    let main_coin_addr = wallet.reveal_next_address(KeychainKind::External).address;
    let rbf_sweep_addr = wallet.reveal_next_address(KeychainKind::External).address;
    let payout_addr = wallet.reveal_next_address(KeychainKind::External).address;
    let _ = wallet.reveal_next_address(KeychainKind::Internal);
    let _ = wallet.reveal_next_address(KeychainKind::Internal);
    let _ = wallet.reveal_next_address(KeychainKind::Internal);

    // Mine 1 coinbase to the BDK wallet and 100 maturity blocks to an unrelated synthetic miner.
    client.generate_to_address(1, &coinbase_addr)?;
    client.generate_to_address(100, &miner_address)?;

    let scan = rpc.fetch_scan(&wallet, &contracts)?;
    ensure!(scan.blocks_fetched == 101, "expected 101 consecutive blocks");
    shared_sync(&mut wallet, &mut contracts, scan)?;
    ensure!(
        wallet.balance().confirmed == Amount::from_sat(5_000_000_000),
        "expected mature 50 BTC regtest coinbase in BDK wallet"
    );

    // Split the mature coinbase using standard BDK TxBuilder into two 1,500,000-sat coins.
    let split_tx = {
        let mut builder = wallet.build_tx();
        builder
            .add_recipient(
                evict_coin_addr.script_pubkey(),
                Amount::from_sat(COIN_VALUE_SATS),
            )
            .add_recipient(
                main_coin_addr.script_pubkey(),
                Amount::from_sat(COIN_VALUE_SATS),
            )
            .fee_absolute(Amount::from_sat(2_000));
        let mut psbt = builder.finish()?;
        sign_and_finalize_psbt(&wallet, &wallet_xpriv, &mut psbt)?;
        psbt.extract_tx()?
    };
    let split_txid = client.send_raw_transaction(&split_tx)?;
    let scan = rpc.fetch_scan(&wallet, &contracts)?;
    ensure!(scan.mempool_txs == 1, "expected split tx in live mempool");
    shared_sync(&mut wallet, &mut contracts, scan)?;
    client.generate_to_address(1, &miner_address)?;
    let scan = rpc.fetch_scan(&wallet, &contracts)?;
    shared_sync(&mut wallet, &mut contracts, scan)?;
    store.save(&mut wallet, &mut contracts)?;
    println!(
        "[2/7] Funded BDK descriptor wallet on live regtest (height {}, split txid {split_txid})",
        wallet.latest_checkpoint().height()
    );

    let evict_utxo = find_confirmed_utxo(&wallet, &evict_coin_addr.script_pubkey())?;
    let main_utxo = find_confirmed_utxo(&wallet, &main_coin_addr.script_pubkey())?;

    // Step 3: Live mempool observation + explicit eviction via BDK RBF replacement.
    // Build the higher-fee RBF sweep first while `evict_utxo` is unspent in the wallet view.
    let rbf_sweep_tx = {
        let mut builder = wallet.build_tx();
        builder
            .manually_selected_only()
            .add_utxo(evict_utxo.outpoint)?
            .drain_to(rbf_sweep_addr.script_pubkey())
            .fee_absolute(Amount::from_sat(25_000));
        let mut psbt = builder.finish()?;
        sign_and_finalize_psbt(&wallet, &wallet_xpriv, &mut psbt)?;
        psbt.extract_tx()?
    };
    let evict_change_spk = wallet
        .next_unused_address(KeychainKind::Internal)
        .script_pubkey();
    let evict_contract = build_bdk_funded_contract(
        &wallet,
        &wallet_xpriv,
        evict_utxo,
        evict_change_spk,
        payout_addr.script_pubkey(),
        5_000,
        [0x11; 32],
    )?;
    ensure!(contracts.register(&evict_contract.verified)?);
    let evict_funding_txid = client.send_raw_transaction(&evict_contract.funding)?;

    let scan = rpc.fetch_scan(&wallet, &contracts)?;
    ensure!(
        scan.mempool_txs == 1 && scan.evicted_txids.is_empty(),
        "expected unconfirmed contract funding in live mempool"
    );
    shared_sync(&mut wallet, &mut contracts, scan)?;
    ensure!(
        contracts.tracker().balance().unconfirmed == Amount::from_sat(LOCKED_SATS),
        "expected unconfirmed contract balance before eviction"
    );
    ensure!(
        contracts
            .tracker()
            .mempool_txids()
            .contains(&evict_funding_txid),
        "expected tracker to hold unconfirmed funding tx"
    );

    // Broadcast the higher-fee RBF sweep so bitcoind evicts `evict_funding` from its mempool.
    let rbf_sweep_txid = client.send_raw_transaction(&rbf_sweep_tx)?;
    let scan = rpc.fetch_scan(&wallet, &contracts)?;
    ensure!(
        scan.evicted_txids.contains(&evict_funding_txid),
        "expected RpcSync to explicitly evict replaced contract funding txid"
    );
    shared_sync(&mut wallet, &mut contracts, scan)?;
    ensure!(
        contracts.tracker().balance().total() == Amount::ZERO,
        "expected evicted funding contract balance to return to zero"
    );
    ensure!(
        contracts.tracker().mempool_txids().is_empty(),
        "expected tracker mempool to be empty after explicit eviction"
    );
    ensure!(
        wallet
            .transactions()
            .all(|tx| tx.tx_node.txid != evict_funding_txid),
        "expected evicted funding tx to leave wallet canonical view"
    );
    ensure!(
        wallet
            .transactions()
            .any(|tx| tx.tx_node.txid == rbf_sweep_txid && tx.chain_position.is_unconfirmed()),
        "expected RBF sweep tx in wallet unconfirmed view"
    );

    client.generate_to_address(1, &miner_address)?;
    let scan = rpc.fetch_scan(&wallet, &contracts)?;
    shared_sync(&mut wallet, &mut contracts, scan)?;
    store.save(&mut wallet, &mut contracts)?;
    println!(
        "[3/7] Verified live mempool observation and explicit eviction (evicted {evict_funding_txid}, confirmed RBF sweep {rbf_sweep_txid})"
    );

    // Step 4: Actual BDK-funded HDK contract + mempool observation + missing intermediate checkpoint guard.
    let main_change_spk = wallet
        .reveal_next_address(KeychainKind::Internal)
        .script_pubkey();
    let main_contract = build_bdk_funded_contract(
        &wallet,
        &wallet_xpriv,
        main_utxo,
        main_change_spk,
        payout_addr.script_pubkey(),
        10_000,
        [0x22; 32],
    )?;
    ensure!(contracts.register(&main_contract.verified)?);
    let main_funding_txid = client.send_raw_transaction(&main_contract.funding)?;

    let scan = rpc.fetch_scan(&wallet, &contracts)?;
    shared_sync(&mut wallet, &mut contracts, scan)?;
    ensure!(
        contracts.tracker().balance().unconfirmed == Amount::from_sat(LOCKED_SATS),
        "expected main contract funding observed in mempool"
    );

    // Mine an empty intermediate block (H_empty) while `main_funding` remains in mempool,
    // then mine H_fund confirming `main_funding`.
    let _: Value = client.call(
        "generateblock",
        &[json!(miner_address.to_string()), json!([])],
    )?;
    client.generate_to_address(1, &miner_address)?;
    let full_fund_scan = rpc.fetch_scan(&wallet, &contracts)?;
    ensure!(
        full_fund_scan.blocks_fetched == 2,
        "expected 2 consecutive blocks (empty intermediate + funding confirmation)"
    );
    let h_empty = full_fund_scan.common.height + 1;

    // Negative check: drop the empty intermediate checkpoint at `h_empty` while keeping the
    // real `main_funding` transaction and anchor at `h_empty + 1` intact. `hdk-bdk` must refuse
    // the sparse checkpoint chain atomically without mutating wallet or tracker.
    let sparse_scan = drop_intermediate_checkpoint(&full_fund_scan, h_empty)?;
    let tip_before_reject = wallet.latest_checkpoint().block_id();
    let err = shared_sync(&mut wallet, &mut contracts, sparse_scan)
        .expect_err("sparse checkpoint update must be rejected");
    let adapter_err = err
        .downcast_ref::<AdapterError>()
        .context("expected hdk_bdk::Error for missing intermediate checkpoint")?;
    ensure!(
        matches!(adapter_err, AdapterError::MissingCheckpoint(h) if *h == h_empty),
        "expected MissingCheckpoint({h_empty}), got {adapter_err:?}"
    );
    ensure!(
        wallet.latest_checkpoint().block_id() == tip_before_reject,
        "wallet tip must remain unchanged after rejected sparse update"
    );
    ensure!(
        contracts.tracker().balance().unconfirmed == Amount::from_sat(LOCKED_SATS),
        "contract state must remain unchanged after rejected sparse update"
    );

    // Positive live sync: apply the complete consecutive checkpoints from live RPC.
    shared_sync(&mut wallet, &mut contracts, full_fund_scan)?;
    ensure!(
        contracts.tracker().balance().confirmed == Amount::from_sat(LOCKED_SATS),
        "expected confirmed contract collateral after consecutive backfill"
    );
    store.save(&mut wallet, &mut contracts)?;
    println!(
        "[4/7] Confirmed BDK-funded HDK contract {main_funding_txid} (missing empty intermediate checkpoint at height {h_empty} rejected atomically, then backfilled through height {})",
        wallet.latest_checkpoint().height()
    );

    // Step 5: Mempool + confirmed spend (`joint_close`, witness W1), then full SQLite restart.
    let confirmed_before_spend = wallet.balance().confirmed;
    let spend_txid = main_contract.joint.compute_txid();
    ensure!(
        spend_txid == main_contract.repay.compute_txid()
            && main_contract.joint.compute_wtxid() != main_contract.repay.compute_wtxid(),
        "expected identical txid and distinct wtxids for joint close vs oracle repay"
    );

    let sent_joint = client.send_raw_transaction(&main_contract.joint)?;
    ensure!(sent_joint == spend_txid);
    let scan = rpc.fetch_scan(&wallet, &contracts)?;
    shared_sync(&mut wallet, &mut contracts, scan)?;
    ensure!(
        contracts.tracker().balance().spending == Amount::from_sat(LOCKED_SATS),
        "expected confirmed collateral reported in spending bucket while joint close is unconfirmed"
    );
    let mempool_obs = contracts
        .tracker()
        .observed_spend(&main_contract.verified, None)?
        .context("missing mempool spend observation")?;
    ensure!(
        mempool_obs.transaction == &main_contract.joint
            && mempool_obs.wtxid == main_contract.joint.compute_wtxid()
            && matches!(mempool_obs.classification, SpendClassification::Unclassified { .. }),
        "unexpected mempool spend observation"
    );

    let joint_blocks = client.generate_to_address(1, &miner_address)?;
    let joint_block_hash = joint_blocks[0];
    let h_spend: u32 = client.get_block_count()?.try_into()?;
    let scan = rpc.fetch_scan(&wallet, &contracts)?;
    shared_sync(&mut wallet, &mut contracts, scan)?;
    ensure!(
        contracts.tracker().balance().total() == Amount::ZERO,
        "expected zero remaining contract balance after confirmed spend"
    );
    ensure!(
        wallet.balance().confirmed == confirmed_before_spend + Amount::from_sat(PAYOUT_SATS),
        "expected BDK wallet confirmed balance to include contract payout"
    );
    store.save(&mut wallet, &mut contracts)?;
    let last_sync_before_restart = contracts.last_sync().context("missing last_sync")?;
    println!(
        "[5/7] Confirmed joint close spend {spend_txid} (wtxid {}) at height {h_spend} and committed to SQLite",
        main_contract.joint.compute_wtxid()
    );

    // Cold restart #1: drop live wallet, tracker, and DB connection, then reload from SQLite.
    drop((wallet, contracts, store));
    let mut store = Store::open(&db_path)?;
    let (mut wallet, mut contracts) = store
        .load()?
        .context("expected persisted state on first restart")?;
    ensure!(
        wallet.latest_checkpoint().hash() == joint_block_hash,
        "reloaded wallet tip mismatch"
    );
    ensure!(
        contracts.last_sync() == Some(last_sync_before_restart),
        "reloaded tracker last_sync mismatch"
    );
    let reloaded_obs = contracts
        .tracker()
        .observed_spend(&main_contract.verified, None)?
        .context("missing spend observation after first restart")?;
    ensure!(
        reloaded_obs.transaction == &main_contract.joint
            && reloaded_obs.wtxid == main_contract.joint.compute_wtxid()
            && reloaded_obs.info.status.confirmations() == 1,
        "reloaded spend witness mismatch"
    );
    println!("[6/7] Cold SQLite restart #1 verified (preserved exact joint-close witness and last_sync={last_sync_before_restart})");

    // Step 6: Live reorg on SHRINCSnet node replacing `joint_close` with canonical oracle `repay`
    // (same txid, different wtxid, full actual SHRINCS + hash-opening witness) on a longer branch.
    client.invalidate_block(&joint_block_hash)?;
    let repay_hex = serialize_hex(&main_contract.repay);
    let gen_result: Value = client.call(
        "generateblock",
        &[json!(miner_address.to_string()), json!([repay_hex])],
    )?;
    let repay_block_hash: BlockHash = gen_result
        .get("hash")
        .and_then(Value::as_str)
        .context("generateblock missing hash")?
        .parse()?;
    ensure!(
        repay_block_hash != joint_block_hash,
        "replacement block hash must differ from invalidated block"
    );
    let ext_blocks = client.generate_to_address(1, &miner_address)?;
    let reorg_tip_hash = ext_blocks[0];
    client.reconsider_block(&joint_block_hash)?;
    ensure!(
        client.get_best_block_hash()? == reorg_tip_hash,
        "longer canonical branch must remain active after reconsiderblock"
    );
    ensure!(
        client.get_raw_mempool()?.is_empty(),
        "mempool must be empty after canonical replacement confirms"
    );

    let reorg_scan = rpc.fetch_scan(&wallet, &contracts)?;
    ensure!(
        reorg_scan.blocks_fetched == 2 && reorg_scan.tip.hash() == reorg_tip_hash,
        "expected 2 replacement blocks in live reorg scan"
    );

    // Negative check: stripping the contract witness from the live reorg scan must fail atomically.
    let stripped_scan = strip_witness_for(&reorg_scan, spend_txid)?;
    let err = shared_sync(&mut wallet, &mut contracts, stripped_scan)
        .expect_err("stripped contract witness must be rejected");
    let adapter_err = err
        .downcast_ref::<AdapterError>()
        .context("expected hdk_bdk::Error for stripped witness")?;
    ensure!(
        matches!(adapter_err, AdapterError::MissingTransaction(id) if *id == spend_txid),
        "expected MissingTransaction({spend_txid}), got {adapter_err:?}"
    );
    ensure!(
        wallet.latest_checkpoint().hash() == joint_block_hash,
        "wallet must remain on prior branch after rejected stripped-witness reorg"
    );

    // Positive live reorg sync: apply full actual replacement blocks and witnesses.
    shared_sync(&mut wallet, &mut contracts, reorg_scan)?;
    ensure!(
        wallet.latest_checkpoint().hash() == reorg_tip_hash,
        "wallet tip did not advance to canonical reorg tip"
    );
    ensure!(
        wallet.balance().confirmed == confirmed_before_spend + Amount::from_sat(PAYOUT_SATS),
        "wallet confirmed payout balance mismatch after reorg"
    );
    store.save(&mut wallet, &mut contracts)?;

    // Cold restart #2: reload from SQLite and verify exact replacement witness + monotonic post-restart sync.
    drop((wallet, contracts, store));
    let mut store = Store::open(&db_path)?;
    let (mut wallet, mut contracts) = store
        .load()?
        .context("expected persisted state on second restart")?;

    let post_restart_scan = rpc.fetch_scan(&wallet, &contracts)?;
    ensure!(
        post_restart_scan.blocks_fetched == 0
            && post_restart_scan.start_time > contracts.last_sync().unwrap_or(0),
        "expected idempotent post-restart sync with strictly increasing start_time"
    );
    shared_sync(&mut wallet, &mut contracts, post_restart_scan)?;
    store.save(&mut wallet, &mut contracts)?;

    let final_obs = contracts
        .tracker()
        .observed_spend(&main_contract.verified, None)?
        .context("missing spend observation after reorg and restart")?;
    ensure!(
        final_obs.transaction == &main_contract.repay,
        "expected exact canonical repay transaction bytes after reorg"
    );
    ensure!(
        final_obs.wtxid == main_contract.repay.compute_wtxid(),
        "expected canonical repay wtxid after reorg"
    );
    ensure!(
        final_obs.info.status.confirmations() == 2,
        "expected 2 confirmations on canonical repay branch"
    );
    ensure!(
        matches!(
            final_obs.classification.canonical(),
            Some(Spend::Outcome { label, .. }) if label == "repay"
        ),
        "expected canonical repay outcome classification, got {:?}",
        final_obs.classification
    );
    ensure!(
        contracts.tracker().balance().total() == Amount::ZERO,
        "expected zero remaining contract balance after final settlement"
    );

    let summary = json!({
        "status": "ok",
        "network": "regtest",
        "profile": "hashcover",
        "final_height": wallet.latest_checkpoint().height(),
        "final_tip": wallet.latest_checkpoint().hash().to_string(),
        "wallet_confirmed_sats": wallet.balance().confirmed.to_sat(),
        "contract_remaining_sats": contracts.tracker().balance().total().to_sat(),
        "evicted_funding_txid": evict_funding_txid.to_string(),
        "rbf_sweep_txid": rbf_sweep_txid.to_string(),
        "main_funding_txid": main_funding_txid.to_string(),
        "spend_txid": spend_txid.to_string(),
        "prior_joint_wtxid": main_contract.joint.compute_wtxid().to_string(),
        "final_repay_wtxid": final_obs.wtxid.to_string(),
        "spend_confirmations": final_obs.info.status.confirmations(),
        "restarts_verified": 2
    });
    println!("[7/7] Live reorg and cold SQLite restart #2 verified (full canonical repay witness active)");
    println!("{}", serde_json::to_string_pretty(&summary)?);
    Ok(())
}

fn synthetic_descriptors() -> Result<(Xpriv, String, String, Address)> {
    let wallet_seed = sha256::Hash::hash(format!("{SEED_TAG}:wallet").as_bytes()).to_byte_array();
    let miner_seed = sha256::Hash::hash(format!("{SEED_TAG}:miner").as_bytes()).to_byte_array();

    let xpriv = Xpriv::new_master(Network::Regtest, &wallet_seed)?;
    let ext_desc = format!("wpkh({xpriv}/84h/1h/0h/0/*)");
    let int_desc = format!("wpkh({xpriv}/84h/1h/0h/1/*)");

    let miner_xpriv = Xpriv::new_master(Network::Regtest, &miner_seed)?;
    let mut miner_wallet = Wallet::create_single(format!("wpkh({miner_xpriv}/84h/1h/0h/0/*)"))
        .network(Network::Regtest)
        .create_wallet_no_persist()?;
    let miner_addr = miner_wallet
        .reveal_next_address(KeychainKind::External)
        .address;

    Ok((xpriv, ext_desc, int_desc, miner_addr))
}

fn sign_and_finalize_psbt(wallet: &Wallet, xpriv: &Xpriv, psbt: &mut Psbt) -> Result<()> {
    let signed = psbt
        .sign(xpriv, wallet.secp_ctx())
        .map_err(|(_, errs)| anyhow::anyhow!("PSBT software signing failed: {errs:?}"))?;
    ensure!(!signed.is_empty(), "PSBT signing produced no signatures");
    let finalized = wallet.finalize_psbt(psbt, SignOptions::default())?;
    ensure!(finalized, "BDK wallet failed to finalize PSBT");
    Ok(())
}

fn find_confirmed_utxo(wallet: &Wallet, spk: &ScriptBuf) -> Result<bdk_wallet::LocalOutput> {
    wallet
        .list_unspent()
        .find(|u| u.txout.script_pubkey == *spk && u.chain_position.is_confirmed())
        .context("expected confirmed BDK UTXO for script")
}

fn build_bdk_funded_contract(
    wallet: &Wallet,
    wallet_xpriv: &Xpriv,
    utxo: bdk_wallet::LocalOutput,
    change_spk: ScriptBuf,
    borrower_payout_spk: ScriptBuf,
    funding_fee_sats: u64,
    event_id: [u8; 32],
) -> Result<PreparedContract> {
    let profile = Profile::HashCover;
    let oracle_key = StatelessKey::fresh()?;
    let oracle_secret = sha256::Hash::hash(
        format!("{SEED_TAG}:oracle:{:02x}", event_id[0]).as_bytes(),
    )
    .to_byte_array();

    let lender_primary = StatelessKey::fresh()?;
    let lender_backup = StatelessKey::fresh()?;
    let lender_payout_spk = hdk::p2mr::payout(
        profile,
        lender_primary.public_key(),
        lender_backup.public_key(),
    )?;

    let borrower_output = TxOut {
        value: Amount::from_sat(PAYOUT_SATS),
        script_pubkey: borrower_payout_spk,
    };
    let lender_output = TxOut {
        value: Amount::from_sat(PAYOUT_SATS),
        script_pubkey: lender_payout_spk,
    };

    let reserve = Reserve {
        outpoint: utxo.outpoint,
        output: utxo.txout.clone(),
    };
    let change_sats = utxo
        .txout
        .value
        .to_sat()
        .checked_sub(LOCKED_SATS + funding_fee_sats)
        .context("wallet UTXO too small for contract + fee")?;
    ensure!(change_sats > 0, "expected positive wallet change");

    let terms = Terms {
        profile,
        event_id,
        oracle: oracle_key.public_key(),
        source: reserve.outpoint,
        reserve: None,
        locked_sats: LOCKED_SATS,
        exit_fee_sats: EXIT_FEE_SATS,
        outcomes: [
            ("repay".into(), vec![borrower_output.clone()]),
            ("liquidate".into(), vec![lender_output]),
        ]
        .into(),
        timeout: None,
    };

    let announcement =
        oracle::announce(&oracle_secret, &oracle_key, &event_id, terms.outcomes.keys())?;
    let borrower_exits = ExitSigner::fresh(Mode::Stateful, terms.exit_count())?;
    let lender_exits = ExitSigner::fresh(Mode::Stateful, terms.exit_count())?;
    let borrower_joint = StatelessKey::fresh()?;
    let lender_joint = StatelessKey::fresh()?;

    let offer = contract::create_offer(CreateOfferParams {
        terms,
        borrower: PartyKeys::new(&borrower_exits, &borrower_joint),
        lender: PartyKeys::new(&lender_exits, &lender_joint),
        announcement,
        policy: None,
    })?
    .with_funding(Funding {
        inputs: vec![reserve],
        change: vec![TxOut {
            value: Amount::from_sat(change_sats),
            script_pubkey: change_spk,
        }],
        fee_sats: funding_fee_sats,
    })?;

    let id = offer.id()?;
    let accept = contract::accept_offer(&offer, id, lender_exits)?;
    let sign = contract::sign_accept(&offer, id, &accept, borrower_exits)?;
    let verified = contract::verify_signed_contract(
        Archive {
            offer,
            accept,
            sign,
        },
        id,
    )?;

    // Backup acknowledgments required before HDK releases the funding PSBT.
    let frame = wire::encode(verified.archive())?;
    let ack_b = BackupAck::after_readback(&verified, Role::Borrower, &borrower_joint, &frame)?;
    let ack_l = BackupAck::after_readback(&verified, Role::Lender, &lender_joint, &frame)?;
    let finalize_req = external::finalize_request(&verified, &ack_b, &ack_l)?;

    // Populate BDK descriptor metadata on input 0 and sign with the real BDK descriptor wallet.
    let mut psbt: Psbt = finalize_req.funding().clone();
    let bdk_input = wallet.get_psbt_input(utxo, None, true)?;
    psbt.inputs[0].bip32_derivation = bdk_input.bip32_derivation;
    if psbt.inputs[0].witness_utxo.is_none() {
        psbt.inputs[0].witness_utxo = bdk_input.witness_utxo;
    }
    sign_and_finalize_psbt(wallet, wallet_xpriv, &mut psbt)?;
    let funding = external::complete_finalize(finalize_req, &psbt, &[])?;
    verified.verify_signed_funding(&funding, &[])?;

    // Assemble canonical oracle exit and same-txid cooperative close with distinct witnesses.
    let repay = verified.settle("repay", oracle::opening(&oracle_secret, &event_id, "repay"))?;
    let proposal = verified.cooperative_close(vec![borrower_output], EXIT_FEE_SATS)?;
    let sign_joint = |key: &StatelessKey| {
        proposal
            .request(repay.compute_txid(), key.public_key())?
            .sign(key)
    };
    let joint = proposal.finalize(&sign_joint(&borrower_joint)?, &sign_joint(&lender_joint)?)?;
    proposal.verify(&joint)?;

    Ok(PreparedContract {
        verified,
        funding,
        repay,
        joint,
    })
}

fn drop_intermediate_checkpoint(scan: &ScanBundle, omit_height: u32) -> Result<ScanBundle> {
    let mut kept: Vec<_> = scan
        .tip
        .iter()
        .filter(|cp| cp.height() != omit_height)
        .map(|cp| cp.block_id())
        .collect();
    kept.reverse();
    let sparse_tip = CheckPoint::from_block_ids(kept)
        .map_err(|err| anyhow::anyhow!("failed to construct sparse checkpoint: {err:?}"))?;

    let mut sparse = scan.clone();
    sparse.tip = sparse_tip;
    Ok(sparse)
}

fn strip_witness_for(scan: &ScanBundle, target: hdk::bitcoin::Txid) -> Result<ScanBundle> {
    let mut stripped = scan.clone();
    let mut found = false;
    for tx_arc in &mut stripped.tx_update.txs {
        if tx_arc.compute_txid() == target {
            let mut cloned = (**tx_arc).clone();
            for input in &mut cloned.input {
                input.witness.clear();
            }
            *tx_arc = Arc::new(cloned);
            found = true;
        }
    }
    ensure!(found, "target tx {target} not found in scan bundle");
    Ok(stripped)
}
