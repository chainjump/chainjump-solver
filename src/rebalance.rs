//! Low-priority Monero output-inventory maintenance.
//!
//! One maintenance step either recovers the exact transaction already in
//! durable state or, when account zero is below its configured target, sweeps
//! its largest unused unlocked output into the protocol maximum of 16 outputs.
//! The transaction is prepared unrelayed and fully cross-bound before it is
//! journaled. Only its source is reserved, so every other unlocked output
//! remains available to fresh bids during the resulting 10-block wallet lock.

use anyhow::{Context, Result, ensure};

use crate::{
    Config, OUTPUT_REBALANCE_FANOUT,
    clients::ProcessClients,
    monero::{
        transaction_blob_fee, transaction_blob_id, transaction_blob_key_images,
        transaction_blob_output_count,
    },
    operation::acquire_monero_operation,
    preflight::{ensure_wallet_ready, trusted_daemon_state},
    rpc::{MoneroDaemon, MoneroWallet, SweepSingleRequest, WalletOutput},
    state::{OutputRebalance, StateSession, StateStore},
    workflow::reconcile_wallet_payment_reservations_locked,
};

/// Perform one bounded maintenance step. Maintenance failures are retryable
/// and do not stop swap workers. An observed primary daemon failure still
/// invokes the shared persistent bidding halt.
pub(crate) async fn maintain_output_inventory(
    config: &Config,
    clients: &ProcessClients,
    state: &StateStore,
) -> Result<()> {
    maintain_output_inventory_with(config, &clients.monero, &clients.wallet, state).await
}

async fn maintain_output_inventory_with(
    config: &Config,
    daemon: &MoneroDaemon,
    wallet: &MoneroWallet,
    state: &StateStore,
) -> Result<()> {
    let pending = {
        let store = open_state(state)?;
        store.state.ensure_output_rebalance_turn()?;
        store.state.output_rebalance.clone()
    };

    if let Some(pending) = pending {
        return recover_rebalance(daemon, wallet, state, pending).await;
    }
    // A primary outage permits completion of already journaled transactions,
    // but must not start another wallet-maintenance transaction on a relay.
    open_state(state)?.state.ensure_primary_monero_available()?;

    // This snapshot both reapplies every durable reservation and removes stale
    // manual/crash freezes. Locked outputs are retained in the count; only an
    // unlocked, unfrozen output can become the next source.
    let outputs = {
        let _wallet_operation = acquire_monero_operation().await;
        ensure_rebalance_turn(state)?;
        reconcile_wallet_payment_reservations_locked(wallet, state).await?
    };
    let target = config.monero.output_target_count as usize;
    if outputs.len() >= target {
        tracing::debug!(
            event = "monero_output_inventory_sufficient",
            output.count = outputs.len(),
            output.target_count = target,
            "wallet output inventory meets its configured target"
        );
        return Ok(());
    }

    // Before signing, cross-check the trusted tip and require the wallet to be
    // exactly synchronized. Re-enumeration then accounts for outputs learned
    // while readiness was checked.
    let (trusted_tip, _) = trusted_daemon_state(daemon).await?;
    wallet.select_daemon(daemon).await?;
    let (primary_address, _) = ensure_wallet_ready(wallet, trusted_tip).await?;
    // Reacquire only after read-only chain/wallet readiness calls. A payment
    // which became ready in the meantime gets this gate first and is caught by
    // the repeated state ordering check.
    let _wallet_operation = acquire_monero_operation().await;
    ensure_rebalance_turn(state)?;
    wallet.set_daemon(daemon, &_wallet_operation).await?;
    let outputs = reconcile_wallet_payment_reservations_locked(wallet, state).await?;
    if outputs.len() >= target {
        return Ok(());
    }
    let Some(source) = largest_unused_output(&outputs).cloned() else {
        tracing::info!(
            event = "monero_output_rebalance_deferred",
            output.count = outputs.len(),
            output.target_count = target,
            output.unlocked_unused_count = 0,
            "wallet is below its output target but has no unused unlocked output to split"
        );
        return Ok(());
    };
    let fee_reserve = config.monero.fee_reserve_atomic()?;
    let minimum_source = fee_reserve
        .checked_add(OUTPUT_REBALANCE_FANOUT as u64)
        .context("minimum output-rebalance source amount overflow")?;
    if source.amount < minimum_source {
        tracing::info!(
            event = "monero_output_rebalance_deferred",
            output.count = outputs.len(),
            output.target_count = target,
            source.amount_atomic = source.amount,
            source.minimum_atomic = minimum_source,
            "largest unused output cannot cover the fee reserve and 16 positive outputs"
        );
        return Ok(());
    }

    tracing::info!(
        event = "monero_output_rebalance_started",
        output.count = outputs.len(),
        output.target_count = target,
        source.amount_atomic = source.amount,
        rebalance.output_count = OUTPUT_REBALANCE_FANOUT,
        "preparing the largest unused wallet output for splitting"
    );
    open_state(state)?.state.ensure_primary_monero_available()?;
    let prepared = wallet
        .prepare_sweep_single(&SweepSingleRequest {
            address: &primary_address,
            key_image: &source.key_image,
            priority: config.monero.transfer_priority,
        })
        .await?;
    ensure!(
        prepared.amount.checked_add(prepared.fee) == Some(source.amount),
        "wallet rebalance amount and fee do not consume the selected output exactly"
    );
    ensure!(
        prepared.amount >= OUTPUT_REBALANCE_FANOUT as u64,
        "wallet rebalance amount cannot fund 16 positive outputs"
    );
    ensure!(
        prepared.fee <= fee_reserve,
        "wallet rebalance fee exceeds configured reserve"
    );
    let parsed_id: [u8; 32] = hex::decode(&prepared.tx_hash)
        .context("decoding wallet rebalance transaction ID")?
        .try_into()
        .map_err(|_| anyhow::anyhow!("wallet rebalance transaction ID has the wrong length"))?;
    ensure!(
        transaction_blob_id(&prepared.tx_blob)? == parsed_id,
        "wallet raw rebalance transaction does not match its transaction ID"
    );
    ensure!(
        transaction_blob_fee(&prepared.tx_blob)? == prepared.fee,
        "wallet rebalance fee does not match the raw transaction"
    );
    ensure!(
        transaction_blob_key_images(&prepared.tx_blob)? == [source.key_image.clone()],
        "wallet raw rebalance transaction does not spend exactly the selected output"
    );
    ensure!(
        transaction_blob_output_count(&prepared.tx_blob)? == OUTPUT_REBALANCE_FANOUT,
        "wallet raw rebalance transaction does not contain the fixed output fanout"
    );
    let transaction_id = format!("0x{}", prepared.tx_hash.to_ascii_lowercase());
    let rebalance = OutputRebalance {
        source_key_image: source.key_image.clone(),
        transaction_id: transaction_id.clone(),
        transaction_metadata: prepared.tx_metadata,
        transaction_blob: prepared.tx_blob,
        relay_tip: None,
    };

    // The signed transaction becomes authoritative before its source freeze is
    // changed. A crash after this save is recovered from this one record. Do
    // not abandon already-signed bytes if an award becomes ready during the
    // wallet RPC; journal and reserve them, then the relay-authorization check
    // below yields the gate to that payment.
    {
        let mut store = open_state(state)?;
        ensure!(
            store.state.output_rebalance.is_none(),
            "another output rebalance appeared during preparation"
        );
        store.state.output_rebalance = Some(rebalance.clone());
        store.save()?;
    }
    wallet.freeze_output(&source.key_image).await?;
    ensure!(
        wallet.output_frozen(&source.key_image).await?,
        "wallet did not retain the rebalance source reservation"
    );
    wallet
        .store()
        .await
        .context("persisting the rebalance source reservation")?;

    authorize_initial_relay(state, &rebalance, trusted_tip)?;
    let relayed = wallet
        .relay_transfer(&rebalance.transaction_metadata)
        .await?;
    ensure!(
        format!("0x{}", relayed.to_ascii_lowercase()) == transaction_id,
        "wallet relayed a different output-rebalance transaction"
    );
    tracing::info!(
        event = "monero_output_rebalance_relayed",
        rebalance.txid = transaction_id,
        rebalance.relay_tip = trusted_tip,
        rebalance.output_count = OUTPUT_REBALANCE_FANOUT,
        "relayed the exact journaled output-rebalance transaction"
    );
    Ok(())
}

async fn recover_rebalance(
    daemon: &MoneroDaemon,
    wallet: &MoneroWallet,
    state: &StateStore,
    pending: OutputRebalance,
) -> Result<()> {
    let (trusted_tip, _) = trusted_daemon_state(daemon).await?;
    wallet.select_daemon(daemon).await?;
    ensure_wallet_ready(wallet, trusted_tip).await?;
    ensure_rebalance_turn(state)?;
    let unprefixed_id = pending
        .transaction_id
        .strip_prefix("0x")
        .context("durable output rebalance transaction ID lost its prefix")?;
    if let Some(observed) = daemon.transaction_observation(unprefixed_id, true).await? {
        ensure!(
            !observed.double_spend_seen,
            "trusted daemon marks the output-rebalance transaction double-spent"
        );
        if observed.in_pool {
            let _wallet_operation = acquire_monero_operation().await;
            ensure_rebalance_turn(state)?;
            ensure_pending_unchanged(state, &pending)?;
            // A wallet restored from disk may not yet remember the outgoing
            // transaction even though the trusted daemon does. Reapply the
            // durable source freeze if that input still appears available.
            reconcile_wallet_payment_reservations_locked(wallet, state).await?;
            tracing::debug!(
                event = "monero_output_rebalance_pending",
                rebalance.txid = pending.transaction_id,
                "journaled output rebalance remains in the trusted daemon pool"
            );
            return Ok(());
        }
        ensure!(
            observed.block_height <= trusted_tip,
            "trusted daemon returned a future output-rebalance inclusion height"
        );
        if trusted_tip == observed.block_height {
            tracing::debug!(
                event = "monero_output_rebalance_included",
                rebalance.txid = pending.transaction_id,
                rebalance.height = observed.block_height,
                rebalance.successor_observed = false,
                "output rebalance is included; retaining recovery state until one canonical successor"
            );
            return Ok(());
        }
        let mut store = open_state(state)?;
        ensure!(
            store.state.output_rebalance.as_ref() == Some(&pending),
            "output rebalance changed during confirmation"
        );
        store.state.output_rebalance = None;
        store.save()?;
        tracing::info!(
            event = "monero_output_rebalance_confirmed",
            rebalance.txid = pending.transaction_id,
            rebalance.height = observed.block_height,
            rebalance.successor_height = trusted_tip,
            rebalance.output_count = OUTPUT_REBALANCE_FANOUT,
            "confirmed output rebalance with one canonical successor and released its recovery record"
        );
        return Ok(());
    }

    // If the exact transaction is absent, restore the source freeze when it is
    // still an available output. This operation also leaves all other wallet
    // outputs available for bids.
    let _wallet_operation = acquire_monero_operation().await;
    ensure_rebalance_turn(state)?;
    ensure_pending_unchanged(state, &pending)?;
    wallet.set_daemon(daemon, &_wallet_operation).await?;
    reconcile_wallet_payment_reservations_locked(wallet, state).await?;
    ensure_rebalance_turn(state)?;
    if pending.relay_tip.is_none() {
        authorize_initial_relay(state, &pending, trusted_tip)?;
        let relayed = wallet.relay_transfer(&pending.transaction_metadata).await?;
        ensure!(
            format!("0x{}", relayed.to_ascii_lowercase()) == pending.transaction_id,
            "wallet relayed a different recovered output-rebalance transaction"
        );
        tracing::info!(
            event = "monero_output_rebalance_relayed",
            rebalance.txid = pending.transaction_id,
            rebalance.relay_tip = trusted_tip,
            recovered = true,
            "relayed the exact recovered output-rebalance transaction"
        );
    } else {
        daemon
            .send_raw_transaction(&pending.transaction_blob)
            .await?;
        tracing::info!(
            event = "monero_output_rebalance_repropagated",
            rebalance.txid = pending.transaction_id,
            rebalance.initial_relay_tip = ?pending.relay_tip,
            rebalance.retry_tip = trusted_tip,
            "repropagated the exact journaled output-rebalance bytes"
        );
    }
    Ok(())
}

fn authorize_initial_relay(
    state: &StateStore,
    expected: &OutputRebalance,
    trusted_tip: u64,
) -> Result<()> {
    let mut store = open_state(state)?;
    store.state.ensure_output_rebalance_turn()?;
    let current = store
        .state
        .output_rebalance
        .as_mut()
        .context("output rebalance disappeared before relay authorization")?;
    ensure!(
        current == expected,
        "output rebalance changed before relay authorization"
    );
    ensure!(
        current.relay_tip.is_none(),
        "output rebalance initial relay is already authorized"
    );
    current.relay_tip = Some(trusted_tip);
    store.save()
}

fn ensure_rebalance_turn(state: &StateStore) -> Result<()> {
    open_state(state)?.state.ensure_output_rebalance_turn()
}

fn ensure_pending_unchanged(state: &StateStore, expected: &OutputRebalance) -> Result<()> {
    ensure!(
        open_state(state)?.state.output_rebalance.as_ref() == Some(expected),
        "output rebalance changed during recovery"
    );
    Ok(())
}

fn largest_unused_output(outputs: &[WalletOutput]) -> Option<&WalletOutput> {
    outputs
        .iter()
        .filter(|output| output.unlocked && !output.frozen)
        .max_by(|left, right| {
            left.amount
                .cmp(&right.amount)
                // Select the lexicographically smaller key image on an amount
                // tie so an unordered RPC response cannot change the choice.
                .then_with(|| right.key_image.cmp(&left.key_image))
        })
}

fn open_state(state: &StateStore) -> Result<StateSession<'_>> {
    state.session()
}

#[cfg(test)]
mod tests {
    use super::{largest_unused_output, maintain_output_inventory_with};
    use crate::{
        Config, OUTPUT_REBALANCE_FANOUT,
        rpc::{MoneroDaemon, MoneroWallet, WalletOutput},
        state::{OutputRebalance, StateStore},
    };
    use alloy::primitives::Address;
    use serde_json::{Value, json};
    use std::{
        io::{Read as _, Write as _},
        net::TcpListener,
        thread,
        time::Duration,
    };

    const PRIMARY_ADDRESS: &str = "4ADT1BtbxqEWeMKp9GgPr2NeyJXXtNxvoDawpyA4WpzFcGcoHUvXeijE66DNfohE9r1bQYaBiQjEtKE7CtkTdLwiDznFzra";

    enum RpcReply {
        Endpoint(&'static str, Value),
        JsonRpc(&'static str, Value),
    }

    fn output(amount: u64, key: u8, unlocked: bool, frozen: bool) -> WalletOutput {
        WalletOutput {
            amount,
            key_image: format!("{key:02x}").repeat(32),
            unlocked,
            frozen,
        }
    }

    #[test]
    fn largest_source_excludes_locked_and_reserved_outputs() {
        let outputs = [
            output(500, 1, false, false),
            output(400, 2, true, true),
            output(300, 3, true, false),
            output(200, 4, true, false),
        ];
        assert_eq!(largest_unused_output(&outputs).unwrap().amount, 300);
    }

    #[test]
    fn largest_source_tie_break_is_stable() {
        let outputs = [output(300, 9, true, false), output(300, 3, true, false)];
        assert_eq!(
            largest_unused_output(&outputs).unwrap().key_image,
            "03".repeat(32)
        );
    }

    #[tokio::test]
    async fn below_target_split_is_journaled_before_exact_relay() {
        let mut config: Config = toml::from_str(include_str!("../config/example.toml")).unwrap();
        config.monero.output_target_count = 2;
        let directory = tempfile::tempdir().unwrap();
        let state = StateStore::initialize(
            &directory.path().join("state.json"),
            &config.state_domain_for_signer(Address::repeat_byte(0x22)),
        )
        .unwrap();
        let source = [0x99; 32];
        let source_key_image = hex::encode(source);
        let transaction_blob = rebalance_blob(source, OUTPUT_REBALANCE_FANOUT);
        let unprefixed_id =
            hex::encode(crate::monero::transaction_blob_id(&transaction_blob).unwrap());
        // Leave room above the fee reserve for all 16 outputs, so the split runs.
        let inventory = json!({"transfers": [{
            "amount": 2_000_000_000,
            "spent": false,
            "key_image": source_key_image,
            "unlocked": true,
            "frozen": false
        }]});
        let (daemon_url, daemon_server) = serve(vec![
            RpcReply::Endpoint("get_info", daemon_info(100)),
            RpcReply::JsonRpc("get_block_header_by_height", daemon_header(100)),
        ]);
        let (wallet_url, wallet_server) = serve(vec![
            RpcReply::JsonRpc("incoming_transfers", inventory.clone()),
            RpcReply::JsonRpc("get_address", wallet_address()),
            RpcReply::JsonRpc("get_height", json!({"height": 101})),
            RpcReply::JsonRpc("incoming_transfers", inventory),
            RpcReply::JsonRpc(
                "sweep_single",
                json!({
                    "amount": 1_999_999_999,
                    "fee": 1,
                    "tx_hash": unprefixed_id,
                    "tx_key": "22".repeat(32),
                    "tx_metadata": "aabb",
                    "tx_blob": transaction_blob,
                    "spent_key_images": {"key_images": [source_key_image]}
                }),
            ),
            RpcReply::JsonRpc("freeze", json!({})),
            RpcReply::JsonRpc("frozen", json!({"frozen": true})),
            RpcReply::JsonRpc("store", json!({})),
            RpcReply::JsonRpc("relay_tx", json!({"tx_hash": unprefixed_id})),
        ]);
        maintain_output_inventory_with(
            &config,
            &MoneroDaemon::new(daemon_url).unwrap(),
            &MoneroWallet::new(wallet_url, None).unwrap(),
            &state,
        )
        .await
        .unwrap();
        daemon_server.join().unwrap();
        wallet_server.join().unwrap();

        let session = state.session().unwrap();
        let pending = session.state.output_rebalance.as_ref().unwrap();
        assert_eq!(pending.source_key_image, hex::encode(source));
        assert_eq!(pending.relay_tip, Some(100));
        assert!(session.state.ensure_new_bid_allowed().is_ok());
    }

    #[tokio::test]
    async fn locked_outputs_count_toward_target_without_chain_queries() {
        let mut config: Config = toml::from_str(include_str!("../config/example.toml")).unwrap();
        config.monero.output_target_count = 1;
        let directory = tempfile::tempdir().unwrap();
        let state = StateStore::initialize(
            &directory.path().join("state.json"),
            &config.state_domain_for_signer(Address::repeat_byte(0x22)),
        )
        .unwrap();
        let (wallet_url, wallet_server) = serve(vec![RpcReply::JsonRpc(
            "incoming_transfers",
            json!({"transfers": [{
                "amount": 1_000_000,
                "spent": false,
                "key_image": "99".repeat(32),
                "unlocked": false,
                "frozen": false
            }]}),
        )]);
        // This listener has no expected requests: touching the daemon would
        // make its join fail, proving the locked inventory short-circuits.
        let (daemon_url, daemon_server) = serve(Vec::new());
        maintain_output_inventory_with(
            &config,
            &MoneroDaemon::new(daemon_url).unwrap(),
            &MoneroWallet::new(wallet_url, None).unwrap(),
            &state,
        )
        .await
        .unwrap();
        wallet_server.join().unwrap();
        daemon_server.join().unwrap();
        assert!(state.session().unwrap().state.output_rebalance.is_none());
    }

    #[tokio::test]
    async fn pooled_rebalance_reapplies_its_source_without_halting_bids() {
        let config: Config = toml::from_str(include_str!("../config/example.toml")).unwrap();
        let directory = tempfile::tempdir().unwrap();
        let state = StateStore::initialize(
            &directory.path().join("state.json"),
            &config.state_domain_for_signer(Address::repeat_byte(0x22)),
        )
        .unwrap();
        let source = [0x99; 32];
        let pending = rebalance_record(source, Some(99));
        {
            let mut session = state.session().unwrap();
            session.state.output_rebalance = Some(pending.clone());
            session.save().unwrap();
        }
        let unprefixed_id = pending.transaction_id.trim_start_matches("0x").to_owned();
        let (daemon_url, daemon_server) = serve(vec![
            RpcReply::Endpoint("get_info", daemon_info(100)),
            RpcReply::JsonRpc("get_block_header_by_height", daemon_header(100)),
            RpcReply::Endpoint(
                "get_transactions",
                json!({
                    "status": "OK",
                    "untrusted": false,
                    "missed_tx": [],
                    "txs": [{
                        "tx_hash": unprefixed_id,
                        "in_pool": true,
                        "double_spend_seen": false
                    }]
                }),
            ),
        ]);
        let (wallet_url, wallet_server) = serve(vec![
            RpcReply::JsonRpc("get_address", wallet_address()),
            RpcReply::JsonRpc("get_height", json!({"height": 101})),
            RpcReply::JsonRpc(
                "incoming_transfers",
                json!({"transfers": [{
                    "amount": 1_000_000_000_u64,
                    "spent": false,
                    "key_image": hex::encode(source),
                    "unlocked": true,
                    "frozen": false
                }]}),
            ),
            RpcReply::JsonRpc("frozen", json!({"frozen": false})),
            RpcReply::JsonRpc("freeze", json!({})),
            RpcReply::JsonRpc("frozen", json!({"frozen": true})),
            RpcReply::JsonRpc("store", json!({})),
        ]);
        maintain_output_inventory_with(
            &config,
            &MoneroDaemon::new(daemon_url).unwrap(),
            &MoneroWallet::new(wallet_url, None).unwrap(),
            &state,
        )
        .await
        .unwrap();
        daemon_server.join().unwrap();
        wallet_server.join().unwrap();
        let session = state.session().unwrap();
        assert_eq!(session.state.output_rebalance, Some(pending));
        assert!(session.state.ensure_new_bid_allowed().is_ok());
    }

    #[tokio::test]
    async fn one_canonical_successor_clears_rebalance_without_waiting_for_unlock() {
        let config: Config = toml::from_str(include_str!("../config/example.toml")).unwrap();
        let directory = tempfile::tempdir().unwrap();
        let state = StateStore::initialize(
            &directory.path().join("state.json"),
            &config.state_domain_for_signer(Address::repeat_byte(0x22)),
        )
        .unwrap();
        let source = [0x99; 32];
        let pending = rebalance_record(source, Some(99));
        {
            let mut session = state.session().unwrap();
            session.state.output_rebalance = Some(pending.clone());
            session.save().unwrap();
        }
        let unprefixed_id = pending.transaction_id.trim_start_matches("0x").to_owned();
        let (daemon_url, daemon_server) = serve(vec![
            RpcReply::Endpoint("get_info", daemon_info(101)),
            RpcReply::JsonRpc("get_block_header_by_height", daemon_header(101)),
            RpcReply::Endpoint(
                "get_transactions",
                json!({
                    "status": "OK",
                    "untrusted": false,
                    "missed_tx": [],
                    "txs": [{
                        "tx_hash": unprefixed_id,
                        "block_height": 100,
                        "in_pool": false,
                        "double_spend_seen": false
                    }]
                }),
            ),
        ]);
        let (wallet_url, wallet_server) = serve(vec![
            RpcReply::JsonRpc("get_address", wallet_address()),
            RpcReply::JsonRpc("get_height", json!({"height": 102})),
        ]);
        maintain_output_inventory_with(
            &config,
            &MoneroDaemon::new(daemon_url).unwrap(),
            &MoneroWallet::new(wallet_url, None).unwrap(),
            &state,
        )
        .await
        .unwrap();
        daemon_server.join().unwrap();
        wallet_server.join().unwrap();
        assert!(state.session().unwrap().state.output_rebalance.is_none());
    }

    fn rebalance_record(source: [u8; 32], relay_tip: Option<u64>) -> OutputRebalance {
        let transaction_blob = rebalance_blob(source, OUTPUT_REBALANCE_FANOUT);
        OutputRebalance {
            source_key_image: hex::encode(source),
            transaction_id: format!(
                "0x{}",
                hex::encode(crate::monero::transaction_blob_id(&transaction_blob).unwrap())
            ),
            transaction_metadata: "aabb".into(),
            transaction_blob,
            relay_tip,
        }
    }

    fn push_varint(mut value: u64, encoded: &mut Vec<u8>) {
        loop {
            let mut byte = (value & 0x7f) as u8;
            value >>= 7;
            if value != 0 {
                byte |= 0x80;
            }
            encoded.push(byte);
            if value == 0 {
                break;
            }
        }
    }

    fn rebalance_blob(source: [u8; 32], output_count: usize) -> String {
        let mut encoded = Vec::new();
        push_varint(2, &mut encoded);
        push_varint(0, &mut encoded);
        push_varint(1, &mut encoded);
        encoded.push(0x02);
        push_varint(0, &mut encoded);
        push_varint(16, &mut encoded);
        for offset in 0..16 {
            push_varint(offset, &mut encoded);
        }
        encoded.extend_from_slice(&source);
        push_varint(output_count as u64, &mut encoded);
        for index in 0..output_count {
            push_varint(0, &mut encoded);
            encoded.push(0x03);
            encoded.extend_from_slice(&[index as u8 + 1; 32]);
            encoded.push(index as u8);
        }
        push_varint(33, &mut encoded);
        encoded.push(0x01);
        encoded.extend_from_slice(&[0x42; 32]);
        push_varint(6, &mut encoded);
        push_varint(1, &mut encoded);
        encoded.resize(encoded.len() + output_count * 8, 0);
        encoded.resize(encoded.len() + output_count * 32, 0);
        encoded.push(0);
        hex::encode(encoded)
    }

    fn daemon_info(tip: u64) -> Value {
        json!({
            "height": tip + 1,
            "target_height": tip + 1,
            "top_block_hash": "77".repeat(32),
            "busy_syncing": false,
            "synchronized": true,
            "mainnet": true,
            "status": "OK",
            "untrusted": false
        })
    }

    fn daemon_header(tip: u64) -> Value {
        json!({
            "status": "OK",
            "untrusted": false,
            "block_header": {
                "hash": "77".repeat(32),
                "height": tip,
                "major_version": 16,
                "minor_version": 16,
                "timestamp": 1,
                "prev_hash": "66".repeat(32),
                "nonce": 0,
                "miner_tx_hash": "55".repeat(32),
                "num_txes": 0,
                "orphan_status": false,
                "pow_hash": "",
                "wide_difficulty": "1"
            }
        })
    }

    fn wallet_address() -> Value {
        json!({
            "address": PRIMARY_ADDRESS,
            "addresses": [{"address": PRIMARY_ADDRESS, "address_index": 0}]
        })
    }

    fn serve(replies: Vec<RpcReply>) -> (url::Url, thread::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            for reply in replies {
                let (mut stream, _) = listener.accept().unwrap();
                stream
                    .set_read_timeout(Some(Duration::from_secs(5)))
                    .unwrap();
                let mut request = Vec::new();
                let mut buffer = [0_u8; 4096];
                let header_end = loop {
                    let read = stream.read(&mut buffer).unwrap();
                    assert_ne!(read, 0, "client closed before headers");
                    request.extend_from_slice(&buffer[..read]);
                    if let Some(position) =
                        request.windows(4).position(|window| window == b"\r\n\r\n")
                    {
                        break position + 4;
                    }
                };
                let headers = std::str::from_utf8(&request[..header_end])
                    .unwrap()
                    .to_owned();
                let content_length = headers
                    .lines()
                    .find_map(|line| {
                        line.to_ascii_lowercase()
                            .strip_prefix("content-length:")
                            .map(str::trim)
                            .map(str::parse::<usize>)
                    })
                    .unwrap()
                    .unwrap();
                while request.len() < header_end + content_length {
                    let read = stream.read(&mut buffer).unwrap();
                    assert_ne!(read, 0, "client closed before body");
                    request.extend_from_slice(&buffer[..read]);
                }
                let body: Value =
                    serde_json::from_slice(&request[header_end..header_end + content_length])
                        .unwrap();
                let response = match reply {
                    RpcReply::Endpoint(path, response) => {
                        assert_eq!(
                            headers.lines().next().unwrap(),
                            format!("POST /{path} HTTP/1.1")
                        );
                        response
                    }
                    RpcReply::JsonRpc(method, result) => {
                        assert_eq!(headers.lines().next().unwrap(), "POST /json_rpc HTTP/1.1");
                        assert_eq!(body["method"], method);
                        if method == "sweep_single" {
                            assert_eq!(body["params"]["outputs"], OUTPUT_REBALANCE_FANOUT);
                            assert_eq!(body["params"]["do_not_relay"], true);
                        }
                        json!({"jsonrpc": "2.0", "id": body["id"], "result": result})
                    }
                }
                .to_string();
                write!(
                    stream,
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    response.len(),
                    response
                )
                .unwrap();
                stream.flush().unwrap();
            }
        });
        (format!("http://{address}").parse().unwrap(), server)
    }
}
