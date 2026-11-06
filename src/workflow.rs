//! Crash-safe orchestration for the solver's irreversible actions.

use std::{
    collections::HashSet,
    fs,
    path::Path,
    time::{Instant, SystemTime, UNIX_EPOCH},
};

use alloy::primitives::{B256, U256};
use anyhow::{Context, Result, bail, ensure};
use chainjump_protocol::Statement;
use serde::Serialize;
use sha2::{Digest as _, Sha256};
use tokio::{
    task::JoinSet,
    time::{Duration, sleep},
};

use crate::{
    Config,
    admission::BidAdmissionTicket,
    artifacts::{ArtifactPaths, ensure_artifact_capacity_for_new_bid},
    clients::ProcessClients,
    config::format_xmr,
    ethereum::{
        ChainjumpContract, ConfirmedReceipt, LiveSwap, LiveSwapSnapshot, SignedTransaction,
        ensure_bid_signing_window,
    },
    monero::{
        WitnessBuilder, create_payment_out_proof, payment_proof_message, transaction_blob_fee,
        transaction_blob_id, transaction_blob_key_images,
    },
    operation::{acquire_ethereum_operation, acquire_monero_operation},
    preflight::{
        PreflightReport, ensure_minimum_payment_height_is_relayable,
        ensure_recipient_differs_from_wallet_primary, ensure_wallet_ready, preflight,
        trusted_daemon_state,
    },
    pricing::FiatQuote,
    proof::ProofService,
    rpc::{
        CheckedTransactionProof, DaemonTransaction, KeyImageSpentStatus, MoneroDaemon,
        MoneroWallet, RpcCredentials, TransferRequest,
    },
    state::{
        BondLoss, ExternalSettlementEvidence, PaymentPhase, SharedStage, StateSession, StateStore,
        SwapRecord,
    },
};

use crate::preflight::preflight_with_quote;

#[derive(Debug, thiserror::Error)]
#[error("solver did not win the auction")]
pub(crate) struct AuctionNotAwarded;

#[derive(Debug, thiserror::Error)]
#[error("auction has not ended at the freshest healthy Ethereum provider height")]
pub(crate) struct AuctionPending;

/// Non-secret status suitable for terminal/monitoring output.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SwapStatus {
    pub swap_id: String,
    pub known: bool,
    pub phase: PaymentPhase,
    pub recovery_required: bool,
    pub new_bidding_halted_for_bond_loss: bool,
    pub new_bidding_halted_for_monero_rpc_failure: bool,
    pub monero_rpc_failure: Option<crate::state::MoneroRpcFailure>,
    pub unacknowledged_bond_loss_count: usize,
    pub bond_losses: Vec<BondLoss>,
    #[serde(skip)]
    pub(crate) bid_xmr_amount: Option<u64>,
    pub bid_xmr: Option<String>,
    pub bid_transaction_hash: Option<String>,
    pub bid_nonce_consumed: bool,
    pub payment_txid: Option<String>,
    pub payment_input_key_images: Vec<String>,
    pub payment_inputs_reserved: bool,
    pub payment_height: Option<u64>,
    pub payment_relay_tip: Option<u64>,
    pub payment_rebroadcast_daemon: Option<String>,
    pub payment_rebroadcast_tip: Option<u64>,
    pub witness_path: Option<String>,
    pub witness_sha256: Option<String>,
    pub proof_request_id: Option<String>,
    pub evm_proof_path: Option<String>,
    pub settlement_transaction_hash: Option<String>,
    pub external_settlement_evidence: Option<ExternalSettlementEvidence>,
}

/// Result of explicitly acknowledging one investigated bond loss.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ResumeBiddingReport {
    pub acknowledged_loss: BondLoss,
    pub unacknowledged_bond_loss_count: usize,
    pub bond_loss_halt_active: bool,
    pub new_bidding_allowed: bool,
}

/// Outcome of a stopped-service terminal payment recovery attempt.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum TerminalPaymentRecoveryOutcome {
    Confirmed,
    InMempool,
    SeenByRelay,
    AbsentReservationRetained,
    Abandoned,
}

/// Non-secret audit output for one operator-authorized terminal payment
/// recovery. Bond-loss acknowledgement remains a separate command.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TerminalPaymentRecoveryReport {
    pub swap_id: String,
    pub payment_txid: String,
    pub outcome: TerminalPaymentRecoveryOutcome,
    pub payment_height: Option<u64>,
    pub payment_inputs_released: bool,
    pub relay_daemon_count_checked: usize,
    pub delayed_rebroadcast_risk_acknowledged: bool,
    pub bond_loss_halt_active: bool,
    pub new_bidding_allowed: bool,
}

struct PaymentRebroadcast<'a> {
    state_key: &'a str,
    txid: &'a str,
    tx_blob: &'a str,
    relay_tip: u64,
}

#[derive(Clone, Copy)]
enum TerminalTransactionStatus {
    Absent,
    InMempool,
    Confirmed(u64),
}

#[derive(Clone, Copy)]
struct BidCapacity {
    current_bond: U256,
    bidder_balance: U256,
    requester_balance_wei: u128,
}

pub async fn check_preflight(
    config: &Config,
    clients: &ProcessClients,
    swap_id: [u8; 32],
    bid: u64,
) -> Result<PreflightReport> {
    let started = Instant::now();
    tracing::info!(
        event = "manual_preflight_started",
        swap_id = %B256::from(swap_id),
        bid.xmr_atomic = bid,
        "running all mandatory bid checks without signing"
    );
    let report = preflight(config, clients, swap_id, bid).await?;
    tracing::info!(
        event = "manual_preflight_completed",
        swap_id = %B256::from(swap_id),
        bid.xmr = report.proposed_bid_xmr,
        bond.wei = report.solver_bond_wei,
        qualification_probability_ppm = report.qualification_probability_ppm,
        elapsed_ms = started.elapsed().as_millis(),
        "all mandatory bid checks passed"
    );
    Ok(report)
}

/// Resume broadcast and confirmation of a bid already signed and persisted by
/// the autonomous runner. A fresh call is rejected because this interface has
/// no transient `IntentCreated` anchor.
pub async fn place_bid(
    config: &Config,
    clients: &ProcessClients,
    state: &StateStore,
    swap_id: [u8; 32],
    bid: u64,
) -> Result<ConfirmedReceipt> {
    place_bid_inner(config, clients, state, swap_id, bid, None, None, None, None).await
}

/// Autonomous entry point which binds discovery, calculation, and preflight to
/// one fully validated exchange and creation-block snapshot. Resuming an
/// already signed bid never consults pricing, so an oracle outage cannot
/// strand an existing commitment.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn place_bid_with_quote(
    config: &Config,
    clients: &ProcessClients,
    state: &StateStore,
    swap_id: [u8; 32],
    bid: u64,
    fiat_quote: &FiatQuote,
    creation_block: u64,
    creation_block_hash: B256,
    proof_service: &dyn ProofService,
    admission_ticket: BidAdmissionTicket,
) -> Result<ConfirmedReceipt> {
    place_bid_inner(
        config,
        clients,
        state,
        swap_id,
        bid,
        Some(fiat_quote),
        Some((creation_block, creation_block_hash)),
        Some(proof_service),
        Some(admission_ticket),
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn place_bid_inner(
    config: &Config,
    clients: &ProcessClients,
    state: &StateStore,
    swap_id: [u8; 32],
    bid: u64,
    supplied_quote: Option<&FiatQuote>,
    creation_anchor: Option<(u64, B256)>,
    proof_service: Option<&dyn ProofService>,
    admission_ticket: Option<BidAdmissionTicket>,
) -> Result<ConfirmedReceipt> {
    let started = Instant::now();
    let contract = &clients.ethereum;
    let key = format_bytes32(swap_id);
    tracing::info!(
        event = "bid_workflow_started",
        swap_id = key,
        bid.xmr_atomic = bid,
        autonomous_quote_supplied = supplied_quote.is_some(),
        creation_anchor_supplied = creation_anchor.is_some(),
        "starting or resuming crash-safe bid workflow"
    );
    // A crash before an EVM bid becomes durable leaves no financial
    // commitment. Discard that stale economic decision and let fresh pricing
    // reconsider it instead of signing after an arbitrary restart delay.
    discard_uncommitted_payment_reservation(clients, state, &key).await?;
    let existing_phase = {
        let store = open_state(state)?;
        let phase = store.state.record(&key)?.map(|record| record.phase);
        if phase.is_none() {
            store.state.ensure_new_bid_allowed()?;
        }
        phase
    };
    tracing::debug!(
        event = "bid_existing_state_checked",
        swap_id = key,
        existing_phase = ?existing_phase,
        "checked durable state before bid workflow"
    );
    ensure_fresh_bid_has_creation_anchor(existing_phase, creation_anchor)?;
    if existing_phase.is_none() {
        ensure_artifact_capacity_for_new_bid(config)?;
        // A wallet-cache restart can restore an old freeze which is absent
        // from durable solver state. Repair that state before preflight reads
        // unlocked balance, otherwise the stale freeze could prevent this and
        // every later attempt from reaching the preselection reconciliation.
        reconcile_wallet_payment_reservations(clients, state)
            .await
            .context("reconciling Monero reservations before fresh-bid preflight")?;
    }
    let fresh: Option<(LiveSwap, U256, u32, FiatQuote)> = if existing_phase.is_none() {
        let fiat_quote = match supplied_quote {
            Some(quote) => quote.clone(),
            None => clients.prices.quote().await?,
        };
        let report = preflight_with_quote(config, clients, swap_id, bid, &fiat_quote).await?;
        let deployment = &clients.deployment;
        let snapshot = contract.live_swap_snapshot(swap_id).await?;
        let live = snapshot.live;
        ensure!(
            report.recipient_address.as_bytes() == live.recipient_address
                && report.eth_principal_wei == live.eth_principal.to_string()
                && report.minimum_payment_height == live.min_payment_height
                && report.required_difficulty == live.randomx_difficulty
                && report.auction_end_timestamp
                    == u64::try_from(live.auction_end_timestamp)
                        .context("auction timestamp changed outside the host clock domain")?
                && report.deadline_timestamp
                    == u64::try_from(live.deadline_timestamp)
                        .context("deadline timestamp changed outside the host clock domain")?,
            "intent terms changed after preflight"
        );
        let bond = ChainjumpContract::solver_bond(live.eth_principal, deployment.bond_bps)?;
        ensure!(
            bond.to_string() == report.solver_bond_wei,
            "preflight bond changed before signing"
        );
        tracing::info!(
            event = "fresh_bid_preflight_completed",
            swap_id = key,
            bid.xmr_atomic = bid,
            bond.wei = %bond,
            principal.wei = %live.eth_principal,
            auction_end_timestamp = %live.auction_end_timestamp,
            deadline_timestamp = %live.deadline_timestamp,
            qualification_probability_ppm = report.qualification_probability_ppm,
            "fresh bid passed all economic, timing, chain, wallet, and difficulty checks"
        );
        Some((live, bond, deployment.bond_bps, fiat_quote))
    } else {
        None
    };
    // The prover setup/quote path may be slow. Run it without holding any
    // admission or state lock so committed swaps can continue recovering.
    if fresh.is_some() {
        tracing::debug!(
            event = "proof_prebid_readiness_started",
            swap_id = key,
            "checking prover identity, market, and requester funding before new exposure"
        );
        proof_service
            .context("fresh bid omitted its proof service")?
            .ensure_prebid_ready(config)
            .await?;
        tracing::info!(
            event = "proof_prebid_readiness_completed",
            swap_id = key,
            "prover pre-bid readiness checks passed"
        );
    }
    let (transaction, irreversible, already_confirmed, admission) = if let Some(phase) =
        existing_phase
    {
        // Existing commitments never wait for fresh-candidate priority.
        drop(admission_ticket);
        let irreversible = acquire_ethereum_operation().await;
        let state_snapshot = {
            let store = open_state(state)?;
            store
                .state
                .ensure_shared_stage_turn(&key, SharedStage::EthereumSigner)?;
            store.state.clone()
        };
        ensure!(
            (PaymentPhase::BidBroadcast..=PaymentPhase::BidConfirmed).contains(&phase),
            "bid rebroadcast is not allowed from phase {phase:?}"
        );
        let record = state_snapshot
            .record(&key)?
            .expect("existing phase has record");
        ensure!(
            record.bid_xmr_amount == Some(bid),
            "state contains a different bid amount"
        );
        let transaction = SignedTransaction::from_raw_hex(
            record
                .bid_raw_transaction
                .as_deref()
                .context("state omitted signed bid transaction")?,
        )?;
        ensure!(
            Some(format!("{:#x}", transaction.hash)) == record.bid_transaction_hash,
            "stored bid hash does not match signed transaction"
        );
        tracing::info!(
            event = "bid_transaction_recovered",
            swap_id = key,
            phase = ?phase,
            transaction.hash = %transaction.hash,
            transaction.nonce = transaction.nonce,
            already_confirmed = phase >= PaymentPhase::BidConfirmed,
            "recovered exact durable bid transaction for rebroadcast"
        );
        (
            transaction,
            irreversible,
            phase >= PaymentPhase::BidConfirmed,
            None,
        )
    } else {
        let (live, bond, bond_bps, fiat_quote) =
            fresh.context("new bid lost its preflight context")?;
        let (creation_block, creation_block_hash) =
            creation_anchor.context("fresh bid omitted its transient creation anchor")?;
        let successor = creation_block
            .checked_add(1)
            .context("intent creation successor height overflow")?;
        // Discovery order survives concurrent preflight completion. Hold this
        // turn through reservation/signing and the first broadcast acknowledgement,
        // but release it before receipt or settlement recovery waits.
        let admission = admission_ticket
            .context("fresh bid omitted its admission ticket")?
            .acquire()
            .await;
        {
            let store = open_state(state)?;
            store.state.ensure_new_bid_allowed()?;
            ensure!(
                store.state.record(&key)?.is_none(),
                "another bid commitment appeared before payment reservation"
            );
            ensure!(
                store.state.nonterminal_swap_count() < config.policy.maximum_concurrent_swaps,
                "active-swap admission limit became full before payment reservation"
            );
        }
        if let Err(error) = prepare_bid_payment_reservation(
            config,
            clients,
            state,
            swap_id,
            bid,
            Some(creation_block),
            &live,
        )
        .await
        {
            let cleanup = discard_uncommitted_payment_reservation(clients, state, &key).await;
            drop(admission);
            return match cleanup {
                Ok(()) => Err(error),
                Err(cleanup_error) => Err(error.context(format!(
                    "also failed to release the uncommitted Monero reservation: {cleanup_error:#}"
                ))),
            };
        }

        tracing::info!(
            event = "bid_payment_reservation_completed",
            swap_id = key,
            bid.xmr_atomic = bid,
            "prepared and froze the exact Monero payment before bid signing"
        );

        if let Err(error) = contract
            .wait_until_block(successor)
            .await
            .context("waiting for the intent creation block's canonical successor")
        {
            let cleanup = discard_uncommitted_payment_reservation(clients, state, &key).await;
            drop(admission);
            return match cleanup {
                Ok(()) => Err(error),
                Err(cleanup_error) => Err(error.context(format!(
                    "also failed to release the uncommitted Monero reservation: {cleanup_error:#}"
                ))),
            };
        }

        // The wallet lock is no longer held. Keep the admission gate until the
        // signed bid and its broadcast acknowledgement are durable, then let
        // later candidates reserve other inputs while its receipt is pending.
        let irreversible = acquire_ethereum_operation().await;
        let commit_result = async {
            let (state_snapshot, local_next_nonce) = {
                let store = open_state(state)?;
                store
                    .state
                    .ensure_shared_stage_turn(&key, SharedStage::EthereumSigner)?;
                store.state.ensure_new_bid_allowed_for(&key)?;
                let record = store
                    .state
                    .record(&key)?
                    .context("payment reservation disappeared before bid signing")?;
                ensure!(
                    record.phase == PaymentPhase::PaymentPrepared
                        && record.payment_inputs_reserved
                        && record.bid_xmr_amount == Some(bid),
                    "payment reservation changed before bid signing"
                );
                ensure!(
                    store.state.nonterminal_swap_count() <= config.policy.maximum_concurrent_swaps,
                    "active-swap admission limit became full before bid signing"
                );
                (store.state.clone(), next_local_evm_nonce(&store.state))
            };
            fiat_quote.ensure_fresh()?;
            ensure!(
                fiat_quote.bid_xmr_atomic(&config.pricing, live.eth_principal)? >= bid,
                "fiat-derived bid changed before signing"
            );
            let bidder_balance = contract.account_balance(contract.signer_address()?);
            let requester_balance = proof_service
                .context("fresh bid omitted its proof service")?
                .requester_balance(config);
            let (bidder_balance, requester_balance) =
                tokio::try_join!(bidder_balance, requester_balance)?;
            let capacity = BidCapacity {
                current_bond: bond,
                bidder_balance,
                requester_balance_wei: requester_balance,
            };
            ensure_non_monero_capacity(config, &state_snapshot, &key, bond_bps, capacity)?;
            clients
                .ensure_new_exposure_provider_health()
                .await
                .context("rechecking Ethereum provider health before bid signing")?;
            contract
                .validate_intent_creation_anchor(
                    swap_id,
                    creation_block,
                    creation_block_hash,
                    &live,
                )
                .await?;
            let transaction = contract
                .sign_bid(
                    swap_id,
                    bid,
                    bond,
                    live.auction_end_timestamp,
                    local_next_nonce,
                )
                .await?;

            // Signing performs provider reads and simulation. Revalidate every
            // volatile input before making the signature durable.
            fiat_quote.ensure_fresh()?;
            let current = contract.live_swap_snapshot(swap_id).await?;
            ensure!(
                current.live == live,
                "intent terms changed while signing the bid"
            );
            // An unchanged getSwap result does not mean the auction is still
            // open. Slow RPC reads must not make a now-late signature durable.
            ensure_bid_signing_window(live.auction_end_timestamp, current.clock.timestamp)?;
            let mut store = open_state(state)?;
            store
                .state
                .ensure_shared_stage_turn(&key, SharedStage::EthereumSigner)?;
            store.state.ensure_new_bid_allowed_for(&key)?;
            ensure!(
                store.state.nonterminal_swap_count() <= config.policy.maximum_concurrent_swaps,
                "active-swap admission limit became full while signing"
            );
            ensure!(
                next_local_evm_nonce(&store.state) == local_next_nonce,
                "durable EVM nonce changed while signing the bid"
            );
            ensure_non_monero_capacity(config, &store.state, &key, bond_bps, capacity)?;
            let record = store.state.record_mut(&key)?;
            ensure!(
                record.phase == PaymentPhase::PaymentPrepared
                    && record.payment_inputs_reserved
                    && record.bid_xmr_amount == Some(bid),
                "payment reservation changed while signing"
            );
            record.bid_transaction_hash = Some(format!("{:#x}", transaction.hash));
            record.bid_raw_transaction = Some(transaction.raw_hex());
            record.advance(PaymentPhase::BidBroadcast)?;
            store.save()?;
            tracing::info!(
                event = "bid_transaction_persisted",
                swap_id = key,
                transaction.hash = %transaction.hash,
                transaction.nonce = transaction.nonce,
                bid.xmr_atomic = bid,
                bond.wei = %bond,
                "persisted exact signed bid before first broadcast"
            );
            Ok::<_, anyhow::Error>(transaction)
        }
        .await;
        let transaction = match commit_result {
            Ok(transaction) => transaction,
            Err(error) => {
                drop(irreversible);
                let cleanup = discard_uncommitted_payment_reservation(clients, state, &key).await;
                drop(admission);
                return match cleanup {
                    Ok(()) => Err(error),
                    Err(cleanup_error) => Err(error.context(format!(
                        "also failed to release the uncommitted Monero reservation: {cleanup_error:#}"
                    ))),
                };
            }
        };
        (transaction, irreversible, false, Some(admission))
    };
    tracing::debug!(
        event = "bid_broadcast_boundary_entered",
        swap_id = key,
        transaction.hash = %transaction.hash,
        transaction.nonce = transaction.nonce,
        "broadcasting exact durable bid transaction"
    );
    let broadcast_result = contract.broadcast(&transaction).await;
    if broadcast_result.is_ok() {
        let mut store = open_state(state)?;
        let record = store.state.record_mut(&key)?;
        ensure!(
            record.bid_transaction_hash.as_deref() == Some(&format!("{:#x}", transaction.hash)),
            "bid changed before recording its broadcast acknowledgement"
        );
        if !record.bid_broadcast_acknowledged {
            record.bid_broadcast_acknowledged = true;
            store.save()?;
            tracing::info!(
                event = "bid_broadcast_acknowledgement_persisted",
                swap_id = key,
                transaction.hash = %transaction.hash,
                transaction.nonce = transaction.nonce,
                "private writer accepted exact bid bytes; canonical receipt remains pending"
            );
        }
    }
    drop(irreversible);
    drop(admission);
    let receipt = contract
        .wait_confirmed_after_broadcast(transaction.hash, broadcast_result)
        .await?;
    if !already_confirmed {
        let mut store = open_state(state)?;
        if store.state.record(&key)?.expect("bid record").phase < PaymentPhase::BidConfirmed {
            let record = store.state.record_mut(&key)?;
            record.bid_nonce_consumed = true;
            if receipt.succeeded {
                record.advance(PaymentPhase::BidConfirmed)?;
            }
            store.save()?;
        }
    }
    if !receipt.succeeded {
        ensure!(
            expire_swap_with_payment_release(clients, state, swap_id).await?,
            "reverted bid retained an unexpectedly relayed Monero reservation"
        );
    }
    ensure!(receipt.succeeded, "bid transaction reverted");
    tracing::info!(
        event = "bid_workflow_completed",
        swap_id = key,
        transaction.hash = %receipt.transaction_hash,
        receipt.block_number = receipt.block_number,
        receipt.block_hash = %receipt.block_hash,
        confirmations = contract.confirmations(),
        elapsed_ms = started.elapsed().as_millis(),
        "bid transaction succeeded at configured canonical depth"
    );
    Ok(receipt)
}

fn ensure_fresh_bid_has_creation_anchor(
    existing_phase: Option<PaymentPhase>,
    creation_anchor: Option<(u64, B256)>,
) -> Result<()> {
    if existing_phase.is_none() {
        ensure!(
            creation_anchor.is_some(),
            "fresh manual bidding is prohibited because it has no canonical IntentCreated anchor; use the autonomous run command"
        );
    }
    Ok(())
}

async fn prepare_bid_payment_reservation(
    config: &Config,
    clients: &ProcessClients,
    state: &StateStore,
    swap_id: [u8; 32],
    bid: u64,
    creation_block: Option<u64>,
    expected_live: &LiveSwap,
) -> Result<String> {
    let started = Instant::now();
    let key = format_bytes32(swap_id);
    let contract = &clients.ethereum;
    let daemon = &clients.monero;
    let wallet = &clients.wallet;
    tracing::info!(
        event = "payment_reservation_started",
        swap_id = key,
        payment.amount_atomic = bid,
        payment.priority = config.monero.transfer_priority,
        creation.block_number = ?creation_block,
        "starting pre-bid Monero payment reservation"
    );
    let snapshot = contract.live_swap_snapshot(swap_id).await?;
    let current = snapshot.live;
    ensure!(
        &current == expected_live,
        "intent terms changed before payment reservation"
    );
    let clock = snapshot.clock;
    ensure_payment_deadline_reserve(
        current.deadline_timestamp,
        clock.timestamp,
        config.policy.minimum_seconds_before_payment,
        "reserve the Monero payment before bidding",
    )?;
    let deadline_timestamp = u64::try_from(current.deadline_timestamp)
        .context("settlement deadline does not fit host clock")?;
    tracing::debug!(
        event = "payment_reservation_deadline_checked",
        swap_id = key,
        chain.timestamp = clock.timestamp,
        deadline_timestamp,
        remaining_seconds = deadline_timestamp - clock.timestamp,
        required_remaining_seconds = config.policy.minimum_seconds_before_payment,
        "payment reservation has sufficient settlement time remaining"
    );
    let (current_monero_tip, _) = trusted_daemon_state(daemon).await?;
    wallet.select_daemon(daemon).await?;
    let (wallet_primary_address, _) = ensure_wallet_ready(wallet, current_monero_tip).await?;
    ensure_minimum_payment_height_is_relayable(current_monero_tip, current.min_payment_height)?;
    let address = std::str::from_utf8(&current.recipient_address)
        .context("recipient address is not UTF-8")?;
    ensure_recipient_differs_from_wallet_primary(address, &wallet_primary_address)?;
    tracing::debug!(
        event = "payment_reservation_chain_readiness_checked",
        swap_id = key,
        monero.trusted_tip = current_monero_tip,
        monero.minimum_payment_height = current.min_payment_height,
        wallet.ready = true,
        recipient.validated = true,
        "validated wallet, trusted daemon, payment height, and recipient without logging addresses"
    );

    let _wallet_operation = acquire_monero_operation().await;
    {
        let store = open_state(state)?;
        store
            .state
            .ensure_shared_stage_turn(&key, SharedStage::MoneroWallet)?;
        store.state.ensure_new_bid_allowed()?;
        ensure!(
            store.state.record(&key)?.is_none(),
            "payment reservation already exists"
        );
        ensure!(
            store.state.nonterminal_swap_count() < config.policy.maximum_concurrent_swaps,
            "active-swap admission limit became full before wallet preparation"
        );
    }
    // Make durable state authoritative over wallet freeze flags before coin
    // selection: reapply active reservations and persistently remove orphaned
    // unspent freezes left by an earlier crash.
    wallet.set_daemon(daemon, &_wallet_operation).await?;
    reconcile_wallet_payment_reservations_locked(wallet, state).await?;

    let snapshot = contract.live_swap_snapshot(swap_id).await?;
    let current = snapshot.live;
    ensure!(
        &current == expected_live,
        "intent terms changed at payment preparation"
    );
    let clock = snapshot.clock;
    ensure_payment_deadline_reserve(
        current.deadline_timestamp,
        clock.timestamp,
        config.policy.minimum_seconds_before_payment,
        "prepare the Monero payment before bidding",
    )?;
    open_state(state)?.state.ensure_new_bid_allowed()?;
    let prepared = wallet
        .prepare_transfer(&TransferRequest {
            address,
            amount: bid,
            priority: config.monero.transfer_priority,
        })
        .await?;
    ensure!(
        prepared.fee <= config.monero.fee_reserve_atomic()?,
        "wallet fee exceeds configured reserve"
    );
    let normalized_txid = format!("0x{}", prepared.tx_hash.to_ascii_lowercase());
    let txid = parse_unprefixed_bytes32(&prepared.tx_hash, "wallet payment txid")?;
    ensure!(
        transaction_blob_id(&prepared.tx_blob)? == txid,
        "wallet raw transaction does not match its payment txid"
    );
    ensure!(
        transaction_blob_fee(&prepared.tx_blob)? == prepared.fee,
        "wallet fee does not match the raw payment transaction"
    );
    let transaction_key_images = transaction_blob_key_images(&prepared.tx_blob)?;
    let mut parsed_key_images = transaction_key_images.clone();
    let mut wallet_key_images = prepared.spent_key_images.key_images.clone();
    parsed_key_images.sort_unstable();
    wallet_key_images.sort_unstable();
    ensure!(
        parsed_key_images == wallet_key_images,
        "wallet input key images do not match the signed transaction"
    );
    let payment_out_proof = create_payment_out_proof(
        &prepared.tx_blob,
        prepared.tx_key.as_str(),
        address,
        swap_id,
        txid,
    )?;
    ensure!(
        !contract.transaction_used(txid).await?,
        "payment txid is already consumed on chain"
    );
    tracing::info!(
        event = "payment_reservation_transaction_validated",
        swap_id = key,
        payment.txid = normalized_txid,
        payment.amount_atomic = bid,
        payment.fee_atomic = prepared.fee,
        payment.fee_reserve_atomic = config.monero.fee_reserve_atomic()?,
        payment.input_count = transaction_key_images.len(),
        payment.raw_transaction_bytes = prepared.tx_blob.len() / 2,
        payment.proof_bytes = payment_out_proof.len(),
        "cross-bound prepared payment, fee, txid, inputs, and durable proof material"
    );

    // Journal the complete logical reservation before mutating wallet freeze
    // flags. A crash from this point is recoverable solely from this record.
    {
        let mut store = open_state(state)?;
        store
            .state
            .ensure_shared_stage_turn(&key, SharedStage::MoneroWallet)?;
        store.state.ensure_new_bid_allowed()?;
        ensure!(
            store.state.record(&key)?.is_none(),
            "another payment reservation appeared during wallet preparation"
        );
        ensure!(
            !store.state.swaps.values().any(|record| {
                record
                    .payment_txid
                    .as_deref()
                    .is_some_and(|existing| existing.eq_ignore_ascii_case(&normalized_txid))
            }),
            "payment txid is already assigned to another local swap"
        );
        let record = store.state.record_mut(&key)?;
        record.intent_created_block_number = creation_block;
        record.bid_xmr_amount = Some(bid);
        save_live_snapshot(record, &current)?;
        record.payment_txid = Some(normalized_txid.clone());
        record.payment_tx_metadata = Some(prepared.tx_metadata);
        record.payment_tx_blob = Some(prepared.tx_blob);
        record.payment_out_proof = Some(payment_out_proof);
        record.payment_input_key_images = transaction_key_images.clone();
        record.payment_inputs_reserved = true;
        record.advance(PaymentPhase::PaymentPreparing)?;
        store.save()?;
    }
    tracing::info!(
        event = "payment_reservation_journaled",
        swap_id = key,
        payment.txid = normalized_txid,
        payment.input_count = transaction_key_images.len(),
        "journaled complete logical reservation before wallet freeze mutations"
    );

    for key_image in &transaction_key_images {
        wallet.freeze_output(key_image).await?;
        ensure!(
            wallet.output_frozen(key_image).await?,
            "wallet did not retain a requested payment input freeze"
        );
    }
    let mut store = open_state(state)?;
    let record = store.state.record_mut(&key)?;
    ensure!(
        record.phase == PaymentPhase::PaymentPreparing
            && record.payment_inputs_reserved
            && record.payment_input_key_images == transaction_key_images,
        "payment reservation changed while wallet inputs were frozen"
    );
    record.advance(PaymentPhase::PaymentPrepared)?;
    store.save()?;
    tracing::info!(
        event = "payment_reservation_completed",
        swap_id = key,
        payment.txid = normalized_txid,
        payment.input_count = transaction_key_images.len(),
        elapsed_ms = started.elapsed().as_millis(),
        "verified every selected wallet input is frozen"
    );
    Ok(normalized_txid)
}

/// Reconcile the dedicated account-zero wallet with durable solver ownership.
/// Startup uses this best-effort; every fresh bid repeats it as a mandatory
/// preconstruction boundary.
pub(crate) async fn reconcile_wallet_payment_reservations(
    clients: &ProcessClients,
    state: &StateStore,
) -> Result<()> {
    let _wallet_operation = acquire_monero_operation().await;
    open_state(state)?
        .state
        .ensure_monero_maintenance_turn(None)?;
    reconcile_wallet_payment_reservations_locked(&clients.wallet, state)
        .await
        .map(|_| ())
}

pub(crate) async fn reconcile_wallet_payment_reservations_locked(
    wallet: &MoneroWallet,
    state: &StateStore,
) -> Result<Vec<crate::rpc::WalletOutput>> {
    let started = Instant::now();
    let reserved = {
        let store = open_state(state)?;
        store.state.reserved_wallet_input_key_images()
    };
    let reserved_set = reserved.iter().map(String::as_str).collect::<HashSet<_>>();
    let mut outputs = wallet.unspent_outputs().await?;
    let available_set = outputs
        .iter()
        .map(|output| output.key_image.as_str())
        .collect::<HashSet<_>>();
    // A prepared transaction's source disappears from `available` once the
    // wallet considers it pending or spent. Only currently selectable
    // reserved outputs need a freeze flag reapplied.
    let available_reserved = reserved
        .iter()
        .filter(|key_image| available_set.contains(key_image.as_str()))
        .cloned()
        .collect::<Vec<_>>();
    let mut changed = ensure_payment_inputs_frozen_locked(wallet, &available_reserved).await?;
    let available_reserved_set = available_reserved
        .iter()
        .map(String::as_str)
        .collect::<HashSet<_>>();
    for output in &mut outputs {
        if available_reserved_set.contains(output.key_image.as_str()) {
            output.frozen = true;
        }
    }
    let orphaned = outputs
        .iter()
        .filter(|output| output.frozen && !reserved_set.contains(output.key_image.as_str()))
        .map(|output| output.key_image.clone())
        .collect::<Vec<_>>();
    tracing::debug!(
        event = "wallet_reservation_reconciliation_plan",
        reserved_input_count = reserved.len(),
        orphaned_frozen_input_count = orphaned.len(),
        reapplied_missing_freezes = changed,
        "computed wallet freeze reconciliation without logging key images"
    );
    let mut attempted_thaws = Vec::new();
    let result = async {
        for key_image in orphaned {
            // Include the current key image in rollback even when the thaw RPC
            // succeeds but its response is lost.
            attempted_thaws.push(key_image.clone());
            wallet.thaw_output(&key_image).await?;
            ensure!(
                !wallet.output_frozen(&key_image).await?,
                "wallet retained an orphaned output freeze"
            );
            changed = true;
        }
        if changed {
            wallet
                .store()
                .await
                .context("persisting reconciled wallet output freezes")?;
        }
        Ok::<_, anyhow::Error>(())
    }
    .await;
    if let Err(error) = result {
        return Err(refreeze_after_wallet_error(wallet, &attempted_thaws, error).await);
    }
    let thawed = attempted_thaws
        .iter()
        .map(String::as_str)
        .collect::<HashSet<_>>();
    for output in &mut outputs {
        if thawed.contains(output.key_image.as_str()) {
            output.frozen = false;
        }
    }
    tracing::info!(
        event = "wallet_reservation_reconciliation_completed",
        reserved_input_count = reserved.len(),
        thawed_orphan_count = attempted_thaws.len(),
        wallet_store_required = changed,
        elapsed_ms = started.elapsed().as_millis(),
        "reconciled wallet freeze flags with durable reservations"
    );
    Ok(outputs)
}

async fn ensure_payment_inputs_frozen_locked(
    wallet: &MoneroWallet,
    key_images: &[String],
) -> Result<bool> {
    let mut changed = false;
    for key_image in key_images {
        if !wallet.output_frozen(key_image).await? {
            wallet.freeze_output(key_image).await?;
            changed = true;
        }
        ensure!(
            wallet.output_frozen(key_image).await?,
            "wallet omitted a durable payment input reservation"
        );
    }
    Ok(changed)
}

async fn thaw_payment_inputs_locked(wallet: &MoneroWallet, key_images: &[String]) -> Result<()> {
    tracing::debug!(
        event = "wallet_payment_inputs_release_started",
        input_count = key_images.len(),
        "thawing released wallet inputs without logging key images"
    );
    let result = async {
        for key_image in key_images {
            wallet.thaw_output(key_image).await?;
            ensure!(
                !wallet.output_frozen(key_image).await?,
                "wallet retained a released payment input freeze"
            );
        }
        wallet
            .store()
            .await
            .context("persisting released wallet input freezes")?;
        Ok::<_, anyhow::Error>(())
    }
    .await;
    if let Err(error) = result {
        return Err(refreeze_after_wallet_error(wallet, key_images, error).await);
    }
    tracing::info!(
        event = "wallet_payment_inputs_released",
        input_count = key_images.len(),
        "thawed, verified, and persisted released wallet inputs"
    );
    Ok(())
}

async fn refreeze_after_wallet_error(
    wallet: &MoneroWallet,
    key_images: &[String],
    error: anyhow::Error,
) -> anyhow::Error {
    match ensure_payment_inputs_frozen_locked(wallet, key_images).await {
        Ok(_) => {
            tracing::warn!(
                event = "wallet_reservation_rollback_completed",
                input_count = key_images.len(),
                "restored in-memory wallet reservations after wallet operation failure"
            );
            error
        }
        Err(rollback_error) => error.context(format!(
            "also failed to restore in-memory wallet reservations: {rollback_error:#}"
        )),
    }
}

pub(crate) async fn discard_uncommitted_payment_reservation(
    clients: &ProcessClients,
    state: &StateStore,
    key: &str,
) -> Result<()> {
    discard_uncommitted_payment_reservation_with_wallet(&clients.wallet, state, key).await
}

async fn discard_uncommitted_payment_reservation_with_wallet(
    wallet: &MoneroWallet,
    state: &StateStore,
    key: &str,
) -> Result<()> {
    let record = {
        let store = open_state(state)?;
        store.state.record(key)?.cloned()
    };
    let Some(record) = record else {
        return Ok(());
    };
    if !matches!(
        record.phase,
        PaymentPhase::PaymentPreparing | PaymentPhase::PaymentPrepared
    ) {
        return Ok(());
    }
    tracing::info!(
        event = "uncommitted_payment_reservation_discard_started",
        swap_id = key,
        phase = ?record.phase,
        input_count = record.payment_input_key_images.len(),
        inputs_reserved = record.payment_inputs_reserved,
        "discarding stale uncommitted payment reservation"
    );
    ensure!(
        record.bid_raw_transaction.is_none(),
        "uncommitted payment reservation unexpectedly contains a signed bid"
    );
    let _wallet_operation = acquire_monero_operation().await;
    open_state(state)?
        .state
        .ensure_shared_stage_turn(key, SharedStage::MoneroWallet)?;
    if record.payment_inputs_reserved {
        thaw_payment_inputs_locked(wallet, &record.payment_input_key_images).await?;
    }
    let mut store = open_state(state)?;
    let current = store
        .state
        .record(key)?
        .context("payment reservation disappeared during cleanup")?;
    ensure!(
        matches!(
            current.phase,
            PaymentPhase::PaymentPreparing | PaymentPhase::PaymentPrepared
        ) && current.bid_raw_transaction.is_none()
            && current.payment_input_key_images == record.payment_input_key_images,
        "payment reservation changed during cleanup"
    );
    store.state.swaps.remove(key);
    store.save()?;
    tracing::info!(
        event = "uncommitted_payment_reservation_discarded",
        swap_id = key,
        "removed uncommitted payment reservation after wallet cleanup"
    );
    Ok(())
}

/// Mark a swap expired while releasing its Monero reservation when doing so
/// cannot conflict with a transaction that may already be in the network.
/// The wallet is thawed first and the logical release is committed together
/// with the terminal phase. A crash between those operations is fail-safe:
/// the still-active durable reservation is re-frozen before any later wallet
/// coin selection. A possibly relayed, unconfirmed payment remains reserved.
pub(crate) async fn expire_swap_with_payment_release(
    clients: &ProcessClients,
    state: &StateStore,
    swap_id: [u8; 32],
) -> Result<bool> {
    expire_swap_with_payment_release_inner(clients, state, swap_id, None).await
}

/// Commit a confirmed bond loss together with the terminal swap transition.
/// Wallet cleanup is completed first while durable state still owns the
/// reservation; `Expired`, the logical release, and the loss evidence then
/// become durable in one atomic state-file replacement.
pub(crate) async fn expire_swap_with_bond_loss(
    clients: &ProcessClients,
    state: &StateStore,
    swap_id: [u8; 32],
    bond_loss: BondLoss,
) -> Result<bool> {
    expire_swap_with_payment_release_inner(clients, state, swap_id, Some(bond_loss)).await
}

async fn expire_swap_with_payment_release_inner(
    clients: &ProcessClients,
    state: &StateStore,
    swap_id: [u8; 32],
    bond_loss: Option<BondLoss>,
) -> Result<bool> {
    let key = format_bytes32(swap_id);
    let records_bond_loss = bond_loss.is_some();
    tracing::info!(
        event = "swap_expiration_started",
        swap_id = key,
        bond_loss = records_bond_loss,
        "starting terminal transition and safe Monero reservation release"
    );
    if let Some(loss) = &bond_loss {
        ensure!(
            loss.swap_id == key,
            "bond-loss evidence belongs to a different swap"
        );
    }
    let record = {
        let store = open_state(state)?;
        store.state.record(&key)?.cloned()
    };
    let Some(record) = record else {
        ensure!(
            bond_loss.is_none(),
            "cannot record a confirmed bond loss for a missing swap"
        );
        return Ok(true);
    };
    ensure!(
        record.phase != PaymentPhase::Settled,
        "cannot expire a settled swap"
    );
    if bond_loss.is_some() && record.phase != PaymentPhase::Expired {
        ensure!(
            record.recovery_required,
            "confirmed bond loss transition requires a durable recovery hold"
        );
    }
    if record.phase == PaymentPhase::Expired {
        if let Some(loss) = bond_loss {
            let mut store = open_state(state)?;
            store.state.record_bond_loss(loss)?;
            store.save()?;
        }
        return Ok(!record.payment_inputs_reserved);
    }
    if record.payment_relay_tip.is_some() && record.payment_height.is_none() {
        tracing::error!(
            event = "swap_expired_with_ambiguous_payment",
            swap_id = key,
            phase = ?record.phase,
            payment.txid = record.payment_txid.as_deref().unwrap_or("none"),
            payment.relay_tip = ?record.payment_relay_tip,
            input_count = record.payment_input_key_images.len(),
            "retaining reservation because Monero payment may have been relayed but is unconfirmed"
        );
        let mut store = open_state(state)?;
        {
            let current = store.state.record_mut(&key)?;
            ensure!(
                current.phase == record.phase
                    && current.payment_inputs_reserved
                    && current.payment_input_key_images == record.payment_input_key_images
                    && current.payment_relay_tip == record.payment_relay_tip
                    && current.payment_height.is_none(),
                "payment reservation changed while retaining a possibly relayed transaction"
            );
            current.advance(PaymentPhase::Expired)?;
        }
        if let Some(loss) = bond_loss {
            store.state.record_bond_loss(loss)?;
        }
        store.save()?;
        return Ok(false);
    }
    let _wallet_operation = if record.payment_inputs_reserved {
        let guard = acquire_monero_operation().await;
        open_state(state)?
            .state
            .ensure_monero_maintenance_turn(Some(&key))?;
        thaw_payment_inputs_locked(&clients.wallet, &record.payment_input_key_images).await?;
        Some(guard)
    } else {
        None
    };
    let mut store = open_state(state)?;
    {
        let current = store.state.record_mut(&key)?;
        ensure!(
            current.phase == record.phase
                && current.payment_inputs_reserved == record.payment_inputs_reserved
                && current.payment_input_key_images == record.payment_input_key_images
                && current.payment_relay_tip == record.payment_relay_tip
                && current.payment_height == record.payment_height,
            "payment state changed while expiring its input reservation"
        );
        current.payment_inputs_reserved = false;
        current.advance(PaymentPhase::Expired)?;
    }
    if let Some(loss) = bond_loss {
        store.state.record_bond_loss(loss)?;
    }
    store.save()?;
    tracing::info!(
        event = "swap_expired",
        swap_id = key,
        released_payment_inputs = record.payment_inputs_reserved,
        input_count = record.payment_input_key_images.len(),
        bond_loss = records_bond_loss,
        "persisted terminal expiration and safe payment-input release"
    );
    Ok(true)
}

/// Finish the solver's own Monero payment accounting after a canonical
/// settlement used a different proof-bearing transaction. An unrelayed local
/// payment is thawed and released. A payment whose relay ambiguity marker is
/// already durable is relayed if necessary and retained until its exact
/// inclusion is independently confirmed.
pub(crate) async fn reconcile_alternate_settlement_payment(
    config: &Config,
    clients: &ProcessClients,
    state: &StateStore,
    swap_id: [u8; 32],
) -> Result<bool> {
    reconcile_alternate_settlement_payment_with_clients(
        config,
        &clients.monero,
        &clients.wallet,
        state,
        swap_id,
    )
    .await
}

async fn reconcile_alternate_settlement_payment_with_clients(
    config: &Config,
    daemon: &MoneroDaemon,
    wallet: &MoneroWallet,
    state: &StateStore,
    swap_id: [u8; 32],
) -> Result<bool> {
    let key = format_bytes32(swap_id);
    let record = {
        let store = open_state(state)?;
        store
            .state
            .record(&key)?
            .cloned()
            .context("alternate settlement payment cleanup has no local state")?
    };
    ensure!(
        record.phase == PaymentPhase::Settled && record.has_alternate_external_settlement(),
        "alternate settlement payment cleanup requires a terminal txid mismatch"
    );
    if !record.payment_inputs_reserved {
        return Ok(true);
    }

    let _wallet_operation = acquire_monero_operation().await;
    open_state(state)?
        .state
        .ensure_monero_maintenance_turn(Some(&key))?;
    if record.payment_relay_tip.is_none() {
        thaw_payment_inputs_locked(wallet, &record.payment_input_key_images).await?;
        let mut store = open_state(state)?;
        let current = store.state.record_mut(&key)?;
        ensure!(
            current.phase == PaymentPhase::Settled
                && current.has_alternate_external_settlement()
                && current.external_settlement_evidence == record.external_settlement_evidence
                && current.payment_txid == record.payment_txid
                && current.payment_inputs_reserved
                && current.payment_input_key_images == record.payment_input_key_images
                && current.payment_relay_tip.is_none()
                && current.payment_height.is_none(),
            "unrelayed payment state changed during alternate settlement cleanup"
        );
        current.payment_inputs_reserved = false;
        store.save()?;
        tracing::info!(
            event = "alternate_settlement_unrelayed_payment_released",
            swap_id = key,
            input_count = record.payment_input_key_images.len(),
            "released the solver's unrelayed payment after alternate settlement"
        );
        return Ok(true);
    }

    let (trusted_tip, _) = trusted_daemon_state(daemon).await?;
    wallet.set_daemon(daemon, &_wallet_operation).await?;
    ensure_wallet_ready(wallet, trusted_tip).await?;
    let expected = record
        .payment_txid
        .as_deref()
        .context("alternate settlement state omitted local payment txid")?;
    let txid = expected.trim_start_matches("0x").to_owned();
    let tx_blob = record
        .payment_tx_blob
        .as_deref()
        .context("alternate settlement state omitted local payment bytes")?;
    ensure!(
        transaction_blob_id(tx_blob)? == parse_bytes32(expected, "local payment txid")?,
        "alternate settlement local payment bytes have a different txid"
    );
    ensure!(
        transaction_blob_fee(tx_blob)? <= config.monero.fee_reserve_atomic()?,
        "alternate settlement local payment fee exceeds the configured reserve"
    );
    let transaction_key_images = transaction_blob_key_images(tx_blob)?;
    ensure!(
        transaction_key_images == record.payment_input_key_images,
        "alternate settlement local payment inputs differ from its reservation"
    );
    let recipient = record
        .intent_recipient_address
        .as_deref()
        .context("alternate settlement state omitted recipient")?;
    let amount = record
        .bid_xmr_amount
        .context("alternate settlement state omitted awarded amount")?;
    let proof = record
        .payment_out_proof
        .as_deref()
        .context("alternate settlement state omitted OutProofV2")?;
    let checked = match wallet
        .check_transaction_proof(&txid, recipient, &payment_proof_message(swap_id), proof)
        .await
    {
        Ok(checked) => checked,
        Err(proof_error) => {
            relay_alternate_settlement_payment(wallet, daemon, &record, expected, &txid)
                .await
                .with_context(|| {
                    format!(
                        "local payment proof was unavailable ({proof_error:#}) and its relay ambiguity could not be resolved"
                    )
                })?;
            tracing::info!(
                event = "alternate_settlement_payment_relayed",
                swap_id = key,
                payment.txid = expected,
                "propagated the solver's exact payment after its proof was initially unavailable"
            );
            return Ok(false);
        }
    };
    tracing::debug!(
        event = "alternate_settlement_payment_poll_completed",
        swap_id = key,
        payment.txid = expected,
        payment.received_atomic = checked.received,
        payment.in_pool = checked.in_pool,
        payment.confirmations = checked.confirmations,
        "checked the solver's exact payment after alternate settlement"
    );

    if checked.confirmations == 0 {
        if checked.in_pool {
            ensure!(
                checked.received == amount,
                "pooled local payment authenticates an amount different from the award"
            );
            return Ok(false);
        }
        relay_alternate_settlement_payment(wallet, daemon, &record, expected, &txid).await?;
        tracing::info!(
            event = "alternate_settlement_payment_relayed",
            swap_id = key,
            payment.txid = expected,
            "ensured the solver's ambiguously relayed payment remains propagated"
        );
        return Ok(false);
    }

    ensure!(
        !checked.in_pool && checked.received == amount,
        "included local payment proof differs from the awarded payment"
    );
    let daemon_tx = daemon
        .transactions(std::slice::from_ref(&txid), true)
        .await?
        .into_iter()
        .next()
        .context("trusted daemon omitted the included terminal local payment")?;
    ensure!(
        daemon_tx.tx_hash.is_empty() || daemon_tx.tx_hash.eq_ignore_ascii_case(&txid),
        "trusted daemon returned the wrong terminal local payment"
    );
    ensure!(
        !daemon_tx.in_pool && !daemon_tx.double_spend_seen && daemon_tx.block_height != 0,
        "trusted daemon did not confirm the terminal local payment"
    );
    ensure!(
        daemon_tx.block_height
            >= record
                .intent_min_payment_height
                .context("alternate settlement state omitted payment height floor")?,
        "terminal local payment inclusion is below the intent height floor"
    );

    let mut store = open_state(state)?;
    let current = store.state.record_mut(&key)?;
    ensure!(
        current.phase == PaymentPhase::Settled
            && current.has_alternate_external_settlement()
            && current.external_settlement_evidence == record.external_settlement_evidence
            && current.payment_txid == record.payment_txid
            && current.payment_inputs_reserved
            && current.payment_input_key_images == transaction_key_images
            && current.payment_relay_tip == record.payment_relay_tip
            && current.payment_height.is_none(),
        "local payment state changed during alternate settlement confirmation"
    );
    current.payment_height = Some(daemon_tx.block_height);
    current.payment_inputs_reserved = false;
    store.save()?;
    tracing::info!(
        event = "alternate_settlement_payment_confirmed",
        swap_id = key,
        payment.txid = expected,
        payment.height = daemon_tx.block_height,
        payment.confirmations = checked.confirmations,
        input_count = transaction_key_images.len(),
        "confirmed the solver's exact payment independently of alternate settlement"
    );
    Ok(true)
}

async fn relay_alternate_settlement_payment(
    wallet: &MoneroWallet,
    daemon: &MoneroDaemon,
    record: &crate::state::SwapRecord,
    expected: &str,
    txid: &str,
) -> Result<()> {
    let metadata = record
        .payment_tx_metadata
        .as_deref()
        .context("alternate settlement state omitted relay metadata")?;
    match wallet.relay_transfer(metadata).await {
        Ok(relayed) => ensure!(
            format!("0x{}", relayed.to_ascii_lowercase()) == expected,
            "wallet relayed a different payment after alternate settlement"
        ),
        Err(relay_error) => {
            let observed = daemon
                .transactions(&[txid.to_owned()], true)
                .await
                .with_context(|| {
                    format!(
                        "terminal payment relay failed ({relay_error:#}); exact txid is not visible to the trusted daemon"
                    )
                })?
                .into_iter()
                .next()
                .context("trusted daemon omitted the terminal local payment")?;
            ensure!(
                observed.tx_hash.is_empty() || observed.tx_hash.eq_ignore_ascii_case(txid),
                "trusted daemon returned a different terminal local payment"
            );
            ensure!(
                observed.in_pool || observed.block_height != 0,
                "terminal local payment is neither in the pool nor included"
            );
            ensure!(
                !observed.double_spend_seen,
                "trusted daemon marks the terminal local payment double-spent"
            );
        }
    }
    Ok(())
}

/// Wait for the auction result itself to become final under configured EVM
/// depth and verify this signer is still the awarded solver.
pub async fn confirm_award(
    clients: &ProcessClients,
    state: &StateStore,
    swap_id: [u8; 32],
) -> Result<u64> {
    let started = Instant::now();
    let contract = &clients.ethereum;
    let key = format_bytes32(swap_id);
    tracing::info!(
        event = "award_confirmation_started",
        swap_id = key,
        confirmations = contract.confirmations(),
        "confirming auction-close anchor and final winning bid"
    );
    let record = {
        let store = open_state(state)?;
        store
            .state
            .record(&key)?
            .cloned()
            .context("swap has no local bid state")?
    };
    ensure!(
        record.phase >= PaymentPhase::BidConfirmed,
        "bid is not confirmed"
    );
    let auction_end = record
        .intent_auction_end_timestamp
        .context("bid state omitted auction timestamp")?;
    let already_awarded = record.phase >= PaymentPhase::Awarded;
    if already_awarded {
        let (confirmation_block, snapshot) =
            revalidate_award_anchor(contract, swap_id, &record).await?;
        let award = snapshot.live;
        ensure_live_matches_snapshot(&award, &record)?;
        if award.best_solver != contract.signer_address()? {
            return Err(AuctionNotAwarded.into());
        }
        ensure!(
            award.best_xmr_amount == record.bid_xmr_amount.context("bid state omitted amount")?,
            "winning quote differs from the locally confirmed bid"
        );
        tracing::info!(
            event = "award_confirmation_revalidated",
            swap_id = key,
            anchor.block_number = ?record.award_anchor_block_number,
            anchor.block_hash = record.award_anchor_block_hash.as_deref().unwrap_or("none"),
            confirmation_block,
            elapsed_ms = started.elapsed().as_millis(),
            "revalidated durable award anchor and winning solver"
        );
        return Ok(confirmation_block);
    }
    // latest_clock is already the exact attested head selected for this
    // operation; a second numbered-block read would add a reorg gap without
    // changing the anchor identity.
    let anchor = contract.latest_clock().await?;
    if anchor.timestamp < auction_end {
        tracing::debug!(
            event = "auction_close_pending",
            swap_id = key,
            anchor.block_number = anchor.number,
            anchor.block_hash = %anchor.hash,
            anchor.timestamp = anchor.timestamp,
            auction_end_timestamp = auction_end,
            "freshest canonical block has not reached auction end"
        );
        return Err(AuctionPending.into());
    }
    let anchor_number = anchor.number;
    let anchor_hash = anchor.hash;
    tracing::info!(
        event = "auction_close_anchor_selected",
        swap_id = key,
        anchor.block_number = anchor_number,
        anchor.block_hash = %anchor_hash,
        anchor.timestamp = anchor.timestamp,
        auction_end_timestamp = auction_end,
        confirmations = contract.confirmations(),
        "selected first observed auction-closed block as award anchor"
    );
    let confirmation_block = contract
        .wait_canonical_confirmations(anchor_number, anchor_hash)
        .await?;
    let snapshot = contract
        .live_swap_at_canonical_anchor(swap_id, anchor_number, anchor_hash, confirmation_block)
        .await?;
    let award = snapshot.live;
    ensure_live_matches_snapshot(&award, &record)?;
    if award.best_solver != contract.signer_address()? {
        return Err(AuctionNotAwarded.into());
    }
    ensure!(
        award.best_xmr_amount == record.bid_xmr_amount.context("bid state omitted amount")?,
        "winning quote differs from the locally confirmed bid"
    );
    let mut store = open_state(state)?;
    let record = store.state.record_mut(&key)?;
    if record.phase < PaymentPhase::Awarded {
        ensure!(
            record.phase == PaymentPhase::BidConfirmed,
            "award state changed while waiting for confirmations"
        );
        record.award_anchor_block_number = Some(anchor_number);
        record.award_anchor_block_hash = Some(format!("{anchor_hash:#x}"));
        record.award_confirmation_block = Some(confirmation_block);
        record.advance(PaymentPhase::Awarded)?;
        store.save()?;
    }
    tracing::info!(
        event = "award_confirmation_completed",
        swap_id = key,
        anchor.block_number = anchor_number,
        anchor.block_hash = %anchor_hash,
        confirmation_block,
        winning_solver = %award.best_solver,
        winning_xmr_atomic = award.best_xmr_amount,
        elapsed_ms = started.elapsed().as_millis(),
        "award reached configured canonical depth and this solver remains winner"
    );
    Ok(confirmation_block)
}

/// Revalidate and return the payment prepared before the EVM bid was signed.
/// This command remains for operator inspection; normal runner operation
/// proceeds directly from the confirmed award to relaying these exact bytes.
pub async fn prepare_payment(
    _config: &Config,
    clients: &ProcessClients,
    state: &StateStore,
    swap_id: [u8; 32],
) -> Result<String> {
    let key = format_bytes32(swap_id);
    tracing::debug!(
        event = "prepared_payment_inspection_started",
        swap_id = key,
        "revalidating prepared Monero payment for operator inspection"
    );
    confirm_award(clients, state, swap_id).await?;
    let record = {
        let store = open_state(state)?;
        store
            .state
            .record(&key)?
            .cloned()
            .context("swap has no local state")?
    };
    ensure!(
        record.phase >= PaymentPhase::Awarded,
        "payment inspection is allowed only after the award is confirmed"
    );
    ensure!(
        record.phase >= PaymentPhase::PaymentConfirmed || record.payment_inputs_reserved,
        "awarded payment inputs are not reserved"
    );
    record
        .payment_txid
        .context("prepared payment state omitted txid")
}

/// Relay the exact transaction reserved before the bid was signed.
pub async fn relay_payment(
    config: &Config,
    clients: &ProcessClients,
    state: &StateStore,
    swap_id: [u8; 32],
) -> Result<String> {
    let started = Instant::now();
    let key = format_bytes32(swap_id);
    tracing::info!(
        event = "payment_relay_workflow_started",
        swap_id = key,
        minimum_remaining_seconds = config.policy.minimum_seconds_before_payment,
        "starting exact prepared Monero payment relay workflow"
    );
    confirm_award(clients, state, swap_id).await?;
    let contract = &clients.ethereum;
    let daemon = &clients.monero;
    let wallet = &clients.wallet;
    let record = {
        let store = open_state(state)?;
        store
            .state
            .record(&key)?
            .cloned()
            .context("swap has no local state")?
    };
    ensure!(
        record.phase >= PaymentPhase::Awarded,
        "payment has not been awarded"
    );
    let expected = record
        .payment_txid
        .clone()
        .context("payment state omitted txid")?;
    let tx_blob = record
        .payment_tx_blob
        .as_deref()
        .context("payment state omitted raw transaction")?;
    let expected_txid = parse_bytes32(&expected, "payment txid")?;
    ensure!(
        transaction_blob_id(tx_blob)? == expected_txid,
        "durable raw payment transaction does not match its txid"
    );
    ensure!(
        transaction_blob_fee(tx_blob)? <= config.monero.fee_reserve_atomic()?,
        "durable payment fee exceeds the configured reserve"
    );
    ensure!(
        transaction_blob_key_images(tx_blob)? == record.payment_input_key_images,
        "durable payment input reservation does not match its signed transaction"
    );
    if record.phase >= PaymentPhase::PaymentRelayed {
        tracing::debug!(
            event = "payment_relay_already_durable",
            swap_id = key,
            payment.txid = expected,
            phase = ?record.phase,
            "payment relay was already durably recorded"
        );
        return Ok(expected);
    }
    ensure!(
        record.phase == PaymentPhase::Awarded && record.payment_inputs_reserved,
        "payment relay is not allowed from phase {:?}",
        record.phase
    );
    // Revalidate the durable auction anchor and read all award/deadline state
    // at one exact provider tip before waiting for the wallet turn.
    let (_, snapshot) = revalidate_award_anchor(contract, swap_id, &record).await?;
    let live = snapshot.live;
    let clock = snapshot.clock;
    ensure_live_matches_snapshot(&live, &record)?;
    ensure!(
        live.best_solver == contract.signer_address()?,
        "solver is no longer the awarded winner"
    );
    ensure!(
        live.best_xmr_amount == record.bid_xmr_amount.context("bid state omitted amount")?,
        "live award amount differs from the prepared payment"
    );
    ensure_payment_relay_deadline(
        live.deadline_timestamp,
        clock.timestamp,
        config.policy.minimum_seconds_before_payment,
        record.payment_relay_tip.is_some(),
    )?;
    tracing::debug!(
        event = "payment_relay_prelock_checks_passed",
        swap_id = key,
        payment.txid = expected,
        chain.timestamp = clock.timestamp,
        deadline_timestamp = %live.deadline_timestamp,
        relay_may_have_started = record.payment_relay_tip.is_some(),
        "award, amount, anchor, and deadline checks passed before wallet serialization"
    );
    let _irreversible = acquire_monero_operation().await;
    open_state(state)?
        .state
        .ensure_shared_stage_turn(&key, SharedStage::MoneroWallet)?;
    let (current_monero_tip, _) = trusted_daemon_state(daemon).await?;
    wallet.set_daemon(daemon, &_irreversible).await?;
    let (wallet_primary_address, _) = ensure_wallet_ready(wallet, current_monero_tip).await?;
    ensure_minimum_payment_height_is_relayable(current_monero_tip, live.min_payment_height)?;
    // Wallet selection is held stable by the existing operation gate through
    // the final EVM deadline check and exact-byte relay.
    // Re-read the EVM binding state after the trusted Monero daemon and wallet
    // calls, immediately before relaying the durable transaction.
    let (_, snapshot) = revalidate_award_anchor(contract, swap_id, &record).await?;
    let live = snapshot.live;
    let clock = snapshot.clock;
    ensure_live_matches_snapshot(&live, &record)?;
    ensure!(
        live.best_solver == contract.signer_address()?,
        "solver is no longer the awarded winner"
    );
    ensure_payment_relay_deadline(
        live.deadline_timestamp,
        clock.timestamp,
        config.policy.minimum_seconds_before_payment,
        record.payment_relay_tip.is_some(),
    )?;
    let address =
        std::str::from_utf8(&live.recipient_address).context("recipient address is not UTF-8")?;
    ensure_recipient_differs_from_wallet_primary(address, &wallet_primary_address)?;
    {
        let mut store = open_state(state)?;
        let record = store.state.record_mut(&key)?;
        if record.payment_relay_tip.is_none() {
            record.payment_relay_tip = Some(current_monero_tip);
            store.save()?;
            tracing::warn!(
                event = "payment_relay_ambiguity_marker_persisted",
                swap_id = key,
                payment.txid = expected,
                monero.trusted_tip = current_monero_tip,
                "persisted marker that Monero relay may start before invoking wallet RPC"
            );
        }
    }
    let metadata = record
        .payment_tx_metadata
        .clone()
        .context("payment state omitted relay metadata")?;
    match wallet.relay_transfer(&metadata).await {
        Ok(relayed) => ensure!(
            format!("0x{}", relayed.to_ascii_lowercase()) == expected,
            "wallet relayed a different payment transaction"
        ),
        Err(relay_error) => {
            let error_chain = crate::logging::render_error(&relay_error);
            tracing::warn!(
                event = "payment_relay_response_ambiguous",
                swap_id = key,
                payment.txid = expected,
                error = error_chain,
                "wallet relay failed or lost its response; checking exact txid through trusted daemon"
            );
            // A lost wallet-RPC response is safe to recover only when the
            // exact precommitted txid is already visible to the daemon.
            let expected_unprefixed = expected.trim_start_matches("0x");
            let observed = daemon
                .transactions(&[expected_unprefixed.to_owned()], true)
                .await
                .with_context(|| format!("wallet relay failed ({relay_error:#}); exact txid is not visible to the trusted daemon"))?
                .into_iter()
                .next()
                .context("trusted daemon omitted the precommitted payment after relay ambiguity")?;
            ensure!(
                observed.tx_hash.is_empty()
                    || observed.tx_hash.eq_ignore_ascii_case(expected_unprefixed),
                "trusted daemon returned a different transaction after relay ambiguity"
            );
            ensure!(
                observed.in_pool || observed.block_height != 0,
                "precommitted payment is neither in the pool nor included"
            );
            ensure!(
                !observed.double_spend_seen,
                "daemon marks the precommitted payment double-spent"
            );
            tracing::info!(
                event = "payment_relay_ambiguity_recovered",
                swap_id = key,
                payment.txid = expected,
                payment.in_pool = observed.in_pool,
                payment.block_height = observed.block_height,
                "trusted daemon sees exact precommitted payment after ambiguous wallet response"
            );
        }
    }
    let mut store = open_state(state)?;
    let record = store.state.record_mut(&key)?;
    if record.phase < PaymentPhase::PaymentRelayed {
        ensure!(
            record.phase == PaymentPhase::Awarded && record.payment_inputs_reserved,
            "payment state changed during relay"
        );
        record.advance(PaymentPhase::PaymentRelayed)?;
        store.save()?;
    }
    tracing::info!(
        event = "payment_relay_workflow_completed",
        swap_id = key,
        payment.txid = expected,
        monero.relay_tip = current_monero_tip,
        elapsed_ms = started.elapsed().as_millis(),
        "exact prepared Monero payment relay is durably recorded"
    );
    Ok(expected)
}

/// Verify one-block inclusion and the exact outgoing destination before
/// allowing witness construction.
pub async fn confirm_payment(
    config: &Config,
    clients: &ProcessClients,
    state: &StateStore,
    swap_id: [u8; 32],
) -> Result<u64> {
    let started = Instant::now();
    let key = format_bytes32(swap_id);
    let record = {
        let store = open_state(state)?;
        store
            .state
            .record(&key)?
            .cloned()
            .context("swap has no local state")?
    };
    if let Some(payment_height) = durable_confirmed_payment_height(&record)? {
        tracing::debug!(
            event = "payment_confirmation_cache_hit",
            swap_id = key,
            payment.txid = record.payment_txid.as_deref().unwrap_or("none"),
            payment.height = payment_height,
            "using already durable Monero payment inclusion"
        );
        return Ok(payment_height);
    }
    tracing::info!(
        event = "payment_confirmation_started",
        swap_id = key,
        payment.txid = record.payment_txid.as_deref().unwrap_or("none"),
        payment.poll_seconds = config.monero.payment_poll_seconds,
        monero.rebroadcast_delay_blocks = crate::PAYMENT_REBROADCAST_DELAY_BLOCKS,
        "waiting for one-block Monero payment inclusion"
    );

    // Only an unconfirmed PaymentRelayed record needs wallet readiness and
    // transaction-proof RPCs. Once PaymentConfirmed is durable, wallet state
    // is irrelevant: the inputs are spent under the supported finality model,
    // and witness construction independently reads the trusted daemon.
    let contract = &clients.ethereum;
    let daemon = &clients.monero;
    let wallet = &clients.wallet;
    let (trusted_tip, _) = trusted_daemon_state(daemon).await?;
    wallet.select_daemon(daemon).await?;
    ensure_wallet_ready(wallet, trusted_tip).await?;
    let txid = record
        .payment_txid
        .as_deref()
        .context("payment state omitted txid")?
        .trim_start_matches("0x");
    let txid_owned = txid.to_owned();
    let tx_blob = record
        .payment_tx_blob
        .clone()
        .context("payment state omitted raw transaction")?;
    let relay_tip = record
        .payment_relay_tip
        .context("payment state omitted relay tip")?;
    let rebroadcast_daemons = &clients.monero_relays;
    let live = contract.live_swap(swap_id).await?;
    ensure_live_matches_snapshot(&live, &record)?;
    ensure!(
        live.best_solver == contract.signer_address()?,
        "solver is no longer the awarded winner"
    );
    ensure!(
        live.best_xmr_amount == record.bid_xmr_amount.context("bid state omitted amount")?,
        "live award amount differs from the relayed payment"
    );
    let expected_txid = parse_unprefixed_bytes32(&txid_owned, "payment txid")?;
    ensure!(
        transaction_blob_id(&tx_blob)? == expected_txid,
        "durable raw payment transaction does not match its txid"
    );
    ensure!(
        transaction_blob_fee(&tx_blob)? <= config.monero.fee_reserve_atomic()?,
        "durable payment fee exceeds the configured reserve"
    );
    let transaction_key_images = transaction_blob_key_images(&tx_blob)?;
    ensure!(
        transaction_key_images == record.payment_input_key_images,
        "durable payment input reservation does not match its signed transaction"
    );
    let proof = record
        .payment_out_proof
        .as_deref()
        .context("payment state omitted OutProofV2")?;
    let address = std::str::from_utf8(&live.recipient_address)?;
    let message = payment_proof_message(swap_id);
    let payment_height = loop {
        let trusted_transaction = daemon.transaction_observation(&txid_owned, true).await?;
        if let Some(transaction) = trusted_transaction.as_ref() {
            ensure!(
                !transaction.double_spend_seen,
                "trusted Monero daemon marks the payment double-spent"
            );
        } else {
            tracing::warn!(
                event = "payment_transaction_absent",
                swap_id = key,
                payment.txid = txid_owned,
                elapsed_ms = started.elapsed().as_millis(),
                "trusted Monero daemon does not currently report the durable payment"
            );
        }

        let trusted_included = trusted_transaction
            .as_ref()
            .is_some_and(|transaction| !transaction.in_pool && transaction.block_height != 0);
        if !trusted_included {
            let clock = contract.latest_clock().await?;
            ensure_before_settlement_deadline(
                live.deadline_timestamp,
                clock.timestamp,
                "rebroadcast or wait for Monero payment inclusion",
            )?;
            // Recovery must run before wallet proof verification. Official
            // monero-wallet-rpc returns an RPC error when its daemon omits the
            // requested transaction, so proof-first ordering would make this
            // exact-byte fallback unreachable when it is needed most.
            maybe_rebroadcast_payment(
                config,
                state,
                contract,
                live.deadline_timestamp,
                daemon,
                rebroadcast_daemons,
                PaymentRebroadcast {
                    state_key: &key,
                    txid: &txid_owned,
                    tx_blob: &tx_blob,
                    relay_tip,
                },
            )
            .await?;
        }

        if trusted_transaction.is_some() {
            wallet.select_daemon(daemon).await?;
        }
        if let Some(checked) = check_observed_payment_proof(
            wallet,
            trusted_transaction.as_ref(),
            &txid_owned,
            address,
            &message,
            proof,
        )
        .await?
        {
            tracing::debug!(
                event = "payment_inclusion_poll_completed",
                swap_id = key,
                payment.txid = txid_owned,
                payment.received_atomic = checked.received,
                payment.in_pool = checked.in_pool,
                payment.confirmations = checked.confirmations,
                elapsed_ms = started.elapsed().as_millis(),
                "checked exact durable Monero payment proof"
            );
            ensure!(
                checked.received == live.best_xmr_amount,
                "payment proof authenticates an amount different from the award"
            );
            if checked.confirmations >= 1 && !checked.in_pool {
                let daemon_tx = daemon
                    .transactions(std::slice::from_ref(&txid_owned), true)
                    .await?
                    .into_iter()
                    .next()
                    .context("daemon omitted payment transaction")?;
                ensure!(
                    daemon_tx.tx_hash.is_empty()
                        || daemon_tx.tx_hash.eq_ignore_ascii_case(&txid_owned),
                    "daemon returned the wrong payment transaction"
                );
                ensure!(!daemon_tx.in_pool, "daemon still reports payment in pool");
                ensure!(
                    !daemon_tx.double_spend_seen,
                    "daemon marks payment double-spent"
                );
                ensure!(
                    daemon_tx.block_height != 0,
                    "daemon reports an included payment with zero height"
                );
                tracing::info!(
                    event = "payment_inclusion_observed",
                    swap_id = key,
                    payment.txid = txid_owned,
                    payment.height = daemon_tx.block_height,
                    payment.wallet_confirmations = checked.confirmations,
                    "wallet proof and trusted daemon agree on included payment"
                );
                break daemon_tx.block_height;
            }
        }
        let clock = contract.latest_clock().await?;
        ensure_before_settlement_deadline(
            live.deadline_timestamp,
            clock.timestamp,
            "wait for Monero payment inclusion",
        )?;
        tracing::debug!(
            event = "payment_inclusion_waiting",
            swap_id = key,
            payment.txid = txid_owned,
            chain.timestamp = clock.timestamp,
            deadline_timestamp = %live.deadline_timestamp,
            sleep_seconds = config.monero.payment_poll_seconds,
            "payment remains unconfirmed; deadline permits another poll"
        );
        sleep(Duration::from_secs(config.monero.payment_poll_seconds)).await;
    };
    ensure!(
        payment_height >= live.min_payment_height,
        "payment inclusion is below the intent height floor"
    );
    // Inclusion makes these inputs permanently unspendable under the supported
    // Monero finality model. Persist settlement progress immediately; a stale
    // wallet freeze on an already-spent output cannot reserve usable funds and
    // wallet-cache maintenance must not block witness/proof/settlement.
    let mut store = open_state(state)?;
    let record = store.state.record_mut(&key)?;
    if record.phase < PaymentPhase::PaymentConfirmed {
        apply_verified_payment_inclusion(record, &transaction_key_images, payment_height)?;
        store.save()?;
    }
    tracing::info!(
        event = "payment_confirmation_completed",
        swap_id = key,
        payment.txid = txid_owned,
        payment.height = payment_height,
        payment.minimum_height = live.min_payment_height,
        payment.input_count = transaction_key_images.len(),
        elapsed_ms = started.elapsed().as_millis(),
        "durably recorded verified Monero inclusion and released spent-input reservation"
    );
    Ok(payment_height)
}

fn durable_confirmed_payment_height(record: &crate::state::SwapRecord) -> Result<Option<u64>> {
    ensure!(
        record.phase >= PaymentPhase::PaymentRelayed,
        "payment is not relayed"
    );
    if record.phase >= PaymentPhase::PaymentConfirmed {
        return record
            .payment_height
            .context("payment state omitted height")
            .map(Some);
    }
    Ok(None)
}

fn apply_verified_payment_inclusion(
    record: &mut crate::state::SwapRecord,
    transaction_key_images: &[String],
    payment_height: u64,
) -> Result<()> {
    ensure!(payment_height != 0, "verified payment height is zero");
    ensure!(
        record.phase == PaymentPhase::PaymentRelayed
            && record.payment_inputs_reserved
            && record.payment_input_key_images == transaction_key_images,
        "payment state changed during confirmation"
    );
    record.payment_height = Some(payment_height);
    record.payment_inputs_reserved = false;
    record.advance(PaymentPhase::PaymentConfirmed)
}

/// Construct and save the canonical private guest vector. RandomX is not run
/// locally here and no proof request is submitted.
pub async fn build_witness(
    config: &Config,
    clients: &ProcessClients,
    state: &StateStore,
    swap_id: [u8; 32],
) -> Result<String> {
    let started = Instant::now();
    let artifacts = ArtifactPaths::new(config, swap_id);
    {
        let store = open_state(state)?;
        artifacts.ensure_available_for_swap(config, &store.state.swaps, swap_id)?;
    }
    let output_path = artifacts.witness.as_path();
    tracing::info!(
        event = "witness_build_started",
        swap_id = %B256::from(swap_id),
        output.path = %output_path.display(),
        "starting canonical private guest witness construction"
    );
    confirm_payment(config, clients, state, swap_id).await?;
    let contract = &clients.ethereum;
    let daemon = &clients.monero;
    let key = format_bytes32(swap_id);
    let record = {
        let store = open_state(state)?;
        store
            .state
            .record(&key)?
            .cloned()
            .context("swap has no local state")?
    };
    if record.phase >= PaymentPhase::WitnessBuilt {
        let expected_path = record
            .witness_path
            .as_deref()
            .context("witness state omitted path")?;
        ensure!(
            expected_path == output_path,
            "state records a different witness path"
        );
        let encoded = fs::read(output_path).context("reading recorded witness")?;
        let digest = hex::encode(Sha256::digest(&encoded));
        ensure!(
            Some(&digest) == record.witness_sha256.as_ref(),
            "recorded witness digest mismatch"
        );
        tracing::debug!(
            event = "witness_revalidated",
            swap_id = key,
            output.path = %output_path.display(),
            output.bytes = encoded.len(),
            output.sha256 = digest,
            "revalidated existing durable witness artifact"
        );
        return Ok(digest);
    }
    let txid_text = record
        .payment_txid
        .as_deref()
        .context("payment state omitted txid")?;
    let txid = parse_bytes32(txid_text, "payment txid")?;
    let (snapshot, txid_used) = contract
        .live_swap_and_payment_usage(swap_id, txid, None)
        .await?;
    let live = snapshot.live;
    ensure_live_matches_snapshot(&live, &record)?;
    ensure!(
        live.best_solver == contract.signer_address()?,
        "solver is no longer the winner"
    );
    ensure!(!txid_used, "payment txid was consumed before settlement");
    let recipient_address: [u8; 95] = live
        .recipient_address
        .as_slice()
        .try_into()
        .map_err(|_| anyhow::anyhow!("recipient address is not 95 bytes"))?;
    let statement = Statement {
        swap_id,
        recipient_address,
        winning_xmr_amount: live.best_xmr_amount,
        min_payment_height: live.min_payment_height,
        randomx_difficulty: live.randomx_difficulty,
    };
    let proof = record
        .payment_out_proof
        .as_deref()
        .context("payment state omitted OutProofV2")?;
    let endpoint = daemon.pin()?;
    let prepared = WitnessBuilder::new(&endpoint)
        .build(statement, txid, proof)
        .await?;
    prepared.write_atomic(output_path)?;
    let digest = hex::encode(prepared.sha256());
    let output_bytes = fs::metadata(output_path)
        .with_context(|| format!("reading witness metadata {}", output_path.display()))?
        .len();
    let mut store = open_state(state)?;
    let record = store.state.record_mut(&key)?;
    if record.phase < PaymentPhase::WitnessBuilt {
        ensure!(
            record.phase == PaymentPhase::PaymentConfirmed,
            "payment state changed during witness construction"
        );
        record.witness_path = Some(output_path.to_path_buf());
        record.witness_sha256 = Some(digest.clone());
        record.payment_output_key = Some(format_bytes32(prepared.public_values.output_key));
        record.payment_height = Some(prepared.payment_height);
        record.advance(PaymentPhase::WitnessBuilt)?;
        store.save()?;
    }
    tracing::info!(
        event = "witness_build_completed",
        swap_id = key,
        payment.txid = %B256::from(txid),
        payment.height = prepared.payment_height,
        output.path = %output_path.display(),
        output.bytes = output_bytes,
        output.sha256 = digest,
        elapsed_ms = started.elapsed().as_millis(),
        "atomically wrote and durably recorded canonical witness"
    );
    Ok(digest)
}

/// Persist signed settlement with its authenticated output key and confirm exact txid
/// consumption.
pub async fn settle(
    clients: &ProcessClients,
    state: &StateStore,
    swap_id: [u8; 32],
) -> Result<ConfirmedReceipt> {
    let started = Instant::now();
    let contract = &clients.ethereum;
    let key = format_bytes32(swap_id);
    tracing::info!(
        event = "settlement_workflow_started",
        swap_id = key,
        "starting or resuming crash-safe settlement workflow"
    );
    let irreversible = acquire_ethereum_operation().await;
    let (record, local_next_nonce) = {
        let store = open_state(state)?;
        store
            .state
            .ensure_shared_stage_turn(&key, SharedStage::EthereumSigner)?;
        let record = store
            .state
            .record(&key)?
            .cloned()
            .context("swap has no local state")?;
        (record, next_local_evm_nonce(&store.state))
    };
    ensure!(
        record.phase >= PaymentPhase::ProofReady,
        "proof is not ready"
    );
    ensure!(
        record.phase != PaymentPhase::Expired,
        "expired swaps cannot be settled"
    );
    let txid = parse_bytes32(
        record
            .payment_txid
            .as_deref()
            .context("payment state omitted txid")?,
        "payment txid",
    )?;
    let already_settled = record.phase == PaymentPhase::Settled;
    let output_key = parse_bytes32(
        record
            .payment_output_key
            .as_deref()
            .context("payment state omitted output key")?,
        "payment output key",
    )?;
    let transaction = if record.phase == PaymentPhase::Settled
        || (record.phase == PaymentPhase::SettlementBroadcast && !record.settlement_nonce_consumed)
    {
        let transaction = SignedTransaction::from_raw_hex(
            record
                .settlement_raw_transaction
                .as_deref()
                .context("state omitted signed settlement")?,
        )?;
        ensure!(
            Some(format!("{:#x}", transaction.hash)) == record.settlement_transaction_hash,
            "stored settlement hash does not match raw transaction"
        );
        tracing::info!(
            event = "settlement_transaction_recovered",
            swap_id = key,
            phase = ?record.phase,
            transaction.hash = %transaction.hash,
            transaction.nonce = transaction.nonce,
            nonce_consumed = record.settlement_nonce_consumed,
            "recovered exact durable settlement transaction"
        );
        transaction
    } else {
        ensure!(
            record.phase == PaymentPhase::ProofReady
                || (record.phase == PaymentPhase::SettlementBroadcast
                    && record.settlement_nonce_consumed),
            "new settlement signing is not allowed from phase {:?}",
            record.phase
        );
        let snapshot = contract.live_swap_snapshot(swap_id).await?;
        let live = snapshot.live;
        ensure_live_matches_snapshot(&live, &record)?;
        ensure!(
            live.best_solver == contract.signer_address()?,
            "solver is no longer the awarded winner"
        );
        let clock = snapshot.clock;
        ensure_before_settlement_deadline(
            live.deadline_timestamp,
            clock.timestamp,
            "sign a settlement transaction",
        )?;
        let proof_path = record
            .evm_proof_path
            .as_deref()
            .context("proof state omitted EVM proof")?;
        let proof = read_hex_file(proof_path, "EVM proof")?;
        tracing::debug!(
            event = "settlement_proof_loaded",
            swap_id = key,
            proof.path = %proof_path.display(),
            proof.bytes = proof.len(),
            "loaded verified EVM proof without logging its contents"
        );
        let transaction = contract
            .sign_settlement(swap_id, txid, output_key, proof, local_next_nonce)
            .await?;
        let snapshot = contract.live_swap_snapshot(swap_id).await?;
        let live = snapshot.live;
        ensure_live_matches_snapshot(&live, &record)?;
        ensure!(
            live.best_solver == contract.signer_address()?,
            "solver is no longer the awarded winner"
        );
        let clock = snapshot.clock;
        ensure_before_settlement_deadline(
            live.deadline_timestamp,
            clock.timestamp,
            "persist a settlement transaction",
        )?;
        let mut store = open_state(state)?;
        store
            .state
            .ensure_shared_stage_turn(&key, SharedStage::EthereumSigner)?;
        ensure!(
            next_local_evm_nonce(&store.state) == local_next_nonce,
            "durable EVM nonce changed while signing settlement"
        );
        let current = store
            .state
            .record(&key)?
            .context("swap has no local state")?;
        ensure!(
            current.phase == PaymentPhase::ProofReady
                || (current.phase == PaymentPhase::SettlementBroadcast
                    && current.settlement_nonce_consumed),
            "settlement state changed before signing"
        );
        let record = store.state.record_mut(&key)?;
        record.settlement_transaction_hash = Some(format!("{:#x}", transaction.hash));
        record.settlement_raw_transaction = Some(transaction.raw_hex());
        record.settlement_nonce_consumed = false;
        record.advance(PaymentPhase::SettlementBroadcast)?;
        store.save()?;
        tracing::info!(
            event = "settlement_transaction_persisted",
            swap_id = key,
            payment.txid = %B256::from(txid),
            transaction.hash = %transaction.hash,
            transaction.nonce = transaction.nonce,
            "persisted exact signed settlement before first broadcast"
        );
        transaction
    };
    let broadcast_result = contract.broadcast(&transaction).await;
    drop(irreversible);
    let receipt = contract
        .wait_confirmed_after_broadcast(transaction.hash, broadcast_result)
        .await?;
    let txid_used = receipt.succeeded
        && contract
            .transaction_used_at(txid, receipt.block_hash)
            .await?;
    let mut store = open_state(state)?;
    let record = store.state.record_mut(&key)?;
    let transaction_hash = format!("{:#x}", transaction.hash);
    ensure!(
        record.settlement_transaction_hash.as_deref() == Some(transaction_hash.as_str()),
        "settlement transaction changed while awaiting its receipt"
    );
    record.settlement_nonce_consumed = true;
    if receipt.succeeded && !already_settled {
        ensure!(
            txid_used,
            "confirmed settlement did not consume payment txid"
        );
        ensure!(
            record.phase == PaymentPhase::SettlementBroadcast,
            "settlement state changed during confirmation"
        );
        record.advance(PaymentPhase::Settled)?;
    }
    store.save()?;
    ensure!(receipt.succeeded, "settlement transaction reverted");
    tracing::info!(
        event = "settlement_workflow_completed",
        swap_id = key,
        payment.txid = %B256::from(txid),
        transaction.hash = %receipt.transaction_hash,
        receipt.block_number = receipt.block_number,
        receipt.block_hash = %receipt.block_hash,
        txid_consumed = txid_used,
        confirmations = contract.confirmations(),
        elapsed_ms = started.elapsed().as_millis(),
        "settlement succeeded and exact payment txid was consumed"
    );
    Ok(receipt)
}

/// Inspect or explicitly abandon a possibly relayed payment retained by an
/// expired swap. This command is deliberately outside the autonomous runner:
/// absence from the configured daemons cannot prove that no peer can later
/// rebroadcast the signed transaction.
pub async fn recover_terminal_payment(
    config: &Config,
    state: &StateStore,
    swap_id: [u8; 32],
    abandon_payment_txid: Option<[u8; 32]>,
    delayed_rebroadcast_risk_acknowledged: bool,
) -> Result<TerminalPaymentRecoveryReport> {
    let daemon = MoneroDaemon::new(config.monero.daemon_url.clone())?;
    let relay_daemons = config
        .monero
        .rebroadcast_daemon_urls
        .iter()
        .cloned()
        .map(MoneroDaemon::new)
        .collect::<Result<Vec<_>>>()?;
    let credentials = match (
        config.monero.wallet_rpc_username.clone(),
        config.wallet_password()?,
    ) {
        (Some(username), Some(password)) => Some(RpcCredentials::new(username, password)),
        (None, None) => None,
        _ => unreachable!("configuration validation requires both wallet credentials"),
    };
    let wallet = MoneroWallet::new(config.monero.wallet_rpc_url.clone(), credentials)?;
    recover_terminal_payment_with_clients(
        config,
        &daemon,
        &relay_daemons,
        &wallet,
        state,
        swap_id,
        abandon_payment_txid,
        delayed_rebroadcast_risk_acknowledged,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn recover_terminal_payment_with_clients(
    config: &Config,
    daemon: &MoneroDaemon,
    relay_daemons: &[MoneroDaemon],
    wallet: &MoneroWallet,
    state: &StateStore,
    swap_id: [u8; 32],
    abandon_payment_txid: Option<[u8; 32]>,
    delayed_rebroadcast_risk_acknowledged: bool,
) -> Result<TerminalPaymentRecoveryReport> {
    ensure!(
        abandon_payment_txid.is_some() == delayed_rebroadcast_risk_acknowledged,
        "terminal payment abandonment requires both the exact payment txid and explicit delayed-rebroadcast risk acknowledgement"
    );
    let key = format_bytes32(swap_id);
    let _wallet_operation = acquire_monero_operation().await;
    open_state(state)?
        .state
        .ensure_monero_maintenance_turn(Some(&key))?;
    let record = {
        let store = open_state(state)?;
        store
            .state
            .record(&key)?
            .cloned()
            .context("terminal payment recovery has no local swap state")?
    };
    let (payment_txid, unprefixed_txid) =
        validate_terminal_payment_recovery_record(config, &record)?;
    if let Some(acknowledged_txid) = abandon_payment_txid {
        ensure!(
            format_bytes32(acknowledged_txid) == payment_txid,
            "operator-authorized abandonment txid differs from the durable payment"
        );
    }
    tracing::warn!(
        event = "terminal_payment_recovery_started",
        swap_id = key,
        payment.txid = payment_txid,
        abandonment_authorized = abandon_payment_txid.is_some(),
        "operator started stopped-service terminal payment recovery"
    );

    let (trusted_tip, _) = trusted_daemon_state(daemon).await?;
    let recorded_relay_tip = record
        .payment_relay_tip
        .context("terminal payment state omitted its relay marker")?;
    ensure!(
        trusted_tip >= recorded_relay_tip,
        "trusted Monero tip predates the terminal payment relay marker"
    );
    let observed = daemon
        .transaction_observation(&unprefixed_txid, true)
        .await?;
    match classify_terminal_transaction(observed.as_ref(), trusted_tip)? {
        TerminalTransactionStatus::Confirmed(height) => {
            persist_terminal_payment_release(state, &key, &record, Some(height))?;
            tracing::info!(
                event = "terminal_payment_confirmed_manually",
                swap_id = key,
                payment.txid = payment_txid,
                payment.height = height,
                "operator recovery observed canonical inclusion and released spent inputs"
            );
            return terminal_payment_recovery_report(
                state,
                &key,
                &payment_txid,
                TerminalPaymentRecoveryOutcome::Confirmed,
                Some(height),
                true,
                0,
                delayed_rebroadcast_risk_acknowledged,
            );
        }
        TerminalTransactionStatus::InMempool => {
            ensure!(
                abandon_payment_txid.is_none(),
                "refusing to abandon a terminal payment present in the trusted daemon mempool"
            );
            tracing::warn!(
                event = "terminal_payment_recovery_retained",
                swap_id = key,
                payment.txid = payment_txid,
                payment.in_pool = true,
                "terminal payment remains reserved because the trusted daemon sees it in the mempool"
            );
            return terminal_payment_recovery_report(
                state,
                &key,
                &payment_txid,
                TerminalPaymentRecoveryOutcome::InMempool,
                None,
                false,
                0,
                false,
            );
        }
        TerminalTransactionStatus::Absent => {}
    }

    let (relay_daemon_count_checked, relay_sighting_count) = observe_terminal_payment_relays(
        config,
        relay_daemons,
        &unprefixed_txid,
        trusted_tip,
        recorded_relay_tip,
    )
    .await?;
    if relay_sighting_count != 0 {
        ensure!(
            abandon_payment_txid.is_none(),
            "refusing to abandon a terminal payment still observed by a propagation daemon"
        );
        tracing::warn!(
            event = "terminal_payment_recovery_retained",
            swap_id = key,
            payment.txid = payment_txid,
            relay_daemon_count_checked,
            relay_sighting_count,
            "terminal payment remains reserved because a propagation daemon still reports it"
        );
        return terminal_payment_recovery_report(
            state,
            &key,
            &payment_txid,
            TerminalPaymentRecoveryOutcome::SeenByRelay,
            None,
            false,
            relay_daemon_count_checked,
            false,
        );
    }

    if abandon_payment_txid.is_none() {
        tracing::warn!(
            event = "terminal_payment_recovery_retained",
            swap_id = key,
            payment.txid = payment_txid,
            relay_daemon_count_checked,
            "configured daemons report the terminal payment absent; explicit risk acknowledgement is required to thaw its inputs"
        );
        return terminal_payment_recovery_report(
            state,
            &key,
            &payment_txid,
            TerminalPaymentRecoveryOutcome::AbsentReservationRetained,
            None,
            false,
            relay_daemon_count_checked,
            false,
        );
    }

    let spent_statuses = daemon
        .key_image_spent_statuses(&record.payment_input_key_images)
        .await?;
    ensure!(
        spent_statuses
            .iter()
            .all(|status| *status == KeyImageSpentStatus::Unspent),
        "refusing to abandon a terminal payment whose key images are pooled or included"
    );
    // Close the longest observation gap before the irreversible wallet thaw.
    let final_observation = daemon
        .transaction_observation(&unprefixed_txid, true)
        .await?;
    match classify_terminal_transaction(final_observation.as_ref(), trusted_tip)? {
        TerminalTransactionStatus::Confirmed(height) => {
            persist_terminal_payment_release(state, &key, &record, Some(height))?;
            tracing::info!(
                event = "terminal_payment_confirmed_manually",
                swap_id = key,
                payment.txid = payment_txid,
                payment.height = height,
                "operator recovery observed canonical inclusion on its final check and released spent inputs"
            );
            return terminal_payment_recovery_report(
                state,
                &key,
                &payment_txid,
                TerminalPaymentRecoveryOutcome::Confirmed,
                Some(height),
                true,
                relay_daemon_count_checked,
                delayed_rebroadcast_risk_acknowledged,
            );
        }
        TerminalTransactionStatus::InMempool => {
            bail!("refusing to abandon a terminal payment that appeared in the trusted mempool")
        }
        TerminalTransactionStatus::Absent => {}
    }

    tracing::warn!(
        event = "terminal_payment_abandonment_authorized",
        swap_id = key,
        payment.txid = payment_txid,
        input_count = record.payment_input_key_images.len(),
        relay_daemon_count_checked,
        delayed_rebroadcast_risk_acknowledged = true,
        "operator authorized thaw despite the residual risk of delayed transaction rebroadcast"
    );
    thaw_payment_inputs_locked(wallet, &record.payment_input_key_images).await?;
    persist_terminal_payment_release(state, &key, &record, None)?;
    tracing::warn!(
        event = "terminal_payment_abandoned_manually",
        swap_id = key,
        payment.txid = payment_txid,
        input_count = record.payment_input_key_images.len(),
        delayed_rebroadcast_risk_acknowledged = true,
        "operator-authorized abandonment released the terminal payment inputs"
    );
    terminal_payment_recovery_report(
        state,
        &key,
        &payment_txid,
        TerminalPaymentRecoveryOutcome::Abandoned,
        None,
        true,
        relay_daemon_count_checked,
        true,
    )
}

fn validate_terminal_payment_recovery_record(
    config: &Config,
    record: &SwapRecord,
) -> Result<(String, String)> {
    ensure!(
        record.phase == PaymentPhase::Expired,
        "terminal payment recovery requires an expired swap"
    );
    ensure!(
        record.payment_inputs_reserved,
        "expired swap has no retained payment-input reservation"
    );
    ensure!(
        record.payment_relay_tip.is_some() && record.payment_height.is_none(),
        "expired swap does not contain unresolved relay ambiguity"
    );
    let payment_txid = record
        .payment_txid
        .clone()
        .context("terminal payment state omitted its txid")?;
    let expected_txid = parse_bytes32(&payment_txid, "terminal payment txid")?;
    let transaction_blob = record
        .payment_tx_blob
        .as_deref()
        .context("terminal payment state omitted its signed transaction")?;
    ensure!(
        transaction_blob_id(transaction_blob)? == expected_txid,
        "terminal payment bytes have a different txid"
    );
    ensure!(
        transaction_blob_fee(transaction_blob)? <= config.monero.fee_reserve_atomic()?,
        "terminal payment fee exceeds the configured reserve"
    );
    ensure!(
        transaction_blob_key_images(transaction_blob)? == record.payment_input_key_images,
        "terminal payment bytes differ from the reserved input key images"
    );
    let unprefixed_txid = payment_txid
        .strip_prefix("0x")
        .context("terminal payment txid omitted its prefix")?
        .to_owned();
    Ok((payment_txid, unprefixed_txid))
}

fn classify_terminal_transaction(
    transaction: Option<&DaemonTransaction>,
    trusted_tip: u64,
) -> Result<TerminalTransactionStatus> {
    let Some(transaction) = transaction else {
        return Ok(TerminalTransactionStatus::Absent);
    };
    ensure!(
        !transaction.double_spend_seen,
        "trusted daemon marks the terminal payment double-spent"
    );
    if transaction.in_pool {
        Ok(TerminalTransactionStatus::InMempool)
    } else {
        ensure!(
            transaction.block_height != 0,
            "trusted daemon returned a terminal payment without an inclusion height"
        );
        ensure!(
            transaction.block_height <= trusted_tip,
            "trusted daemon returned a terminal payment above its validated tip"
        );
        Ok(TerminalTransactionStatus::Confirmed(
            transaction.block_height,
        ))
    }
}

async fn observe_terminal_payment_relays(
    config: &Config,
    relay_daemons: &[MoneroDaemon],
    txid: &str,
    trusted_tip: u64,
    recorded_relay_tip: u64,
) -> Result<(usize, usize)> {
    ensure!(
        relay_daemons.len() == config.monero.rebroadcast_daemon_urls.len(),
        "terminal recovery relay client count differs from configuration"
    );
    let mut observations = JoinSet::new();
    for (index, daemon) in relay_daemons.iter().cloned().enumerate() {
        let txid = txid.to_owned();
        observations.spawn(async move {
            let info = daemon
                .info()
                .await
                .with_context(|| format!("checking terminal payment relay daemon {index}"))?;
            let observation = daemon
                .transaction_observation(&txid, true)
                .await
                .with_context(|| format!("observing terminal payment at relay daemon {index}"))?;
            Ok::<_, anyhow::Error>((index, info.height - 1, observation.is_some()))
        });
    }
    let mut checked = 0usize;
    let mut sightings = 0usize;
    while let Some(observation) = observations.join_next().await {
        let (index, relay_tip, found) =
            observation.context("terminal payment relay observation task failed")??;
        ensure!(
            relay_tip >= recorded_relay_tip,
            "terminal payment relay daemon {index} has not reached the recorded relay tip"
        );
        ensure!(
            trusted_tip.abs_diff(relay_tip) <= config.monero.maximum_tip_skew_blocks,
            "terminal payment relay daemon {index} tip differs from the trusted tip beyond the configured bound"
        );
        checked += 1;
        sightings += usize::from(found);
    }
    ensure!(
        checked == relay_daemons.len(),
        "terminal recovery did not observe every configured relay daemon"
    );
    Ok((checked, sightings))
}

fn persist_terminal_payment_release(
    state: &StateStore,
    key: &str,
    snapshot: &SwapRecord,
    payment_height: Option<u64>,
) -> Result<()> {
    ensure!(
        payment_height != Some(0),
        "terminal payment inclusion height cannot be zero"
    );
    let mut store = open_state(state)?;
    let current = store.state.record_mut(key)?;
    ensure!(
        current.phase == PaymentPhase::Expired
            && current.payment_txid == snapshot.payment_txid
            && current.payment_tx_blob == snapshot.payment_tx_blob
            && current.payment_input_key_images == snapshot.payment_input_key_images
            && current.payment_inputs_reserved
            && current.payment_relay_tip == snapshot.payment_relay_tip
            && current.payment_height.is_none(),
        "terminal payment state changed during operator recovery"
    );
    current.payment_height = payment_height;
    current.payment_inputs_reserved = false;
    store.save()
}

#[allow(clippy::too_many_arguments)]
fn terminal_payment_recovery_report(
    state: &StateStore,
    swap_id: &str,
    payment_txid: &str,
    outcome: TerminalPaymentRecoveryOutcome,
    payment_height: Option<u64>,
    payment_inputs_released: bool,
    relay_daemon_count_checked: usize,
    delayed_rebroadcast_risk_acknowledged: bool,
) -> Result<TerminalPaymentRecoveryReport> {
    let store = open_state(state)?;
    let bond_loss_halt_active = store.state.unacknowledged_bond_loss_count() != 0;
    let new_bidding_allowed = store.state.ensure_new_bid_allowed().is_ok();
    Ok(TerminalPaymentRecoveryReport {
        swap_id: swap_id.to_owned(),
        payment_txid: payment_txid.to_owned(),
        outcome,
        payment_height,
        payment_inputs_released,
        relay_daemon_count_checked,
        delayed_rebroadcast_risk_acknowledged,
        bond_loss_halt_active,
        new_bidding_allowed,
    })
}

pub fn status(state: &StateStore, swap_id: [u8; 32]) -> Result<SwapStatus> {
    let store = open_state(state)?;
    let key = format_bytes32(swap_id);
    let stored = store.state.record(&key)?.cloned();
    let known = stored.is_some();
    let record = stored.unwrap_or_default();
    let bond_losses = store.state.bond_losses().cloned().collect::<Vec<_>>();
    let unacknowledged_bond_loss_count = store.state.unacknowledged_bond_loss_count();
    Ok(SwapStatus {
        swap_id: key,
        known,
        phase: record.phase,
        recovery_required: record.recovery_required,
        new_bidding_halted_for_bond_loss: unacknowledged_bond_loss_count > 0,
        new_bidding_halted_for_monero_rpc_failure: store.state.monero_rpc_halted(),
        monero_rpc_failure: store.state.monero_rpc_failure.clone(),
        unacknowledged_bond_loss_count,
        bond_losses,
        bid_xmr_amount: record.bid_xmr_amount,
        bid_xmr: record.bid_xmr_amount.map(format_xmr),
        bid_transaction_hash: record.bid_transaction_hash,
        bid_nonce_consumed: record.bid_nonce_consumed,
        payment_txid: record.payment_txid,
        payment_input_key_images: record.payment_input_key_images,
        payment_inputs_reserved: record.payment_inputs_reserved,
        payment_height: record.payment_height,
        payment_relay_tip: record.payment_relay_tip,
        payment_rebroadcast_daemon: record.payment_rebroadcast_daemon,
        payment_rebroadcast_tip: record.payment_rebroadcast_tip,
        witness_path: record.witness_path.map(|path| path.display().to_string()),
        witness_sha256: record.witness_sha256,
        proof_request_id: record.proof_request_id,
        evm_proof_path: record.evm_proof_path.map(|path| path.display().to_string()),
        settlement_transaction_hash: record.settlement_transaction_hash,
        external_settlement_evidence: record.external_settlement_evidence,
    })
}

/// Acknowledge one exact, investigated loss while the autonomous runner is
/// stopped. Loss evidence remains in durable state permanently.
pub fn resume_bidding(state: &StateStore, swap_id: [u8; 32]) -> Result<ResumeBiddingReport> {
    let acknowledged_at_unix_seconds = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .context("system clock is before the Unix epoch")?
        .as_secs();
    ensure!(
        acknowledged_at_unix_seconds > 0,
        "system clock cannot produce a valid acknowledgement timestamp"
    );

    let key = format_bytes32(swap_id);
    let mut store = open_state(state)?;
    let acknowledged_loss = store
        .state
        .acknowledge_bond_loss(&key, acknowledged_at_unix_seconds)?
        .clone();
    store.save()?;

    let unacknowledged_bond_loss_count = store.state.unacknowledged_bond_loss_count();
    let new_bidding_allowed = store.state.ensure_new_bid_allowed().is_ok();
    tracing::warn!(
        event = "bond_loss_acknowledged",
        swap_id = key,
        reason = ?acknowledged_loss.reason,
        evidence.block_number = acknowledged_loss.evidence_block_number,
        acknowledged_at_unix_seconds,
        unacknowledged_bond_loss_count,
        new_bidding_allowed,
        "operator acknowledged investigated bond-loss evidence"
    );
    Ok(ResumeBiddingReport {
        acknowledged_loss,
        unacknowledged_bond_loss_count,
        bond_loss_halt_active: unacknowledged_bond_loss_count > 0,
        new_bidding_allowed,
    })
}

fn open_state(state: &StateStore) -> Result<StateSession<'_>> {
    state.session()
}

fn ensure_non_monero_capacity(
    config: &Config,
    state: &crate::state::SolverState,
    current_key: &str,
    bond_bps: u32,
    capacity: BidCapacity,
) -> Result<()> {
    let max_fee_per_gas_wei = config.ethereum.max_fee_per_gas_wei()?;
    let bid_gas = U256::from(config.ethereum.bid_gas_limit)
        .checked_mul(U256::from(max_fee_per_gas_wei))
        .context("bid gas reservation overflow")?;
    let settlement_gas = U256::from(config.ethereum.settle_gas_limit)
        .checked_mul(U256::from(max_fee_per_gas_wei))
        .context("settlement gas reservation overflow")?;
    let mut required_eth = capacity
        .current_bond
        .checked_add(bid_gas)
        .and_then(|value| value.checked_add(settlement_gas))
        .context("current ETH reservation overflow")?;
    for (key, record) in &state.swaps {
        if key == current_key
            || record.phase < PaymentPhase::BidBroadcast
            || matches!(record.phase, PaymentPhase::Settled | PaymentPhase::Expired)
        {
            continue;
        }
        required_eth = required_eth
            .checked_add(settlement_gas)
            .context("aggregate settlement gas reservation overflow")?;
        if record.phase == PaymentPhase::BidBroadcast {
            let principal = record
                .intent_eth_principal_wei
                .as_deref()
                .context("pending bid omitted principal")?
                .parse::<U256>()
                .context("parsing pending bid principal")?;
            let bond = ChainjumpContract::solver_bond(principal, bond_bps)?;
            required_eth = required_eth
                .checked_add(bond)
                .and_then(|value| value.checked_add(bid_gas))
                .context("aggregate pending bid reservation overflow")?;
        }
    }
    ensure!(
        capacity.bidder_balance >= required_eth,
        "bidder ETH cannot cover all outstanding bonds and transaction gas reserves"
    );
    tracing::debug!(
        event = "ethereum_capacity_reserved",
        swap_id = current_key,
        bidder.balance_wei = %capacity.bidder_balance,
        bidder.required_wei = %required_eth,
        current.bond_wei = %capacity.current_bond,
        bid.gas_reserve_wei = %bid_gas,
        settlement.gas_reserve_wei = %settlement_gas,
        outstanding_swap_count = state.swaps.len(),
        "validated aggregate ETH bond and gas capacity"
    );

    // Reserve every policy-permitted attempt at the configured worst-case cost,
    // not merely the current quote, for each swap that can still need a proof.
    // Live balance may already reflect a submitted request; retaining its full
    // reservation is deliberately conservative until a verified proof is durable.
    let maximum_total_cost_wei = config.proof.maximum_total_cost_wei()?;
    let maximum_swap_proof_cost = maximum_total_cost_wei
        .checked_mul(crate::MAX_PROOF_REQUEST_ATTEMPTS as u128)
        .context("maximum per-swap proof attempt reservation overflow")?;
    let mut required_prove = config
        .proof
        .requester_balance_cushion_wei()?
        .checked_add(maximum_swap_proof_cost)
        .context("SP1 requester cushion and current proof reservation overflow")?;
    for (key, record) in &state.swaps {
        if key != current_key
            && record.phase >= PaymentPhase::BidBroadcast
            && record.phase < PaymentPhase::ProofReady
        {
            required_prove = required_prove
                .checked_add(maximum_swap_proof_cost)
                .context("aggregate proof requester reservation overflow")?;
        }
    }
    ensure!(
        capacity.requester_balance_wei >= required_prove,
        "SP1 requester balance cannot cover every outstanding swap's three maximum proof attempts plus the configured cushion"
    );
    tracing::debug!(
        event = "proof_capacity_reserved",
        swap_id = current_key,
        requester.balance_wei = %capacity.requester_balance_wei,
        requester.required_wei = %required_prove,
        per_swap_maximum_wei = %maximum_swap_proof_cost,
        per_attempt_maximum_wei = %maximum_total_cost_wei,
        maximum_attempts = crate::MAX_PROOF_REQUEST_ATTEMPTS,
        "validated aggregate PROVE requester capacity"
    );
    Ok(())
}

const fn next_local_evm_nonce(state: &crate::state::SolverState) -> Option<u64> {
    state.next_evm_nonce()
}

async fn check_observed_payment_proof(
    wallet: &MoneroWallet,
    trusted_transaction: Option<&DaemonTransaction>,
    txid: &str,
    address: &str,
    message: &str,
    proof: &str,
) -> Result<Option<CheckedTransactionProof>> {
    if trusted_transaction.is_none() {
        return Ok(None);
    }
    wallet
        .check_transaction_proof(txid, address, message, proof)
        .await
        .map(Some)
}

async fn maybe_rebroadcast_payment(
    config: &Config,
    state: &StateStore,
    contract: &ChainjumpContract,
    settlement_deadline: U256,
    trusted_daemon: &MoneroDaemon,
    rebroadcast_daemons: &[MoneroDaemon],
    payment: PaymentRebroadcast<'_>,
) -> Result<()> {
    let (current_tip, _) = trusted_daemon_state(trusted_daemon).await?;
    let due = payment_rebroadcast_due(payment.relay_tip, current_tip)?;
    tracing::debug!(
        event = "payment_rebroadcast_evaluated",
        payment.txid = payment.txid,
        monero.relay_tip = payment.relay_tip,
        monero.current_tip = current_tip,
        delay_blocks = crate::PAYMENT_REBROADCAST_DELAY_BLOCKS,
        due,
        "evaluated propagation Monero rebroadcast threshold"
    );
    if !due {
        return Ok(());
    }
    let record = {
        let store = open_state(state)?;
        store
            .state
            .record(payment.state_key)?
            .cloned()
            .context("swap has no local state")?
    };
    if record.payment_rebroadcast_tip.is_some() {
        return Ok(());
    }

    // Avoid propagating an already-included transaction when wallet refresh is
    // merely behind the trusted daemon. A well-formed absence is a recovery
    // condition rather than an RPC failure: restore the exact immutable bytes
    // to the trusted daemon before offering them to every remote relay.
    let trusted_transaction = trusted_daemon
        .transaction_observation(payment.txid, true)
        .await?;
    if let Some(transaction) = trusted_transaction.as_ref() {
        ensure!(
            !transaction.double_spend_seen,
            "trusted Monero daemon marks the stalled payment double-spent"
        );
        if !transaction.in_pool && transaction.block_height != 0 {
            tracing::debug!(
                event = "payment_rebroadcast_skipped",
                payment.txid = payment.txid,
                reason = "trusted_daemon_reports_inclusion",
                payment.block_height = transaction.block_height,
                "skipped remote propagation because trusted daemon already reports inclusion"
            );
            return Ok(());
        }
    } else {
        let clock = contract.latest_clock().await?;
        ensure_before_settlement_deadline(
            settlement_deadline,
            clock.timestamp,
            "rebroadcast the Monero payment to the trusted daemon",
        )?;
        match trusted_daemon.send_raw_transaction(payment.tx_blob).await {
            Ok(()) => {
                tracing::info!(
                    event = "payment_trusted_daemon_rebroadcast_accepted",
                    payment.txid = payment.txid,
                    "trusted Monero daemon accepted the exact stored transaction"
                );
            }
            Err(error) => {
                let error_chain = crate::logging::render_error(&error);
                tracing::warn!(
                    event = "payment_trusted_daemon_rebroadcast_failed",
                    payment.txid = payment.txid,
                    error = error_chain,
                    "trusted Monero daemon rejected or failed the exact stored transaction; continuing remote propagation"
                );
            }
        }
    }

    ensure!(
        rebroadcast_daemons.len() == config.monero.rebroadcast_daemon_urls.len(),
        "remote Monero relay client count differs from configuration"
    );
    let mut accepted = 0usize;
    let mut first_accepted_url = None;
    let mut failures = Vec::new();
    tracing::info!(
        event = "payment_rebroadcast_started",
        payment.txid = payment.txid,
        monero.relay_tip = payment.relay_tip,
        monero.current_tip = current_tip,
        provider.count = rebroadcast_daemons.len(),
        "offering exact stored Monero transaction to propagation daemons"
    );
    for (index, (url, daemon)) in config
        .monero
        .rebroadcast_daemon_urls
        .iter()
        .zip(rebroadcast_daemons)
        .enumerate()
    {
        // The trusted-daemon and state checks above can take long enough to
        // cross the immutable EVM deadline. Fail closed at every outbound
        // propagation boundary rather than relying only on the loop-level
        // check in `confirm_payment`.
        let clock = contract.latest_clock().await?;
        ensure_before_settlement_deadline(
            settlement_deadline,
            clock.timestamp,
            "rebroadcast the Monero payment",
        )?;
        match daemon.send_raw_transaction(payment.tx_blob).await {
            Ok(()) => {
                accepted += 1;
                first_accepted_url.get_or_insert(url.as_str());
                tracing::debug!(
                    event = "payment_rebroadcast_provider_accepted",
                    payment.txid = payment.txid,
                    provider.index = index,
                    provider.host = url.host_str().unwrap_or("unknown"),
                    "propagation daemon accepted exact stored transaction"
                );
            }
            Err(error) => {
                let error_chain = crate::logging::render_error(&error);
                tracing::warn!(
                    event = "payment_rebroadcast_provider_failed",
                    payment.txid = payment.txid,
                    provider.index = index,
                    provider.host = url.host_str().unwrap_or("unknown"),
                    error = error_chain,
                    "propagation daemon rejected or failed exact stored transaction"
                );
                failures.push(format!("provider {index}: {error:#}"));
            }
        }
    }
    ensure!(
        accepted != 0,
        "every remote Monero relay rejected or failed the stored transaction: {}",
        failures.join("; ")
    );
    if !failures.is_empty() {
        tracing::warn!(
            event = "payment_rebroadcast_partially_completed",
            payment.txid = payment.txid,
            provider.accepted_count = accepted,
            provider.failed_count = failures.len(),
            provider.configured_count = rebroadcast_daemons.len(),
            "stored Monero transaction reached at least one but not every relay"
        );
    } else {
        tracing::info!(
            event = "payment_rebroadcast_completed",
            payment.txid = payment.txid,
            provider.accepted_count = accepted,
            provider.configured_count = rebroadcast_daemons.len(),
            "stored Monero transaction reached every propagation daemon"
        );
    }
    let mut store = open_state(state)?;
    let record = store.state.record_mut(payment.state_key)?;
    record.payment_rebroadcast_daemon = Some(
        first_accepted_url
            .expect("a successful relay recorded its URL")
            .to_owned(),
    );
    record.payment_rebroadcast_tip = Some(current_tip);
    store.save()
}

fn payment_rebroadcast_due(relay_tip: u64, current_tip: u64) -> Result<bool> {
    Ok(current_tip
        >= relay_tip
            .checked_add(crate::PAYMENT_REBROADCAST_DELAY_BLOCKS)
            .context("Monero rebroadcast height overflow")?)
}

pub fn parse_bytes32(value: &str, description: &str) -> Result<[u8; 32]> {
    let digits = value
        .strip_prefix("0x")
        .ok_or_else(|| anyhow::anyhow!("{description} must be 0x-prefixed"))?;
    parse_unprefixed_bytes32(digits, description)
}

fn parse_unprefixed_bytes32(value: &str, description: &str) -> Result<[u8; 32]> {
    let bytes =
        hex::decode(value).map_err(|error| anyhow::anyhow!("decoding {description}: {error}"))?;
    ensure!(bytes.len() == 32, "{description} must be exactly 32 bytes");
    Ok(bytes.try_into().expect("checked bytes32 length"))
}

fn format_bytes32(value: [u8; 32]) -> String {
    format!("0x{}", hex::encode(value))
}

fn read_hex_file(path: &Path, description: &str) -> Result<Vec<u8>> {
    let text = fs::read_to_string(path)
        .with_context(|| format!("reading {description} {}", path.display()))?;
    let digits = text.trim().strip_prefix("0x").unwrap_or(text.trim());
    ensure!(
        !digits.is_empty() && digits.len().is_multiple_of(2),
        "{description} has invalid length"
    );
    hex::decode(digits).with_context(|| format!("decoding {description} {}", path.display()))
}

fn save_live_snapshot(record: &mut crate::state::SwapRecord, live: &crate::LiveSwap) -> Result<()> {
    record.intent_recipient_address = Some(
        String::from_utf8(live.recipient_address.clone())
            .context("intent recipient is not valid UTF-8")?,
    );
    record.intent_eth_principal_wei = Some(live.eth_principal.to_string());
    record.intent_min_payment_height = Some(live.min_payment_height);
    record.intent_randomx_difficulty = Some(live.randomx_difficulty);
    record.intent_auction_end_timestamp = Some(
        u64::try_from(live.auction_end_timestamp)
            .context("intent auction timestamp does not fit host clock")?,
    );
    record.intent_deadline_timestamp = Some(
        u64::try_from(live.deadline_timestamp)
            .context("intent deadline timestamp does not fit host clock")?,
    );
    Ok(())
}

pub(crate) fn ensure_live_matches_snapshot(
    live: &crate::LiveSwap,
    record: &crate::state::SwapRecord,
) -> Result<()> {
    ensure!(
        record.intent_recipient_address.as_deref()
            == Some(std::str::from_utf8(&live.recipient_address)?),
        "live recipient differs from the bid-time intent snapshot"
    );
    ensure!(
        record.intent_eth_principal_wei.as_deref() == Some(&live.eth_principal.to_string()),
        "live principal differs from the bid-time intent snapshot"
    );
    ensure!(
        record.intent_min_payment_height == Some(live.min_payment_height)
            && record.intent_randomx_difficulty == Some(live.randomx_difficulty),
        "live Monero terms differ from the bid-time intent snapshot"
    );
    ensure!(
        record.intent_auction_end_timestamp
            == Some(
                u64::try_from(live.auction_end_timestamp)
                    .context("live auction timestamp does not fit host clock")?
            )
            && record.intent_deadline_timestamp
                == Some(
                    u64::try_from(live.deadline_timestamp)
                        .context("live deadline timestamp does not fit host clock")?
                ),
        "live timestamps differ from the bid-time intent snapshot"
    );
    Ok(())
}

async fn revalidate_award_anchor(
    contract: &ChainjumpContract,
    swap_id: [u8; 32],
    record: &crate::state::SwapRecord,
) -> Result<(u64, LiveSwapSnapshot)> {
    let anchor_number = record
        .award_anchor_block_number
        .context("award state omitted anchor block number")?;
    let anchor_hash = alloy::primitives::B256::from(parse_bytes32(
        record
            .award_anchor_block_hash
            .as_deref()
            .context("award state omitted anchor block hash")?,
        "award anchor block hash",
    )?);
    let recorded_confirmation = record
        .award_confirmation_block
        .context("award state omitted confirmation block")?;
    tracing::debug!(
        event = "award_anchor_revalidation_started",
        anchor.block_number = anchor_number,
        anchor.block_hash = %anchor_hash,
        recorded_confirmation_block = recorded_confirmation,
        confirmations = contract.confirmations(),
        "revalidating durable auction-close/award anchor"
    );
    let confirmation = contract
        .wait_canonical_confirmations(anchor_number, anchor_hash)
        .await?;
    ensure!(
        confirmation == recorded_confirmation,
        "Ethereum confirmation policy changed during an active swap"
    );
    let auction_end = record
        .intent_auction_end_timestamp
        .context("bid state omitted auction timestamp")?;
    let canonical_anchor = contract.block_clock(anchor_number).await?;
    ensure!(
        canonical_anchor.hash == anchor_hash && canonical_anchor.timestamp >= auction_end,
        "award anchor is no longer the canonical auction-closed block"
    );
    let snapshot = contract
        .live_swap_at_canonical_anchor(swap_id, anchor_number, anchor_hash, confirmation)
        .await?;
    tracing::debug!(
        event = "award_anchor_revalidated",
        anchor.block_number = anchor_number,
        anchor.block_hash = %anchor_hash,
        anchor.timestamp = canonical_anchor.timestamp,
        auction_end_timestamp = auction_end,
        confirmation_block = confirmation,
        "durable award anchor remains canonical at configured depth"
    );
    Ok((confirmation, snapshot))
}

#[doc(hidden)]
pub fn ensure_before_settlement_deadline(
    deadline: alloy::primitives::U256,
    now: u64,
    action: &str,
) -> Result<()> {
    let deadline =
        u64::try_from(deadline).context("settlement deadline does not fit host clock")?;
    tracing::debug!(
        event = "settlement_deadline_checked",
        action,
        chain.timestamp = now,
        deadline_timestamp = deadline,
        before_deadline = now < deadline,
        remaining_seconds = deadline.saturating_sub(now),
        "checked exclusive settlement deadline"
    );
    ensure!(
        now < deadline,
        "settlement deadline has been reached; cannot {action}"
    );
    Ok(())
}

fn ensure_payment_deadline_reserve(
    deadline: alloy::primitives::U256,
    now: u64,
    minimum_remaining: u64,
    action: &str,
) -> Result<()> {
    let deadline =
        u64::try_from(deadline).context("settlement deadline does not fit host clock")?;
    let remaining = deadline.checked_sub(now);
    tracing::debug!(
        event = "payment_deadline_reserve_checked",
        action,
        chain.timestamp = now,
        deadline_timestamp = deadline,
        remaining_seconds = ?remaining,
        required_remaining_seconds = minimum_remaining,
        sufficient = remaining.is_some_and(|seconds| seconds >= minimum_remaining),
        "checked pre-payment settlement-time reserve"
    );
    ensure!(
        remaining.is_some_and(|remaining| remaining >= minimum_remaining),
        "fewer than {minimum_remaining} seconds remain before the settlement deadline; cannot {action}"
    );
    Ok(())
}

fn ensure_payment_relay_deadline(
    deadline: alloy::primitives::U256,
    now: u64,
    minimum_remaining: u64,
    relay_may_have_started: bool,
) -> Result<()> {
    if relay_may_have_started {
        // The wallet response may have been lost after broadcast. At this
        // point recovery must assume XMR was sent and reconcile the exact
        // stored transaction while settlement remains possible.
        ensure_before_settlement_deadline(deadline, now, "recover the Monero payment relay")
    } else {
        ensure_payment_deadline_reserve(
            deadline,
            now,
            minimum_remaining,
            "relay the Monero payment",
        )
    }
}

#[cfg(test)]
mod tests {
    use std::{
        io::{Read as _, Write as _},
        net::TcpListener,
        thread,
        time::Duration,
    };

    use super::{
        BidCapacity, TerminalPaymentRecoveryOutcome, apply_verified_payment_inclusion,
        check_observed_payment_proof, discard_uncommitted_payment_reservation_with_wallet,
        durable_confirmed_payment_height, ensure_before_settlement_deadline,
        ensure_fresh_bid_has_creation_anchor, ensure_non_monero_capacity,
        ensure_payment_deadline_reserve, ensure_payment_relay_deadline, parse_bytes32,
        payment_rebroadcast_due, read_hex_file,
        reconcile_alternate_settlement_payment_with_clients,
        reconcile_wallet_payment_reservations_locked, recover_terminal_payment_with_clients,
        relay_alternate_settlement_payment, resume_bidding,
    };
    use crate::{
        Config, ETHEREUM_CHAIN_ID,
        monero::{transaction_blob_id, transaction_blob_key_images},
        rpc::{MoneroDaemon, MoneroWallet},
        state::{ExternalSettlementEvidence, PaymentPhase, StateStore, SwapRecord},
    };
    use alloy::{
        consensus::{SignableTransaction as _, TxEip1559},
        eips::eip2718::Encodable2718 as _,
        primitives::{Address, Bytes, TxKind, U256, keccak256},
        rpc::types::AccessList,
        signers::{SignerSync as _, local::PrivateKeySigner},
    };
    use serde_json::{Value, json};

    const TEST_BOND_BPS: u32 = 1_000;

    fn state_domain(config: &Config) -> crate::config::StateDomain {
        config.state_domain_for_signer(Address::repeat_byte(0x44))
    }

    const RESERVED_KEY_IMAGE: &str =
        "1111111111111111111111111111111111111111111111111111111111111111";
    const ORPHAN_KEY_IMAGE: &str =
        "2222222222222222222222222222222222222222222222222222222222222222";

    fn out_proof() -> String {
        format!("OutProofV2{}", "1".repeat(132))
    }

    fn populate_payment_reservation(record: &mut SwapRecord) {
        record.phase = PaymentPhase::PaymentPrepared;
        record.bid_xmr_amount = Some(42);
        record.intent_recipient_address = Some("A".repeat(95));
        record.intent_eth_principal_wei = Some("1000".into());
        record.intent_min_payment_height = Some(1);
        record.intent_randomx_difficulty = Some(1);
        record.intent_auction_end_timestamp = Some(10);
        record.intent_deadline_timestamp = Some(20);
        record.payment_txid = Some(format!("0x{}", "33".repeat(32)));
        record.payment_tx_metadata = Some("aabb".into());
        record.payment_tx_blob = Some("ccdd".into());
        record.payment_out_proof = Some(out_proof());
        record.payment_input_key_images = vec![RESERVED_KEY_IMAGE.into()];
        record.payment_inputs_reserved = true;
    }

    fn valid_payment_blob() -> String {
        const PREFIX: &str = concat!(
            "0200010200100102030405060708090a0b0c0d0e0f105373b920e949c96b150788a24c",
            "caf02e1a207d1354b218aaf41ec4d8fcaadbbe03000352663c562d51bb25e2e5e4931",
            "689a372d090d4b0abb914c4fe5b54208ef358220000039dca9c06dd993da5bd9b83bb9",
            "0187e0980511ea4d0cce411469c1d1e4702b256c10003fd1fb9b7b6b16e7540c52472",
            "e4a0d060ca0ddcdfaa812d2ceccdf2a33fab659202830101801f40eaaee1ef8723279a2",
            "8b2cf4037b889dad222604678748b53ed0db0db9204039e286d335160c6ff6ea5d8c7c",
            "5d506ae35ccf8f4dde523f3e55a97b716d12866245f97b8446a5aa8e5ce5d536665ce",
            "cdb3d2e0523fc04a7c4296de2c47c9bf06eec0332b78793d66ab6993a41f7b270405",
            "e546fc239af64d9ab7579c550c24a3"
        );
        const BASE: &str = concat!(
            "060000000000000000009eae483c00f083b500000000000000007e9fc9714d532b1eae",
            "9faa2911ab062325b1dca325b0a73a2dba1e9e2385d850c8b58a27b24c4382e9accaa",
            "df42388495af7d93928d6ad80f22d5d4d7426efd51b3b55d4a7abc04ffa4f68b07f2",
            "5130564c217e5876f8d032c805e991846ebb6"
        );
        format!("{PREFIX}{BASE}00")
    }

    fn terminal_payment_state(
        config: &Config,
    ) -> (tempfile::TempDir, StateStore, [u8; 32], String) {
        let directory = tempfile::tempdir().unwrap();
        let state =
            StateStore::initialize(&directory.path().join("state.json"), &state_domain(config))
                .unwrap();
        let swap_id = [0x44; 32];
        let key = format!("0x{}", hex::encode(swap_id));
        let blob = valid_payment_blob();
        let txid = transaction_blob_id(&blob).unwrap();
        let payment_txid = format!("0x{}", hex::encode(txid));
        let key_images = transaction_blob_key_images(&blob).unwrap();
        let mut session = state.session().unwrap();
        let record = session.state.record_mut(&key).unwrap();
        populate_payment_reservation(record);
        record.phase = PaymentPhase::Expired;
        record.payment_txid = Some(payment_txid.clone());
        record.payment_tx_blob = Some(blob);
        record.payment_input_key_images = key_images;
        record.payment_relay_tip = Some(100);
        session.save().unwrap();
        drop(session);
        (directory, state, swap_id, payment_txid)
    }

    fn reservation_state() -> (tempfile::TempDir, StateStore, String) {
        let config: Config = toml::from_str(include_str!("../config/example.toml")).unwrap();
        let directory = tempfile::tempdir().unwrap();
        let state =
            StateStore::initialize(&directory.path().join("state.json"), &state_domain(&config))
                .unwrap();
        let key = format!("0x{}", "44".repeat(32));
        let mut session = state.session().unwrap();
        populate_payment_reservation(session.state.record_mut(&key).unwrap());
        session.save().unwrap();
        drop(session);
        (directory, state, key)
    }

    fn signed_bid(
        config: &Config,
        signer: &PrivateKeySigner,
        swap_id: [u8; 32],
        amount: u64,
    ) -> (String, String) {
        let mut input = keccak256("placeBid(bytes32,uint64)").as_slice()[..4].to_vec();
        input.extend_from_slice(&swap_id);
        input.extend_from_slice(&[0; 24]);
        input.extend_from_slice(&amount.to_be_bytes());
        let transaction = TxEip1559 {
            chain_id: ETHEREUM_CHAIN_ID,
            nonce: 0,
            gas_limit: 500_000,
            max_fee_per_gas: 2,
            max_priority_fee_per_gas: 1,
            to: TxKind::Call(config.ethereum.contract_address.parse().unwrap()),
            value: U256::from(1),
            access_list: AccessList::default(),
            input: Bytes::from(input),
        };
        let signature = signer
            .sign_hash_sync(&transaction.signature_hash())
            .unwrap();
        let signed = transaction.into_signed(signature);
        let mut raw = Vec::new();
        signed.encode_2718(&mut raw);
        (
            format!("{:#x}", keccak256(&raw)),
            format!("0x{}", hex::encode(raw)),
        )
    }

    enum WalletReply {
        Result(Value),
        Error(&'static str),
    }

    struct WalletExpectation {
        method: &'static str,
        key_image: Option<String>,
        reply: WalletReply,
    }

    fn wallet_result(
        method: &'static str,
        key_image: Option<&str>,
        result: Value,
    ) -> WalletExpectation {
        WalletExpectation {
            method,
            key_image: key_image.map(str::to_owned),
            reply: WalletReply::Result(result),
        }
    }

    fn serve_wallet_rpc(
        expectations: Vec<WalletExpectation>,
    ) -> (url::Url, thread::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            for expectation in expectations {
                let (mut stream, _) = listener.accept().unwrap();
                stream
                    .set_read_timeout(Some(Duration::from_secs(5)))
                    .unwrap();
                let mut request = Vec::new();
                let mut buffer = [0_u8; 4096];
                let header_end = loop {
                    let read = stream.read(&mut buffer).unwrap();
                    assert_ne!(read, 0, "wallet client closed before headers");
                    request.extend_from_slice(&buffer[..read]);
                    if let Some(position) =
                        request.windows(4).position(|window| window == b"\r\n\r\n")
                    {
                        break position + 4;
                    }
                };
                let headers = std::str::from_utf8(&request[..header_end]).unwrap();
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
                    assert_ne!(read, 0, "wallet client closed before request body");
                    request.extend_from_slice(&buffer[..read]);
                }
                let body: Value =
                    serde_json::from_slice(&request[header_end..header_end + content_length])
                        .unwrap();
                assert_eq!(body["method"], expectation.method);
                if let Some(key_image) = expectation.key_image {
                    assert_eq!(body["params"]["key_image"], key_image);
                }
                let response = match expectation.reply {
                    WalletReply::Result(result) => json!({
                        "jsonrpc": "2.0",
                        "id": body["id"],
                        "result": result,
                    }),
                    WalletReply::Error(message) => json!({
                        "jsonrpc": "2.0",
                        "id": body["id"],
                        "error": {"code": -1, "message": message},
                    }),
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

    enum DaemonExpectation {
        Endpoint { path: &'static str, response: Value },
        JsonRpc { method: &'static str, result: Value },
    }

    fn daemon_endpoint(path: &'static str, response: Value) -> DaemonExpectation {
        DaemonExpectation::Endpoint { path, response }
    }

    fn daemon_json_rpc(method: &'static str, result: Value) -> DaemonExpectation {
        DaemonExpectation::JsonRpc { method, result }
    }

    fn serve_daemon_rpc(
        expectations: Vec<DaemonExpectation>,
    ) -> (url::Url, thread::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            for expectation in expectations {
                let (mut stream, _) = listener.accept().unwrap();
                stream
                    .set_read_timeout(Some(Duration::from_secs(5)))
                    .unwrap();
                let mut request = Vec::new();
                let mut buffer = [0_u8; 4096];
                let header_end = loop {
                    let read = stream.read(&mut buffer).unwrap();
                    assert_ne!(read, 0, "daemon client closed before headers");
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
                    assert_ne!(read, 0, "daemon client closed before request body");
                    request.extend_from_slice(&buffer[..read]);
                }
                let body: Value =
                    serde_json::from_slice(&request[header_end..header_end + content_length])
                        .unwrap();
                let response = match expectation {
                    DaemonExpectation::Endpoint { path, response } => {
                        assert_eq!(
                            headers.lines().next().unwrap(),
                            format!("POST /{path} HTTP/1.1")
                        );
                        response
                    }
                    DaemonExpectation::JsonRpc { method, result } => {
                        assert_eq!(headers.lines().next().unwrap(), "POST /json_rpc HTTP/1.1");
                        assert_eq!(body["method"], method);
                        json!({
                            "jsonrpc": "2.0",
                            "id": body["id"],
                            "result": result,
                        })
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

    fn daemon_info() -> Value {
        json!({
            "height": 101,
            "target_height": 101,
            "top_block_hash": "77".repeat(32),
            "busy_syncing": false,
            "synchronized": true,
            "mainnet": true,
            "status": "OK",
            "untrusted": false,
        })
    }

    fn daemon_header() -> Value {
        json!({
            "status": "OK",
            "untrusted": false,
            "block_header": {
                "hash": "77".repeat(32),
                "height": 100,
                "major_version": 16,
                "minor_version": 16,
                "timestamp": 1,
                "prev_hash": "66".repeat(32),
                "nonce": 0,
                "miner_tx_hash": "55".repeat(32),
                "num_txes": 0,
                "orphan_status": false,
                "pow_hash": "",
                "wide_difficulty": "1",
            },
        })
    }

    fn daemon_transaction_absent(payment_txid: &str) -> Value {
        json!({
            "status": "OK",
            "untrusted": false,
            "missed_tx": [payment_txid.trim_start_matches("0x")],
            "txs": [],
        })
    }

    fn daemon_transaction_confirmed(payment_txid: &str, height: u64) -> Value {
        json!({
            "status": "OK",
            "untrusted": false,
            "missed_tx": [],
            "txs": [{
                "tx_hash": payment_txid.trim_start_matches("0x"),
                "block_height": height,
                "in_pool": false,
                "double_spend_seen": false,
            }],
        })
    }

    fn daemon_transaction_in_pool(payment_txid: &str) -> Value {
        json!({
            "status": "OK",
            "untrusted": false,
            "missed_tx": [],
            "txs": [{
                "tx_hash": payment_txid.trim_start_matches("0x"),
                "in_pool": true,
                "double_spend_seen": false,
            }],
        })
    }

    fn trusted_daemon_expectations(payment_observation: Value) -> Vec<DaemonExpectation> {
        vec![
            daemon_endpoint("get_info", daemon_info()),
            daemon_json_rpc("get_block_header_by_height", daemon_header()),
            daemon_endpoint("get_transactions", payment_observation),
        ]
    }

    fn relay_daemon_expectations(payment_observation: Value) -> Vec<DaemonExpectation> {
        vec![
            daemon_endpoint("get_info", daemon_info()),
            daemon_endpoint("get_transactions", payment_observation),
        ]
    }

    #[tokio::test]
    async fn terminal_payment_abandonment_requires_the_exact_durable_txid() {
        let config: Config = toml::from_str(include_str!("../config/example.toml")).unwrap();
        let (_directory, state, swap_id, _payment_txid) = terminal_payment_state(&config);
        let daemon = MoneroDaemon::new("http://127.0.0.1:1".parse().unwrap()).unwrap();
        let wallet = MoneroWallet::new("http://127.0.0.1:1".parse().unwrap(), None).unwrap();

        let error = recover_terminal_payment_with_clients(
            &config,
            &daemon,
            &[],
            &wallet,
            &state,
            swap_id,
            Some([0x99; 32]),
            true,
        )
        .await
        .unwrap_err();

        assert!(
            error
                .to_string()
                .contains("differs from the durable payment")
        );
        let session = state.session().unwrap();
        let record = session
            .state
            .record(&format!("0x{}", hex::encode(swap_id)))
            .unwrap()
            .unwrap();
        assert!(record.payment_inputs_reserved);
    }

    #[tokio::test]
    async fn terminal_payment_recovery_records_trusted_confirmation() {
        let config: Config = toml::from_str(include_str!("../config/example.toml")).unwrap();
        let (_directory, state, swap_id, payment_txid) = terminal_payment_state(&config);
        let (daemon_url, daemon_server) = serve_daemon_rpc(trusted_daemon_expectations(
            daemon_transaction_confirmed(&payment_txid, 99),
        ));
        let daemon = MoneroDaemon::new(daemon_url).unwrap();
        let wallet = MoneroWallet::new("http://127.0.0.1:1".parse().unwrap(), None).unwrap();

        let report = recover_terminal_payment_with_clients(
            &config,
            &daemon,
            &[],
            &wallet,
            &state,
            swap_id,
            None,
            false,
        )
        .await
        .unwrap();

        assert_eq!(report.outcome, TerminalPaymentRecoveryOutcome::Confirmed);
        assert_eq!(report.payment_height, Some(99));
        assert!(report.payment_inputs_released);
        assert!(report.new_bidding_allowed);
        let session = state.session().unwrap();
        let record = session
            .state
            .record(&format!("0x{}", hex::encode(swap_id)))
            .unwrap()
            .unwrap();
        assert_eq!(record.phase, PaymentPhase::Expired);
        assert_eq!(record.payment_height, Some(99));
        assert!(!record.payment_inputs_reserved);
        daemon_server.join().unwrap();
    }

    #[tokio::test]
    async fn terminal_payment_recovery_retains_trusted_mempool_payment() {
        let config: Config = toml::from_str(include_str!("../config/example.toml")).unwrap();
        let (_directory, state, swap_id, payment_txid) = terminal_payment_state(&config);
        let (daemon_url, daemon_server) = serve_daemon_rpc(trusted_daemon_expectations(
            daemon_transaction_in_pool(&payment_txid),
        ));
        let daemon = MoneroDaemon::new(daemon_url).unwrap();
        let wallet = MoneroWallet::new("http://127.0.0.1:1".parse().unwrap(), None).unwrap();

        let report = recover_terminal_payment_with_clients(
            &config,
            &daemon,
            &[],
            &wallet,
            &state,
            swap_id,
            None,
            false,
        )
        .await
        .unwrap();

        assert_eq!(report.outcome, TerminalPaymentRecoveryOutcome::InMempool);
        assert!(!report.payment_inputs_released);
        assert!(!report.new_bidding_allowed);
        assert!(
            state
                .session()
                .unwrap()
                .state
                .record(&format!("0x{}", hex::encode(swap_id)))
                .unwrap()
                .unwrap()
                .payment_inputs_reserved
        );
        daemon_server.join().unwrap();
    }

    #[tokio::test]
    async fn terminal_payment_recovery_retains_unanimously_absent_payment_by_default() {
        let config: Config = toml::from_str(include_str!("../config/example.toml")).unwrap();
        let (_directory, state, swap_id, payment_txid) = terminal_payment_state(&config);
        let (daemon_url, daemon_server) = serve_daemon_rpc(trusted_daemon_expectations(
            daemon_transaction_absent(&payment_txid),
        ));
        let mut relay_servers = Vec::new();
        let mut relays = Vec::new();
        for _ in &config.monero.rebroadcast_daemon_urls {
            let (url, server) = serve_daemon_rpc(relay_daemon_expectations(
                daemon_transaction_absent(&payment_txid),
            ));
            relays.push(MoneroDaemon::new(url).unwrap());
            relay_servers.push(server);
        }
        let daemon = MoneroDaemon::new(daemon_url).unwrap();
        let wallet = MoneroWallet::new("http://127.0.0.1:1".parse().unwrap(), None).unwrap();

        let report = recover_terminal_payment_with_clients(
            &config, &daemon, &relays, &wallet, &state, swap_id, None, false,
        )
        .await
        .unwrap();

        assert_eq!(
            report.outcome,
            TerminalPaymentRecoveryOutcome::AbsentReservationRetained
        );
        assert_eq!(report.relay_daemon_count_checked, relays.len());
        assert!(!report.payment_inputs_released);
        assert!(!report.new_bidding_allowed);
        let session = state.session().unwrap();
        let record = session
            .state
            .record(&format!("0x{}", hex::encode(swap_id)))
            .unwrap()
            .unwrap();
        assert!(record.payment_inputs_reserved);
        daemon_server.join().unwrap();
        for server in relay_servers {
            server.join().unwrap();
        }
    }

    #[tokio::test]
    async fn terminal_payment_recovery_treats_a_relay_sighting_as_a_retention_veto() {
        let config: Config = toml::from_str(include_str!("../config/example.toml")).unwrap();
        let (_directory, state, swap_id, payment_txid) = terminal_payment_state(&config);
        let (daemon_url, daemon_server) = serve_daemon_rpc(trusted_daemon_expectations(
            daemon_transaction_absent(&payment_txid),
        ));
        let relay_observations = [
            daemon_transaction_in_pool(&payment_txid),
            daemon_transaction_absent(&payment_txid),
        ];
        let mut relay_servers = Vec::new();
        let mut relays = Vec::new();
        for observation in relay_observations {
            let (url, server) = serve_daemon_rpc(relay_daemon_expectations(observation));
            relays.push(MoneroDaemon::new(url).unwrap());
            relay_servers.push(server);
        }
        let daemon = MoneroDaemon::new(daemon_url).unwrap();
        let wallet = MoneroWallet::new("http://127.0.0.1:1".parse().unwrap(), None).unwrap();

        let report = recover_terminal_payment_with_clients(
            &config, &daemon, &relays, &wallet, &state, swap_id, None, false,
        )
        .await
        .unwrap();

        assert_eq!(report.outcome, TerminalPaymentRecoveryOutcome::SeenByRelay);
        assert_eq!(report.relay_daemon_count_checked, relays.len());
        assert!(!report.payment_inputs_released);
        assert!(!report.new_bidding_allowed);
        assert!(
            state
                .session()
                .unwrap()
                .state
                .record(&format!("0x{}", hex::encode(swap_id)))
                .unwrap()
                .unwrap()
                .payment_inputs_reserved
        );
        daemon_server.join().unwrap();
        for server in relay_servers {
            server.join().unwrap();
        }
    }

    #[tokio::test]
    async fn operator_authorized_terminal_payment_abandonment_is_wallet_first() {
        let config: Config = toml::from_str(include_str!("../config/example.toml")).unwrap();
        let (_directory, state, swap_id, payment_txid) = terminal_payment_state(&config);
        let key_image = transaction_blob_key_images(&valid_payment_blob())
            .unwrap()
            .remove(0);
        let mut trusted_expectations =
            trusted_daemon_expectations(daemon_transaction_absent(&payment_txid));
        trusted_expectations.push(daemon_endpoint(
            "is_key_image_spent",
            json!({
                "status": "OK",
                "untrusted": false,
                "spent_status": [0],
            }),
        ));
        trusted_expectations.push(daemon_endpoint(
            "get_transactions",
            daemon_transaction_absent(&payment_txid),
        ));
        let (daemon_url, daemon_server) = serve_daemon_rpc(trusted_expectations);
        let mut relay_servers = Vec::new();
        let mut relays = Vec::new();
        for _ in &config.monero.rebroadcast_daemon_urls {
            let (url, server) = serve_daemon_rpc(relay_daemon_expectations(
                daemon_transaction_absent(&payment_txid),
            ));
            relays.push(MoneroDaemon::new(url).unwrap());
            relay_servers.push(server);
        }
        let (wallet_url, wallet_server) = serve_wallet_rpc(vec![
            wallet_result("thaw", Some(&key_image), json!({})),
            wallet_result("frozen", Some(&key_image), json!({"frozen": false})),
            wallet_result("store", None, json!({})),
        ]);
        let daemon = MoneroDaemon::new(daemon_url).unwrap();
        let wallet = MoneroWallet::new(wallet_url, None).unwrap();

        let report = recover_terminal_payment_with_clients(
            &config,
            &daemon,
            &relays,
            &wallet,
            &state,
            swap_id,
            Some(parse_bytes32(&payment_txid, "payment txid").unwrap()),
            true,
        )
        .await
        .unwrap();

        assert_eq!(report.outcome, TerminalPaymentRecoveryOutcome::Abandoned);
        assert!(report.payment_inputs_released);
        assert!(report.delayed_rebroadcast_risk_acknowledged);
        assert!(report.new_bidding_allowed);
        let session = state.session().unwrap();
        let record = session
            .state
            .record(&format!("0x{}", hex::encode(swap_id)))
            .unwrap()
            .unwrap();
        assert_eq!(record.payment_height, None);
        assert!(!record.payment_inputs_reserved);
        daemon_server.join().unwrap();
        wallet_server.join().unwrap();
        for server in relay_servers {
            server.join().unwrap();
        }
    }

    #[test]
    fn non_monero_capacity_reserves_prover_funds_for_every_unfinished_swap() {
        let config: Config = toml::from_str(include_str!("../config/example.toml")).unwrap();
        let directory = tempfile::tempdir().unwrap();
        let store =
            StateStore::initialize(&directory.path().join("state.json"), &state_domain(&config))
                .unwrap();
        let mut state = store.session().unwrap().state.clone();
        let other = state.record_mut(&format!("0x{}", "22".repeat(32))).unwrap();
        other.phase = PaymentPhase::BidConfirmed;
        other.bid_xmr_amount = Some(1);

        let cap = config
            .proof
            .maximum_total_cost_wei()
            .unwrap()
            .checked_mul(crate::MAX_PROOF_REQUEST_ATTEMPTS as u128)
            .unwrap();
        let cushion = config.proof.requester_balance_cushion_wei().unwrap();
        let two_reservations = cushion.checked_add(cap.checked_mul(2).unwrap()).unwrap();
        let current_key = format!("0x{}", "11".repeat(32));
        assert!(
            ensure_non_monero_capacity(
                &config,
                &state,
                &current_key,
                TEST_BOND_BPS,
                BidCapacity {
                    current_bond: U256::ZERO,
                    bidder_balance: U256::MAX,
                    requester_balance_wei: two_reservations - 1,
                },
            )
            .is_err()
        );
        ensure_non_monero_capacity(
            &config,
            &state,
            &current_key,
            TEST_BOND_BPS,
            BidCapacity {
                current_bond: U256::ZERO,
                bidder_balance: U256::MAX,
                requester_balance_wei: two_reservations,
            },
        )
        .unwrap();

        state
            .record_mut(&format!("0x{}", "22".repeat(32)))
            .unwrap()
            .phase = PaymentPhase::ProofReady;
        ensure_non_monero_capacity(
            &config,
            &state,
            &current_key,
            TEST_BOND_BPS,
            BidCapacity {
                current_bond: U256::ZERO,
                bidder_balance: U256::MAX,
                requester_balance_wei: cushion.checked_add(cap).unwrap(),
            },
        )
        .unwrap();

        assert!(
            ensure_non_monero_capacity(
                &config,
                &state,
                &current_key,
                TEST_BOND_BPS,
                BidCapacity {
                    current_bond: U256::ZERO,
                    bidder_balance: U256::MAX,
                    requester_balance_wei: cushion.checked_add(cap).unwrap() - 1,
                },
            )
            .is_err()
        );
    }

    #[test]
    fn bytes32_is_exact_and_prefixed() {
        assert_eq!(
            parse_bytes32(&format!("0x{}", "11".repeat(32)), "value").unwrap(),
            [0x11; 32]
        );
        assert!(parse_bytes32(&"11".repeat(32), "value").is_err());
        assert!(parse_bytes32("0x11", "value").is_err());
    }

    #[test]
    fn post_payment_work_stops_only_at_the_actual_settlement_deadline() {
        ensure_before_settlement_deadline(U256::from(101), 100, "continue").unwrap();
        assert!(ensure_before_settlement_deadline(U256::from(101), 101, "continue").is_err());
        assert!(ensure_before_settlement_deadline(U256::from(101), 102, "continue").is_err());
    }

    #[test]
    fn xmr_payment_requires_the_configured_deadline_reserve() {
        ensure_payment_deadline_reserve(U256::from(1_000), 400, 600, "pay").unwrap();
        assert!(ensure_payment_deadline_reserve(U256::from(1_000), 401, 600, "pay").is_err());
        assert!(ensure_payment_deadline_reserve(U256::from(1_000), 1_001, 600, "pay").is_err());

        ensure_payment_relay_deadline(U256::from(1_000), 400, 600, false).unwrap();
        assert!(ensure_payment_relay_deadline(U256::from(1_000), 401, 600, false).is_err());
        ensure_payment_relay_deadline(U256::from(1_000), 999, 600, true).unwrap();
        assert!(ensure_payment_relay_deadline(U256::from(1_000), 1_000, 600, true).is_err());
    }

    #[test]
    fn loss_acknowledgement_requires_an_exact_recorded_loss() {
        let mut config: Config = toml::from_str(include_str!("../config/example.toml")).unwrap();
        let directory = tempfile::tempdir().unwrap();
        config.storage.state_file = directory.path().join("state.json");

        let state =
            StateStore::initialize(&config.storage.state_file, &state_domain(&config)).unwrap();
        let error = resume_bidding(&state, [0x11; 32]).unwrap_err();
        assert!(
            error
                .to_string()
                .contains("no confirmed bond loss is recorded")
        );
    }

    #[test]
    fn proof_hex_file_is_strict() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("proof.hex");
        std::fs::write(&path, "0x4388a21c\n").unwrap();
        assert_eq!(
            read_hex_file(&path, "proof").unwrap(),
            [0x43, 0x88, 0xa2, 0x1c]
        );
        std::fs::write(&path, "0x123").unwrap();
        assert!(read_hex_file(&path, "proof").is_err());
    }

    #[test]
    fn rebroadcast_occurs_at_exactly_two_observed_blocks() {
        assert!(!payment_rebroadcast_due(100, 101).unwrap());
        assert!(payment_rebroadcast_due(100, 102).unwrap());
        assert!(payment_rebroadcast_due(100, 103).unwrap());
        assert!(payment_rebroadcast_due(u64::MAX, u64::MAX).is_err());
    }

    #[tokio::test]
    async fn absent_trusted_payment_skips_wallet_proof_verification() {
        let wallet = MoneroWallet::new("http://127.0.0.1:1".parse().unwrap(), None).unwrap();
        let checked = check_observed_payment_proof(
            &wallet,
            None,
            &"33".repeat(32),
            &"A".repeat(95),
            "chainjump:payment:00",
            &out_proof(),
        )
        .await
        .unwrap();
        assert!(checked.is_none());
    }

    #[tokio::test]
    async fn observed_trusted_payment_uses_wallet_proof_verification() {
        let transaction: crate::rpc::DaemonTransaction = serde_json::from_value(json!({
            "tx_hash": "33".repeat(32),
            "in_pool": true,
            "double_spend_seen": false,
        }))
        .unwrap();
        let (url, server) = serve_wallet_rpc(vec![wallet_result(
            "check_tx_proof",
            None,
            json!({
                "good": true,
                "received": 42,
                "in_pool": true,
                "confirmations": 0,
            }),
        )]);
        let wallet = MoneroWallet::new(url, None).unwrap();
        let checked = check_observed_payment_proof(
            &wallet,
            Some(&transaction),
            &"33".repeat(32),
            &"A".repeat(95),
            "chainjump:payment:00",
            &out_proof(),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(checked.received, 42);
        assert!(checked.in_pool);
        assert_eq!(checked.confirmations, 0);
        server.join().unwrap();
    }

    #[tokio::test]
    async fn uncommitted_cleanup_persists_thaw_before_deleting_solver_state() {
        let (directory, state, key) = reservation_state();
        drop(state);
        let config: Config = toml::from_str(include_str!("../config/example.toml")).unwrap();
        let state =
            StateStore::open(&directory.path().join("state.json"), &state_domain(&config)).unwrap();
        let (url, server) = serve_wallet_rpc(vec![
            wallet_result("thaw", Some(RESERVED_KEY_IMAGE), json!({})),
            wallet_result("frozen", Some(RESERVED_KEY_IMAGE), json!({"frozen": false})),
            wallet_result("store", None, json!({})),
        ]);
        let wallet = MoneroWallet::new(url, None).unwrap();
        discard_uncommitted_payment_reservation_with_wallet(&wallet, &state, &key)
            .await
            .unwrap();
        server.join().unwrap();
        assert!(
            state
                .session()
                .unwrap()
                .state
                .record(&key)
                .unwrap()
                .is_none()
        );
    }

    #[tokio::test]
    async fn alternate_settlement_thaws_an_unrelayed_local_payment() {
        let config: Config = toml::from_str(include_str!("../config/example.toml")).unwrap();
        let signer: PrivateKeySigner = format!("0x{}", "01".repeat(32)).parse().unwrap();
        let directory = tempfile::tempdir().unwrap();
        let state = StateStore::initialize(
            &directory.path().join("state.json"),
            &config.state_domain_for_signer(signer.address()),
        )
        .unwrap();
        let swap_id = [0x44; 32];
        let key = format!("0x{}", hex::encode(swap_id));
        let (bid_hash, bid_raw) = signed_bid(&config, &signer, swap_id, 42);
        {
            let mut session = state.session().unwrap();
            let record = session.state.record_mut(&key).unwrap();
            populate_payment_reservation(record);
            record.phase = PaymentPhase::BidBroadcast;
            record.intent_created_block_number = Some(1);
            record.bid_transaction_hash = Some(bid_hash);
            record.bid_raw_transaction = Some(bid_raw);
            record.bid_nonce_consumed = true;
            record
                .advance_external_settlement(ExternalSettlementEvidence {
                    transaction_hash: format!("0x{}", "66".repeat(32)),
                    block_number: 50,
                    block_hash: format!("0x{}", "77".repeat(32)),
                    payment_txid: format!("0x{}", "55".repeat(32)),
                })
                .unwrap();
            session.save().unwrap();
        }

        let (url, server) = serve_wallet_rpc(vec![
            wallet_result("thaw", Some(RESERVED_KEY_IMAGE), json!({})),
            wallet_result("frozen", Some(RESERVED_KEY_IMAGE), json!({"frozen": false})),
            wallet_result("store", None, json!({})),
        ]);
        let wallet = MoneroWallet::new(url, None).unwrap();
        let daemon = MoneroDaemon::new("http://127.0.0.1:1".parse().unwrap()).unwrap();
        assert!(
            reconcile_alternate_settlement_payment_with_clients(
                &config, &daemon, &wallet, &state, swap_id,
            )
            .await
            .unwrap()
        );
        server.join().unwrap();

        let session = state.session().unwrap();
        let record = session.state.record(&key).unwrap().unwrap();
        assert_eq!(record.phase, PaymentPhase::Settled);
        assert!(!record.payment_inputs_reserved);
        assert!(record.has_alternate_external_settlement());
    }

    #[tokio::test]
    async fn alternate_settlement_relay_recovery_uses_the_exact_stored_payment() {
        let expected = format!("0x{}", "33".repeat(32));
        let (url, server) = serve_wallet_rpc(vec![wallet_result(
            "relay_tx",
            None,
            json!({"tx_hash": "33".repeat(32)}),
        )]);
        let wallet = MoneroWallet::new(url, None).unwrap();
        let daemon = MoneroDaemon::new("http://127.0.0.1:1".parse().unwrap()).unwrap();
        let record = SwapRecord {
            payment_tx_metadata: Some("aabb".into()),
            ..SwapRecord::default()
        };

        relay_alternate_settlement_payment(
            &wallet,
            &daemon,
            &record,
            &expected,
            expected.trim_start_matches("0x"),
        )
        .await
        .unwrap();
        server.join().unwrap();
    }

    #[tokio::test]
    async fn failed_wallet_store_retains_logical_reservation_and_refreezes_input() {
        let (_directory, state, key) = reservation_state();
        let (url, server) = serve_wallet_rpc(vec![
            wallet_result("thaw", Some(RESERVED_KEY_IMAGE), json!({})),
            wallet_result("frozen", Some(RESERVED_KEY_IMAGE), json!({"frozen": false})),
            WalletExpectation {
                method: "store",
                key_image: None,
                reply: WalletReply::Error("wallet cache unavailable"),
            },
            wallet_result("frozen", Some(RESERVED_KEY_IMAGE), json!({"frozen": false})),
            wallet_result("freeze", Some(RESERVED_KEY_IMAGE), json!({})),
            wallet_result("frozen", Some(RESERVED_KEY_IMAGE), json!({"frozen": true})),
        ]);
        let wallet = MoneroWallet::new(url, None).unwrap();
        assert!(
            discard_uncommitted_payment_reservation_with_wallet(&wallet, &state, &key)
                .await
                .is_err()
        );
        server.join().unwrap();
        let session = state.session().unwrap();
        let record = session.state.record(&key).unwrap().unwrap();
        assert_eq!(record.phase, PaymentPhase::PaymentPrepared);
        assert!(record.payment_inputs_reserved);
        assert_eq!(
            record.payment_input_key_images,
            vec![RESERVED_KEY_IMAGE.to_owned()]
        );
    }

    #[tokio::test]
    async fn startup_reconciliation_replays_active_freezes_and_persists_orphan_thaw() {
        let (directory, state, key) = reservation_state();
        drop(state);
        let config: Config = toml::from_str(include_str!("../config/example.toml")).unwrap();
        let state =
            StateStore::open(&directory.path().join("state.json"), &state_domain(&config)).unwrap();
        let transfers = json!({"transfers": [
            {"amount": 100, "spent": false, "key_image": RESERVED_KEY_IMAGE, "unlocked": true, "frozen": true},
            {"amount": 200, "spent": false, "key_image": ORPHAN_KEY_IMAGE, "unlocked": true, "frozen": true}
        ]});
        let (url, server) = serve_wallet_rpc(vec![
            wallet_result("incoming_transfers", None, transfers),
            wallet_result("frozen", Some(RESERVED_KEY_IMAGE), json!({"frozen": false})),
            wallet_result("freeze", Some(RESERVED_KEY_IMAGE), json!({})),
            wallet_result("frozen", Some(RESERVED_KEY_IMAGE), json!({"frozen": true})),
            wallet_result("thaw", Some(ORPHAN_KEY_IMAGE), json!({})),
            wallet_result("frozen", Some(ORPHAN_KEY_IMAGE), json!({"frozen": false})),
            wallet_result("store", None, json!({})),
        ]);
        let wallet = MoneroWallet::new(url, None).unwrap();
        reconcile_wallet_payment_reservations_locked(&wallet, &state)
            .await
            .unwrap();
        server.join().unwrap();
        let session = state.session().unwrap();
        let record = session.state.record(&key).unwrap().unwrap();
        assert!(record.payment_inputs_reserved);
        assert_eq!(
            record.payment_input_key_images,
            vec![RESERVED_KEY_IMAGE.to_owned()]
        );
    }

    #[test]
    fn verified_inclusion_releases_only_logical_spent_inputs_without_wallet_io() {
        let mut record = SwapRecord::default();
        populate_payment_reservation(&mut record);
        record.phase = PaymentPhase::PaymentRelayed;
        record.bid_transaction_hash = Some(format!("0x{}", "55".repeat(32)));
        record.bid_raw_transaction = Some("0x01".into());
        record.bid_nonce_consumed = true;
        record.award_anchor_block_number = Some(10);
        record.award_anchor_block_hash = Some(format!("0x{}", "66".repeat(32)));
        record.award_confirmation_block = Some(12);
        record.payment_relay_tip = Some(100);

        apply_verified_payment_inclusion(&mut record, &[RESERVED_KEY_IMAGE.into()], 101).unwrap();
        assert_eq!(record.phase, PaymentPhase::PaymentConfirmed);
        assert_eq!(record.payment_height, Some(101));
        assert!(!record.payment_inputs_reserved);
    }

    #[test]
    fn durable_confirmed_payment_recovery_needs_no_rpc_context() {
        let mut record = SwapRecord {
            phase: PaymentPhase::PaymentRelayed,
            ..SwapRecord::default()
        };
        assert_eq!(durable_confirmed_payment_height(&record).unwrap(), None);

        record.phase = PaymentPhase::PaymentConfirmed;
        record.payment_height = Some(101);
        assert_eq!(
            durable_confirmed_payment_height(&record).unwrap(),
            Some(101)
        );

        record.payment_height = None;
        assert!(durable_confirmed_payment_height(&record).is_err());
    }

    #[test]
    fn manual_entry_cannot_create_a_fresh_unanchored_bid_but_recovery_can_resume() {
        assert!(ensure_fresh_bid_has_creation_anchor(None, None).is_err());
        ensure_fresh_bid_has_creation_anchor(
            None,
            Some((100, alloy::primitives::B256::repeat_byte(0x11))),
        )
        .unwrap();
        ensure_fresh_bid_has_creation_anchor(Some(PaymentPhase::BidBroadcast), None).unwrap();
    }
}
