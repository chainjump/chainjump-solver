//! Continuous, state-driven solver orchestration.

use std::{
    collections::{HashMap, HashSet},
    sync::Arc,
    time::Duration,
};

use alloy::primitives::B256;
use anyhow::{Context, Result, ensure};
use tokio::{task::JoinSet, time::sleep};

use crate::{
    Config, ETHEREUM_BLOCK_SECONDS,
    artifacts::ArtifactPaths,
    clients::ProcessClients,
    config::format_xmr,
    ethereum::{ChainjumpContract, SignedTransaction, SwapTerminalEvent, SwapTerminalOutcome},
    monero::QualifyingWorkPending,
    operation::acquire_ethereum_operation,
    proof::ProofService,
    state::{
        BondLoss, BondLossReason, ExternalSettlementEvidence, PaymentPhase, SharedStagePending,
        StateSession, StateStore, SwapRecord,
    },
    workflow::{
        AuctionNotAwarded, AuctionPending, build_witness, confirm_award, confirm_payment,
        discard_uncommitted_payment_reservation, ensure_live_matches_snapshot,
        expire_swap_with_bond_loss, expire_swap_with_payment_release, parse_bytes32, place_bid,
        place_bid_with_quote, reconcile_wallet_payment_reservations, relay_payment, settle, status,
    },
};

const MAXIMUM_INTENT_SCAN_BLOCKS: u64 = 2_000;
const MINIMUM_INITIAL_INTENT_LOOKBACK_BLOCKS: u64 = 64;

#[derive(Clone, Copy)]
struct IntentCandidate {
    swap_id: [u8; 32],
    creation_block: u64,
    creation_block_hash: B256,
    auction_end_timestamp: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum NextAction {
    DetermineBid,
    DiscardReservation,
    ResumeBid,
    ConfirmAward,
    RelayPayment,
    ConfirmPayment,
    BuildWitness,
    Prove,
    Settle,
    Complete,
    Expired,
}

/// Discover intents forever and run a bounded set of nonterminal swaps.
/// Committed work is never pruned and remains resumable across Ctrl-C/restart.
pub async fn run(config: &Config, proof_service: Arc<dyn ProofService>) -> Result<()> {
    let clients = Arc::new(ProcessClients::new(config).await?);
    let state = Arc::new(StateStore::open(
        &config.storage.state_file,
        &config.state_domain()?,
    )?);
    cleanup_finished_swaps(config, &state)?;
    arm_recovery_after_restart(&state)?;
    report_bond_loss_halt(&state)?;
    let mut workers = JoinSet::new();
    let mut running = HashSet::new();
    let mut task_swaps = HashMap::new();
    let mut shutdown = Box::pin(tokio::signal::ctrl_c());
    let poll = Duration::from_secs(config.pricing.poll_seconds);
    let mut startup_wallet_reconciliation_pending = true;

    loop {
        for swap_id in active_swap_ids(&state)? {
            if running.insert(swap_id) {
                let worker_config = config.clone();
                let worker_clients = Arc::clone(&clients);
                let worker_state = Arc::clone(&state);
                let worker_proof_service = Arc::clone(&proof_service);
                let task = workers.spawn(async move {
                    (
                        swap_id,
                        run_swap(
                            &worker_config,
                            &worker_clients,
                            &worker_state,
                            worker_proof_service.as_ref(),
                            swap_id,
                            None,
                        )
                        .await,
                    )
                });
                task_swaps.insert(task.id(), swap_id);
            }
        }
        if startup_wallet_reconciliation_pending {
            // Existing workers are already running. A slow or unavailable
            // wallet therefore cannot delay proof or settlement recovery for
            // swaps which no longer need it. Fresh discovery remains paused
            // until this best-effort startup attempt finishes, and every fresh
            // bid repeats the same check as a mandatory preflight boundary.
            startup_wallet_reconciliation_pending = false;
            if let Err(error) = reconcile_wallet_payment_reservations(&clients, &state).await {
                eprintln!(
                    "warning: could not reconcile persisted Monero output freezes at startup: {error:#}; existing swap recovery is already running and every fresh bid will retry this fail-closed boundary"
                );
            }
        }
        let available = config
            .policy
            .maximum_concurrent_swaps
            .saturating_sub(running.len());
        if available != 0 {
            match discover_intents(config, &clients, &state, available).await {
                Ok(candidates) => {
                    for candidate in candidates {
                        if running.insert(candidate.swap_id) {
                            let worker_config = config.clone();
                            let worker_clients = Arc::clone(&clients);
                            let worker_state = Arc::clone(&state);
                            let worker_proof_service = Arc::clone(&proof_service);
                            let swap_id = candidate.swap_id;
                            let task = workers.spawn(async move {
                                (
                                    swap_id,
                                    run_swap(
                                        &worker_config,
                                        &worker_clients,
                                        &worker_state,
                                        worker_proof_service.as_ref(),
                                        swap_id,
                                        Some(candidate),
                                    )
                                    .await,
                                )
                            });
                            task_swaps.insert(task.id(), swap_id);
                        }
                    }
                }
                Err(error) => eprintln!("intent discovery failed: {error:#}; retrying"),
            }
        }

        tokio::select! {
            _ = &mut shutdown => {
                workers.abort_all();
                while workers.join_next().await.is_some() {}
                return Ok(());
            }
            completed = workers.join_next_with_id(), if !workers.is_empty() => {
                if let Some(completed) = completed {
                    match completed {
                        Ok((task_id, (swap_id, Ok(())))) => {
                            task_swaps.remove(&task_id);
                            running.remove(&swap_id);
                        }
                        Ok((task_id, (swap_id, Err(error)))) => {
                            task_swaps.remove(&task_id);
                            running.remove(&swap_id);
                            let _ = set_recovery_required(&state, swap_id, true);
                            workers.abort_all();
                            while workers.join_next().await.is_some() {}
                            return Err(error).with_context(|| format!(
                                "swap {} worker stopped unexpectedly",
                                format_swap_id(swap_id)
                            ));
                        }
                        Err(error) => {
                            if let Some(swap_id) = task_swaps.remove(&error.id()) {
                                running.remove(&swap_id);
                                let _ = set_recovery_required(&state, swap_id, true);
                            }
                            workers.abort_all();
                            while workers.join_next().await.is_some() {}
                            return Err(error).context("swap worker panicked or was cancelled");
                        }
                    }
                }
            }
            () = sleep(poll) => {}
        }
    }
}

async fn discover_intents(
    config: &Config,
    clients: &ProcessClients,
    state: &StateStore,
    maximum: usize,
) -> Result<Vec<IntentCandidate>> {
    clients.ensure_new_exposure_provider_agreement().await?;
    let contract = &clients.ethereum;
    let clock = contract.latest_clock().await?;
    if clock.number < config.ethereum.deployment_block {
        return Ok(Vec::new());
    }
    let known = {
        let store = open_state(state)?;
        store.state.swaps.keys().cloned().collect::<HashSet<_>>()
    };
    let deployment = &clients.deployment;
    let (from, to) =
        intent_scan_range(config, clock.number, u64::from(deployment.auction_seconds))?;
    let events = contract.intent_events(from, to).await?;

    // Observations remain transient. A hard restart simply scans the bounded
    // open-auction tail again; only a signed bid becomes durable state.
    let mut creation_blocks = HashMap::new();
    let mut candidates = Vec::new();
    let mut selected_ids = HashSet::new();
    for event in events {
        let key = format_swap_id(event.swap_id);
        if known.contains(&key) || !selected_ids.insert(key) {
            continue;
        }
        let creation = match creation_blocks.get(&event.block_number).cloned() {
            Some(creation) => creation,
            None => {
                let creation = contract.block_clock(event.block_number).await?;
                creation_blocks.insert(event.block_number, creation.clone());
                creation
            }
        };
        ensure!(
            creation.hash == event.block_hash,
            "intent creation log block is no longer canonical"
        );
        let auction_end = creation
            .timestamp
            .checked_add(u64::from(deployment.auction_seconds))
            .context("intent auction timestamp overflow")?;
        if clock.timestamp >= auction_end {
            continue;
        }
        candidates.push(IntentCandidate {
            swap_id: event.swap_id,
            creation_block: event.block_number,
            creation_block_hash: event.block_hash,
            auction_end_timestamp: auction_end,
        });
        if candidates.len() == maximum {
            break;
        }
    }
    Ok(candidates)
}

fn intent_scan_range(
    config: &Config,
    latest_block: u64,
    auction_seconds: u64,
) -> Result<(u64, u64)> {
    // Only still-open auctions can be newly bid. Starting with a generous
    // mainnet tail finds those immediately instead of replaying years of
    // terminal deployment history; durable state already carries prior bids.
    let auction_blocks = auction_seconds.div_ceil(ETHEREUM_BLOCK_SECONDS);
    let initial_lookback = auction_blocks
        .checked_add(config.ethereum.confirmations)
        .and_then(|blocks| blocks.checked_add(8))
        .context("initial intent lookback overflow")?
        .max(MINIMUM_INITIAL_INTENT_LOOKBACK_BLOCKS);
    ensure!(
        initial_lookback <= MAXIMUM_INTENT_SCAN_BLOCKS,
        "contract auction duration exceeds the bounded intent scan window"
    );
    let from = latest_block
        .saturating_sub(initial_lookback)
        .max(config.ethereum.deployment_block);
    Ok((from, latest_block))
}

async fn run_swap(
    config: &Config,
    clients: &ProcessClients,
    state: &StateStore,
    proof_service: &dyn ProofService,
    swap_id: [u8; 32],
    candidate: Option<IntentCandidate>,
) -> Result<()> {
    let artifacts = ArtifactPaths::new(config, swap_id);
    let retry_delay = Duration::from_secs(config.pricing.poll_seconds);
    let mut last_phase = None;
    let mut last_error = None;

    loop {
        let current = status(state, swap_id)?;
        if last_phase != Some(current.phase) {
            eprintln!(
                "swap {} phase: {:?}",
                format_swap_id(swap_id),
                current.phase
            );
            last_phase = Some(current.phase);
            last_error = None;
        }

        // New intent discovery, payment preparation, and the final pre-bid
        // signing boundary retain the strict all-provider view. Once the bid
        // bytes are durable, liveness protects both the bond and any relayed
        // XMR: every remaining phase reads from the freshest provider cohort.
        let in_progress_clients = if uses_freshest_provider_view(current.phase) {
            match clients.for_in_progress_swap().await {
                Ok(clients) => Some(clients),
                Err(error) => {
                    set_recovery_required(state, swap_id, true)?;
                    let rendered = format!("selecting freshest Ethereum provider: {error:#}");
                    if last_error.as_deref() != Some(rendered.as_str()) {
                        eprintln!(
                            "swap {} phase {:?} failed: {rendered}; retrying",
                            format_swap_id(swap_id),
                            current.phase
                        );
                        last_error = Some(rendered);
                    }
                    sleep(retry_delay).await;
                    continue;
                }
            }
        } else {
            None
        };
        let clients = in_progress_clients.as_ref().unwrap_or(clients);

        let (operation, exit_on_success) = match next_action(current.phase) {
            NextAction::DetermineBid => (
                determine_and_place_bid(config, clients, state, proof_service, swap_id, candidate)
                    .await,
                false,
            ),
            NextAction::DiscardReservation => (
                discard_uncommitted_payment_reservation(clients, state, &format_swap_id(swap_id))
                    .await,
                true,
            ),
            NextAction::ResumeBid => match current.bid_xmr_amount {
                Some(bid) => (
                    place_bid(config, clients, state, swap_id, bid)
                        .await
                        .map(|_| ()),
                    false,
                ),
                None => (
                    Err(anyhow::anyhow!("signed bid state omitted amount")),
                    false,
                ),
            },
            NextAction::ConfirmAward => (
                confirm_award(clients, state, swap_id).await.map(|_| ()),
                false,
            ),
            NextAction::RelayPayment => (
                relay_payment(config, clients, state, swap_id)
                    .await
                    .map(|_| ()),
                false,
            ),
            NextAction::ConfirmPayment => (
                confirm_payment(config, clients, state, swap_id)
                    .await
                    .map(|_| ()),
                false,
            ),
            NextAction::BuildWitness => (
                build_witness(config, clients, state, swap_id, &artifacts.witness)
                    .await
                    .map(|_| ()),
                false,
            ),
            NextAction::Prove => (
                proof_service
                    .advance_proof(
                        config,
                        clients,
                        state,
                        swap_id,
                        &artifacts.sdk_proof,
                        &artifacts.evm_proof,
                    )
                    .await
                    .map(|_| ()),
                false,
            ),
            NextAction::Settle => (settle(clients, state, swap_id).await.map(|_| ()), false),
            NextAction::Complete | NextAction::Expired => (
                finalize_terminal_swap(config, clients, state, proof_service, swap_id).await,
                true,
            ),
        };

        if let Err(mut error) = operation {
            if error.downcast_ref::<AuctionNotAwarded>().is_some() {
                if status(state, swap_id)?.known {
                    match expire_swap_with_payment_release(clients, state, swap_id).await {
                        Ok(_) => continue,
                        Err(cleanup_error) => {
                            error = cleanup_error
                                .context("releasing the losing swap's Monero input reservation");
                        }
                    }
                } else {
                    return Ok(());
                }
            }
            if error.downcast_ref::<AuctionPending>().is_some() {
                set_recovery_required(state, swap_id, false)?;
                sleep(retry_delay).await;
                continue;
            }
            if error.downcast_ref::<QualifyingWorkPending>().is_some() {
                set_recovery_required(state, swap_id, false)?;
                sleep(retry_delay).await;
                continue;
            }
            if error.downcast_ref::<SharedStagePending>().is_some() {
                sleep(retry_delay).await;
                continue;
            }
            let phase = status(state, swap_id)?.phase;
            if phase >= PaymentPhase::BidBroadcast
                && !matches!(phase, PaymentPhase::Settled | PaymentPhase::Expired)
            {
                set_recovery_required(state, swap_id, true)?;
                match reconcile_committed_terminal_state(config, clients, state, swap_id).await {
                    Ok(true) => continue,
                    Ok(false) => {}
                    Err(reconciliation_error) => eprintln!(
                        "swap {} could not reconcile terminal state: {reconciliation_error:#}",
                        format_swap_id(swap_id)
                    ),
                }
            }
            let rendered = format!("{error:#}");
            if last_error.as_deref() != Some(rendered.as_str()) {
                eprintln!(
                    "swap {} phase {:?} failed: {rendered}; retrying",
                    format_swap_id(swap_id),
                    phase
                );
                last_error = Some(rendered);
            }
            sleep(retry_delay).await;
        } else {
            if exit_on_success {
                return Ok(());
            }
            set_recovery_required(state, swap_id, false)?;
        }
    }
}

async fn determine_and_place_bid(
    config: &Config,
    clients: &ProcessClients,
    state: &StateStore,
    proof_service: &dyn ProofService,
    swap_id: [u8; 32],
    candidate: Option<IntentCandidate>,
) -> Result<()> {
    let contract = &clients.ethereum;
    let candidate = candidate.context("transient intent omitted its discovery metadata")?;
    // Uncommitted intent state is deliberately not persisted. Use the
    // canonical creation-block timestamp already verified during discovery so
    // an expired/deleted contract record cannot strand this worker before it
    // reaches the auction-end decision.
    let clock = contract.latest_clock().await?;
    validate_transient_candidate_before_live_read(candidate, swap_id, clock.timestamp)?;
    let live = contract.live_swap(swap_id).await?;
    ensure!(
        u64::try_from(live.auction_end_timestamp)
            .context("auction timestamp does not fit host clock")?
            == candidate.auction_end_timestamp,
        "live auction end differs from canonical discovery metadata"
    );
    ensure_bid_admission_open(state)?;
    let quote = clients.prices.quote().await?;
    ensure_bid_admission_open(state)?;
    let bid = quote.bid_xmr_atomic(&config.pricing, live.eth_principal)?;
    ensure!(
        bid > live.best_xmr_amount,
        "fiat-derived bid {bid} does not improve current best {}",
        live.best_xmr_amount
    );
    eprintln!(
        "swap {} bidding {} XMR (KuCoin ETH-USDT bid {}/XMR-USDT ask {}; Kraken ETH/USD bid {}/XMR/USD ask {})",
        format_swap_id(swap_id),
        format_xmr(bid),
        quote.kucoin_eth_usdt_bid,
        quote.kucoin_xmr_usdt_ask,
        quote.kraken_eth_usd_bid,
        quote.kraken_xmr_usd_ask,
    );
    place_bid_with_quote(
        config,
        clients,
        state,
        swap_id,
        bid,
        &quote,
        candidate.creation_block,
        candidate.creation_block_hash,
        proof_service,
    )
    .await
    .map(|_| ())
}

fn validate_transient_candidate_before_live_read(
    candidate: IntentCandidate,
    swap_id: [u8; 32],
    now: u64,
) -> Result<()> {
    ensure!(
        candidate.swap_id == swap_id,
        "transient intent worker has mismatched discovery metadata"
    );
    if now >= candidate.auction_end_timestamp {
        return Err(AuctionNotAwarded.into());
    }
    Ok(())
}

/// Reconcile an errored committed swap against canonical contract state. A
/// finalized deadline with this signer still winning is already an
/// irrecoverable bond loss: `settle` rejects at that boundary even if nobody
/// has called `expire` yet. If the live record has been deleted, terminal and
/// final-bid logs distinguish settlement, an outbid refund, and bond loss.
async fn reconcile_committed_terminal_state(
    config: &Config,
    clients: &ProcessClients,
    state: &StateStore,
    swap_id: [u8; 32],
) -> Result<bool> {
    let key = format_swap_id(swap_id);
    let record = {
        let store = open_state(state)?;
        store
            .state
            .record(&key)?
            .cloned()
            .context("committed swap disappeared from durable state")?
    };
    if record.phase < PaymentPhase::BidBroadcast
        || matches!(record.phase, PaymentPhase::Settled | PaymentPhase::Expired)
    {
        return Ok(false);
    }

    let contract = &clients.ethereum;
    let signer = contract.signer_address()?;
    let clock = contract.latest_clock().await?;
    match contract.live_swap(swap_id).await {
        Ok(live) => {
            ensure_live_matches_snapshot(&live, &record)?;
            let deadline = record
                .intent_deadline_timestamp
                .context("committed swap omitted its deadline snapshot")?;
            if clock.timestamp < deadline {
                return Ok(false);
            }
            // Use one exact block from the selected in-progress provider view
            // as permanent loss evidence rather than its derived clock fields.
            let anchor = contract.block_clock(clock.number).await?;
            if anchor.timestamp < deadline {
                return Ok(false);
            }
            contract
                .wait_canonical_confirmations(anchor.number, anchor.hash)
                .await?;
            let canonical_anchor = contract.block_clock(anchor.number).await?;
            ensure!(
                canonical_anchor.hash == anchor.hash && canonical_anchor.timestamp >= deadline,
                "settlement-deadline evidence is no longer canonical"
            );
            consume_terminal_evm_nonce(state, contract, swap_id, &record).await?;
            match contract.live_swap(swap_id).await {
                Ok(confirmed_live) => {
                    ensure_live_matches_snapshot(&confirmed_live, &record)?;
                    if confirmed_live.best_solver == signer {
                        record_bond_loss(
                            clients,
                            state,
                            swap_id,
                            BondLossReason::SettlementDeadlineReached,
                            anchor.number,
                            anchor.hash,
                            None,
                        )
                        .await?;
                    } else {
                        // The accepted replacement bid refunded this solver's
                        // preflight-approved bidder; no commitment remains.
                        expire_swap_with_payment_release(clients, state, swap_id).await?;
                    }
                    Ok(true)
                }
                Err(_) => {
                    reconcile_terminal_event(
                        config, clients, state, contract, swap_id, &record, signer,
                    )
                    .await
                }
            }
        }
        Err(_) => {
            reconcile_terminal_event(config, clients, state, contract, swap_id, &record, signer)
                .await
        }
    }
}

async fn reconcile_terminal_event(
    config: &Config,
    clients: &ProcessClients,
    state: &StateStore,
    contract: &ChainjumpContract,
    swap_id: [u8; 32],
    record: &SwapRecord,
    signer: alloy::primitives::Address,
) -> Result<bool> {
    let clock = contract.latest_clock().await?;
    let from = record
        .intent_created_block_number
        .unwrap_or(config.ethereum.deployment_block)
        .max(config.ethereum.deployment_block);
    if from > clock.number {
        return Ok(false);
    }
    let Some(event) = contract.terminal_event(swap_id, from, clock.number).await? else {
        return Ok(false);
    };
    contract
        .wait_canonical_confirmations(event.block_number, event.block_hash)
        .await?;
    let confirmed = contract
        .terminal_event(swap_id, event.block_number, event.block_number)
        .await?;
    ensure_terminal_event_confirmed(&event, confirmed.as_ref())?;
    let final_bid = contract
        .last_bid_event(swap_id, from, event.block_number)
        .await?;
    let won_by_this_solver = final_bid.as_ref().is_some_and(|bid| bid.solver == signer);
    consume_terminal_evm_nonce(state, contract, swap_id, record).await?;

    match event.outcome {
        SwapTerminalOutcome::Expired if won_by_this_solver => {
            record_bond_loss(
                clients,
                state,
                swap_id,
                BondLossReason::SwapExpired,
                event.block_number,
                event.block_hash,
                Some(event.transaction_hash),
            )
            .await?;
            Ok(true)
        }
        SwapTerminalOutcome::Expired => {
            expire_swap_with_payment_release(clients, state, swap_id).await?;
            Ok(true)
        }
        SwapTerminalOutcome::Settled { txid } if won_by_this_solver => {
            mark_settled_from_event(state, swap_id, txid, &event)
        }
        SwapTerminalOutcome::Settled { .. } => {
            // This solver had been outbid and its bond refunded before another
            // solver settled. `Expired` is the local no-more-work state.
            expire_swap_with_payment_release(clients, state, swap_id).await?;
            Ok(true)
        }
    }
}

fn ensure_terminal_event_confirmed(
    observed: &SwapTerminalEvent,
    confirmed: Option<&SwapTerminalEvent>,
) -> Result<()> {
    ensure!(
        confirmed == Some(observed),
        "terminal swap event changed or disappeared after confirmation"
    );
    Ok(())
}

/// Consume any persisted EVM transaction before releasing a terminal record.
async fn consume_terminal_evm_nonce(
    state: &StateStore,
    contract: &ChainjumpContract,
    swap_id: [u8; 32],
    record: &SwapRecord,
) -> Result<()> {
    let (description, raw, expected_hash, settlement) =
        if !record.bid_nonce_consumed && record.bid_raw_transaction.is_some() {
            (
                "bid",
                record.bid_raw_transaction.as_deref(),
                record.bid_transaction_hash.as_deref(),
                false,
            )
        } else if !record.settlement_nonce_consumed && record.settlement_raw_transaction.is_some() {
            (
                "settlement",
                record.settlement_raw_transaction.as_deref(),
                record.settlement_transaction_hash.as_deref(),
                true,
            )
        } else {
            return Ok(());
        };
    let raw = raw.with_context(|| format!("unconsumed {description} omitted signed bytes"))?;
    let irreversible = acquire_ethereum_operation().await;
    let transaction = SignedTransaction::from_raw_hex(raw)?;
    let transaction_hash = format!("{:#x}", transaction.hash);
    ensure!(
        expected_hash == Some(transaction_hash.as_str()),
        "unconsumed {description} hash does not match its signed transaction"
    );
    eprintln!(
        "swap {} is terminal with an unconsumed {description}; finalizing EVM nonce {} before releasing recovery",
        format_swap_id(swap_id),
        transaction.nonce
    );
    contract.broadcast(&transaction).await?;
    drop(irreversible);
    contract.wait_confirmed(transaction.hash).await?;
    let mut store = open_state(state)?;
    let current = store.state.record_mut(&format_swap_id(swap_id))?;
    if settlement {
        ensure!(
            current.settlement_transaction_hash == record.settlement_transaction_hash,
            "settlement transaction changed during nonce finalization"
        );
        current.settlement_nonce_consumed = true;
    } else {
        ensure!(
            current.bid_transaction_hash == record.bid_transaction_hash,
            "bid transaction changed during nonce finalization"
        );
        current.bid_nonce_consumed = true;
    }
    store.save()?;
    Ok(())
}

fn mark_settled_from_event(
    state: &StateStore,
    swap_id: [u8; 32],
    txid: [u8; 32],
    event: &SwapTerminalEvent,
) -> Result<bool> {
    ensure!(
        event.outcome == SwapTerminalOutcome::Settled { txid },
        "settlement event outcome does not match its txid"
    );
    let mut store = open_state(state)?;
    let key = format_swap_id(swap_id);
    let record = store.state.record_mut(&key)?;
    let payment_txid = format_swap_id(txid);
    if record.payment_txid.as_deref() != Some(payment_txid.as_str()) {
        return Ok(false);
    }
    let settlement_transaction_hash = format!("{:#x}", event.transaction_hash);
    let evidence = ExternalSettlementEvidence {
        transaction_hash: settlement_transaction_hash.clone(),
        block_number: event.block_number,
        block_hash: format!("{:#x}", event.block_hash),
        payment_txid,
    };

    if record.phase == PaymentPhase::Settled {
        return Ok(match &record.external_settlement_evidence {
            Some(existing) => existing == &evidence,
            None => {
                record.settlement_nonce_consumed
                    && record.settlement_transaction_hash.as_deref()
                        == Some(settlement_transaction_hash.as_str())
            }
        });
    }

    if record.settlement_transaction_hash.as_deref() == Some(settlement_transaction_hash.as_str()) {
        // This exact locally signed transaction produced the event. Its
        // canonical receipt must already have consumed the solver's nonce.
        if record.phase != PaymentPhase::SettlementBroadcast || !record.settlement_nonce_consumed {
            return Ok(false);
        }
        record.advance(PaymentPhase::Settled)?;
    } else {
        // `settle` is permissionless. A different caller's canonical event is
        // authoritative once its txid matches our durable payment and this
        // solver was independently confirmed as the final winner. Never copy
        // that caller's transaction into the local nonce fields.
        record.advance_external_settlement(evidence)?;
    }
    store.save()?;
    Ok(true)
}

async fn record_bond_loss(
    clients: &ProcessClients,
    state: &StateStore,
    swap_id: [u8; 32],
    reason: BondLossReason,
    evidence_block_number: u64,
    evidence_block_hash: alloy::primitives::B256,
    evidence_transaction_hash: Option<alloy::primitives::B256>,
) -> Result<()> {
    let key = format_swap_id(swap_id);
    let loss = BondLoss {
        swap_id: key.clone(),
        reason,
        evidence_block_number,
        evidence_block_hash: format!("{evidence_block_hash:#x}"),
        evidence_transaction_hash: evidence_transaction_hash.map(|hash| format!("{hash:#x}")),
        acknowledged_at_unix_seconds: None,
    };
    expire_swap_with_bond_loss(clients, state, swap_id, loss).await?;
    eprintln!(
        "CRITICAL: confirmed bond loss on {key} ({reason:?} at EVM block {evidence_block_number}); all new bidding is halted pending operator investigation and acknowledgement"
    );
    Ok(())
}

fn report_bond_loss_halt(state: &StateStore) -> Result<()> {
    let store = open_state(state)?;
    if let Some(loss) = store.state.unacknowledged_bond_losses().next() {
        eprintln!(
            "CRITICAL: new bidding remains halted pending acknowledgement of {} confirmed bond loss(es); first: {} ({:?} at EVM block {})",
            store.state.unacknowledged_bond_loss_count(),
            loss.swap_id,
            loss.reason,
            loss.evidence_block_number
        );
    }
    Ok(())
}

fn active_swap_ids(state: &StateStore) -> Result<Vec<[u8; 32]>> {
    let store = open_state(state)?;
    prioritized_active_swap_ids(&store.state)
}

fn prioritized_active_swap_ids(state: &crate::state::SolverState) -> Result<Vec<[u8; 32]>> {
    let mut active = state
        .swaps
        .iter()
        .filter(|(_, record)| {
            !matches!(record.phase, PaymentPhase::Settled | PaymentPhase::Expired)
                || record.proof_submission_pending
                || (!record.bid_nonce_consumed && record.bid_raw_transaction.is_some())
                || (!record.settlement_nonce_consumed
                    && record.settlement_raw_transaction.is_some())
        })
        .map(|(key, record)| {
            let priority = if matches!(record.phase, PaymentPhase::Settled | PaymentPhase::Expired)
            {
                record.intent_deadline_timestamp.unwrap_or(0)
            } else {
                record
                    .intent_deadline_timestamp
                    .with_context(|| format!("committed swap {key} omitted its deadline"))?
            };
            Ok((priority, key))
        })
        .collect::<Result<Vec<_>>>()?;
    active.sort_by(|left, right| left.0.cmp(&right.0).then_with(|| left.1.cmp(right.1)));
    // The configured limit bounds only fresh exposure. Every durable record
    // must run even after the operator lowers it: an interrupted pre-bid
    // reservation owns wallet cleanup, while a committed record may own an
    // EVM/prover operation. Omitting either can block every other worker.
    active
        .into_iter()
        .map(|(_, key)| parse_state_swap_id(key))
        .collect()
}

/// Finish deterministic cleanup left between the durable terminal transition
/// and a prior process exit. Records with an unconsumed EVM nonce or unresolved
/// prover invocation are left for a recovery worker.
fn cleanup_finished_swaps(config: &Config, state: &StateStore) -> Result<()> {
    let finished = {
        let store = open_state(state)?;
        store
            .state
            .swaps
            .iter()
            .filter(|(_, record)| {
                matches!(record.phase, PaymentPhase::Settled | PaymentPhase::Expired)
                    && !record.payment_inputs_reserved
                    && !record.proof_submission_pending
                    && (record.bid_raw_transaction.is_none() || record.bid_nonce_consumed)
                    && (record.settlement_raw_transaction.is_none()
                        || record.settlement_nonce_consumed)
            })
            .map(|(swap_id, _)| parse_state_swap_id(swap_id))
            .collect::<Result<Vec<_>>>()?
    };
    for swap_id in finished {
        remove_finished_swap(config, state, swap_id)?;
    }
    Ok(())
}

async fn finalize_terminal_swap(
    config: &Config,
    clients: &ProcessClients,
    state: &StateStore,
    proof_service: &dyn ProofService,
    swap_id: [u8; 32],
) -> Result<()> {
    loop {
        let record = {
            let store = open_state(state)?;
            store
                .state
                .record(&format_swap_id(swap_id))?
                .cloned()
                .context("terminal swap disappeared from durable state")?
        };
        ensure!(
            matches!(record.phase, PaymentPhase::Settled | PaymentPhase::Expired),
            "terminal cleanup was requested for a nonterminal swap"
        );
        let has_unconsumed_nonce = (!record.bid_nonce_consumed
            && record.bid_raw_transaction.is_some())
            || (!record.settlement_nonce_consumed && record.settlement_raw_transaction.is_some());
        if !has_unconsumed_nonce {
            break;
        }
        consume_terminal_evm_nonce(state, &clients.ethereum, swap_id, &record).await?;
    }
    // Settlement may have used candidate A while replacement B still had a
    // lost response. Keep the terminal record—and therefore the dedicated
    // requester nonce reservation—until B is discovered, its nonce advances,
    // or its signed request window expires. Never replay B after settlement.
    while open_state(state)?
        .state
        .record(&format_swap_id(swap_id))?
        .is_some_and(|record| record.proof_submission_pending)
    {
        if proof_service
            .resolve_terminal_submission(config, clients, state, swap_id)
            .await?
        {
            break;
        }
        sleep(Duration::from_secs(2)).await;
    }
    if open_state(state)?
        .state
        .record(&format_swap_id(swap_id))?
        .is_some_and(|record| record.payment_inputs_reserved)
    {
        eprintln!(
            "CRITICAL: terminal swap {} retains inputs for a possibly relayed, unconfirmed Monero transaction; state is preserved and new bidding remains halted",
            format_swap_id(swap_id)
        );
        return Ok(());
    }
    remove_finished_swap(config, state, swap_id)
}

fn remove_finished_swap(config: &Config, state: &StateStore, swap_id: [u8; 32]) -> Result<()> {
    let artifacts = ArtifactPaths::new(config, swap_id);
    let proof_request_ids = {
        let store = open_state(state)?;
        store
            .state
            .record(&format_swap_id(swap_id))?
            .context("completed swap has no local state")?
            .proof_request_candidates
            .iter()
            .map(|candidate| parse_bytes32(&candidate.request_id, "proof request candidate ID"))
            .collect::<Result<Vec<_>>>()?
    };
    if let Err(error) = artifacts.remove(&proof_request_ids) {
        eprintln!(
            "warning: could not remove artifacts for completed swap {}: {error:#}",
            format_swap_id(swap_id)
        );
    }
    forget_terminal_swap(state, swap_id)
}

fn ensure_bid_admission_open(state: &StateStore) -> Result<()> {
    let store = open_state(state)?;
    store.state.ensure_new_bid_allowed()
}

fn arm_recovery_after_restart(state: &StateStore) -> Result<()> {
    let mut store = open_state(state)?;
    let mut changed = false;
    for record in store.state.swaps.values_mut() {
        if should_arm_recovery_after_restart(record) {
            record.recovery_required = true;
            changed = true;
        }
    }
    if changed {
        store.save()?;
    }
    Ok(())
}

fn should_arm_recovery_after_restart(record: &SwapRecord) -> bool {
    !matches!(record.phase, PaymentPhase::Settled | PaymentPhase::Expired)
        && (matches!(
            record.phase,
            PaymentPhase::BidBroadcast
                | PaymentPhase::ProofSubmitting
                | PaymentPhase::SettlementBroadcast
        ) || record.proof_submission_pending)
        && !record.recovery_required
}

fn set_recovery_required(state: &StateStore, swap_id: [u8; 32], required: bool) -> Result<()> {
    let mut store = open_state(state)?;
    let key = format_swap_id(swap_id);
    let Some(record) = store.state.swaps.get_mut(&key) else {
        // A completed worker may already have removed its terminal record.
        return Ok(());
    };
    let permitted = record.phase >= PaymentPhase::BidBroadcast
        && !matches!(record.phase, PaymentPhase::Settled | PaymentPhase::Expired);
    let next = required && permitted;
    if record.recovery_required != next {
        record.recovery_required = next;
        store.save()?;
    }
    Ok(())
}

fn forget_terminal_swap(state: &StateStore, swap_id: [u8; 32]) -> Result<()> {
    let key = format_swap_id(swap_id);
    let mut store = open_state(state)?;
    let Some(record) = store.state.swaps.get(&key) else {
        return Ok(());
    };
    ensure!(
        matches!(record.phase, PaymentPhase::Settled | PaymentPhase::Expired),
        "refusing to remove a nonterminal swap"
    );
    ensure!(
        (record.bid_raw_transaction.is_none() || record.bid_nonce_consumed)
            && (record.settlement_raw_transaction.is_none() || record.settlement_nonce_consumed),
        "refusing to remove a terminal swap with an unconsumed EVM nonce"
    );
    ensure!(
        !record.payment_inputs_reserved,
        "refusing to remove a terminal swap with reserved Monero inputs"
    );
    ensure!(
        !record.proof_submission_pending,
        "refusing to remove a terminal swap with an unresolved proof submission"
    );
    store.state.swaps.remove(&key);
    store.save()
}

fn open_state(state: &StateStore) -> Result<StateSession<'_>> {
    state.session()
}

const fn next_action(phase: PaymentPhase) -> NextAction {
    match phase {
        PaymentPhase::Observed => NextAction::DetermineBid,
        PaymentPhase::PaymentPreparing | PaymentPhase::PaymentPrepared => {
            NextAction::DiscardReservation
        }
        PaymentPhase::BidBroadcast => NextAction::ResumeBid,
        PaymentPhase::BidConfirmed => NextAction::ConfirmAward,
        PaymentPhase::Awarded => NextAction::RelayPayment,
        PaymentPhase::PaymentRelayed => NextAction::ConfirmPayment,
        PaymentPhase::PaymentConfirmed => NextAction::BuildWitness,
        PaymentPhase::WitnessBuilt
        | PaymentPhase::ProofSubmitting
        | PaymentPhase::ProofRequested => NextAction::Prove,
        PaymentPhase::ProofReady | PaymentPhase::SettlementBroadcast => NextAction::Settle,
        PaymentPhase::Settled => NextAction::Complete,
        PaymentPhase::Expired => NextAction::Expired,
    }
}

fn uses_freshest_provider_view(phase: PaymentPhase) -> bool {
    phase >= PaymentPhase::BidBroadcast
}

fn format_swap_id(swap_id: [u8; 32]) -> String {
    format!("0x{}", hex::encode(swap_id))
}

fn parse_state_swap_id(value: &str) -> Result<[u8; 32]> {
    let bytes = hex::decode(value.strip_prefix("0x").context("state swap ID lacks 0x")?)
        .context("decoding state swap ID")?;
    bytes
        .try_into()
        .map_err(|_| anyhow::anyhow!("state swap ID is not 32 bytes"))
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use alloy::{
        consensus::{SignableTransaction as _, TxEip1559},
        eips::eip2718::Encodable2718 as _,
        primitives::{Address, B256, Bytes, TxKind, U256, keccak256},
        rpc::types::AccessList,
        signers::{SignerSync as _, local::PrivateKeySigner},
    };

    use super::{
        ArtifactPaths, IntentCandidate, NextAction, active_swap_ids, arm_recovery_after_restart,
        cleanup_finished_swaps, ensure_terminal_event_confirmed, forget_terminal_swap,
        format_swap_id, intent_scan_range, mark_settled_from_event, next_action,
        prioritized_active_swap_ids, should_arm_recovery_after_restart,
        uses_freshest_provider_view, validate_transient_candidate_before_live_read,
    };
    use crate::{
        Config, ETHEREUM_CHAIN_ID, SP1_GROTH16_SELECTOR,
        ethereum::{SwapTerminalEvent, SwapTerminalOutcome},
        state::{
            PaymentPhase, ProofRequestCandidate, ProofSubmissionAttempt, ProofSubmissionStatus,
            SharedStage, StateStore, SwapRecord,
        },
    };

    const TEST_SWAP: [u8; 32] = [0x21; 32];
    const TEST_PAYMENT: [u8; 32] = [0x31; 32];

    fn config() -> Config {
        toml::from_str(include_str!("../config/example.toml")).unwrap()
    }

    fn state_domain(config: &Config) -> crate::config::StateDomain {
        config.state_domain_for_signer(Address::repeat_byte(0x44))
    }

    fn test_signer() -> PrivateKeySigner {
        format!("0x{}", "01".repeat(32)).parse().unwrap()
    }

    fn signed_transaction(
        config: &Config,
        signer: &PrivateKeySigner,
        nonce: u64,
        value: U256,
        input: Vec<u8>,
    ) -> (String, String) {
        let transaction = TxEip1559 {
            chain_id: ETHEREUM_CHAIN_ID,
            nonce,
            gas_limit: 500_000,
            max_fee_per_gas: 2,
            max_priority_fee_per_gas: 1,
            to: TxKind::Call(config.ethereum.contract_address.parse().unwrap()),
            value,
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
        signed_transaction(config, signer, 0, U256::from(1), input)
    }

    fn signed_settlement(
        config: &Config,
        signer: &PrivateKeySigner,
        swap_id: [u8; 32],
        txid: [u8; 32],
    ) -> (String, String) {
        let mut input = keccak256("settle(bytes32,bytes32,bytes)").as_slice()[..4].to_vec();
        input.extend_from_slice(&swap_id);
        input.extend_from_slice(&txid);
        input.extend_from_slice(&U256::from(96).to_be_bytes::<32>());
        input.extend_from_slice(&U256::from(4).to_be_bytes::<32>());
        input.extend_from_slice(&SP1_GROTH16_SELECTOR);
        input.extend_from_slice(&[0; 28]);
        signed_transaction(config, signer, 1, U256::ZERO, input)
    }

    fn proof_attempt(status: ProofSubmissionStatus) -> ProofSubmissionAttempt {
        ProofSubmissionAttempt {
            requester_nonce: 7,
            started_at: 100,
            deadline: 200,
            base_fee_wei: 0,
            maximum_price_per_pgu_wei: 1,
            signed_request: signed_proof_request("stdins/external-settlement"),
            status,
            last_sent_at: matches!(
                status,
                ProofSubmissionStatus::Ambiguous | ProofSubmissionStatus::Confirmed
            )
            .then_some(100),
        }
    }

    fn install_committed_record(
        state: &StateStore,
        config: &Config,
        signer: &PrivateKeySigner,
        phase: PaymentPhase,
    ) -> Option<(String, String)> {
        let key = format_swap_id(TEST_SWAP);
        let payment = format_swap_id(TEST_PAYMENT);
        let (bid_hash, bid_raw) = signed_bid(config, signer, TEST_SWAP, 42);
        let mut session = state.session().unwrap();
        let record = session.state.record_mut(&key).unwrap();
        record.phase = phase;
        record.recovery_required = true;
        record.intent_created_block_number = Some(1);
        record.bid_xmr_amount = Some(42);
        record.intent_recipient_address = Some("A".repeat(95));
        record.intent_eth_principal_wei = Some("1000".into());
        record.intent_min_payment_height = Some(1);
        record.intent_randomx_difficulty = Some(1);
        record.intent_auction_end_timestamp = Some(10);
        record.intent_deadline_timestamp = Some(1_000);
        record.bid_transaction_hash = Some(bid_hash);
        record.bid_raw_transaction = Some(bid_raw);
        record.bid_nonce_consumed = true;
        record.award_anchor_block_number = Some(10);
        record.award_anchor_block_hash = Some(format!("{:#x}", B256::repeat_byte(0x41)));
        record.award_confirmation_block = Some(12);
        record.payment_txid = Some(payment);
        record.payment_tx_metadata = Some("aabb".into());
        record.payment_tx_blob = Some("ccdd".into());
        record.payment_out_proof = Some(format!("OutProofV2{}", "1".repeat(132)));
        record.payment_input_key_images = vec!["51".repeat(32)];
        record.payment_inputs_reserved = false;
        record.payment_relay_tip = Some(20);
        record.payment_height = Some(21);
        record.witness_path = Some("external-settlement.witness".into());
        record.witness_sha256 = Some("61".repeat(32));
        record.proof_stdin_uri = Some("stdins/external-settlement".into());

        if phase == PaymentPhase::ProofSubmitting {
            record.proof_submission_attempts =
                vec![proof_attempt(ProofSubmissionStatus::Ambiguous)];
            record.proof_submission_pending = true;
        } else {
            record.proof_submission_attempts =
                vec![proof_attempt(ProofSubmissionStatus::Confirmed)];
            record.proof_request_candidates = vec![ProofRequestCandidate {
                request_id: format_swap_id([0x71; 32]),
                requester_nonce: 7,
                created_at: 100,
                deadline: 200,
                locally_rejected: false,
                artifact_retry_count: 0,
                artifact_next_retry_at: None,
                malformed_artifact_sha256: None,
                malformed_artifact_observations: 0,
            }];
            record.proof_request_id = Some(format_swap_id([0x71; 32]));
            record.sdk_proof_path = Some("external-settlement.proof".into());
            record.evm_proof_path = Some("external-settlement.evm-proof.hex".into());
        }

        let local_settlement = if phase == PaymentPhase::SettlementBroadcast {
            let transaction = signed_settlement(config, signer, TEST_SWAP, TEST_PAYMENT);
            record.settlement_transaction_hash = Some(transaction.0.clone());
            record.settlement_raw_transaction = Some(transaction.1.clone());
            record.settlement_nonce_consumed = true;
            Some(transaction)
        } else {
            None
        };
        session.save().unwrap();
        local_settlement
    }

    fn settlement_event(txid: [u8; 32], transaction_byte: u8) -> SwapTerminalEvent {
        SwapTerminalEvent {
            outcome: SwapTerminalOutcome::Settled { txid },
            block_number: 50,
            block_hash: B256::repeat_byte(0x81),
            transaction_hash: B256::repeat_byte(transaction_byte),
        }
    }

    fn signed_proof_request(stdin_uri: &str) -> String {
        crate::proof_wire::signed_test_request(stdin_uri, 32, 65)
    }

    fn add_terminal_proof_tombstone(state: &StateStore, swap_id: [u8; 32]) {
        let key = format_swap_id(swap_id);
        let mut store = state.session().unwrap();
        let record = store.state.record_mut(&key).unwrap();
        record.phase = PaymentPhase::Expired;
        record.proof_stdin_uri = Some("stdins/terminal".into());
        record.proof_submission_attempts = vec![ProofSubmissionAttempt {
            requester_nonce: 7,
            started_at: 100,
            deadline: 200,
            base_fee_wei: 1,
            maximum_price_per_pgu_wei: 1,
            signed_request: signed_proof_request("stdins/terminal"),
            status: ProofSubmissionStatus::Ambiguous,
            last_sent_at: Some(100),
        }];
        record.proof_submission_pending = true;
        store.save().unwrap();
    }

    #[test]
    fn every_phase_maps_to_one_automatic_action() {
        assert_eq!(
            next_action(PaymentPhase::Observed),
            NextAction::DetermineBid
        );
        assert_eq!(
            next_action(PaymentPhase::BidBroadcast),
            NextAction::ResumeBid
        );
        assert_eq!(
            next_action(PaymentPhase::BidConfirmed),
            NextAction::ConfirmAward
        );
        assert_eq!(next_action(PaymentPhase::Awarded), NextAction::RelayPayment);
        assert_eq!(
            next_action(PaymentPhase::PaymentPreparing),
            NextAction::DiscardReservation
        );
        assert_eq!(
            next_action(PaymentPhase::PaymentPrepared),
            NextAction::DiscardReservation
        );
        assert_eq!(
            next_action(PaymentPhase::PaymentRelayed),
            NextAction::ConfirmPayment
        );
        assert_eq!(
            next_action(PaymentPhase::PaymentConfirmed),
            NextAction::BuildWitness
        );
        assert_eq!(next_action(PaymentPhase::WitnessBuilt), NextAction::Prove);
        assert_eq!(
            next_action(PaymentPhase::ProofSubmitting),
            NextAction::Prove
        );
        assert_eq!(next_action(PaymentPhase::ProofRequested), NextAction::Prove);
        assert_eq!(next_action(PaymentPhase::ProofReady), NextAction::Settle);
        assert_eq!(
            next_action(PaymentPhase::SettlementBroadcast),
            NextAction::Settle
        );
        assert_eq!(next_action(PaymentPhase::Settled), NextAction::Complete);
        assert_eq!(next_action(PaymentPhase::Expired), NextAction::Expired);
    }

    #[test]
    fn every_post_bid_phase_uses_the_freshest_provider_view() {
        for phase in [
            PaymentPhase::Observed,
            PaymentPhase::PaymentPreparing,
            PaymentPhase::PaymentPrepared,
        ] {
            assert!(!uses_freshest_provider_view(phase), "{phase:?}");
        }
        for phase in [
            PaymentPhase::BidBroadcast,
            PaymentPhase::BidConfirmed,
            PaymentPhase::Awarded,
            PaymentPhase::PaymentRelayed,
            PaymentPhase::PaymentConfirmed,
            PaymentPhase::WitnessBuilt,
            PaymentPhase::ProofSubmitting,
            PaymentPhase::ProofRequested,
            PaymentPhase::ProofReady,
            PaymentPhase::SettlementBroadcast,
            PaymentPhase::Settled,
            PaymentPhase::Expired,
        ] {
            assert!(uses_freshest_provider_view(phase), "{phase:?}");
        }
    }

    #[test]
    fn restart_arms_only_nonterminal_ambiguous_operation_boundaries() {
        for phase in [
            PaymentPhase::BidBroadcast,
            PaymentPhase::ProofSubmitting,
            PaymentPhase::SettlementBroadcast,
        ] {
            assert!(should_arm_recovery_after_restart(&SwapRecord {
                phase,
                ..SwapRecord::default()
            }));
        }
        for phase in [
            PaymentPhase::BidConfirmed,
            PaymentPhase::Awarded,
            PaymentPhase::PaymentRelayed,
            PaymentPhase::PaymentConfirmed,
            PaymentPhase::WitnessBuilt,
            PaymentPhase::ProofRequested,
            PaymentPhase::ProofReady,
            PaymentPhase::Settled,
            PaymentPhase::Expired,
        ] {
            assert!(!should_arm_recovery_after_restart(&SwapRecord {
                phase,
                ..SwapRecord::default()
            }));
        }
        assert!(should_arm_recovery_after_restart(&SwapRecord {
            phase: PaymentPhase::WitnessBuilt,
            proof_submission_pending: true,
            ..SwapRecord::default()
        }));
        assert!(!should_arm_recovery_after_restart(&SwapRecord {
            phase: PaymentPhase::Expired,
            proof_submission_pending: true,
            ..SwapRecord::default()
        }));
        assert!(!should_arm_recovery_after_restart(&SwapRecord {
            phase: PaymentPhase::ProofSubmitting,
            recovery_required: true,
            ..SwapRecord::default()
        }));
    }

    #[test]
    fn artifact_paths_are_derived_from_state_location_and_swap() {
        let config = config();
        let paths = ArtifactPaths::new(&config, [0xab; 32]);
        let name = "ab".repeat(32);
        assert_eq!(
            paths.witness,
            PathBuf::from(format!("state/solver-state.json.artifacts/{name}.witness"))
        );
        assert_eq!(
            paths.sdk_proof,
            PathBuf::from(format!("state/solver-state.json.artifacts/{name}.proof"))
        );
        assert_eq!(
            paths.evm_proof,
            PathBuf::from(format!(
                "state/solver-state.json.artifacts/{name}.evm-proof.hex"
            ))
        );
    }

    #[test]
    fn discovery_rescans_the_live_auction_tail() {
        let config = config();
        assert_eq!(intent_scan_range(&config, 1_000, 60).unwrap(), (936, 1_000));
    }

    #[test]
    fn expired_uncommitted_candidate_finishes_without_reading_deleted_live_state() {
        let candidate = IntentCandidate {
            swap_id: [0x01; 32],
            creation_block: 100,
            creation_block_hash: B256::repeat_byte(0x22),
            auction_end_timestamp: 1_000,
        };
        validate_transient_candidate_before_live_read(candidate, candidate.swap_id, 999).unwrap();
        let error =
            validate_transient_candidate_before_live_read(candidate, candidate.swap_id, 1_000)
                .unwrap_err();
        assert!(error.downcast_ref::<super::AuctionNotAwarded>().is_some());
        assert!(validate_transient_candidate_before_live_read(candidate, [0x02; 32], 999).is_err());
    }

    #[test]
    fn worker_limit_prioritizes_committed_swaps_by_deadline() {
        let config = config();
        let directory = tempfile::tempdir().unwrap();
        let store =
            StateStore::open(&directory.path().join("state.json"), &state_domain(&config)).unwrap();
        let mut state = store.session().unwrap().state.clone();

        let later = format_swap_id([0x02; 32]);
        let record = state.record_mut(&later).unwrap();
        record.phase = PaymentPhase::BidConfirmed;
        record.intent_deadline_timestamp = Some(200);
        let earlier = format_swap_id([0x03; 32]);
        let record = state.record_mut(&earlier).unwrap();
        record.phase = PaymentPhase::PaymentConfirmed;
        record.intent_deadline_timestamp = Some(100);

        assert_eq!(
            prioritized_active_swap_ids(&state).unwrap(),
            vec![[0x03; 32], [0x02; 32]]
        );
    }

    #[test]
    fn awarded_relay_outranks_uncommitted_cleanup_without_omitting_its_worker() {
        let config = config();
        let directory = tempfile::tempdir().unwrap();
        let store =
            StateStore::open(&directory.path().join("state.json"), &state_domain(&config)).unwrap();
        let mut state = store.session().unwrap().state.clone();

        let earlier = format_swap_id([0x04; 32]);
        let record = state.record_mut(&earlier).unwrap();
        record.phase = PaymentPhase::Awarded;
        record.intent_deadline_timestamp = Some(100);

        let operation_owner = format_swap_id([0x05; 32]);
        let record = state.record_mut(&operation_owner).unwrap();
        record.phase = PaymentPhase::PaymentPrepared;
        record.intent_deadline_timestamp = Some(200);
        state
            .ensure_shared_stage_turn(&earlier, SharedStage::MoneroWallet)
            .unwrap();
        assert!(
            state
                .ensure_shared_stage_turn(&operation_owner, SharedStage::MoneroWallet)
                .is_err()
        );
        assert_eq!(
            prioritized_active_swap_ids(&state).unwrap(),
            vec![[0x04; 32], [0x05; 32]]
        );
    }

    #[test]
    fn terminal_proof_tombstone_keeps_its_worker_and_survives_startup_cleanup() {
        let mut config = config();
        let directory = tempfile::tempdir().unwrap();
        config.storage.state_file = directory.path().join("state.json");
        let state = StateStore::open(&config.storage.state_file, &state_domain(&config)).unwrap();
        let swap_id = [0x06; 32];
        add_terminal_proof_tombstone(&state, swap_id);

        assert_eq!(active_swap_ids(&state).unwrap(), vec![swap_id]);
        cleanup_finished_swaps(&config, &state).unwrap();
        assert!(
            state
                .session()
                .unwrap()
                .state
                .record(&format_swap_id(swap_id))
                .unwrap()
                .is_some()
        );
        assert!(forget_terminal_swap(&state, swap_id).is_err());
    }

    #[test]
    fn restart_does_not_apply_a_recovery_hold_to_terminal_proof_resolution() {
        let mut config = config();
        let directory = tempfile::tempdir().unwrap();
        config.storage.state_file = directory.path().join("state.json");
        let state = StateStore::open(&config.storage.state_file, &state_domain(&config)).unwrap();
        let swap_id = [0x07; 32];
        add_terminal_proof_tombstone(&state, swap_id);

        arm_recovery_after_restart(&state).unwrap();
        let session = state.session().unwrap();
        let record = session
            .state
            .record(&format_swap_id(swap_id))
            .unwrap()
            .unwrap();
        assert!(!record.recovery_required);
        assert!(record.proof_submission_pending);
    }

    #[test]
    fn resolved_terminal_tombstone_becomes_cleanup_eligible() {
        let mut config = config();
        let directory = tempfile::tempdir().unwrap();
        config.storage.state_file = directory.path().join("state.json");
        let state = StateStore::open(&config.storage.state_file, &state_domain(&config)).unwrap();
        let swap_id = [0x08; 32];
        add_terminal_proof_tombstone(&state, swap_id);
        {
            let mut session = state.session().unwrap();
            session
                .state
                .record_mut(&format_swap_id(swap_id))
                .unwrap()
                .proof_submission_pending = false;
            session.save().unwrap();
        }

        cleanup_finished_swaps(&config, &state).unwrap();
        assert!(
            state
                .session()
                .unwrap()
                .state
                .record(&format_swap_id(swap_id))
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn external_settlement_before_proof_download_is_terminal_and_retains_ambiguity() {
        let config = config();
        let signer = test_signer();
        let directory = tempfile::tempdir().unwrap();
        let state = StateStore::open(
            &directory.path().join("state.json"),
            &config.state_domain_for_signer(signer.address()),
        )
        .unwrap();
        install_committed_record(&state, &config, &signer, PaymentPhase::ProofSubmitting);
        let event = settlement_event(TEST_PAYMENT, 0x91);

        assert!(mark_settled_from_event(&state, TEST_SWAP, TEST_PAYMENT, &event).unwrap());
        let session = state.session().unwrap();
        let record = session
            .state
            .record(&format_swap_id(TEST_SWAP))
            .unwrap()
            .unwrap();
        assert_eq!(record.phase, PaymentPhase::Settled);
        assert!(!record.recovery_required);
        assert!(record.proof_request_id.is_none());
        assert!(record.proof_submission_pending);
        assert!(record.settlement_raw_transaction.is_none());
        assert_eq!(
            record.external_settlement_evidence.as_ref().unwrap(),
            &crate::state::ExternalSettlementEvidence {
                transaction_hash: format!("{:#x}", event.transaction_hash),
                block_number: event.block_number,
                block_hash: format!("{:#x}", event.block_hash),
                payment_txid: format_swap_id(TEST_PAYMENT),
            }
        );
        drop(session);
        assert_eq!(active_swap_ids(&state).unwrap(), vec![TEST_SWAP]);
    }

    #[test]
    fn external_settlement_before_local_signing_does_not_create_local_transaction_state() {
        let config = config();
        let signer = test_signer();
        let directory = tempfile::tempdir().unwrap();
        let state = StateStore::open(
            &directory.path().join("state.json"),
            &config.state_domain_for_signer(signer.address()),
        )
        .unwrap();
        install_committed_record(&state, &config, &signer, PaymentPhase::ProofReady);
        let event = settlement_event(TEST_PAYMENT, 0x92);

        assert!(mark_settled_from_event(&state, TEST_SWAP, TEST_PAYMENT, &event).unwrap());
        let session = state.session().unwrap();
        let record = session
            .state
            .record(&format_swap_id(TEST_SWAP))
            .unwrap()
            .unwrap();
        assert_eq!(record.phase, PaymentPhase::Settled);
        assert!(record.external_settlement_evidence.is_some());
        assert!(record.settlement_transaction_hash.is_none());
        assert!(record.settlement_raw_transaction.is_none());
        assert!(!record.settlement_nonce_consumed);
    }

    #[test]
    fn external_settlement_after_local_signing_preserves_consumed_local_nonce_state() {
        let config = config();
        let signer = test_signer();
        let directory = tempfile::tempdir().unwrap();
        let state = StateStore::open(
            &directory.path().join("state.json"),
            &config.state_domain_for_signer(signer.address()),
        )
        .unwrap();
        let local =
            install_committed_record(&state, &config, &signer, PaymentPhase::SettlementBroadcast)
                .unwrap();
        let event = settlement_event(TEST_PAYMENT, 0x93);
        assert_ne!(local.0, format!("{:#x}", event.transaction_hash));

        assert!(mark_settled_from_event(&state, TEST_SWAP, TEST_PAYMENT, &event).unwrap());
        let session = state.session().unwrap();
        let record = session
            .state
            .record(&format_swap_id(TEST_SWAP))
            .unwrap()
            .unwrap();
        assert_eq!(record.phase, PaymentPhase::Settled);
        assert_eq!(
            record.settlement_transaction_hash.as_deref(),
            Some(local.0.as_str())
        );
        assert_eq!(
            record.settlement_raw_transaction.as_deref(),
            Some(local.1.as_str())
        );
        assert!(record.settlement_nonce_consumed);
        assert_eq!(
            record
                .external_settlement_evidence
                .as_ref()
                .unwrap()
                .transaction_hash,
            format!("{:#x}", event.transaction_hash)
        );
    }

    #[test]
    fn external_settlement_cannot_hide_an_unconsumed_local_settlement_nonce() {
        let config = config();
        let signer = test_signer();
        let directory = tempfile::tempdir().unwrap();
        let state = StateStore::open(
            &directory.path().join("state.json"),
            &config.state_domain_for_signer(signer.address()),
        )
        .unwrap();
        install_committed_record(&state, &config, &signer, PaymentPhase::SettlementBroadcast);
        {
            let mut session = state.session().unwrap();
            session
                .state
                .record_mut(&format_swap_id(TEST_SWAP))
                .unwrap()
                .settlement_nonce_consumed = false;
            session.save().unwrap();
        }
        let event = settlement_event(TEST_PAYMENT, 0x98);

        assert!(mark_settled_from_event(&state, TEST_SWAP, TEST_PAYMENT, &event).is_err());
        let session = state.session().unwrap();
        let record = session
            .state
            .record(&format_swap_id(TEST_SWAP))
            .unwrap()
            .unwrap();
        assert_eq!(record.phase, PaymentPhase::SettlementBroadcast);
        assert!(!record.settlement_nonce_consumed);
        assert!(record.external_settlement_evidence.is_none());
    }

    #[test]
    fn local_settlement_event_keeps_the_local_origin() {
        let config = config();
        let signer = test_signer();
        let directory = tempfile::tempdir().unwrap();
        let state = StateStore::open(
            &directory.path().join("state.json"),
            &config.state_domain_for_signer(signer.address()),
        )
        .unwrap();
        let local =
            install_committed_record(&state, &config, &signer, PaymentPhase::SettlementBroadcast)
                .unwrap();
        let mut event = settlement_event(TEST_PAYMENT, 0x94);
        event.transaction_hash = local.0.parse().unwrap();

        assert!(mark_settled_from_event(&state, TEST_SWAP, TEST_PAYMENT, &event).unwrap());
        let session = state.session().unwrap();
        let record = session
            .state
            .record(&format_swap_id(TEST_SWAP))
            .unwrap()
            .unwrap();
        assert_eq!(record.phase, PaymentPhase::Settled);
        assert!(record.external_settlement_evidence.is_none());
        assert!(record.settlement_nonce_consumed);
    }

    #[test]
    fn externally_settled_state_reopens_without_rearming_recovery() {
        let mut config = config();
        let signer = test_signer();
        let domain = config.state_domain_for_signer(signer.address());
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("state.json");
        config.storage.state_file = path.clone();
        let state = StateStore::open(&path, &domain).unwrap();
        install_committed_record(&state, &config, &signer, PaymentPhase::ProofReady);
        let event = settlement_event(TEST_PAYMENT, 0x95);
        assert!(mark_settled_from_event(&state, TEST_SWAP, TEST_PAYMENT, &event).unwrap());
        drop(state);

        let reopened = StateStore::open(&path, &domain).unwrap();
        arm_recovery_after_restart(&reopened).unwrap();
        let session = reopened.session().unwrap();
        let record = session
            .state
            .record(&format_swap_id(TEST_SWAP))
            .unwrap()
            .unwrap();
        assert_eq!(record.phase, PaymentPhase::Settled);
        assert!(!record.recovery_required);
        assert_eq!(
            record
                .external_settlement_evidence
                .as_ref()
                .unwrap()
                .transaction_hash,
            format!("{:#x}", event.transaction_hash)
        );
        drop(session);

        cleanup_finished_swaps(&config, &reopened).unwrap();
        assert!(
            reopened
                .session()
                .unwrap()
                .state
                .record(&format_swap_id(TEST_SWAP))
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn settlement_event_with_a_different_payment_txid_is_not_adopted() {
        let config = config();
        let signer = test_signer();
        let directory = tempfile::tempdir().unwrap();
        let state = StateStore::open(
            &directory.path().join("state.json"),
            &config.state_domain_for_signer(signer.address()),
        )
        .unwrap();
        install_committed_record(&state, &config, &signer, PaymentPhase::ProofReady);
        let other_txid = [0xa1; 32];
        let event = settlement_event(other_txid, 0x96);

        assert!(!mark_settled_from_event(&state, TEST_SWAP, other_txid, &event).unwrap());
        let session = state.session().unwrap();
        let record = session
            .state
            .record(&format_swap_id(TEST_SWAP))
            .unwrap()
            .unwrap();
        assert_eq!(record.phase, PaymentPhase::ProofReady);
        assert!(record.external_settlement_evidence.is_none());
    }

    #[test]
    fn terminal_event_must_survive_exact_canonical_refetch() {
        let observed = settlement_event(TEST_PAYMENT, 0x97);
        ensure_terminal_event_confirmed(&observed, Some(&observed)).unwrap();
        assert!(ensure_terminal_event_confirmed(&observed, None).is_err());

        let mut reorged = observed.clone();
        reorged.block_hash = B256::repeat_byte(0xa2);
        assert!(ensure_terminal_event_confirmed(&observed, Some(&reorged)).is_err());

        let mut replaced = observed.clone();
        replaced.transaction_hash = B256::repeat_byte(0xa3);
        assert!(ensure_terminal_event_confirmed(&observed, Some(&replaced)).is_err());
    }
}
