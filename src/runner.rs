//! Continuous, state-driven solver orchestration.

use std::{
    collections::{HashMap, HashSet},
    sync::Arc,
    time::{Duration, Instant},
};

use anyhow::{Context, Result, ensure};
use tokio::{
    task::JoinSet,
    time::{MissedTickBehavior, interval, sleep},
};
use tracing::Instrument as _;

use crate::{
    Config, ETHEREUM_BLOCK_SECONDS,
    admission::{BidAdmissionQueue, BidAdmissionTicket, IntentAdmission, IntentCandidate},
    artifacts::ArtifactPaths,
    clients::ProcessClients,
    config::format_xmr,
    ethereum::{ChainjumpContract, SignedTransaction, SwapTerminalEvent, SwapTerminalOutcome},
    monero::QualifyingWorkPending,
    monero_rpc::SUITABILITY_INTERVAL,
    operation::acquire_ethereum_operation,
    preflight::{validate_immutable_intent_policy, validate_intent_policy},
    pricing::UndersizedIntent,
    proof::ProofService,
    rebalance::maintain_output_inventory,
    state::{
        BondLoss, BondLossReason, ExternalSettlementEvidence, PaymentPhase, SharedStagePending,
        StateSession, StateStore, SwapRecord,
    },
    workflow::{
        AuctionNotAwarded, AuctionPending, build_witness, confirm_award, confirm_payment,
        discard_uncommitted_payment_reservation, ensure_live_matches_snapshot,
        expire_swap_with_bond_loss, expire_swap_with_payment_release, parse_bytes32, place_bid,
        place_bid_with_quote, reconcile_alternate_settlement_payment,
        reconcile_wallet_payment_reservations, relay_payment, settle, status,
    },
};

const MAXIMUM_INTENT_SCAN_BLOCKS: u64 = 2_000;
const MINIMUM_INITIAL_INTENT_LOOKBACK_BLOCKS: u64 = 64;

#[derive(Debug, thiserror::Error)]
#[error("intent rejected for the remainder of its auction: {0}")]
struct PermanentIntentRejection(#[source] anyhow::Error);

#[derive(Debug, Eq, PartialEq)]
enum WorkerExit {
    Complete,
    CandidateDeferred {
        candidate: IntentCandidate,
        retry_after: Option<Instant>,
    },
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
    run_inner(config, proof_service, false).await
}

/// Run with a deployment-harness-only hold after each canonical bid.
///
/// This test instrumentation has no role in the Chainjump protocol or an
/// ordinary solver deployment. The normal [`run`] entry point never enables
/// it, and the hold does not change durable swap state.
#[doc(hidden)]
pub async fn run_with_deployment_test_bid_hold(
    config: &Config,
    proof_service: Arc<dyn ProofService>,
) -> Result<()> {
    run_inner(config, proof_service, true).await
}

async fn run_inner(
    config: &Config,
    proof_service: Arc<dyn ProofService>,
    deployment_test_hold_after_bid: bool,
) -> Result<()> {
    tracing::info!(
        event = "runner_initializing",
        ethereum.provider_count = config.ethereum.secondary_rpc_urls.len() + 1,
        ethereum.confirmations = config.ethereum.confirmations,
        monero.relay_provider_count = config.monero.rebroadcast_daemon_urls.len(),
        concurrency.limit = config.policy.maximum_concurrent_swaps,
        deployment_test.hold_after_bid = deployment_test_hold_after_bid,
        state.path = %config.storage.state_file.display(),
        "autonomous runner is initializing"
    );
    let state = Arc::new(StateStore::open(
        &config.storage.state_file,
        &config.state_domain()?,
    )?);
    let clients = Arc::new(ProcessClients::new(config, &state).await?);
    cleanup_finished_swaps(config, &state)?;
    arm_recovery_after_restart(&state)?;
    report_bond_loss_halt(&state)?;
    report_monero_rpc_halt(&state)?;
    let mut halt_reported_at = Instant::now();
    let mut workers = JoinSet::new();
    let mut running = HashSet::new();
    let mut task_swaps = HashMap::new();
    let mut intent_admission = IntentAdmission::default();
    let bid_admission = BidAdmissionQueue::default();
    let mut shutdown = Box::pin(tokio::signal::ctrl_c());
    let poll = Duration::from_secs(config.pricing.poll_seconds);
    let mut output_maintenance_tick =
        interval(Duration::from_secs(config.monero.payment_poll_seconds));
    output_maintenance_tick.set_missed_tick_behavior(MissedTickBehavior::Delay);
    // `interval` starts ready; startup already performs wallet reconciliation,
    // so schedule the first output split after one normal maintenance period.
    output_maintenance_tick.tick().await;
    let mut monero_suitability_tick = interval(SUITABILITY_INTERVAL);
    monero_suitability_tick.set_missed_tick_behavior(MissedTickBehavior::Delay);
    // Startup performs the first check; subsequent capability probes have
    // their own 15-minute schedule, separate from wallet maintenance.
    monero_suitability_tick.tick().await;
    let mut startup_wallet_reconciliation_pending = true;

    {
        let store = open_state(&state)?;
        tracing::info!(
            event = "runner_ready",
            state.swap_count = store.state.swaps.len(),
            state.recovery_required = store.state.recovery_required(),
            state.bond_loss_count = store.state.bond_loss_count(),
            state.unacknowledged_bond_loss_count = store.state.unacknowledged_bond_loss_count(),
            poll_seconds = config.pricing.poll_seconds,
            "autonomous runner initialized"
        );
    }

    loop {
        if halt_reported_at.elapsed() >= Duration::from_secs(60) {
            report_bond_loss_halt(&state)?;
            report_monero_rpc_halt(&state)?;
            halt_reported_at = Instant::now();
        }
        tracing::debug!(
            event = "runner_iteration",
            workers.running = running.len(),
            concurrency.limit = config.policy.maximum_concurrent_swaps,
            "runner scheduling iteration"
        );
        for swap_id in active_swap_ids(&state)? {
            if running.insert(swap_id) {
                let worker_config = config.clone();
                let worker_clients = Arc::clone(&clients);
                let worker_state = Arc::clone(&state);
                let worker_proof_service = Arc::clone(&proof_service);
                let swap_label = format_swap_id(swap_id);
                tracing::debug!(
                    event = "swap_worker_spawned",
                    swap_id = swap_label,
                    source = "durable_state",
                    "spawned recovery worker"
                );
                let span = tracing::info_span!("swap_worker", swap_id = swap_label);
                let task = workers.spawn(
                    async move {
                        (
                            swap_id,
                            run_swap(
                                &worker_config,
                                &worker_clients,
                                &worker_state,
                                worker_proof_service.as_ref(),
                                swap_id,
                                None,
                                deployment_test_hold_after_bid,
                            )
                            .await,
                        )
                    }
                    .instrument(span),
                );
                task_swaps.insert(task.id(), swap_id);
            }
        }
        if startup_wallet_reconciliation_pending {
            // Existing workers are already running. A slow or unavailable
            // wallet therefore cannot delay proof or settlement recovery for
            // swaps which no longer need it. Fresh discovery remains paused
            // until these best-effort startup checks finish. Fresh bids repeat
            // wallet reconciliation and consult the cached suitability results.
            startup_wallet_reconciliation_pending = false;
            if let Err(error) = clients.monero.refresh_suitability().await {
                tracing::warn!(
                    event = "monero_admission_suitability_failed",
                    error = crate::logging::render_error(&error),
                    recovery_workers_running = true,
                    "Monero suitability failed; existing recovery remains running"
                );
            }
            tracing::debug!(
                event = "wallet_reservation_reconciliation_started",
                reason = "runner_startup",
                "reconciling Monero wallet freezes"
            );
            match reconcile_wallet_payment_reservations(&clients, &state).await {
                Ok(()) => tracing::info!(
                    event = "wallet_reservation_reconciliation_completed",
                    reason = "runner_startup",
                    "reconciled Monero wallet freezes"
                ),
                Err(error) => {
                    let error_chain = crate::logging::render_error(&error);
                    tracing::warn!(
                        event = "wallet_reservation_reconciliation_failed",
                        reason = "runner_startup",
                        error = error_chain,
                        recovery_workers_running = true,
                        "could not reconcile persisted Monero output freezes; fresh bids will retry this fail-closed boundary"
                    );
                }
            }
        }
        let available =
            available_fresh_swap_slots(&state, &running, config.policy.maximum_concurrent_swaps)?;
        if available != 0 {
            match discover_intents(
                config,
                &clients,
                &state,
                &running,
                &mut intent_admission,
                available,
            )
            .await
            {
                Ok(candidates) => {
                    tracing::debug!(
                        event = "intent_discovery_completed",
                        candidate_count = candidates.len(),
                        slots_available = available,
                        "intent discovery iteration completed"
                    );
                    for candidate in candidates {
                        if running.insert(candidate.swap_id) {
                            // Enqueue before spawning: preflight completion order
                            // must not decide who reserves funds first.
                            let admission_ticket = bid_admission.enqueue();
                            let worker_config = config.clone();
                            let worker_clients = Arc::clone(&clients);
                            let worker_state = Arc::clone(&state);
                            let worker_proof_service = Arc::clone(&proof_service);
                            let swap_id = candidate.swap_id;
                            let swap_label = format_swap_id(swap_id);
                            tracing::info!(
                                event = "intent_candidate_admitted",
                                swap_id = swap_label,
                                intent.creation_block = candidate.creation_block,
                                intent.creation_block_hash = %candidate.creation_block_hash,
                                intent.eth_principal_wei = %candidate.eth_principal,
                                intent.auction_end_timestamp = candidate.auction_end_timestamp,
                                "admitted transient intent candidate"
                            );
                            let span = tracing::info_span!("swap_worker", swap_id = swap_label);
                            let task = workers.spawn(
                                async move {
                                    (
                                        swap_id,
                                        run_swap(
                                            &worker_config,
                                            &worker_clients,
                                            &worker_state,
                                            worker_proof_service.as_ref(),
                                            swap_id,
                                            Some((candidate, admission_ticket)),
                                            deployment_test_hold_after_bid,
                                        )
                                        .await,
                                    )
                                }
                                .instrument(span),
                            );
                            task_swaps.insert(task.id(), swap_id);
                        }
                    }
                }
                Err(error) => {
                    let error_chain = crate::logging::render_error(&error);
                    tracing::warn!(
                        event = "intent_discovery_failed",
                        error = error_chain,
                        retry_seconds = config.pricing.poll_seconds,
                        "intent discovery failed; new exposure remains stopped for this iteration"
                    );
                }
            }
        }

        tokio::select! {
            _ = &mut shutdown => {
                tracing::info!(
                    event = "runner_shutdown_requested",
                    workers.running = running.len(),
                    "Ctrl-C received; cancelling workers"
                );
                workers.abort_all();
                while workers.join_next().await.is_some() {}
                tracing::info!(event = "runner_stopped", "autonomous runner stopped");
                return Ok(());
            }
            completed = workers.join_next_with_id(), if !workers.is_empty() => {
                if let Some(completed) = completed {
                    match completed {
                        Ok((task_id, (swap_id, Ok(outcome)))) => {
                            task_swaps.remove(&task_id);
                            running.remove(&swap_id);
                            if let WorkerExit::CandidateDeferred { candidate, retry_after } = outcome {
                                intent_admission.defer(candidate, retry_after);
                            }
                            tracing::info!(
                                event = "swap_worker_completed",
                                swap_id = %format_swap_id(swap_id),
                                "swap worker completed"
                            );
                        }
                        Ok((task_id, (swap_id, Err(error)))) => {
                            task_swaps.remove(&task_id);
                            running.remove(&swap_id);
                            let _ = set_recovery_required(&state, swap_id, true);
                            let error_chain = crate::logging::render_error(&error);
                            tracing::error!(
                                event = "swap_worker_failed_fatally",
                                swap_id = %format_swap_id(swap_id),
                                error = error_chain,
                                "swap worker stopped unexpectedly; stopping runner"
                            );
                            workers.abort_all();
                            while workers.join_next().await.is_some() {}
                            return Err(error).with_context(|| format!(
                                "swap {} worker stopped unexpectedly",
                                format_swap_id(swap_id)
                            ));
                        }
                        Err(error) => {
                            let task_id = error.id();
                            if let Some(swap_id) = task_swaps.remove(&error.id()) {
                                running.remove(&swap_id);
                                let _ = set_recovery_required(&state, swap_id, true);
                            }
                            let rendered = crate::logging::redact_text(&error.to_string());
                            tracing::error!(
                                event = "swap_worker_join_failed",
                                task.id = ?task_id,
                                error = rendered,
                                "swap worker panicked or was cancelled; stopping runner"
                            );
                            workers.abort_all();
                            while workers.join_next().await.is_some() {}
                            return Err(error).context("swap worker panicked or was cancelled");
                        }
                    }
                }
            }
            _ = monero_suitability_tick.tick() => {
                if let Err(error) = clients.monero.refresh_suitability().await {
                    tracing::debug!(event = "monero_admission_suitability_pending",
                        error = crate::logging::render_error(&error), "Monero admission remains unavailable");
                }
            }
            _ = output_maintenance_tick.tick() => {
                // Give newly spawned swap workers an opportunity to claim the
                // higher-priority wallet boundary before low-priority output
                // maintenance checks its turn.
                tokio::task::yield_now().await;
                let committed = active_swap_ids(&state)?.into_iter().collect::<HashSet<_>>();
                let transient_bid_running = running
                    .iter()
                    .any(|swap_id| !committed.contains(swap_id));
                if transient_bid_running {
                    tracing::debug!(
                        event = "monero_output_maintenance_deferred",
                        reason = "fresh bid candidate is running",
                        "deferred output maintenance until transient bid work releases priority"
                    );
                    continue;
                }
                match maintain_output_inventory(config, &clients, &state).await {
                    Ok(()) => {}
                    Err(error) if error.downcast_ref::<SharedStagePending>().is_some() => {
                        tracing::debug!(
                            event = "monero_output_maintenance_deferred",
                            reason = %error,
                            "deferred output maintenance for higher-priority swap work"
                        );
                    }
                    Err(error) => {
                        let error_chain = crate::logging::render_error(&error);
                        tracing::warn!(
                            event = "monero_output_maintenance_failed",
                            error = error_chain,
                            retry_seconds = config.monero.payment_poll_seconds,
                            bids_enabled = open_state(&state)?.state.ensure_new_bid_allowed().is_ok(),
                            "output maintenance failed; swaps remain active and the exact operation will be retried"
                        );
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
    running: &HashSet<[u8; 32]>,
    admission: &mut IntentAdmission,
    maximum: usize,
) -> Result<Vec<IntentCandidate>> {
    if maximum == 0 {
        return Ok(Vec::new());
    }
    let started = Instant::now();
    tracing::debug!(
        event = "intent_discovery_started",
        slots_available = maximum,
        "checking providers and scanning open auctions"
    );
    clients.ensure_new_exposure_provider_health().await?;
    let contract = &clients.ethereum;
    let clock = contract.latest_clock().await?;
    if clock.number < config.ethereum.deployment_block {
        tracing::debug!(
            event = "intent_discovery_before_deployment",
            chain.block_number = clock.number,
            deployment.block_number = config.ethereum.deployment_block,
            "provider tip precedes configured deployment block"
        );
        return Ok(Vec::new());
    }
    let known = {
        let store = open_state(state)?;
        store
            .state
            .swaps
            .keys()
            .map(|key| parse_state_swap_id(key))
            .collect::<Result<HashSet<_>>>()?
    };
    admission.prune(clock.timestamp);
    let deployment = &clients.deployment;
    let (from, to) =
        intent_scan_range(config, clock.number, u64::from(deployment.auction_seconds))?;
    let events = contract.intent_events(from, to).await?;
    tracing::debug!(
        event = "intent_logs_scanned",
        scan.from_block = from,
        scan.to_block = to,
        scan.event_count = events.len(),
        state.known_swap_count = known.len(),
        chain.timestamp = clock.timestamp,
        elapsed_ms = started.elapsed().as_millis(),
        "scanned canonical intent logs"
    );

    // Observations remain transient. A hard restart simply scans the bounded
    // open-auction tail again; only a signed bid becomes durable state.
    let mut creation_blocks = HashMap::new();
    let mut candidates = Vec::new();
    let mut selected_ids = HashSet::new();
    for event in admission.eligible_events(events, &known, running, started) {
        let key = format_swap_id(event.swap_id);
        if !selected_ids.insert(event.swap_id) {
            continue;
        }
        // Expiry is already in the log. Do not spend header reads on closed
        // auctions, including those just pruned from the rejection cache.
        if clock.timestamp >= event.auction_end_timestamp {
            tracing::debug!(
                event = "intent_candidate_skipped",
                swap_id = key,
                reason = "auction_closed",
                intent.auction_end_timestamp = event.auction_end_timestamp,
                chain.timestamp = clock.timestamp,
                "skipped discovered intent"
            );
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
        ensure!(
            event.auction_end_timestamp == auction_end,
            "intent log auction end differs from creation timestamp"
        );
        let candidate = IntentCandidate {
            swap_id: event.swap_id,
            creation_block: event.block_number,
            creation_block_hash: event.block_hash,
            eth_principal: event.eth_principal,
            auction_end_timestamp: auction_end,
        };
        candidates.push(candidate);
        if candidates.len() == maximum {
            break;
        }
    }
    // Do not advance the cursor or consume deferrals on a failed scan.
    for candidate in &candidates {
        admission.selected(*candidate);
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
    candidate: Option<(IntentCandidate, BidAdmissionTicket)>,
    deployment_test_hold_after_bid: bool,
) -> Result<WorkerExit> {
    let (candidate, mut admission_ticket) = candidate.unzip();
    let retry_delay = Duration::from_secs(config.pricing.poll_seconds);
    let mut last_phase = None;
    let mut last_error = None;
    let mut deployment_test_hold_logged = false;

    tracing::debug!(
        event = "swap_worker_started",
        source = if candidate.is_some() {
            "intent_discovery"
        } else {
            "durable_state"
        },
        retry_seconds = config.pricing.poll_seconds,
        "swap worker started"
    );

    loop {
        let current = status(state, swap_id)?;
        if last_phase != Some(current.phase) {
            tracing::info!(
                event = "swap_phase_observed",
                phase = ?current.phase,
                recovery_required = current.recovery_required,
                bid_transaction_hash = current.bid_transaction_hash.as_deref().unwrap_or("none"),
                payment_txid = current.payment_txid.as_deref().unwrap_or("none"),
                settlement_transaction_hash = current
                    .settlement_transaction_hash
                    .as_deref()
                    .unwrap_or("none"),
                "swap durable phase observed"
            );
            last_phase = Some(current.phase);
            last_error = None;
        }

        if deployment_test_hold_after_bid && current.phase == PaymentPhase::BidConfirmed {
            if !deployment_test_hold_logged {
                tracing::warn!(
                    event = "deployment_test_bid_hold_active",
                    phase = ?current.phase,
                    "TESTING ONLY: holding a canonical bid before award confirmation"
                );
                deployment_test_hold_logged = true;
            }
            sleep(retry_delay).await;
            continue;
        }

        let action = next_action(current.phase);
        let operation_started = Instant::now();
        tracing::debug!(
            event = "swap_action_started",
            phase = ?current.phase,
            action = ?action,
            ethereum.read_strategy = "freshest_single_provider_exact_block",
            "starting swap action"
        );
        let (operation, exit_on_success) = match action {
            NextAction::DetermineBid => (
                determine_and_place_bid(
                    config,
                    clients,
                    state,
                    proof_service,
                    swap_id,
                    candidate,
                    admission_ticket.take(),
                )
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
                build_witness(config, clients, state, swap_id)
                    .await
                    .map(|_| ()),
                false,
            ),
            NextAction::Prove => (
                proof_service
                    .advance_proof(config, clients, state, swap_id)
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
                tracing::info!(
                    event = "auction_not_awarded",
                    phase = ?current.phase,
                    action = ?action,
                    "auction ended without an award to this solver"
                );
                if status(state, swap_id)?.known {
                    match expire_swap_with_payment_release(clients, state, swap_id).await {
                        Ok(_) => continue,
                        Err(cleanup_error) => {
                            error = cleanup_error
                                .context("releasing the losing swap's Monero input reservation");
                        }
                    }
                } else {
                    return Ok(WorkerExit::Complete);
                }
            }
            if let Some(outcome) = rejected_candidate_exit(
                candidate,
                status(state, swap_id)?.known,
                &error,
                retry_delay,
                Instant::now(),
            ) {
                tracing::info!(
                    event = "intent_candidate_deferred",
                    permanent = error.downcast_ref::<PermanentIntentRejection>().is_some(),
                    error = crate::logging::render_error(&error),
                    "released rejected transient candidate without retaining a worker slot"
                );
                return Ok(outcome);
            }
            if error.downcast_ref::<AuctionPending>().is_some() {
                tracing::debug!(
                    event = "auction_confirmation_pending",
                    phase = ?current.phase,
                    action = ?action,
                    elapsed_ms = operation_started.elapsed().as_millis(),
                    retry_seconds = config.pricing.poll_seconds,
                    "auction is not yet ready for the next action"
                );
                set_recovery_required(state, swap_id, false)?;
                sleep(retry_delay).await;
                continue;
            }
            if error.downcast_ref::<QualifyingWorkPending>().is_some() {
                tracing::debug!(
                    event = "qualifying_work_pending",
                    phase = ?current.phase,
                    action = ?action,
                    elapsed_ms = operation_started.elapsed().as_millis(),
                    retry_seconds = config.pricing.poll_seconds,
                    "waiting for qualifying Monero work"
                );
                set_recovery_required(state, swap_id, false)?;
                sleep(retry_delay).await;
                continue;
            }
            if error.downcast_ref::<SharedStagePending>().is_some() {
                tracing::debug!(
                    event = "shared_stage_pending",
                    phase = ?current.phase,
                    action = ?action,
                    error = %error,
                    retry_seconds = config.pricing.poll_seconds,
                    "another swap currently has priority for a serialized stage"
                );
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
                    Err(reconciliation_error) => {
                        let error_chain = crate::logging::render_error(&reconciliation_error);
                        tracing::warn!(
                            event = "terminal_state_reconciliation_failed",
                            phase = ?phase,
                            error = error_chain,
                            "could not reconcile committed swap terminal state"
                        );
                    }
                }
            }
            let rendered = crate::logging::render_error(&error);
            if last_error.as_deref() != Some(rendered.as_str()) {
                tracing::warn!(
                    event = "swap_action_failed",
                    phase = ?phase,
                    action = ?action,
                    error = rendered,
                    elapsed_ms = operation_started.elapsed().as_millis(),
                    retry_seconds = config.pricing.poll_seconds,
                    "swap action failed; retrying"
                );
                last_error = Some(rendered);
            } else {
                tracing::debug!(
                    event = "swap_action_still_failing",
                    phase = ?phase,
                    action = ?action,
                    error = rendered,
                    elapsed_ms = operation_started.elapsed().as_millis(),
                    "swap action remains unsuccessful"
                );
            }
            sleep(retry_delay).await;
        } else {
            tracing::debug!(
                event = "swap_action_completed",
                phase = ?current.phase,
                action = ?action,
                elapsed_ms = operation_started.elapsed().as_millis(),
                worker_exiting = exit_on_success,
                "swap action completed"
            );
            if exit_on_success {
                return Ok(WorkerExit::Complete);
            }
            set_recovery_required(state, swap_id, false)?;
        }
    }
}

fn rejected_candidate_exit(
    candidate: Option<IntentCandidate>,
    known: bool,
    error: &anyhow::Error,
    retry_delay: Duration,
    now: Instant,
) -> Option<WorkerExit> {
    // A reservation, signed bid, or any other durable record must retain its
    // worker and existing recovery/cleanup rules. Never hide a storage error
    // by mistaking unreadable state for absence.
    if known {
        return None;
    }
    candidate.map(|candidate| WorkerExit::CandidateDeferred {
        candidate,
        retry_after: if error.downcast_ref::<PermanentIntentRejection>().is_some() {
            None
        } else {
            Some(now + retry_delay)
        },
    })
}

fn reject_undersize_permanently(error: anyhow::Error) -> anyhow::Error {
    if error.is::<UndersizedIntent>() {
        PermanentIntentRejection(error).into()
    } else {
        error
    }
}

async fn determine_and_place_bid(
    config: &Config,
    clients: &ProcessClients,
    state: &StateStore,
    proof_service: &dyn ProofService,
    swap_id: [u8; 32],
    candidate: Option<IntentCandidate>,
    admission_ticket: Option<BidAdmissionTicket>,
) -> Result<()> {
    let contract = &clients.ethereum;
    let candidate = candidate.context("transient intent omitted its discovery metadata")?;
    let admission_ticket =
        admission_ticket.context("transient intent omitted its admission ticket")?;
    ensure!(
        candidate.swap_id == swap_id,
        "transient intent worker has mismatched discovery metadata"
    );
    let snapshot = contract
        .live_swap_snapshot_before(swap_id, candidate.auction_end_timestamp)
        .await?
        .ok_or(AuctionNotAwarded)?;
    tracing::debug!(
        event = "bid_candidate_revalidated",
        chain.block_number = snapshot.clock.number,
        chain.block_hash = %snapshot.clock.hash,
        chain.timestamp = snapshot.clock.timestamp,
        intent.creation_block = candidate.creation_block,
        intent.creation_block_hash = %candidate.creation_block_hash,
        intent.auction_end_timestamp = candidate.auction_end_timestamp,
        "revalidated an open transient intent before pricing"
    );
    let live = snapshot.live;
    ensure!(
        snapshot.clock.number >= candidate.creation_block
            && (snapshot.clock.number != candidate.creation_block
                || snapshot.clock.hash == candidate.creation_block_hash),
        "intent creation tip changed before admission"
    );
    ensure!(
        u64::try_from(live.auction_end_timestamp)
            .context("auction timestamp does not fit host clock")?
            == candidate.auction_end_timestamp,
        "live auction end differs from canonical discovery metadata"
    );
    ensure!(
        live.eth_principal == candidate.eth_principal,
        "live principal differs from canonical discovery metadata"
    );
    // A rejection is cached only for this creation hash. At its own height
    // the snapshot must match it; above that height the creation is stable
    // under the supported one-block reorganization model. A replacement
    // creation hash is always reconsidered by discovery.
    validate_immutable_intent_policy(config, &live).map_err(PermanentIntentRejection)?;
    ensure_bid_admission_open(state)?;
    let quote = clients.prices.quote().await?;
    ensure_bid_admission_open(state)?;
    let bid = quote
        .bid_xmr_atomic(&config.pricing, live.eth_principal)
        .map_err(reject_undersize_permanently)?;
    ensure!(
        bid > live.best_xmr_amount,
        "fiat-derived bid {bid} does not improve current best {}",
        live.best_xmr_amount
    );
    // Classify undersize against the same creation-bound snapshot validated
    // above, before wallet/prover work. Do not permanently cache a failure
    // derived from an unbound replacement snapshot later in preflight.
    validate_intent_policy(
        config,
        &live,
        snapshot.clock.timestamp,
        bid,
        bid,
        quote.wei_per_atomic_xmr()?,
    )
    .map_err(reject_undersize_permanently)?;
    tracing::info!(
        event = "bid_amount_derived",
        bid.xmr_atomic = bid,
        bid.xmr = format_xmr(bid),
        current_best.xmr_atomic = live.best_xmr_amount,
        intent.eth_principal_wei = %live.eth_principal,
        kucoin.eth_usdt_bid = quote.kucoin_eth_usdt_bid,
        kucoin.xmr_usdt_ask = quote.kucoin_xmr_usdt_ask,
        kraken.eth_usd_bid = quote.kraken_eth_usd_bid,
        kraken.xmr_usd_ask = quote.kraken_xmr_usd_ask,
        "derived and selected an improving XMR bid"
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
        admission_ticket,
    )
    .await
    .map(|_| ())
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
    match contract.live_swap_snapshot(swap_id).await {
        Ok(snapshot) => {
            let live = snapshot.live;
            let clock = snapshot.clock;
            tracing::debug!(
                event = "terminal_state_reconciliation_started",
                phase = ?record.phase,
                chain.block_number = clock.number,
                chain.block_hash = %clock.hash,
                chain.timestamp = clock.timestamp,
                deadline_timestamp = record.intent_deadline_timestamp,
                "reconciling committed swap from one exact-block snapshot"
            );
            ensure_live_matches_snapshot(&live, &record)?;
            let deadline = record
                .intent_deadline_timestamp
                .context("committed swap omitted its deadline snapshot")?;
            if clock.timestamp < deadline {
                return Ok(false);
            }
            // The snapshot clock is already the exact block which produced the
            // live-state read, so it is the coherent deadline anchor.
            let anchor = clock;
            tracing::info!(
                event = "settlement_deadline_anchor_observed",
                anchor.block_number = anchor.number,
                anchor.block_hash = %anchor.hash,
                anchor.timestamp = anchor.timestamp,
                deadline_timestamp = deadline,
                confirmations = config.ethereum.confirmations,
                "observed deadline anchor; waiting for canonical depth"
            );
            let confirmation_block = contract
                .wait_canonical_confirmations(anchor.number, anchor.hash)
                .await?;
            consume_terminal_evm_nonce(state, contract, swap_id, &record).await?;
            match contract
                .live_swap_at_canonical_anchor(
                    swap_id,
                    anchor.number,
                    anchor.hash,
                    confirmation_block,
                )
                .await
            {
                Ok(confirmed) => {
                    let confirmed_live = confirmed.live;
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
        tracing::debug!(
            event = "terminal_event_not_found",
            scan.from_block = from,
            scan.to_block = clock.number,
            "no terminal event found for committed swap"
        );
        return Ok(false);
    };
    tracing::info!(
        event = "terminal_event_observed",
        outcome = ?event.outcome,
        transaction_hash = %event.transaction_hash,
        block_number = event.block_number,
        block_hash = %event.block_hash,
        confirmations = config.ethereum.confirmations,
        "observed terminal event; waiting for canonical depth"
    );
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
    tracing::warn!(
        event = "terminal_nonce_recovery_started",
        swap_id = %format_swap_id(swap_id),
        transaction.kind = description,
        transaction.hash = %transaction.hash,
        transaction.nonce = transaction.nonce,
        "terminal swap has an unconsumed EVM transaction; finalizing nonce before releasing recovery"
    );
    let broadcast_result = contract.broadcast(&transaction).await;
    drop(irreversible);
    contract
        .wait_confirmed_after_broadcast(transaction.hash, broadcast_result)
        .await?;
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
    tracing::info!(
        event = "terminal_nonce_recovery_completed",
        swap_id = %format_swap_id(swap_id),
        transaction.kind = description,
        transaction.hash = %transaction.hash,
        transaction.nonce = transaction.nonce,
        "terminal EVM nonce was canonically consumed"
    );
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
    let settlement_transaction_hash = format!("{:#x}", event.transaction_hash);
    let evidence = ExternalSettlementEvidence {
        transaction_hash: settlement_transaction_hash.clone(),
        block_number: event.block_number,
        block_hash: format!("{:#x}", event.block_hash),
        payment_txid: payment_txid.clone(),
    };

    if record.phase == PaymentPhase::Settled {
        return Ok(match &record.external_settlement_evidence {
            Some(existing) => existing == &evidence,
            None => {
                record.settlement_nonce_consumed
                    && record.settlement_transaction_hash.as_deref()
                        == Some(settlement_transaction_hash.as_str())
                    && record.payment_txid.as_deref() == Some(payment_txid.as_str())
            }
        });
    }

    if record.settlement_transaction_hash.as_deref() == Some(settlement_transaction_hash.as_str()) {
        // This exact locally signed transaction produced the event. Its
        // canonical receipt must already have consumed the solver's nonce.
        ensure!(
            record.payment_txid.as_deref() == Some(payment_txid.as_str()),
            "locally signed settlement event used a different payment txid"
        );
        if record.phase != PaymentPhase::SettlementBroadcast || !record.settlement_nonce_consumed {
            return Ok(false);
        }
        record.advance(PaymentPhase::Settled)?;
        tracing::info!(
            event = "local_settlement_event_reconciled",
            swap_id = %format_swap_id(swap_id),
            transaction_hash = settlement_transaction_hash,
            block_number = event.block_number,
            "reconciled canonical event from the locally signed settlement"
        );
    } else {
        // `settle` is permissionless. A different caller's canonical event is
        // authoritative once this solver was independently confirmed as the
        // final winner. Its proof-bearing txid is kept separate from the local
        // payment, and the caller's transaction never enters local nonce state.
        let alternate_payment = record.payment_txid.as_deref() != Some(payment_txid.as_str());
        let durable_payment_txid = record.payment_txid.clone();
        record.advance_external_settlement(evidence)?;
        tracing::warn!(
            event = "external_settlement_event_reconciled",
            swap_id = %format_swap_id(swap_id),
            transaction_hash = settlement_transaction_hash,
            block_number = event.block_number,
            settlement.payment_txid = payment_txid,
            payment.txid = durable_payment_txid.as_deref().unwrap_or("none"),
            alternate_payment,
            "reconciled permissionless settlement submitted by another caller"
        );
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
    tracing::error!(
        event = "bond_loss_confirmed",
        swap_id = key,
        reason = ?reason,
        evidence.block_number = evidence_block_number,
        evidence.block_hash = %evidence_block_hash,
        evidence.transaction_hash = evidence_transaction_hash.map(|hash| format!("{hash:#x}")),
        new_bidding_halted = true,
        "confirmed bond loss; all new bidding is halted pending operator investigation and acknowledgement"
    );
    Ok(())
}

fn report_bond_loss_halt(state: &StateStore) -> Result<()> {
    let store = open_state(state)?;
    if let Some(loss) = store.state.unacknowledged_bond_losses().next() {
        tracing::error!(
            event = "bond_loss_halt_active",
            unacknowledged_loss_count = store.state.unacknowledged_bond_loss_count(),
            first.swap_id = loss.swap_id,
            first.reason = ?loss.reason,
            first.evidence_block_number = loss.evidence_block_number,
            "new bidding remains halted pending acknowledgement of confirmed bond loss"
        );
    }
    Ok(())
}

fn report_monero_rpc_halt(state: &StateStore) -> Result<()> {
    let store = open_state(state)?;
    if store.state.monero_rpc_halted() {
        tracing::error!(
            event = "monero_primary_rpc_halt_active",
            new_bidding_halted = true,
            operator_action_required = true,
            "PRIMARY MONERO RPC FAILURE: NEW BIDS REMAIN HALTED. Recovery-only relays may finish existing commitments. Restart does not clear this halt; repair the primary and use resume-bidding --acknowledge-monero-rpc-failure with the runner stopped."
        );
    }
    Ok(())
}

fn active_swap_ids(state: &StateStore) -> Result<Vec<[u8; 32]>> {
    let store = open_state(state)?;
    prioritized_active_swap_ids(&store.state)
}

fn available_fresh_swap_slots(
    state: &StateStore,
    running: &HashSet<[u8; 32]>,
    maximum: usize,
) -> Result<usize> {
    let store = open_state(state)?;
    let occupied = running
        .iter()
        .filter(|swap_id| {
            !store
                .state
                .swaps
                .get(&format_swap_id(**swap_id))
                .is_some_and(|record| {
                    record.payment_inputs_reserved && record.has_alternate_external_settlement()
                })
        })
        .count();
    Ok(maximum.saturating_sub(occupied))
}

fn prioritized_active_swap_ids(state: &crate::state::SolverState) -> Result<Vec<[u8; 32]>> {
    let mut active = state
        .swaps
        .iter()
        .filter(|(_, record)| {
            !matches!(record.phase, PaymentPhase::Settled | PaymentPhase::Expired)
                || record.proof_submission_pending
                || (record.payment_inputs_reserved && record.has_alternate_external_settlement())
                || (!record.bid_nonce_consumed && record.bid_raw_transaction.is_some())
                || (!record.settlement_nonce_consumed
                    && record.settlement_raw_transaction.is_some())
                || terminal_cleanup_ready(record)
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
    // EVM/prover operation, and a terminal record may own retryable artifact
    // cleanup. Omitting any of them can block every other worker.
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
            .filter(|(_, record)| terminal_cleanup_ready(record))
            .map(|(swap_id, _)| parse_state_swap_id(swap_id))
            .collect::<Result<Vec<_>>>()?
    };
    tracing::debug!(
        event = "startup_terminal_cleanup_scanned",
        finished_swap_count = finished.len(),
        "scanned durable state for completed swap cleanup"
    );
    for swap_id in finished {
        if let Err(error) = remove_finished_swap(config, state, swap_id) {
            let rendered = crate::logging::render_error(&error);
            tracing::warn!(
                event = "startup_terminal_cleanup_deferred",
                swap_id = %format_swap_id(swap_id),
                error = rendered,
                "terminal cleanup remains durable recovery work and will be retried by its worker"
            );
        }
    }
    Ok(())
}

fn terminal_cleanup_ready(record: &SwapRecord) -> bool {
    matches!(record.phase, PaymentPhase::Settled | PaymentPhase::Expired)
        && !record.payment_inputs_reserved
        && !record.proof_submission_pending
        && (record.bid_raw_transaction.is_none() || record.bid_nonce_consumed)
        && (record.settlement_raw_transaction.is_none() || record.settlement_nonce_consumed)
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
        tracing::debug!(
            event = "terminal_proof_submission_pending",
            swap_id = %format_swap_id(swap_id),
            retry_seconds = 2,
            "waiting to resolve terminal proof submission ambiguity"
        );
        if proof_service
            .resolve_terminal_submission(config, clients, state, swap_id)
            .await?
        {
            break;
        }
        sleep(Duration::from_secs(2)).await;
    }
    loop {
        let record = open_state(state)?
            .state
            .record(&format_swap_id(swap_id))?
            .cloned()
            .context("terminal swap disappeared during payment cleanup")?;
        if !record.payment_inputs_reserved {
            break;
        }
        if record.has_alternate_external_settlement() {
            if reconcile_alternate_settlement_payment(config, clients, state, swap_id).await? {
                continue;
            }
            tracing::debug!(
                event = "alternate_settlement_payment_pending",
                swap_id = %format_swap_id(swap_id),
                payment.txid = record.payment_txid.as_deref().unwrap_or("none"),
                retry_seconds = config.monero.payment_poll_seconds,
                new_bidding_halted = false,
                "alternate settlement is terminal while the solver's relayed payment awaits confirmation"
            );
            sleep(Duration::from_secs(config.monero.payment_poll_seconds)).await;
            continue;
        }
        tracing::error!(
            event = "terminal_payment_reservation_retained",
            swap_id = %format_swap_id(swap_id),
            new_bidding_halted = true,
            "terminal swap retains inputs for a possibly relayed, unconfirmed Monero transaction; state is preserved"
        );
        return Ok(());
    }
    remove_finished_swap(config, state, swap_id)
}

fn remove_finished_swap(config: &Config, state: &StateStore, swap_id: [u8; 32]) -> Result<()> {
    let artifacts = ArtifactPaths::new(config, swap_id);
    let proof_request_ids = {
        let store = open_state(state)?;
        let proof_request_ids = store
            .state
            .record(&format_swap_id(swap_id))?
            .context("completed swap has no local state")?
            .proof_request_candidates
            .iter()
            .map(|candidate| parse_bytes32(&candidate.request_id, "proof request candidate ID"))
            .collect::<Result<Vec<_>>>()?;
        artifacts.ensure_removable_for_swap(
            config,
            &store.state.swaps,
            swap_id,
            &proof_request_ids,
        )?;
        proof_request_ids
    };
    if let Err(error) = artifacts.remove(&proof_request_ids) {
        let error_chain = crate::logging::render_error(&error);
        tracing::warn!(
            event = "terminal_artifact_cleanup_failed",
            swap_id = %format_swap_id(swap_id),
            proof_request_count = proof_request_ids.len(),
            error = error_chain,
            "could not durably remove artifacts for completed swap; retaining terminal state for retry"
        );
        return Err(error).context("durably removing terminal swap artifacts");
    }
    tracing::debug!(
        event = "terminal_artifact_cleanup_completed",
        swap_id = %format_swap_id(swap_id),
        proof_request_count = proof_request_ids.len(),
        "durably removed managed artifacts for completed swap"
    );
    forget_terminal_swap(state, swap_id)
}

fn ensure_bid_admission_open(state: &StateStore) -> Result<()> {
    let store = open_state(state)?;
    store.state.ensure_new_bid_allowed()
}

fn arm_recovery_after_restart(state: &StateStore) -> Result<()> {
    let mut store = open_state(state)?;
    let mut armed = 0usize;
    for record in store.state.swaps.values_mut() {
        if should_arm_recovery_after_restart(record) {
            record.recovery_required = true;
            armed += 1;
        }
    }
    if armed != 0 {
        store.save()?;
        tracing::warn!(
            event = "recovery_rearmed_after_restart",
            swap_count = armed,
            "re-armed ambiguous committed operations after process restart"
        );
    } else {
        tracing::debug!(
            event = "recovery_rearm_not_needed",
            "no ambiguous committed operations required re-arming"
        );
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
        let previous = record.recovery_required;
        let phase = record.phase;
        record.recovery_required = next;
        store.save()?;
        if next {
            tracing::warn!(
                event = "recovery_hold_changed",
                swap_id = key,
                phase = ?phase,
                previous,
                current = next,
                "committed swap entered recovery-only mode"
            );
        } else {
            tracing::info!(
                event = "recovery_hold_changed",
                swap_id = key,
                phase = ?phase,
                previous,
                current = next,
                "committed swap cleared its recovery hold after progress"
            );
        }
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
    store.save()?;
    tracing::info!(
        event = "terminal_swap_removed",
        swap_id = key,
        "removed fully cleaned terminal swap from active durable state"
    );
    Ok(())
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
mod admission_tests;

#[cfg(test)]
mod tests {
    mod evm_recovery;

    use std::{collections::HashSet, fs, path::PathBuf};

    use alloy::{
        consensus::{SignableTransaction as _, TxEip1559},
        eips::eip2718::Encodable2718 as _,
        primitives::{Address, B256, Bytes, TxKind, U256, keccak256},
        rpc::types::AccessList,
        signers::{SignerSync as _, local::PrivateKeySigner},
    };

    use super::{
        ArtifactPaths, NextAction, active_swap_ids, arm_recovery_after_restart,
        available_fresh_swap_slots, cleanup_finished_swaps, ensure_terminal_event_confirmed,
        forget_terminal_swap, format_swap_id, intent_scan_range, mark_settled_from_event,
        next_action, prioritized_active_swap_ids, should_arm_recovery_after_restart,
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
        let mut input = keccak256("settle(bytes32,bytes32,bytes32,bytes)").as_slice()[..4].to_vec();
        input.extend_from_slice(&swap_id);
        input.extend_from_slice(&txid);
        input.extend_from_slice(&[0x33; 32]);
        input.extend_from_slice(&U256::from(128).to_be_bytes::<32>());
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
        record.payment_inputs_reserved = phase < PaymentPhase::PaymentConfirmed;
        record.payment_relay_tip = Some(20);
        record.payment_height = (phase >= PaymentPhase::PaymentConfirmed).then_some(21);
        record.witness_path = Some("external-settlement.witness".into());
        record.witness_sha256 = Some("61".repeat(32));
        record.payment_output_key = Some(format!("0x{}", "33".repeat(32)));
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
    fn worker_limit_prioritizes_committed_swaps_by_deadline() {
        let config = config();
        let directory = tempfile::tempdir().unwrap();
        let store =
            StateStore::initialize(&directory.path().join("state.json"), &state_domain(&config))
                .unwrap();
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
            StateStore::initialize(&directory.path().join("state.json"), &state_domain(&config))
                .unwrap();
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
        let state =
            StateStore::initialize(&config.storage.state_file, &state_domain(&config)).unwrap();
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
        let state =
            StateStore::initialize(&config.storage.state_file, &state_domain(&config)).unwrap();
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
    fn terminal_artifact_failure_retains_record_until_cleanup_can_retry() {
        let mut config = config();
        let directory = tempfile::tempdir().unwrap();
        config.storage.state_file = directory.path().join("state.json");
        let state =
            StateStore::initialize(&config.storage.state_file, &state_domain(&config)).unwrap();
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

        let artifacts = ArtifactPaths::new(&config, swap_id);
        // A directory at a managed file path deterministically makes unlink
        // fail even when tests run as root.
        fs::create_dir_all(&artifacts.witness).unwrap();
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
        assert_eq!(active_swap_ids(&state).unwrap(), vec![swap_id]);

        fs::remove_dir(&artifacts.witness).unwrap();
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
        assert!(!artifacts.witness.parent().unwrap().exists());
    }

    #[test]
    fn external_settlement_before_proof_download_is_terminal_and_retains_ambiguity() {
        let config = config();
        let signer = test_signer();
        let directory = tempfile::tempdir().unwrap();
        let state = StateStore::initialize(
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
        let state = StateStore::initialize(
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
        let state = StateStore::initialize(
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
        let state = StateStore::initialize(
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
        let state = StateStore::initialize(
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
        let state = StateStore::initialize(&path, &domain).unwrap();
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
    fn settlement_event_with_a_different_payment_txid_is_terminal() {
        let config = config();
        let signer = test_signer();
        let directory = tempfile::tempdir().unwrap();
        let state = StateStore::initialize(
            &directory.path().join("state.json"),
            &config.state_domain_for_signer(signer.address()),
        )
        .unwrap();
        install_committed_record(&state, &config, &signer, PaymentPhase::ProofReady);
        let other_txid = [0xa1; 32];
        let event = settlement_event(other_txid, 0x96);

        assert!(mark_settled_from_event(&state, TEST_SWAP, other_txid, &event).unwrap());
        let session = state.session().unwrap();
        let record = session
            .state
            .record(&format_swap_id(TEST_SWAP))
            .unwrap()
            .unwrap();
        assert_eq!(record.phase, PaymentPhase::Settled);
        assert!(!record.recovery_required);
        assert_eq!(
            record.payment_txid.as_deref(),
            Some(format_swap_id(TEST_PAYMENT).as_str())
        );
        assert_eq!(
            record
                .external_settlement_evidence
                .as_ref()
                .unwrap()
                .payment_txid,
            format_swap_id(other_txid)
        );
        assert!(record.has_alternate_external_settlement());
    }

    #[test]
    fn alternate_settlement_retains_relayed_payment_without_blocking_fresh_exposure() {
        let config = config();
        let signer = test_signer();
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("state.json");
        let domain = config.state_domain_for_signer(signer.address());
        let state = StateStore::initialize(&path, &domain).unwrap();
        install_committed_record(&state, &config, &signer, PaymentPhase::PaymentRelayed);
        let other_txid = [0xa2; 32];
        let event = settlement_event(other_txid, 0x98);

        assert!(mark_settled_from_event(&state, TEST_SWAP, other_txid, &event).unwrap());
        let running = HashSet::from([TEST_SWAP]);
        assert_eq!(available_fresh_swap_slots(&state, &running, 1).unwrap(), 1);
        assert_eq!(active_swap_ids(&state).unwrap(), vec![TEST_SWAP]);
        let session = state.session().unwrap();
        let record = session
            .state
            .record(&format_swap_id(TEST_SWAP))
            .unwrap()
            .unwrap();
        assert_eq!(record.phase, PaymentPhase::Settled);
        assert!(record.payment_inputs_reserved);
        assert!(record.payment_height.is_none());
        assert!(!record.recovery_required);
        assert!(session.state.ensure_new_bid_allowed().is_ok());
        drop(session);
        drop(state);

        let reopened = StateStore::open(&path, &domain).unwrap();
        arm_recovery_after_restart(&reopened).unwrap();
        let running = HashSet::from([TEST_SWAP]);
        assert_eq!(
            available_fresh_swap_slots(&reopened, &running, 1).unwrap(),
            1
        );
        assert_eq!(active_swap_ids(&reopened).unwrap(), vec![TEST_SWAP]);
        let session = reopened.session().unwrap();
        let record = session
            .state
            .record(&format_swap_id(TEST_SWAP))
            .unwrap()
            .unwrap();
        assert_eq!(record.phase, PaymentPhase::Settled);
        assert!(record.payment_inputs_reserved);
        assert!(!record.recovery_required);
        assert!(session.state.ensure_new_bid_allowed().is_ok());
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
