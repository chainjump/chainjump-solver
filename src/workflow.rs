//! Crash-safe orchestration for the solver's irreversible actions.

use std::{
    fs,
    path::Path,
    time::{SystemTime, UNIX_EPOCH},
};

use alloy::primitives::U256;
#[cfg(not(feature = "network-prover"))]
use anyhow::bail;
use anyhow::{Context, Result, ensure};
use chainjump_protocol::Statement;
use serde::Serialize;
use sha2::{Digest as _, Sha256};
use tokio::time::{Duration, sleep};

use crate::{
    Config,
    artifacts::ensure_artifact_capacity_for_new_bid,
    clients::ProcessClients,
    config::format_xmr,
    ethereum::{ChainjumpContract, ConfirmedReceipt, LiveSwap, SignedTransaction},
    monero::{
        WitnessBuilder, create_payment_out_proof, payment_proof_message, transaction_blob_fee,
        transaction_blob_id,
    },
    operation::{acquire_ethereum_operation, acquire_monero_operation},
    preflight::{
        PreflightReport, ensure_minimum_payment_height_is_relayable, ensure_wallet_ready,
        preflight, trusted_daemon_state,
    },
    pricing::FiatQuote,
    rpc::{MoneroDaemon, TransferRequest},
    state::{BondLoss, PaymentPhase, SharedStage, StateSession, StateStore},
};

#[cfg(feature = "network-prover")]
use crate::preflight::preflight_with_quote;

#[derive(Debug, thiserror::Error)]
#[error("solver did not win the auction")]
pub(crate) struct AuctionNotAwarded;

#[derive(Debug, thiserror::Error)]
#[error("auction has not ended at the common Ethereum provider height")]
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
    pub unacknowledged_bond_loss_count: usize,
    pub bond_losses: Vec<BondLoss>,
    #[cfg_attr(not(feature = "network-prover"), allow(dead_code))]
    #[serde(skip)]
    pub(crate) bid_xmr_amount: Option<u64>,
    pub bid_xmr: Option<String>,
    pub bid_transaction_hash: Option<String>,
    pub bid_nonce_consumed: bool,
    pub payment_txid: Option<String>,
    pub payment_height: Option<u64>,
    pub payment_relay_tip: Option<u64>,
    pub payment_rebroadcast_daemon: Option<String>,
    pub payment_rebroadcast_tip: Option<u64>,
    pub witness_path: Option<String>,
    pub witness_sha256: Option<String>,
    pub proof_request_id: Option<String>,
    pub evm_proof_path: Option<String>,
    pub settlement_transaction_hash: Option<String>,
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

struct PaymentRebroadcast<'a> {
    state_key: &'a str,
    txid: &'a str,
    tx_blob: &'a str,
    relay_tip: u64,
}

#[derive(Clone, Copy)]
struct BidCapacity {
    current_bid: u64,
    current_bond: U256,
    wallet_unlocked: u64,
    bidder_balance: U256,
    requester_balance_wei: u128,
}

pub async fn check_preflight(
    config: &Config,
    clients: &ProcessClients,
    swap_id: [u8; 32],
    bid: u64,
) -> Result<PreflightReport> {
    preflight(config, clients, swap_id, bid).await
}

/// Persist a signed bid before broadcast, then wait for configured canonical
/// confirmations. Re-running resumes the same raw transaction.
pub async fn place_bid(
    config: &Config,
    clients: &ProcessClients,
    state: &StateStore,
    swap_id: [u8; 32],
    bid: u64,
) -> Result<ConfirmedReceipt> {
    place_bid_inner(config, clients, state, swap_id, bid, None, None).await
}

/// Autonomous entry point which binds calculation and preflight to one fully
/// validated exchange snapshot. Resuming an already signed bid never consults
/// pricing, so an oracle outage cannot strand an existing commitment.
#[cfg(feature = "network-prover")]
pub(crate) async fn place_bid_with_quote(
    config: &Config,
    clients: &ProcessClients,
    state: &StateStore,
    swap_id: [u8; 32],
    bid: u64,
    fiat_quote: &FiatQuote,
    creation_block: u64,
) -> Result<ConfirmedReceipt> {
    place_bid_inner(
        config,
        clients,
        state,
        swap_id,
        bid,
        Some(fiat_quote),
        Some(creation_block),
    )
    .await
}

async fn place_bid_inner(
    config: &Config,
    clients: &ProcessClients,
    state: &StateStore,
    swap_id: [u8; 32],
    bid: u64,
    supplied_quote: Option<&FiatQuote>,
    creation_block: Option<u64>,
) -> Result<ConfirmedReceipt> {
    let contract = &clients.ethereum;
    let key = format_bytes32(swap_id);
    let existing_phase = {
        let store = open_state(state)?;
        let phase = store.state.record(&key)?.map(|record| record.phase);
        if phase.is_none() {
            store.state.ensure_new_bid_allowed()?;
        }
        phase
    };
    if existing_phase.is_none() {
        ensure_artifact_capacity_for_new_bid(config)?;
    }
    let fresh: Option<(LiveSwap, U256, u32, FiatQuote)> = if existing_phase.is_none() {
        #[cfg(feature = "network-prover")]
        {
            let fiat_quote = match supplied_quote {
                Some(quote) => quote.clone(),
                None => clients.prices.quote().await?,
            };
            let report = preflight_with_quote(config, clients, swap_id, bid, &fiat_quote).await?;
            let deployment = &clients.deployment;
            let live = contract.live_swap(swap_id).await?;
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
            Some((live, bond, deployment.bond_bps, fiat_quote))
        }
        #[cfg(not(feature = "network-prover"))]
        {
            let _ = supplied_quote;
            bail!(
                "fresh bidding requires the network-prover feature; this build may only recover an already signed bid"
            )
        }
    } else {
        None
    };
    // The prover setup/quote path may be slow. Run it without holding the
    // state mutex so committed swaps can still record recovery progress.
    // Aggregate cap reservations below serialize concurrent admissions
    // against this live balance.
    if fresh.is_some() {
        prebid_requester_balance(config, clients).await?;
    }
    // Serialize Ethereum signing/broadcast within this process. Copy the
    // state while its mutex is held, then release it before network I/O.
    let irreversible = acquire_ethereum_operation().await;
    let (phase, state_snapshot) = {
        let store = open_state(state)?;
        store
            .state
            .ensure_shared_stage_turn(&key, SharedStage::EthereumSigner)?;
        let phase = store.state.record(&key)?.map(|record| record.phase);
        (phase, store.state.clone())
    };
    let transaction = if let Some(phase) = phase {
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
        transaction
    } else {
        state_snapshot.ensure_new_bid_allowed()?;
        let (live, bond, bond_bps, fiat_quote) =
            fresh.context("new bid lost its preflight context")?;
        let current = contract.live_swap(swap_id).await?;
        ensure!(current == live, "intent terms changed after preflight");
        ensure!(
            fiat_quote.bid_xmr_atomic(&config.pricing, current.eth_principal)? >= bid,
            "fiat-derived bid changed before signing"
        );
        let wallet_balance = clients.wallet.balance();
        let bidder_balance = contract.account_balance(contract.signer_address()?);
        let requester_balance = current_prebid_requester_balance(config, clients);
        let (wallet_balance, bidder_balance, requester_balance) =
            tokio::try_join!(wallet_balance, bidder_balance, requester_balance)?;
        let capacity = BidCapacity {
            current_bid: bid,
            current_bond: bond,
            wallet_unlocked: wallet_balance.unlocked_balance,
            bidder_balance,
            requester_balance_wei: requester_balance,
        };
        ensure_aggregate_capacity(config, &state_snapshot, &key, bond_bps, capacity)?;
        let local_next_nonce = next_local_evm_nonce(&state_snapshot);
        let transaction = contract
            .sign_bid(swap_id, bid, bond, local_next_nonce)
            .await?;
        // Signing performs provider reads and simulation. Revalidate every
        // volatile admission input before making the signature durable.
        fiat_quote.ensure_fresh()?;
        let current = contract.live_swap(swap_id).await?;
        ensure!(
            current == live,
            "intent terms changed while signing the bid"
        );
        let mut store = open_state(state)?;
        store
            .state
            .ensure_shared_stage_turn(&key, SharedStage::EthereumSigner)?;
        store.state.ensure_new_bid_allowed()?;
        ensure!(
            store.state.record(&key)?.is_none(),
            "another bid commitment appeared while signing"
        );
        ensure!(
            store.state.nonterminal_swap_count() < config.policy.maximum_concurrent_swaps,
            "active-swap admission limit became full while signing"
        );
        ensure!(
            next_local_evm_nonce(&store.state) == local_next_nonce,
            "durable EVM nonce changed while signing the bid"
        );
        ensure_aggregate_capacity(config, &store.state, &key, bond_bps, capacity)?;
        let record = store.state.record_mut(&key)?;
        record.intent_created_block_number = creation_block;
        record.bid_xmr_amount = Some(bid);
        save_live_snapshot(record, &live)?;
        record.bid_transaction_hash = Some(format!("{:#x}", transaction.hash));
        record.bid_raw_transaction = Some(transaction.raw_hex());
        record.advance(PaymentPhase::BidBroadcast)?;
        store.save()?;
        transaction
    };
    contract.broadcast(&transaction).await?;
    drop(irreversible);
    let already_confirmed = phase.is_some_and(|phase| phase >= PaymentPhase::BidConfirmed);
    let receipt = contract.wait_confirmed(transaction.hash).await?;
    if !already_confirmed {
        let mut store = open_state(state)?;
        if store.state.record(&key)?.expect("bid record").phase < PaymentPhase::BidConfirmed {
            let record = store.state.record_mut(&key)?;
            record.bid_nonce_consumed = true;
            record.advance(if receipt.succeeded {
                PaymentPhase::BidConfirmed
            } else {
                PaymentPhase::Expired
            })?;
            store.save()?;
        }
    }
    ensure!(receipt.succeeded, "bid transaction reverted");
    Ok(receipt)
}

/// Wait for the auction result itself to become final under configured EVM
/// depth and verify this signer is still the awarded solver.
pub async fn confirm_award(
    clients: &ProcessClients,
    state: &StateStore,
    swap_id: [u8; 32],
) -> Result<u64> {
    let contract = &clients.ethereum;
    let key = format_bytes32(swap_id);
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
        let award = contract.live_swap(swap_id).await?;
        let confirmation_block = revalidate_award_anchor(&contract, &record).await?;
        ensure_live_matches_snapshot(&award, &record)?;
        if award.best_solver != contract.signer_address()? {
            return Err(AuctionNotAwarded.into());
        }
        ensure!(
            award.best_xmr_amount == record.bid_xmr_amount.context("bid state omitted amount")?,
            "winning quote differs from the locally confirmed bid"
        );
        return Ok(confirmation_block);
    }
    let first = contract.latest_clock().await?;
    let anchor = contract.block_clock(first.number).await?;
    if anchor.timestamp < auction_end {
        return Err(AuctionPending.into());
    }
    let anchor_number = anchor.number;
    let anchor_hash = anchor.hash;
    let confirmation_block = contract
        .wait_canonical_confirmations(anchor_number, anchor_hash)
        .await?;
    let award = contract.live_swap(swap_id).await?;
    let canonical_anchor = contract.block_clock(anchor_number).await?;
    ensure!(
        canonical_anchor.hash == anchor_hash && canonical_anchor.timestamp >= auction_end,
        "award anchor is no longer the canonical auction-closed block"
    );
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
    Ok(confirmation_block)
}

/// Create and sign one unrelayed Monero transaction. A durable
/// `payment_preparing` marker is committed first. Re-running from that phase
/// safely asks the official wallet to create a replacement because
/// `do_not_relay = true` neither commits the lost transaction nor marks its
/// selected outputs spent.
pub async fn prepare_payment(
    config: &Config,
    clients: &ProcessClients,
    state: &StateStore,
    swap_id: [u8; 32],
) -> Result<String> {
    let key = format_bytes32(swap_id);
    confirm_award(clients, state, swap_id).await?;
    let contract = &clients.ethereum;
    let daemon = &clients.monero;
    let wallet = &clients.wallet;
    let existing = {
        let store = open_state(state)?;
        store
            .state
            .record(&key)?
            .cloned()
            .context("swap has no local state")?
    };
    let phase = existing.phase;
    if phase >= PaymentPhase::PaymentPrepared {
        return existing
            .payment_txid
            .context("prepared payment state omitted txid");
    }
    ensure!(
        payment_preparation_is_retryable(phase),
        "payment creation is allowed only after an award and before a payment is durably prepared"
    );
    let live = contract.live_swap(swap_id).await?;
    ensure_live_matches_snapshot(&live, &existing)?;
    let clock = contract.latest_clock().await?;
    ensure_payment_deadline_reserve(
        live.deadline_timestamp,
        clock.timestamp,
        config.policy.minimum_seconds_before_payment,
        "prepare the Monero payment",
    )?;
    ensure!(
        live.best_solver == contract.signer_address()?,
        "solver is no longer the winner"
    );
    let (current_monero_tip, _) = trusted_daemon_state(&daemon).await?;
    ensure_wallet_ready(&wallet, current_monero_tip).await?;
    ensure_minimum_payment_height_is_relayable(current_monero_tip, live.min_payment_height)?;
    let amount = live.best_xmr_amount;
    let address =
        std::str::from_utf8(&live.recipient_address).context("recipient address is not UTF-8")?;

    let _irreversible = acquire_monero_operation().await;
    let live = contract.live_swap(swap_id).await?;
    ensure_live_matches_snapshot(&live, &existing)?;
    let clock = contract.latest_clock().await?;
    ensure_payment_deadline_reserve(
        live.deadline_timestamp,
        clock.timestamp,
        config.policy.minimum_seconds_before_payment,
        "prepare the Monero payment",
    )?;
    {
        let mut store = open_state(state)?;
        store
            .state
            .ensure_shared_stage_turn(&key, SharedStage::MoneroWallet)?;
        ensure!(
            !store.state.swaps.iter().any(|(candidate_key, record)| {
                candidate_key != &key
                    && matches!(
                        record.phase,
                        PaymentPhase::PaymentPreparing | PaymentPhase::PaymentPrepared
                    )
            }),
            "another swap has an unresolved Monero transaction preparation"
        );
        let record = store.state.record_mut(&key)?;
        ensure!(
            payment_preparation_is_retryable(record.phase),
            "payment preparation state changed before wallet call"
        );
        record.advance(PaymentPhase::PaymentPreparing)?;
        store.save()?;
    }
    let prepared = wallet
        .prepare_transfer(&TransferRequest {
            address,
            amount,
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
    let mut store = open_state(state)?;
    ensure!(
        !store.state.swaps.iter().any(|(candidate_key, record)| {
            candidate_key != &key
                && record
                    .payment_txid
                    .as_deref()
                    .is_some_and(|existing| existing.eq_ignore_ascii_case(&normalized_txid))
        }),
        "payment txid is already assigned to another local swap"
    );
    let record = store.state.record_mut(&key)?;
    ensure!(
        record.phase == PaymentPhase::PaymentPreparing,
        "payment state changed during wallet preparation"
    );
    record.payment_txid = Some(normalized_txid.clone());
    record.payment_tx_metadata = Some(prepared.tx_metadata);
    record.payment_tx_blob = Some(prepared.tx_blob);
    record.payment_out_proof = Some(payment_out_proof);
    record.advance(PaymentPhase::PaymentPrepared)?;
    store.save()?;
    Ok(normalized_txid)
}

fn payment_preparation_is_retryable(phase: PaymentPhase) -> bool {
    matches!(
        phase,
        PaymentPhase::Awarded | PaymentPhase::PaymentPreparing
    )
}

/// Relay the exact transaction saved by `prepare_payment`.
pub async fn relay_payment(
    config: &Config,
    clients: &ProcessClients,
    state: &StateStore,
    swap_id: [u8; 32],
) -> Result<String> {
    let key = format_bytes32(swap_id);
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
        record.phase >= PaymentPhase::PaymentPrepared,
        "payment is not prepared"
    );
    let expected = record
        .payment_txid
        .clone()
        .context("payment state omitted txid")?;
    if record.phase >= PaymentPhase::PaymentRelayed {
        return Ok(expected);
    }
    ensure!(
        record.phase == PaymentPhase::PaymentPrepared,
        "payment relay is not allowed from phase {:?}",
        record.phase
    );
    let live = contract.live_swap(swap_id).await?;
    ensure_live_matches_snapshot(&live, &record)?;
    ensure!(
        live.best_solver == contract.signer_address()?,
        "solver is no longer the awarded winner"
    );
    ensure!(
        live.best_xmr_amount == record.bid_xmr_amount.context("bid state omitted amount")?,
        "live award amount differs from the prepared payment"
    );
    let (current_monero_tip, _) = trusted_daemon_state(&daemon).await?;
    ensure_wallet_ready(&wallet, current_monero_tip).await?;
    ensure_minimum_payment_height_is_relayable(current_monero_tip, live.min_payment_height)?;
    // Re-read the EVM binding state after the trusted Monero daemon call and at the
    // irreversible boundary so a reorganization cannot cause payment under an
    // unfinalized or changed award.
    let live = contract.live_swap(swap_id).await?;
    ensure_live_matches_snapshot(&live, &record)?;
    ensure!(
        live.best_solver == contract.signer_address()?,
        "solver is no longer the awarded winner"
    );
    ensure!(
        live.best_xmr_amount == record.bid_xmr_amount.context("bid state omitted amount")?,
        "live award amount differs from the prepared payment"
    );
    revalidate_award_anchor(&contract, &record).await?;
    let clock = contract.latest_clock().await?;
    ensure_payment_relay_deadline(
        live.deadline_timestamp,
        clock.timestamp,
        config.policy.minimum_seconds_before_payment,
        record.payment_relay_tip.is_some(),
    )?;
    let _irreversible = acquire_monero_operation().await;
    open_state(state)?
        .state
        .ensure_shared_stage_turn(&key, SharedStage::MoneroWallet)?;
    let live = contract.live_swap(swap_id).await?;
    ensure_live_matches_snapshot(&live, &record)?;
    ensure!(
        live.best_solver == contract.signer_address()?,
        "solver is no longer the awarded winner"
    );
    revalidate_award_anchor(&contract, &record).await?;
    let clock = contract.latest_clock().await?;
    ensure_payment_relay_deadline(
        live.deadline_timestamp,
        clock.timestamp,
        config.policy.minimum_seconds_before_payment,
        record.payment_relay_tip.is_some(),
    )?;
    {
        let mut store = open_state(state)?;
        let record = store.state.record_mut(&key)?;
        if record.payment_relay_tip.is_none() {
            record.payment_relay_tip = Some(current_monero_tip);
            store.save()?;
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
        }
    }
    let mut store = open_state(state)?;
    let record = store.state.record_mut(&key)?;
    if record.phase < PaymentPhase::PaymentRelayed {
        ensure!(
            record.phase == PaymentPhase::PaymentPrepared,
            "payment state changed during relay"
        );
        record.advance(PaymentPhase::PaymentRelayed)?;
        store.save()?;
    }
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
    let contract = &clients.ethereum;
    let daemon = &clients.monero;
    let wallet = &clients.wallet;
    let (trusted_tip, _) = trusted_daemon_state(&daemon).await?;
    ensure_wallet_ready(&wallet, trusted_tip).await?;
    let key = format_bytes32(swap_id);
    let record = {
        let store = open_state(state)?;
        store
            .state
            .record(&key)?
            .cloned()
            .context("swap has no local state")?
    };
    ensure!(
        record.phase >= PaymentPhase::PaymentRelayed,
        "payment is not relayed"
    );
    if record.phase >= PaymentPhase::PaymentConfirmed {
        return record
            .payment_height
            .context("payment state omitted height");
    }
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
    let proof = record
        .payment_out_proof
        .as_deref()
        .context("payment state omitted OutProofV2")?;
    let address = std::str::from_utf8(&live.recipient_address)?;
    let message = payment_proof_message(swap_id);
    let payment_height = loop {
        let checked = wallet
            .check_transaction_proof(&txid_owned, address, &message, proof)
            .await?;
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
                daemon_tx.tx_hash.is_empty() || daemon_tx.tx_hash.eq_ignore_ascii_case(&txid_owned),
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
            break daemon_tx.block_height;
        }
        let clock = contract.latest_clock().await?;
        ensure_before_settlement_deadline(
            live.deadline_timestamp,
            clock.timestamp,
            "rebroadcast or wait for Monero payment inclusion",
        )?;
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
        let clock = contract.latest_clock().await?;
        ensure_before_settlement_deadline(
            live.deadline_timestamp,
            clock.timestamp,
            "wait for Monero payment inclusion",
        )?;
        sleep(Duration::from_secs(config.monero.payment_poll_seconds)).await;
    };
    ensure!(
        payment_height >= live.min_payment_height,
        "payment inclusion is below the intent height floor"
    );
    let mut store = open_state(state)?;
    let record = store.state.record_mut(&key)?;
    if record.phase < PaymentPhase::PaymentConfirmed {
        ensure!(
            record.phase == PaymentPhase::PaymentRelayed,
            "payment state changed during confirmation"
        );
        record.payment_height = Some(payment_height);
        record.advance(PaymentPhase::PaymentConfirmed)?;
        store.save()?;
    }
    Ok(payment_height)
}

/// Construct and save the canonical private guest vector. RandomX is not run
/// locally here and no proof request is submitted.
pub async fn build_witness(
    config: &Config,
    clients: &ProcessClients,
    state: &StateStore,
    swap_id: [u8; 32],
    output_path: &Path,
) -> Result<String> {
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
        let digest = hex::encode(Sha256::digest(encoded));
        ensure!(
            Some(&digest) == record.witness_sha256.as_ref(),
            "recorded witness digest mismatch"
        );
        return Ok(digest);
    }
    let live = contract.live_swap(swap_id).await?;
    ensure_live_matches_snapshot(&live, &record)?;
    ensure!(
        live.best_solver == contract.signer_address()?,
        "solver is no longer the winner"
    );
    let txid_text = record
        .payment_txid
        .as_deref()
        .context("payment state omitted txid")?;
    let txid = parse_bytes32(txid_text, "payment txid")?;
    ensure!(
        !contract.transaction_used(txid).await?,
        "payment txid was consumed before settlement"
    );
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
    let prepared = WitnessBuilder::new(daemon)
        .build(statement, txid, proof)
        .await?;
    prepared.write_atomic(output_path)?;
    let digest = hex::encode(prepared.sha256());
    let mut store = open_state(state)?;
    let record = store.state.record_mut(&key)?;
    if record.phase < PaymentPhase::WitnessBuilt {
        ensure!(
            record.phase == PaymentPhase::PaymentConfirmed,
            "payment state changed during witness construction"
        );
        record.witness_path = Some(output_path.to_path_buf());
        record.witness_sha256 = Some(digest.clone());
        record.payment_height = Some(prepared.payment_height);
        record.advance(PaymentPhase::WitnessBuilt)?;
        store.save()?;
    }
    Ok(digest)
}

/// Persist signed settlement before broadcast and confirm exact txid
/// consumption.
pub async fn settle(
    clients: &ProcessClients,
    state: &StateStore,
    swap_id: [u8; 32],
) -> Result<ConfirmedReceipt> {
    let contract = &clients.ethereum;
    let key = format_bytes32(swap_id);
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
        transaction
    } else {
        ensure!(
            record.phase == PaymentPhase::ProofReady
                || (record.phase == PaymentPhase::SettlementBroadcast
                    && record.settlement_nonce_consumed),
            "new settlement signing is not allowed from phase {:?}",
            record.phase
        );
        let live = contract.live_swap(swap_id).await?;
        ensure_live_matches_snapshot(&live, &record)?;
        ensure!(
            live.best_solver == contract.signer_address()?,
            "solver is no longer the awarded winner"
        );
        let clock = contract.latest_clock().await?;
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
        let transaction = contract
            .sign_settlement(swap_id, txid, proof, local_next_nonce)
            .await?;
        let live = contract.live_swap(swap_id).await?;
        ensure_live_matches_snapshot(&live, &record)?;
        ensure!(
            live.best_solver == contract.signer_address()?,
            "solver is no longer the awarded winner"
        );
        let clock = contract.latest_clock().await?;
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
        transaction
    };
    contract.broadcast(&transaction).await?;
    drop(irreversible);
    let receipt = contract.wait_confirmed(transaction.hash).await?;
    let txid_used = receipt.succeeded && contract.transaction_used(txid).await?;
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
    Ok(receipt)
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
        unacknowledged_bond_loss_count,
        bond_losses,
        bid_xmr_amount: record.bid_xmr_amount,
        bid_xmr: record.bid_xmr_amount.map(format_xmr),
        bid_transaction_hash: record.bid_transaction_hash,
        bid_nonce_consumed: record.bid_nonce_consumed,
        payment_txid: record.payment_txid,
        payment_height: record.payment_height,
        payment_relay_tip: record.payment_relay_tip,
        payment_rebroadcast_daemon: record.payment_rebroadcast_daemon,
        payment_rebroadcast_tip: record.payment_rebroadcast_tip,
        witness_path: record.witness_path.map(|path| path.display().to_string()),
        witness_sha256: record.witness_sha256,
        proof_request_id: record.proof_request_id,
        evm_proof_path: record.evm_proof_path.map(|path| path.display().to_string()),
        settlement_transaction_hash: record.settlement_transaction_hash,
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

#[cfg(feature = "network-prover")]
async fn prebid_requester_balance(config: &Config, clients: &ProcessClients) -> Result<u128> {
    Ok(crate::prover::ensure_prebid_ready(config, clients)
        .await?
        .balance_wei)
}

#[cfg(feature = "network-prover")]
async fn current_prebid_requester_balance(
    config: &Config,
    clients: &ProcessClients,
) -> Result<u128> {
    Ok(crate::prover::account(config, clients).await?.balance_wei)
}

#[cfg(not(feature = "network-prover"))]
async fn prebid_requester_balance(_config: &Config, _clients: &ProcessClients) -> Result<u128> {
    bail!(
        "fresh bidding requires the network-prover feature; this build may only recover an already signed bid"
    )
}

#[cfg(not(feature = "network-prover"))]
async fn current_prebid_requester_balance(
    _config: &Config,
    _clients: &ProcessClients,
) -> Result<u128> {
    bail!(
        "fresh bidding requires the network-prover feature; this build may only recover an already signed bid"
    )
}

fn ensure_aggregate_capacity(
    config: &Config,
    state: &crate::state::SolverState,
    current_key: &str,
    bond_bps: u32,
    capacity: BidCapacity,
) -> Result<()> {
    let fee_reserve = config.monero.fee_reserve_atomic()?;
    let mut required_xmr = capacity
        .current_bid
        .checked_add(fee_reserve)
        .context("current XMR reservation overflow")?;
    for (key, record) in &state.swaps {
        if key != current_key
            && record.phase >= PaymentPhase::BidBroadcast
            && record.phase < PaymentPhase::PaymentRelayed
        {
            required_xmr = required_xmr
                .checked_add(record.bid_xmr_amount.context("active bid omitted amount")?)
                .and_then(|value| value.checked_add(fee_reserve))
                .context("aggregate XMR reservation overflow")?;
        }
    }
    ensure!(
        capacity.wallet_unlocked >= required_xmr,
        "wallet balance cannot cover all outstanding swap bids and fee reserves"
    );

    let bid_gas = U256::from(config.ethereum.bid_gas_limit)
        .checked_mul(U256::from(config.ethereum.max_fee_per_gas_wei))
        .context("bid gas reservation overflow")?;
    let settlement_gas = U256::from(config.ethereum.settle_gas_limit)
        .checked_mul(U256::from(config.ethereum.max_fee_per_gas_wei))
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
    Ok(())
}

const fn next_local_evm_nonce(state: &crate::state::SolverState) -> Option<u64> {
    state.next_evm_nonce()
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
    if !payment_rebroadcast_due(payment.relay_tip, current_tip)? {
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
    // merely behind the trusted daemon.
    if let Ok(transactions) = trusted_daemon
        .transactions(&[payment.txid.to_owned()], true)
        .await
        && let Some(transaction) = transactions.into_iter().next()
    {
        ensure!(
            !transaction.double_spend_seen,
            "trusted Monero daemon marks the stalled payment double-spent"
        );
        if transaction.block_height != 0 && !transaction.in_pool {
            return Ok(());
        }
    }

    ensure!(
        rebroadcast_daemons.len() == config.monero.rebroadcast_daemon_urls.len(),
        "remote Monero relay client count differs from configuration"
    );
    let mut accepted = 0usize;
    let mut first_accepted_url = None;
    let mut failures = Vec::new();
    for (url, daemon) in config
        .monero
        .rebroadcast_daemon_urls
        .iter()
        .zip(rebroadcast_daemons)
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
            }
            Err(error) => failures.push(format!("{url}: {error:#}")),
        }
    }
    ensure!(
        accepted != 0,
        "every remote Monero relay rejected or failed the stored transaction: {}",
        failures.join("; ")
    );
    if !failures.is_empty() {
        eprintln!(
            "stored Monero transaction was accepted by {accepted} relay(s); {} relay attempt(s) failed: {}",
            failures.len(),
            failures.join("; ")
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
    record: &crate::state::SwapRecord,
) -> Result<u64> {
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
    Ok(confirmation)
}

pub(crate) fn ensure_before_settlement_deadline(
    deadline: alloy::primitives::U256,
    now: u64,
    action: &str,
) -> Result<()> {
    let deadline =
        u64::try_from(deadline).context("settlement deadline does not fit host clock")?;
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
    ensure!(
        deadline
            .checked_sub(now)
            .is_some_and(|remaining| remaining >= minimum_remaining),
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
    use super::{
        BidCapacity, ensure_aggregate_capacity, ensure_before_settlement_deadline,
        ensure_payment_deadline_reserve, ensure_payment_relay_deadline, parse_bytes32,
        payment_preparation_is_retryable, payment_rebroadcast_due, read_hex_file, resume_bidding,
    };
    use crate::{
        Config,
        state::{PaymentPhase, StateStore},
    };
    use alloy::primitives::{Address, U256};

    const TEST_BOND_BPS: u32 = 1_000;

    fn state_domain(config: &Config) -> crate::config::StateDomain {
        config.state_domain_for_signer(Address::repeat_byte(0x44))
    }

    #[test]
    fn aggregate_capacity_reserves_other_unrelayed_swaps() {
        let config: Config = toml::from_str(include_str!("../config/example.toml")).unwrap();
        let directory = tempfile::tempdir().unwrap();
        let store =
            StateStore::open(&directory.path().join("state.json"), &state_domain(&config)).unwrap();
        let mut state = store.session().unwrap().state.clone();
        let other = state.record_mut(&format!("0x{}", "22".repeat(32))).unwrap();
        other.phase = PaymentPhase::BidBroadcast;
        other.bid_xmr_amount = Some(1_000_000_000_000);
        other.intent_eth_principal_wei = Some("1000000000000000000".to_owned());

        let current_bid = 1_000_000_000_000;
        let current_bond = U256::from(100_000_000_000_000_000_u128);
        assert!(
            ensure_aggregate_capacity(
                &config,
                &state,
                &format!("0x{}", "11".repeat(32)),
                TEST_BOND_BPS,
                BidCapacity {
                    current_bid,
                    current_bond,
                    wallet_unlocked: current_bid + config.monero.fee_reserve_atomic().unwrap(),
                    bidder_balance: U256::MAX,
                    requester_balance_wei: u128::MAX,
                },
            )
            .is_err()
        );
        ensure_aggregate_capacity(
            &config,
            &state,
            &format!("0x{}", "11".repeat(32)),
            TEST_BOND_BPS,
            BidCapacity {
                current_bid,
                current_bond,
                wallet_unlocked: 2 * (current_bid + config.monero.fee_reserve_atomic().unwrap()),
                bidder_balance: U256::MAX,
                requester_balance_wei: u128::MAX,
            },
        )
        .unwrap();
    }

    #[test]
    fn aggregate_capacity_reserves_prover_funds_for_every_unfinished_swap() {
        let config: Config = toml::from_str(include_str!("../config/example.toml")).unwrap();
        let directory = tempfile::tempdir().unwrap();
        let store =
            StateStore::open(&directory.path().join("state.json"), &state_domain(&config)).unwrap();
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
            ensure_aggregate_capacity(
                &config,
                &state,
                &current_key,
                TEST_BOND_BPS,
                BidCapacity {
                    current_bid: 1,
                    current_bond: U256::ZERO,
                    wallet_unlocked: u64::MAX,
                    bidder_balance: U256::MAX,
                    requester_balance_wei: two_reservations - 1,
                },
            )
            .is_err()
        );
        ensure_aggregate_capacity(
            &config,
            &state,
            &current_key,
            TEST_BOND_BPS,
            BidCapacity {
                current_bid: 1,
                current_bond: U256::ZERO,
                wallet_unlocked: u64::MAX,
                bidder_balance: U256::MAX,
                requester_balance_wei: two_reservations,
            },
        )
        .unwrap();

        state
            .record_mut(&format!("0x{}", "22".repeat(32)))
            .unwrap()
            .phase = PaymentPhase::ProofReady;
        ensure_aggregate_capacity(
            &config,
            &state,
            &current_key,
            TEST_BOND_BPS,
            BidCapacity {
                current_bid: 1,
                current_bond: U256::ZERO,
                wallet_unlocked: u64::MAX,
                bidder_balance: U256::MAX,
                requester_balance_wei: cushion.checked_add(cap).unwrap(),
            },
        )
        .unwrap();

        assert!(
            ensure_aggregate_capacity(
                &config,
                &state,
                &current_key,
                TEST_BOND_BPS,
                BidCapacity {
                    current_bid: 1,
                    current_bond: U256::ZERO,
                    wallet_unlocked: u64::MAX,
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

        let state = StateStore::open(&config.storage.state_file, &state_domain(&config)).unwrap();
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

    #[test]
    fn only_unrelayed_payment_preparation_is_retryable() {
        assert!(payment_preparation_is_retryable(PaymentPhase::Awarded));
        assert!(payment_preparation_is_retryable(
            PaymentPhase::PaymentPreparing
        ));
        assert!(!payment_preparation_is_retryable(
            PaymentPhase::BidConfirmed
        ));
        assert!(!payment_preparation_is_retryable(
            PaymentPhase::PaymentPrepared
        ));
        assert!(!payment_preparation_is_retryable(
            PaymentPhase::PaymentRelayed
        ));
    }
}
