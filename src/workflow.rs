//! Crash-safe orchestration for the solver's irreversible actions.

use std::{
    fs,
    path::Path,
    time::{SystemTime, UNIX_EPOCH},
};

use alloy::primitives::U256;
use anyhow::{Context, Result, bail, ensure};
use chainjump_protocol::Statement;
use serde::Serialize;
use sha2::{Digest as _, Sha256};
use tokio::time::{Duration, sleep};

use crate::{
    Config,
    config::format_xmr,
    ethereum::{ChainjumpContract, ConfirmedReceipt, LiveSwap, SignedTransaction},
    monero::{WitnessBuilder, transaction_blob_id},
    preflight::{
        PreflightReport, daemon_tip_quorum, ensure_minimum_payment_height_is_relayable,
        ensure_wallet_ready, preflight,
    },
    pricing::FiatQuote,
    rpc::{MoneroDaemon, MoneroWallet, RpcCredentials, TransferRequest},
    state::{
        BondLoss, PaymentPhase, SharedStage, SolverInstanceGuard, StateStore, WalletOperationGuard,
    },
};

#[cfg(feature = "network-prover")]
use crate::{preflight::preflight_with_quote, pricing::PriceOracle};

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
    pub phase: PaymentPhase,
    pub recovery_required: bool,
    pub new_bidding_halted_for_bond_loss: bool,
    pub unacknowledged_bond_loss_count: usize,
    pub bond_losses: Vec<BondLoss>,
    #[serde(skip)]
    pub(crate) bid_xmr_amount: Option<u64>,
    pub bid_xmr: Option<String>,
    pub bid_transaction_hash: Option<String>,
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

struct BidCapacity {
    current_bid: u64,
    current_bond: U256,
    wallet_unlocked: u64,
    bidder_balance: U256,
    requester_balance_wei: u128,
}

pub async fn check_preflight(
    config: &Config,
    swap_id: [u8; 32],
    bid: u64,
) -> Result<PreflightReport> {
    let contract = ChainjumpContract::connect(&config.ethereum, true).await?;
    let (daemons, wallet) = monero_clients(config)?;
    preflight(config, &contract, &daemons, &wallet, swap_id, bid).await
}

/// Persist a signed bid before broadcast, then wait for configured canonical
/// confirmations. Re-running resumes the same raw transaction.
pub async fn place_bid(config: &Config, swap_id: [u8; 32], bid: u64) -> Result<ConfirmedReceipt> {
    place_bid_inner(config, swap_id, bid, None).await
}

/// Autonomous entry point which binds calculation and preflight to one fully
/// validated exchange snapshot. Resuming an already signed bid never consults
/// pricing, so an oracle outage cannot strand an existing commitment.
#[cfg(feature = "network-prover")]
pub(crate) async fn place_bid_with_quote(
    config: &Config,
    swap_id: [u8; 32],
    bid: u64,
    fiat_quote: &FiatQuote,
) -> Result<ConfirmedReceipt> {
    place_bid_inner(config, swap_id, bid, Some(fiat_quote)).await
}

async fn place_bid_inner(
    config: &Config,
    swap_id: [u8; 32],
    bid: u64,
    supplied_quote: Option<&FiatQuote>,
) -> Result<ConfirmedReceipt> {
    let contract = ChainjumpContract::connect(&config.ethereum, true).await?;
    let key = format_bytes32(swap_id);
    let existing_phase = {
        let store = open_state(config)?;
        let phase = store
            .state
            .record(&key)?
            .map_or(PaymentPhase::Observed, |record| record.phase);
        if phase == PaymentPhase::Observed {
            store.state.ensure_new_bid_allowed()?;
        }
        phase
    };
    let fresh: Option<(LiveSwap, U256, FiatQuote)> = if existing_phase == PaymentPhase::Observed {
        #[cfg(feature = "network-prover")]
        {
            let fiat_quote = match supplied_quote {
                Some(quote) => quote.clone(),
                None => PriceOracle::new(&config.pricing)?.quote().await?,
            };
            let (daemons, wallet) = monero_clients(config)?;
            let report = preflight_with_quote(
                config,
                &contract,
                &daemons,
                &wallet,
                swap_id,
                bid,
                &fiat_quote,
            )
            .await?;
            let deployment = contract.deployment().await?;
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
            Some((live, bond, fiat_quote))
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
    // The prover setup/quote path may be slow. Run it immediately before, but
    // never while holding, the global durable-state lock: committed swaps must
    // remain able to record recovery progress. Aggregate cap reservations
    // below serialize concurrent admissions against this live balance.
    let requester_balance = if fresh.is_some() {
        Some(prebid_requester_balance(config).await?)
    } else {
        None
    };

    // Signing and first broadcast stay under the shared state lock so all swap
    // workers serialize access to the signer's pending nonce. The potentially
    // long confirmation wait does not hold that lock.
    let (transaction, already_confirmed) = {
        let mut store = open_state(config)?;
        store
            .state
            .ensure_shared_stage_turn(&key, SharedStage::EthereumSigner)?;
        let phase = store
            .state
            .record(&key)?
            .map_or(PaymentPhase::Observed, |record| record.phase);
        let transaction = if phase >= PaymentPhase::BidBroadcast {
            ensure!(
                phase <= PaymentPhase::BidConfirmed,
                "bid rebroadcast is not allowed from phase {phase:?}"
            );
            let record = store
                .state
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
            store.state.ensure_new_bid_allowed()?;
            let (live, bond, fiat_quote) = fresh.context("new bid lost its preflight context")?;
            let current = contract.live_swap(swap_id).await?;
            ensure!(current == live, "intent terms changed after preflight");
            ensure!(
                fiat_quote.bid_xmr_atomic(&config.pricing, current.eth_principal)? >= bid,
                "fiat-derived bid changed before signing"
            );
            let (_, wallet) = monero_clients(config)?;
            let wallet_balance = wallet.balance(config.monero.account_index);
            let bidder_balance = contract.account_balance(contract.signer_address()?);
            let (wallet_balance, bidder_balance) =
                tokio::try_join!(wallet_balance, bidder_balance)?;
            ensure_aggregate_capacity(
                config,
                &store.state,
                &key,
                BidCapacity {
                    current_bid: bid,
                    current_bond: bond,
                    wallet_unlocked: wallet_balance.unlocked_balance,
                    bidder_balance,
                    requester_balance_wei: requester_balance
                        .context("new bid omitted prover readiness balance")?,
                },
            )?;
            let clock = contract.latest_clock().await?;
            ensure_deadline_queue_capacity(
                config,
                &store.state,
                &key,
                u64::try_from(live.auction_end_timestamp)
                    .context("auction timestamp does not fit host clock")?,
                u64::try_from(live.deadline_timestamp)
                    .context("deadline timestamp does not fit host clock")?,
                clock.timestamp,
            )?;
            let minimum_nonce = next_local_evm_nonce(&store.state)?;
            let transaction = contract.sign_bid(swap_id, bid, bond, minimum_nonce).await?;
            // Signing performs provider reads and simulation. A quote which
            // aged out during those checks must not authorize persistence or
            // broadcast; the unpersisted signature has no external effect.
            fiat_quote.ensure_fresh()?;
            let record = store.state.record_mut(&key)?;
            record.bid_xmr_amount = Some(bid);
            save_live_snapshot(record, &live)?;
            record.bid_transaction_hash = Some(format!("{:#x}", transaction.hash));
            record.bid_raw_transaction = Some(transaction.raw_hex());
            record.advance(PaymentPhase::BidBroadcast)?;
            store.save()?;
            transaction
        };
        contract.broadcast(&transaction).await?;
        (transaction, phase >= PaymentPhase::BidConfirmed)
    };
    let receipt = contract.wait_confirmed(transaction.hash).await?;
    if !already_confirmed {
        let mut store = open_state(config)?;
        if store.state.record(&key)?.expect("bid record").phase < PaymentPhase::BidConfirmed {
            store
                .state
                .record_mut(&key)?
                .advance(PaymentPhase::BidConfirmed)?;
            store.save()?;
        }
    }
    Ok(receipt)
}

/// Wait for the auction result itself to become final under configured EVM
/// depth and verify this signer is still the awarded solver.
pub async fn confirm_award(config: &Config, swap_id: [u8; 32]) -> Result<u64> {
    let contract = ChainjumpContract::connect(&config.ethereum, true).await?;
    let key = format_bytes32(swap_id);
    let record = {
        let store = open_state(config)?;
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
    let mut store = open_state(config)?;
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
pub async fn prepare_payment(config: &Config, swap_id: [u8; 32]) -> Result<String> {
    let _wallet_operation = WalletOperationGuard::acquire(&config.storage.state_file)?;
    let key = format_bytes32(swap_id);
    open_state(config)?
        .state
        .ensure_shared_stage_turn(&key, SharedStage::MoneroWallet)?;
    confirm_award(config, swap_id).await?;
    let contract = ChainjumpContract::connect(&config.ethereum, true).await?;
    let (daemons, wallet) = monero_clients(config)?;
    let existing = {
        let store = open_state(config)?;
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
    ensure_before_settlement_deadline(
        live.deadline_timestamp,
        clock.timestamp,
        "prepare the Monero payment",
    )?;
    ensure!(
        live.best_solver == contract.signer_address()?,
        "solver is no longer the winner"
    );
    let (current_monero_tip, highest_monero_tip, _) = daemon_tip_quorum(config, &daemons).await?;
    ensure_wallet_ready(config, &wallet, current_monero_tip, highest_monero_tip).await?;
    ensure_minimum_payment_height_is_relayable(current_monero_tip, live.min_payment_height)?;
    let amount = live.best_xmr_amount;
    let address =
        std::str::from_utf8(&live.recipient_address).context("recipient address is not UTF-8")?;

    {
        let mut store = open_state(config)?;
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
            account_index: config.monero.account_index,
            subaddress_indices: &config.monero.subaddress_indices,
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
        !contract.transaction_used(txid).await?,
        "payment txid is already consumed on chain"
    );
    let mut store = open_state(config)?;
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
pub async fn relay_payment(config: &Config, swap_id: [u8; 32]) -> Result<String> {
    let _wallet_operation = WalletOperationGuard::acquire(&config.storage.state_file)?;
    let key = format_bytes32(swap_id);
    open_state(config)?
        .state
        .ensure_shared_stage_turn(&key, SharedStage::MoneroWallet)?;
    confirm_award(config, swap_id).await?;
    let contract = ChainjumpContract::connect(&config.ethereum, true).await?;
    let (daemons, wallet) = monero_clients(config)?;
    let record = {
        let store = open_state(config)?;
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
    let (current_monero_tip, highest_monero_tip, _) = daemon_tip_quorum(config, &daemons).await?;
    ensure_wallet_ready(config, &wallet, current_monero_tip, highest_monero_tip).await?;
    ensure_minimum_payment_height_is_relayable(current_monero_tip, live.min_payment_height)?;
    // Re-read the EVM binding state after the Monero quorum call and at the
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
    ensure_before_settlement_deadline(
        live.deadline_timestamp,
        clock.timestamp,
        "relay the Monero payment",
    )?;
    {
        let mut store = open_state(config)?;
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
            let observed = daemons[0]
                .transactions(&[expected_unprefixed.to_owned()], true)
                .await
                .with_context(|| format!("wallet relay failed ({relay_error:#}); exact txid is not visible to the primary daemon"))?
                .into_iter()
                .next()
                .context("primary daemon omitted the precommitted payment after relay ambiguity")?;
            ensure!(
                observed.tx_hash.is_empty()
                    || observed.tx_hash.eq_ignore_ascii_case(expected_unprefixed),
                "primary daemon returned a different transaction after relay ambiguity"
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
    let mut store = open_state(config)?;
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
pub async fn confirm_payment(config: &Config, swap_id: [u8; 32]) -> Result<u64> {
    let contract = ChainjumpContract::connect(&config.ethereum, true).await?;
    let (daemons, wallet) = monero_clients(config)?;
    let (lowest_tip, highest_tip, _) = daemon_tip_quorum(config, &daemons).await?;
    ensure_wallet_ready(config, &wallet, lowest_tip, highest_tip).await?;
    let key = format_bytes32(swap_id);
    let record = {
        let store = open_state(config)?;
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
    let rebroadcast_daemons = monero_rebroadcast_clients(config)?;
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
    let transfer = loop {
        let transfer = wallet
            .transfer_by_txid(&txid_owned, config.monero.account_index)
            .await?;
        ensure!(
            transfer.transfer_type == "out",
            "wallet transfer is not outgoing"
        );
        ensure!(
            !transfer.double_spend_seen,
            "wallet marks payment double-spent"
        );
        ensure!(
            transfer.unlock_time == 0,
            "payment transaction has nonzero unlock_time"
        );
        if transfer.confirmations >= 1 && transfer.height != 0 {
            break transfer;
        }
        maybe_rebroadcast_payment(
            config,
            &daemons,
            &rebroadcast_daemons,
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
        transfer.fee <= config.monero.fee_reserve_atomic()?,
        "confirmed wallet fee exceeds the configured reserve"
    );
    ensure!(
        transfer.amount == live.best_xmr_amount,
        "wallet history reports a payment amount different from the award"
    );
    let address = std::str::from_utf8(&live.recipient_address)?;
    ensure!(
        transfer.destinations.len() == 1
            && transfer.destinations[0].address == address
            && transfer.destinations[0].amount == live.best_xmr_amount,
        "wallet history does not contain exactly the awarded destination and amount"
    );
    let daemon_tx = daemons[0]
        .transactions(std::slice::from_ref(&txid_owned), true)
        .await?
        .into_iter()
        .next()
        .context("daemon omitted payment transaction")?;
    ensure!(!daemon_tx.in_pool, "daemon still reports payment in pool");
    ensure!(
        !daemon_tx.double_spend_seen,
        "daemon marks payment double-spent"
    );
    ensure!(
        daemon_tx.block_height == transfer.height,
        "wallet and daemon payment heights differ"
    );
    ensure!(
        transfer.height >= live.min_payment_height,
        "payment inclusion is below the intent height floor"
    );
    let mut store = open_state(config)?;
    let record = store.state.record_mut(&key)?;
    if record.phase < PaymentPhase::PaymentConfirmed {
        ensure!(
            record.phase == PaymentPhase::PaymentRelayed,
            "payment state changed during confirmation"
        );
        record.payment_height = Some(transfer.height);
        record.advance(PaymentPhase::PaymentConfirmed)?;
        store.save()?;
    }
    Ok(transfer.height)
}

/// Construct and save the canonical private guest vector. RandomX is not run
/// locally here and no proof request is submitted.
pub async fn build_witness(
    config: &Config,
    swap_id: [u8; 32],
    output_path: &Path,
) -> Result<String> {
    confirm_payment(config, swap_id).await?;
    let contract = ChainjumpContract::connect(&config.ethereum, true).await?;
    let (daemons, wallet) = monero_clients(config)?;
    let key = format_bytes32(swap_id);
    let record = {
        let store = open_state(config)?;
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
    let prepared = WitnessBuilder::new(&daemons, &wallet, config.monero.minimum_daemon_responses)?
        .build(statement, txid)
        .await?;
    prepared.write_new_or_verify(output_path)?;
    let digest = hex::encode(prepared.sha256());
    let mut store = open_state(config)?;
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
pub async fn settle(config: &Config, swap_id: [u8; 32]) -> Result<ConfirmedReceipt> {
    let contract = ChainjumpContract::connect(&config.ethereum, true).await?;
    let key = format_bytes32(swap_id);
    let record = {
        let store = open_state(config)?;
        store
            .state
            .ensure_shared_stage_turn(&key, SharedStage::EthereumSigner)?;
        store
            .state
            .record(&key)?
            .cloned()
            .context("swap has no local state")?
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
    let transaction = if record.phase >= PaymentPhase::SettlementBroadcast {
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
            record.phase == PaymentPhase::ProofReady,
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
        let mut store = open_state(config)?;
        store
            .state
            .ensure_shared_stage_turn(&key, SharedStage::EthereumSigner)?;
        let current = store
            .state
            .record(&key)?
            .context("swap has no local state")?;
        ensure!(
            current.phase == PaymentPhase::ProofReady,
            "settlement state changed before signing"
        );
        let minimum_nonce = next_local_evm_nonce(&store.state)?;
        let transaction = contract
            .sign_settlement(swap_id, txid, proof, minimum_nonce)
            .await?;
        let record = store.state.record_mut(&key)?;
        record.settlement_transaction_hash = Some(format!("{:#x}", transaction.hash));
        record.settlement_raw_transaction = Some(transaction.raw_hex());
        record.advance(PaymentPhase::SettlementBroadcast)?;
        store.save()?;
        contract.broadcast(&transaction).await?;
        transaction
    };
    if record.phase >= PaymentPhase::SettlementBroadcast {
        contract.broadcast(&transaction).await?;
    }
    let receipt = contract.wait_confirmed(transaction.hash).await?;
    ensure!(
        contract.transaction_used(txid).await?,
        "confirmed settlement did not consume payment txid"
    );
    if already_settled {
        return Ok(receipt);
    }
    let mut store = open_state(config)?;
    let record = store.state.record_mut(&key)?;
    if record.phase < PaymentPhase::Settled {
        ensure!(
            record.phase == PaymentPhase::SettlementBroadcast,
            "settlement state changed during confirmation"
        );
        record.advance(PaymentPhase::Settled)?;
        store.save()?;
    }
    Ok(receipt)
}

pub fn status(config: &Config, swap_id: [u8; 32]) -> Result<SwapStatus> {
    let store = open_state(config)?;
    let key = format_bytes32(swap_id);
    let record = store.state.record(&key)?.cloned().unwrap_or_default();
    let bond_losses = store.state.bond_losses().cloned().collect::<Vec<_>>();
    let unacknowledged_bond_loss_count = store.state.unacknowledged_bond_loss_count();
    Ok(SwapStatus {
        swap_id: key,
        phase: record.phase,
        recovery_required: record.recovery_required,
        new_bidding_halted_for_bond_loss: unacknowledged_bond_loss_count > 0,
        unacknowledged_bond_loss_count,
        bond_losses,
        bid_xmr_amount: record.bid_xmr_amount,
        bid_xmr: record.bid_xmr_amount.map(format_xmr),
        bid_transaction_hash: record.bid_transaction_hash,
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
pub fn resume_bidding(config: &Config, swap_id: [u8; 32]) -> Result<ResumeBiddingReport> {
    let _instance = SolverInstanceGuard::acquire(&config.storage.state_file)?;
    let acknowledged_at_unix_seconds = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .context("system clock is before the Unix epoch")?
        .as_secs();
    ensure!(
        acknowledged_at_unix_seconds > 0,
        "system clock cannot produce a valid acknowledgement timestamp"
    );

    let key = format_bytes32(swap_id);
    let mut store = open_state(config)?;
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

pub fn monero_clients(config: &Config) -> Result<(Vec<MoneroDaemon>, MoneroWallet)> {
    let daemons = config
        .monero
        .daemon_urls
        .iter()
        .cloned()
        .map(MoneroDaemon::new)
        .collect::<Result<Vec<_>>>()?;
    let credentials = match (
        config.monero.wallet_rpc_username.as_ref(),
        config.wallet_password()?,
    ) {
        (Some(username), Some(password)) => Some(RpcCredentials::new(username.clone(), password)),
        (None, None) => None,
        _ => bail!("incomplete wallet RPC credentials"),
    };
    let wallet = MoneroWallet::new(config.monero.wallet_rpc_url.clone(), credentials)?;
    Ok((daemons, wallet))
}

fn open_state(config: &Config) -> Result<StateStore> {
    StateStore::open(&config.storage.state_file, &config.state_domain())
}

#[cfg(feature = "network-prover")]
async fn prebid_requester_balance(config: &Config) -> Result<u128> {
    Ok(crate::prover::ensure_prebid_ready(config)
        .await?
        .balance_wei)
}

#[cfg(not(feature = "network-prover"))]
async fn prebid_requester_balance(_config: &Config) -> Result<u128> {
    bail!(
        "fresh bidding requires the network-prover feature; this build may only recover an already signed bid"
    )
}

fn ensure_aggregate_capacity(
    config: &Config,
    state: &crate::state::SolverState,
    current_key: &str,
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
            let bond =
                ChainjumpContract::solver_bond(principal, config.ethereum.expected_bond_bps)?;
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

    // Reserve the configured worst-case request cost, not merely the current
    // quote, for every swap that can still need a paid proof. A request which
    // is already pending is conservatively counted against the live balance
    // until its verified proof is durable; double-reserving briefly is safer
    // than admitting an unfundable winning swap.
    let maximum_total_cost_wei = config.proof.maximum_total_cost_wei()?;
    let mut required_prove = config
        .proof
        .requester_balance_cushion_wei()?
        .checked_add(maximum_total_cost_wei)
        .context("SP1 requester cushion and current proof reservation overflow")?;
    for (key, record) in &state.swaps {
        if key != current_key
            && record.phase >= PaymentPhase::BidBroadcast
            && record.phase < PaymentPhase::ProofReady
        {
            required_prove = required_prove
                .checked_add(maximum_total_cost_wei)
                .context("aggregate proof requester reservation overflow")?;
        }
    }
    ensure!(
        capacity.requester_balance_wei >= required_prove,
        "SP1 requester balance cannot cover every outstanding swap's maximum proof cost plus the configured cushion"
    );
    Ok(())
}

#[derive(Debug)]
struct DeadlineObligation {
    swap_id: String,
    phase: PaymentPhase,
    auction_end: u64,
    deadline: u64,
}

/// Admit a bid only when every signed bid can be treated as a win and still
/// complete under a deliberately serial worst-case schedule. Shared work is
/// earliest-deadline first and every unresolved obligation consumes the same
/// fixed, operator-reviewed processing slot regardless of its current phase.
fn ensure_deadline_queue_capacity(
    config: &Config,
    state: &crate::state::SolverState,
    current_key: &str,
    current_auction_end: u64,
    current_deadline: u64,
    now: u64,
) -> Result<()> {
    let mut obligations = Vec::new();
    for (swap_id, record) in &state.swaps {
        if swap_id == current_key
            || record.phase < PaymentPhase::BidBroadcast
            || matches!(record.phase, PaymentPhase::Settled | PaymentPhase::Expired)
        {
            continue;
        }
        obligations.push(DeadlineObligation {
            swap_id: swap_id.clone(),
            phase: record.phase,
            auction_end: record
                .intent_auction_end_timestamp
                .with_context(|| format!("queued swap {swap_id} omitted its auction end"))?,
            deadline: record
                .intent_deadline_timestamp
                .with_context(|| format!("queued swap {swap_id} omitted its deadline"))?,
        });
    }
    // The candidate consumes an Ethereum nonce and confirmation slot before
    // it becomes a normal bid-confirmed obligation.
    obligations.push(DeadlineObligation {
        swap_id: current_key.to_owned(),
        phase: PaymentPhase::BidConfirmed,
        auction_end: current_auction_end,
        deadline: current_deadline,
    });
    obligations.sort_by(|left, right| {
        left.deadline
            .cmp(&right.deadline)
            .then_with(|| left.swap_id.cmp(&right.swap_id))
    });

    let award_finality = config.ethereum.receipt_timeout_seconds;
    let mut cursor = now
        .checked_add(config.policy.evm_submission_seconds)
        .context("candidate bid-confirmation reserve overflow")?;

    for obligation in obligations {
        if obligation.phase <= PaymentPhase::BidConfirmed {
            cursor = cursor.max(
                obligation
                    .auction_end
                    .checked_add(award_finality)
                    .context("queued award release time overflow")?,
            );
        }
        cursor = cursor
            .checked_add(config.policy.per_swap_processing_seconds)
            .context("queued fixed per-swap schedule overflow")?;
        ensure!(
            cursor <= obligation.deadline,
            "admitting this bid would make queued swap {} miss its settlement deadline under configured worst-case timings",
            obligation.swap_id
        );
    }
    Ok(())
}

fn next_local_evm_nonce(state: &crate::state::SolverState) -> Result<Option<u64>> {
    let mut highest = None;
    for record in state.swaps.values() {
        for raw in [
            record.bid_raw_transaction.as_deref(),
            record.settlement_raw_transaction.as_deref(),
        ]
        .into_iter()
        .flatten()
        {
            let nonce = SignedTransaction::from_raw_hex(raw)?.nonce;
            highest = Some(highest.map_or(nonce, |current: u64| current.max(nonce)));
        }
    }
    match highest {
        Some(nonce) => nonce
            .checked_add(1)
            .map(Some)
            .context("local EVM nonce overflow"),
        None => Ok(None),
    }
}

fn monero_rebroadcast_clients(config: &Config) -> Result<Vec<MoneroDaemon>> {
    config
        .monero
        .rebroadcast_daemon_urls
        .iter()
        .cloned()
        .map(MoneroDaemon::new)
        .collect()
}

async fn maybe_rebroadcast_payment(
    config: &Config,
    trusted_daemons: &[MoneroDaemon],
    rebroadcast_daemons: &[MoneroDaemon],
    payment: PaymentRebroadcast<'_>,
) -> Result<()> {
    let (current_tip, _, _) = daemon_tip_quorum(config, trusted_daemons).await?;
    if !payment_rebroadcast_due(payment.relay_tip, current_tip)? {
        return Ok(());
    }
    let record = {
        let store = open_state(config)?;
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
    // merely behind the trusted primary daemon.
    if let Ok(transactions) = trusted_daemons[0]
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
        !rebroadcast_daemons.is_empty(),
        "no Monero rebroadcast daemon is configured"
    );
    let selected = match record.payment_rebroadcast_daemon.as_deref() {
        Some(recorded) => config
            .monero
            .rebroadcast_daemon_urls
            .iter()
            .position(|url| url.as_str() == recorded)
            .context("recorded Monero rebroadcast daemon is absent from configuration")?,
        None => {
            let index = rebroadcast_daemon_index(payment.txid, rebroadcast_daemons.len())?;
            let mut store = open_state(config)?;
            let record = store.state.record_mut(payment.state_key)?;
            record.payment_rebroadcast_daemon = Some(
                config.monero.rebroadcast_daemon_urls[index]
                    .as_str()
                    .to_owned(),
            );
            // Commit the endpoint choice before the network call. A retry can
            // resend the same bytes to the same node without widening exposure.
            store.save()?;
            index
        }
    };
    let daemon = rebroadcast_daemons
        .get(selected)
        .context("recorded Monero rebroadcast daemon is absent from configuration")?;
    if let Err(rebroadcast_error) = daemon.send_raw_transaction(payment.tx_blob).await {
        // An independently operated node will often have learned the original
        // transaction through P2P already. Treat an error or lost response as
        // success only when that same node can return the exact precommitted
        // txid from its pool or chain view.
        let observed = daemon
            .transactions(&[payment.txid.to_owned()], true)
            .await
            .with_context(|| format!("remote Monero rebroadcast failed ({rebroadcast_error:#}) and the exact transaction is not visible there"))?
            .into_iter()
            .next()
            .context("remote Monero daemon omitted the precommitted transaction")?;
        ensure!(
            observed.tx_hash.is_empty() || observed.tx_hash.eq_ignore_ascii_case(payment.txid),
            "remote Monero daemon returned a different transaction after rebroadcast ambiguity"
        );
        ensure!(
            observed.in_pool || observed.block_height != 0,
            "remote Monero daemon has not accepted the precommitted transaction"
        );
        ensure!(
            !observed.double_spend_seen,
            "remote Monero daemon marks the precommitted transaction double-spent"
        );
    }
    let mut store = open_state(config)?;
    store
        .state
        .record_mut(payment.state_key)?
        .payment_rebroadcast_tip = Some(current_tip);
    store.save()
}

fn payment_rebroadcast_due(relay_tip: u64, current_tip: u64) -> Result<bool> {
    Ok(current_tip
        >= relay_tip
            .checked_add(crate::PAYMENT_REBROADCAST_DELAY_BLOCKS)
            .context("Monero rebroadcast height overflow")?)
}

fn rebroadcast_daemon_index(txid: &str, daemon_count: usize) -> Result<usize> {
    ensure!(daemon_count != 0, "Monero rebroadcast daemon list is empty");
    let txid = parse_unprefixed_bytes32(txid, "payment txid")?;
    let selector = u64::from_le_bytes(
        txid[..8]
            .try_into()
            .expect("eight-byte transaction selector"),
    );
    Ok((selector % u64::try_from(daemon_count)?) as usize)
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

#[cfg(test)]
mod tests {
    use super::{
        BidCapacity, ensure_aggregate_capacity, ensure_before_settlement_deadline,
        ensure_deadline_queue_capacity, parse_bytes32, payment_preparation_is_retryable,
        payment_rebroadcast_due, read_hex_file, rebroadcast_daemon_index, resume_bidding,
    };
    use crate::{
        Config,
        state::{PaymentPhase, SolverInstanceGuard, StateStore},
    };
    use alloy::primitives::U256;

    #[test]
    fn aggregate_capacity_reserves_other_unrelayed_swaps() {
        let config: Config = toml::from_str(include_str!("../config/example.toml")).unwrap();
        let directory = tempfile::tempdir().unwrap();
        let mut store =
            StateStore::open(&directory.path().join("state.json"), &config.state_domain()).unwrap();
        let other = store
            .state
            .record_mut(&format!("0x{}", "22".repeat(32)))
            .unwrap();
        other.phase = PaymentPhase::BidBroadcast;
        other.bid_xmr_amount = Some(1_000_000_000_000);
        other.intent_eth_principal_wei = Some("1000000000000000000".to_owned());

        let current_bid = 1_000_000_000_000;
        let current_bond = U256::from(100_000_000_000_000_000_u128);
        assert!(
            ensure_aggregate_capacity(
                &config,
                &store.state,
                &format!("0x{}", "11".repeat(32)),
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
            &store.state,
            &format!("0x{}", "11".repeat(32)),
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
        let mut store =
            StateStore::open(&directory.path().join("state.json"), &config.state_domain()).unwrap();
        let other = store
            .state
            .record_mut(&format!("0x{}", "22".repeat(32)))
            .unwrap();
        other.phase = PaymentPhase::BidConfirmed;
        other.bid_xmr_amount = Some(1);

        let cap = config.proof.maximum_total_cost_wei().unwrap();
        let cushion = config.proof.requester_balance_cushion_wei().unwrap();
        let two_reservations = cushion.checked_add(cap.checked_mul(2).unwrap()).unwrap();
        let current_key = format!("0x{}", "11".repeat(32));
        assert!(
            ensure_aggregate_capacity(
                &config,
                &store.state,
                &current_key,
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
            &store.state,
            &current_key,
            BidCapacity {
                current_bid: 1,
                current_bond: U256::ZERO,
                wallet_unlocked: u64::MAX,
                bidder_balance: U256::MAX,
                requester_balance_wei: two_reservations,
            },
        )
        .unwrap();

        store
            .state
            .record_mut(&format!("0x{}", "22".repeat(32)))
            .unwrap()
            .phase = PaymentPhase::ProofReady;
        ensure_aggregate_capacity(
            &config,
            &store.state,
            &current_key,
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
                &store.state,
                &current_key,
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
    fn deadline_admission_reserves_one_configured_duration_per_unresolved_swap() {
        let mut config: Config = toml::from_str(include_str!("../config/example.toml")).unwrap();
        let directory = tempfile::tempdir().unwrap();
        let mut store =
            StateStore::open(&directory.path().join("state.json"), &config.state_domain()).unwrap();
        let existing_key = format!("0x{}", "22".repeat(32));
        let existing = store.state.record_mut(&existing_key).unwrap();
        existing.phase = PaymentPhase::PaymentConfirmed;
        existing.intent_auction_end_timestamp = Some(900);
        // max(now + bid confirmation, auction end + award wait)
        // + 2 swaps * 2,400 seconds = 6,460.
        existing.intent_deadline_timestamp = Some(6_460);
        let candidate_key = format!("0x{}", "11".repeat(32));

        ensure_deadline_queue_capacity(&config, &store.state, &candidate_key, 1_060, 6_460, 1_000)
            .unwrap();

        config.policy.per_swap_processing_seconds += 1;
        assert!(
            ensure_deadline_queue_capacity(
                &config,
                &store.state,
                &candidate_key,
                1_060,
                6_460,
                1_000,
            )
            .is_err()
        );
    }

    #[test]
    fn deadline_admission_rejects_a_fixed_slot_that_does_not_fit() {
        let config: Config = toml::from_str(include_str!("../config/example.toml")).unwrap();
        let directory = tempfile::tempdir().unwrap();
        let mut store =
            StateStore::open(&directory.path().join("state.json"), &config.state_domain()).unwrap();
        let existing_key = format!("0x{}", "22".repeat(32));
        let existing = store.state.record_mut(&existing_key).unwrap();
        existing.phase = PaymentPhase::BidConfirmed;
        existing.intent_auction_end_timestamp = Some(1_060);
        existing.intent_deadline_timestamp = Some(3_600);

        assert!(
            ensure_deadline_queue_capacity(
                &config,
                &store.state,
                &format!("0x{}", "11".repeat(32)),
                1_060,
                8_260,
                1_000,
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
    fn loss_acknowledgement_requires_stopped_runner_and_exact_loss() {
        let mut config: Config = toml::from_str(include_str!("../config/example.toml")).unwrap();
        let directory = tempfile::tempdir().unwrap();
        config.storage.state_file = directory.path().join("state.json");

        let runner = SolverInstanceGuard::acquire(&config.storage.state_file).unwrap();
        let error = resume_bidding(&config, [0x11; 32]).unwrap_err();
        assert!(
            error
                .to_string()
                .contains("another autonomous solver instance is already running")
        );
        drop(runner);

        let error = resume_bidding(&config, [0x11; 32]).unwrap_err();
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
        assert_eq!(
            rebroadcast_daemon_index(&format!("01{}", "00".repeat(31)), 3).unwrap(),
            1
        );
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
