//! Continuous, state-driven solver orchestration.

use std::{
    collections::{HashMap, HashSet},
    path::PathBuf,
    sync::Arc,
    time::{Duration, Instant},
};

use anyhow::{Context, Result, ensure};
use tokio::{sync::Mutex, task::JoinSet, time::sleep};

use crate::{
    Config,
    ethereum::ChainjumpContract,
    pricing::{FiatQuote, PriceOracle},
    prover::{advance_proof, ensure_prebid_ready},
    state::{PaymentPhase, SolverInstanceGuard, StateStore},
    workflow::{
        AuctionNotAwarded, AuctionPending, build_witness, confirm_award, confirm_payment,
        place_bid, place_bid_with_quote, prepare_payment, relay_payment, settle, status,
    },
};

const INTENT_SCAN_BLOCKS: u64 = 2_000;
const MINIMUM_INITIAL_INTENT_LOOKBACK_BLOCKS: u64 = 64;

struct ArtifactPaths {
    witness: PathBuf,
    sdk_proof: PathBuf,
    evm_proof: PathBuf,
}

/// Shared fail-closed gate for all new exposure. Successful prover readiness
/// is cached only for one short pricing interval; failed checks are never
/// cached. Existing commitments do not pass through this gate.
struct BidAdmission {
    price_oracle: Mutex<Option<PriceOracle>>,
    prover_ready_until: Mutex<Option<Instant>>,
}

impl BidAdmission {
    fn new() -> Self {
        Self {
            price_oracle: Mutex::new(None),
            prover_ready_until: Mutex::new(None),
        }
    }

    async fn quote(&self, config: &Config) -> Result<FiatQuote> {
        ensure_bid_admission_open(config)?;
        {
            let mut ready_until = self.prover_ready_until.lock().await;
            let now = Instant::now();
            if !ready_until.is_some_and(|deadline| deadline > now) {
                ensure_prebid_ready(config).await?;
                *ready_until =
                    Instant::now().checked_add(Duration::from_secs(config.pricing.poll_seconds));
            }
        }
        ensure_bid_admission_open(config)?;
        let oracle = {
            let mut oracle = self.price_oracle.lock().await;
            if oracle.is_none() {
                *oracle = Some(PriceOracle::new(&config.pricing)?);
            }
            oracle.as_ref().expect("price oracle initialized").clone()
        };
        let quote = oracle.quote().await?;
        ensure_bid_admission_open(config)?;
        Ok(quote)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum NextAction {
    DetermineBid,
    ResumeBid,
    ConfirmAward,
    PreparePayment,
    RelayPayment,
    ConfirmPayment,
    BuildWitness,
    Prove,
    Settle,
    Complete,
    Expired,
}

/// Discover intents forever and run every nonterminal swap independently. A
/// Ctrl-C stops the process; every external commitment remains resumable.
pub async fn run(config: &Config) -> Result<()> {
    let _instance = SolverInstanceGuard::acquire(&config.storage.state_file)?;
    arm_recovery_after_restart(config)?;
    let mut workers = JoinSet::new();
    let mut running = HashSet::new();
    let mut task_swaps = HashMap::new();
    let wallet_gate = Arc::new(Mutex::new(()));
    let bid_admission = Arc::new(BidAdmission::new());
    let mut shutdown = Box::pin(tokio::signal::ctrl_c());
    let poll = Duration::from_secs(config.pricing.poll_seconds);

    loop {
        if let Err(error) = discover_intents(config).await {
            eprintln!("intent discovery failed: {error:#}; retrying");
        }
        for swap_id in active_swap_ids(config)? {
            if running.insert(swap_id) {
                let worker_config = config.clone();
                let worker_wallet_gate = Arc::clone(&wallet_gate);
                let worker_bid_admission = Arc::clone(&bid_admission);
                let task = workers.spawn(async move {
                    (
                        swap_id,
                        run_swap(
                            &worker_config,
                            swap_id,
                            &worker_wallet_gate,
                            &worker_bid_admission,
                        )
                        .await,
                    )
                });
                task_swaps.insert(task.id(), swap_id);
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
                            let _ = set_recovery_required(config, swap_id, true);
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
                                let _ = set_recovery_required(config, swap_id, true);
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

async fn discover_intents(config: &Config) -> Result<()> {
    let contract = ChainjumpContract::connect(&config.ethereum, false).await?;
    let clock = contract.latest_clock().await?;
    if clock.number < config.ethereum.deployment_block {
        return Ok(());
    }
    let last_scanned = {
        let store = open_state(config)?;
        store.state.last_scanned_intent_block
    };
    let (from, to) = intent_scan_range(config, clock.number, last_scanned)?;
    let events = contract.intent_events(from, to).await?;
    let mut observed = Vec::with_capacity(events.len());
    for event in events {
        let creation = contract.block_clock(event.block_number).await?;
        ensure!(
            creation.hash == event.block_hash,
            "intent creation log block is no longer canonical"
        );
        observed.push((event, creation.timestamp));
    }

    let maximum_lifetime = u64::from(config.ethereum.expected_auction_seconds)
        .checked_add(u64::from(
            config.ethereum.expected_maximum_settlement_window_seconds,
        ))
        .context("maximum intent lifetime overflow")?;
    let mut store = open_state(config)?;
    for (event, created_at) in observed {
        let key = format_swap_id(event.swap_id);
        store.state.observe_intent(
            &key,
            event.block_number,
            &format!("{:#x}", event.block_hash),
            created_at,
        )?;
        let record = store.state.record_mut(&key)?;
        if record.phase == PaymentPhase::Observed
            && clock.timestamp >= created_at.saturating_add(maximum_lifetime)
        {
            record.advance(PaymentPhase::Expired)?;
        }
    }
    store.state.last_scanned_intent_block = Some(to);
    store.save()
}

fn intent_scan_range(
    config: &Config,
    latest_block: u64,
    last_scanned: Option<u64>,
) -> Result<(u64, u64)> {
    // Only still-open auctions can be newly bid. Starting with a generous
    // mainnet tail finds those immediately instead of replaying years of
    // terminal deployment history; durable state already carries prior bids.
    let auction_blocks = u64::from(config.ethereum.expected_auction_seconds)
        .div_ceil(config.ethereum.expected_block_seconds);
    let initial_lookback = auction_blocks
        .checked_add(config.ethereum.confirmations)
        .and_then(|blocks| blocks.checked_add(8))
        .context("initial intent lookback overflow")?
        .max(MINIMUM_INITIAL_INTENT_LOOKBACK_BLOCKS);
    let initial_from = latest_block
        .saturating_sub(initial_lookback)
        .max(config.ethereum.deployment_block);
    // A solver which was offline does not need to replay auctions which are
    // already impossible to enter. Jump to the actionable tail while durable
    // state continues to resume every swap on which this solver did bid.
    let last_scanned = last_scanned
        .unwrap_or(initial_from - 1)
        .max(initial_from - 1)
        .min(latest_block);
    let from = if last_scanned < latest_block {
        last_scanned
            .checked_add(1)
            .context("intent scan block overflow")?
    } else {
        last_scanned
            .saturating_sub(config.ethereum.confirmations)
            .max(config.ethereum.deployment_block)
    };
    let to = from
        .saturating_add(INTENT_SCAN_BLOCKS - 1)
        .min(latest_block);
    Ok((from, to))
}

async fn run_swap(
    config: &Config,
    swap_id: [u8; 32],
    wallet_gate: &Mutex<()>,
    bid_admission: &BidAdmission,
) -> Result<()> {
    let artifacts = ArtifactPaths::new(config, swap_id);
    let retry_delay = Duration::from_secs(config.pricing.poll_seconds);
    let mut last_phase = None;
    let mut last_error = None;

    loop {
        let current = status(config, swap_id)?;
        if last_phase != Some(current.phase) {
            eprintln!(
                "swap {} phase: {:?}",
                format_swap_id(swap_id),
                current.phase
            );
            last_phase = Some(current.phase);
            last_error = None;
        }

        let operation = match next_action(current.phase) {
            NextAction::DetermineBid => {
                determine_and_place_bid(config, bid_admission, swap_id).await
            }
            NextAction::ResumeBid => match current.bid_xmr_amount {
                Some(bid) => place_bid(config, swap_id, bid).await.map(|_| ()),
                None => Err(anyhow::anyhow!("signed bid state omitted amount")),
            },
            NextAction::ConfirmAward => confirm_award(config, swap_id).await.map(|_| ()),
            NextAction::PreparePayment => {
                let _wallet = wallet_gate.lock().await;
                ensure_no_other_prepared_payment(config, swap_id)?;
                match prepare_payment(config, swap_id).await {
                    Ok(_) => relay_payment(config, swap_id).await.map(|_| ()),
                    Err(error) => Err(error),
                }
            }
            NextAction::RelayPayment => {
                let _wallet = wallet_gate.lock().await;
                relay_payment(config, swap_id).await.map(|_| ())
            }
            NextAction::ConfirmPayment => confirm_payment(config, swap_id).await.map(|_| ()),
            NextAction::BuildWitness => build_witness(config, swap_id, &artifacts.witness)
                .await
                .map(|_| ()),
            NextAction::Prove => {
                advance_proof(config, swap_id, &artifacts.sdk_proof, &artifacts.evm_proof)
                    .await
                    .map(|_| ())
            }
            NextAction::Settle => settle(config, swap_id).await.map(|_| ()),
            NextAction::Complete | NextAction::Expired => return Ok(()),
        };

        if let Err(error) = operation {
            if error.downcast_ref::<AuctionNotAwarded>().is_some() {
                mark_expired(config, swap_id)?;
                continue;
            }
            if error.downcast_ref::<AuctionPending>().is_some() {
                sleep(retry_delay).await;
                continue;
            }
            let phase = status(config, swap_id)?.phase;
            if phase >= PaymentPhase::BidBroadcast
                && !matches!(phase, PaymentPhase::Settled | PaymentPhase::Expired)
            {
                set_recovery_required(config, swap_id, true)?;
            }
            if phase == PaymentPhase::Observed {
                match expire_observed_if_closed(config, swap_id).await {
                    Ok(true) => continue,
                    Ok(false) => {}
                    Err(expiry_error) => eprintln!(
                        "swap {} could not recheck auction closure: {expiry_error:#}",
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
            set_recovery_required(config, swap_id, false)?;
        }
    }
}

async fn determine_and_place_bid(
    config: &Config,
    bid_admission: &BidAdmission,
    swap_id: [u8; 32],
) -> Result<()> {
    let contract = ChainjumpContract::connect(&config.ethereum, false).await?;
    let live = contract.live_swap(swap_id).await?;
    let clock = contract.latest_clock().await?;
    let auction_end = u64::try_from(live.auction_end_timestamp)
        .context("auction timestamp does not fit host clock")?;
    if clock.timestamp >= auction_end {
        mark_expired(config, swap_id)?;
        return Ok(());
    }
    let quote = bid_admission.quote(config).await?;
    let bid = quote.bid_xmr_atomic(live.eth_principal)?;
    ensure!(
        bid > live.best_xmr_amount,
        "fiat-derived bid {bid} does not improve current best {}",
        live.best_xmr_amount
    );
    eprintln!(
        "swap {} bidding {} atomic XMR (KuCoin ETH-USDT bid {}/XMR-USDT ask {}; Kraken ETH/USD bid {}/XMR/USD ask {})",
        format_swap_id(swap_id),
        bid,
        quote.kucoin_eth_usdt_bid,
        quote.kucoin_xmr_usdt_ask,
        quote.kraken_eth_usd_bid,
        quote.kraken_xmr_usd_ask,
    );
    place_bid_with_quote(config, swap_id, bid, &quote)
        .await
        .map(|_| ())
}

async fn expire_observed_if_closed(config: &Config, swap_id: [u8; 32]) -> Result<bool> {
    let contract = ChainjumpContract::connect(&config.ethereum, false).await?;
    let clock = contract.latest_clock().await?;
    if let Ok(live) = contract.live_swap(swap_id).await {
        let auction_end = u64::try_from(live.auction_end_timestamp)
            .context("auction timestamp does not fit host clock")?;
        if clock.timestamp >= auction_end {
            mark_expired(config, swap_id)?;
            return Ok(true);
        }
        return Ok(false);
    }
    let created_at = {
        let store = open_state(config)?;
        store
            .state
            .record(&format_swap_id(swap_id))?
            .and_then(|record| record.intent_created_timestamp)
    };
    let maximum_lifetime = u64::from(config.ethereum.expected_auction_seconds).saturating_add(
        u64::from(config.ethereum.expected_maximum_settlement_window_seconds),
    );
    if created_at.is_some_and(|created| clock.timestamp >= created.saturating_add(maximum_lifetime))
    {
        mark_expired(config, swap_id)?;
        return Ok(true);
    }
    Ok(false)
}

fn active_swap_ids(config: &Config) -> Result<Vec<[u8; 32]>> {
    let store = open_state(config)?;
    store
        .state
        .swaps
        .iter()
        .filter(|(_, record)| {
            !matches!(record.phase, PaymentPhase::Settled | PaymentPhase::Expired)
        })
        .map(|(key, _)| parse_state_swap_id(key))
        .collect()
}

fn ensure_no_other_prepared_payment(config: &Config, swap_id: [u8; 32]) -> Result<()> {
    let key = format_swap_id(swap_id);
    let store = open_state(config)?;
    ensure!(
        !store.state.swaps.iter().any(|(candidate_key, record)| {
            candidate_key != &key && record.phase == PaymentPhase::PaymentPrepared
        }),
        "another swap has a prepared Monero transaction which must be relayed first"
    );
    Ok(())
}

fn mark_expired(config: &Config, swap_id: [u8; 32]) -> Result<()> {
    let mut store = open_state(config)?;
    let key = format_swap_id(swap_id);
    let record = store.state.record_mut(&key)?;
    if !matches!(record.phase, PaymentPhase::Settled | PaymentPhase::Expired) {
        record.advance(PaymentPhase::Expired)?;
        store.save()?;
    }
    Ok(())
}

fn ensure_bid_admission_open(config: &Config) -> Result<()> {
    let store = open_state(config)?;
    ensure!(
        !store.state.recovery_required(),
        "new bids are disabled while a committed swap requires recovery"
    );
    Ok(())
}

fn arm_recovery_after_restart(config: &Config) -> Result<()> {
    let mut store = open_state(config)?;
    let mut changed = false;
    for record in store.state.swaps.values_mut() {
        if record.phase >= PaymentPhase::BidBroadcast
            && !matches!(record.phase, PaymentPhase::Settled | PaymentPhase::Expired)
            && !record.recovery_required
        {
            record.recovery_required = true;
            changed = true;
        }
    }
    if changed {
        store.save()?;
    }
    Ok(())
}

fn set_recovery_required(config: &Config, swap_id: [u8; 32], required: bool) -> Result<()> {
    let mut store = open_state(config)?;
    let key = format_swap_id(swap_id);
    let record = store.state.record_mut(&key)?;
    let permitted = record.phase >= PaymentPhase::BidBroadcast
        && !matches!(record.phase, PaymentPhase::Settled | PaymentPhase::Expired);
    let next = required && permitted;
    if record.recovery_required != next {
        record.recovery_required = next;
        store.save()?;
    }
    Ok(())
}

fn open_state(config: &Config) -> Result<StateStore> {
    StateStore::open(&config.storage.state_file, &config.state_domain())
}

impl ArtifactPaths {
    fn new(config: &Config, swap_id: [u8; 32]) -> Self {
        let parent = config
            .storage
            .state_file
            .parent()
            .filter(|path| !path.as_os_str().is_empty())
            .unwrap_or_else(|| std::path::Path::new("."));
        let basename = hex::encode(swap_id);
        Self {
            witness: parent.join(format!("{basename}.witness")),
            sdk_proof: parent.join(format!("{basename}.proof")),
            evm_proof: parent.join(format!("{basename}.evm-proof.hex")),
        }
    }
}

const fn next_action(phase: PaymentPhase) -> NextAction {
    match phase {
        PaymentPhase::Observed => NextAction::DetermineBid,
        PaymentPhase::BidBroadcast => NextAction::ResumeBid,
        PaymentPhase::BidConfirmed => NextAction::ConfirmAward,
        PaymentPhase::Awarded | PaymentPhase::PaymentPreparing => NextAction::PreparePayment,
        PaymentPhase::PaymentPrepared => NextAction::RelayPayment,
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
mod tests {
    use std::path::PathBuf;

    use super::{ArtifactPaths, NextAction, intent_scan_range, next_action};
    use crate::{Config, state::PaymentPhase};

    fn config() -> Config {
        toml::from_str(include_str!("../config/example.toml")).unwrap()
    }

    #[test]
    fn every_durable_phase_maps_to_one_automatic_action() {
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
        assert_eq!(
            next_action(PaymentPhase::Awarded),
            NextAction::PreparePayment
        );
        assert_eq!(
            next_action(PaymentPhase::PaymentPreparing),
            NextAction::PreparePayment
        );
        assert_eq!(
            next_action(PaymentPhase::PaymentPrepared),
            NextAction::RelayPayment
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
    fn artifact_paths_are_derived_from_state_location_and_swap() {
        let config = config();
        let paths = ArtifactPaths::new(&config, [0xab; 32]);
        let name = "ab".repeat(32);
        assert_eq!(
            paths.witness,
            PathBuf::from(format!("state/{name}.witness"))
        );
        assert_eq!(
            paths.sdk_proof,
            PathBuf::from(format!("state/{name}.proof"))
        );
        assert_eq!(
            paths.evm_proof,
            PathBuf::from(format!("state/{name}.evm-proof.hex"))
        );
    }

    #[test]
    fn discovery_starts_with_live_tail_then_advances_and_rescans() {
        let config = config();
        assert_eq!(
            intent_scan_range(&config, 1_000, None).unwrap(),
            (936, 1_000)
        );
        assert_eq!(
            intent_scan_range(&config, 1_000, Some(900)).unwrap(),
            (936, 1_000)
        );
        assert_eq!(
            intent_scan_range(&config, 1_000, Some(950)).unwrap(),
            (951, 1_000)
        );
        assert_eq!(
            intent_scan_range(&config, 1_000, Some(1_000)).unwrap(),
            (988, 1_000)
        );
        assert_eq!(
            intent_scan_range(&config, 1_000, Some(1_001)).unwrap(),
            (988, 1_000)
        );
    }
}
