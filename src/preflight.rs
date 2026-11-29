//! Mandatory solver preflight for every bid.

use std::time::Instant;

use alloy::primitives::{Address, B256, U256};
use anyhow::{Context, Result, ensure};
use num_bigint::BigUint;
use serde::Serialize;

use crate::{
    MONERO_BLOCK_SECONDS,
    clients::ProcessClients,
    config::{Config, format_xmr},
    ethereum::{ChainjumpContract, LiveSwap, ensure_bid_signing_window},
    monero::{AddressKind, validate_mainnet_address},
    pricing::{FiatQuote, UndersizedIntent},
    rpc::{MoneroDaemon, MoneroWallet, WalletAddressValidation},
};

/// Auditable result of a successful bid preflight.
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PreflightReport {
    pub swap_id: String,
    pub recipient_address: String,
    pub proposed_bid_xmr: String,
    pub current_best_xmr: String,
    pub maximum_fiat_bid_xmr: String,
    /// `None` when the optional ETH-denominated profitability check is disabled.
    pub maximum_economic_bid_xmr: Option<String>,
    pub binance_eth_usdt_bid: String,
    pub bitfinex_xmr_usdt_ask: String,
    pub kraken_eth_usd_bid: String,
    pub kraken_xmr_usd_ask: String,
    pub binance_eth_usdt_twap: String,
    pub bitfinex_xmr_usdt_twap: String,
    pub kraken_eth_usd_twap: String,
    pub kraken_xmr_usd_twap: String,
    pub price_observed_at_unix_seconds: u64,
    pub conservative_wei_per_xmr: u128,
    pub eth_principal_wei: String,
    pub solver_bond_wei: String,
    pub bidder_eth_balance_wei: String,
    pub evm_timestamp: u64,
    pub evm_base_fee_per_gas_wei: u128,
    pub auction_end_timestamp: u64,
    pub deadline_timestamp: u64,
    pub settlement_window_seconds: u64,
    pub monero_tip: u64,
    pub minimum_payment_height: u64,
    pub network_difficulty: u128,
    pub required_difficulty: u128,
    pub viable_candidate_blocks: usize,
    pub qualification_probability_ppm: u32,
    pub wallet_unlocked_xmr: String,
    pub wallet_height: u64,
    pub wallet_primary_address: String,
    pub bidder: String,
}

/// Execute every contract, Monero, wallet, economics, timing, and bidder
/// compatibility check required before placing a bid.
pub async fn preflight(
    config: &Config,
    clients: &ProcessClients,
    swap_id: [u8; 32],
    proposed_bid: u64,
) -> Result<PreflightReport> {
    tracing::info!(
        event = "preflight_started",
        swap_id = %B256::from(swap_id),
        bid.xmr_atomic = proposed_bid,
        eth_profitability_check_enabled = config.policy.enable_eth_profitability_check,
        "starting mandatory new-exposure preflight"
    );
    config.validate()?;
    let fiat_quote = clients.prices.quote().await?;
    preflight_with_quote(config, clients, swap_id, proposed_bid, &fiat_quote).await
}

/// Run preflight against the exact healthy snapshot which determined an
/// autonomous bid. This prevents a second exchange request from changing the
/// amount while retaining a final freshness check immediately before signing.
pub(crate) async fn preflight_with_quote(
    config: &Config,
    clients: &ProcessClients,
    swap_id: [u8; 32],
    proposed_bid: u64,
    fiat_quote: &FiatQuote,
) -> Result<PreflightReport> {
    let started = Instant::now();
    config.validate()?;
    fiat_quote.ensure_fresh()?;
    clients.ensure_new_exposure_provider_health().await?;
    let contract = &clients.ethereum;
    let daemon = &clients.monero;
    let remote_daemons = &clients.monero_relays;
    let wallet = &clients.wallet;
    let deployment = &clients.deployment;
    ensure!(
        config.policy.minimum_settlement_window_seconds
            >= u64::from(deployment.minimum_settlement_window_seconds)
            && config.policy.minimum_settlement_window_seconds
                <= u64::from(deployment.maximum_settlement_window_seconds),
        "solver minimum settlement window is outside the live contract bounds"
    );
    let snapshot = contract.live_swap_snapshot(swap_id).await?;
    let swap = snapshot.live;
    let clock = snapshot.clock;
    contract.ensure_fee_cap(&clock)?;
    ensure_bid_signing_window(swap.auction_end_timestamp, clock.timestamp)?;
    let maximum_fiat_bid = fiat_quote.bid_xmr_atomic(&config.pricing, swap.eth_principal)?;
    let wei_per_atomic_xmr = fiat_quote.wei_per_atomic_xmr()?;
    let intent = validate_intent_policy(
        config,
        &swap,
        clock.timestamp,
        proposed_bid,
        maximum_fiat_bid,
        wei_per_atomic_xmr,
    )?;
    tracing::debug!(
        event = "preflight_intent_policy_validated",
        swap_id = %B256::from(swap_id),
        bid.proposed_xmr_atomic = proposed_bid,
        bid.current_best_xmr_atomic = swap.best_xmr_amount,
        bid.maximum_fiat_xmr_atomic = maximum_fiat_bid,
        bid.maximum_economic_xmr_atomic = ?intent.maximum_economic_bid,
        intent.principal_wei = %swap.eth_principal,
        intent.auction_end_timestamp = intent.auction_end,
        intent.deadline_timestamp = intent.deadline,
        intent.settlement_window_seconds = intent.settlement_window,
        "validated live intent and configured economic policy"
    );

    let wallet_validation = wallet.validate_address(&intent.recipient_address).await?;
    validate_wallet_recipient(intent.local_address_kind, &wallet_validation)?;

    daemon.ensure_suitable_for_new_bids()?;
    let (monero_tip, network_difficulty) = trusted_daemon_state(daemon).await?;
    ensure_remote_daemon_heights(config, monero_tip, remote_daemons).await?;
    wallet.select_daemon(daemon).await?;
    let (wallet_primary_address, wallet_height) = ensure_wallet_ready(wallet, monero_tip).await?;
    ensure_recipient_differs_from_wallet_primary(
        &intent.recipient_address,
        &wallet_primary_address,
    )?;
    let strategy = validate_settlement_strategy(
        config,
        &swap,
        intent.settlement_window,
        monero_tip,
        network_difficulty,
    )?;

    let wallet_balance = wallet.balance().await?;
    let required_atomic = proposed_bid
        .checked_add(config.monero.fee_reserve_atomic()?)
        .context("wallet requirement overflows u64")?;
    ensure!(
        wallet_balance.unlocked_balance >= required_atomic,
        "wallet has insufficient unlocked XMR including fee reserve"
    );
    tracing::debug!(
        event = "preflight_monero_capacity_validated",
        swap_id = %B256::from(swap_id),
        monero.trusted_tip = monero_tip,
        monero.network_difficulty = %network_difficulty,
        wallet.height = wallet_height,
        wallet.unlocked_atomic = wallet_balance.unlocked_balance,
        payment.required_atomic = required_atomic,
        payment.amount_atomic = proposed_bid,
        payment.fee_reserve_atomic = config.monero.fee_reserve_atomic()?,
        qualification.candidate_blocks = strategy.timing.candidate_blocks,
        qualification.probability_ppm = strategy.timing.probability_ppm,
        "validated trusted Monero state, wallet readiness, and spendable capacity"
    );

    let bond = ChainjumpContract::solver_bond(swap.eth_principal, deployment.bond_bps)?;
    ensure!(
        bond <= U256::from(config.policy.maximum_bond_wei()?),
        "required solver bond exceeds configured exposure cap"
    );
    let bidder = contract.signer_address()?;
    ensure!(
        contract.account_code(bidder).await?.is_empty(),
        "configured bidder must be an EOA without contract code"
    );
    let gas_reserve = U256::from(
        config
            .ethereum
            .bid_gas_limit
            .checked_add(config.ethereum.settle_gas_limit)
            .context("configured gas limit sum overflow")?,
    )
    .checked_mul(U256::from(config.ethereum.max_fee_per_gas_wei()?))
    .context("configured EVM gas reserve overflows uint256")?;
    let required_eth = bond
        .checked_add(gas_reserve)
        .context("bidder ETH requirement overflows uint256")?;
    let bidder_eth_balance = contract.account_balance(bidder).await?;
    ensure!(
        bidder_eth_balance >= required_eth,
        "bidder lacks ETH for the bond and configured transaction gas reserve"
    );

    tracing::info!(
        event = "preflight_completed",
        swap_id = %B256::from(swap_id),
        bid.xmr_atomic = proposed_bid,
        bond.wei = %bond,
        gas.reserve_wei = %gas_reserve,
        bidder.balance_wei = %bidder_eth_balance,
        evm.block_number = clock.number,
        evm.timestamp = clock.timestamp,
        evm.base_fee_wei_per_gas = %clock.base_fee_per_gas,
        monero.tip = monero_tip,
        qualification.probability_ppm = strategy.timing.probability_ppm,
        elapsed_ms = started.elapsed().as_millis(),
        "mandatory new-exposure preflight passed"
    );

    Ok(PreflightReport {
        swap_id: format!("0x{}", hex::encode(swap_id)),
        recipient_address: intent.recipient_address,
        proposed_bid_xmr: format_xmr(proposed_bid),
        current_best_xmr: format_xmr(swap.best_xmr_amount),
        maximum_fiat_bid_xmr: format_xmr(maximum_fiat_bid),
        maximum_economic_bid_xmr: intent.maximum_economic_bid.map(format_xmr),
        binance_eth_usdt_bid: fiat_quote.binance_eth_usdt_bid.clone(),
        bitfinex_xmr_usdt_ask: fiat_quote.bitfinex_xmr_usdt_ask.clone(),
        kraken_eth_usd_bid: fiat_quote.kraken_eth_usd_bid.clone(),
        kraken_xmr_usd_ask: fiat_quote.kraken_xmr_usd_ask.clone(),
        binance_eth_usdt_twap: fiat_quote.binance_eth_usdt_twap.clone(),
        bitfinex_xmr_usdt_twap: fiat_quote.bitfinex_xmr_usdt_twap.clone(),
        kraken_eth_usd_twap: fiat_quote.kraken_eth_usd_twap.clone(),
        kraken_xmr_usd_twap: fiat_quote.kraken_xmr_usd_twap.clone(),
        price_observed_at_unix_seconds: fiat_quote.observed_at_unix_seconds,
        conservative_wei_per_xmr: wei_per_atomic_xmr
            .checked_mul(1_000_000_000_000)
            .context("conservative XMR price overflows wei")?,
        eth_principal_wei: swap.eth_principal.to_string(),
        solver_bond_wei: bond.to_string(),
        bidder_eth_balance_wei: bidder_eth_balance.to_string(),
        evm_timestamp: clock.timestamp,
        evm_base_fee_per_gas_wei: clock.base_fee_per_gas,
        auction_end_timestamp: intent.auction_end,
        deadline_timestamp: intent.deadline,
        settlement_window_seconds: strategy.settlement_window,
        monero_tip,
        minimum_payment_height: swap.min_payment_height,
        network_difficulty,
        required_difficulty: swap.randomx_difficulty,
        viable_candidate_blocks: strategy.timing.candidate_blocks,
        qualification_probability_ppm: strategy.timing.probability_ppm,
        wallet_unlocked_xmr: format_xmr(wallet_balance.unlocked_balance),
        wallet_height,
        wallet_primary_address,
        bidder: format!("{bidder:#x}"),
    })
}

pub(crate) struct ValidatedIntent {
    recipient_address: String,
    local_address_kind: AddressKind,
    auction_end: u64,
    deadline: u64,
    settlement_window: u64,
    maximum_economic_bid: Option<u64>,
}

/// Only terms which cannot improve during this auction. The runner uses this
/// before pricing so malformed recipients and fixed policy mismatches can be
/// rejected without occupying admission workers until auction close.
pub(crate) fn validate_immutable_intent_policy(
    config: &Config,
    swap: &LiveSwap,
) -> Result<ValidatedIntent> {
    validate_live_terms(swap)?;
    let auction_end = u256_to_u64(swap.auction_end_timestamp, "auction timestamp")?;
    let deadline = u256_to_u64(swap.deadline_timestamp, "deadline timestamp")?;
    let settlement_window = deadline
        .checked_sub(auction_end)
        .context("deadline precedes auction end")?;
    ensure!(
        settlement_window >= config.policy.minimum_settlement_window_seconds,
        "intent settlement window is below the configured minimum of {} seconds",
        config.policy.minimum_settlement_window_seconds
    );
    let recipient_address = std::str::from_utf8(&swap.recipient_address)
        .context("recipient address is not ASCII/UTF-8")?;
    let local_address_kind = validate_mainnet_address(recipient_address)?;
    Ok(ValidatedIntent {
        recipient_address: recipient_address.to_owned(),
        local_address_kind,
        auction_end,
        deadline,
        settlement_window,
        maximum_economic_bid: None,
    })
}

/// Deterministic intent policy used by the live preflight before any
/// recipient-dependent wallet or Monero RPC call.
pub(crate) fn validate_intent_policy(
    config: &Config,
    swap: &LiveSwap,
    evm_timestamp: u64,
    proposed_bid: u64,
    maximum_fiat_bid: u64,
    wei_per_atomic_xmr: u128,
) -> Result<ValidatedIntent> {
    let mut intent = validate_immutable_intent_policy(config, swap)?;
    ensure!(evm_timestamp < intent.auction_end, "auction is closed");
    ensure!(
        swap.best_xmr_amount != u64::MAX,
        "no strictly higher uint64 bid is possible"
    );
    ensure!(
        proposed_bid > swap.best_xmr_amount,
        "bid does not strictly improve the quote"
    );
    ensure!(
        proposed_bid <= config.policy.maximum_xmr_atomic()?,
        "bid exceeds configured XMR exposure"
    );
    ensure!(
        proposed_bid <= maximum_fiat_bid,
        "bid exceeds the current fiat-derived amount"
    );

    intent.maximum_economic_bid = if config.policy.enable_eth_profitability_check {
        let maximum = maximum_economic_bid(config, swap.eth_principal, wei_per_atomic_xmr)?;
        ensure!(proposed_bid <= maximum, UndersizedIntent::MinimumProfit);
        Some(maximum)
    } else {
        None
    };

    Ok(intent)
}

fn validate_wallet_recipient(
    local_kind: AddressKind,
    wallet_validation: &WalletAddressValidation,
) -> Result<()> {
    ensure!(
        wallet_validation.valid,
        "wallet RPC rejects recipient address"
    );
    ensure!(
        wallet_validation.nettype == "mainnet",
        "recipient is not a mainnet address"
    );
    ensure!(
        !wallet_validation.integrated,
        "integrated addresses are unsupported"
    );
    ensure!(
        wallet_validation.openalias_address.is_empty(),
        "OpenAlias recipients are unsupported"
    );
    ensure!(
        wallet_validation.subaddress == matches!(local_kind, AddressKind::Subaddress),
        "wallet and fixed guest disagree on recipient address kind"
    );
    Ok(())
}

fn validate_live_terms(swap: &LiveSwap) -> Result<()> {
    ensure!(swap.user != Address::ZERO, "swap is missing");
    ensure!(
        swap.recipient_address.len() == 95,
        "recipient address has the wrong length"
    );
    ensure!(!swap.eth_principal.is_zero(), "swap principal is zero");
    ensure!(
        swap.min_payment_height != 0,
        "minimum payment height is zero"
    );
    ensure!(swap.randomx_difficulty != 0, "RandomX difficulty is zero");
    ensure!(
        swap.deadline_timestamp > swap.auction_end_timestamp,
        "settlement deadline does not follow auction end"
    );
    Ok(())
}

pub(crate) async fn trusted_daemon_state(daemon: &MoneroDaemon) -> Result<(u64, u128)> {
    let info = daemon.info().await?;
    let tip = info.height - 1;
    let expected = daemon.header(tip, false).await?;
    ensure!(
        !expected.orphan_status,
        "trusted Monero daemon tip is orphaned"
    );
    ensure!(
        is_unprefixed_hash(&expected.hash),
        "trusted Monero daemon tip hash is malformed"
    );
    ensure!(
        expected.height == tip && expected.hash.eq_ignore_ascii_case(&info.top_block_hash),
        "trusted Monero daemon tip metadata is internally inconsistent"
    );
    let difficulty = parse_wide_difficulty(&expected.wide_difficulty)?;
    tracing::debug!(
        event = "trusted_monero_state_validated",
        monero.tip = tip,
        monero.tip_hash = expected.hash,
        monero.network_difficulty = %difficulty,
        "cross-validated trusted Monero daemon tip metadata"
    );
    Ok((tip, difficulty))
}

/// Use these standalone relay clients only as an admission-health signal.
/// Recovery data uses the separately qualified failover pool. This function
/// runs only while admitting a new bid, so its all-relay agreement requirement
/// cannot interrupt recovery of an existing commitment.
pub(crate) async fn ensure_remote_daemon_heights(
    config: &Config,
    trusted_tip: u64,
    remote_daemons: &[MoneroDaemon],
) -> Result<()> {
    ensure!(
        remote_daemons.len() == config.monero.rebroadcast_daemon_urls.len(),
        "remote Monero daemon client count differs from configuration"
    );
    for (index, (url, daemon)) in config
        .monero
        .rebroadcast_daemon_urls
        .iter()
        .zip(remote_daemons)
        .enumerate()
    {
        let info = daemon.info().await.with_context(|| {
            format!("new bidding halted: checking remote Monero daemon provider {index}")
        })?;
        let remote_tip = info.height - 1;
        ensure_remote_tip_skew(
            trusted_tip,
            remote_tip,
            config.monero.maximum_tip_skew_blocks,
            &format!("provider {index}"),
        )?;
        tracing::debug!(
            event = "monero_relay_tip_validated",
            provider.index = index,
            provider.host = url.host_str().unwrap_or("unknown"),
            monero.trusted_tip = trusted_tip,
            monero.remote_tip = remote_tip,
            monero.tip_skew_blocks = trusted_tip.abs_diff(remote_tip),
            monero.maximum_tip_skew_blocks = config.monero.maximum_tip_skew_blocks,
            "validated propagation daemon height for new-bid admission"
        );
    }
    Ok(())
}

fn ensure_remote_tip_skew(
    trusted_tip: u64,
    remote_tip: u64,
    maximum_skew: u64,
    url: &str,
) -> Result<()> {
    let skew = trusted_tip.abs_diff(remote_tip);
    ensure!(
        skew <= maximum_skew,
        "new bidding halted: remote Monero daemon {url} tip {remote_tip} differs from trusted tip {trusted_tip} by {skew} blocks (maximum {maximum_skew})"
    );
    Ok(())
}

/// Check account zero on the live official wallet against the trusted daemon.
pub(crate) async fn ensure_wallet_ready(
    wallet: &MoneroWallet,
    trusted_tip: u64,
) -> Result<(String, u64)> {
    let (address, height) = tokio::try_join!(wallet.primary_address(), wallet.height(),)?;
    ensure!(
        validate_mainnet_address(&address)? == AddressKind::Standard,
        "wallet account zero primary address is not a standard mainnet address"
    );
    let expected_height = trusted_tip
        .checked_add(1)
        .context("trusted Monero wallet height overflow")?;
    ensure!(
        height == expected_height,
        "Monero wallet height {height} differs from trusted daemon height {expected_height}"
    );
    tracing::debug!(
        event = "monero_wallet_readiness_validated",
        wallet.height = height,
        daemon.height = expected_height,
        wallet.primary_address_validated = true,
        "validated account-zero wallet identity and synchronization without logging its address"
    );
    Ok((address, height))
}

/// Prevent account-zero change from being included in the recipient's exact
/// transaction-proof amount when the wallet pays an intent.
pub(crate) fn ensure_recipient_differs_from_wallet_primary(
    recipient_address: &str,
    wallet_primary_address: &str,
) -> Result<()> {
    ensure!(
        recipient_address != wallet_primary_address,
        "intent recipient must differ from the solver wallet account-zero primary address"
    );
    Ok(())
}

fn maximum_economic_bid(config: &Config, principal: U256, wei_per_atomic_xmr: u128) -> Result<u64> {
    ensure!(wei_per_atomic_xmr != 0, "fiat-derived XMR cost is zero");
    let principal =
        u128::try_from(principal).context("ETH principal does not fit solver economics domain")?;
    let fee_cost = u128::from(config.monero.fee_reserve_atomic()?)
        .checked_mul(wei_per_atomic_xmr)
        .context("Monero fee reserve cost overflow")?;
    let minimum_profit_wei = config.policy.minimum_profit_wei()?;
    let estimated_proof_cost_wei = config.policy.estimated_proof_cost_wei()?;
    let estimated_evm_cost_wei = config.policy.estimated_evm_cost_wei()?;
    let fixed_costs = minimum_profit_wei
        .checked_add(estimated_proof_cost_wei)
        .and_then(|value| value.checked_add(estimated_evm_cost_wei))
        .and_then(|value| value.checked_add(fee_cost))
        .context("solver fixed costs overflow")?;
    ensure!(principal > fixed_costs, UndersizedIntent::FixedCosts);
    let affordable = (principal - fixed_costs) / wei_per_atomic_xmr;
    let maximum = u64::try_from(affordable)
        .unwrap_or(u64::MAX)
        .min(config.policy.maximum_xmr_atomic()?);
    tracing::debug!(
        event = "optional_eth_profitability_calculated",
        principal.wei = %principal,
        xmr.wei_per_atomic = %wei_per_atomic_xmr,
        monero_fee_cost.wei = %fee_cost,
        minimum_profit.wei = %minimum_profit_wei,
        estimated_proof_cost.wei = %estimated_proof_cost_wei,
        estimated_evm_cost.wei = %estimated_evm_cost_wei,
        fixed_costs.wei = %fixed_costs,
        affordable.xmr_atomic = %affordable,
        maximum.xmr_atomic = maximum,
        "calculated optional ETH-denominated maximum bid"
    );
    Ok(maximum)
}

pub(crate) fn ensure_minimum_payment_height_is_relayable(
    current_tip: u64,
    minimum_payment_height: u64,
) -> Result<u64> {
    let next_height = current_tip
        .checked_add(1)
        .context("trusted Monero tip height overflow")?;
    ensure!(
        minimum_payment_height <= next_height,
        "intent minimum payment height exceeds the next block after the trusted Monero tip"
    );
    Ok(next_height)
}

fn validate_minimum_payment_height(
    config: &Config,
    current_tip: u64,
    minimum_payment_height: u64,
) -> Result<()> {
    let next_height =
        ensure_minimum_payment_height_is_relayable(current_tip, minimum_payment_height)?;
    ensure!(
        next_height - minimum_payment_height <= config.policy.maximum_min_height_lag_blocks,
        "intent minimum payment height is stale"
    );
    Ok(())
}

struct QualificationTiming {
    candidate_blocks: usize,
    probability_ppm: u32,
}

struct SettlementStrategy {
    settlement_window: u64,
    timing: QualificationTiming,
}

fn validate_settlement_strategy(
    config: &Config,
    swap: &LiveSwap,
    settlement_window: u64,
    current_tip: u64,
    network_difficulty: u128,
) -> Result<SettlementStrategy> {
    validate_minimum_payment_height(config, current_tip, swap.min_payment_height)?;
    let timing = qualification_timing(
        config,
        settlement_window,
        network_difficulty,
        swap.randomx_difficulty,
    )?;
    Ok(SettlementStrategy {
        settlement_window,
        timing,
    })
}

fn qualification_timing(
    config: &Config,
    settlement_window: u64,
    network_difficulty: u128,
    required_difficulty: u128,
) -> Result<QualificationTiming> {
    ensure!(
        network_difficulty != 0 && required_difficulty != 0,
        "difficulty must be nonzero"
    );
    ensure!(
        settlement_window >= config.policy.minimum_settlement_window_seconds,
        "intent settlement window is below the configured minimum of {} seconds",
        config.policy.minimum_settlement_window_seconds
    );
    let maximum_difficulty =
        network_difficulty.saturating_mul(config.policy.maximum_difficulty_multiplier);
    ensure!(
        required_difficulty <= maximum_difficulty,
        "intent RandomX difficulty exceeds the configured {}x trusted-daemon network difficulty limit",
        config.policy.maximum_difficulty_multiplier
    );
    // The normal finality estimate is only a few slots, but admission must
    // tolerate the full configured wait before treating the award as final.
    let award_finality = config.ethereum.receipt_timeout_seconds;
    let payment_start_reserve = award_finality
        .checked_add(config.policy.minimum_seconds_before_payment)
        .context("award and payment-start timing reserve overflow")?;
    let reserved = config.settlement_reserve_seconds()?;
    ensure!(
        settlement_window >= reserved && settlement_window >= payment_start_reserve,
        "settlement window does not cover configured finality, payment, proof, EVM, and safety reserves"
    );
    let work_time = settlement_window - reserved;
    let candidate_blocks = (1 + work_time / MONERO_BLOCK_SECONDS)
        .min((chainjump_protocol::MAX_BLOCK_LINKS + 1) as u64) as usize;
    let probability_ppm = if network_difficulty >= required_difficulty {
        1_000_000
    } else {
        // Exact conservative floor of
        // 1 - (1 - network_difficulty / required_difficulty)^n.
        let denominator = BigUint::from(required_difficulty).pow(candidate_blocks as u32);
        let misses =
            BigUint::from(required_difficulty - network_difficulty).pow(candidate_blocks as u32);
        let scaled = (denominator.clone() - misses) * BigUint::from(1_000_000u32) / denominator;
        u32::try_from(scaled).expect("probability is at most one million")
    };
    ensure!(
        probability_ppm >= config.policy.minimum_qualification_probability_ppm,
        "honest-chain qualification probability {probability_ppm} ppm is below configured minimum {} ppm",
        config.policy.minimum_qualification_probability_ppm
    );
    tracing::debug!(
        event = "qualification_probability_calculated",
        settlement_window_seconds = settlement_window,
        reserved_seconds = reserved,
        usable_work_seconds = work_time,
        candidate_blocks,
        monero_block_seconds = MONERO_BLOCK_SECONDS,
        network_difficulty = %network_difficulty,
        required_difficulty = %required_difficulty,
        maximum_difficulty_multiplier = %config.policy.maximum_difficulty_multiplier,
        qualification_probability_ppm = probability_ppm,
        minimum_probability_ppm = config.policy.minimum_qualification_probability_ppm,
        "calculated conservative honest-chain qualification probability"
    );
    Ok(QualificationTiming {
        candidate_blocks,
        probability_ppm,
    })
}

pub(crate) fn parse_wide_difficulty(value: &str) -> Result<u128> {
    let digits = value
        .strip_prefix("0x")
        .or_else(|| value.strip_prefix("0X"))
        .unwrap_or(value);
    ensure!(!digits.is_empty(), "Monero wide difficulty is empty");
    u128::from_str_radix(digits, 16).context("Monero wide difficulty does not fit u128")
}

fn is_unprefixed_hash(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|byte| byte.is_ascii_hexdigit())
}

fn u256_to_u64(value: U256, description: &str) -> Result<u64> {
    u64::try_from(value)
        .with_context(|| format!("{description} does not fit u64 for host clock use"))
}

#[cfg(test)]
mod tests {
    use super::{
        ensure_recipient_differs_from_wallet_primary, ensure_remote_tip_skew, maximum_economic_bid,
        parse_wide_difficulty, qualification_timing, validate_immutable_intent_policy,
        validate_intent_policy, validate_minimum_payment_height, validate_settlement_strategy,
        validate_wallet_recipient,
    };
    use crate::{
        Config, ethereum::LiveSwap, monero::AddressKind, pricing::UndersizedIntent,
        rpc::WalletAddressValidation,
    };
    use alloy::primitives::{Address, U256};

    const MAINNET_STANDARD: &str = "4ADT1BtbxqEWeMKp9GgPr2NeyJXXtNxvoDawpyA4WpzFcGcoHUvXeijE66DNfohE9r1bQYaBiQjEtKE7CtkTdLwiDznFzra";
    // The same two curve points as MAINNET_STANDARD, but with the Monero
    // testnet standard prefix and a recomputed, valid checksum.
    const TESTNET_STANDARD: &str = "A1kzVSYsFCLWeMKp9GgPr2NeyJXXtNxvoDawpyA4WpzFcGcoHUvXeijE66DNfohE9r1bQYaBiQjEtKE7CtkTdLwiE4mAa5F";

    fn config() -> Config {
        toml::from_str(include_str!("../config/example.toml")).unwrap()
    }

    fn live_swap() -> LiveSwap {
        LiveSwap {
            user: Address::repeat_byte(0x11),
            recipient_address: MAINNET_STANDARD.as_bytes().to_vec(),
            eth_principal: U256::from(1_000_000_000_000_000_000u128),
            best_solver: Address::ZERO,
            best_xmr_amount: 99,
            min_payment_height: 101,
            randomx_difficulty: 1,
            auction_end_timestamp: U256::from(1_000),
            deadline_timestamp: U256::from(8_200),
        }
    }

    fn error<T>(result: anyhow::Result<T>) -> String {
        match result {
            Ok(_) => panic!("policy unexpectedly accepted the input"),
            Err(error) => format!("{error:#}"),
        }
    }

    fn assert_error<T>(result: anyhow::Result<T>, expected: &str) {
        let error = error(result);
        assert!(
            error.contains(expected),
            "expected error containing {expected:?}, got {error:?}"
        );
    }

    #[test]
    fn immutable_rejection_does_not_depend_on_current_bid_price_or_chain_time() {
        let config = config();
        let mut swap = live_swap();
        swap.best_xmr_amount = u64::MAX;
        // A bid in a replaceable tip may disappear. Never cache it as an
        // immutable rejection of the underlying intent.
        validate_immutable_intent_policy(&config, &swap).unwrap();
        assert_error(
            validate_intent_policy(&config, &swap, 999, 100, u64::MAX, 50_000),
            "no strictly higher uint64 bid is possible",
        );
        swap.best_xmr_amount = 99;
        validate_immutable_intent_policy(&config, &swap).unwrap();
        validate_intent_policy(&config, &swap, 999, 100, u64::MAX, 50_000).unwrap();
    }

    #[test]
    fn malformed_recipient_and_fixed_window_are_rejected_before_pricing() {
        let config = config();
        let mut swap = live_swap();
        swap.recipient_address = vec![b'0'; 95];
        assert_error(
            validate_immutable_intent_policy(&config, &swap),
            "invalid Monero Base58 character",
        );
        let mut swap = live_swap();
        swap.deadline_timestamp = swap.auction_end_timestamp
            + U256::from(config.policy.minimum_settlement_window_seconds - 1);
        assert_error(
            validate_immutable_intent_policy(&config, &swap),
            "intent settlement window is below",
        );
    }

    #[test]
    fn solver_preflight_rejects_malformed_and_wrong_network_addresses() {
        let config = config();
        validate_intent_policy(&config, &live_swap(), 999, 100, u64::MAX, 50_000).unwrap();

        let mut malformed = live_swap();
        malformed.recipient_address = vec![b'0'; 95];
        assert_error(
            validate_intent_policy(&config, &malformed, 999, 100, u64::MAX, 50_000),
            "invalid Monero Base58 character",
        );

        let mut non_utf8 = live_swap();
        non_utf8.recipient_address = vec![0xff; 95];
        assert_error(
            validate_intent_policy(&config, &non_utf8, 999, 100, u64::MAX, 50_000),
            "recipient address is not ASCII/UTF-8",
        );

        let mut wrong_network = live_swap();
        wrong_network.recipient_address = TESTNET_STANDARD.as_bytes().to_vec();
        assert_error(
            validate_intent_policy(&config, &wrong_network, 999, 100, u64::MAX, 50_000),
            "unsupported Monero network/address prefix 53",
        );
    }

    #[test]
    fn solver_preflight_cross_checks_the_wallet_address_domain() {
        let accepted = WalletAddressValidation {
            valid: true,
            integrated: false,
            subaddress: false,
            nettype: "mainnet".to_owned(),
            openalias_address: String::new(),
        };
        validate_wallet_recipient(AddressKind::Standard, &accepted).unwrap();

        let mut rejected = accepted.clone();
        rejected.nettype = "testnet".to_owned();
        assert_error(
            validate_wallet_recipient(AddressKind::Standard, &rejected),
            "recipient is not a mainnet address",
        );

        let mut rejected = accepted.clone();
        rejected.integrated = true;
        assert_error(
            validate_wallet_recipient(AddressKind::Standard, &rejected),
            "integrated addresses are unsupported",
        );

        let mut rejected = accepted;
        rejected.subaddress = true;
        assert_error(
            validate_wallet_recipient(AddressKind::Standard, &rejected),
            "wallet and fixed guest disagree",
        );
    }

    #[test]
    fn solver_rejects_its_wallet_primary_address_as_recipient() {
        assert_error(
            ensure_recipient_differs_from_wallet_primary(MAINNET_STANDARD, MAINNET_STANDARD),
            "recipient must differ from the solver wallet account-zero primary address",
        );
        ensure_recipient_differs_from_wallet_primary(MAINNET_STANDARD, "different address")
            .unwrap();
    }

    #[test]
    fn remote_relay_height_is_only_a_bounded_new_bid_health_signal() {
        ensure_remote_tip_skew(100, 97, 3, "relay").unwrap();
        ensure_remote_tip_skew(100, 103, 3, "relay").unwrap();
        assert!(ensure_remote_tip_skew(100, 96, 3, "relay").is_err());
        assert!(ensure_remote_tip_skew(100, 104, 3, "relay").is_err());
    }

    #[test]
    fn solver_preflight_rejects_unsupported_or_infeasible_amounts() {
        let mut config = config();
        let swap = live_swap();
        assert_error(
            validate_intent_policy(&config, &swap, 999, swap.best_xmr_amount, u64::MAX, 50_000),
            "bid does not strictly improve",
        );

        config.policy.maximum_xmr = "1".to_owned();
        assert_error(
            validate_intent_policy(&config, &swap, 999, 1_000_000_000_001, u64::MAX, 50_000),
            "bid exceeds configured XMR exposure",
        );

        config.policy.maximum_xmr = "18446744.073709551615".to_owned();
        assert_error(
            validate_intent_policy(&config, &swap, 999, 100, 99, 50_000),
            "exceeds the current fiat-derived amount",
        );

        let mut unbiddable = live_swap();
        unbiddable.best_xmr_amount = u64::MAX;
        assert_error(
            validate_intent_policy(&config, &unbiddable, 999, u64::MAX, u64::MAX, 50_000),
            "no strictly higher uint64 bid is possible",
        );

        let mut uneconomic = live_swap();
        let fixed_costs = config.policy.minimum_profit_wei().unwrap()
            + config.policy.estimated_proof_cost_wei().unwrap()
            + config.policy.estimated_evm_cost_wei().unwrap()
            + u128::from(config.monero.fee_reserve_atomic().unwrap()) * 50_000;
        uneconomic.eth_principal = U256::from(fixed_costs);
        let without_eth_check =
            validate_intent_policy(&config, &uneconomic, 999, 100, u64::MAX, 50_000).unwrap();
        assert_eq!(without_eth_check.maximum_economic_bid, None);

        config.policy.enable_eth_profitability_check = true;
        assert_error(
            validate_intent_policy(&config, &uneconomic, 999, 100, u64::MAX, 50_000),
            "principal does not cover configured fixed costs and profit",
        );
    }

    #[test]
    fn solver_preflight_rejects_infeasible_heights() {
        let config = config();
        let mut swap = live_swap();
        swap.min_payment_height = 0;
        assert_error(
            validate_intent_policy(&config, &swap, 999, 100, u64::MAX, 50_000),
            "minimum payment height is zero",
        );

        swap.min_payment_height = 80;
        assert_error(
            validate_settlement_strategy(&config, &swap, 7_200, 100, 1),
            "minimum payment height is stale",
        );

        swap.min_payment_height = 102;
        assert_error(
            validate_settlement_strategy(&config, &swap, 7_200, 100, 1),
            "exceeds the next block",
        );

        swap.min_payment_height = 81;
        validate_settlement_strategy(&config, &swap, 7_200, 100, 1).unwrap();
        swap.min_payment_height = 101;
        validate_settlement_strategy(&config, &swap, 7_200, 100, 1).unwrap();
    }

    #[test]
    fn solver_preflight_rejects_infeasible_difficulty_and_windows() {
        let config = config();
        let mut swap = live_swap();
        swap.randomx_difficulty = 0;
        assert_error(
            validate_intent_policy(&config, &swap, 999, 100, u64::MAX, 50_000),
            "RandomX difficulty is zero",
        );

        swap = live_swap();
        swap.deadline_timestamp = swap.auction_end_timestamp;
        assert_error(
            validate_intent_policy(&config, &swap, 999, 100, u64::MAX, 50_000),
            "settlement deadline does not follow auction end",
        );

        swap = live_swap();
        swap.deadline_timestamp = U256::from(8_199);
        assert_error(
            validate_intent_policy(&config, &swap, 999, 100, u64::MAX, 50_000),
            "configured minimum",
        );

        swap = live_swap();
        swap.randomx_difficulty = 500;
        validate_settlement_strategy(&config, &swap, 7_200, 100, 100).unwrap();
        swap.randomx_difficulty = 501;
        assert_error(
            validate_settlement_strategy(&config, &swap, 7_200, 100, 100),
            "configured 5x",
        );
        swap.randomx_difficulty = u128::MAX;
        validate_settlement_strategy(&config, &swap, 7_200, 100, u128::MAX).unwrap();

        let mut stricter_difficulty = config.clone();
        stricter_difficulty.policy.maximum_difficulty_multiplier = 2;
        swap.randomx_difficulty = 200;
        validate_settlement_strategy(&stricter_difficulty, &swap, 7_200, 100, 100).unwrap();
        swap.randomx_difficulty = 201;
        assert_error(
            validate_settlement_strategy(&stricter_difficulty, &swap, 7_200, 100, 100),
            "configured 2x",
        );

        let mut four_times_difficulty = config.clone();
        four_times_difficulty.policy.maximum_difficulty_multiplier = 4;
        swap.randomx_difficulty = 400;
        validate_settlement_strategy(&four_times_difficulty, &swap, 7_200, 100, 100).unwrap();
        swap.randomx_difficulty = 401;
        assert_error(
            validate_settlement_strategy(&four_times_difficulty, &swap, 7_200, 100, 100),
            "configured 4x",
        );

        let mut strict_probability = config.clone();
        strict_probability
            .policy
            .minimum_qualification_probability_ppm = 1_000_000;
        swap.randomx_difficulty = 2;
        assert_error(
            validate_settlement_strategy(&strict_probability, &swap, 7_200, 100, 1),
            "qualification probability",
        );
    }

    #[test]
    fn five_times_cap_leaves_headroom_without_bypassing_qualification_probability() {
        let mut config = config();
        assert_eq!(config.policy.maximum_difficulty_multiplier, 5);
        assert_eq!(config.policy.minimum_qualification_probability_ppm, 999_000);
        let last_block_difficulty = 1_000;
        // The website stays at 4x. Cover equal readings, the reported D + 1
        // next-block increase, and the full 25% observation headroom.
        for next_block_difficulty in [1_000, 1_001, 1_250] {
            qualification_timing(
                &config,
                7_200,
                last_block_difficulty,
                4 * next_block_difficulty,
            )
            .unwrap();
        }
        assert_error(
            qualification_timing(&config, 7_200, last_block_difficulty, 4 * 1_251),
            "configured 5x",
        );
        let timing = qualification_timing(&config, 7_200, last_block_difficulty, 5_000).unwrap();
        assert_eq!(timing.candidate_blocks, 32);
        assert_eq!(timing.probability_ppm, 999_207);
        config.policy.minimum_qualification_probability_ppm = timing.probability_ppm + 1;
        assert_error(
            qualification_timing(&config, 7_200, last_block_difficulty, 5_000),
            "qualification probability",
        );
    }

    #[test]
    fn undersize_economics_are_typed_without_changing_exposure_or_competition_failures() {
        let mut config = config();
        config.policy.enable_eth_profitability_check = true;
        let wei_per_atomic = 50_000_u128;
        let fixed = config.policy.minimum_profit_wei().unwrap()
            + config.policy.estimated_proof_cost_wei().unwrap()
            + config.policy.estimated_evm_cost_wei().unwrap()
            + u128::from(config.monero.fee_reserve_atomic().unwrap()) * wei_per_atomic;
        let mut swap = live_swap();
        for (principal, expected) in [
            (fixed, UndersizedIntent::FixedCosts),
            (fixed + 99 * wei_per_atomic, UndersizedIntent::MinimumProfit),
        ] {
            swap.eth_principal = U256::from(principal);
            let error = validate_intent_policy(&config, &swap, 999, 100, 100, wei_per_atomic)
                .err()
                .unwrap();
            assert_eq!(error.downcast_ref::<UndersizedIntent>(), Some(&expected));
        }
        swap.eth_principal = U256::from(fixed + 100 * wei_per_atomic);
        validate_intent_policy(&config, &swap, 999, 100, 100, wei_per_atomic).unwrap();

        for proposed in [
            swap.best_xmr_amount,
            config.policy.maximum_xmr_atomic().unwrap() + 1,
        ] {
            let error =
                validate_intent_policy(&config, &swap, 999, proposed, u64::MAX, wei_per_atomic)
                    .err()
                    .unwrap();
            assert!(!error.is::<UndersizedIntent>());
        }
        config.policy.enable_eth_profitability_check = false;
        swap.eth_principal = U256::from(1);
        validate_intent_policy(&config, &swap, 999, 100, 100, wei_per_atomic).unwrap();
    }

    #[test]
    fn maximum_bid_preserves_every_configured_cost() {
        let config = config();
        let fixed = config.policy.minimum_profit_wei().unwrap()
            + config.policy.estimated_proof_cost_wei().unwrap()
            + config.policy.estimated_evm_cost_wei().unwrap()
            + u128::from(config.monero.fee_reserve_atomic().unwrap()) * 50_000;
        let principal = fixed + 123 * 50_000 + 7;
        assert_eq!(
            maximum_economic_bid(&config, U256::from(principal), 50_000).unwrap(),
            123
        );
        assert!(maximum_economic_bid(&config, U256::from(fixed), 50_000).is_err());
    }

    #[test]
    fn qualification_caps_at_protocol_link_limit() {
        let mut config = config();
        config.policy.minimum_qualification_probability_ppm = 1;
        let timing = qualification_timing(&config, 100_000, 1_000, 1_000).unwrap();
        assert_eq!(
            timing.candidate_blocks,
            chainjump_protocol::MAX_BLOCK_LINKS + 1
        );
    }

    #[test]
    fn network_difficulty_at_or_above_requirement_is_certain() {
        let mut config = config();
        config.policy.minimum_qualification_probability_ppm = 1_000_000;
        let timing = qualification_timing(&config, 10_000, 100, 100).unwrap();
        assert_eq!(timing.probability_ppm, 1_000_000);
    }

    #[test]
    fn too_short_window_is_rejected() {
        assert!(qualification_timing(&config(), 7_199, 1, 1).is_err());
        assert!(qualification_timing(&config(), 7_200, 1, 1).is_ok());

        let mut stricter = config();
        stricter.policy.minimum_settlement_window_seconds = 8_000;
        assert!(qualification_timing(&stricter, 7_999, 1, 1).is_err());
        assert!(qualification_timing(&stricter, 8_000, 1, 1).is_ok());
    }

    #[test]
    fn qualification_reserves_the_single_swap_path() {
        let mut config = config();
        config.policy.minimum_qualification_probability_ppm = 1;
        let timing = qualification_timing(&config, 7_200, 1, 1).unwrap();
        let expected = 1
            + (7_200 - config.settlement_reserve_seconds().unwrap()) / crate::MONERO_BLOCK_SECONDS;
        assert_eq!(timing.candidate_blocks, expected as usize);
        assert_eq!(timing.candidate_blocks, 32);
    }

    #[test]
    fn derived_single_swap_reserve_is_required() {
        let mut config = config();
        config.policy.minimum_settlement_window_seconds = 1;
        let minimum = config.settlement_reserve_seconds().unwrap();
        assert!(qualification_timing(&config, minimum - 1, 1, 1).is_err());
        assert!(qualification_timing(&config, minimum, 1, 1).is_ok());
    }

    #[test]
    fn payment_start_reserve_is_in_addition_to_award_finality() {
        let mut config = config();
        config.policy.minimum_settlement_window_seconds = 1;
        config.policy.minimum_seconds_before_payment = 8_000;
        let minimum =
            config.ethereum.receipt_timeout_seconds + config.policy.minimum_seconds_before_payment;
        assert!(qualification_timing(&config, minimum - 1, 1, 1).is_err());
        assert!(qualification_timing(&config, minimum, 1, 1).is_ok());
    }

    #[test]
    fn minimum_height_may_equal_the_next_height_after_the_trusted_tip() {
        let config = config();
        validate_minimum_payment_height(&config, 100, 101).unwrap();
        validate_minimum_payment_height(&config, 100, 81).unwrap();
        assert!(validate_minimum_payment_height(&config, 100, 102).is_err());
        assert!(validate_minimum_payment_height(&config, 100, 80).is_err());
        assert!(validate_minimum_payment_height(&config, u64::MAX, u64::MAX).is_err());
    }

    #[test]
    fn wide_difficulty_is_hex_and_nontruncating() {
        assert_eq!(parse_wide_difficulty("0x100").unwrap(), 256);
        assert_eq!(parse_wide_difficulty("FF").unwrap(), 255);
        assert!(parse_wide_difficulty("").is_err());
        assert!(parse_wide_difficulty(&format!("1{}", "0".repeat(32))).is_err());
    }
}
