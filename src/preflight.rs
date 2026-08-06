//! Mandatory solver preflight for every bid.

use alloy::primitives::{Address, U256};
use anyhow::{Context, Result, ensure};
use num_bigint::BigUint;
use serde::Serialize;

use crate::{
    config::{Config, format_xmr},
    ethereum::{ChainjumpContract, LiveSwap},
    monero::{AddressKind, validate_mainnet_address},
    pricing::{FiatQuote, PriceOracle},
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
    pub maximum_economic_bid_xmr: String,
    pub kucoin_eth_usdt_bid: String,
    pub kucoin_xmr_usdt_ask: String,
    pub kraken_eth_usd_bid: String,
    pub kraken_xmr_usd_ask: String,
    pub kucoin_eth_usdt_twap: String,
    pub kucoin_xmr_usdt_twap: String,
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
    pub monero_lowest_tip: u64,
    pub monero_highest_tip: u64,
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
    contract: &ChainjumpContract,
    daemons: &[MoneroDaemon],
    wallet: &MoneroWallet,
    swap_id: [u8; 32],
    proposed_bid: u64,
) -> Result<PreflightReport> {
    config.validate()?;
    let fiat_quote = PriceOracle::new(&config.pricing)?.quote().await?;
    preflight_with_quote(
        config,
        contract,
        daemons,
        wallet,
        swap_id,
        proposed_bid,
        &fiat_quote,
    )
    .await
}

/// Run preflight against the exact healthy snapshot which determined an
/// autonomous bid. This prevents a second exchange request from changing the
/// amount while retaining a final freshness check immediately before signing.
pub(crate) async fn preflight_with_quote(
    config: &Config,
    contract: &ChainjumpContract,
    daemons: &[MoneroDaemon],
    wallet: &MoneroWallet,
    swap_id: [u8; 32],
    proposed_bid: u64,
    fiat_quote: &FiatQuote,
) -> Result<PreflightReport> {
    config.validate()?;
    fiat_quote.ensure_fresh()?;
    ensure!(
        daemons.len() == config.monero.daemon_urls.len(),
        "daemon client count does not match configuration"
    );
    let deployment = contract.verify_reviewed_deployment().await?;
    let swap = contract.live_swap(swap_id).await?;
    let clock = contract.latest_clock().await?;
    contract.ensure_fee_cap(&clock)?;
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

    let wallet_validation = wallet.validate_address(&intent.recipient_address).await?;
    validate_wallet_recipient(intent.local_address_kind, &wallet_validation)?;

    let (lowest_tip, highest_tip, network_difficulty) = daemon_tip_quorum(config, daemons).await?;
    let (wallet_primary_address, wallet_height) =
        ensure_wallet_ready(config, wallet, lowest_tip, highest_tip).await?;
    let strategy = validate_settlement_strategy(
        config,
        &swap,
        intent.settlement_window,
        lowest_tip,
        network_difficulty,
    )?;

    let wallet_balance = wallet.balance(config.monero.account_index).await?;
    let required_atomic = proposed_bid
        .checked_add(config.monero.fee_reserve_atomic()?)
        .context("wallet requirement overflows u64")?;
    ensure!(
        wallet_balance.unlocked_balance >= required_atomic,
        "wallet has insufficient unlocked XMR including fee reserve"
    );

    let bond = ChainjumpContract::solver_bond(swap.eth_principal, deployment.bond_bps)?;
    ensure!(
        bond <= U256::from(config.policy.maximum_bond_wei),
        "required solver bond exceeds configured exposure cap"
    );
    let bidder = contract.signer_address()?;
    if !config.policy.allow_contract_bidder {
        ensure!(
            contract.account_code(bidder).await?.is_empty(),
            "bidder has contract code and is not approved for the fixed-gas refund policy"
        );
    }
    let gas_reserve = U256::from(
        config
            .ethereum
            .bid_gas_limit
            .checked_add(config.ethereum.settle_gas_limit)
            .context("configured gas limit sum overflow")?,
    )
    .checked_mul(U256::from(config.ethereum.max_fee_per_gas_wei))
    .context("configured EVM gas reserve overflows uint256")?;
    let required_eth = bond
        .checked_add(gas_reserve)
        .context("bidder ETH requirement overflows uint256")?;
    let bidder_eth_balance = contract.account_balance(bidder).await?;
    ensure!(
        bidder_eth_balance >= required_eth,
        "bidder lacks ETH for the bond and configured transaction gas reserve"
    );

    Ok(PreflightReport {
        swap_id: format!("0x{}", hex::encode(swap_id)),
        recipient_address: intent.recipient_address,
        proposed_bid_xmr: format_xmr(proposed_bid),
        current_best_xmr: format_xmr(swap.best_xmr_amount),
        maximum_fiat_bid_xmr: format_xmr(maximum_fiat_bid),
        maximum_economic_bid_xmr: format_xmr(intent.maximum_economic_bid),
        kucoin_eth_usdt_bid: fiat_quote.kucoin_eth_usdt_bid.clone(),
        kucoin_xmr_usdt_ask: fiat_quote.kucoin_xmr_usdt_ask.clone(),
        kraken_eth_usd_bid: fiat_quote.kraken_eth_usd_bid.clone(),
        kraken_xmr_usd_ask: fiat_quote.kraken_xmr_usd_ask.clone(),
        kucoin_eth_usdt_twap: fiat_quote.kucoin_eth_usdt_twap.clone(),
        kucoin_xmr_usdt_twap: fiat_quote.kucoin_xmr_usdt_twap.clone(),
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
        monero_lowest_tip: lowest_tip,
        monero_highest_tip: highest_tip,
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

struct ValidatedIntent {
    recipient_address: String,
    local_address_kind: AddressKind,
    auction_end: u64,
    deadline: u64,
    settlement_window: u64,
    maximum_economic_bid: u64,
}

/// Deterministic intent policy used by the live preflight before any
/// recipient-dependent wallet or Monero RPC call.
fn validate_intent_policy(
    config: &Config,
    swap: &LiveSwap,
    evm_timestamp: u64,
    proposed_bid: u64,
    maximum_fiat_bid: u64,
    wei_per_atomic_xmr: u128,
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
    ensure!(evm_timestamp < auction_end, "auction is closed");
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

    let recipient_address = std::str::from_utf8(&swap.recipient_address)
        .context("recipient address is not ASCII/UTF-8")?;
    let local_address_kind = validate_mainnet_address(recipient_address)?;
    let maximum_economic_bid =
        maximum_economic_bid(config, swap.eth_principal, wei_per_atomic_xmr)?;
    ensure!(
        proposed_bid <= maximum_economic_bid,
        "bid does not satisfy configured cost and minimum-profit policy"
    );

    Ok(ValidatedIntent {
        recipient_address: recipient_address.to_owned(),
        local_address_kind,
        auction_end,
        deadline,
        settlement_window,
        maximum_economic_bid,
    })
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
        swap.best_xmr_amount != u64::MAX,
        "no strictly higher uint64 bid is possible"
    );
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

pub(crate) async fn daemon_tip_quorum(
    config: &Config,
    daemons: &[MoneroDaemon],
) -> Result<(u64, u64, u128)> {
    let mut set = tokio::task::JoinSet::new();
    for (index, daemon) in daemons.iter().cloned().enumerate() {
        set.spawn(async move { (index, daemon.info().await) });
    }
    let mut infos = vec![None; daemons.len()];
    while let Some(result) = set.join_next().await {
        if let Ok((index, Ok(info))) = result {
            infos[index] = Some(info);
        }
    }
    let tips: Vec<_> = infos
        .iter()
        .filter_map(|info| info.as_ref().map(|info| info.height - 1))
        .collect();
    ensure!(
        tips.len() >= config.monero.minimum_daemon_responses,
        "only {} synchronized mainnet Monero daemons responded; {} required",
        tips.len(),
        config.monero.minimum_daemon_responses
    );
    let lowest = *tips.iter().min().expect("nonempty tip responses");
    let highest = *tips.iter().max().expect("nonempty tip responses");
    ensure!(
        highest - lowest <= config.monero.maximum_tip_skew_blocks,
        "Monero daemon tips disagree by more than the configured bound"
    );
    ensure!(
        infos[0].is_some(),
        "the configured primary Monero daemon did not return a trusted synchronized tip"
    );

    // Every synchronized respondent must be able to vote on the same common
    // height. This catches equal-height forks and also gives a quorum-backed
    // difficulty value instead of trusting one endpoint's chain metadata.
    let expected = daemons[0].header(lowest, false).await?;
    ensure!(
        !expected.orphan_status,
        "primary common-tip header is orphaned"
    );
    ensure!(
        is_unprefixed_hash(&expected.hash),
        "primary common-tip hash is malformed"
    );
    let expected_difficulty = parse_wide_difficulty(&expected.wide_difficulty)?;
    let mut matches = 0usize;
    for (index, daemon) in daemons.iter().enumerate() {
        if infos[index].is_none() {
            continue;
        }
        let Ok(header) = daemon.header(lowest, false).await else {
            continue;
        };
        let Ok(difficulty) = parse_wide_difficulty(&header.wide_difficulty) else {
            continue;
        };
        if !header.orphan_status
            && header.hash.eq_ignore_ascii_case(&expected.hash)
            && difficulty == expected_difficulty
        {
            matches += 1;
        }
    }
    ensure!(
        matches >= config.monero.minimum_daemon_responses,
        "only {matches} Monero daemons agreed on common block {lowest} and its difficulty; {} required",
        config.monero.minimum_daemon_responses
    );
    Ok((lowest, highest, expected_difficulty))
}

/// Pin the live official wallet process to the configured account and require
/// it to have refreshed through the quorum-backed daemon height.
pub(crate) async fn ensure_wallet_ready(
    config: &Config,
    wallet: &MoneroWallet,
    lowest_tip: u64,
    highest_tip: u64,
) -> Result<(String, u64)> {
    let (address, height) = tokio::try_join!(
        wallet.primary_address(config.monero.account_index),
        wallet.height(),
    )?;
    ensure!(
        address == config.monero.expected_primary_address,
        "connected Monero wallet/account does not match expected_primary_address"
    );
    let minimum_height = lowest_tip
        .checked_add(1)
        .context("quorum-backed Monero wallet height overflow")?;
    let maximum_height = highest_tip
        .checked_add(1)
        .context("quorum-backed Monero wallet height overflow")?;
    ensure!(
        (minimum_height..=maximum_height).contains(&height),
        "Monero wallet height {height} is outside the trusted daemon range {minimum_height}..={maximum_height}"
    );
    Ok((address, height))
}

fn maximum_economic_bid(config: &Config, principal: U256, wei_per_atomic_xmr: u128) -> Result<u64> {
    ensure!(wei_per_atomic_xmr != 0, "fiat-derived XMR cost is zero");
    let principal =
        u128::try_from(principal).context("ETH principal does not fit solver economics domain")?;
    let fee_cost = u128::from(config.monero.fee_reserve_atomic()?)
        .checked_mul(wei_per_atomic_xmr)
        .context("Monero fee reserve cost overflow")?;
    let fixed_costs = config
        .policy
        .minimum_profit_wei
        .checked_add(config.policy.estimated_proof_cost_wei)
        .and_then(|value| value.checked_add(config.policy.estimated_evm_cost_wei))
        .and_then(|value| value.checked_add(fee_cost))
        .context("solver fixed costs overflow")?;
    ensure!(
        principal > fixed_costs,
        "principal does not cover configured fixed costs and profit"
    );
    let affordable = (principal - fixed_costs) / wei_per_atomic_xmr;
    Ok(u64::try_from(affordable)
        .unwrap_or(u64::MAX)
        .min(config.policy.maximum_xmr_atomic()?))
}

pub(crate) fn ensure_minimum_payment_height_is_relayable(
    current_tip: u64,
    minimum_payment_height: u64,
) -> Result<u64> {
    let next_height = current_tip
        .checked_add(1)
        .context("quorum-backed Monero tip height overflow")?;
    ensure!(
        minimum_payment_height <= next_height,
        "intent minimum payment height exceeds the next block after the quorum-backed Monero tip"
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
        "intent RandomX difficulty exceeds the configured {}x quorum-backed network difficulty limit",
        config.policy.maximum_difficulty_multiplier
    );
    // The normal finality estimate is only a few slots, but admission must
    // tolerate the full configured wait before treating the award as final.
    let award_finality = config.ethereum.receipt_timeout_seconds;
    let reserved = award_finality
        .checked_add(config.policy.per_swap_processing_seconds)
        .context("settlement timing reserve overflow")?;
    ensure!(
        settlement_window >= reserved,
        "settlement window does not cover configured finality and per-swap processing duration"
    );
    let work_time = settlement_window - reserved;
    let candidate_blocks = (1 + work_time / config.monero.expected_block_seconds)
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
    Ok(QualificationTiming {
        candidate_blocks,
        probability_ppm,
    })
}

fn parse_wide_difficulty(value: &str) -> Result<u128> {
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
        maximum_economic_bid, parse_wide_difficulty, qualification_timing, validate_intent_policy,
        validate_minimum_payment_height, validate_settlement_strategy, validate_wallet_recipient,
    };
    use crate::{Config, ethereum::LiveSwap, monero::AddressKind, rpc::WalletAddressValidation};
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
    fn solver_preflight_rejects_unsupported_or_infeasible_amounts() {
        let mut config = config();
        let swap = live_swap();
        assert_error(
            validate_intent_policy(&config, &swap, 999, swap.best_xmr_amount, u64::MAX, 50_000),
            "bid does not strictly improve",
        );

        config.policy.maximum_xmr = 1;
        assert_error(
            validate_intent_policy(&config, &swap, 999, 1_000_000_000_001, u64::MAX, 50_000),
            "bid exceeds configured XMR exposure",
        );

        config.policy.maximum_xmr = u64::MAX / 1_000_000_000_000;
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
        let fixed_costs = config.policy.minimum_profit_wei
            + config.policy.estimated_proof_cost_wei
            + config.policy.estimated_evm_cost_wei
            + u128::from(config.monero.fee_reserve_atomic().unwrap()) * 50_000;
        uneconomic.eth_principal = U256::from(fixed_costs);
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
        swap.randomx_difficulty = 400;
        validate_settlement_strategy(&config, &swap, 7_200, 100, 100).unwrap();
        swap.randomx_difficulty = 401;
        assert_error(
            validate_settlement_strategy(&config, &swap, 7_200, 100, 100),
            "configured 4x",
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

        let mut wider_difficulty = config.clone();
        wider_difficulty.policy.maximum_difficulty_multiplier = 5;
        swap.randomx_difficulty = 500;
        validate_settlement_strategy(&wider_difficulty, &swap, 7_200, 100, 100).unwrap();
        swap.randomx_difficulty = 501;
        assert_error(
            validate_settlement_strategy(&wider_difficulty, &swap, 7_200, 100, 100),
            "configured 5x",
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
    fn maximum_bid_preserves_every_configured_cost() {
        let config = config();
        let fixed = config.policy.minimum_profit_wei
            + config.policy.estimated_proof_cost_wei
            + config.policy.estimated_evm_cost_wei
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
    fn qualification_uses_the_fixed_per_swap_timeout() {
        let mut config = config();
        config.policy.minimum_qualification_probability_ppm = 1;
        let timing = qualification_timing(&config, 7_200, 1, 1).unwrap();
        assert_eq!(timing.candidate_blocks, 36);
    }

    #[test]
    fn fixed_swap_timeout_is_in_addition_to_award_finality() {
        let mut config = config();
        config.policy.per_swap_processing_seconds = 8_000;
        let award_finality = config.ethereum.receipt_timeout_seconds;
        let minimum = award_finality + config.policy.per_swap_processing_seconds;
        assert!(qualification_timing(&config, minimum - 1, 1, 1).is_err());
        assert!(qualification_timing(&config, minimum, 1, 1).is_ok());
    }

    #[test]
    fn minimum_height_may_equal_the_next_height_after_the_quorum_tip() {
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
