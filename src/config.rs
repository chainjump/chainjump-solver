//! Strict solver configuration and operational safety limits.

use std::{
    collections::HashSet,
    fs,
    path::{Path, PathBuf},
    time::Duration,
};

use anyhow::{Context, Result, ensure};
use serde::Deserialize;
use sha2::{Digest as _, Sha256};
use url::{Host, Url};
use zeroize::Zeroizing;

use crate::{
    CHAINJUMP_ELF_SHA256, CHAINJUMP_PROGRAM_VKEY, CHAINJUMP_PROTOCOL_REVISION,
    ETHEREUM_SP1_GATEWAY, SP1_GROTH16_SELECTOR,
    monero::{AddressKind, validate_mainnet_address},
};

const PICONERO_PER_XMR: u64 = 1_000_000_000_000;
const MINIMUM_PROOF_LOCAL_OVERHEAD_SECONDS: u64 = 60;
/// SP1 represents one PROVE token with 18 decimal base units.
pub const PROVE_WEI_PER_PROVE: u128 = 1_000_000_000_000_000_000;
/// Operator-facing proof prices are quoted per one billion PGU.
pub const PGU_PER_PROOF_PRICE_UNIT: u128 = 1_000_000_000;

/// Static identities and recovery-critical policy which may never change while
/// durable solver state exists. RPC endpoints and bid-exposure caps are omitted
/// so operators can repair connectivity and tighten admission policy without
/// rewriting recovery history.
#[derive(Clone, Debug)]
pub struct StateDomain {
    pub chain_id: u64,
    pub contract_address: String,
    pub ethereum_signer_address: String,
    pub trust_domain_sha256: String,
}

/// Top-level configuration. Unknown fields are rejected to prevent typo-driven
/// weakening of policy.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub ethereum: EthereumConfig,
    pub monero: MoneroConfig,
    pub pricing: PricingConfig,
    pub policy: PolicyConfig,
    pub proof: ProofConfig,
    pub storage: StorageConfig,
}

/// Ethereum connectivity, signer, and inclusion policy.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EthereumConfig {
    /// Primary endpoint used for nonce reads and raw transaction broadcast.
    pub rpc_url: Url,
    /// Independent read endpoints which must agree with the primary before
    /// the solver trusts contract state or canonical block identities.
    pub secondary_rpc_urls: Vec<Url>,
    pub maximum_provider_block_skew: u64,
    pub chain_id: u64,
    pub contract_address: String,
    pub contract_code_keccak: String,
    pub expected_bond_bps: u32,
    pub expected_auction_seconds: u32,
    pub expected_minimum_settlement_window_seconds: u32,
    pub expected_maximum_settlement_window_seconds: u32,
    pub signer_key_file: PathBuf,
    /// Address derived from `signer_key_file`. Requiring both prevents a
    /// replaced key file from silently creating a new signer domain.
    pub expected_signer_address: String,
    pub confirmations: u64,
    pub expected_block_seconds: u64,
    pub bid_gas_limit: u64,
    pub settle_gas_limit: u64,
    pub max_fee_per_gas_wei: u128,
    pub max_priority_fee_per_gas_wei: u128,
    pub receipt_timeout_seconds: u64,
    /// First block which can contain an `IntentCreated` event for this exact
    /// deployment. The autonomous runner scans forward from here.
    pub deployment_block: u64,
}

/// Public market data and exact autonomous-bid formula policy. Endpoints,
/// markets, 80/20 provider weights, the one-hour TWAP window, and its 10%
/// guard remain fixed in code.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PricingConfig {
    pub poll_seconds: u64,
    pub request_timeout_seconds: u64,
    /// Exact decimal multiplier applied to the weighted ETH/XMR rate.
    pub bid_price_multiplier: String,
    /// Exact decimal XMR amount subtracted after applying the multiplier.
    pub bid_fixed_subtraction_xmr: String,
}

impl PricingConfig {
    pub fn bid_price_multiplier_ratio(&self) -> Result<(u128, u128)> {
        let parts =
            parse_canonical_decimal(&self.bid_price_multiplier, 18, "bid price multiplier")?;
        let denominator = 10u128.pow(parts.fractional_digits);
        let numerator = parts
            .whole
            .checked_mul(denominator)
            .and_then(|value| value.checked_add(parts.fractional))
            .context("bid price multiplier overflow")?;
        ensure!(numerator != 0, "bid price multiplier must be positive");
        ensure!(
            numerator <= denominator,
            "bid price multiplier must not exceed 1"
        );
        Ok((numerator, denominator))
    }

    pub fn bid_fixed_subtraction_atomic(&self) -> Result<u64> {
        let amount = parse_xmr_amount(&self.bid_fixed_subtraction_xmr, "fixed bid subtraction")?;
        ensure!(amount != 0, "fixed bid subtraction must be positive");
        Ok(amount)
    }
}

/// Monero daemon quorum and wallet configuration.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MoneroConfig {
    /// The first endpoint is the fully synced primary used for block and
    /// transaction bodies. All endpoints vote on tips and block identities.
    pub daemon_urls: Vec<Url>,
    /// Untrusted propagation-only nodes. These never contribute chain data or
    /// quorum votes and receive only an already-relayed raw transaction.
    pub rebroadcast_daemon_urls: Vec<Url>,
    pub minimum_daemon_responses: usize,
    pub maximum_tip_skew_blocks: u64,
    pub wallet_rpc_url: Url,
    pub wallet_rpc_username: Option<String>,
    pub wallet_rpc_password_file: Option<PathBuf>,
    pub account_index: u32,
    /// Primary address returned by the configured wallet for `account_index`.
    pub expected_primary_address: String,
    #[serde(default)]
    pub subaddress_indices: Vec<u32>,
    pub transfer_priority: u32,
    /// Exact decimal XMR held in addition to each payment amount for fees.
    pub fee_reserve_xmr: String,
    pub expected_block_seconds: u64,
    pub payment_poll_seconds: u64,
}

/// Bid economics and timing risk limits. These are solver policy, never
/// protocol public values.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyConfig {
    /// Whole-XMR maximum payment exposure for one bid.
    pub maximum_xmr: u64,
    pub maximum_bond_wei: u128,
    pub minimum_profit_wei: u128,
    pub estimated_proof_cost_wei: u128,
    pub estimated_evm_cost_wei: u128,
    pub maximum_min_height_lag_blocks: u64,
    /// Minimum user-selected interval from auction close to settlement deadline.
    /// Validation enforces the solver's absolute two-hour safety floor.
    pub minimum_settlement_window_seconds: u64,
    /// Maximum accepted intent difficulty as an integer multiple of the
    /// quorum-backed current Monero network difficulty.
    pub maximum_difficulty_multiplier: u128,
    /// Required chance, in parts per million, of seeing a qualifying block
    /// within the usable link/time budget under the honest-chain model.
    pub minimum_qualification_probability_ppm: u32,
    /// Complete payment-confirmed through locally-verified-proof budget,
    /// including witness construction, setup, request, and verification.
    pub proof_latency_seconds: u64,
    /// Worst-case signing, broadcast, and canonical-receipt budget for each
    /// serialized EVM transaction.
    pub evm_submission_seconds: u64,
    pub timing_safety_margin_seconds: u64,
    /// Admission-only processing duration assigned to each unresolved swap.
    /// It never cancels or gates committed recovery.
    pub per_swap_processing_seconds: u64,
    pub allow_contract_bidder: bool,
}

impl MoneroConfig {
    pub fn fee_reserve_atomic(&self) -> Result<u64> {
        let amount = parse_xmr_amount(&self.fee_reserve_xmr, "Monero fee reserve")?;
        ensure!(amount != 0, "Monero fee reserve must be positive");
        Ok(amount)
    }
}

impl PolicyConfig {
    pub fn maximum_xmr_atomic(&self) -> Result<u64> {
        self.maximum_xmr
            .checked_mul(PICONERO_PER_XMR)
            .context("maximum XMR exposure exceeds the protocol uint64 domain")
    }
}

/// Reviewed guest identity and paid prover request limits.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProofConfig {
    pub elf_path: PathBuf,
    pub requester_key_file: PathBuf,
    /// Address derived from `requester_key_file` and used for paid requests.
    pub expected_requester_address: String,
    pub network_rpc_url: Url,
    pub cycle_limit: u64,
    pub pgu_limit: u64,
    pub request_timeout_seconds: u64,
    pub auction_timeout_seconds: u64,
    pub minimum_auction_period_seconds: u64,
    pub maximum_market_price_age_seconds: u64,
    /// Whole PROVE tokens paid per one billion PGU.
    pub maximum_price_per_billion_pgu_prove: u128,
    /// Whole PROVE tokens reserved as the maximum cost of one request.
    pub maximum_total_cost_prove: u128,
    /// PROVE balance kept above the worst-case funding reserved for every
    /// committed swap. This is admission accounting, not an SP1-side lock.
    pub requester_balance_cushion_prove: u128,
}

impl ProofConfig {
    pub fn maximum_price_per_pgu_wei(&self) -> Result<u64> {
        let amount = self
            .maximum_price_per_billion_pgu_prove
            .checked_mul(PROVE_WEI_PER_PROVE / PGU_PER_PROOF_PRICE_UNIT)
            .context("maximum proof price per billion PGU overflows SP1 base units per PGU")?;
        u64::try_from(amount).context("maximum proof price per PGU exceeds the SP1 u64 domain")
    }

    pub fn maximum_total_cost_wei(&self) -> Result<u128> {
        whole_prove_to_wei(self.maximum_total_cost_prove, "maximum proof total cost")
    }

    pub fn requester_balance_cushion_wei(&self) -> Result<u128> {
        whole_prove_to_wei(
            self.requester_balance_cushion_prove,
            "SP1 requester balance cushion",
        )
    }
}

/// Crash-safe state location.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StorageConfig {
    pub state_file: PathBuf,
}

impl Config {
    /// Load and validate a TOML configuration file.
    pub fn load(path: &Path) -> Result<Self> {
        let source = fs::read_to_string(path)
            .with_context(|| format!("reading configuration {}", path.display()))?;
        let config: Self = toml::from_str(&source)
            .with_context(|| format!("parsing configuration {}", path.display()))?;
        config.validate()?;
        Ok(config)
    }

    /// Validate cross-field and security-sensitive bounds.
    pub fn validate(&self) -> Result<()> {
        validate_sensitive_rpc_url(&self.ethereum.rpc_url, "Ethereum RPC")?;
        ensure!(
            !self.ethereum.secondary_rpc_urls.is_empty(),
            "at least one independent secondary Ethereum RPC is required"
        );
        for url in &self.ethereum.secondary_rpc_urls {
            validate_sensitive_rpc_url(url, "secondary Ethereum RPC")?;
        }
        let ethereum_rpcs: HashSet<_> = std::iter::once(&self.ethereum.rpc_url)
            .chain(self.ethereum.secondary_rpc_urls.iter())
            .collect();
        ensure!(
            ethereum_rpcs.len() == self.ethereum.secondary_rpc_urls.len() + 1,
            "primary and secondary Ethereum RPC URLs must be distinct"
        );
        ensure_distinct_hosts(
            std::iter::once(&self.ethereum.rpc_url).chain(self.ethereum.secondary_rpc_urls.iter()),
            "Ethereum RPC providers",
        )?;
        ensure!(
            (1..=4).contains(&self.ethereum.maximum_provider_block_skew),
            "maximum Ethereum provider block skew must be within 1..=4"
        );
        ensure!(
            self.ethereum.chain_id == 1,
            "production solver supports Ethereum mainnet only"
        );
        ensure!(
            is_prefixed_address(&self.ethereum.contract_address),
            "settlement contract must be a nonzero 0x-prefixed address"
        );
        ensure!(
            is_prefixed_hash(&self.ethereum.contract_code_keccak),
            "contract code Keccak must be a 0x-prefixed bytes32 value"
        );
        ensure!(
            is_prefixed_address(&self.ethereum.expected_signer_address),
            "expected Ethereum signer must be a nonzero 0x-prefixed address"
        );
        ensure!(
            self.ethereum.expected_bond_bps != 0,
            "expected bond rate must be nonzero"
        );
        ensure!(
            self.ethereum.expected_auction_seconds != 0,
            "expected auction duration must be nonzero"
        );
        ensure!(
            self.ethereum.expected_minimum_settlement_window_seconds != 0
                && self.ethereum.expected_minimum_settlement_window_seconds
                    <= self.ethereum.expected_maximum_settlement_window_seconds,
            "expected settlement window bounds are invalid"
        );
        ensure!(
            self.policy.minimum_settlement_window_seconds
                >= crate::MINIMUM_SAFE_SETTLEMENT_WINDOW_SECONDS,
            "minimum settlement window must be at least two hours (7200 seconds)"
        );
        ensure!(
            self.policy.minimum_settlement_window_seconds
                >= u64::from(self.ethereum.expected_minimum_settlement_window_seconds),
            "solver minimum settlement window must not be below the expected contract minimum"
        );
        ensure!(
            self.policy.minimum_settlement_window_seconds
                <= u64::from(self.ethereum.expected_maximum_settlement_window_seconds),
            "expected contract maximum settlement window must permit the configured solver minimum"
        );
        ensure!(
            self.ethereum.confirmations >= 3,
            "production Ethereum confirmation depth must be at least 3 blocks"
        );
        ensure!(
            self.ethereum.expected_block_seconds >= 12,
            "Ethereum timing must not assume blocks faster than the 12-second mainnet slot"
        );
        ensure!(
            self.ethereum.bid_gas_limit >= 150_000,
            "bid gas limit must leave a conservative margin above the protocol's refund reserve"
        );
        ensure!(
            self.ethereum.settle_gas_limit >= 500_000,
            "settlement gas limit is implausibly small"
        );
        ensure!(
            self.ethereum.max_fee_per_gas_wei >= self.ethereum.max_priority_fee_per_gas_wei,
            "maximum fee per gas must cover the priority fee"
        );
        let maximum_evm_cost = u128::from(
            self.ethereum
                .bid_gas_limit
                .checked_add(self.ethereum.settle_gas_limit)
                .context("configured EVM gas limit sum overflow")?,
        )
        .checked_mul(self.ethereum.max_fee_per_gas_wei)
        .context("maximum configured EVM transaction cost overflow")?;
        ensure!(
            self.policy.estimated_evm_cost_wei >= maximum_evm_cost,
            "estimated EVM cost must cover both configured gas limits at the fee cap"
        );
        ensure!(
            self.ethereum.receipt_timeout_seconds >= 30,
            "Ethereum receipt timeout is too short"
        );
        ensure!(
            self.ethereum.deployment_block != 0,
            "Ethereum deployment block must be nonzero"
        );
        let expected_confirmation_seconds = self
            .ethereum
            .confirmations
            .checked_mul(self.ethereum.expected_block_seconds)
            .context("Ethereum confirmation timing overflow")?;
        ensure!(
            self.ethereum.receipt_timeout_seconds >= expected_confirmation_seconds,
            "Ethereum receipt timeout must cover the configured confirmation depth"
        );

        ensure!(
            !self.monero.daemon_urls.is_empty(),
            "at least one Monero daemon is required"
        );
        ensure!(
            self.monero.minimum_daemon_responses >= 2,
            "at least two independent Monero daemon responses are required"
        );
        ensure!(
            self.monero.minimum_daemon_responses <= self.monero.daemon_urls.len(),
            "minimum Monero responses exceeds configured endpoint count"
        );
        for url in &self.monero.daemon_urls {
            validate_sensitive_rpc_url(url, "Monero daemon RPC")?;
        }
        let distinct_daemons: HashSet<_> = self.monero.daemon_urls.iter().collect();
        ensure!(
            distinct_daemons.len() == self.monero.daemon_urls.len(),
            "Monero daemon URLs must be distinct"
        );
        ensure_distinct_hosts(self.monero.daemon_urls.iter(), "Monero quorum daemons")?;
        ensure!(
            self.monero.maximum_tip_skew_blocks <= 3,
            "Monero quorum tip skew must be at most three blocks"
        );
        ensure!(
            !self.monero.rebroadcast_daemon_urls.is_empty(),
            "at least one remote Monero rebroadcast daemon is required"
        );
        for url in &self.monero.rebroadcast_daemon_urls {
            ensure!(
                url.scheme() == "https",
                "remote Monero rebroadcast daemons must use HTTPS"
            );
            validate_sensitive_rpc_url(url, "Monero rebroadcast daemon RPC")?;
        }
        let distinct_rebroadcast_daemons: HashSet<_> =
            self.monero.rebroadcast_daemon_urls.iter().collect();
        ensure!(
            distinct_rebroadcast_daemons.len() == self.monero.rebroadcast_daemon_urls.len(),
            "Monero rebroadcast daemon URLs must be distinct"
        );
        ensure_distinct_hosts(
            self.monero
                .daemon_urls
                .iter()
                .chain(self.monero.rebroadcast_daemon_urls.iter()),
            "trusted and propagation-only Monero daemons",
        )?;
        ensure!(
            self.monero
                .rebroadcast_daemon_urls
                .iter()
                .all(|url| !distinct_daemons.contains(url)),
            "Monero rebroadcast daemons must be separate from trusted quorum daemons"
        );
        validate_sensitive_rpc_url(&self.monero.wallet_rpc_url, "Monero wallet RPC")?;
        ensure!(
            url_is_loopback(&self.monero.wallet_rpc_url)?,
            "Monero wallet RPC must run on a loopback address"
        );
        ensure!(
            self.monero.account_index == 0,
            "production solver requires Monero account_index 0"
        );
        ensure!(
            validate_mainnet_address(&self.monero.expected_primary_address)?
                == AddressKind::Standard,
            "expected Monero wallet primary address must be a mainnet standard address"
        );
        let username = self
            .monero
            .wallet_rpc_username
            .as_deref()
            .context("authenticated Monero wallet RPC username is required")?;
        ensure!(
            !username.is_empty()
                && username.is_ascii()
                && !username
                    .bytes()
                    .any(|byte| byte == b':' || byte.is_ascii_control()),
            "Monero wallet RPC username is malformed"
        );
        ensure!(
            self.monero.wallet_rpc_password_file.is_some(),
            "authenticated Monero wallet RPC password file is required"
        );
        ensure!(
            self.monero.expected_block_seconds >= 120,
            "Monero timing must not assume blocks faster than the 120-second mainnet target"
        );
        ensure!(
            (1..=60).contains(&self.monero.payment_poll_seconds),
            "Monero payment poll period must be within 1..=60 seconds"
        );

        ensure!(
            (1..=60).contains(&self.pricing.poll_seconds),
            "price/intent poll period must be within 1..=60 seconds"
        );
        ensure!(
            (1..=30).contains(&self.pricing.request_timeout_seconds),
            "fiat price request timeout must be within 1..=30 seconds"
        );
        self.pricing.bid_price_multiplier_ratio()?;
        self.pricing.bid_fixed_subtraction_atomic()?;
        ensure!(
            self.monero.transfer_priority <= 4,
            "Monero transfer priority must be within 0..=4"
        );
        self.monero.fee_reserve_atomic()?;
        let distinct_subaddresses: HashSet<_> = self.monero.subaddress_indices.iter().collect();
        ensure!(
            distinct_subaddresses.len() == self.monero.subaddress_indices.len(),
            "Monero subaddress indices must be distinct"
        );

        ensure!(
            self.policy.maximum_xmr != 0,
            "maximum XMR amount must be nonzero"
        );
        self.policy.maximum_xmr_atomic()?;
        ensure!(
            self.policy.maximum_bond_wei != 0,
            "maximum solver bond must be nonzero"
        );
        ensure!(
            self.policy.maximum_difficulty_multiplier != 0,
            "maximum difficulty multiplier must be nonzero"
        );
        ensure!(
            (999_000..=1_000_000).contains(&self.policy.minimum_qualification_probability_ppm),
            "qualification probability must be within 999,000..=1,000,000 ppm"
        );
        ensure!(
            self.policy.proof_latency_seconds != 0,
            "proof latency estimate must be nonzero"
        );
        ensure!(
            self.policy.evm_submission_seconds != 0,
            "EVM submission estimate must be nonzero"
        );
        ensure!(
            self.policy.evm_submission_seconds >= expected_confirmation_seconds,
            "EVM submission reserve must cover the configured confirmation depth"
        );
        ensure!(
            self.policy.evm_submission_seconds >= self.ethereum.receipt_timeout_seconds,
            "EVM submission reserve must cover the full receipt timeout"
        );
        ensure!(
            self.policy.timing_safety_margin_seconds >= self.monero.expected_block_seconds,
            "timing safety margin must reserve at least one expected Monero block"
        );
        let payment_propagation_reserve = self
            .monero
            .expected_block_seconds
            .checked_mul(crate::PAYMENT_PROPAGATION_RESERVE_BLOCKS)
            .context("Monero payment propagation reserve overflow")?;
        let minimum_per_swap_processing = payment_propagation_reserve
            .checked_add(self.policy.proof_latency_seconds)
            .and_then(|value| value.checked_add(self.policy.evm_submission_seconds))
            .and_then(|value| value.checked_add(self.policy.timing_safety_margin_seconds))
            .context("minimum per-swap processing duration overflow")?;
        ensure!(
            self.policy.per_swap_processing_seconds >= minimum_per_swap_processing,
            "per-swap processing duration must cover delayed Monero repropagation and inclusion, proof, EVM, and safety reserves"
        );

        validate_sensitive_rpc_url(&self.proof.network_rpc_url, "SP1 network RPC")?;
        ensure!(
            is_prefixed_address(&self.proof.expected_requester_address),
            "expected SP1 requester must be a nonzero 0x-prefixed address"
        );
        ensure!(
            self.proof.cycle_limit != 0,
            "proof cycle limit must be nonzero"
        );
        ensure!(self.proof.pgu_limit != 0, "proof PGU limit must be nonzero");
        ensure!(
            self.proof.request_timeout_seconds >= 60,
            "proof request timeout must be at least one minute"
        );
        ensure!(
            self.proof.auction_timeout_seconds >= 60,
            "proof auction timeout must be at least one minute"
        );
        ensure!(
            self.proof.auction_timeout_seconds <= self.proof.request_timeout_seconds,
            "proof auction timeout must not exceed the request timeout"
        );
        ensure!(
            self.proof.minimum_auction_period_seconds != 0,
            "proof auction period must be nonzero"
        );
        ensure!(
            self.proof.minimum_auction_period_seconds <= self.proof.auction_timeout_seconds,
            "minimum proof auction period must fit within the auction timeout"
        );
        let proof_request_and_local_overhead = self
            .proof
            .request_timeout_seconds
            .checked_add(MINIMUM_PROOF_LOCAL_OVERHEAD_SECONDS)
            .context("proof request and local-overhead reserve overflow")?;
        ensure!(
            proof_request_and_local_overhead <= self.policy.proof_latency_seconds,
            "paid proof request timeout must leave at least one minute of the proof latency for local steps"
        );
        ensure!(
            (1..=600).contains(&self.proof.maximum_market_price_age_seconds),
            "proof market-price age limit must be within 1..=600 seconds"
        );
        ensure!(
            self.proof.maximum_price_per_pgu_wei()? != 0,
            "proof price cap must be nonzero"
        );
        ensure!(
            self.proof.maximum_total_cost_prove != 0,
            "proof total cost cap must be nonzero"
        );
        self.proof.maximum_total_cost_wei()?;
        self.proof.requester_balance_cushion_wei()?;
        ensure!(
            self.proof.requester_balance_cushion_prove >= self.proof.maximum_total_cost_prove,
            "SP1 requester balance cushion must cover at least one maximum-cost proof request"
        );
        ensure!(
            !self.storage.state_file.as_os_str().is_empty(),
            "state file path must not be empty"
        );
        Ok(())
    }

    /// Construct the immutable state binding. Any change here makes an
    /// existing state refuse to open instead of silently changing the wallet,
    /// signer, prover, or reviewed program used to recover committed swaps.
    pub fn state_domain(&self) -> StateDomain {
        let contract_address = self.ethereum.contract_address.to_ascii_lowercase();
        let ethereum_signer_address = self.ethereum.expected_signer_address.to_ascii_lowercase();
        let requester_address = self.proof.expected_requester_address.to_ascii_lowercase();
        let subaddresses = self
            .monero
            .subaddress_indices
            .iter()
            .map(u32::to_string)
            .collect::<Vec<_>>()
            .join(",");
        let maximum_price_per_pgu_wei = self
            .proof
            .maximum_price_per_pgu_wei()
            .expect("state-domain configuration must already be validated");
        let maximum_total_cost_wei = self
            .proof
            .maximum_total_cost_wei()
            .expect("state-domain configuration must already be validated");
        let binding = format!(
            concat!(
                "chainjump-solver-trust-domain-v1\n",
                "chain_id={}\n",
                "contract_address={}\n",
                "contract_code_keccak={}\n",
                "ethereum_confirmations={}\n",
                "ethereum_signer={}\n",
                "monero_wallet_primary={}\n",
                "monero_account_index={}\n",
                "monero_subaddresses={}\n",
                "proof_requester={}\n",
                "proof_cycle_limit={}\n",
                "proof_pgu_limit={}\n",
                "proof_request_timeout_seconds={}\n",
                "proof_auction_timeout_seconds={}\n",
                "proof_minimum_auction_period_seconds={}\n",
                "proof_maximum_price_per_pgu_wei={}\n",
                "proof_maximum_total_cost_wei={}\n",
                "protocol_revision={}\n",
                "elf_sha256={}\n",
                "program_vkey={}\n",
                "groth16_selector={}\n",
                "sp1_gateway={}\n"
            ),
            self.ethereum.chain_id,
            contract_address,
            self.ethereum.contract_code_keccak.to_ascii_lowercase(),
            self.ethereum.confirmations,
            ethereum_signer_address,
            self.monero.expected_primary_address,
            self.monero.account_index,
            subaddresses,
            requester_address,
            self.proof.cycle_limit,
            self.proof.pgu_limit,
            self.proof.request_timeout_seconds,
            self.proof.auction_timeout_seconds,
            self.proof.minimum_auction_period_seconds,
            maximum_price_per_pgu_wei,
            maximum_total_cost_wei,
            CHAINJUMP_PROTOCOL_REVISION,
            CHAINJUMP_ELF_SHA256,
            CHAINJUMP_PROGRAM_VKEY.to_ascii_lowercase(),
            hex::encode(SP1_GROTH16_SELECTOR),
            ETHEREUM_SP1_GATEWAY.to_ascii_lowercase(),
        );
        StateDomain {
            chain_id: self.ethereum.chain_id,
            contract_address,
            ethereum_signer_address,
            trust_domain_sha256: hex::encode(Sha256::digest(binding.as_bytes())),
        }
    }

    /// Read the optional wallet RPC password without retaining it in a normal
    /// `String` beyond the call site.
    pub fn wallet_password(&self) -> Result<Option<Zeroizing<String>>> {
        self.monero
            .wallet_rpc_password_file
            .as_deref()
            .map(read_secret_file)
            .transpose()
    }

    pub const fn receipt_timeout(&self) -> Duration {
        Duration::from_secs(self.ethereum.receipt_timeout_seconds)
    }
}

fn whole_prove_to_wei(amount: u128, description: &str) -> Result<u128> {
    amount
        .checked_mul(PROVE_WEI_PER_PROVE)
        .with_context(|| format!("{description} overflows PROVE base units"))
}

struct DecimalParts {
    whole: u128,
    fractional: u128,
    fractional_digits: u32,
}

fn parse_canonical_decimal(
    value: &str,
    maximum_fractional_digits: u32,
    description: &str,
) -> Result<DecimalParts> {
    ensure!(
        !value.is_empty() && value.trim() == value,
        "{description} must be a nonempty canonical decimal"
    );
    let mut components = value.split('.');
    let whole = components.next().expect("split always returns one part");
    let fractional = components.next();
    ensure!(
        components.next().is_none(),
        "{description} has multiple decimal points"
    );
    ensure!(
        !whole.is_empty() && whole.bytes().all(|byte| byte.is_ascii_digit()),
        "{description} has a malformed whole component"
    );
    ensure!(
        whole == "0" || !whole.starts_with('0'),
        "{description} has a noncanonical leading zero"
    );
    let whole = whole
        .parse::<u128>()
        .with_context(|| format!("parsing {description} whole component"))?;
    let Some(fractional) = fractional else {
        return Ok(DecimalParts {
            whole,
            fractional: 0,
            fractional_digits: 0,
        });
    };
    ensure!(
        !fractional.is_empty()
            && fractional.len() <= maximum_fractional_digits as usize
            && fractional.bytes().all(|byte| byte.is_ascii_digit()),
        "{description} must have between 1 and {maximum_fractional_digits} fractional digits"
    );
    ensure!(
        !fractional.ends_with('0'),
        "{description} has noncanonical trailing fractional zeros"
    );
    Ok(DecimalParts {
        whole,
        fractional: fractional
            .parse::<u128>()
            .with_context(|| format!("parsing {description} fractional component"))?,
        fractional_digits: fractional.len() as u32,
    })
}

/// Parse a canonical operator-facing XMR amount without floating point.
pub fn parse_xmr_amount(value: &str, description: &str) -> Result<u64> {
    let parts = parse_canonical_decimal(value, 12, description)?;
    let amount = parts
        .whole
        .checked_mul(u128::from(PICONERO_PER_XMR))
        .and_then(|whole| {
            whole.checked_add(
                parts
                    .fractional
                    .checked_mul(10u128.pow(12 - parts.fractional_digits))?,
            )
        })
        .with_context(|| format!("{description} exceeds the XMR amount domain"))?;
    u64::try_from(amount).with_context(|| format!("{description} exceeds the XMR amount domain"))
}

/// Render a protocol amount in canonical operator-facing XMR units.
pub fn format_xmr(amount: u64) -> String {
    let whole = amount / PICONERO_PER_XMR;
    let remainder = amount % PICONERO_PER_XMR;
    if remainder == 0 {
        return whole.to_string();
    }
    let fractional = format!("{remainder:012}");
    format!("{whole}.{}", fractional.trim_end_matches('0'))
}

/// Read a single-line secret from a regular, owner-only file.
pub fn read_secret_file(path: &Path) -> Result<Zeroizing<String>> {
    let link_metadata = fs::symlink_metadata(path)
        .with_context(|| format!("reading secret metadata {}", path.display()))?;
    ensure!(
        !link_metadata.file_type().is_symlink(),
        "secret path must not be a symlink: {}",
        path.display()
    );
    let metadata = fs::metadata(path)
        .with_context(|| format!("reading secret metadata {}", path.display()))?;
    ensure!(
        metadata.is_file(),
        "secret path is not a regular file: {}",
        path.display()
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        ensure!(
            metadata.permissions().mode() & 0o077 == 0,
            "secret file must not be accessible by group or others: {}",
            path.display()
        );
    }
    let secret = Zeroizing::new(
        fs::read_to_string(path).with_context(|| format!("reading secret {}", path.display()))?,
    );
    let stripped = secret
        .strip_suffix("\r\n")
        .or_else(|| secret.strip_suffix('\n'))
        .unwrap_or(&secret);
    ensure!(
        !stripped.is_empty(),
        "secret file is empty: {}",
        path.display()
    );
    ensure!(
        !stripped.contains(['\r', '\n']),
        "secret file must contain exactly one line: {}",
        path.display()
    );
    Ok(Zeroizing::new(stripped.to_owned()))
}

fn validate_rpc_url(url: &Url, description: &str) -> Result<()> {
    ensure!(
        matches!(url.scheme(), "http" | "https"),
        "{description} URL must use http or https"
    );
    ensure!(
        url.username().is_empty(),
        "{description} URL must not embed credentials"
    );
    ensure!(
        url.password().is_none(),
        "{description} URL must not embed credentials"
    );
    ensure!(
        url.fragment().is_none(),
        "{description} URL must not have a fragment"
    );
    ensure!(
        url.host_str().is_some(),
        "{description} URL must have a host"
    );
    Ok(())
}

fn validate_sensitive_rpc_url(url: &Url, description: &str) -> Result<()> {
    validate_rpc_url(url, description)?;
    if url.scheme() == "https" {
        return Ok(());
    }
    let loopback = url_is_loopback(url)?;
    ensure!(
        loopback,
        "unencrypted {description} is permitted only on a loopback address"
    );
    Ok(())
}

fn url_is_loopback(url: &Url) -> Result<bool> {
    Ok(match url.host().context("RPC URL has no host")? {
        Host::Domain(host) => host.eq_ignore_ascii_case("localhost"),
        Host::Ipv4(address) => address.is_loopback(),
        Host::Ipv6(address) => address.is_loopback(),
    })
}

fn ensure_distinct_hosts<'a>(
    urls: impl IntoIterator<Item = &'a Url>,
    description: &str,
) -> Result<()> {
    let mut hosts = HashSet::new();
    let mut loopback_hosts = 0usize;
    for url in urls {
        let host = url
            .host_str()
            .with_context(|| format!("{description} URL has no host"))?
            .to_ascii_lowercase();
        ensure!(
            hosts.insert(host),
            "{description} must use distinct hosts, not merely distinct URLs"
        );
        if url_is_loopback(url)? {
            loopback_hosts += 1;
        }
    }
    ensure!(
        loopback_hosts <= 1,
        "{description} may include at most one loopback endpoint"
    );
    Ok(())
}

fn is_prefixed_hash(value: &str) -> bool {
    value.strip_prefix("0x").is_some_and(|digits| {
        digits.len() == 64 && digits.bytes().all(|byte| byte.is_ascii_hexdigit())
    })
}

fn is_prefixed_address(value: &str) -> bool {
    value.strip_prefix("0x").is_some_and(|digits| {
        digits.len() == 40
            && digits.bytes().all(|byte| byte.is_ascii_hexdigit())
            && digits.bytes().any(|byte| byte != b'0')
    })
}

#[cfg(test)]
mod tests {
    use super::{
        Config, PGU_PER_PROOF_PRICE_UNIT, PROVE_WEI_PER_PROVE, format_xmr, parse_xmr_amount,
        read_secret_file,
    };
    use std::{fs, os::unix::fs::PermissionsExt as _, path::Path};

    fn valid_config() -> Config {
        toml::from_str(include_str!("../config/example.toml")).expect("example config parses")
    }

    #[test]
    fn checked_example_is_valid() {
        valid_config().validate().unwrap();
    }

    #[test]
    fn rejects_remote_cleartext_integrity_critical_rpcs() {
        let mut config = valid_config();
        config.ethereum.rpc_url = "http://192.0.2.1:8545".parse().unwrap();
        assert!(config.validate().is_err());

        let mut config = valid_config();
        config.ethereum.secondary_rpc_urls[0] = "http://192.0.2.2:8545".parse().unwrap();
        assert!(config.validate().is_err());

        let mut config = valid_config();
        config.monero.daemon_urls[0] = "http://192.0.2.1:18081".parse().unwrap();
        assert!(config.validate().is_err());

        let mut config = valid_config();
        config.monero.wallet_rpc_url = "http://192.0.2.1:18083".parse().unwrap();
        assert!(config.validate().is_err());

        let mut config = valid_config();
        config.monero.rebroadcast_daemon_urls[0] = "http://192.0.2.3:18081".parse().unwrap();
        assert!(config.validate().is_err());

        let mut config = valid_config();
        config.proof.network_rpc_url = "http://192.0.2.1:50051".parse().unwrap();
        assert!(config.validate().is_err());
    }

    #[test]
    fn permits_cleartext_only_for_loopback_rpcs() {
        let mut config = valid_config();
        config.ethereum.rpc_url = "http://127.0.0.1:8545".parse().unwrap();
        config.monero.daemon_urls[0] = "http://127.0.0.1:18081".parse().unwrap();
        config.monero.wallet_rpc_url = "http://localhost:18084".parse().unwrap();
        config.proof.network_rpc_url = "http://[::1]:50051".parse().unwrap();
        config.validate().unwrap();
    }

    #[test]
    fn rejects_single_daemon_policy() {
        let mut config = valid_config();
        config.monero.minimum_daemon_responses = 1;
        assert!(config.validate().is_err());
    }

    #[test]
    fn rejects_optimistic_consensus_and_timing_assumptions() {
        let mut config = valid_config();
        config.ethereum.confirmations = 2;
        assert!(config.validate().is_err());

        let mut config = valid_config();
        config.ethereum.expected_block_seconds = 11;
        assert!(config.validate().is_err());

        let mut config = valid_config();
        config.monero.expected_block_seconds = 119;
        assert!(config.validate().is_err());

        let mut config = valid_config();
        config.monero.maximum_tip_skew_blocks = 4;
        assert!(config.validate().is_err());

        let mut config = valid_config();
        config.monero.payment_poll_seconds = 61;
        assert!(config.validate().is_err());

        let mut config = valid_config();
        config.policy.timing_safety_margin_seconds = config.monero.expected_block_seconds - 1;
        assert!(config.validate().is_err());

        let mut config = valid_config();
        config.policy.minimum_qualification_probability_ppm = 998_999;
        assert!(config.validate().is_err());

        let mut config = valid_config();
        config.policy.minimum_settlement_window_seconds = 7_199;
        assert!(config.validate().is_err());

        let mut config = valid_config();
        config.policy.maximum_difficulty_multiplier = 0;
        assert!(config.validate().is_err());

        let mut config = valid_config();
        config.policy.maximum_difficulty_multiplier = u128::MAX;
        config.validate().unwrap();
    }

    #[test]
    fn requires_distinct_secondary_ethereum_provider() {
        let mut config = valid_config();
        config.ethereum.secondary_rpc_urls.clear();
        assert!(config.validate().is_err());

        let mut config = valid_config();
        config.ethereum.secondary_rpc_urls[0] = config.ethereum.rpc_url.clone();
        assert!(config.validate().is_err());

        let mut config = valid_config();
        config.ethereum.secondary_rpc_urls[0] = "https://ethereum.example.invalid/other-account"
            .parse()
            .unwrap();
        assert!(config.validate().is_err());

        let mut config = valid_config();
        config.ethereum.maximum_provider_block_skew = 0;
        assert!(config.validate().is_err());
    }

    #[test]
    fn rejects_duplicate_daemons_and_underreserved_timing() {
        let mut config = valid_config();
        config.monero.daemon_urls[1] = config.monero.daemon_urls[0].clone();
        assert!(config.validate().is_err());

        let mut config = valid_config();
        config.monero.daemon_urls[1] = "https://monero-a.example.invalid/another-path"
            .parse()
            .unwrap();
        assert!(config.validate().is_err());

        let mut config = valid_config();
        config.monero.daemon_urls[0] = "http://127.0.0.1:18081".parse().unwrap();
        config.monero.daemon_urls[1] = "http://localhost:18082".parse().unwrap();
        assert!(config.validate().is_err());

        let mut config = valid_config();
        config.monero.rebroadcast_daemon_urls[0] = config.monero.daemon_urls[0].clone();
        assert!(config.validate().is_err());

        let mut config = valid_config();
        config.monero.rebroadcast_daemon_urls[0] = "https://monero-a.example.invalid/propagation"
            .parse()
            .unwrap();
        assert!(config.validate().is_err());

        let mut config = valid_config();
        config.monero.rebroadcast_daemon_urls[1] = "https://monero-relay-a.example.invalid/other"
            .parse()
            .unwrap();
        assert!(config.validate().is_err());

        let mut config = valid_config();
        config.monero.rebroadcast_daemon_urls.clear();
        assert!(config.validate().is_err());

        let mut config = valid_config();
        config.policy.per_swap_processing_seconds = 1;
        assert!(config.validate().is_err());

        let mut config = valid_config();
        let exact_payment_reserve = config.monero.expected_block_seconds
            * crate::PAYMENT_PROPAGATION_RESERVE_BLOCKS
            + config.policy.proof_latency_seconds
            + config.policy.evm_submission_seconds
            + config.policy.timing_safety_margin_seconds;
        config.policy.per_swap_processing_seconds = exact_payment_reserve - 1;
        assert!(config.validate().is_err());
        config.policy.per_swap_processing_seconds = exact_payment_reserve;
        config.validate().unwrap();
    }

    #[test]
    fn wallet_rpc_is_local_authenticated_and_identity_bound() {
        let mut config = valid_config();
        config.monero.wallet_rpc_url = "https://wallet.example.invalid".parse().unwrap();
        assert!(config.validate().is_err());

        let mut config = valid_config();
        config.monero.wallet_rpc_username = None;
        config.monero.wallet_rpc_password_file = None;
        assert!(config.validate().is_err());

        let config = valid_config();
        let baseline = config.state_domain().trust_domain_sha256;
        let mut changed = config.clone();
        changed.monero.expected_primary_address =
            "49dM7VAgZJZdZzVjHbdVtoWAWStdL1Z4sZ9q8eg92S3vTAV9sK4U4W5PNKFi9oTAMU1aHhFY7xseZBTNYpA65fAg7o6J1pV".to_owned();
        assert_ne!(baseline, changed.state_domain().trust_domain_sha256);

        let mut changed = config;
        changed.proof.expected_requester_address =
            "0x4444444444444444444444444444444444444444".to_owned();
        assert_ne!(baseline, changed.state_domain().trust_domain_sha256);
    }

    #[test]
    fn configured_settlement_floor_must_fit_safe_contract_bounds() {
        let mut config = valid_config();
        config.ethereum.expected_maximum_settlement_window_seconds = 7_199;
        assert!(config.validate().is_err());

        let mut config = valid_config();
        config.policy.minimum_settlement_window_seconds = 7_201;
        assert!(config.validate().is_err());

        let mut config = valid_config();
        config.ethereum.expected_minimum_settlement_window_seconds = 7_201;
        assert!(config.validate().is_err());
    }

    #[test]
    fn rejects_evm_cost_estimate_below_transaction_caps() {
        let mut config = valid_config();
        config.policy.estimated_evm_cost_wei = 1;
        assert!(config.validate().is_err());
    }

    #[test]
    fn rejects_receipt_timeout_shorter_than_confirmation_depth() {
        let mut config = valid_config();
        config.ethereum.receipt_timeout_seconds =
            config.ethereum.confirmations * config.ethereum.expected_block_seconds - 1;
        assert!(config.validate().is_err());

        let mut config = valid_config();
        config.policy.evm_submission_seconds = config.ethereum.receipt_timeout_seconds - 1;
        assert!(config.validate().is_err());
    }

    #[test]
    fn rejects_zero_financial_exposure_caps() {
        let mut config = valid_config();
        config.policy.maximum_bond_wei = 0;
        assert!(config.validate().is_err());

        let mut config = valid_config();
        config.policy.maximum_xmr = 0;
        assert!(config.validate().is_err());

        let mut config = valid_config();
        config.ethereum.deployment_block = 0;
        assert!(config.validate().is_err());

        let mut config = valid_config();
        config.pricing.poll_seconds = 0;
        assert!(config.validate().is_err());

        let mut config = valid_config();
        config.proof.requester_balance_cushion_prove = config.proof.maximum_total_cost_prove - 1;
        assert!(config.validate().is_err());
    }

    #[test]
    fn bid_formula_parameters_are_exact_and_bounded() {
        let config = valid_config();
        assert_eq!(
            config.pricing.bid_price_multiplier_ratio().unwrap(),
            (99, 100)
        );
        assert_eq!(
            config.pricing.bid_fixed_subtraction_atomic().unwrap(),
            3_000_000_000
        );
        assert_eq!(config.policy.maximum_xmr, 5);
        assert_eq!(
            config.policy.maximum_xmr_atomic().unwrap(),
            5_000_000_000_000
        );
        assert_eq!(config.monero.fee_reserve_xmr, "0.0001");
        assert_eq!(config.monero.fee_reserve_atomic().unwrap(), 100_000_000);
        assert_eq!(parse_xmr_amount("5", "test").unwrap(), 5_000_000_000_000);
        assert_eq!(format_xmr(5_000_000_000_000), "5");
        assert_eq!(format_xmr(3_000_000_000), "0.003");

        for multiplier in ["0", "1.01", "0.990", " 0.99", "0.1234567890123456789"] {
            let mut config = valid_config();
            config.pricing.bid_price_multiplier = multiplier.to_owned();
            assert!(config.validate().is_err(), "accepted {multiplier}");
        }

        for subtraction in ["0", "0.0030", ".003", "0.0000000000001"] {
            let mut config = valid_config();
            config.pricing.bid_fixed_subtraction_xmr = subtraction.to_owned();
            assert!(config.validate().is_err(), "accepted {subtraction}");
        }

        let mut config = valid_config();
        config.pricing.bid_price_multiplier = "1".to_owned();
        config.pricing.bid_fixed_subtraction_xmr = "18446744.073709551615".to_owned();
        config.validate().unwrap();

        config.pricing.bid_fixed_subtraction_xmr = "18446744.073709551616".to_owned();
        assert!(config.validate().is_err());

        let mut config = valid_config();
        config.monero.fee_reserve_xmr = "0.0000000000001".to_owned();
        assert!(config.validate().is_err());

        let mut config = valid_config();
        config.policy.maximum_xmr = u64::MAX / 1_000_000_000_000 + 1;
        assert!(config.validate().is_err());
    }

    #[test]
    fn proof_values_use_whole_prove_operator_units() {
        let config = valid_config();
        assert_eq!(config.policy.proof_latency_seconds, 300);
        assert_eq!(config.proof.request_timeout_seconds, 240);
        assert_eq!(
            config.proof.maximum_price_per_pgu_wei().unwrap(),
            1_000_000_000
        );
        assert_eq!(
            config.proof.maximum_total_cost_wei().unwrap(),
            10_000_000_000_000_000_000
        );
        assert_eq!(
            config.proof.requester_balance_cushion_wei().unwrap(),
            10_000_000_000_000_000_000
        );

        let mut config = config.clone();
        config.proof.maximum_price_per_billion_pgu_prove =
            u128::from(u64::MAX) / (PROVE_WEI_PER_PROVE / PGU_PER_PROOF_PRICE_UNIT) + 1;
        assert!(config.validate().is_err());

        let mut config = valid_config();
        config.proof.maximum_total_cost_prove = u128::MAX;
        config.proof.requester_balance_cushion_prove = u128::MAX;
        assert!(config.validate().is_err());
    }

    #[test]
    fn rejects_proof_timeouts_outside_the_reserved_window() {
        let mut config = valid_config();
        config.proof.request_timeout_seconds = config.policy.proof_latency_seconds;
        assert!(config.validate().is_err());

        let mut config = valid_config();
        config.proof.auction_timeout_seconds = config.proof.request_timeout_seconds + 1;
        assert!(config.validate().is_err());

        let mut config = valid_config();
        config.proof.minimum_auction_period_seconds = config.proof.auction_timeout_seconds + 1;
        assert!(config.validate().is_err());
    }

    #[test]
    fn secret_files_must_be_owner_only_and_single_line() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("secret");
        fs::write(&path, "correct horse\n").unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(&*read_secret_file(&path).unwrap(), "correct horse");

        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(read_secret_file(&path).is_err());
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        fs::write(&path, "two\nlines\n").unwrap();
        assert!(read_secret_file(&path).is_err());
        fs::write(&path, "one-line\n\n").unwrap();
        assert!(read_secret_file(&path).is_err());

        #[cfg(unix)]
        {
            let link = directory.path().join("secret-link");
            std::os::unix::fs::symlink(&path, &link).unwrap();
            assert!(read_secret_file(&link).is_err());
        }
    }

    #[test]
    fn example_path_is_relative_to_crate() {
        assert!(Path::new("config/example.toml").is_file());
    }
}
