//! Strict solver configuration and operational safety limits.

use std::{
    collections::HashSet,
    fs,
    path::{Path, PathBuf},
    str::FromStr as _,
    time::Duration,
};

use alloy::{primitives::Address, signers::local::PrivateKeySigner};
use anyhow::{Context, Result, ensure};
use serde::Deserialize;
use url::{Host, Url};
use zeroize::Zeroizing;

use crate::{ETHEREUM_BLOCK_SECONDS, ETHEREUM_CHAIN_ID, MONERO_BLOCK_SECONDS};

const PICONERO_PER_XMR: u64 = 1_000_000_000_000;
const MINIMUM_PROOF_LOCAL_OVERHEAD_SECONDS: u64 = 60;
/// The operating model permits replacement of the current Ethereum tip, so an
/// irreversible receipt or anchor must have at least one canonical successor.
const MINIMUM_ETHEREUM_CONFIRMATIONS: u64 = 2;
/// Containment limit for the currently serialized SP1 status/artifact client.
const MAXIMUM_CONCURRENT_SWAPS: usize = 16;
/// Leaves headroom below the approximate 140-input Monero transaction limit
/// for one fixed 16-output maintenance split.
const MAXIMUM_OUTPUT_TARGET_COUNT: u32 = 120;
const BYTES_PER_MIB: u64 = 1024 * 1024;
/// SP1 represents one PROVE token with 18 decimal base units.
pub const PROVE_WEI_PER_PROVE: u128 = 1_000_000_000_000_000_000;
/// Operator-facing proof prices are quoted per one billion PGU.
pub const PGU_PER_PROOF_PRICE_UNIT: u128 = 1_000_000_000;

/// EVM identity tuple to which one durable state file belongs.
#[derive(Clone, Debug)]
pub struct StateDomain {
    pub chain_id: u64,
    pub contract_address: String,
    pub ethereum_signer_address: String,
}

/// Top-level configuration. Unknown fields are rejected to prevent typo-driven
/// weakening of policy.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    #[serde(default)]
    pub logging: LoggingConfig,
    pub ethereum: EthereumConfig,
    pub monero: MoneroConfig,
    pub pricing: PricingConfig,
    pub policy: PolicyConfig,
    pub proof: ProofConfig,
    pub storage: StorageConfig,
}

/// Process diagnostics. Debug is the deliberate default while the solver is
/// deployment-candidate software; logs remain observational rather than
/// recovery state.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LoggingConfig {
    #[serde(default = "default_log_level")]
    pub level: LogLevel,
    #[serde(default = "default_log_format")]
    pub format: LogFormat,
    #[serde(default)]
    pub redact_urls: bool,
    #[serde(default = "default_stderr_logging")]
    pub stderr: bool,
    #[serde(default)]
    pub file: Option<PathBuf>,
}

impl Default for LoggingConfig {
    fn default() -> Self {
        Self {
            level: default_log_level(),
            format: default_log_format(),
            redact_urls: false,
            stderr: default_stderr_logging(),
            file: None,
        }
    }
}

/// Maximum verbosity emitted by solver-owned targets.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq)]
#[serde(rename_all = "lowercase")]
pub enum LogLevel {
    Error,
    Warn,
    Info,
    Debug,
    Trace,
}

/// On-disk/stderr event encoding.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq)]
#[serde(rename_all = "lowercase")]
pub enum LogFormat {
    Json,
    Compact,
}

const fn default_log_level() -> LogLevel {
    LogLevel::Debug
}

const fn default_log_format() -> LogFormat {
    LogFormat::Json
}

const fn default_stderr_logging() -> bool {
    true
}

/// Ethereum connectivity, signer, and inclusion policy.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EthereumConfig {
    /// Primary read endpoint. Signed transactions are never sent here unless
    /// it is also explicitly listed in `submission_rpc_urls`.
    pub rpc_url: Url,
    /// Independent failover/read endpoints.
    pub secondary_rpc_urls: Vec<Url>,
    /// Explicit private raw-transaction endpoints; never falls back to reads.
    pub submission_rpc_urls: Vec<Url>,
    /// Per-request network deadline for an Ethereum provider.
    pub rpc_timeout_seconds: u64,
    /// Reject a provider whose latest block is older than this host-time bound.
    pub maximum_block_age_seconds: u64,
    /// Reject a provider whose latest timestamp is too far ahead of host time.
    pub maximum_block_future_seconds: u64,
    /// Admission-only responsive-provider tip-skew limit.
    pub maximum_provider_block_skew: u64,
    pub contract_address: String,
    pub contract_code_keccak: String,
    pub signer_key_file: PathBuf,
    /// Canonical depth for EVM receipts and post-auction/terminal anchors.
    /// The minimum includes the anchor plus one canonical successor.
    pub confirmations: u64,
    pub bid_gas_limit: u64,
    pub settle_gas_limit: u64,
    /// Exact gwei paid per unit of gas.
    pub max_fee_per_gas_gwei: String,
    /// Exact gwei priority fee paid per unit of gas.
    pub max_priority_fee_per_gas_gwei: String,
    pub receipt_timeout_seconds: u64,
    /// First block which can contain an `IntentCreated` event for this exact
    /// deployment. The autonomous runner scans forward from here.
    pub deployment_block: u64,
}

/// Public market data and exact autonomous-bid formula policy. The endpoints,
/// markets and choice of the lower XMR-per-ETH ratio are fixed in code.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PricingConfig {
    /// Intent discovery and transient worker retry interval.
    pub poll_seconds: u64,
    /// Lifetime of a healthy price snapshot, independent of intent polling.
    #[serde(default = "default_price_refresh_seconds")]
    pub refresh_seconds: u64,
    pub request_timeout_seconds: u64,
    /// Inclusive limit on the gap between rates, as a whole percent of the lower rate.
    #[serde(default = "default_maximum_divergence_percent")]
    pub maximum_divergence_percent: u8,
    /// Exact decimal multiplier applied to the lower XMR-per-ETH rate.
    pub bid_price_multiplier: String,
    /// Exact decimal XMR amount subtracted after applying the multiplier.
    pub bid_fixed_subtraction_xmr: String,
}

fn default_price_refresh_seconds() -> u64 {
    5
}

const fn default_maximum_divergence_percent() -> u8 {
    8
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
        parse_xmr_amount(&self.bid_fixed_subtraction_xmr, "fixed bid subtraction")
    }
}

/// Monero daemon and wallet configuration.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MoneroConfig {
    /// Fully synced trusted primary. Any observed failure durably halts new bids.
    pub daemon_url: Url,
    /// Independently hosted propagation nodes, also approved as trusted data
    /// sources for recovering existing commitments after primary failure.
    /// Every endpoint must pass the witness-data suitability checks.
    pub rebroadcast_daemon_urls: Vec<Url>,
    /// Maximum tip difference for admission and recovery-provider qualification.
    pub maximum_tip_skew_blocks: u64,
    pub wallet_rpc_url: Url,
    pub wallet_rpc_username: Option<String>,
    pub wallet_rpc_password_file: Option<PathBuf>,
    /// CA bundle used by the solver to verify HTTPS before pinning the wallet's daemon certificate.
    #[serde(default = "default_wallet_daemon_ca_file")]
    pub wallet_daemon_ca_file: PathBuf,
    pub transfer_priority: u32,
    /// Exact decimal XMR held in addition to each payment amount for fees and
    /// used as the maximum accepted fee for one output-maintenance split.
    pub fee_reserve_xmr: String,
    /// Desired number of confirmed, unspent account-zero outputs, from 1
    /// through 120. When the inventory is lower, maintenance sweeps its largest
    /// unused unlocked output into the fixed 16-output fanout.
    #[serde(default = "default_output_target_count")]
    pub output_target_count: u32,
    pub payment_poll_seconds: u64,
}

const fn default_output_target_count() -> u32 {
    100
}

pub(crate) fn default_wallet_daemon_ca_file() -> PathBuf {
    "/etc/ssl/certs/ca-certificates.crt".into()
}

/// Bid economics and timing risk limits. These are solver policy, never
/// protocol public values.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyConfig {
    /// Hard cap on admitting fresh exposure. Exact wallet-selected inputs are
    /// durably reserved before each bid; every existing commitment still gets
    /// a recovery worker if this value is later lowered. The implementation
    /// limit is 16 while SP1 status/artifact calls remain serialized.
    pub maximum_concurrent_swaps: usize,
    /// Exact nominal XMR maximum payment exposure for one bid.
    pub maximum_xmr: String,
    /// Exact nominal ETH maximum bond exposure for one bid.
    pub maximum_bond_eth: String,
    /// Whether to enforce the optional ETH-denominated profitability model in
    /// addition to the primary fixed XMR bid subtraction.
    #[serde(default)]
    pub enable_eth_profitability_check: bool,
    /// Exact nominal ETH which the optional admission model must leave from
    /// principal after valuing the XMR payment/fee and estimated proof/EVM costs.
    pub minimum_profit_eth: String,
    /// Exact nominal ETH valuation reserved by the optional profitability model
    /// for proof cost.
    pub estimated_proof_cost_eth: String,
    /// Exact nominal ETH valuation reserved by the optional profitability model
    /// for EVM transaction cost.
    pub estimated_evm_cost_eth: String,
    pub maximum_min_height_lag_blocks: u64,
    /// Minimum user-selected interval from auction close to settlement deadline.
    /// Validation derives its lower bound from configured concurrency and
    /// timing budgets.
    pub minimum_settlement_window_seconds: u64,
    /// Maximum accepted intent difficulty as an integer multiple of the
    /// trusted daemon's current Monero network difficulty.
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
    /// Minimum EVM time remaining before preparing XMR or initiating its first
    /// relay attempt. Once relay may have started, recovery uses only the
    /// actual protocol deadline.
    pub minimum_seconds_before_payment: u64,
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
        parse_xmr_amount(&self.maximum_xmr, "maximum XMR exposure")
    }

    pub fn maximum_bond_wei(&self) -> Result<u128> {
        parse_eth_amount(&self.maximum_bond_eth, "maximum solver bond")
    }

    pub fn minimum_profit_wei(&self) -> Result<u128> {
        parse_eth_amount(&self.minimum_profit_eth, "minimum profit")
    }

    pub fn estimated_proof_cost_wei(&self) -> Result<u128> {
        parse_eth_amount(&self.estimated_proof_cost_eth, "estimated proof cost")
    }

    pub fn estimated_evm_cost_wei(&self) -> Result<u128> {
        parse_eth_amount(&self.estimated_evm_cost_eth, "estimated EVM cost")
    }
}

/// Reviewed guest identity and paid prover request limits.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProofConfig {
    pub elf_path: PathBuf,
    pub requester_key_file: PathBuf,
    pub network_rpc_url: Url,
    /// Prover identities permitted to bid on every newly signed request.
    pub prover_whitelist: Vec<String>,
    pub request_timeout_seconds: u64,
    pub auction_timeout_seconds: u64,
    pub minimum_auction_period_seconds: u64,
    pub maximum_market_price_age_seconds: u64,
    /// Exact nominal PROVE paid per one billion PGU.
    pub maximum_price_per_billion_pgu_prove: String,
    /// Exact nominal PROVE reserved as the maximum cost of one request.
    pub maximum_total_cost_prove: String,
    /// Exact nominal PROVE balance kept above the worst-case funding reserved
    /// for every committed swap. This is admission accounting, not an
    /// SP1-side lock.
    pub requester_balance_cushion_prove: String,
}

impl ProofConfig {
    pub fn prover_whitelist_addresses(&self) -> Result<Vec<Address>> {
        ensure!(
            !self.prover_whitelist.is_empty(),
            "SP1 prover whitelist must not be empty"
        );
        let mut addresses = Vec::with_capacity(self.prover_whitelist.len());
        for value in &self.prover_whitelist {
            ensure!(
                is_prefixed_address(value),
                "SP1 prover whitelist entry must be a nonzero 0x-prefixed address"
            );
            addresses.push(
                Address::from_str(value)
                    .with_context(|| format!("parsing SP1 prover whitelist address {value}"))?,
            );
        }
        ensure!(
            addresses.iter().collect::<HashSet<_>>().len() == addresses.len(),
            "SP1 prover whitelist entries must be distinct"
        );
        Ok(addresses)
    }

    pub fn maximum_price_per_pgu_wei(&self) -> Result<u64> {
        let amount = parse_prove_amount(
            &self.maximum_price_per_billion_pgu_prove,
            "maximum proof price per billion PGU",
        )?;
        ensure!(
            amount.is_multiple_of(PGU_PER_PROOF_PRICE_UNIT),
            "maximum proof price per billion PGU cannot be represented as an integer PROVE base-unit price per PGU"
        );
        u64::try_from(amount / PGU_PER_PROOF_PRICE_UNIT)
            .context("maximum proof price per PGU exceeds the SP1 u64 domain")
    }

    pub fn maximum_total_cost_wei(&self) -> Result<u128> {
        parse_prove_amount(&self.maximum_total_cost_prove, "maximum proof total cost")
    }

    pub fn requester_balance_cushion_wei(&self) -> Result<u128> {
        parse_prove_amount(
            &self.requester_balance_cushion_prove,
            "SP1 requester balance cushion",
        )
    }
}

/// Crash-safe state location.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StorageConfig {
    pub state_file: PathBuf,
    /// Admission threshold for files in the runner's artifact directory, in
    /// whole mebibytes. Existing recovery continues above the threshold.
    pub maximum_artifact_storage_mib: u64,
}

impl StorageConfig {
    pub fn maximum_artifact_storage_bytes(&self) -> Result<u64> {
        self.maximum_artifact_storage_mib
            .checked_mul(BYTES_PER_MIB)
            .context("maximum artifact storage overflows bytes")
    }
}

impl Config {
    /// Load and validate a TOML configuration file.
    pub fn load(path: &Path) -> Result<Self> {
        let source = fs::read_to_string(path)
            .with_context(|| format!("reading configuration {}", path.display()))?;
        let config: Self = toml::from_str(&source)
            .with_context(|| format!("parsing configuration {}", path.display()))?;
        config.validate()?;
        crate::artifacts::ensure_operational_paths_outside_artifact_directory(&config, Some(path))?;
        Ok(config)
    }

    /// Validate cross-field and security-sensitive bounds.
    pub fn validate(&self) -> Result<()> {
        ensure!(
            self.logging.stderr || self.logging.file.is_some(),
            "logging must enable stderr, a file, or both"
        );
        if let Some(path) = &self.logging.file {
            ensure!(
                !path.as_os_str().is_empty(),
                "logging file path must not be empty"
            );
            ensure!(
                path.file_name().is_some(),
                "logging file path must name a file"
            );
            for (other, description) in [
                (&self.storage.state_file, "solver state file"),
                (&self.ethereum.signer_key_file, "Ethereum signer key file"),
                (&self.proof.requester_key_file, "SP1 requester key file"),
                (&self.proof.elf_path, "reviewed SP1 guest ELF"),
            ] {
                ensure!(
                    path != other,
                    "logging file must differ from the {description}"
                );
            }
            if let Some(password_file) = &self.monero.wallet_rpc_password_file {
                ensure!(
                    path != password_file,
                    "logging file must differ from the wallet RPC password file"
                );
            }
        }
        validate_sensitive_rpc_url(&self.ethereum.rpc_url, "Ethereum RPC")?;
        ensure!(
            !self.ethereum.secondary_rpc_urls.is_empty(),
            "at least one secondary Ethereum RPC entry is required"
        );
        for url in &self.ethereum.secondary_rpc_urls {
            validate_sensitive_rpc_url(url, "secondary Ethereum RPC")?;
        }
        let ethereum_rpcs: HashSet<_> = std::iter::once(&self.ethereum.rpc_url)
            .chain(self.ethereum.secondary_rpc_urls.iter())
            .collect();
        ensure!(
            self.ethereum.submission_rpc_urls.len() >= 2,
            "at least two private Ethereum submission RPC entries are required"
        );
        for url in &self.ethereum.submission_rpc_urls {
            validate_sensitive_rpc_url(url, "Ethereum submission RPC")?;
        }
        ensure!(
            self.ethereum
                .submission_rpc_urls
                .iter()
                .any(|url| ethereum_rpcs.contains(url)),
            "at least one private Ethereum submission RPC must also be a read RPC for confidential exact-block simulations"
        );
        ensure!(
            self.ethereum.rpc_timeout_seconds != 0,
            "Ethereum RPC timeout must be positive"
        );
        ensure!(
            self.ethereum.maximum_block_age_seconds != 0,
            "maximum Ethereum block age must be positive"
        );
        ensure!(
            (1..=4).contains(&self.ethereum.maximum_provider_block_skew),
            "maximum Ethereum provider block skew must be within 1..=4"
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
            self.ethereum.confirmations >= MINIMUM_ETHEREUM_CONFIRMATIONS,
            "Ethereum confirmation depth must be at least {MINIMUM_ETHEREUM_CONFIRMATIONS} blocks"
        );
        ensure!(
            self.ethereum.bid_gas_limit >= 150_000,
            "bid gas limit must leave a conservative margin above the protocol's refund reserve"
        );
        ensure!(
            self.ethereum.settle_gas_limit >= 500_000,
            "settlement gas limit is implausibly small"
        );
        let max_fee_per_gas_wei = self.ethereum.max_fee_per_gas_wei()?;
        let max_priority_fee_per_gas_wei = self.ethereum.max_priority_fee_per_gas_wei()?;
        ensure!(
            max_fee_per_gas_wei >= max_priority_fee_per_gas_wei,
            "maximum fee per gas must cover the priority fee"
        );
        if self.policy.enable_eth_profitability_check {
            let maximum_evm_cost = u128::from(
                self.ethereum
                    .bid_gas_limit
                    .checked_add(self.ethereum.settle_gas_limit)
                    .context("configured EVM gas limit sum overflow")?,
            )
            .checked_mul(max_fee_per_gas_wei)
            .context("maximum configured EVM transaction cost overflow")?;
            ensure!(
                self.policy.estimated_evm_cost_wei()? >= maximum_evm_cost,
                "estimated EVM cost must cover both configured gas limits at the fee cap when the ETH profitability check is enabled"
            );
        }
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
            .checked_mul(ETHEREUM_BLOCK_SECONDS)
            .context("Ethereum confirmation timing overflow")?;
        ensure!(
            self.ethereum.receipt_timeout_seconds >= expected_confirmation_seconds,
            "Ethereum receipt timeout must cover the configured confirmation depth"
        );

        validate_sensitive_rpc_url(&self.monero.daemon_url, "trusted Monero daemon RPC")?;
        ensure!(
            self.monero.rebroadcast_daemon_urls.len() >= 2,
            "at least two remote Monero relay daemons are required"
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
            std::iter::once(&self.monero.daemon_url)
                .chain(self.monero.rebroadcast_daemon_urls.iter()),
            "trusted and propagation Monero daemons",
        )?;
        ensure!(
            self.monero
                .rebroadcast_daemon_urls
                .iter()
                .all(|url| url != &self.monero.daemon_url),
            "Monero rebroadcast daemons must be separate from the trusted daemon"
        );
        ensure!(
            (1..=3).contains(&self.monero.maximum_tip_skew_blocks),
            "Monero remote-daemon tip skew must be within 1..=3 blocks"
        );
        validate_sensitive_rpc_url(&self.monero.wallet_rpc_url, "Monero wallet RPC")?;
        ensure!(
            url_is_loopback(&self.monero.wallet_rpc_url)?,
            "Monero wallet RPC must run on a loopback address"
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
            (1..=60).contains(&self.monero.payment_poll_seconds),
            "Monero payment poll period must be within 1..=60 seconds"
        );
        ensure!(
            (1..=MAXIMUM_OUTPUT_TARGET_COUNT).contains(&self.monero.output_target_count),
            "Monero output target count must be within 1..={MAXIMUM_OUTPUT_TARGET_COUNT}"
        );

        ensure!(
            (1..=60).contains(&self.pricing.poll_seconds),
            "intent poll period must be within 1..=60 seconds"
        );
        ensure!(
            (1..=60).contains(&self.pricing.refresh_seconds),
            "price refresh period must be within 1..=60 seconds"
        );
        ensure!(
            (1..=30).contains(&self.pricing.request_timeout_seconds),
            "fiat price request timeout must be within 1..=30 seconds"
        );
        ensure!(
            self.pricing.maximum_divergence_percent <= 100,
            "pricing.maximum_divergence_percent must be within 0..=100"
        );
        self.pricing.bid_price_multiplier_ratio()?;
        self.pricing.bid_fixed_subtraction_atomic()?;
        ensure!(
            self.monero.transfer_priority <= 4,
            "Monero transfer priority must be within 0..=4"
        );
        self.monero.fee_reserve_atomic()?;

        ensure!(
            (1..=MAXIMUM_CONCURRENT_SWAPS).contains(&self.policy.maximum_concurrent_swaps),
            "maximum concurrent swaps must be within 1..={MAXIMUM_CONCURRENT_SWAPS}"
        );
        ensure!(
            self.policy.maximum_xmr_atomic()? != 0,
            "maximum XMR amount must be nonzero"
        );
        ensure!(
            self.policy.maximum_bond_wei()? != 0,
            "maximum solver bond must be nonzero"
        );
        self.policy.minimum_profit_wei()?;
        self.policy.estimated_proof_cost_wei()?;
        self.policy.estimated_evm_cost_wei()?;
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
            self.policy.timing_safety_margin_seconds >= MONERO_BLOCK_SECONDS,
            "timing safety margin must reserve at least one Monero target block interval"
        );
        ensure!(
            self.policy.minimum_seconds_before_payment != 0,
            "minimum time before payment must be nonzero"
        );
        let payment_start_reserve = self
            .ethereum
            .receipt_timeout_seconds
            .checked_add(self.policy.minimum_seconds_before_payment)
            .context("award and payment-start reserve overflow")?;
        ensure!(
            payment_start_reserve <= self.policy.minimum_settlement_window_seconds,
            "award finality and minimum time before payment exceed the solver's minimum accepted settlement window"
        );
        let settlement_reserve = self.settlement_reserve_seconds()?;
        ensure!(
            settlement_reserve <= self.policy.minimum_settlement_window_seconds,
            "minimum settlement window must cover award finality, Monero propagation, one concurrent proof path, serialized EVM confirmations, and the safety margin"
        );

        validate_sensitive_rpc_url(&self.proof.network_rpc_url, "SP1 network RPC")?;
        self.proof.prover_whitelist_addresses()?;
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
        let all_proof_attempts = self
            .proof
            .request_timeout_seconds
            .checked_mul(crate::MAX_PROOF_REQUEST_ATTEMPTS as u64)
            .context("proof attempt time reserve overflow")?;
        let proof_request_and_local_overhead = all_proof_attempts
            .checked_add(MINIMUM_PROOF_LOCAL_OVERHEAD_SECONDS)
            .context("proof request and local-overhead reserve overflow")?;
        ensure!(
            proof_request_and_local_overhead <= self.policy.proof_latency_seconds,
            "three paid proof request windows must leave at least one minute of the proof latency for local steps"
        );
        ensure!(
            (1..=600).contains(&self.proof.maximum_market_price_age_seconds),
            "proof market-price warning age must be within 1..=600 seconds"
        );
        ensure!(
            self.proof.maximum_price_per_pgu_wei()? != 0,
            "proof price cap must be nonzero"
        );
        let maximum_total_cost_wei = self.proof.maximum_total_cost_wei()?;
        ensure!(
            maximum_total_cost_wei != 0,
            "proof total cost cap must be nonzero"
        );
        let requester_balance_cushion_wei = self.proof.requester_balance_cushion_wei()?;
        ensure!(
            requester_balance_cushion_wei >= maximum_total_cost_wei,
            "SP1 requester balance cushion must cover at least one maximum-cost proof request"
        );
        ensure!(
            !self.storage.state_file.as_os_str().is_empty(),
            "state file path must not be empty"
        );
        ensure!(
            self.storage.state_file.file_name().is_some(),
            "state file path must name a file"
        );
        ensure!(
            self.storage.maximum_artifact_storage_mib != 0,
            "maximum artifact storage must be nonzero"
        );
        self.storage.maximum_artifact_storage_bytes()?;
        Ok(())
    }

    /// Conservative post-auction reserve for the configured concurrency. Long
    /// Monero and proof waits run in parallel; only EVM transactions consume a
    /// full receipt-confirmation budget for every admitted swap. The common
    /// safety margin covers short serialized wallet and proof-submission calls.
    pub(crate) fn settlement_reserve_seconds(&self) -> Result<u64> {
        let payment_propagation = MONERO_BLOCK_SECONDS
            .checked_mul(crate::PAYMENT_PROPAGATION_RESERVE_BLOCKS)
            .context("Monero payment propagation reserve overflow")?;
        let concurrent_swaps = u64::try_from(self.policy.maximum_concurrent_swaps)
            .context("maximum concurrent swaps does not fit the timing domain")?;
        let serialized_evm = self
            .policy
            .evm_submission_seconds
            .checked_mul(concurrent_swaps)
            .context("serialized EVM confirmation reserve overflow")?;
        self.ethereum
            .receipt_timeout_seconds
            .checked_add(payment_propagation)
            .and_then(|value| value.checked_add(self.policy.proof_latency_seconds))
            .and_then(|value| value.checked_add(self.policy.timing_safety_margin_seconds))
            .and_then(|value| value.checked_add(serialized_evm))
            .context("concurrent settlement timing reserve overflow")
    }

    /// Bind durable state directly to the configured deployment and the
    /// address derived from the actual signer key.
    pub fn state_domain(&self) -> Result<StateDomain> {
        Ok(self.state_domain_for_signer(self.ethereum.signer_address()?))
    }

    #[doc(hidden)]
    pub fn state_domain_for_signer(&self, signer: Address) -> StateDomain {
        StateDomain {
            chain_id: ETHEREUM_CHAIN_ID,
            contract_address: self.ethereum.contract_address.to_ascii_lowercase(),
            ethereum_signer_address: format!("{signer:#x}"),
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

impl EthereumConfig {
    pub fn max_fee_per_gas_wei(&self) -> Result<u128> {
        parse_gwei_amount(&self.max_fee_per_gas_gwei, "maximum fee per gas")
    }

    pub fn max_priority_fee_per_gas_wei(&self) -> Result<u128> {
        parse_gwei_amount(
            &self.max_priority_fee_per_gas_gwei,
            "maximum priority fee per gas",
        )
    }

    pub(crate) fn load_signer(&self) -> Result<PrivateKeySigner> {
        let key = read_secret_file(&self.signer_key_file)?;
        PrivateKeySigner::from_str(&key).context("parsing Ethereum private key")
    }

    pub fn signer_address(&self) -> Result<Address> {
        Ok(self.load_signer()?.address())
    }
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

fn parse_decimal_base_units(value: &str, decimal_places: u32, description: &str) -> Result<u128> {
    let parts = parse_canonical_decimal(value, decimal_places, description)?;
    parts
        .whole
        .checked_mul(10u128.pow(decimal_places))
        .and_then(|whole| {
            whole.checked_add(
                parts
                    .fractional
                    .checked_mul(10u128.pow(decimal_places - parts.fractional_digits))?,
            )
        })
        .with_context(|| format!("{description} exceeds its base-unit amount domain"))
}

/// Parse a canonical operator-facing ETH amount without floating point.
pub fn parse_eth_amount(value: &str, description: &str) -> Result<u128> {
    parse_decimal_base_units(value, 18, description)
}

/// Parse an exact operator-facing gwei amount into whole wei.
fn parse_gwei_amount(value: &str, description: &str) -> Result<u128> {
    parse_decimal_base_units(value, 9, description)
}

/// Parse a canonical operator-facing PROVE amount without floating point.
pub fn parse_prove_amount(value: &str, description: &str) -> Result<u128> {
    parse_decimal_base_units(value, 18, description)
}

/// Parse a canonical operator-facing XMR amount without floating point.
pub fn parse_xmr_amount(value: &str, description: &str) -> Result<u64> {
    let amount = parse_decimal_base_units(value, 12, description)?;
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
        Config, MAXIMUM_CONCURRENT_SWAPS, MAXIMUM_OUTPUT_TARGET_COUNT,
        MINIMUM_ETHEREUM_CONFIRMATIONS, format_xmr, parse_eth_amount, parse_gwei_amount,
        parse_prove_amount, parse_xmr_amount, read_secret_file,
    };
    use crate::{ETHEREUM_BLOCK_SECONDS, MONERO_BLOCK_SECONDS};
    use std::{fs, os::unix::fs::PermissionsExt as _, path::Path};

    fn valid_config() -> Config {
        toml::from_str(include_str!("../config/example.toml")).expect("example config parses")
    }

    #[test]
    fn price_refresh_is_independent_and_defaults_for_existing_configs() {
        let example = include_str!("../config/example.toml");
        let mut config: Config = toml::from_str(&example.replace("refresh_seconds = 5\n", ""))
            .expect("existing configs may omit the new price refresh setting");
        assert_eq!(config.pricing.poll_seconds, 2);
        assert_eq!(config.pricing.refresh_seconds, 5);
        config.pricing.poll_seconds = 1;
        config.pricing.refresh_seconds = 60;
        config.validate().unwrap();
        for invalid in [0, 61] {
            config.pricing.refresh_seconds = invalid;
            assert!(config.validate().is_err());
        }
    }

    #[test]
    fn price_divergence_defaults_to_eight_percent_and_accepts_explicit_limits() {
        let example = include_str!("../config/example.toml");
        let setting = "maximum_divergence_percent = 8\n";
        assert!(example.contains(setting));
        let omitted: Config = toml::from_str(&example.replace(setting, "")).unwrap();
        omitted.validate().unwrap();
        assert_eq!(omitted.pricing.maximum_divergence_percent, 8);

        for limit in [0, 3, 12, 100, 101] {
            let input =
                example.replace(setting, &format!("maximum_divergence_percent = {limit}\n"));
            let config: Config = toml::from_str(&input).unwrap();
            assert_eq!(config.pricing.maximum_divergence_percent, limit);
            assert_eq!(config.validate().is_ok(), limit <= 100);
        }
    }

    #[test]
    fn checked_example_is_valid() {
        let config = valid_config();
        config.validate().unwrap();
        assert_eq!(
            config.ethereum.confirmations,
            MINIMUM_ETHEREUM_CONFIRMATIONS
        );
        assert!(!config.policy.enable_eth_profitability_check);
        assert_eq!(config.logging.level, super::LogLevel::Debug);
        assert_eq!(config.logging.format, super::LogFormat::Json);
        assert!(!config.logging.redact_urls);
        assert!(config.logging.stderr);
        assert!(config.logging.file.is_none());
        assert_eq!(config.policy.maximum_concurrent_swaps, 4);
        assert_eq!(config.monero.output_target_count, 100);
        assert_eq!(config.settlement_reserve_seconds().unwrap(), 3_420);
        assert_eq!(config.policy.minimum_seconds_before_payment, 600);
        let prover_whitelist = config.proof.prover_whitelist_addresses().unwrap();
        assert_eq!(
            prover_whitelist
                .iter()
                .map(|address| format!("{address:#x}"))
                .collect::<Vec<_>>(),
            [
                "0x05ce8cb29375858c5c9010423c43007181453766",
                "0x22f87c35b900b117c19cc4c9ca6a9f59fb38fa4d",
                "0x5380d2bd50fd183b0d5d24888e05dfd4dd7d7e4d",
                "0x5a00604bf1832e79713aba108622c18a1f1a4349",
                "0xb3780a2bbbc20a36c86da1bf4fa0b0d3c4b60dcf",
                "0xd4fcfce0dee91a9895c3ad71a6248d57c287a4f5",
            ]
        );
        assert_eq!(config.storage.maximum_artifact_storage_mib, 1024);
        assert_eq!(
            config.storage.maximum_artifact_storage_bytes().unwrap(),
            1024 * 1024 * 1024
        );

        let without_optional_check = include_str!("../config/example.toml").replacen(
            "enable_eth_profitability_check = false\n",
            "",
            1,
        );
        let config: Config = toml::from_str(&without_optional_check).unwrap();
        assert!(!config.policy.enable_eth_profitability_check);
        config.validate().unwrap();

        let without_url_redaction =
            include_str!("../config/example.toml").replacen("redact_urls = false\n", "", 1);
        let config: Config = toml::from_str(&without_url_redaction).unwrap();
        assert!(!config.logging.redact_urls);
        config.validate().unwrap();

        let without_output_target =
            include_str!("../config/example.toml").replacen("output_target_count = 100\n", "", 1);
        let config: Config = toml::from_str(&without_output_target).unwrap();
        assert_eq!(config.monero.output_target_count, 100);
        config.validate().unwrap();

        let without_logging = include_str!("../config/example.toml")
            .split_once("[logging]")
            .and_then(|(prefix, rest)| {
                rest.split_once("[ethereum]")
                    .map(|(_, tail)| format!("{prefix}[ethereum]{tail}"))
            })
            .unwrap();
        let config: Config = toml::from_str(&without_logging).unwrap();
        assert_eq!(config.logging.level, super::LogLevel::Debug);
        assert_eq!(config.logging.format, super::LogFormat::Json);
        assert!(!config.logging.redact_urls);
        assert!(config.logging.stderr);
        assert!(config.logging.file.is_none());
        config.validate().unwrap();

        let mut enabled = valid_config();
        enabled.policy.enable_eth_profitability_check = true;
        enabled.validate().unwrap();
    }

    #[test]
    fn loading_reserves_the_managed_artifact_directory() {
        let directory = tempfile::tempdir().unwrap();
        let state_path = directory.path().join("solver.json");
        let artifact_directory = directory.path().join("solver.json.artifacts");
        fs::create_dir(&artifact_directory).unwrap();
        let config_path = artifact_directory.join("solver.toml");
        let source = include_str!("../config/example.toml").replacen(
            "state_file = \"state/solver-state.json\"",
            &format!("state_file = {:?}", state_path.display().to_string()),
            1,
        );
        fs::write(&config_path, source).unwrap();

        let error = Config::load(&config_path).unwrap_err();
        assert!(error.to_string().contains("loaded configuration file"));
    }

    #[test]
    fn validates_logging_outputs_and_secret_file_separation() {
        let mut config = valid_config();
        config.logging.stderr = false;
        config.logging.file = None;
        assert!(config.validate().is_err());

        for sensitive_path in [
            valid_config().storage.state_file,
            valid_config().ethereum.signer_key_file,
            valid_config().proof.requester_key_file,
            valid_config().proof.elf_path,
            valid_config().monero.wallet_rpc_password_file.unwrap(),
        ] {
            let mut config = valid_config();
            config.logging.file = Some(sensitive_path);
            assert!(config.validate().is_err());
        }

        let source = include_str!("../config/example.toml")
            .replacen("level = \"debug\"", "level = \"trace\"", 1)
            .replacen("format = \"json\"", "format = \"compact\"", 1)
            .replacen("redact_urls = false", "redact_urls = true", 1);
        let config: Config = toml::from_str(&source).unwrap();
        assert_eq!(config.logging.level, super::LogLevel::Trace);
        assert_eq!(config.logging.format, super::LogFormat::Compact);
        assert!(config.logging.redact_urls);
        config.validate().unwrap();
    }

    #[test]
    fn removed_config_keys_are_not_silently_accepted() {
        let example = include_str!("../config/example.toml");
        for (section, legacy_setting) in [
            ("[ethereum]", "allow_single_provider = true"),
            ("[ethereum]", "expected_block_seconds = 12"),
            ("[ethereum]", "max_fee_per_gas_wei = 10000000000"),
            ("[ethereum]", "max_priority_fee_per_gas_wei = 100000000"),
            ("[ethereum]", "max_fee_per_gas_eth = \"0.00000001\""),
            (
                "[ethereum]",
                "max_priority_fee_per_gas_eth = \"0.0000000001\"",
            ),
            ("[monero]", "minimum_daemon_responses = 2"),
            ("[monero]", "subaddress_indices = []"),
            ("[monero]", "expected_block_seconds = 120"),
            ("[policy]", "allow_contract_bidder = false"),
            ("[policy]", "maximum_bond_wei = 10000000000000000000"),
            ("[policy]", "minimum_profit_wei = 10000000000000000"),
            ("[policy]", "estimated_proof_cost_wei = 10000000000000000"),
            ("[policy]", "estimated_evm_cost_wei = 8000000000000000"),
            (
                "[proof]",
                "expected_requester_address = \"0x3333333333333333333333333333333333333333\"",
            ),
        ] {
            let legacy = example.replacen(section, &format!("{section}\n{legacy_setting}"), 1);
            assert!(
                toml::from_str::<Config>(&legacy).is_err(),
                "accepted removed setting {legacy_setting}"
            );
        }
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
        config.monero.daemon_url = "http://192.0.2.1:18081".parse().unwrap();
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
        config.ethereum.submission_rpc_urls[0] = config.ethereum.rpc_url.clone();
        config.monero.daemon_url = "http://127.0.0.1:18081".parse().unwrap();
        config.monero.wallet_rpc_url = "http://localhost:18084".parse().unwrap();
        config.proof.network_rpc_url = "http://[::1]:50051".parse().unwrap();
        config.validate().unwrap();
    }

    #[test]
    fn rejects_optimistic_consensus_and_timing_assumptions() {
        for confirmations in [0, 1] {
            let mut config = valid_config();
            config.ethereum.confirmations = confirmations;
            let error = config.validate().unwrap_err();
            assert!(format!("{error:#}").contains("at least 2 blocks"));
        }

        let mut config = valid_config();
        config.ethereum.confirmations = 2;
        config.validate().unwrap();

        let mut config = valid_config();
        config.monero.maximum_tip_skew_blocks = 4;
        assert!(config.validate().is_err());

        let mut config = valid_config();
        config.monero.maximum_tip_skew_blocks = 0;
        assert!(config.validate().is_err());

        let mut config = valid_config();
        config.monero.payment_poll_seconds = 61;
        assert!(config.validate().is_err());

        let mut config = valid_config();
        config.monero.output_target_count = 0;
        assert!(config.validate().is_err());

        let mut config = valid_config();
        config.monero.output_target_count = MAXIMUM_OUTPUT_TARGET_COUNT;
        config.validate().unwrap();

        let mut config = valid_config();
        config.monero.output_target_count = MAXIMUM_OUTPUT_TARGET_COUNT + 1;
        let error = config.validate().unwrap_err();
        assert!(format!("{error:#}").contains("must be within 1..=120"));

        let mut config = valid_config();
        config.policy.timing_safety_margin_seconds = MONERO_BLOCK_SECONDS - 1;
        assert!(config.validate().is_err());

        let mut config = valid_config();
        config.policy.minimum_qualification_probability_ppm = 998_999;
        assert!(config.validate().is_err());

        let mut config = valid_config();
        let settlement_reserve = config.settlement_reserve_seconds().unwrap();
        config.policy.minimum_settlement_window_seconds = settlement_reserve - 1;
        assert!(config.validate().is_err());
        config.policy.minimum_settlement_window_seconds = settlement_reserve;
        config.validate().unwrap();

        let mut config = valid_config();
        config.policy.maximum_difficulty_multiplier = 0;
        assert!(config.validate().is_err());

        let mut config = valid_config();
        config.policy.maximum_difficulty_multiplier = u128::MAX;
        config.validate().unwrap();
    }

    #[test]
    fn requires_explicit_private_submission_providers() {
        let mut config = valid_config();
        config.ethereum.submission_rpc_urls.clear();
        assert!(config.validate().is_err());

        let mut config = valid_config();
        config.ethereum.submission_rpc_urls.truncate(1);
        assert!(config.validate().is_err());

        for url in [
            "http://192.0.2.3:8545",
            "https://user:password@ethereum-private-b.example.invalid",
        ] {
            let mut config = valid_config();
            config.ethereum.submission_rpc_urls[1] = url.parse().unwrap();
            assert!(
                config.validate().is_err(),
                "accepted invalid submission endpoint"
            );
        }

        // Operators may explicitly approve read endpoints for submission too.
        let mut config = valid_config();
        config.ethereum.submission_rpc_urls = std::iter::once(config.ethereum.rpc_url.clone())
            .chain(config.ethereum.secondary_rpc_urls.iter().cloned())
            .collect();
        config.validate().unwrap();

        // An old config must not silently turn its public read RPCs into writers.
        let mut value: toml::Value =
            toml::from_str(include_str!("../config/example.toml")).unwrap();
        value["ethereum"]
            .as_table_mut()
            .unwrap()
            .remove("submission_rpc_urls");
        assert!(value.try_into::<Config>().is_err());

        let mut config = valid_config();
        config.ethereum.submission_rpc_urls[0] =
            "https://private-only.example.invalid".parse().unwrap();
        assert!(config.validate().is_err());
    }

    #[test]
    fn requires_secondary_ethereum_provider_and_valid_read_limits() {
        let mut config = valid_config();
        config.ethereum.secondary_rpc_urls.clear();
        assert!(config.validate().is_err());

        let mut config = valid_config();
        config.ethereum.maximum_provider_block_skew = 0;
        assert!(config.validate().is_err());

        let mut config = valid_config();
        config.ethereum.rpc_timeout_seconds = 0;
        assert!(config.validate().is_err());

        let mut config = valid_config();
        config.ethereum.maximum_block_age_seconds = 0;
        assert!(config.validate().is_err());

        let mut config = valid_config();
        config.ethereum.maximum_block_future_seconds = 0;
        config.validate().unwrap();
    }

    #[tokio::test]
    async fn accepts_repeated_ethereum_urls_and_hosts_without_a_separate_mode() {
        for secondary in [
            "https://ethereum.example.invalid",
            "https://ethereum.example.invalid/other-account",
        ] {
            let mut config = valid_config();
            config.ethereum.secondary_rpc_urls = vec![secondary.parse().unwrap()];
            config.ethereum.submission_rpc_urls =
                vec![config.ethereum.rpc_url.clone(), secondary.parse().unwrap()];
            config.validate().unwrap();
            crate::ethereum::ChainjumpContract::connect(&config.ethereum, false)
                .await
                .unwrap();
        }
    }

    #[test]
    fn rejects_duplicate_daemons_and_underreserved_timing() {
        let mut config = valid_config();
        config.monero.rebroadcast_daemon_urls[0] = config.monero.daemon_url.clone();
        assert!(config.validate().is_err());

        let mut config = valid_config();
        config.monero.rebroadcast_daemon_urls[0] =
            "https://monero-trusted.example.invalid/propagation"
                .parse()
                .unwrap();
        assert!(config.validate().is_err());

        let mut config = valid_config();
        config.monero.daemon_url = "http://127.0.0.1:18081".parse().unwrap();
        config.monero.rebroadcast_daemon_urls[0] = "http://localhost:18082".parse().unwrap();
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
        config.monero.rebroadcast_daemon_urls.truncate(1);
        assert!(config.validate().is_err());

        let mut config = valid_config();
        config.policy.minimum_seconds_before_payment = 0;
        assert!(config.validate().is_err());

        let mut config = valid_config();
        config.policy.minimum_seconds_before_payment =
            config.policy.minimum_settlement_window_seconds;
        assert!(config.validate().is_err());
    }

    #[test]
    fn wallet_rpc_is_local_and_authenticated() {
        let mut config = valid_config();
        config.monero.wallet_rpc_url = "https://wallet.example.invalid".parse().unwrap();
        assert!(config.validate().is_err());

        let mut config = valid_config();
        config.monero.wallet_rpc_username = None;
        config.monero.wallet_rpc_password_file = None;
        assert!(config.validate().is_err());
    }

    #[test]
    fn settlement_floor_may_exceed_the_derived_minimum() {
        let mut config = valid_config();
        config.policy.minimum_settlement_window_seconds = 7_201;
        config.validate().unwrap();
    }

    #[test]
    fn evm_cost_floor_applies_only_when_eth_profitability_is_enabled() {
        let mut config = valid_config();
        config.policy.estimated_evm_cost_eth = "0.000000000000000001".to_owned();
        config.validate().unwrap();

        config.policy.enable_eth_profitability_check = true;
        assert!(config.validate().is_err());
    }

    #[test]
    fn rejects_receipt_timeout_shorter_than_confirmation_depth() {
        let mut config = valid_config();
        config.ethereum.receipt_timeout_seconds =
            config.ethereum.confirmations * ETHEREUM_BLOCK_SECONDS - 1;
        assert!(config.validate().is_err());

        let mut config = valid_config();
        config.policy.evm_submission_seconds = config.ethereum.receipt_timeout_seconds - 1;
        assert!(config.validate().is_err());
    }

    #[test]
    fn rejects_zero_financial_exposure_caps() {
        let mut config = valid_config();
        config.storage.maximum_artifact_storage_mib = 0;
        assert!(config.validate().is_err());

        let mut config = valid_config();
        config.storage.maximum_artifact_storage_mib = u64::MAX;
        assert!(config.validate().is_err());

        let mut config = valid_config();
        config.storage.state_file = "/".into();
        assert!(config.validate().is_err());

        let mut config = valid_config();
        config.policy.maximum_concurrent_swaps = 0;
        assert!(config.validate().is_err());

        let mut config = valid_config();
        config.policy.maximum_concurrent_swaps = MAXIMUM_CONCURRENT_SWAPS;
        assert!(config.validate().is_ok());

        let mut config = valid_config();
        config.policy.maximum_concurrent_swaps = MAXIMUM_CONCURRENT_SWAPS + 1;
        assert!(config.validate().is_err());

        let mut config = valid_config();
        config.policy.maximum_bond_eth = "0".to_owned();
        assert!(config.validate().is_err());

        let mut config = valid_config();
        config.policy.maximum_xmr = "0".to_owned();
        assert!(config.validate().is_err());

        let mut config = valid_config();
        config.ethereum.deployment_block = 0;
        assert!(config.validate().is_err());

        let mut config = valid_config();
        config.pricing.poll_seconds = 0;
        assert!(config.validate().is_err());

        let mut config = valid_config();
        config.proof.requester_balance_cushion_prove = "11.999999999999999999".to_owned();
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
        assert_eq!(config.policy.maximum_xmr, "1");
        assert_eq!(
            config.policy.maximum_xmr_atomic().unwrap(),
            1_000_000_000_000
        );
        assert_eq!(config.monero.fee_reserve_xmr, "0.001");
        assert_eq!(config.monero.fee_reserve_atomic().unwrap(), 1_000_000_000);
        assert_eq!(parse_xmr_amount("5", "test").unwrap(), 5_000_000_000_000);
        assert_eq!(format_xmr(5_000_000_000_000), "5");
        assert_eq!(format_xmr(3_000_000_000), "0.003");

        for multiplier in ["0", "1.01", "0.990", " 0.99", "0.1234567890123456789"] {
            let mut config = valid_config();
            config.pricing.bid_price_multiplier = multiplier.to_owned();
            assert!(config.validate().is_err(), "accepted {multiplier}");
        }

        let mut zero_subtraction = valid_config();
        zero_subtraction.pricing.bid_fixed_subtraction_xmr = "0".to_owned();
        assert_eq!(
            zero_subtraction
                .pricing
                .bid_fixed_subtraction_atomic()
                .unwrap(),
            0
        );
        zero_subtraction.validate().unwrap();

        for subtraction in ["0.0030", ".003", "0.0000000000001"] {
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
        config.policy.maximum_xmr = "18446744.073709551616".to_owned();
        assert!(config.validate().is_err());
    }

    #[test]
    fn currency_values_use_exact_operator_units() {
        let config = valid_config();
        assert_eq!(
            config.ethereum.max_fee_per_gas_wei().unwrap(),
            10_000_000_000
        );
        assert_eq!(
            config.ethereum.max_priority_fee_per_gas_wei().unwrap(),
            100_000_000
        );
        assert_eq!(parse_gwei_amount("0.000000001", "gas fee").unwrap(), 1);
        assert!(parse_gwei_amount("0.0000000001", "gas fee").is_err());
        assert_eq!(
            config.policy.maximum_bond_wei().unwrap(),
            100_000_000_000_000_000
        );
        assert!(!config.policy.enable_eth_profitability_check);
        assert_eq!(config.policy.minimum_profit_wei().unwrap(), 0);
        assert_eq!(
            config.policy.estimated_proof_cost_wei().unwrap(),
            10_000_000_000_000_000
        );
        assert_eq!(
            config.policy.estimated_evm_cost_wei().unwrap(),
            8_000_000_000_000_000
        );
        assert_eq!(config.policy.proof_latency_seconds, 1_860);
        assert_eq!(config.proof.request_timeout_seconds, 600);
        assert_eq!(
            config.proof.maximum_price_per_pgu_wei().unwrap(),
            1_000_000_000
        );
        assert_eq!(
            config.proof.maximum_total_cost_wei().unwrap(),
            12_000_000_000_000_000_000
        );
        assert_eq!(
            config.proof.requester_balance_cushion_wei().unwrap(),
            12_000_000_000_000_000_000
        );

        assert_eq!(parse_eth_amount("0.000000000000000001", "test").unwrap(), 1);
        assert_eq!(
            parse_prove_amount("0.000000000000000001", "test").unwrap(),
            1
        );

        let mut config = valid_config();
        config.policy.maximum_xmr = "0.000000000001".to_owned();
        assert_eq!(config.policy.maximum_xmr_atomic().unwrap(), 1);
        config.validate().unwrap();

        let mut config = valid_config();
        config.proof.maximum_price_per_billion_pgu_prove = "18446744073.709551616".to_owned();
        assert!(config.validate().is_err());

        let mut config = valid_config();
        config.proof.maximum_total_cost_prove =
            "340282366920938463463.374607431768211456".to_owned();
        config.proof.requester_balance_cushion_prove =
            "340282366920938463463.374607431768211456".to_owned();
        assert!(config.validate().is_err());

        let mut config = valid_config();
        config.proof.maximum_price_per_billion_pgu_prove = "0.000000001".to_owned();
        assert_eq!(config.proof.maximum_price_per_pgu_wei().unwrap(), 1);
        config.validate().unwrap();

        config.proof.maximum_price_per_billion_pgu_prove = "0.0000000001".to_owned();
        assert!(config.validate().is_err());

        let mut config = valid_config();
        config.proof.maximum_total_cost_prove = "0.000000000000000001".to_owned();
        config.proof.requester_balance_cushion_prove = "0.000000000000000001".to_owned();
        assert_eq!(config.proof.maximum_total_cost_wei().unwrap(), 1);
        config.validate().unwrap();
    }

    #[test]
    fn currency_configuration_requires_quoted_canonical_decimals() {
        let example = include_str!("../config/example.toml");
        for (quoted, numeric) in [
            ("max_fee_per_gas_gwei = \"10\"", "max_fee_per_gas_gwei = 10"),
            (
                "max_priority_fee_per_gas_gwei = \"0.1\"",
                "max_priority_fee_per_gas_gwei = 0.1",
            ),
            ("maximum_xmr = \"1\"", "maximum_xmr = 1"),
            ("maximum_bond_eth = \"0.1\"", "maximum_bond_eth = 0.1"),
            ("minimum_profit_eth = \"0\"", "minimum_profit_eth = 0"),
            (
                "estimated_proof_cost_eth = \"0.01\"",
                "estimated_proof_cost_eth = 0.01",
            ),
            (
                "estimated_evm_cost_eth = \"0.008\"",
                "estimated_evm_cost_eth = 0.008",
            ),
            (
                "maximum_price_per_billion_pgu_prove = \"1\"",
                "maximum_price_per_billion_pgu_prove = 1",
            ),
            (
                "maximum_total_cost_prove = \"12\"",
                "maximum_total_cost_prove = 12",
            ),
            (
                "requester_balance_cushion_prove = \"12\"",
                "requester_balance_cushion_prove = 12",
            ),
        ] {
            let unquoted = example.replacen(quoted, numeric, 1);
            assert_ne!(unquoted, example, "missing fixture field {quoted}");
            assert!(
                toml::from_str::<Config>(&unquoted).is_err(),
                "accepted unquoted token amount {numeric}"
            );
        }

        for malformed in ["01", "1.0", ".1", "1.", " 1", "0.0000000000000000001"] {
            assert!(parse_eth_amount(malformed, "test ETH").is_err());
            assert!(parse_prove_amount(malformed, "test PROVE").is_err());
        }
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
    fn prover_whitelist_is_explicit_well_formed_and_distinct() {
        let mut config = valid_config();
        config.proof.prover_whitelist.clear();
        assert!(config.validate().is_err());

        let mut config = valid_config();
        config
            .proof
            .prover_whitelist
            .push(config.proof.prover_whitelist[0].clone());
        assert!(config.validate().is_err());

        for malformed in [
            "0x0000000000000000000000000000000000000000",
            "0x1234",
            "not-an-address",
        ] {
            let mut config = valid_config();
            config.proof.prover_whitelist[0] = malformed.to_owned();
            assert!(config.validate().is_err(), "accepted {malformed}");
        }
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
