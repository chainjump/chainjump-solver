//! Strict solver configuration and operational safety limits.

use std::{
    collections::HashSet,
    fs,
    path::{Path, PathBuf},
    time::Duration,
};

use anyhow::{Context, Result, bail, ensure};
use serde::Deserialize;
use url::{Host, Url};
use zeroize::Zeroizing;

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

/// Public market data used to calculate autonomous bids. Endpoints, markets,
/// 80/20 provider weights, the one-hour TWAP window, and its 10% guard are
/// fixed in code; these fields only bound local retry and request timing.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PricingConfig {
    pub poll_seconds: u64,
    pub request_timeout_seconds: u64,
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
    #[serde(default)]
    pub subaddress_indices: Vec<u32>,
    pub transfer_priority: u32,
    pub fee_reserve_atomic: u64,
    pub expected_block_seconds: u64,
    pub payment_poll_seconds: u64,
}

/// Bid economics and timing risk limits. These are solver policy, never
/// protocol public values.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyConfig {
    pub maximum_xmr_atomic: u64,
    pub maximum_bond_wei: u128,
    pub minimum_profit_wei: u128,
    pub estimated_proof_cost_wei: u128,
    pub estimated_evm_cost_wei: u128,
    pub maximum_min_height_lag_blocks: u64,
    /// Required chance, in parts per million, of seeing a qualifying block
    /// within the usable link/time budget under the honest-chain model.
    pub minimum_qualification_probability_ppm: u32,
    pub proof_latency_seconds: u64,
    pub evm_submission_seconds: u64,
    pub timing_safety_margin_seconds: u64,
    pub minimum_seconds_before_payment: u64,
    pub allow_contract_bidder: bool,
}

/// Reviewed guest identity and paid prover request limits.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProofConfig {
    pub elf_path: PathBuf,
    pub requester_key_file: PathBuf,
    pub network_rpc_url: Url,
    pub cycle_limit: u64,
    pub pgu_limit: u64,
    pub request_timeout_seconds: u64,
    pub auction_timeout_seconds: u64,
    pub minimum_auction_period_seconds: u64,
    pub maximum_market_price_age_seconds: u64,
    pub maximum_price_per_pgu_wei: u64,
    pub maximum_total_cost_wei: u128,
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
            u64::from(self.ethereum.expected_maximum_settlement_window_seconds)
                >= crate::SOLVER_MINIMUM_SETTLEMENT_WINDOW_SECONDS,
            "expected contract maximum settlement window must permit the solver's two-hour floor"
        );
        ensure!(
            self.ethereum.confirmations != 0,
            "Ethereum confirmation count must be nonzero"
        );
        ensure!(
            self.ethereum.expected_block_seconds != 0,
            "Ethereum expected block time must be nonzero"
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
        ensure!(
            self.monero
                .rebroadcast_daemon_urls
                .iter()
                .all(|url| !distinct_daemons.contains(url)),
            "Monero rebroadcast daemons must be separate from trusted quorum daemons"
        );
        validate_sensitive_rpc_url(&self.monero.wallet_rpc_url, "Monero wallet RPC")?;
        match (
            self.monero.wallet_rpc_username.as_ref(),
            self.monero.wallet_rpc_password_file.as_ref(),
        ) {
            (Some(_), Some(_)) | (None, None) => {}
            _ => bail!(
                "wallet RPC username and password file must either both be set or both absent"
            ),
        }
        ensure!(
            self.monero.expected_block_seconds != 0,
            "Monero expected block time must be nonzero"
        );
        ensure!(
            self.monero.payment_poll_seconds != 0,
            "Monero payment poll period must be nonzero"
        );

        ensure!(
            (1..=60).contains(&self.pricing.poll_seconds),
            "price/intent poll period must be within 1..=60 seconds"
        );
        ensure!(
            (1..=30).contains(&self.pricing.request_timeout_seconds),
            "fiat price request timeout must be within 1..=30 seconds"
        );
        ensure!(
            self.monero.transfer_priority <= 4,
            "Monero transfer priority must be within 0..=4"
        );
        ensure!(
            self.monero.fee_reserve_atomic != 0,
            "Monero fee reserve must be nonzero"
        );
        let distinct_subaddresses: HashSet<_> = self.monero.subaddress_indices.iter().collect();
        ensure!(
            distinct_subaddresses.len() == self.monero.subaddress_indices.len(),
            "Monero subaddress indices must be distinct"
        );

        ensure!(
            self.policy.maximum_xmr_atomic != 0,
            "maximum XMR amount must be nonzero"
        );
        ensure!(
            self.policy.maximum_bond_wei != 0,
            "maximum solver bond must be nonzero"
        );
        ensure!(
            (1..=1_000_000).contains(&self.policy.minimum_qualification_probability_ppm),
            "qualification probability must be within 1..=1,000,000 ppm"
        );
        ensure!(
            self.policy.proof_latency_seconds != 0,
            "proof latency estimate must be nonzero"
        );
        ensure!(
            self.policy.evm_submission_seconds != 0,
            "EVM submission estimate must be nonzero"
        );
        let post_award_reserve = self
            .monero
            .expected_block_seconds
            .checked_add(self.policy.proof_latency_seconds)
            .and_then(|value| value.checked_add(self.policy.evm_submission_seconds))
            .and_then(|value| value.checked_add(self.policy.timing_safety_margin_seconds))
            .context("post-award timing reserve overflow")?;
        ensure!(
            self.policy.minimum_seconds_before_payment >= post_award_reserve,
            "minimum time before payment must cover Monero inclusion, proof, EVM, and safety reserves"
        );

        validate_sensitive_rpc_url(&self.proof.network_rpc_url, "SP1 network RPC")?;
        ensure!(
            self.proof.cycle_limit != 0,
            "proof cycle limit must be nonzero"
        );
        ensure!(self.proof.pgu_limit != 0, "proof PGU limit must be nonzero");
        ensure!(
            self.proof.request_timeout_seconds >= 600,
            "proof request timeout must be at least ten minutes"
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
        ensure!(
            self.proof.request_timeout_seconds <= self.policy.proof_latency_seconds,
            "paid proof request timeout must fit within the reserved proof latency"
        );
        ensure!(
            (1..=600).contains(&self.proof.maximum_market_price_age_seconds),
            "proof market-price age limit must be within 1..=600 seconds"
        );
        ensure!(
            self.proof.maximum_price_per_pgu_wei != 0,
            "proof price cap must be nonzero"
        );
        ensure!(
            self.proof.maximum_total_cost_wei != 0,
            "proof total cost cap must be nonzero"
        );
        ensure!(
            !self.storage.state_file.as_os_str().is_empty(),
            "state file path must not be empty"
        );
        Ok(())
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
    let loopback = match url
        .host()
        .with_context(|| format!("{description} URL has no host"))?
    {
        Host::Domain(host) => host.eq_ignore_ascii_case("localhost"),
        Host::Ipv4(address) => address.is_loopback(),
        Host::Ipv6(address) => address.is_loopback(),
    };
    ensure!(
        loopback,
        "unencrypted {description} is permitted only on a loopback address"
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
    use super::{Config, read_secret_file};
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
        config.monero.daemon_urls = [18081, 18082, 18083]
            .map(|port| format!("http://127.0.0.1:{port}").parse().unwrap())
            .to_vec();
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
    fn requires_distinct_secondary_ethereum_provider() {
        let mut config = valid_config();
        config.ethereum.secondary_rpc_urls.clear();
        assert!(config.validate().is_err());

        let mut config = valid_config();
        config.ethereum.secondary_rpc_urls[0] = config.ethereum.rpc_url.clone();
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
        config.monero.rebroadcast_daemon_urls[0] = config.monero.daemon_urls[0].clone();
        assert!(config.validate().is_err());

        let mut config = valid_config();
        config.monero.rebroadcast_daemon_urls.clear();
        assert!(config.validate().is_err());

        let mut config = valid_config();
        config.policy.minimum_seconds_before_payment = 1;
        assert!(config.validate().is_err());
    }

    #[test]
    fn rejects_contract_window_cap_below_solver_floor() {
        let mut config = valid_config();
        config.ethereum.expected_maximum_settlement_window_seconds = 7_199;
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
    }

    #[test]
    fn rejects_zero_financial_exposure_caps() {
        let mut config = valid_config();
        config.policy.maximum_bond_wei = 0;
        assert!(config.validate().is_err());

        let mut config = valid_config();
        config.policy.maximum_xmr_atomic = 0;
        assert!(config.validate().is_err());

        let mut config = valid_config();
        config.ethereum.deployment_block = 0;
        assert!(config.validate().is_err());

        let mut config = valid_config();
        config.pricing.poll_seconds = 0;
        assert!(config.validate().is_err());
    }

    #[test]
    fn rejects_proof_timeouts_outside_the_reserved_window() {
        let mut config = valid_config();
        config.proof.request_timeout_seconds = config.policy.proof_latency_seconds + 1;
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
