//! Process-owned network clients shared by every active swap.

use anyhow::Result;

use crate::{
    Config,
    ethereum::{ChainjumpContract, Deployment},
    pricing::PriceOracle,
    rpc::{MoneroDaemon, MoneroWallet, RpcCredentials},
    state::StateStore,
};

/// The solver's single client set. Low-level clients serialize each endpoint's
/// individual requests internally, so an idle polling loop never holds a lock.
#[derive(Clone)]
pub struct ProcessClients {
    pub(crate) ethereum: ChainjumpContract,
    pub(crate) deployment: Deployment,
    pub(crate) monero: MoneroDaemon,
    pub(crate) monero_relays: Vec<MoneroDaemon>,
    pub(crate) wallet: MoneroWallet,
    pub(crate) prices: PriceOracle,
}

impl ProcessClients {
    /// Construct the process clients and attest the reviewed deployment
    /// through the freshest reachable healthy provider.
    pub async fn new(config: &Config, state: &StateStore) -> Result<Self> {
        tracing::debug!(
            event = "process_clients_initializing",
            ethereum.provider_count = config.ethereum.secondary_rpc_urls.len() + 1,
            monero.relay_provider_count = config.monero.rebroadcast_daemon_urls.len(),
            "initializing process-owned network clients"
        );
        let ethereum = ChainjumpContract::connect(&config.ethereum, true).await?;
        let deployment = ethereum.verify_reviewed_deployment().await?;
        tracing::info!(
            event = "deployment_attested",
            ethereum.contract_address = config.ethereum.contract_address,
            deployment.verifier = %deployment.verifier,
            deployment.program_vkey = %deployment.program_vkey,
            deployment.bond_bps = deployment.bond_bps,
            deployment.auction_seconds = deployment.auction_seconds,
            deployment.minimum_settlement_window_seconds = deployment.minimum_settlement_window_seconds,
            deployment.maximum_settlement_window_seconds = deployment.maximum_settlement_window_seconds,
            "attested reviewed deployment through a fresh exact-block provider operation"
        );
        let monero = MoneroDaemon::with_failover(&config.monero, state)?;
        let monero_relays = config
            .monero
            .rebroadcast_daemon_urls
            .iter()
            .cloned()
            .map(MoneroDaemon::new)
            .collect::<Result<Vec<_>>>()?;
        let credentials = match (
            config.monero.wallet_rpc_username.clone(),
            config.wallet_password()?,
        ) {
            (Some(username), Some(password)) => Some(RpcCredentials::new(username, password)),
            (None, None) => None,
            _ => unreachable!("configuration validation requires both wallet credentials"),
        };
        let wallet = MoneroWallet::new(config.monero.wallet_rpc_url.clone(), credentials)?
            .with_daemon(monero.clone());
        let prices = PriceOracle::new(&config.pricing)?;
        tracing::debug!(
            event = "process_clients_initialized",
            "initialized Ethereum, Monero, wallet, relay, and pricing clients"
        );
        Ok(Self {
            ethereum,
            deployment,
            monero,
            monero_relays,
            wallet,
            prices,
        })
    }

    /// The process-owned Ethereum client.
    pub fn ethereum(&self) -> &ChainjumpContract {
        &self.ethereum
    }

    /// Startup qualification for standalone commands which use Monero. The
    /// autonomous runner also invokes this work on its independent timer.
    /// Starting it separately lets proof/settlement workers proceed without
    /// waiting for Monero startup checks.
    pub async fn initialize_monero_suitability(&self) -> Result<()> {
        self.monero.refresh_suitability().await
    }

    /// Apply the simple provider-skew/fork circuit breaker before accepting new
    /// exposure. In-progress swaps intentionally bypass this admission-only
    /// check and continue through the freshest healthy endpoint.
    pub async fn ensure_new_exposure_provider_health(&self) -> Result<()> {
        self.ethereum.ensure_new_exposure_provider_health().await
    }

    /// Reviewed deployment parameters attested during client construction.
    pub fn deployment(&self) -> &Deployment {
        &self.deployment
    }

    /// The process-owned price oracle.
    pub fn prices(&self) -> &PriceOracle {
        &self.prices
    }
}
