//! Process-owned network clients shared by every active swap.

use std::sync::Arc;

use anyhow::{Result, ensure};
use tokio::sync::Mutex;

use crate::{
    Config,
    ethereum::{ChainjumpContract, Deployment},
    pricing::PriceOracle,
    rpc::{MoneroDaemon, MoneroWallet, RpcCredentials},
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
    strict_ethereum_ready: Arc<Mutex<bool>>,
}

impl ProcessClients {
    /// Construct the process clients and attest the freshest reachable
    /// Ethereum cohort. Other Ethereum providers are attested before they may
    /// join a later strict or recovery read view.
    pub async fn new(config: &Config) -> Result<Self> {
        tracing::debug!(
            event = "process_clients_initializing",
            ethereum.provider_count = config.ethereum.secondary_rpc_urls.len() + 1,
            monero.relay_provider_count = config.monero.rebroadcast_daemon_urls.len(),
            "initializing process-owned network clients"
        );
        let ethereum = ChainjumpContract::connect(&config.ethereum, true).await?;
        // Startup must not strand durable swaps merely because one configured
        // provider is down. The code-hash-attested freshest view verifies the
        // immutable deployment now; strict new-work reads will independently
        // require every provider to attest and respond before bidding.
        let deployment = ethereum
            .freshest_provider_view()
            .await?
            .verify_reviewed_deployment()
            .await?;
        tracing::info!(
            event = "deployment_attested",
            ethereum.contract_address = config.ethereum.contract_address,
            deployment.verifier = %deployment.verifier,
            deployment.program_vkey = %deployment.program_vkey,
            deployment.bond_bps = deployment.bond_bps,
            deployment.auction_seconds = deployment.auction_seconds,
            deployment.minimum_settlement_window_seconds = deployment.minimum_settlement_window_seconds,
            deployment.maximum_settlement_window_seconds = deployment.maximum_settlement_window_seconds,
            "attested reviewed deployment through the freshest reachable cohort"
        );
        let monero = MoneroDaemon::new(config.monero.daemon_url.clone())?;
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
        let wallet = MoneroWallet::new(config.monero.wallet_rpc_url.clone(), credentials)?;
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
            strict_ethereum_ready: Arc::new(Mutex::new(false)),
        })
    }

    /// The process-owned Ethereum client.
    pub fn ethereum(&self) -> &ChainjumpContract {
        &self.ethereum
    }

    /// Clone this process client set with Ethereum reads narrowed to the
    /// freshest reachable, internally agreeing provider cohort. This view is
    /// reserved for a swap whose bid transaction is already durable; all raw
    /// Ethereum transaction broadcasts still fan out to every configured RPC.
    /// A later endpoint failure drops only that response: at least one attested
    /// response must remain, and all remaining responses undergo the existing
    /// agreement and canonical-chain checks. Long block and receipt waits
    /// reselect this cohort from every configured provider before each poll.
    pub async fn for_in_progress_swap(&self) -> Result<Self> {
        tracing::debug!(
            event = "in_progress_provider_view_requested",
            "selecting freshest validated Ethereum provider cohort"
        );
        let mut clients = self.clone();
        clients.ethereum = self.ethereum.freshest_provider_view().await?;
        Ok(clients)
    }

    /// Require every configured Ethereum provider to attest the configured
    /// deployment and agree on its reviewed immutable values before any new
    /// exposure. A successful result is process-lifetime cacheable because the
    /// runtime hash includes constructor immutables and provider URLs do not
    /// change while the solver is running.
    pub async fn ensure_new_exposure_provider_agreement(&self) -> Result<()> {
        ensure!(
            self.ethereum.has_full_provider_view(),
            "new exposure cannot use an in-progress Ethereum recovery view"
        );
        let mut ready = self.strict_ethereum_ready.lock().await;
        if *ready {
            tracing::debug!(
                event = "strict_provider_attestation_cache_hit",
                "all-provider deployment attestation was already completed"
            );
            return Ok(());
        }
        tracing::debug!(
            event = "strict_provider_attestation_started",
            "attesting all configured Ethereum providers before new exposure"
        );
        let deployment = self.ethereum.verify_reviewed_deployment().await?;
        ensure!(
            deployment == self.deployment,
            "strict Ethereum providers returned deployment values which differ from the recovery view"
        );
        *ready = true;
        tracing::info!(
            event = "strict_provider_attestation_completed",
            "all configured Ethereum providers agreed on the reviewed deployment"
        );
        Ok(())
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
