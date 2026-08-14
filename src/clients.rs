//! Process-owned network clients shared by every active swap.

use anyhow::Result;
#[cfg(feature = "network-prover")]
use tokio::sync::OnceCell;

use crate::{
    Config,
    ethereum::{ChainjumpContract, Deployment},
    pricing::PriceOracle,
    rpc::{MoneroDaemon, MoneroWallet, RpcCredentials},
};

/// The solver's single client set. Low-level clients serialize each endpoint's
/// individual requests internally, so an idle polling loop never holds a lock.
pub struct ProcessClients {
    pub(crate) ethereum: ChainjumpContract,
    pub(crate) deployment: Deployment,
    pub(crate) monero: MoneroDaemon,
    pub(crate) monero_relays: Vec<MoneroDaemon>,
    pub(crate) wallet: MoneroWallet,
    pub(crate) prices: PriceOracle,
    #[cfg(feature = "network-prover")]
    prover: OnceCell<crate::prover::ProverClients>,
}

impl ProcessClients {
    /// Construct and attest every ordinary solver client once for this process.
    pub async fn new(config: &Config) -> Result<Self> {
        #[cfg(feature = "network-prover")]
        crate::prover::ensure_release_circuit_mode()?;
        let ethereum = ChainjumpContract::connect(&config.ethereum, true).await?;
        let deployment = ethereum.verify_reviewed_deployment().await?;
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
        Ok(Self {
            ethereum,
            deployment,
            monero,
            monero_relays,
            wallet,
            prices,
            #[cfg(feature = "network-prover")]
            prover: OnceCell::new(),
        })
    }

    #[cfg(feature = "network-prover")]
    pub(crate) async fn prover(&self, config: &Config) -> Result<&crate::prover::ProverClients> {
        self.prover
            .get_or_try_init(|| crate::prover::ProverClients::new(config))
            .await
    }
}
