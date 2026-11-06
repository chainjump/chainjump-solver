//! Qualified Monero endpoints. Relay data is used only to recover commitments
//! after a durably latched primary failure; it never authorizes new bidding.

use std::{
    future::Future,
    sync::{
        Arc,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use anyhow::{Context, Result, bail, ensure};
use tokio::{
    sync::{Mutex, OnceCell},
    task::JoinSet,
    time::timeout,
};
use url::Url;

use crate::{
    config::MoneroConfig,
    monero::qualify_daemon,
    rpc::{
        BlockHeader, DaemonBlock, DaemonEndpoint, DaemonInfo, DaemonTransaction,
        KeyImageSpentStatus,
    },
    state::StateStore,
};

const FAILURE_COOLDOWN: Duration = Duration::from_secs(30);
const QUALIFICATION_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Debug, thiserror::Error)]
#[error("Monero RPC provider {index} failed: {source:#}")]
struct EndpointFailure {
    index: usize,
    #[source]
    source: anyhow::Error,
}

#[derive(Clone)]
enum Source {
    Endpoint {
        endpoint: DaemonEndpoint,
        tracker: Option<(Arc<Pool>, usize)>,
    },
    Pool(Arc<Pool>),
}

/// A standalone RPC client, or the production primary with approved recovery
/// endpoints. A pinned client never switches endpoints within an operation.
#[derive(Clone)]
pub struct MoneroDaemon {
    source: Source,
}

struct Pool {
    endpoints: Vec<DaemonEndpoint>,
    qualified: OnceCell<Vec<bool>>,
    failures: Mutex<Vec<Option<Instant>>>,
    state: StateStore,
    maximum_skew: u64,
    highest_tip: AtomicU64,
    selected: AtomicUsize,
}

pub(crate) fn unix_seconds() -> Result<u64> {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .context("system clock precedes Unix epoch")?
        .as_secs();
    ensure!(now != 0, "system clock is zero");
    Ok(now)
}

impl MoneroDaemon {
    /// A single endpoint, used for propagation, diagnostics, and test fixtures.
    pub fn new(url: Url) -> Result<Self> {
        Ok(Self::endpoint(DaemonEndpoint::new(url)?, None))
    }

    fn endpoint(endpoint: DaemonEndpoint, tracker: Option<(Arc<Pool>, usize)>) -> Self {
        Self {
            source: Source::Endpoint { endpoint, tracker },
        }
    }

    /// Construct the pool without network access. Qualify once at startup;
    /// transaction paths only consult the immutable results.
    pub fn with_failover(config: &MoneroConfig, state: &StateStore) -> Result<Self> {
        let endpoints = std::iter::once(&config.daemon_url)
            .chain(&config.rebroadcast_daemon_urls)
            .map(|url| DaemonEndpoint::new(url.clone()))
            .collect::<Result<Vec<_>>>()?;
        ensure!(
            endpoints.len() >= 2,
            "Monero recovery requires a primary and a fallback"
        );
        Ok(Self {
            source: Source::Pool(Arc::new(Pool {
                qualified: OnceCell::new(),
                failures: Mutex::new(vec![None; endpoints.len()]),
                endpoints,
                state: state.clone(),
                maximum_skew: config.maximum_tip_skew_blocks,
                highest_tip: AtomicU64::new(0),
                selected: AtomicUsize::new(0),
            })),
        })
    }

    /// Retry a complete logical read on another qualified endpoint. Only RPC
    /// errors cause rollover; normal PoW waiting and semantic errors propagate.
    pub(crate) async fn with_endpoint<T, F, Fut>(&self, operation: F) -> Result<T>
    where
        F: Fn(Self) -> Fut,
        Fut: Future<Output = Result<T>>,
    {
        match &self.source {
            Source::Endpoint { .. } => operation(self.clone()).await,
            Source::Pool(pool) => {
                let selected = pool.selected.load(Ordering::Relaxed);
                let order = std::iter::once(selected)
                    .chain((0..pool.endpoints.len()).filter(|index| *index != selected));
                let mut last = None;
                for index in order {
                    if let Err(error) = pool.ensure_qualified(index).await {
                        last = Some(error);
                        continue;
                    }
                    // Read the durable halt after waiting for the cooldown lock.
                    // No automatic return to the primary, including after restart.
                    if (index == 0) == pool.halted()? {
                        continue;
                    }
                    let endpoint = Self::endpoint(
                        pool.endpoints[index].clone(),
                        Some((Arc::clone(pool), index)),
                    );
                    match operation(endpoint).await {
                        Ok(value) => {
                            // A late primary success cannot undo fallback selection.
                            if index != 0 {
                                let previous = pool.selected.swap(index, Ordering::Relaxed);
                                if index != previous {
                                    tracing::warn!(
                                        event = "monero_recovery_provider_selected",
                                        provider.index = index,
                                        previous_provider.index = previous,
                                        new_bidding_halted = true,
                                        "using a qualified Monero RPC for existing commitments only"
                                    );
                                }
                            }
                            return Ok(value);
                        }
                        Err(error) if error.downcast_ref::<EndpointFailure>().is_some() => {
                            last = Some(error);
                        }
                        Err(error) => return Err(error),
                    }
                }
                Err(last.unwrap_or_else(|| {
                    anyhow::anyhow!("no qualified Monero recovery endpoint available")
                }))
            }
        }
    }

    async fn endpoint_call<T, F, Fut>(&self, operation: F) -> Result<T>
    where
        F: Fn(DaemonEndpoint) -> Fut,
        Fut: Future<Output = Result<T>>,
    {
        let Source::Endpoint { endpoint, tracker } = &self.source else {
            unreachable!("pinned endpoint required")
        };
        match operation(endpoint.clone()).await {
            Ok(value) => Ok(value),
            Err(source) => {
                if let Some((pool, index)) = tracker {
                    pool.failed(*index, &source).await?;
                    Err(EndpointFailure {
                        index: *index,
                        source,
                    }
                    .into())
                } else {
                    Err(source)
                }
            }
        }
    }

    async fn call<T, F, Fut>(&self, operation: F) -> Result<T>
    where
        F: Fn(DaemonEndpoint) -> Fut,
        Fut: Future<Output = Result<T>>,
    {
        self.with_endpoint(|endpoint| {
            let operation = &operation;
            async move { endpoint.endpoint_call(operation).await }
        })
        .await
    }

    /// Admission consults the startup results without RPCs.
    pub(crate) async fn ensure_suitable_for_new_bids(&self) -> Result<()> {
        if let Source::Pool(pool) = &self.source {
            pool.state
                .session()?
                .state
                .ensure_primary_monero_available()?;
            ensure!(
                pool.qualified
                    .get()
                    .is_some_and(|results| results.iter().all(|ok| *ok)),
                "Monero providers have not all passed startup suitability checks; repair and restart"
            );
        }
        Ok(())
    }

    /// Check every provider once per client startup, including the separate
    /// operator acknowledgement command. Repeated calls never repeat probes.
    pub async fn initialize_suitability(&self) -> Result<()> {
        if let Source::Pool(pool) = &self.source {
            let results = pool.qualified.get_or_try_init(|| pool.check_all()).await?;
            ensure!(
                results.iter().all(|ok| *ok),
                "Monero startup suitability checks failed; see provider errors"
            );
        }
        Ok(())
    }

    // Fresh wallet construction stays forbidden until operator acknowledgement.
    pub(crate) fn ensure_primary_active(&self) -> Result<()> {
        if let Source::Pool(pool) = &self.source {
            pool.state
                .session()?
                .state
                .ensure_primary_monero_available()?;
        }
        Ok(())
    }

    pub async fn acknowledge_primary_failure(&self) -> Result<()> {
        let Source::Pool(pool) = &self.source else {
            bail!("primary failure acknowledgement requires configured recovery endpoints")
        };
        ensure!(
            pool.halted()?,
            "no unacknowledged primary Monero RPC failure"
        );
        // The acknowledgement command creates its own client and runs startup
        // checks. It never clears any bond-loss or recovery hold.
        self.initialize_suitability().await?;
        let mut store = pool.state.session()?;
        store
            .state
            .acknowledge_monero_rpc_failure(unix_seconds()?)?;
        store.save()?;
        pool.selected.store(0, Ordering::Relaxed);
        tracing::warn!(
            event = "monero_primary_failure_acknowledged",
            "operator acknowledged primary Monero RPC failure after successful qualification"
        );
        Ok(())
    }

    pub(crate) async fn wallet_endpoint(&self) -> Result<(Url, usize)> {
        self.with_endpoint(|pinned| async move {
            let Source::Endpoint { endpoint, tracker } = pinned.source else {
                unreachable!()
            };
            Ok((
                endpoint.url().clone(),
                tracker.map_or(0, |(_, index)| index),
            ))
        })
        .await
    }

    /// A wallet error alone does not establish a daemon failure. Probe its
    /// selected daemon's status directly; this is not a full suitability probe.
    pub(crate) async fn check_after_wallet_error(&self, index: usize) {
        if let Source::Pool(pool) = &self.source
            && let Err(error) = pool.check_status(index).await
        {
            tracing::error!(
                event = "monero_wallet_daemon_probe_failed",
                provider.index = index,
                error = crate::logging::render_error(&error),
                "wallet daemon failed direct status check"
            );
        }
    }

    pub async fn info(&self) -> Result<DaemonInfo> {
        let pool = match &self.source {
            Source::Pool(pool)
            | Source::Endpoint {
                tracker: Some((pool, _)),
                ..
            } => Some(pool),
            _ => None,
        };
        self.call(|endpoint| async move {
            let info = endpoint.info().await?;
            if let Some(pool) = pool {
                let tip = info.height - 1;
                let highest = pool.highest_tip.fetch_max(tip, Ordering::Relaxed);
                // Validate the response already requested. A formerly qualified
                // provider can stall after startup qualification; reject
                // it inside the tracked call so recovery tries another provider.
                ensure!(
                    tip.saturating_add(pool.maximum_skew) >= highest,
                    "Monero provider is behind the observed chain height"
                );
            }
            Ok(info)
        })
        .await
    }
    pub async fn block(&self, height: u64, pow: bool) -> Result<DaemonBlock> {
        self.call(|endpoint| async move { endpoint.block(height, pow).await })
            .await
    }
    pub async fn header(&self, height: u64, pow: bool) -> Result<BlockHeader> {
        self.call(|endpoint| async move { endpoint.header(height, pow).await })
            .await
    }
    pub async fn transactions(
        &self,
        hashes: &[String],
        prune: bool,
    ) -> Result<Vec<DaemonTransaction>> {
        self.call(|endpoint| async move { endpoint.transactions(hashes, prune).await })
            .await
    }
    pub(crate) async fn transaction_observation(
        &self,
        hash: &str,
        prune: bool,
    ) -> Result<Option<DaemonTransaction>> {
        self.call(|endpoint| async move { endpoint.transaction_observation(hash, prune).await })
            .await
    }
    pub(crate) async fn key_image_spent_statuses(
        &self,
        images: &[String],
    ) -> Result<Vec<KeyImageSpentStatus>> {
        self.call(|endpoint| async move { endpoint.key_image_spent_statuses(images).await })
            .await
    }
    pub async fn send_raw_transaction(&self, blob: &str) -> Result<()> {
        // Select a qualified provider, then send once. The workflow must get
        // control back to recheck the immutable settlement deadline before
        // retrying even these exact persisted bytes through another endpoint.
        let endpoint = self
            .with_endpoint(|endpoint| async move { Ok(endpoint) })
            .await?;
        endpoint
            .endpoint_call(|endpoint| async move { endpoint.send_raw_transaction(blob).await })
            .await
    }
}

impl Pool {
    fn halted(&self) -> Result<bool> {
        Ok(self.state.session()?.state.monero_rpc_halted())
    }

    fn latch_primary_failure(&self) -> Result<()> {
        if self.state.persist_monero_rpc_failure(unix_seconds()?)? {
            tracing::error!(
                event = "monero_primary_rpc_failed",
                new_bidding_halted = true,
                operator_action_required = true,
                "PRIMARY MONERO RPC FAILED: NEW BIDS HALTED ACROSS RESTARTS. Relays may finish existing commitments only. Repair the primary and explicitly acknowledge the failure."
            );
        }
        Ok(())
    }

    async fn failed(&self, index: usize, error: &anyhow::Error) -> Result<()> {
        // Persist before another task can admit a new bid or use a fallback.
        if index == 0 {
            self.latch_primary_failure()?;
        }
        self.failures.lock().await[index] = Some(Instant::now());
        tracing::warn!(
            event = "monero_provider_unavailable",
            provider.index = index,
            error = crate::logging::render_error(error),
            "Monero provider failed; discarding partial operation"
        );
        Ok(())
    }

    async fn ensure_qualified(&self, index: usize) -> Result<()> {
        ensure!(
            self.qualified.get().is_some_and(|results| results[index]),
            "Monero provider {index} has not passed its startup suitability check"
        );
        if let Some(failed) = self.failures.lock().await[index] {
            ensure!(
                failed.elapsed() >= FAILURE_COOLDOWN,
                "Monero provider {index} remains in failure cooldown"
            );
        }
        Ok(())
    }

    async fn check_status(&self, index: usize) -> Result<()> {
        let result = timeout(QUALIFICATION_TIMEOUT, self.endpoints[index].info())
            .await
            .context("Monero status probe timed out")
            .and_then(|result| result)
            .and_then(|info| {
                ensure!(
                    (info.height - 1).saturating_add(self.maximum_skew)
                        >= self.highest_tip.load(Ordering::Relaxed),
                    "Monero provider {index} is behind the observed chain height"
                );
                Ok(())
            });
        if let Err(error) = &result {
            self.failed(index, error).await?;
        }
        result
    }

    async fn check_all(&self) -> Result<Vec<bool>> {
        let mut tasks = JoinSet::new();
        for (index, endpoint) in self.endpoints.iter().cloned().enumerate() {
            tasks.spawn(async move {
                let endpoint = MoneroDaemon::endpoint(endpoint, None);
                let result = timeout(QUALIFICATION_TIMEOUT, qualify_daemon(&endpoint))
                    .await
                    .context("Monero suitability probe timed out")
                    .and_then(|result| result);
                (index, result)
            });
        }
        let mut tips = vec![None; self.endpoints.len()];
        // Publish only after every probe and the final height comparison.
        // Ordinary RPCs cannot race with partially qualified startup results.
        while let Some(result) = tasks.join_next().await {
            match result.context("Monero qualification task failed") {
                Ok((index, Ok(tip))) => tips[index] = Some(tip),
                Ok((index, Err(error))) => tracing::warn!(
                    event = "monero_provider_qualification_failed",
                    provider.index = index,
                    error = crate::logging::render_error(&error),
                    "Monero startup suitability check failed"
                ),
                Err(error) => tracing::warn!(
                    error = crate::logging::render_error(&error),
                    "Monero startup qualification task failed"
                ),
            }
        }
        let highest = tips.iter().flatten().copied().max().unwrap_or(0);
        self.highest_tip.store(highest, Ordering::Relaxed);
        let qualified: Vec<bool> = tips
            .iter()
            .map(|tip| tip.is_some_and(|tip| tip.saturating_add(self.maximum_skew) >= highest))
            .collect();
        for (index, ok) in qualified.iter().enumerate() {
            tracing::info!(
                event = "monero_provider_startup_result",
                provider.index = index,
                qualified = ok,
                monero.tip = tips[index],
                "Monero startup qualification complete"
            );
        }
        if !qualified[0] {
            self.latch_primary_failure()?;
        }
        Ok(qualified)
    }
}
