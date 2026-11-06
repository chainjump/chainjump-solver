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
use tokio::{sync::Mutex, task::JoinSet, time::timeout};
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

pub(crate) const SUITABILITY_INTERVAL: Duration = Duration::from_secs(15 * 60);
const FAILURE_COOLDOWN: Duration = Duration::from_secs(30);
const QUALIFICATION_TIMEOUT: Duration = Duration::from_secs(10);
const NO_PROVIDER: usize = usize::MAX;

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

#[derive(Default)]
struct Qualification {
    tip: Option<u64>,
    failed_at: Option<Instant>,
}

struct Pool {
    endpoints: Vec<DaemonEndpoint>,
    qualifications: Vec<Mutex<Qualification>>,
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

    /// Construct the pool without network access. Call `refresh_suitability`
    /// at startup and periodically; transaction paths only consult its results.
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
                qualifications: (0..endpoints.len())
                    .map(|_| Mutex::new(Qualification::default()))
                    .collect(),
                endpoints,
                state: state.clone(),
                maximum_skew: config.maximum_tip_skew_blocks,
                highest_tip: AtomicU64::new(0),
                selected: AtomicUsize::new(if state.session()?.state.monero_rpc_halted() {
                    NO_PROVIDER
                } else {
                    0
                }),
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
                let mut order = Vec::new();
                let halted = pool.halted()?;
                if !halted {
                    order.push(0);
                }
                let selected = pool.selected.load(Ordering::Relaxed);
                if selected < pool.endpoints.len() && !order.contains(&selected) {
                    order.push(selected);
                }
                for index in 1..pool.endpoints.len() {
                    if !order.contains(&index) {
                        order.push(index);
                    }
                }
                // The persistent halt governs new exposure, not fulfillment.
                // Prefer relays after failure, but retain a recovered primary
                // as a last resort. Once selected, keep a working recovery
                // provider instead of retrying dead alternatives on every read.
                if halted && !order.contains(&0) {
                    order.push(0);
                }
                let mut last = None;
                for index in order {
                    // Another task may have latched the halt while this task
                    // was waiting for qualification or its endpoint lock.
                    let halted = pool.halted()?;
                    if index > 0 && !halted {
                        continue;
                    }
                    if let Err(error) = pool.ensure_qualified(index).await {
                        last = Some(error);
                        continue;
                    }
                    let halted = pool.halted()?;
                    if index > 0 && !halted {
                        continue;
                    }
                    let endpoint = Self::endpoint(
                        pool.endpoints[index].clone(),
                        Some((Arc::clone(pool), index)),
                    );
                    match operation(endpoint).await {
                        Ok(value) => {
                            // A primary read started before the failure must
                            // not undo another worker's recovery selection.
                            if index != 0 || halted || !pool.halted()? {
                                let previous = pool.selected.swap(index, Ordering::Relaxed);
                                if index != previous {
                                    tracing::warn!(
                                        event = "monero_recovery_provider_selected",
                                        provider.index = index,
                                        previous_provider.index =
                                            (previous != NO_PROVIDER).then_some(previous),
                                        new_bidding_halted = pool.halted()?,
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

    /// Admission consults the last startup/background results without RPCs.
    pub(crate) async fn ensure_suitable_for_new_bids(&self) -> Result<()> {
        if let Source::Pool(pool) = &self.source {
            pool.state
                .session()?
                .state
                .ensure_primary_monero_available()?;
            for (index, qualification) in pool.qualifications.iter().enumerate() {
                let qualification = qualification.lock().await;
                ensure!(
                    qualification.tip.is_some() && qualification.failed_at.is_none(),
                    "Monero provider {index} is awaiting a successful scheduled suitability check"
                );
            }
        }
        Ok(())
    }

    /// Full probes run only at startup, on the independent periodic timer,
    /// and during explicit acknowledgement. Recovery can use a returned primary
    /// without clearing the persistent new-bid halt.
    pub async fn refresh_suitability(&self) -> Result<()> {
        if let Source::Pool(pool) = &self.source {
            pool.check_all().await?;
        }
        Ok(())
    }

    // Fresh wallet construction stays forbidden while the incident is
    // unacknowledged, even if the primary is serving recovery again.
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
        // Explicit operator action, with fresh suitability/height checks on
        // every provider. It never clears any bond-loss or recovery hold.
        pool.check_all().await?;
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
                // provider can stall between scheduled capability probes; reject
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
        let newly_halted = self.state.persist_monero_rpc_failure(unix_seconds()?)?;
        let _ =
            self.selected
                .compare_exchange(0, NO_PROVIDER, Ordering::Relaxed, Ordering::Relaxed);
        if newly_halted {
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
        let mut cached = self.qualifications[index].lock().await;
        // Retain the last capability result. Recovery can retry actual RPCs
        // after the cooldown without adding a full probe to its critical path.
        cached.failed_at = Some(Instant::now());
        tracing::warn!(
            event = "monero_provider_unavailable",
            provider.index = index,
            error = crate::logging::render_error(error),
            "Monero provider failed; discarding partial operation"
        );
        Ok(())
    }

    async fn ensure_qualified(&self, index: usize) -> Result<()> {
        let qualification = self.qualifications[index].lock().await;
        ensure!(
            qualification.tip.is_some(),
            "Monero provider {index} has not passed its scheduled suitability check"
        );
        if let Some(failed) = qualification.failed_at {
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

    async fn qualify(self: &Arc<Self>, index: usize) -> Result<u64> {
        let started = Instant::now();
        let endpoint = MoneroDaemon::endpoint(self.endpoints[index].clone(), None);
        let result = timeout(QUALIFICATION_TIMEOUT, qualify_daemon(&endpoint))
            .await
            .context("Monero suitability probe timed out")
            .and_then(|result| result);
        // Do not hold the result lock while probing: existing payments can
        // keep using the previous result while the background check runs.
        let mut cached = self.qualifications[index].lock().await;
        match result {
            Ok(tip) => {
                // Ordinary RPCs run alongside this probe. A later failure
                // must not be erased by success from a probe already in flight.
                ensure!(
                    cached.failed_at.is_none_or(|failed| failed < started),
                    "Monero provider {index} failed during its suitability check"
                );
                if tip.saturating_add(self.maximum_skew) < self.highest_tip.load(Ordering::Relaxed)
                {
                    cached.failed_at = Some(Instant::now());
                    cached.tip = None;
                    if index == 0 {
                        self.latch_primary_failure()?;
                    }
                    bail!("Monero provider {index} is behind the observed chain height");
                }
                cached.tip = Some(tip);
                cached.failed_at = None;
                self.highest_tip.fetch_max(tip, Ordering::Relaxed);
                tracing::info!(
                    event = "monero_provider_qualified",
                    provider.index = index,
                    monero.tip = tip,
                    "Monero block, transaction, seed header and PoW-hash capabilities qualified"
                );
                Ok(tip)
            }
            Err(error) => {
                cached.failed_at = Some(Instant::now());
                // A transport outage does not revoke capabilities already
                // verified. Recovery may retry normal RPCs after cooldown;
                // fresh admission still needs a successful scheduled check.
                // Invalid or missing witness data does revoke qualification.
                let transient_transport =
                    error.downcast_ref::<reqwest::Error>().is_some_and(|error| {
                        error.status().is_none_or(|status| {
                            status.is_server_error()
                                || status == reqwest::StatusCode::TOO_MANY_REQUESTS
                                || status == reqwest::StatusCode::REQUEST_TIMEOUT
                        })
                    }) || error
                        .downcast_ref::<tokio::time::error::Elapsed>()
                        .is_some();
                if !transient_transport {
                    cached.tip = None;
                }
                if index == 0 {
                    self.latch_primary_failure()?;
                }
                tracing::warn!(
                    event = "monero_provider_qualification_failed",
                    provider.index = index,
                    error = crate::logging::render_error(&error),
                    "Monero RPC suitability check failed"
                );
                Err(error.context(format!("qualifying Monero provider {index}")))
            }
        }
    }

    async fn check_all(self: &Arc<Self>) -> Result<()> {
        let mut tasks = JoinSet::new();
        for index in 0..self.endpoints.len() {
            let pool = Arc::clone(self);
            tasks.spawn(async move { (index, pool.qualify(index).await) });
        }
        let mut tips = Vec::new();
        let mut failure = None;
        // Drain every probe so primary failure is recorded even if a relay
        // fails first. No cancellation can conceal that admission latch.
        while let Some(result) = tasks.join_next().await {
            match result.context("Monero qualification task failed") {
                Ok((index, Ok(tip))) => tips.push((index, tip)),
                Ok((_, Err(error))) | Err(error) => failure = Some(error),
            }
        }
        // A slower probe may reveal a higher tip after an earlier provider
        // published success. Reconcile every success against the final height,
        // even if another probe failed, so a skew error cannot leave stale
        // providers eligible for admission or recovery until the next refresh.
        let highest = self.highest_tip.load(Ordering::Relaxed);
        for (index, tip) in &tips {
            if tip.saturating_add(self.maximum_skew) < highest {
                let error =
                    anyhow::anyhow!("Monero provider {index} is behind the observed chain height");
                self.failed(*index, &error).await?;
                self.qualifications[*index].lock().await.tip = None;
                failure = Some(error);
            }
        }
        if let Some(error) = failure {
            return Err(error);
        }
        ensure!(!tips.is_empty(), "no Monero providers");
        Ok(())
    }
}
