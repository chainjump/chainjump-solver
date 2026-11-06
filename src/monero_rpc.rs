//! Startup qualification and shared selection for the existing Monero RPC client.

use crate::{
    config::MoneroConfig,
    monero::qualify_daemon,
    rpc::HttpJsonClient,
    state::{StateStore, unix_seconds},
};
use anyhow::{Context, Result, ensure};
use std::{
    future::Future,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};
use tokio::{
    sync::{OnceCell, watch},
    task::JoinSet,
    time::timeout,
};
use url::Url;

#[derive(Clone)]
pub struct MoneroDaemon {
    pub(crate) http: HttpJsonClient,
    control: Option<Arc<Failover>>,
    pinned: Option<usize>,
}

struct Failover {
    endpoints: Vec<MoneroDaemon>,
    qualified: OnceCell<Vec<bool>>,
    selected: watch::Sender<usize>,
    highest_tip: AtomicU64,
    maximum_skew: u64,
    state: StateStore,
}

impl MoneroDaemon {
    pub fn new(url: Url) -> Result<Self> {
        Ok(Self {
            http: HttpJsonClient::new(url, None)?,
            control: None,
            pinned: None,
        })
    }

    pub fn with_failover(config: &MoneroConfig, state: &StateStore) -> Result<Self> {
        let endpoints = std::iter::once(&config.daemon_url)
            .chain(&config.rebroadcast_daemon_urls)
            .cloned()
            .map(Self::new)
            .collect::<Result<Vec<_>>>()?;
        ensure!(
            endpoints.len() > 1,
            "Monero recovery requires a primary and a fallback"
        );
        let mut client = endpoints[0].clone();
        client.control = Some(Arc::new(Failover {
            endpoints,
            qualified: OnceCell::new(),
            selected: watch::channel(0).0,
            highest_tip: AtomicU64::new(0),
            maximum_skew: config.maximum_tip_skew_blocks,
            state: state.clone(),
        }));
        Ok(client)
    }

    /// Keep a witness attempt or a broadcast on one endpoint. A failed attempt
    /// returns to the existing workflow, which rechecks deadlines before retrying.
    pub(crate) fn pin(&self) -> Result<Self> {
        Ok(self.candidates()?.remove(0))
    }

    fn candidates(&self) -> Result<Vec<Self>> {
        let Some(control) = &self.control else {
            return Ok(vec![self.clone()]);
        };
        if self.pinned.is_some() {
            return Ok(vec![self.clone()]);
        }
        let qualified = control
            .qualified
            .get()
            .context("Monero startup checks are incomplete")?;
        let halted = control.state.session()?.state.monero_rpc_halted();
        let selected = *control.selected.borrow();
        let start = if halted { selected.max(1) } else { 0 };
        let candidates: Vec<_> = (start..qualified.len())
            .chain(0..start)
            .filter(|&index| qualified[index] && (index != 0 || !halted))
            .map(|index| {
                let mut endpoint = control.endpoints[index].clone();
                endpoint.control = Some(Arc::clone(control));
                endpoint.pinned = Some(index);
                endpoint
            })
            .collect();
        let first = candidates
            .first()
            .context("no qualified Monero recovery endpoint available")?;
        let first = first.pinned.expect("candidate has an endpoint index");
        control.selected.send_if_modified(|current| {
            if *current != selected || *current == first {
                return false;
            }
            *current = first;
            true
        });
        Ok(candidates)
    }

    pub(crate) fn url(&self) -> &Url {
        self.http.url()
    }
    pub(crate) fn managed(&self) -> bool {
        self.control.is_some()
    }

    /// Attribute a failed wallet submission to the endpoint selected for that
    /// attempt, even if another request has already moved the shared selection.
    pub(crate) fn failed(&self, error: &anyhow::Error) -> Result<()> {
        if let (Some(control), Some(index)) = (&self.control, self.pinned) {
            control.failed(index, error)?;
        }
        Ok(())
    }

    /// Retry reads only. Pinned witnesses and broadcasts return to the workflow
    /// on failure; they never mix providers or silently repeat a payment send.
    pub(crate) async fn request<T, F, Fut>(&self, operation: F) -> Result<T>
    where
        F: Fn(Self) -> Fut,
        Fut: Future<Output = Result<T>>,
    {
        let mut last = anyhow::anyhow!("no qualified Monero recovery endpoint available");
        for endpoint in self.candidates()? {
            let result = if let (Some(control), Some(index)) = (&endpoint.control, endpoint.pinned)
            {
                let mut selection = control.selected.subscribe();
                if *selection.borrow() != index {
                    continue;
                }
                // A real endpoint failure releases its queued/in-flight reads.
                // Queueing behind healthy work alone must not retire a provider.
                tokio::select! {
                    result = operation(endpoint.clone()) => result,
                    _ = selection.changed() => {
                        last = anyhow::anyhow!("Monero endpoint failed in another request");
                        continue;
                    }
                }
            } else {
                operation(endpoint.clone()).await
            };
            match result {
                Ok(value) => return Ok(value),
                Err(error) => {
                    endpoint.failed(&error)?;
                    last = error;
                }
            }
        }
        Err(last)
    }

    pub(crate) fn observe_tip(&self, tip: u64) -> Result<()> {
        if let Some(control) = &self.control {
            ensure!(
                tip.saturating_add(control.maximum_skew)
                    >= control.highest_tip.fetch_max(tip, Ordering::Relaxed),
                "Monero provider is behind the observed chain height"
            );
        }
        Ok(())
    }

    pub(crate) fn ensure_suitable_for_new_bids(&self) -> Result<()> {
        if let Some(control) = &self.control {
            control
                .state
                .session()?
                .state
                .ensure_primary_monero_available()?;
            ensure!(
                control
                    .qualified
                    .get()
                    .is_some_and(|results| results.iter().all(|ok| *ok)),
                "Monero providers have not all passed startup suitability checks; repair and restart"
            );
        }
        Ok(())
    }

    pub async fn initialize_suitability(&self) -> Result<()> {
        if let Some(control) = &self.control {
            let results = control
                .qualified
                .get_or_try_init(|| control.check_all())
                .await?;
            ensure!(
                results.iter().all(|ok| *ok),
                "Monero startup suitability checks failed; see provider errors"
            );
        }
        Ok(())
    }
}

impl Failover {
    fn failed(&self, index: usize, error: &anyhow::Error) -> Result<()> {
        // Persist before permitting a fallback or another bid admission check.
        if index == 0 && self.state.persist_monero_rpc_failure(unix_seconds()?)? {
            tracing::error!(
                event = "monero_primary_rpc_failed",
                new_bidding_halted = true,
                operator_action_required = true,
                "PRIMARY MONERO RPC FAILED: NEW BIDS HALTED ACROSS RESTARTS. Repair the primary and explicitly acknowledge the failure."
            );
        }
        if let Some(qualified) = self.qualified.get()
            && let Some(next) = (index + 1..qualified.len())
                .chain(1..=index)
                .find(|&i| qualified[i])
        {
            // A late failure from an old request cannot override a newer selection.
            self.selected.send_if_modified(|current| {
                if *current != index {
                    return false;
                }
                // Notify even if the last eligible relay remains selected.
                *current = next;
                true
            });
        }
        tracing::warn!(
            event = "monero_provider_unavailable",
            provider.index = index,
            error = crate::logging::render_error(error),
            "Monero request failed; recovery will use a qualified relay"
        );
        Ok(())
    }

    async fn check_all(&self) -> Result<Vec<bool>> {
        let mut tasks = JoinSet::new();
        for (index, endpoint) in self.endpoints.iter().cloned().enumerate() {
            tasks.spawn(async move {
                (
                    index,
                    timeout(Duration::from_secs(10), qualify_daemon(&endpoint))
                        .await
                        .context("Monero suitability probe timed out")
                        .and_then(|result| result),
                )
            });
        }
        let mut tips = vec![None; self.endpoints.len()];
        while let Some(result) = tasks.join_next().await {
            match result.context("Monero qualification task failed") {
                Ok((index, Ok(tip))) => tips[index] = Some(tip),
                Ok((index, Err(error))) => tracing::warn!(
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
        // Publish only after the complete height comparison, including failures.
        if !qualified[0] {
            self.failed(0, &anyhow::anyhow!("primary failed startup qualification"))?;
        }
        Ok(qualified)
    }
}
