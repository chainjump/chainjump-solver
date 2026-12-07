//! Startup qualification and shared selection for the existing Monero RPC client.

use crate::{
    config::MoneroConfig,
    monero::{
        decode_hash, hashing_blob, link_id, qualify_daemon, randomx_seed_height,
        validate_block_header,
    },
    rpc::{DaemonBlock, HttpJsonClient},
    state::{StateStore, unix_seconds},
    wallet_tls::WalletTlsIdentity,
};
use anyhow::{Context, Result, ensure};
use serde_json::{Value, json};
use std::{
    collections::VecDeque,
    future::Future,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};
use tokio::{
    sync::{Mutex, OnceCell, watch},
    task::JoinSet,
    time::timeout,
};
use url::Url;

#[derive(Clone)]
pub struct MoneroDaemon {
    pub(crate) http: HttpJsonClient,
    pow_cache: Arc<Mutex<VecDeque<CachedPow>>>,
    control: Option<Arc<Failover>>,
    pinned: Option<usize>,
}

const POW_CACHE_CAPACITY: usize = 512;

struct CachedPow {
    block: [u8; 32],
    seed: [u8; 32],
    hash: [u8; 32],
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
            pow_cache: Arc::default(),
            control: None,
            pinned: None,
        })
    }

    pub fn with_failover(config: &MoneroConfig, state: &StateStore) -> Result<Self> {
        let mut endpoints = std::iter::once(&config.daemon_url)
            .chain(&config.rebroadcast_daemon_urls)
            .cloned()
            .map(Self::new)
            .collect::<Result<Vec<_>>>()?;
        ensure!(
            endpoints.len() > 1,
            "Monero recovery requires a primary and a fallback"
        );
        let mut client = endpoints[0].clone();
        for endpoint in &mut endpoints {
            endpoint.pow_cache = Arc::clone(&client.pow_cache);
        }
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

    pub(crate) async fn local_pow_hash(&self, block: &DaemonBlock) -> Result<String> {
        validate_block_header(block)?;
        let blob = hashing_blob(block)?;
        let seed_height = randomx_seed_height(block.height);
        let block = decode_hash(&block.block_hash, "block hash")?;
        ensure!(
            link_id(&blob) == block,
            "block data does not match its hash"
        );
        let seed_header = self.header(seed_height, false).await?;
        ensure!(
            !seed_header.orphan_status,
            "RandomX seed header is orphaned"
        );
        let seed = decode_hash(&seed_header.hash, "RandomX seed hash")?;
        self.cached_pow_hash(block, seed, blob).await
    }

    async fn cached_pow_hash(
        &self,
        block: [u8; 32],
        seed: [u8; 32],
        blob: Vec<u8>,
    ) -> Result<String> {
        let mut cache = Arc::clone(&self.pow_cache).lock_owned().await;
        if let Some(cached) = cache
            .iter()
            .find(|entry| entry.block == block && entry.seed == seed)
        {
            return Ok(hex::encode(cached.hash));
        }
        // Keep the guard in the blocking job: concurrent swaps/providers share
        // one computation and one 256 MiB RandomX cache, even if a caller cancels.
        let hash = tokio::task::spawn_blocking(move || {
            let hash = randomx_sp1::hash(&seed, &blob);
            if cache.len() == POW_CACHE_CAPACITY {
                cache.pop_front();
            }
            cache.push_back(CachedPow { block, seed, hash });
            hash
        })
        .await
        .context("local RandomX hashing task failed")?;
        Ok(hex::encode(hash))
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

    /// Build the wallet RPC parameters for this exact pinned endpoint.
    pub(crate) async fn wallet_daemon_params(&self, fingerprints: Vec<String>) -> Result<Value> {
        let url = self.url();
        let mut params = json!({
            "address": url.as_str(),
            "trusted": true,
            "ssl_support": if url.scheme() == "https" { "enabled" } else { "disabled" },
            "ssl_allow_any_cert": false,
            "ssl_ca_file": "",
            "ssl_allowed_fingerprints": fingerprints,
        });
        if let Some(control) = &self.control {
            match WalletTlsIdentity::for_daemon(control.state.path(), url).await {
                Ok(Some(identity)) => {
                    params["ssl_private_key_path"] = serde_json::to_value(identity.private_key)?;
                    params["ssl_certificate_path"] = serde_json::to_value(identity.certificate)?;
                }
                Ok(None) => {}
                Err(error) => tracing::warn!(
                    error = crate::logging::render_error(&error),
                    "wallet TLS identity unavailable; using wallet-generated client credentials"
                ),
            }
        }
        Ok(params)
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
            let state_path = self.state.path().to_owned();
            tasks.spawn(async move {
                let result = timeout(Duration::from_secs(30), qualify_daemon(&endpoint))
                    .await
                    .context("Monero suitability probe timed out")
                    .and_then(|result| result);
                // Generate outside the bidding path. A local storage error must
                // not mark a remote provider as failed. Selection retries it.
                if result.is_ok()
                    && let Err(error) =
                        WalletTlsIdentity::for_daemon(&state_path, endpoint.url()).await
                {
                    tracing::warn!(
                        provider.index = index,
                        error = crate::logging::render_error(&error),
                        "could not prepare wallet TLS identity during startup"
                    );
                }
                (index, result)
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

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn wallet_tls_params_reuse_the_primary_pair_after_restart_and_switch_pairs_on_failover() {
        let config: crate::Config = toml::from_str(include_str!("../config/example.toml")).unwrap();
        let directory = tempfile::tempdir().unwrap();
        let state_path = directory.path().join("state.json");
        let domain = config.state_domain_for_signer(alloy::primitives::Address::repeat_byte(0x22));
        let state = StateStore::initialize(&state_path, &domain).unwrap();
        let qualified = |state: &StateStore| {
            let daemon = MoneroDaemon::with_failover(&config.monero, state).unwrap();
            let control = daemon.control.as_ref().unwrap();
            control
                .qualified
                .set(vec![true; control.endpoints.len()])
                .unwrap();
            daemon
        };
        let original = qualified(&state);
        let first = original
            .pin()
            .unwrap()
            .wallet_daemon_params(vec!["aa".repeat(32)])
            .await
            .unwrap();
        let certificate = |params: &Value| {
            std::fs::read(params["ssl_certificate_path"].as_str().unwrap()).unwrap()
        };
        let public_cert = certificate(&first);
        drop(original);
        drop(state);

        let reopened = StateStore::open(&state_path, &domain).unwrap();
        let daemon = qualified(&reopened);
        let primary = daemon.pin().unwrap();
        let renewed_pin = "bb".repeat(32);
        let second = primary
            .wallet_daemon_params(vec![renewed_pin.clone()])
            .await
            .unwrap();
        assert_eq!(second["address"], config.monero.daemon_url.as_str());
        assert_eq!(second["ssl_support"], "enabled");
        assert_eq!(second["ssl_allow_any_cert"], false);
        assert_eq!(second["ssl_ca_file"], "");
        assert_eq!(second["ssl_allowed_fingerprints"], json!([renewed_pin]));
        assert_ne!(
            first["ssl_allowed_fingerprints"],
            second["ssl_allowed_fingerprints"]
        );
        assert_eq!(
            first["ssl_private_key_path"],
            second["ssl_private_key_path"]
        );
        assert_eq!(
            first["ssl_certificate_path"],
            second["ssl_certificate_path"]
        );
        assert_eq!(certificate(&second), public_cert);

        primary
            .failed(&anyhow::anyhow!("unit test primary outage"))
            .unwrap();
        let relay = daemon
            .pin()
            .unwrap()
            .wallet_daemon_params(vec!["cc".repeat(32)])
            .await
            .unwrap();
        assert_eq!(
            relay["address"],
            config.monero.rebroadcast_daemon_urls[0].as_str()
        );
        assert_eq!(relay["ssl_allow_any_cert"], false);
        assert_eq!(relay["ssl_allowed_fingerprints"], json!(["cc".repeat(32)]));
        assert_ne!(
            relay["ssl_private_key_path"],
            second["ssl_private_key_path"]
        );
        assert_ne!(
            relay["ssl_certificate_path"],
            second["ssl_certificate_path"]
        );
        assert_ne!(certificate(&relay), public_cert);
    }

    #[tokio::test]
    async fn wallet_tls_unavailable_storage_preserves_verified_https() {
        let config: crate::Config = toml::from_str(include_str!("../config/example.toml")).unwrap();
        let directory = tempfile::tempdir().unwrap();
        let state_path = directory.path().join("state.json");
        let domain = config.state_domain_for_signer(alloy::primitives::Address::repeat_byte(0x22));
        let state = StateStore::initialize(&state_path, &domain).unwrap();
        // An existing unrelated file must survive setup and never be sent as a key.
        let existing = state_path.with_added_extension("wallet-tls");
        std::fs::write(&existing, b"sentinel").unwrap();
        let daemon = MoneroDaemon::with_failover(&config.monero, &state).unwrap();
        let params = daemon
            .wallet_daemon_params(vec!["dd".repeat(32)])
            .await
            .unwrap();
        assert_eq!(params["address"], config.monero.daemon_url.as_str());
        assert_eq!(params["ssl_support"], "enabled");
        assert_eq!(params["ssl_allow_any_cert"], false);
        assert_eq!(params["ssl_allowed_fingerprints"], json!(["dd".repeat(32)]));
        assert!(params.get("ssl_private_key_path").is_none());
        assert!(params.get("ssl_certificate_path").is_none());
        assert_eq!(std::fs::read(existing).unwrap(), b"sentinel");
    }

    #[tokio::test]
    async fn wallet_tls_loopback_http_omits_identity_files() {
        let mut config: crate::Config =
            toml::from_str(include_str!("../config/example.toml")).unwrap();
        config.monero.daemon_url = "http://127.0.0.1:38089".parse().unwrap();
        let directory = tempfile::tempdir().unwrap();
        let state_path = directory.path().join("state.json");
        let domain = config.state_domain_for_signer(alloy::primitives::Address::repeat_byte(0x22));
        let state = StateStore::initialize(&state_path, &domain).unwrap();
        let daemon = MoneroDaemon::with_failover(&config.monero, &state).unwrap();
        assert_eq!(
            daemon.wallet_daemon_params(vec![]).await.unwrap(),
            json!({
                "address": config.monero.daemon_url,
                "trusted": true,
                "ssl_support": "disabled",
                "ssl_allow_any_cert": false,
                "ssl_ca_file": "",
                "ssl_allowed_fingerprints": [],
            }),
        );
        assert!(!state_path.with_added_extension("wallet-tls").exists());
    }

    #[tokio::test]
    async fn local_pow_cache_bounds_forks_and_survives_cancelled_waiters() {
        // Mainnet block 3804906, seed height 3803136. The result also meets
        // the recorded network difficulty, independently of the RPC's PoW field.
        let block = decode_hash(
            "58ab79b56a0bb62b952abd21ff564aa16174a377b3393a2108a7978193ac7ecd",
            "block",
        )
        .unwrap();
        let seed = decode_hash(
            "e2458a790f779563f5306578ac1869203cd09422496db7150f5239004ed2d978",
            "seed",
        )
        .unwrap();
        let blob = hex::decode(concat!(
            "1010f9d4d7d70690b52d232d7d98ac11068ea8d5c40e62c5f45f5cca731886da53862570bc2898",
            "7f090d2e1d3a0e23d0073af4de8a7cb1917177c3d41e7991d5bb359fd30e12b727d53e3409"
        ))
        .unwrap();
        assert_eq!(link_id(&blob), block);
        let config: crate::Config = toml::from_str(include_str!("../config/example.toml")).unwrap();
        let dir = tempfile::tempdir().unwrap();
        let domain = config.state_domain_for_signer(alloy::primitives::Address::repeat_byte(0x22));
        let state = StateStore::initialize(&dir.path().join("state.json"), &domain).unwrap();
        let daemon = MoneroDaemon::with_failover(&config.monero, &state).unwrap();
        let endpoints = &daemon.control.as_ref().unwrap().endpoints;
        {
            let mut cache = daemon.pow_cache.lock().await;
            for index in 0..POW_CACHE_CAPACITY {
                let mut other_block = block;
                let mut other_seed = seed;
                // Both halves of the cache key must match, including after a fork.
                if index % 2 == 0 {
                    other_block[..8].copy_from_slice(&(index as u64).to_le_bytes());
                } else {
                    other_seed[..8].copy_from_slice(&(index as u64).to_le_bytes());
                }
                cache.push_back(CachedPow {
                    block: other_block,
                    seed: other_seed,
                    hash: [0xff; 32],
                });
            }
        }
        let first = tokio::spawn({
            let daemon = endpoints[0].clone();
            let blob = blob.clone();
            async move { daemon.cached_pow_hash(block, seed, blob).await }
        });
        // A current-thread runtime can still run this waiter during hashing.
        timeout(Duration::from_secs(10), async {
            while daemon.pow_cache.try_lock().is_ok() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        first.abort();
        assert!(first.await.unwrap_err().is_cancelled());
        let (one, two) = tokio::join!(
            endpoints[1].cached_pow_hash(block, seed, blob.clone()),
            endpoints[2].cached_pow_hash(block, seed, blob),
        );
        let expected = "48d83b2f9f9de6ef6c3bd7a303d2faa3fcc2446702c7573325b7580000000000";
        assert_eq!(one.unwrap(), expected);
        assert_eq!(two.unwrap(), expected);
        assert!(crate::monero::meets_difficulty(
            decode_hash(expected, "PoW").unwrap(),
            0xc4512edbe4
        ));
        let cache = daemon.pow_cache.lock().await;
        assert_eq!(cache.len(), POW_CACHE_CAPACITY);
        assert_eq!(
            cache
                .iter()
                .filter(|entry| entry.block == block && entry.seed == seed)
                .count(),
            1
        );
        let mut oldest = block;
        oldest[..8].fill(0);
        assert!(
            !cache
                .iter()
                .any(|entry| entry.block == oldest && entry.seed == seed)
        );
    }
}
