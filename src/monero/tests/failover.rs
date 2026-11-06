use super::*;
use crate::{Config, config::StateDomain, rpc::MoneroWallet, state::StateStore};
use std::{
    net::TcpStream,
    sync::{
        Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
};

struct MockRpc {
    url: url::Url,
    stop: Arc<AtomicBool>,
    thread: Option<thread::JoinHandle<()>>,
}

impl MockRpc {
    fn new(handler: impl Fn(&str) -> Option<String> + Send + 'static) -> Self {
        Self::with_status(move |request| handler(request).map(|body| (200, body)))
    }

    fn with_status(handler: impl Fn(&str) -> Option<(u16, String)> + Send + 'static) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let address = listener.local_addr().unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let stopping = Arc::clone(&stop);
        let thread = thread::spawn(move || {
            while !stopping.load(Ordering::Relaxed) {
                let (mut stream, _) = match listener.accept() {
                    Ok(value) => value,
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(1));
                        continue;
                    }
                    Err(error) => panic!("accept: {error}"),
                };
                if stopping.load(Ordering::Relaxed) {
                    break;
                }
                stream
                    .set_read_timeout(Some(Duration::from_secs(2)))
                    .unwrap();
                let request = read_http_request(&mut stream);
                if let Some((status, body)) = handler(&request) {
                    let _ = write!(
                        stream,
                        "HTTP/1.1 {status} Mock\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                }
            }
        });
        Self {
            url: format!("http://{address}").parse().unwrap(),
            stop,
            thread: Some(thread),
        }
    }

    fn healthy(fixture: Arc<NetworkFixture>) -> Self {
        Self::new(move |request| Some(primary_response(request, &fixture)))
    }
}

impl Drop for MockRpc {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        let _ = TcpStream::connect(("127.0.0.1", self.url.port().unwrap()));
        let result = self.thread.take().unwrap().join();
        if !thread::panicking() {
            result.unwrap();
        }
    }
}

fn domain() -> StateDomain {
    StateDomain {
        chain_id: 1,
        contract_address: format!("0x{}", "11".repeat(20)),
        ethereum_signer_address: format!("0x{}", "22".repeat(20)),
    }
}

fn configuration(primary: &MockRpc, relays: &[&MockRpc]) -> Config {
    let mut config: Config = toml::from_str(include_str!("../../../config/example.toml")).unwrap();
    config.monero.daemon_url = primary.url.clone();
    config.monero.rebroadcast_daemon_urls = relays.iter().map(|rpc| rpc.url.clone()).collect();
    config
}

#[tokio::test]
async fn transaction_paths_use_background_results_without_suitability_probes() {
    let fixture = Arc::new(network_fixture());
    let advanced = Arc::new(AtomicBool::new(false));
    let block_reads = Arc::new(AtomicUsize::new(0));
    let provider = || {
        let fixture = Arc::clone(&fixture);
        let advanced = Arc::clone(&advanced);
        let block_reads = Arc::clone(&block_reads);
        MockRpc::new(move |request| {
            let (path, body) = request_parts(request);
            if body["method"] == "get_block" {
                block_reads.fetch_add(1, Ordering::Relaxed);
                if advanced.load(Ordering::Relaxed) {
                    return Some(
                        json!({
                            "jsonrpc": "2.0", "id": body["id"],
                            "error": {"code": -1, "message": "block method unavailable"}
                        })
                        .to_string(),
                    );
                }
            }
            let mut response: Value =
                serde_json::from_str(&primary_response(request, &fixture)).unwrap();
            if path == "/get_info" && advanced.load(Ordering::Relaxed) {
                response["height"] = json!(fixture.payment_height + 6);
                response["top_block_hash"] = json!("aa".repeat(32));
            }
            Some(response.to_string())
        })
    };
    let primary = provider();
    let relay = provider();
    let config = configuration(&primary, &[&relay]);
    let dir = tempfile::tempdir().unwrap();
    let state = StateStore::initialize(&dir.path().join("state.json"), &domain()).unwrap();
    let daemon = MoneroDaemon::with_failover(&config.monero, &state).unwrap();
    assert!(daemon.ensure_suitable_for_new_bids().await.is_err());
    assert!(daemon.info().await.is_err());
    assert_eq!(block_reads.load(Ordering::Relaxed), 0);
    daemon.refresh_suitability().await.unwrap();
    assert_eq!(block_reads.load(Ordering::Relaxed), 2);

    // Advancing beyond the cached-height skew bound must not repeat the
    // capability probes; bid admission and wallet selection only read the results.
    advanced.store(true, Ordering::Relaxed);
    for _ in 0..2 {
        assert_eq!(
            daemon.info().await.unwrap().height,
            fixture.payment_height + 6
        );
    }
    daemon.ensure_suitable_for_new_bids().await.unwrap();
    daemon.wallet_endpoint().await.unwrap();
    assert_eq!(block_reads.load(Ordering::Relaxed), 2);
    state
        .session()
        .unwrap()
        .state
        .ensure_new_bid_allowed()
        .unwrap();

    // The periodic task bypasses that cache and detects the lost capability.
    assert!(daemon.refresh_suitability().await.is_err());
    assert_eq!(block_reads.load(Ordering::Relaxed), 4);
    assert!(state.session().unwrap().state.monero_rpc_halted());
}

#[tokio::test]
async fn recovery_skips_relay_that_falls_behind_after_qualification() {
    let fixture = Arc::new(network_fixture());
    let advanced = Arc::new(AtomicBool::new(false));
    let failed = Arc::new(AtomicBool::new(false));
    let block_reads = Arc::new(AtomicUsize::new(0));
    let provider = |index: usize| {
        let fixture = Arc::clone(&fixture);
        let advanced = Arc::clone(&advanced);
        let failed = Arc::clone(&failed);
        let block_reads = Arc::clone(&block_reads);
        MockRpc::new(move |request| {
            if index == 0 && failed.load(Ordering::Relaxed) {
                return None;
            }
            let (path, body) = request_parts(request);
            if body["method"] == "get_block" {
                block_reads.fetch_add(1, Ordering::Relaxed);
            }
            let mut response: Value =
                serde_json::from_str(&primary_response(request, &fixture)).unwrap();
            if path == "/get_info" && index != 1 && advanced.load(Ordering::Relaxed) {
                response["height"] = json!(fixture.payment_height + 6);
            }
            Some(response.to_string())
        })
    };
    let primary = provider(0);
    let stale = provider(1);
    let current = provider(2);
    let config = configuration(&primary, &[&stale, &current]);
    let dir = tempfile::tempdir().unwrap();
    let state = StateStore::initialize(&dir.path().join("state.json"), &domain()).unwrap();
    let daemon = MoneroDaemon::with_failover(&config.monero, &state).unwrap();
    daemon.refresh_suitability().await.unwrap();
    advanced.store(true, Ordering::Relaxed);
    assert_eq!(
        daemon.info().await.unwrap().height,
        fixture.payment_height + 6
    );

    failed.store(true, Ordering::Relaxed);
    assert_eq!(
        daemon.info().await.unwrap().height,
        fixture.payment_height + 6
    );
    assert_eq!(daemon.wallet_endpoint().await.unwrap().0, current.url);
    assert!(state.session().unwrap().state.monero_rpc_halted());
    // Reject the stale response using data already requested, without full probes.
    assert_eq!(block_reads.load(Ordering::Relaxed), 3);
}

#[tokio::test]
async fn height_disagreement_invalidates_early_qualification_results() {
    for stale_primary in [true, false] {
        let fixture = Arc::new(network_fixture());
        let current_fixture = Arc::new(network_fixture_at_height(fixture.payment_height + 5));
        let stale = MockRpc::healthy(Arc::clone(&fixture));
        let down = MockRpc::new(|_| None);
        let (release, wait) = std::sync::mpsc::channel();
        let current = MockRpc::new({
            let fixture = Arc::clone(&current_fixture);
            let pending_release = Mutex::new(Some(wait));
            move |request| {
                if let Some(wait) = pending_release.lock().unwrap().take() {
                    wait.recv_timeout(Duration::from_secs(5)).unwrap();
                }
                Some(primary_response(request, &fixture))
            }
        });
        let config = if stale_primary {
            configuration(&stale, &[&current])
        } else {
            // An outright primary error must not skip the final comparison
            // between successful recovery relays in the same batch.
            configuration(&down, &[&stale, &current])
        };
        let dir = tempfile::tempdir().unwrap();
        let state = StateStore::initialize(&dir.path().join("state.json"), &domain()).unwrap();
        let daemon = MoneroDaemon::with_failover(&config.monero, &state).unwrap();
        let refresh = tokio::spawn({
            let daemon = daemon.clone();
            async move { daemon.refresh_suitability().await }
        });
        // Let the lower provider finish and publish first, so success cannot
        // depend on the order in which the parallel probes finish.
        let selected = tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                if let Ok((url, _)) = daemon.wallet_endpoint().await {
                    break url;
                }
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
        .await
        .unwrap();
        assert_eq!(selected, stale.url);
        release.send(()).unwrap();
        assert!(refresh.await.unwrap().is_err());
        assert!(daemon.ensure_suitable_for_new_bids().await.is_err());
        assert!(state.session().unwrap().state.monero_rpc_halted());
        assert_eq!(daemon.wallet_endpoint().await.unwrap().0, current.url);
        assert_eq!(
            daemon.info().await.unwrap().height,
            current_fixture.payment_height + 1
        );
    }
}

#[tokio::test]
async fn transient_scheduled_failure_preserves_recovery_but_capability_loss_does_not() {
    let fixture = Arc::new(network_fixture());
    let transport_down = Arc::new(AtomicBool::new(false));
    let pow_missing = Arc::new(AtomicBool::new(false));
    let block_reads = Arc::new(AtomicUsize::new(0));
    let primary = MockRpc::new(|_| None);
    let provider = |transport_failure: bool| {
        let fixture = Arc::clone(&fixture);
        let transport_down = Arc::clone(&transport_down);
        let pow_missing = Arc::clone(&pow_missing);
        let block_reads = Arc::clone(&block_reads);
        MockRpc::new(move |request| {
            if transport_failure && transport_down.load(Ordering::Relaxed) {
                return None;
            }
            let (_, body) = request_parts(request);
            let mut response: Value =
                serde_json::from_str(&primary_response(request, &fixture)).unwrap();
            if body["method"] == "get_block" {
                block_reads.fetch_add(1, Ordering::Relaxed);
                if !transport_failure && pow_missing.load(Ordering::Relaxed) {
                    response["result"]["block_header"]["pow_hash"] = json!("");
                }
            }
            Some(response.to_string())
        })
    };
    let transient = provider(true);
    let incapable = provider(false);
    let config = configuration(&primary, &[&transient, &incapable]);
    let dir = tempfile::tempdir().unwrap();
    let state = StateStore::initialize(&dir.path().join("state.json"), &domain()).unwrap();
    let daemon = MoneroDaemon::with_failover(&config.monero, &state).unwrap();
    assert!(daemon.refresh_suitability().await.is_err());
    assert_eq!(daemon.wallet_endpoint().await.unwrap().0, transient.url);

    transport_down.store(true, Ordering::Relaxed);
    pow_missing.store(true, Ordering::Relaxed);
    assert!(daemon.refresh_suitability().await.is_err());
    assert!(daemon.info().await.is_err());
    transport_down.store(false, Ordering::Relaxed);
    pow_missing.store(false, Ordering::Relaxed);
    // A brief transport outage must not strand an existing payment until the
    // 15-minute capability timer. Let the normal 30-second cooldown elapse.
    tokio::time::sleep(Duration::from_secs(31)).await;
    assert_eq!(
        daemon.info().await.unwrap().height,
        fixture.payment_height + 1
    );
    assert_eq!(daemon.wallet_endpoint().await.unwrap().0, transient.url);
    assert!(daemon.ensure_suitable_for_new_bids().await.is_err());
    assert!(state.session().unwrap().state.monero_rpc_halted());

    // The other provider really lost a required capability. It must remain
    // ineligible after cooldown until a full scheduled check passes again.
    transport_down.store(true, Ordering::Relaxed);
    assert!(daemon.info().await.is_err());
    assert_eq!(block_reads.load(Ordering::Relaxed), 3);
}

#[tokio::test]
async fn http_outage_during_scheduled_check_does_not_revoke_verified_capabilities() {
    let fixture = Arc::new(network_fixture());
    let down = Arc::new(AtomicBool::new(false));
    let primary = MockRpc::new(|_| None);
    let relay = MockRpc::with_status({
        let fixture = Arc::clone(&fixture);
        let down = Arc::clone(&down);
        move |request| {
            Some(if down.load(Ordering::Relaxed) {
                (503, "temporarily unavailable".to_owned())
            } else {
                (200, primary_response(request, &fixture))
            })
        }
    });
    let config = configuration(&primary, &[&relay]);
    let dir = tempfile::tempdir().unwrap();
    let state = StateStore::initialize(&dir.path().join("state.json"), &domain()).unwrap();
    let daemon = MoneroDaemon::with_failover(&config.monero, &state).unwrap();
    assert!(daemon.refresh_suitability().await.is_err());
    daemon.info().await.unwrap();
    down.store(true, Ordering::Relaxed);
    assert!(daemon.refresh_suitability().await.is_err());
    assert!(daemon.info().await.is_err());
    down.store(false, Ordering::Relaxed);
    tokio::time::sleep(Duration::from_secs(31)).await;
    assert_eq!(
        daemon.info().await.unwrap().height,
        fixture.payment_height + 1
    );
    assert!(state.session().unwrap().state.monero_rpc_halted());
}

#[tokio::test]
async fn in_flight_suitability_cannot_erase_a_newer_rpc_failure() {
    let fixture = Arc::new(network_fixture());
    let armed = Arc::new(AtomicBool::new(false));
    let block_down = Arc::new(AtomicBool::new(false));
    let (entered, wait_entered) = tokio::sync::oneshot::channel();
    let (release, wait_release) = std::sync::mpsc::channel();
    let primary = MockRpc::new(|_| None);
    let relay = MockRpc::new({
        let fixture = Arc::clone(&fixture);
        let armed = Arc::clone(&armed);
        let block_down = Arc::clone(&block_down);
        let entered = Mutex::new(Some(entered));
        move |request| {
            let (_, body) = request_parts(request);
            if body["method"] == "get_block" && block_down.load(Ordering::Relaxed) {
                return None;
            }
            if armed.load(Ordering::Relaxed)
                && body["method"] == "get_block_header_by_height"
                && body["params"]["height"] == fixture.seed_height
                && let Some(entered) = entered.lock().unwrap().take()
            {
                block_down.store(true, Ordering::Relaxed);
                entered.send(()).unwrap();
                wait_release.recv_timeout(Duration::from_secs(5)).unwrap();
            }
            Some(primary_response(request, &fixture))
        }
    });
    let backup = MockRpc::healthy(Arc::clone(&fixture));
    let config = configuration(&primary, &[&relay, &backup]);
    let dir = tempfile::tempdir().unwrap();
    let state = StateStore::initialize(&dir.path().join("state.json"), &domain()).unwrap();
    let daemon = MoneroDaemon::with_failover(&config.monero, &state).unwrap();
    assert!(daemon.refresh_suitability().await.is_err());
    let pinned = daemon
        .with_endpoint(|endpoint| async move { Ok(endpoint) })
        .await
        .unwrap();
    armed.store(true, Ordering::Relaxed);
    let refresh = tokio::spawn({
        let daemon = daemon.clone();
        async move { daemon.refresh_suitability().await }
    });
    wait_entered.await.unwrap();
    // Queue a normal block read behind the paused seed request, ahead of the
    // probe's remaining transaction reads. This fails after its block probe
    // passed, so the later probe completion must preserve the newer failure.
    let failed_read = pinned.block(fixture.payment_height, true);
    tokio::pin!(failed_read);
    tokio::select! {
        biased;
        _ = &mut failed_read => panic!("block request bypassed the paused endpoint"),
        () = tokio::task::yield_now() => {}
    }
    release.send(()).unwrap();
    assert!(failed_read.await.is_err());
    assert!(refresh.await.unwrap().is_err());
    assert_eq!(daemon.wallet_endpoint().await.unwrap().0, backup.url);
}

#[tokio::test]
async fn recovered_primary_finishes_commitments_when_relays_are_down_without_resuming_bids() {
    let fixture = Arc::new(network_fixture());
    let primary_down = Arc::new(AtomicBool::new(false));
    let relay_down = Arc::new(AtomicBool::new(false));
    let block_reads = Arc::new(AtomicUsize::new(0));
    let provider = |down: Arc<AtomicBool>| {
        let fixture = Arc::clone(&fixture);
        let block_reads = Arc::clone(&block_reads);
        MockRpc::new(move |request| {
            if down.load(Ordering::Relaxed) {
                return None;
            }
            let (_, body) = request_parts(request);
            if body["method"] == "get_block" {
                block_reads.fetch_add(1, Ordering::Relaxed);
            }
            Some(primary_response(request, &fixture))
        })
    };
    let primary = provider(Arc::clone(&primary_down));
    let relay = provider(Arc::clone(&relay_down));
    let config = configuration(&primary, &[&relay]);
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("state.json");
    let state = StateStore::initialize(&path, &domain()).unwrap();
    let daemon = MoneroDaemon::with_failover(&config.monero, &state).unwrap();
    daemon.refresh_suitability().await.unwrap();
    primary_down.store(true, Ordering::Relaxed);
    // Ordinary primary failure still rolls over immediately while a relay works.
    assert_eq!(
        daemon.info().await.unwrap().height,
        fixture.payment_height + 1
    );
    assert_eq!(daemon.wallet_endpoint().await.unwrap().0, relay.url);
    relay_down.store(true, Ordering::Relaxed);
    assert!(daemon.info().await.is_err());
    assert!(state.session().unwrap().state.monero_rpc_halted());

    primary_down.store(false, Ordering::Relaxed);
    tokio::time::sleep(Duration::from_secs(31)).await;
    assert_eq!(
        daemon.info().await.unwrap().height,
        fixture.payment_height + 1
    );
    assert_eq!(daemon.wallet_endpoint().await.unwrap().0, primary.url);
    assert_eq!(block_reads.load(Ordering::Relaxed), 2);
    assert!(daemon.ensure_suitable_for_new_bids().await.is_err());
    assert!(
        state
            .session()
            .unwrap()
            .state
            .ensure_new_bid_allowed()
            .is_err()
    );

    let calls = Arc::new(Mutex::new(Vec::new()));
    let wallet_rpc = MockRpc::new({
        let fixture = Arc::clone(&fixture);
        let primary_url = primary.url.to_string();
        let calls = Arc::clone(&calls);
        move |request| {
            let (_, body) = request_parts(request);
            let method = body["method"].as_str().unwrap();
            calls.lock().unwrap().push(method.to_owned());
            let result = match method {
                "set_daemon" => {
                    assert_eq!(body["params"]["address"], primary_url);
                    json!({})
                }
                "relay_tx" => {
                    assert_eq!(body["params"]["hex"], "aabb");
                    json!({"tx_hash": fixture.payment_txid_hex})
                }
                other => panic!("unexpected wallet method {other}"),
            };
            Some(json_rpc_result(&body, result))
        }
    });
    let wallet = MoneroWallet::new(wallet_rpc.url.clone(), None)
        .unwrap()
        .with_daemon(daemon.clone());
    assert_eq!(
        wallet.relay_transfer("aabb").await.unwrap(),
        fixture.payment_txid_hex
    );
    let Err(error) = wallet
        .prepare_transfer(&crate::rpc::TransferRequest {
            address: "must-not-be-sent",
            amount: 1,
            priority: 2,
        })
        .await
    else {
        panic!("new payment construction must remain halted");
    };
    assert!(error.to_string().contains("PRIMARY MONERO RPC FAILURE"));
    assert_eq!(*calls.lock().unwrap(), ["set_daemon", "relay_tx"]);

    let witness = daemon
        .with_endpoint(|endpoint| {
            let fixture = Arc::clone(&fixture);
            async move {
                WitnessBuilder::new(&endpoint)
                    .build(
                        fixture.statement.clone(),
                        fixture.payment_txid,
                        &fixture.proof_text,
                    )
                    .await
            }
        })
        .await
        .unwrap();
    assert_eq!(witness.public_values.txid, fixture.payment_txid);
    assert!(state.session().unwrap().state.monero_rpc_halted());

    drop(wallet);
    drop(daemon);
    drop(state);
    let state = StateStore::open(&path, &domain()).unwrap();
    let daemon = MoneroDaemon::with_failover(&config.monero, &state).unwrap();
    // Startup still refreshes recovery eligibility, including a returned primary,
    // without acknowledging the durable halt or requiring every relay to work.
    assert!(daemon.refresh_suitability().await.is_err());
    assert_eq!(
        daemon.info().await.unwrap().height,
        fixture.payment_height + 1
    );
    assert!(state.session().unwrap().state.monero_rpc_halted());
    assert!(
        state
            .session()
            .unwrap()
            .state
            .ensure_new_bid_allowed()
            .is_err()
    );
}

#[tokio::test]
async fn suitability_checks_actual_block_miner_pruned_transaction_and_pow() {
    for broken in [
        "pow_missing",
        "pow_malformed",
        "block",
        "miner",
        "pruned",
        "seed",
    ] {
        let fixture = Arc::new(network_fixture());
        let primary = MockRpc::new({
            let fixture = Arc::clone(&fixture);
            move |request| {
                let (path, body) = request_parts(request);
                let mut response: Value =
                    serde_json::from_str(&primary_response(request, &fixture)).unwrap();
                if body["method"] == "get_block" {
                    match broken {
                        "pow_missing" => {
                            response["result"]["block_header"]["pow_hash"] = json!("");
                        }
                        "pow_malformed" => {
                            response["result"]["block_header"]["pow_hash"] = json!("abcd");
                        }
                        "block" => {
                            response["result"]["block_header"]["hash"] = json!("ab".repeat(32));
                        }
                        _ => {}
                    }
                }
                if path == "/get_transactions" {
                    let miner = body["txs_hashes"][0] == hex::encode(fixture.miner_txid);
                    if (broken == "miner" && miner) || (broken == "pruned" && !miner) {
                        response["txs"][0]["pruned_as_hex"] = json!("020000");
                    }
                }
                if broken == "seed"
                    && body["method"] == "get_block_header_by_height"
                    && body["params"]["height"] == fixture.seed_height
                {
                    response["result"]["block_header"]["hash"] = json!("");
                }
                Some(response.to_string())
            }
        });
        let relay = MockRpc::healthy(fixture);
        let config = configuration(&primary, &[&relay]);
        let dir = tempfile::tempdir().unwrap();
        let state = StateStore::initialize(&dir.path().join("state.json"), &domain()).unwrap();
        let daemon = MoneroDaemon::with_failover(&config.monero, &state).unwrap();
        assert!(
            daemon.refresh_suitability().await.is_err(),
            "accepted {broken}"
        );
        assert!(state.session().unwrap().state.monero_rpc_halted());
        assert!(
            state
                .session()
                .unwrap()
                .state
                .ensure_new_bid_allowed()
                .is_err()
        );
    }
}

#[tokio::test]
async fn fast_relay_failure_cannot_cancel_primary_failure_detection() {
    let primary = MockRpc::new(|_| {
        thread::sleep(Duration::from_millis(50));
        None
    });
    let relay = MockRpc::new(|_| None);
    let config = configuration(&primary, &[&relay]);
    let dir = tempfile::tempdir().unwrap();
    let state = StateStore::initialize(&dir.path().join("state.json"), &domain()).unwrap();
    let daemon = MoneroDaemon::with_failover(&config.monero, &state).unwrap();
    assert!(daemon.refresh_suitability().await.is_err());
    assert!(state.session().unwrap().state.monero_rpc_halted());
    assert!(daemon.info().await.is_err());
    assert!(
        state
            .session()
            .unwrap()
            .state
            .ensure_new_bid_allowed()
            .is_err()
    );
}

#[tokio::test]
async fn ordinary_work_wait_does_not_fail_over_or_latch_primary_failure() {
    let fixture = Arc::new(network_fixture());
    let primary = MockRpc::healthy(Arc::clone(&fixture));
    let relay = MockRpc::healthy(fixture);
    let config = configuration(&primary, &[&relay]);
    let dir = tempfile::tempdir().unwrap();
    let state = StateStore::initialize(&dir.path().join("state.json"), &domain()).unwrap();
    let daemon = MoneroDaemon::with_failover(&config.monero, &state).unwrap();
    daemon.refresh_suitability().await.unwrap();
    let attempts = AtomicUsize::new(0);
    let result: Result<()> = daemon
        .with_endpoint(|_| {
            attempts.fetch_add(1, Ordering::Relaxed);
            async {
                Err(QualifyingWorkPending {
                    current_tip: 100,
                    maximum_height: 164,
                }
                .into())
            }
        })
        .await;
    assert!(
        result
            .unwrap_err()
            .downcast_ref::<QualifyingWorkPending>()
            .is_some()
    );
    assert_eq!(attempts.load(Ordering::Relaxed), 1);
    state
        .session()
        .unwrap()
        .state
        .ensure_new_bid_allowed()
        .unwrap();
}

#[tokio::test]
async fn primary_outage_recovers_reads_but_halt_survives_restart_and_return_of_primary() {
    let fixture = Arc::new(network_fixture());
    let failed = Arc::new(AtomicBool::new(false));
    let primary = MockRpc::new({
        let fixture = Arc::clone(&fixture);
        let failed = Arc::clone(&failed);
        move |request| {
            if failed.load(Ordering::Relaxed) {
                None
            } else {
                Some(primary_response(request, &fixture))
            }
        }
    });
    let relay = MockRpc::healthy(Arc::clone(&fixture));
    let config = configuration(&primary, &[&relay]);
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("state.json");
    let state = StateStore::initialize(&path, &domain()).unwrap();
    let daemon = MoneroDaemon::with_failover(&config.monero, &state).unwrap();
    daemon.refresh_suitability().await.unwrap();
    failed.store(true, Ordering::Relaxed);
    assert_eq!(
        daemon.info().await.unwrap().height,
        fixture.payment_height + 1
    );
    assert!(state.session().unwrap().state.monero_rpc_halted());
    failed.store(false, Ordering::Relaxed);
    assert!(daemon.ensure_suitable_for_new_bids().await.is_err());
    drop(daemon);
    drop(state);
    let state = StateStore::open(&path, &domain()).unwrap();
    let daemon = MoneroDaemon::with_failover(&config.monero, &state).unwrap();
    daemon.refresh_suitability().await.unwrap();
    assert!(daemon.ensure_suitable_for_new_bids().await.is_err());
    daemon.info().await.unwrap();
    let report = crate::workflow::status(&state, [0; 32]).unwrap();
    assert!(report.new_bidding_halted_for_monero_rpc_failure);
    assert!(!report.known);
    daemon.acknowledge_primary_failure().await.unwrap();
    assert!(
        state
            .session()
            .unwrap()
            .state
            .ensure_new_bid_allowed()
            .is_ok()
    );
    assert!(
        state
            .session()
            .unwrap()
            .state
            .monero_rpc_failure
            .as_ref()
            .unwrap()
            .acknowledged_at_unix_seconds
            .is_some()
    );
    // A later incident is a new latch; acknowledgement is not a permanent bypass.
    failed.store(true, Ordering::Relaxed);
    daemon.info().await.unwrap();
    assert!(state.session().unwrap().state.monero_rpc_halted());
}

#[tokio::test]
async fn witness_restarts_on_one_qualified_relay_after_primary_fails_mid_read() {
    let fixture = Arc::new(network_fixture());
    let break_block = Arc::new(AtomicBool::new(false));
    let primary_transactions = Arc::new(AtomicUsize::new(0));
    let relay_transactions = Arc::new(AtomicUsize::new(0));
    let primary = MockRpc::new({
        let fixture = Arc::clone(&fixture);
        let broken = Arc::clone(&break_block);
        let transactions = Arc::clone(&primary_transactions);
        move |request| {
            let (path, body) = request_parts(request);
            if path == "/get_transactions" && body["txs_hashes"][0] == fixture.payment_txid_hex {
                transactions.fetch_add(1, Ordering::Relaxed);
            }
            if broken.load(Ordering::Relaxed) && body["method"] == "get_block" {
                return None;
            }
            Some(primary_response(request, &fixture))
        }
    });
    let relay = MockRpc::new({
        let fixture = Arc::clone(&fixture);
        let transactions = Arc::clone(&relay_transactions);
        move |request| {
            let (path, body) = request_parts(request);
            if path == "/get_transactions" && body["txs_hashes"][0] == fixture.payment_txid_hex {
                transactions.fetch_add(1, Ordering::Relaxed);
            }
            Some(primary_response(request, &fixture))
        }
    });
    let config = configuration(&primary, &[&relay]);
    let dir = tempfile::tempdir().unwrap();
    let state = StateStore::initialize(&dir.path().join("state.json"), &domain()).unwrap();
    let daemon = MoneroDaemon::with_failover(&config.monero, &state).unwrap();
    daemon.refresh_suitability().await.unwrap();
    let primary_before = primary_transactions.load(Ordering::Relaxed);
    let relay_before = relay_transactions.load(Ordering::Relaxed);
    break_block.store(true, Ordering::Relaxed);
    let prepared = daemon
        .with_endpoint(|endpoint| {
            let fixture = Arc::clone(&fixture);
            async move {
                WitnessBuilder::new(&endpoint)
                    .build(
                        fixture.statement.clone(),
                        fixture.payment_txid,
                        &fixture.proof_text,
                    )
                    .await
            }
        })
        .await
        .unwrap();
    assert_eq!(prepared.public_values.txid, fixture.payment_txid);
    assert_eq!(prepared.payment_block_hash, fixture.block_hash);
    assert_eq!(prepared.public_values.statement, fixture.statement);
    assert_eq!(
        primary_transactions.load(Ordering::Relaxed),
        primary_before + 1
    );
    assert_eq!(relay_transactions.load(Ordering::Relaxed), relay_before + 1);
    assert!(state.session().unwrap().state.monero_rpc_halted());
    // Ordinary proof/witness progress cannot clear the sticky admission halt.
    state.session().unwrap().save().unwrap();
    assert!(
        state
            .session()
            .unwrap()
            .state
            .ensure_new_bid_allowed()
            .is_err()
    );
}

#[tokio::test]
async fn recovery_skips_reachable_but_incapable_relay_and_acknowledgement_requires_primary() {
    let fixture = Arc::new(network_fixture());
    let primary = MockRpc::new(|_| None);
    let incapable = MockRpc::new({
        let fixture = Arc::clone(&fixture);
        move |request| {
            let mut response: Value =
                serde_json::from_str(&primary_response(request, &fixture)).unwrap();
            if response["result"]["block_header"].is_object() {
                response["result"]["block_header"]["pow_hash"] = json!("");
            }
            Some(response.to_string())
        }
    });
    let capable = MockRpc::healthy(Arc::clone(&fixture));
    let config = configuration(&primary, &[&incapable, &capable]);
    let dir = tempfile::tempdir().unwrap();
    let state = StateStore::initialize(&dir.path().join("state.json"), &domain()).unwrap();
    let daemon = MoneroDaemon::with_failover(&config.monero, &state).unwrap();
    assert!(daemon.refresh_suitability().await.is_err());
    assert_eq!(
        daemon.info().await.unwrap().height,
        fixture.payment_height + 1
    );
    assert_eq!(daemon.wallet_endpoint().await.unwrap().0, capable.url);
    assert!(daemon.acknowledge_primary_failure().await.is_err());
    assert!(state.session().unwrap().state.monero_rpc_halted());
}

#[tokio::test]
async fn broadcast_failure_returns_to_workflow_before_retry_on_relay() {
    let fixture = Arc::new(network_fixture());
    let sends = Arc::new(Mutex::new([0; 2]));
    let provider = |index: usize| {
        let fixture = Arc::clone(&fixture);
        let sends = Arc::clone(&sends);
        MockRpc::new(move |request| {
            let (path, body) = request_parts(request);
            if path == "/send_raw_transaction" {
                assert_eq!(body["tx_as_hex"], "aabb");
                sends.lock().unwrap()[index] += 1;
                if index == 0 {
                    None
                } else {
                    Some(json!({"status": "OK"}).to_string())
                }
            } else {
                Some(primary_response(request, &fixture))
            }
        })
    };
    let primary = provider(0);
    let relay = provider(1);
    let config = configuration(&primary, &[&relay]);
    let dir = tempfile::tempdir().unwrap();
    let state = StateStore::initialize(&dir.path().join("state.json"), &domain()).unwrap();
    let daemon = MoneroDaemon::with_failover(&config.monero, &state).unwrap();
    daemon.refresh_suitability().await.unwrap();
    assert!(daemon.send_raw_transaction("aabb").await.is_err());
    assert_eq!(*sends.lock().unwrap(), [1, 0]);
    assert!(state.session().unwrap().state.monero_rpc_halted());
    // A new workflow attempt can now enforce its deadline before this call.
    daemon.send_raw_transaction("aabb").await.unwrap();
    assert_eq!(*sends.lock().unwrap(), [1, 1]);
}

#[tokio::test]
async fn wallet_daemon_selection_precedes_the_final_payment_deadline_check() {
    use crate::workflow::ensure_before_settlement_deadline;
    use alloy::primitives::U256;

    let fixture = Arc::new(network_fixture());
    let primary = MockRpc::healthy(Arc::clone(&fixture));
    let relay = MockRpc::healthy(Arc::clone(&fixture));
    let config = configuration(&primary, &[&relay]);
    let dir = tempfile::tempdir().unwrap();
    let state = StateStore::initialize(&dir.path().join("state.json"), &domain()).unwrap();
    let daemon = MoneroDaemon::with_failover(&config.monero, &state).unwrap();
    daemon.refresh_suitability().await.unwrap();

    let clock = Arc::new(AtomicUsize::new(99));
    let expire_during_selection = Arc::new(AtomicBool::new(true));
    let calls = Arc::new(Mutex::new(Vec::new()));
    let wallet_rpc = MockRpc::new({
        let fixture = Arc::clone(&fixture);
        let clock = Arc::clone(&clock);
        let expire = Arc::clone(&expire_during_selection);
        let calls = Arc::clone(&calls);
        move |request| {
            let (_, body) = request_parts(request);
            let method = body["method"].as_str().unwrap();
            calls.lock().unwrap().push(method.to_owned());
            let result = match method {
                "set_daemon" => {
                    if expire.load(Ordering::Relaxed) {
                        clock.store(100, Ordering::Relaxed);
                    }
                    json!({})
                }
                "relay_tx" => {
                    assert!(
                        clock.load(Ordering::Relaxed) < 100,
                        "payment relayed after deadline"
                    );
                    assert_eq!(body["params"]["hex"], "aabb");
                    json!({"tx_hash": fixture.payment_txid_hex})
                }
                other => panic!("unexpected wallet method {other}"),
            };
            Some(json_rpc_result(&body, result))
        }
    });
    let wallet = MoneroWallet::new(wallet_rpc.url.clone(), None)
        .unwrap()
        .with_daemon(daemon);
    let expired: Result<String> = async {
        let prepared = wallet.prepare_relay().await?;
        ensure_before_settlement_deadline(
            U256::from(100),
            clock.load(Ordering::Relaxed) as u64,
            "relay",
        )?;
        prepared.send("aabb").await
    }
    .await;
    assert!(
        expired
            .unwrap_err()
            .to_string()
            .contains("settlement deadline")
    );
    assert_eq!(*calls.lock().unwrap(), ["set_daemon"]);
    assert!(!state.session().unwrap().state.monero_rpc_halted());

    expire_during_selection.store(false, Ordering::Relaxed);
    clock.store(99, Ordering::Relaxed);
    let prepared = wallet.prepare_relay().await.unwrap();
    ensure_before_settlement_deadline(
        U256::from(100),
        clock.load(Ordering::Relaxed) as u64,
        "relay",
    )
    .unwrap();
    // Any hidden selection after this final check would expire the payment.
    expire_during_selection.store(true, Ordering::Relaxed);
    assert_eq!(
        prepared.send("aabb").await.unwrap(),
        fixture.payment_txid_hex
    );
    assert_eq!(
        *calls.lock().unwrap(),
        ["set_daemon", "set_daemon", "relay_tx"]
    );
}

#[tokio::test]
async fn wallet_reapplies_fallback_after_restart_and_serializes_selection_with_exact_relay() {
    let fixture = Arc::new(network_fixture());
    let primary = MockRpc::new(|_| None);
    let relay = MockRpc::healthy(Arc::clone(&fixture));
    let config = configuration(&primary, &[&relay]);
    let dir = tempfile::tempdir().unwrap();
    let state = StateStore::initialize(&dir.path().join("state.json"), &domain()).unwrap();
    let daemon = MoneroDaemon::with_failover(&config.monero, &state).unwrap();
    assert!(daemon.refresh_suitability().await.is_err());
    daemon.info().await.unwrap();
    let selected = Arc::new(Mutex::new(String::new()));
    let calls = Arc::new(Mutex::new(Vec::new()));
    let wallet_rpc = MockRpc::new({
        let selected = Arc::clone(&selected);
        let calls = Arc::clone(&calls);
        let relay_url = relay.url.to_string();
        let fixture = Arc::clone(&fixture);
        move |request| {
            let (_, body) = request_parts(request);
            let method = body["method"].as_str().unwrap();
            calls.lock().unwrap().push(method.to_owned());
            let result = match method {
                "set_daemon" => {
                    assert_eq!(body["params"]["address"], relay_url);
                    assert_eq!(body["params"]["ssl_allow_any_cert"], false);
                    *selected.lock().unwrap() = relay_url.clone();
                    json!({})
                }
                "relay_tx" => {
                    assert_eq!(*selected.lock().unwrap(), relay_url);
                    assert_eq!(body["params"]["hex"], "aabb");
                    json!({"tx_hash": fixture.payment_txid_hex})
                }
                "get_height" => {
                    assert_eq!(*selected.lock().unwrap(), relay_url);
                    json!({"height": fixture.payment_height + 1})
                }
                other => panic!("unexpected wallet mutation: {other}"),
            };
            Some(json_rpc_result(&body, result))
        }
    });
    let wallet = MoneroWallet::new(wallet_rpc.url.clone(), None)
        .unwrap()
        .with_daemon(daemon);
    wallet.height().await.unwrap();
    // Simulate a wallet restart reverting its daemon configuration.
    *selected.lock().unwrap() = primary.url.to_string();
    calls.lock().unwrap().clear();
    let (sent, height) = tokio::join!(wallet.relay_transfer("aabb"), wallet.height());
    assert_eq!(sent.unwrap(), fixture.payment_txid_hex);
    assert_eq!(height.unwrap(), fixture.payment_height + 1);
    // Recovery may resend exact metadata, but must never construct a fresh
    // payment or maintenance transaction through the selected relay.
    assert!(
        wallet
            .prepare_transfer(&crate::rpc::TransferRequest {
                address: "must-not-be-sent",
                amount: 1,
                priority: 2,
            })
            .await
            .is_err()
    );
    assert!(
        wallet
            .prepare_sweep_single(&crate::rpc::SweepSingleRequest {
                address: "must-not-be-sent",
                key_image: "must-not-be-sent",
                priority: 2,
            })
            .await
            .is_err()
    );
    let calls = calls.lock().unwrap();
    assert_eq!(calls.len(), 4);
    assert_eq!(calls[0], "set_daemon");
    assert_eq!(calls[2], "set_daemon");
    assert!(calls[1] != calls[3]);
    assert!(state.session().unwrap().state.monero_rpc_halted());
}
