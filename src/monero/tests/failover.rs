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
#[ignore = "requires monero-wallet-rpc, a system CA bundle and public HTTPS Monero nodes"]
async fn official_wallet_connects_to_verified_https_daemons() {
    use crate::rpc::HttpJsonClient;
    use std::process::{Child, Command, Stdio};

    struct WalletProcess(Child);
    impl Drop for WalletProcess {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
    let dir = tempfile::tempdir().unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    drop(listener);
    let mut process = WalletProcess(
        Command::new("monero-wallet-rpc")
            .args([
                "--wallet-dir",
                dir.path().to_str().unwrap(),
                "--no-initial-sync",
                "--daemon-address",
                "127.0.0.1:1",
                "--daemon-ssl",
                "disabled",
                "--rpc-bind-ip",
                "127.0.0.1",
                "--rpc-bind-port",
                &port.to_string(),
                "--disable-rpc-login",
                "--log-file",
                dir.path().join("rpc.log").to_str().unwrap(),
                "--log-level",
                "0",
            ])
            .current_dir(dir.path())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );
    let wallet_url: url::Url = format!("http://127.0.0.1:{port}").parse().unwrap();
    let rpc = HttpJsonClient::new(wallet_url.clone(), None).unwrap();
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            if rpc
                .json_rpc::<Value>("get_version", json!({}))
                .await
                .is_ok()
            {
                break;
            }
            assert!(
                process.0.try_wait().unwrap().is_none(),
                "isolated wallet RPC exited"
            );
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    })
    .await
    .unwrap();
    rpc.json_rpc::<Value>("auto_refresh", json!({"enable": false}))
        .await
        .unwrap();
    rpc.json_rpc::<Value>(
        "create_wallet",
        json!({
            "filename": "unfunded-review-wallet", "password": "", "language": "English"
        }),
    )
    .await
    .unwrap();

    let fixture = Arc::new(network_fixture());
    let primary = MockRpc::healthy(Arc::clone(&fixture));
    let relay = MockRpc::healthy(fixture);
    let config = configuration(&primary, &[&relay]);
    let state = StateStore::initialize(&dir.path().join("state.json"), &domain()).unwrap();
    let daemon = MoneroDaemon::with_failover(&config.monero, &state).unwrap();
    daemon.initialize_suitability().await.unwrap();
    let mut endpoint = daemon.pin().unwrap();
    let mut wallet = MoneroWallet::new(wallet_url, None).unwrap();
    let ca_copy = dir.path().join("public-ca-bundle.pem");
    std::fs::copy(&wallet.daemon_ca_file, &ca_copy).unwrap();
    wallet.daemon_ca_file = ca_copy.clone();
    let operation = crate::operation::acquire_monero_operation().await;
    for (index, address) in [
        "https://xmr-node.cakewallet.com:18081",
        "https://node.monerodevs.org:18089",
        "https://node.monerosafe.com",
    ]
    .into_iter()
    .enumerate()
    {
        // Qualification uses fixtures; wallet refresh must actually connect to each live node.
        endpoint.http = HttpJsonClient::new(address.parse().unwrap(), None).unwrap();
        let info: Value = endpoint.http.json_rpc("get_info", json!({})).await.unwrap();
        assert_eq!(info["mainnet"], true);
        let height = info["height"].as_u64().unwrap();
        if index == 0 {
            rpc.json_rpc::<Value>(
                "set_daemon",
                json!({
                    "address": address, "trusted": true, "ssl_support": "enabled",
                    "ssl_allow_any_cert": false, "ssl_ca_file": "",
                    "ssl_allowed_fingerprints": ["00".repeat(32)],
                }),
            )
            .await
            .unwrap();
            assert!(
                rpc.json_rpc::<Value>("refresh", json!({"start_height": height - 1}))
                    .await
                    .is_err(),
                "wallet accepted an incorrect certificate fingerprint"
            );
        }
        wallet.set_daemon(&endpoint, &operation).await.unwrap();
        rpc.json_rpc::<Value>("refresh", json!({"start_height": height - 1}))
            .await
            .unwrap();
        assert!(wallet.height().await.unwrap() >= height);
    }
    std::fs::write(ca_copy, "").unwrap();
    assert!(wallet.set_daemon(&endpoint, &operation).await.is_err());
    let balance: Value = rpc.json_rpc("get_balance", json!({})).await.unwrap();
    assert_eq!(balance["balance"], 0);
    assert!(!state.session().unwrap().state.monero_rpc_halted());
}

#[tokio::test]
async fn awarded_payment_retries_through_failed_relays_without_changing_the_payment() {
    exercise_awarded_payment_recovery(RelayScenario::Active).await;
}

#[tokio::test]
async fn awarded_payment_never_sends_after_deadline_expires_during_fallback_selection() {
    exercise_awarded_payment_recovery(RelayScenario::DeadlineOnFallback).await;
}

#[tokio::test]
async fn frozen_route_stops_the_first_wallet_relay_and_an_ambiguous_retry() {
    exercise_awarded_payment_recovery(RelayScenario::FrozenBeforeRelay).await;
    exercise_awarded_payment_recovery(RelayScenario::FreezeOnFallback).await;
}

#[tokio::test]
async fn raw_payment_rebroadcast_rechecks_the_route_before_each_daemon() {
    exercise_awarded_payment_recovery(RelayScenario::FrozenBeforeRawSend).await;
    exercise_awarded_payment_recovery(RelayScenario::FreezeAfterTrustedRawSend).await;
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum RelayScenario {
    Active,
    DeadlineOnFallback,
    FrozenBeforeRelay,
    FreezeOnFallback,
    FrozenBeforeRawSend,
    FreezeAfterTrustedRawSend,
}

async fn exercise_awarded_payment_recovery(scenario: RelayScenario) {
    use crate::{
        ProcessClients,
        ethereum::{
            Deployment, IEthXmrIntentSwap,
            tests::{receipt_recovery_contract, sp1_route_expectation},
        },
        pricing::PriceOracle,
        state::PaymentPhase,
        workflow::{
            confirm_payment, relay_payment,
            tests::{populate_payment_reservation, signed_bid, valid_payment_blob},
        },
    };
    use alloy::{
        primitives::{Address, B256, Bytes, U256},
        signers::local::PrivateKeySigner,
        sol_types::SolCall as _,
    };

    let fixture = Arc::new(network_fixture());
    let blob = valid_payment_blob();
    let txid = hex::encode(transaction_blob_id(&blob).unwrap());
    let clock = Arc::new(AtomicUsize::new(100));
    let freeze_height = match scenario {
        RelayScenario::Active | RelayScenario::DeadlineOnFallback => None,
        RelayScenario::FrozenBeforeRelay => Some(100),
        _ => Some(101),
    };
    let raw_sends = Arc::new(AtomicUsize::new(0));
    let provider = || {
        let fixture = Arc::clone(&fixture);
        let txid = txid.clone();
        let raw_sends = Arc::clone(&raw_sends);
        let clock = Arc::clone(&clock);
        MockRpc::new(move |request| {
            let (path, body) = request_parts(request);
            if path == "/get_transactions" && body["txs_hashes"][0] == txid {
                return Some(json!({"status": "OK", "txs": [], "missed_tx": [txid]}).to_string());
            }
            if path == "/send_raw_transaction" {
                raw_sends.fetch_add(1, Ordering::Relaxed);
                if scenario == RelayScenario::FreezeAfterTrustedRawSend {
                    clock.store(101, Ordering::Relaxed);
                }
                return Some(json!({"status": "OK", "untrusted": false}).to_string());
            }
            Some(primary_response(request, &fixture))
        })
    };
    let primary = provider();
    let relay = provider();
    let second_relay = provider();
    let config = configuration(&primary, &[&relay, &second_relay]);
    let signer: PrivateKeySigner = format!("0x{}", "01".repeat(32)).parse().unwrap();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("state.json");
    let domain = config.state_domain_for_signer(signer.address());
    let state = StateStore::initialize(&path, &domain).unwrap();
    let swap_id = [0x44; 32];
    let key = format!("0x{}", hex::encode(swap_id));
    let (bid_hash, bid_raw) = signed_bid(&config, &signer, swap_id, 42);
    let block_hash = |number: u64| B256::from(U256::from(number).to_be_bytes::<32>());
    {
        let mut session = state.session().unwrap();
        let record = session.state.record_mut(&key).unwrap();
        populate_payment_reservation(record);
        record.phase = PaymentPhase::Awarded;
        record.intent_deadline_timestamp = Some(1_000);
        record.bid_transaction_hash = Some(bid_hash);
        record.bid_raw_transaction = Some(bid_raw);
        record.bid_nonce_consumed = true;
        record.bid_broadcast_acknowledged = true;
        record.award_anchor_block_number = Some(10);
        record.award_anchor_block_hash = Some(format!("{:#x}", block_hash(10)));
        record.award_confirmation_block = Some(11);
        record.payment_txid = Some(format!("0x{txid}"));
        record.payment_tx_blob = Some(blob.clone());
        record.payment_input_key_images = transaction_blob_key_images(&blob).unwrap();
        session.save().unwrap();
    }
    let ethereum = MockRpc::new({
        let clock = Arc::clone(&clock);
        let winner = signer.address();
        move |request| {
            let (_, body) = request_parts(request);
            let result = match body["method"].as_str().unwrap() {
                "eth_getBlockByNumber" => {
                    let number = if body["params"][0] == "latest" {
                        clock.load(Ordering::Relaxed) as u64
                    } else {
                        u64::from_str_radix(
                            body["params"][0].as_str().unwrap().trim_start_matches("0x"),
                            16,
                        )
                        .unwrap()
                    };
                    json!({"number": format!("0x{number:x}"), "timestamp": format!("0x{number:x}"),
                        "hash": format!("{:#x}", block_hash(number)), "baseFeePerGas": "0x1"})
                }
                "eth_call"
                    if body["params"][0]["to"]
                        .as_str()
                        .is_some_and(|to| to.eq_ignore_ascii_case(crate::ETHEREUM_SP1_GATEWAY)) =>
                {
                    let head = clock.load(Ordering::Relaxed);
                    let frozen = freeze_height.is_some_and(|height| head >= height);
                    let route = sp1_route_expectation(
                        block_hash(head as u64),
                        Address::repeat_byte(0x33),
                        frozen,
                    );
                    assert_eq!(body["params"], route.params);
                    route.result
                }
                "eth_call" => json!(format!(
                    "0x{}",
                    hex::encode(IEthXmrIntentSwap::getSwapCall::abi_encode_returns(
                        &IEthXmrIntentSwap::LiveSwapData {
                            user: Address::repeat_byte(0x10),
                            recipientAddress: Bytes::from(vec![b'A'; 95]),
                            ethPrincipal: U256::from(1_000),
                            bestSolver: winner,
                            bestXmrAmount: 42,
                            minPaymentHeight: 1,
                            randomxDifficulty: 1,
                            auctionEndTimestamp: U256::from(10),
                            deadlineTimestamp: U256::from(1_000),
                        }
                    ))
                )),
                method => panic!("unexpected Ethereum method {method}"),
            };
            Some(json_rpc_result(&body, result))
        }
    });
    let sends = Arc::new(Mutex::new(Vec::new()));
    let wallet_rpc = MockRpc::new({
        let selected = Mutex::new(0usize);
        let urls = [
            primary.url.to_string(),
            relay.url.to_string(),
            second_relay.url.to_string(),
        ];
        let fixture = Arc::clone(&fixture);
        let sends = Arc::clone(&sends);
        let clock = Arc::clone(&clock);
        let txid = txid.clone();
        move |request| {
            let (_, body) = request_parts(request);
            let result = match body["method"].as_str().unwrap() {
                "set_daemon" => {
                    let index = urls
                        .iter()
                        .position(|url| body["params"]["address"] == *url)
                        .unwrap();
                    *selected.lock().unwrap() = index;
                    if index != 0 {
                        match scenario {
                            RelayScenario::DeadlineOnFallback => {
                                clock.store(1_000, Ordering::Relaxed)
                            }
                            RelayScenario::FreezeOnFallback => clock.store(101, Ordering::Relaxed),
                            _ => {}
                        }
                    }
                    json!({})
                }
                "get_address" => {
                    let address =
                        std::str::from_utf8(&fixture.statement.recipient_address).unwrap();
                    json!({"address": address, "addresses": [{"address": address, "address_index": 0}]})
                }
                "get_height" => json!({"height": fixture.payment_height + 1}),
                "relay_tx" => {
                    let index = *selected.lock().unwrap();
                    assert!(
                        clock.load(Ordering::Relaxed) < 1_000,
                        "send after settlement deadline"
                    );
                    assert_eq!(
                        body["params"]["hex"], "aabb",
                        "replacement payment metadata"
                    );
                    sends.lock().unwrap().push(index);
                    if index < 2 {
                        return Some(
                            json!({"jsonrpc": "2.0", "id": body["id"],
                            "error": {"code": -1, "message": "daemon submission failed"}})
                            .to_string(),
                        );
                    }
                    json!({"tx_hash": txid})
                }
                method => panic!("unexpected wallet method {method}"),
            };
            Some(json_rpc_result(&body, result))
        }
    });
    let mut clients = ProcessClients {
        ethereum: receipt_recovery_contract(
            ethereum.url.clone(),
            vec![],
            signer,
            config.ethereum.contract_address.parse().unwrap(),
        ),
        deployment: Deployment {
            verifier: Address::repeat_byte(0x33),
            program_vkey: B256::repeat_byte(0x44),
            bond_bps: 500,
            auction_seconds: 60,
            minimum_settlement_window_seconds: 7_200,
            maximum_settlement_window_seconds: 7_200,
            verifier_selector: crate::SP1_GROTH16_SELECTOR,
            minimum_gas_before_refund: U256::from(100_000),
        },
        monero: MoneroDaemon::with_failover(&config.monero, &state).unwrap(),
        monero_relays: config
            .monero
            .rebroadcast_daemon_urls
            .iter()
            .cloned()
            .map(|url| MoneroDaemon::new(url).unwrap())
            .collect(),
        wallet: MoneroWallet::new(wallet_rpc.url.clone(), None).unwrap(),
        prices: PriceOracle::new(&config.pricing).unwrap(),
    };
    clients.monero.initialize_suitability().await.unwrap();
    let error = relay_payment(&config, &clients, &state, swap_id)
        .await
        .unwrap_err();
    if scenario == RelayScenario::FrozenBeforeRelay {
        assert!(error.to_string().contains("frozen or missing"), "{error:#}");
        assert!(sends.lock().unwrap().is_empty());
        let session = state.session().unwrap();
        let record = session.state.record(&key).unwrap().unwrap();
        assert_eq!(record.phase, PaymentPhase::Awarded);
        assert_eq!(record.payment_relay_tip, None);
        return;
    }
    assert!(error.to_string().contains("payment absent"), "{error:#}");
    assert_eq!(*sends.lock().unwrap(), [0]);
    assert_eq!(clients.monero.pin().unwrap().url(), &relay.url);

    // A restart must preserve the halt and the immutable prepared transaction.
    let reopened = StateStore::open(&path, &domain).unwrap();
    assert!(
        reopened
            .session()
            .unwrap()
            .state
            .ensure_new_bid_allowed()
            .is_err()
    );
    clients.monero = MoneroDaemon::with_failover(&config.monero, &state).unwrap();
    clients.monero.initialize_suitability().await.unwrap();
    let result = relay_payment(&config, &clients, &state, swap_id).await;
    let blocked_on_fallback = matches!(
        scenario,
        RelayScenario::DeadlineOnFallback | RelayScenario::FreezeOnFallback
    );
    if blocked_on_fallback {
        let error = result.unwrap_err();
        let expected = if scenario == RelayScenario::DeadlineOnFallback {
            "settlement deadline"
        } else {
            "frozen or missing"
        };
        assert!(error.to_string().contains(expected), "{error:#}");
        assert_eq!(*sends.lock().unwrap(), [0]);
    } else {
        assert!(result.unwrap_err().to_string().contains("payment absent"));
        assert_eq!(clients.monero.pin().unwrap().url(), &second_relay.url);
        relay_payment(&config, &clients, &state, swap_id)
            .await
            .unwrap();
        assert_eq!(*sends.lock().unwrap(), [0, 1, 2]);
    }
    let reopened = StateStore::open(&path, &domain).unwrap();
    let session = reopened.session().unwrap();
    let record = session.state.record(&key).unwrap().unwrap();
    assert_eq!(
        record.phase,
        if blocked_on_fallback {
            PaymentPhase::Awarded
        } else {
            PaymentPhase::PaymentRelayed
        }
    );
    assert_eq!(
        record.payment_txid.as_deref(),
        Some(format!("0x{txid}").as_str())
    );
    assert_eq!(record.payment_tx_blob.as_deref(), Some(blob.as_str()));
    assert_eq!(record.payment_tx_metadata.as_deref(), Some("aabb"));
    assert_eq!(record.payment_relay_tip, Some(fixture.payment_height));
    assert!(record.payment_inputs_reserved);
    assert!(session.state.monero_rpc_halted());
    drop(session);

    if matches!(
        scenario,
        RelayScenario::FrozenBeforeRawSend | RelayScenario::FreezeAfterTrustedRawSend
    ) {
        // Model a still-missing payment whose original relay is now two Monero blocks old.
        let mut session = state.session().unwrap();
        session.state.record_mut(&key).unwrap().payment_relay_tip =
            Some(fixture.payment_height - crate::PAYMENT_REBROADCAST_DELAY_BLOCKS);
        session.save().unwrap();
        drop(session);
        if scenario == RelayScenario::FrozenBeforeRawSend {
            clock.store(101, Ordering::Relaxed);
        }
        let error = confirm_payment(&config, &clients, &state, swap_id)
            .await
            .unwrap_err();
        assert!(error.to_string().contains("frozen or missing"), "{error:#}");
        assert_eq!(
            raw_sends.load(Ordering::Relaxed),
            usize::from(scenario == RelayScenario::FreezeAfterTrustedRawSend)
        );
        let session = state.session().unwrap();
        let record = session.state.record(&key).unwrap().unwrap();
        assert_eq!(record.phase, PaymentPhase::PaymentRelayed);
        assert!(record.payment_rebroadcast_tip.is_none());
    }
}

#[tokio::test]
async fn fulfillment_recovers_an_ambiguous_wallet_send_from_the_relay() {
    for primary_failed in [false, true] {
        let fixture = Arc::new(network_fixture());
        let down = Arc::new(AtomicBool::new(false));
        let primary = MockRpc::new({
            let fixture = Arc::clone(&fixture);
            let down = Arc::clone(&down);
            move |request| {
                if down.load(Ordering::Relaxed) {
                    return None;
                }
                Some(primary_response(request, &fixture))
            }
        });
        let relay = MockRpc::healthy(Arc::clone(&fixture));
        let config = configuration(&primary, &[&relay]);
        let dir = tempfile::tempdir().unwrap();
        let state = StateStore::initialize(&dir.path().join("state.json"), &domain()).unwrap();
        let daemon = MoneroDaemon::with_failover(&config.monero, &state).unwrap();
        daemon.initialize_suitability().await.unwrap();
        down.store(primary_failed, Ordering::Relaxed);
        let sends = Arc::new(AtomicUsize::new(0));
        let wallet_rpc = MockRpc::new({
            let sends = Arc::clone(&sends);
            move |request| {
                let (_, body) = request_parts(request);
                assert_eq!(body["method"], "relay_tx");
                assert_eq!(body["params"]["hex"], "aabb");
                sends.fetch_add(1, Ordering::Relaxed);
                Some(
                    json!({"jsonrpc": "2.0", "id": body["id"],
                        "error": {"code": -1, "message": "wallet lost its relay response"}
                    })
                    .to_string(),
                )
            }
        });
        let wallet = MoneroWallet::new(wallet_rpc.url.clone(), None).unwrap();
        let record = crate::state::SwapRecord {
            payment_txid: Some(format!("0x{}", fixture.payment_txid_hex)),
            payment_tx_metadata: Some("aabb".into()),
            ..Default::default()
        };
        crate::workflow::relay_prepared_payment(&wallet, &daemon, &daemon.pin().unwrap(), &record)
            .await
            .unwrap();
        assert_eq!(sends.load(Ordering::Relaxed), 1);
        assert_eq!(
            state.session().unwrap().state.monero_rpc_halted(),
            primary_failed
        );
        assert_eq!(
            daemon.pin().unwrap().url(),
            if primary_failed {
                &relay.url
            } else {
                &primary.url
            }
        );
    }
}

#[tokio::test]
async fn fulfillment_keeps_witness_rpc_after_transaction_rejection() {
    for (reply, rpc_failed) in [
        (
            json!({"status": "OK", "untrusted": false,
            "not_relayed": true, "reason": "Not relayed"}),
            false,
        ),
        (
            json!({"status": "Failed", "untrusted": false,
            "double_spend": true, "reason": "double spend"}),
            false,
        ),
        (json!({"status": "BUSY", "untrusted": false}), true),
        (json!({"status": "Failed", "untrusted": true}), true),
    ] {
        let fixture = Arc::new(network_fixture());
        let primary = MockRpc::new({
            let fixture = Arc::clone(&fixture);
            move |request| {
                if request_parts(request).0 == "/send_raw_transaction" {
                    return Some(reply.to_string());
                }
                Some(primary_response(request, &fixture))
            }
        });
        let relay_down = Arc::new(AtomicBool::new(false));
        let relay = MockRpc::new({
            let fixture = Arc::clone(&fixture);
            let relay_down = Arc::clone(&relay_down);
            move |request| {
                (!relay_down.load(Ordering::Relaxed)).then(|| primary_response(request, &fixture))
            }
        });
        let config = configuration(&primary, &[&relay]);
        let dir = tempfile::tempdir().unwrap();
        let state = StateStore::initialize(&dir.path().join("state.json"), &domain()).unwrap();
        let daemon = MoneroDaemon::with_failover(&config.monero, &state).unwrap();
        daemon.initialize_suitability().await.unwrap();
        relay_down.store(true, Ordering::Relaxed);
        assert!(daemon.send_raw_transaction("aabb").await.is_err());
        assert_eq!(
            state.session().unwrap().state.monero_rpc_halted(),
            rpc_failed
        );
        if rpc_failed {
            continue;
        }
        let endpoint = daemon.pin().unwrap();
        assert_eq!(endpoint.url(), &primary.url);
        let prepared = WitnessBuilder::new(&endpoint)
            .build(
                fixture.statement.clone(),
                fixture.payment_txid,
                &fixture.proof_text,
            )
            .await
            .unwrap();
        assert_eq!(prepared.public_values.txid, fixture.payment_txid);
    }
}

#[tokio::test]
async fn fulfillment_queued_reads_do_not_accumulate_dead_primary_timeouts() {
    let fixture = Arc::new(network_fixture());
    let stalled = Arc::new(AtomicBool::new(false));
    let (release, wait) = std::sync::mpsc::channel();
    let primary = MockRpc::new({
        let fixture = Arc::clone(&fixture);
        let stalled = Arc::clone(&stalled);
        move |request| {
            if stalled.load(Ordering::Relaxed) {
                // Keep the first connection open without replying. Other requests
                // queue behind its shared HTTP lock, as during a network blackhole.
                let _ = wait.recv_timeout(Duration::from_secs(90));
                None
            } else {
                Some(primary_response(request, &fixture))
            }
        }
    });
    let relay = MockRpc::healthy(fixture);
    let config = configuration(&primary, &[&relay]);
    let dir = tempfile::tempdir().unwrap();
    let state = StateStore::initialize(&dir.path().join("state.json"), &domain()).unwrap();
    let daemon = MoneroDaemon::with_failover(&config.monero, &state).unwrap();
    daemon.initialize_suitability().await.unwrap();
    stalled.store(true, Ordering::Relaxed);
    let recovered = tokio::time::timeout(Duration::from_secs(45), async {
        let (first, second, third) = tokio::join!(daemon.info(), daemon.info(), daemon.info());
        first.unwrap();
        second.unwrap();
        third.unwrap();
    })
    .await;
    // Release the blocked mock before asserting, including on the regression path.
    primary.stop.store(true, Ordering::Relaxed);
    release.send(()).unwrap();
    assert!(
        recovered.is_ok(),
        "queued requests accumulated primary timeouts"
    );
    assert!(state.session().unwrap().state.monero_rpc_halted());
    assert_eq!(daemon.pin().unwrap().url(), &relay.url);
}

#[tokio::test]
async fn fulfillment_queueing_behind_healthy_reads_does_not_latch_failure() {
    let fixture = Arc::new(network_fixture());
    let delayed = Arc::new(AtomicBool::new(false));
    let reads = Arc::new(AtomicUsize::new(0));
    let primary = MockRpc::new({
        let fixture = Arc::clone(&fixture);
        let delayed = Arc::clone(&delayed);
        let reads = Arc::clone(&reads);
        move |request| {
            if delayed.load(Ordering::Relaxed)
                && request_parts(request).0 == "/get_info"
                && reads.fetch_add(1, Ordering::Relaxed) < 2
            {
                // Each real HTTP call finishes within its existing 30-second
                // budget; only the total time including queueing exceeds it.
                thread::sleep(Duration::from_secs(17));
            }
            Some(primary_response(request, &fixture))
        }
    });
    let relay = MockRpc::healthy(fixture);
    let config = configuration(&primary, &[&relay]);
    let dir = tempfile::tempdir().unwrap();
    let state = StateStore::initialize(&dir.path().join("state.json"), &domain()).unwrap();
    let daemon = MoneroDaemon::with_failover(&config.monero, &state).unwrap();
    daemon.initialize_suitability().await.unwrap();
    delayed.store(true, Ordering::Relaxed);
    let (first, second, third) = tokio::join!(daemon.info(), daemon.info(), daemon.info());
    first.unwrap();
    second.unwrap();
    third.unwrap();
    assert_eq!(reads.load(Ordering::Relaxed), 3);
    assert!(!state.session().unwrap().state.monero_rpc_halted());
    assert_eq!(daemon.pin().unwrap().url(), &primary.url);
}

#[tokio::test]
async fn startup_qualification_is_once_only_and_transaction_paths_never_probe() {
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
    assert!(daemon.ensure_suitable_for_new_bids().is_err());
    assert!(daemon.info().await.is_err());
    assert_eq!(block_reads.load(Ordering::Relaxed), 0);
    let (first, second) = tokio::join!(
        daemon.initialize_suitability(),
        daemon.initialize_suitability()
    );
    first.unwrap();
    second.unwrap();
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
    daemon.ensure_suitable_for_new_bids().unwrap();
    daemon.pin().unwrap();
    assert_eq!(block_reads.load(Ordering::Relaxed), 2);
    state
        .session()
        .unwrap()
        .state
        .ensure_new_bid_allowed()
        .unwrap();

    // Repeated initialization never probes again. A later actual block read
    // still detects capability loss and latches the primary failure.
    daemon.initialize_suitability().await.unwrap();
    assert_eq!(block_reads.load(Ordering::Relaxed), 2);
    assert!(daemon.block(fixture.payment_height, true).await.is_err());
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
    daemon.initialize_suitability().await.unwrap();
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
    assert_eq!(daemon.pin().unwrap().url().clone(), current.url);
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
            async move { daemon.initialize_suitability().await }
        });
        // Startup results are published as one batch, so a fast stale
        // endpoint cannot become eligible before the height comparison.
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(daemon.pin().is_err());
        release.send(()).unwrap();
        assert!(refresh.await.unwrap().is_err());
        assert!(daemon.ensure_suitable_for_new_bids().is_err());
        assert!(state.session().unwrap().state.monero_rpc_halted());
        assert_eq!(daemon.pin().unwrap().url().clone(), current.url);
        assert_eq!(
            daemon.info().await.unwrap().height,
            current_fixture.payment_height + 1
        );
    }
}

#[tokio::test]
async fn qualified_fallback_retries_ordinary_rpc_after_http_outage() {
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
    assert!(daemon.initialize_suitability().await.is_err());
    daemon.info().await.unwrap();
    down.store(true, Ordering::Relaxed);
    assert!(daemon.info().await.is_err());
    down.store(false, Ordering::Relaxed);
    assert_eq!(
        daemon.info().await.unwrap().height,
        fixture.payment_height + 1
    );
    assert!(state.session().unwrap().state.monero_rpc_halted());
}

#[tokio::test]
async fn primary_is_never_reselected_while_halted_even_if_every_relay_fails() {
    let fixture = Arc::new(network_fixture());
    let primary_down = Arc::new(AtomicBool::new(false));
    let relay_down = Arc::new(AtomicBool::new(false));
    let primary_reads = Arc::new(AtomicUsize::new(0));
    let primary = MockRpc::new({
        let fixture = Arc::clone(&fixture);
        let down = Arc::clone(&primary_down);
        let reads = Arc::clone(&primary_reads);
        move |request| {
            reads.fetch_add(1, Ordering::Relaxed);
            (!down.load(Ordering::Relaxed)).then(|| primary_response(request, &fixture))
        }
    });
    let relay = MockRpc::new({
        let fixture = Arc::clone(&fixture);
        let down = Arc::clone(&relay_down);
        move |request| (!down.load(Ordering::Relaxed)).then(|| primary_response(request, &fixture))
    });
    let config = configuration(&primary, &[&relay]);
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("state.json");
    let state = StateStore::initialize(&path, &domain()).unwrap();
    let daemon = MoneroDaemon::with_failover(&config.monero, &state).unwrap();
    daemon.initialize_suitability().await.unwrap();
    primary_down.store(true, Ordering::Relaxed);
    daemon.info().await.unwrap();
    assert_eq!(daemon.pin().unwrap().url().clone(), relay.url);
    let reads = primary_reads.load(Ordering::Relaxed);
    primary_down.store(false, Ordering::Relaxed);
    relay_down.store(true, Ordering::Relaxed);
    // A returned primary is never reused, even when every fallback fails.
    assert!(daemon.info().await.is_err());
    assert_eq!(primary_reads.load(Ordering::Relaxed), reads);
    assert!(daemon.ensure_suitable_for_new_bids().is_err());
    assert!(state.session().unwrap().state.monero_rpc_halted());

    relay_down.store(false, Ordering::Relaxed);
    drop(daemon);
    drop(state);
    let state = StateStore::open(&path, &domain()).unwrap();
    let daemon = MoneroDaemon::with_failover(&config.monero, &state).unwrap();
    daemon.initialize_suitability().await.unwrap();
    let reads = primary_reads.load(Ordering::Relaxed);
    assert_eq!(
        daemon.info().await.unwrap().height,
        fixture.payment_height + 1
    );
    assert_eq!(daemon.pin().unwrap().url().clone(), relay.url);
    assert_eq!(primary_reads.load(Ordering::Relaxed), reads);
    assert!(daemon.ensure_suitable_for_new_bids().is_err());
    assert!(state.session().unwrap().state.monero_rpc_halted());
}

#[tokio::test]
async fn exhausted_relays_remain_retryable_without_reusing_primary() {
    let fixture = Arc::new(network_fixture());
    let down = Arc::new(Mutex::new([false; 3]));
    let reads = Arc::new(Mutex::new([0; 3]));
    let provider = |index: usize| {
        let fixture = Arc::clone(&fixture);
        let down = Arc::clone(&down);
        let reads = Arc::clone(&reads);
        MockRpc::new(move |request| {
            reads.lock().unwrap()[index] += 1;
            (!down.lock().unwrap()[index]).then(|| primary_response(request, &fixture))
        })
    };
    let primary = provider(0);
    let relay = provider(1);
    let backup = provider(2);
    let config = configuration(&primary, &[&relay, &backup]);
    let dir = tempfile::tempdir().unwrap();
    let state = StateStore::initialize(&dir.path().join("state.json"), &domain()).unwrap();
    let daemon = MoneroDaemon::with_failover(&config.monero, &state).unwrap();
    daemon.initialize_suitability().await.unwrap();
    *reads.lock().unwrap() = [0; 3];
    *down.lock().unwrap() = [true; 3];
    assert!(daemon.info().await.is_err());
    assert_eq!(*reads.lock().unwrap(), [1; 3]);
    assert!(state.session().unwrap().state.monero_rpc_halted());

    // Exhausting the list cannot permanently discard a relay that later recovers.
    // The primary remains excluded even when it returns first.
    *down.lock().unwrap() = [false, true, false];
    assert_eq!(
        daemon.info().await.unwrap().height,
        fixture.payment_height + 1
    );
    assert_eq!(*reads.lock().unwrap(), [1, 2, 2]);
    assert_eq!(daemon.pin().unwrap().url(), &backup.url);
    assert!(daemon.ensure_suitable_for_new_bids().is_err());
}

#[tokio::test]
async fn startup_primary_outage_can_roll_past_a_relay_that_fails_its_first_read() {
    let fixture = Arc::new(network_fixture());
    let failed = Arc::new(AtomicBool::new(false));
    let primary = MockRpc::new(|_| None);
    let relay = MockRpc::new({
        let fixture = Arc::clone(&fixture);
        let failed = Arc::clone(&failed);
        move |request| {
            (!failed.load(Ordering::Relaxed)).then(|| primary_response(request, &fixture))
        }
    });
    let backup = MockRpc::healthy(Arc::clone(&fixture));
    let config = configuration(&primary, &[&relay, &backup]);
    let dir = tempfile::tempdir().unwrap();
    let state = StateStore::initialize(&dir.path().join("state.json"), &domain()).unwrap();
    let daemon = MoneroDaemon::with_failover(&config.monero, &state).unwrap();
    assert!(daemon.initialize_suitability().await.is_err());
    failed.store(true, Ordering::Relaxed);
    assert_eq!(
        daemon.info().await.unwrap().height,
        fixture.payment_height + 1
    );
    assert_eq!(daemon.pin().unwrap().url(), &backup.url);
    assert!(state.session().unwrap().state.monero_rpc_halted());
}

#[tokio::test]
async fn restricted_rpcs_qualify_and_build_witnesses_without_pow_fields() {
    let fixture = Arc::new(network_fixture());
    let restricted = || {
        MockRpc::new({
            let fixture = Arc::clone(&fixture);
            move |request| {
                let mut response: Value =
                    serde_json::from_str(&primary_response(request, &fixture)).unwrap();
                if let Some(header) = response["result"]["block_header"].as_object_mut() {
                    header.remove("pow_hash");
                }
                Some(response.to_string())
            }
        })
    };
    let primary = restricted();
    let relay = restricted();
    let config = configuration(&primary, &[&relay]);
    let dir = tempfile::tempdir().unwrap();
    let state = StateStore::initialize(&dir.path().join("state.json"), &domain()).unwrap();
    let daemon = MoneroDaemon::with_failover(&config.monero, &state).unwrap();
    // Ordinary block reads must not request a seed or start local hashing.
    let standalone = MoneroDaemon::new(primary.url.clone()).unwrap();
    assert!(
        standalone
            .block(fixture.payment_height, false)
            .await
            .unwrap()
            .pow_hash
            .is_none()
    );
    daemon.initialize_suitability().await.unwrap();
    daemon.ensure_suitable_for_new_bids().unwrap();
    let endpoint = daemon.pin().unwrap();
    let prepared = WitnessBuilder::new(&endpoint)
        .build(
            fixture.statement.clone(),
            fixture.payment_txid,
            &fixture.proof_text,
        )
        .await
        .unwrap();
    assert_eq!(prepared.payment_block_hash, fixture.block_hash);
    assert_eq!(prepared.work_height, fixture.payment_height);
    assert!(!state.session().unwrap().state.monero_rpc_halted());
}

#[tokio::test]
async fn local_pow_rejects_bad_block_and_seed_before_hashing() {
    for broken in [
        "block data does not match",
        "seed header is orphaned",
        "seed hash must be exactly",
    ] {
        let fixture = Arc::new(network_fixture());
        let rpc = MockRpc::new({
            let fixture = Arc::clone(&fixture);
            move |request| {
                let (_, body) = request_parts(request);
                let mut response: Value =
                    serde_json::from_str(&primary_response(request, &fixture)).unwrap();
                let header = &mut response["result"]["block_header"];
                header["pow_hash"] = json!("");
                if body["method"] == "get_block" && broken.starts_with("block") {
                    header["hash"] = json!("ab".repeat(32));
                }
                if body["method"] == "get_block_header_by_height" {
                    if broken.contains("orphaned") {
                        header["orphan_status"] = json!(true);
                    }
                    if broken.contains("exactly") {
                        header["hash"] = json!("abcd");
                    }
                }
                Some(response.to_string())
            }
        });
        let daemon = MoneroDaemon::new(rpc.url.clone()).unwrap();
        let error = daemon
            .block(fixture.payment_height, true)
            .await
            .unwrap_err();
        assert!(error.to_string().contains(broken), "{error:#}");
    }
}

#[tokio::test]
async fn suitability_checks_actual_block_miner_pruned_transaction_and_pow() {
    for broken in ["pow_malformed", "block", "miner", "pruned", "seed"] {
        let fixture = Arc::new(network_fixture());
        let primary = MockRpc::new({
            let fixture = Arc::clone(&fixture);
            move |request| {
                let (path, body) = request_parts(request);
                let mut response: Value =
                    serde_json::from_str(&primary_response(request, &fixture)).unwrap();
                if body["method"] == "get_block" {
                    match broken {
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
            daemon.initialize_suitability().await.is_err(),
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
    assert!(daemon.initialize_suitability().await.is_err());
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
    let mut fixture = network_fixture();
    fixture.statement.randomx_difficulty = 2;
    let fixture = Arc::new(fixture);
    let primary = MockRpc::new({
        let fixture = Arc::clone(&fixture);
        move |request| {
            let mut response: Value =
                serde_json::from_str(&primary_response(request, &fixture)).unwrap();
            if response["result"]["block_header"].is_object() {
                response["result"]["block_header"]["pow_hash"] = json!("ff".repeat(32));
            }
            Some(response.to_string())
        }
    });
    let relay = MockRpc::healthy(Arc::clone(&fixture));
    let config = configuration(&primary, &[&relay]);
    let dir = tempfile::tempdir().unwrap();
    let state = StateStore::initialize(&dir.path().join("state.json"), &domain()).unwrap();
    let daemon = MoneroDaemon::with_failover(&config.monero, &state).unwrap();
    daemon.initialize_suitability().await.unwrap();
    let endpoint = daemon.pin().unwrap();
    let result = WitnessBuilder::new(&endpoint)
        .build(
            fixture.statement.clone(),
            fixture.payment_txid,
            &fixture.proof_text,
        )
        .await;
    let Err(error) = result else {
        panic!("work should remain pending")
    };
    assert!(error.downcast_ref::<QualifyingWorkPending>().is_some());
    assert_eq!(daemon.pin().unwrap().url(), &primary.url);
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
    daemon.initialize_suitability().await.unwrap();
    failed.store(true, Ordering::Relaxed);
    assert_eq!(
        daemon.info().await.unwrap().height,
        fixture.payment_height + 1
    );
    assert!(state.session().unwrap().state.monero_rpc_halted());
    failed.store(false, Ordering::Relaxed);
    assert!(daemon.ensure_suitable_for_new_bids().is_err());
    drop(daemon);
    drop(state);
    let state = StateStore::open(&path, &domain()).unwrap();
    let daemon = MoneroDaemon::with_failover(&config.monero, &state).unwrap();
    daemon.initialize_suitability().await.unwrap();
    assert!(daemon.ensure_suitable_for_new_bids().is_err());
    daemon.info().await.unwrap();
    let report = crate::workflow::status(&state, [0; 32]).unwrap();
    assert!(report.new_bidding_halted_for_monero_rpc_failure);
    assert!(!report.known);
    drop(daemon);
    state.acknowledge_monero_rpc_failure().unwrap();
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
    // Acknowledgement does not bypass the next process's startup qualification.
    let daemon = MoneroDaemon::with_failover(&config.monero, &state).unwrap();
    assert!(daemon.ensure_suitable_for_new_bids().is_err());
    daemon.initialize_suitability().await.unwrap();
    daemon.ensure_suitable_for_new_bids().unwrap();
    assert_eq!(daemon.pin().unwrap().url(), &primary.url);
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
    daemon.initialize_suitability().await.unwrap();
    let primary_before = primary_transactions.load(Ordering::Relaxed);
    let relay_before = relay_transactions.load(Ordering::Relaxed);
    break_block.store(true, Ordering::Relaxed);
    let endpoint = daemon.pin().unwrap();
    assert!(
        WitnessBuilder::new(&endpoint)
            .build(
                fixture.statement.clone(),
                fixture.payment_txid,
                &fixture.proof_text
            )
            .await
            .is_err()
    );
    // The existing recovery loop starts the whole witness again on the fallback.
    let endpoint = daemon.pin().unwrap();
    let prepared = WitnessBuilder::new(&endpoint)
        .build(
            fixture.statement.clone(),
            fixture.payment_txid,
            &fixture.proof_text,
        )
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
async fn acknowledgement_cannot_bypass_failed_startup_and_recovery_skips_incapable_relays() {
    let fixture = Arc::new(network_fixture());
    let primary = MockRpc::new(|_| None);
    let incapable = MockRpc::new({
        let fixture = Arc::clone(&fixture);
        move |request| {
            let mut response: Value =
                serde_json::from_str(&primary_response(request, &fixture)).unwrap();
            if response["result"]["block_header"].is_object() {
                response["result"]["block_header"]["pow_hash"] = json!("abcd");
            }
            Some(response.to_string())
        }
    });
    let capable = MockRpc::healthy(Arc::clone(&fixture));
    let config = configuration(&primary, &[&incapable, &capable]);
    let dir = tempfile::tempdir().unwrap();
    let state = StateStore::initialize(&dir.path().join("state.json"), &domain()).unwrap();
    let daemon = MoneroDaemon::with_failover(&config.monero, &state).unwrap();
    assert!(daemon.initialize_suitability().await.is_err());
    assert_eq!(
        daemon.info().await.unwrap().height,
        fixture.payment_height + 1
    );
    assert_eq!(daemon.pin().unwrap().url().clone(), capable.url);
    drop(daemon);
    // Acknowledgement works offline; a still-broken primary re-latches at startup.
    state.acknowledge_monero_rpc_failure().unwrap();
    assert!(!state.session().unwrap().state.monero_rpc_halted());
    let daemon = MoneroDaemon::with_failover(&config.monero, &state).unwrap();
    assert!(daemon.ensure_suitable_for_new_bids().is_err());
    assert!(daemon.initialize_suitability().await.is_err());
    assert!(daemon.ensure_suitable_for_new_bids().is_err());
    assert!(state.session().unwrap().state.monero_rpc_halted());
    assert_eq!(daemon.pin().unwrap().url(), &capable.url);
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
    daemon.initialize_suitability().await.unwrap();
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
    daemon.initialize_suitability().await.unwrap();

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
    let wallet = MoneroWallet::new(wallet_rpc.url.clone(), None).unwrap();
    let expired: Result<String> = async {
        let operation = crate::operation::acquire_monero_operation().await;
        wallet.set_daemon(&daemon, &operation).await?;
        ensure_before_settlement_deadline(
            U256::from(100),
            clock.load(Ordering::Relaxed) as u64,
            "relay",
        )?;
        wallet.relay_transfer("aabb").await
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
    let operation = crate::operation::acquire_monero_operation().await;
    wallet.set_daemon(&daemon, &operation).await.unwrap();
    ensure_before_settlement_deadline(
        U256::from(100),
        clock.load(Ordering::Relaxed) as u64,
        "relay",
    )
    .unwrap();
    // Any hidden selection after this final check would expire the payment.
    expire_during_selection.store(true, Ordering::Relaxed);
    assert_eq!(
        wallet.relay_transfer("aabb").await.unwrap(),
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
    assert!(daemon.initialize_suitability().await.is_err());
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
    let wallet = MoneroWallet::new(wallet_rpc.url.clone(), None).unwrap();
    wallet.select_daemon(&daemon).await.unwrap();
    wallet.height().await.unwrap();
    // Simulate a wallet restart reverting its daemon configuration.
    *selected.lock().unwrap() = primary.url.to_string();
    calls.lock().unwrap().clear();
    let send = async {
        let operation = crate::operation::acquire_monero_operation().await;
        wallet.set_daemon(&daemon, &operation).await?;
        wallet.relay_transfer("aabb").await
    };
    let read = async {
        let operation = crate::operation::acquire_monero_operation().await;
        wallet.set_daemon(&daemon, &operation).await?;
        wallet.height().await
    };
    let (sent, height) = tokio::join!(send, read);
    assert_eq!(sent.unwrap(), fixture.payment_txid_hex);
    assert_eq!(height.unwrap(), fixture.payment_height + 1);
    assert!(
        state
            .session()
            .unwrap()
            .state
            .ensure_new_bid_allowed()
            .is_err()
    );
    let calls = calls.lock().unwrap();
    assert_eq!(calls.len(), 4);
    assert_eq!(calls[0], "set_daemon");
    assert_eq!(calls[2], "set_daemon");
    assert!(calls[1] != calls[3]);
    assert!(state.session().unwrap().state.monero_rpc_halted());
}
