//! Offline regressions through real discovery and candidate-worker code.

use std::{
    collections::HashSet,
    io::{BufRead as _, BufReader, Read as _, Write as _},
    net::{TcpListener, TcpStream},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use alloy::{
    primitives::{Address, B256, Bytes, U256, keccak256},
    sol_types::SolValue as _,
};
use serde_json::{Value, json};

use super::{
    PermanentIntentRejection, WorkerExit, available_fresh_swap_slots, discover_intents,
    reject_undersize_permanently, rejected_candidate_exit, run_swap,
};
use crate::{
    Config, ProcessClients, StateStore,
    admission::{BidAdmissionQueue, IntentAdmission, IntentCandidate},
    ethereum::{ChainjumpContract, Deployment},
    pricing::{PriceOracle, UndersizedIntent},
    proof::{ProofFuture, ProofService},
    rpc::{MoneroDaemon, MoneroWallet},
};

struct NoProofCalls;

impl ProofService for NoProofCalls {
    fn ensure_prebid_ready<'a>(&'a self, _: &'a Config) -> ProofFuture<'a, u128> {
        panic!("rejected candidate reached the prover")
    }
    fn requester_balance<'a>(&'a self, _: &'a Config) -> ProofFuture<'a, u128> {
        panic!("rejected candidate reached the prover")
    }
    fn advance_proof<'a>(
        &'a self,
        _: &'a Config,
        _: &'a ProcessClients,
        _: &'a StateStore,
        _: [u8; 32],
    ) -> ProofFuture<'a, B256> {
        panic!("rejected candidate reached the prover")
    }
    fn resolve_terminal_submission<'a>(
        &'a self,
        _: &'a Config,
        _: &'a ProcessClients,
        _: &'a StateStore,
        _: [u8; 32],
    ) -> ProofFuture<'a, bool> {
        panic!("rejected candidate reached the prover")
    }
}

struct RpcFixture {
    url: url::Url,
    timestamp: u64,
    principals: [U256; 5],
    swap_reads: Arc<AtomicUsize>,
    block_reads: Arc<Mutex<Vec<u64>>>,
    stop: Arc<AtomicBool>,
    server: Option<thread::JoinHandle<()>>,
}

impl RpcFixture {
    fn new() -> Self {
        Self::with_principals([U256::from(1); 5])
    }

    fn with_principals(principals: [U256; 5]) -> Self {
        Self::with_recipient(principals, Bytes::from(vec![b'0'; 95]))
    }

    fn with_recipient(principals: [U256; 5], recipient: Bytes) -> Self {
        Self::with_response_override(principals, recipient, |_, _, _| {})
    }

    fn with_response_override(
        principals: [U256; 5],
        recipient: Bytes,
        override_response: impl Fn(&Value, &mut Value, u64) + Send + 'static,
    ) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/", listener.local_addr().unwrap())
            .parse()
            .unwrap();
        let timestamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let stop = Arc::new(AtomicBool::new(false));
        let stopped = Arc::clone(&stop);
        let swap_reads = Arc::new(AtomicUsize::new(0));
        let read_count = Arc::clone(&swap_reads);
        let block_reads = Arc::new(Mutex::new(Vec::new()));
        let header_reads = Arc::clone(&block_reads);
        let server = thread::spawn(move || {
            for connection in listener.incoming() {
                let mut stream = connection.unwrap();
                if stopped.load(Ordering::Relaxed) {
                    break;
                }
                stream
                    .set_read_timeout(Some(Duration::from_secs(3)))
                    .unwrap();
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let mut length = None;
                loop {
                    let mut line = String::new();
                    assert_ne!(reader.read_line(&mut line).unwrap(), 0);
                    if line == "\r\n" {
                        break;
                    }
                    if let Some(value) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                        length = Some(value.trim().parse::<usize>().unwrap());
                    }
                }
                let mut body = vec![0; length.unwrap()];
                reader.read_exact(&mut body).unwrap();
                let request: Value = serde_json::from_slice(&body).unwrap();
                if request["method"] == "eth_getBlockByNumber"
                    && let Some(number) = request["params"][0].as_str().unwrap().strip_prefix("0x")
                {
                    header_reads
                        .lock()
                        .unwrap()
                        .push(u64::from_str_radix(number, 16).unwrap());
                }
                let hash = format!("{:#x}", B256::repeat_byte(0xaa));
                let mut result = match request["method"].as_str().unwrap() {
                    "eth_chainId" => json!("0x1"),
                    "eth_getCode" => json!("0x6000"),
                    "eth_getBlockByNumber" => json!({
                        "number": "0x64", "hash": hash,
                        "timestamp": format!("0x{timestamp:x}"), "baseFeePerGas": "0x1",
                    }),
                    "eth_getLogs" => json!((1..=5).map(|index| json!({
                        "address": format!("{:#x}", Address::repeat_byte(0x11)),
                        "topics": [
                            format!("{:#x}", keccak256(b"IntentCreated(bytes32,address,bytes,uint256,uint64,uint64,uint128,uint256,uint256)")),
                            format!("{:#x}", B256::repeat_byte(index)),
                            format!("0x{}", hex::encode(Address::repeat_byte(0x22).abi_encode())),
                        ],
                        "data": format!("0x{}", hex::encode((
                            recipient.clone(), principals[usize::from(index - 1)],
                            1_u64, 101_u64, 1_u128,
                            U256::from(timestamp + 61), U256::from(timestamp + 7_261),
                        ).abi_encode_params())),
                        "blockNumber": "0x64", "blockHash": hash,
                        "transactionHash": format!("{:#x}", B256::repeat_byte(index)),
                        "transactionIndex": format!("0x{index:x}"), "logIndex": format!("0x{index:x}"),
                    })).collect::<Vec<_>>()),
                    "eth_call" => {
                        read_count.fetch_add(1, Ordering::Relaxed);
                        assert_eq!(request["params"][1], json!({"blockHash": hash, "requireCanonical": true}));
                        let index = u8::from_str_radix(
                            &request["params"][0]["data"].as_str().unwrap()[10..12], 16,
                        ).unwrap();
                        // The default recipient is a 95-byte invalid address.
                        // Valid recipients let economic rejection tests reach
                        // pricing without permitting wallet or prover calls.
                        let live = (
                            Address::repeat_byte(0x22), recipient.clone(), principals[usize::from(index - 1)],
                            Address::ZERO, 1_u64, 101_u64, 1_u128,
                            U256::from(timestamp + 61), U256::from(timestamp + 7_261),
                        );
                        json!(format!("0x{}", hex::encode((live,).abi_encode_params())))
                    }
                    method => panic!("unexpected RPC method for rejected intent: {method}"),
                };
                override_response(&request, &mut result, timestamp);
                let response =
                    json!({"jsonrpc": "2.0", "id": request["id"], "result": result}).to_string();
                write!(stream, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}", response.len(), response).unwrap();
            }
        });
        Self {
            url,
            timestamp,
            principals,
            swap_reads,
            block_reads,
            stop,
            server: Some(server),
        }
    }

    fn candidate(&self, index: u8) -> IntentCandidate {
        IntentCandidate {
            swap_id: [index; 32],
            creation_block: 100,
            creation_block_hash: B256::repeat_byte(0xaa),
            eth_principal: self.principals[usize::from(index - 1)],
            auction_end_timestamp: self.timestamp + 61,
        }
    }
}

impl Drop for RpcFixture {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        let _ = TcpStream::connect(("127.0.0.1", self.url.port().unwrap()));
        let result = self.server.take().unwrap().join();
        if !thread::panicking() {
            result.unwrap();
        }
    }
}

async fn clients(url: &url::Url) -> (Config, ProcessClients) {
    let mut config: Config = toml::from_str(include_str!("../../config/example.toml")).unwrap();
    config.ethereum.rpc_url = url.clone();
    config.ethereum.secondary_rpc_urls = vec![url.clone()];
    config.ethereum.submission_rpc_urls = vec![url.clone(), url.clone()];
    config.ethereum.contract_code_keccak = format!("{:#x}", keccak256([0x60, 0x00]));
    config.ethereum.deployment_block = 1;
    let clients = ProcessClients {
        ethereum: ChainjumpContract::connect(&config.ethereum, false)
            .await
            .unwrap(),
        deployment: Deployment {
            verifier: Address::repeat_byte(0x33),
            program_vkey: B256::repeat_byte(0x44),
            bond_bps: 500,
            auction_seconds: 61,
            minimum_settlement_window_seconds: 7_200,
            maximum_settlement_window_seconds: 7_200,
            verifier_selector: crate::SP1_GROTH16_SELECTOR,
            minimum_gas_before_refund: U256::from(100_000),
        },
        monero: MoneroDaemon::new(url.clone()).unwrap(),
        monero_relays: vec![MoneroDaemon::new(url.clone()).unwrap()],
        wallet: MoneroWallet::new(url.clone(), None).unwrap(),
        prices: PriceOracle::new(&config.pricing).unwrap(),
    };
    (config, clients)
}

#[tokio::test]
async fn discovery_fills_two_idle_slots_instead_of_returning_two_running_duplicates() {
    let rpc = RpcFixture::new();
    let (config, clients) = clients(&rpc.url).await;
    let directory = tempfile::tempdir().unwrap();
    let state = StateStore::initialize(
        &directory.path().join("state.json"),
        &config.state_domain_for_signer(Address::repeat_byte(0x55)),
    )
    .unwrap();
    let running = HashSet::from([[1; 32], [2; 32]]);
    let available = available_fresh_swap_slots(&state, &running, 4).unwrap();
    assert_eq!(available, 2);
    let selected = discover_intents(
        &config,
        &clients,
        &state,
        &running,
        &mut IntentAdmission::default(),
        available,
    )
    .await
    .unwrap();
    assert_eq!(selected, vec![rpc.candidate(3), rpc.candidate(4)]);
}

fn history_log(template: &Value, index: u8, number: u64, auction_end: u64) -> Value {
    let mut log = template.clone();
    log["topics"][1] = json!(format!("{:#x}", B256::repeat_byte(index)));
    log["blockNumber"] = json!(format!("0x{number:x}"));
    if number != 100 {
        log["blockHash"] = json!(format!("{:#x}", B256::repeat_byte(number as u8)));
    }
    log["transactionHash"] = json!(format!("{:#x}", B256::repeat_byte(index)));
    log["transactionIndex"] = json!("0x0");
    log["logIndex"] = json!("0x0");
    log["data"] = json!(format!(
        "0x{}",
        hex::encode(
            (
                Bytes::from(vec![b'0'; 95]),
                U256::from(1),
                1_u64,
                101_u64,
                1_u128,
                U256::from(auction_end),
                U256::from(auction_end + 7_200),
            )
                .abi_encode_params()
        )
    ));
    log
}

#[tokio::test]
async fn discovery_skips_expired_history_before_header_reads_even_after_cache_pruning() {
    for (include_live, history_unavailable) in [(true, false), (true, true), (false, true)] {
        let rpc = RpcFixture::with_response_override(
            [U256::from(1); 5],
            Bytes::from(vec![b'0'; 95]),
            move |request, result, timestamp| match request["method"].as_str().unwrap() {
                "eth_getLogs" => {
                    // Sixty different expired creation blocks, including an auction
                    // ending exactly at the selected chain timestamp. One live intent
                    // cannot fill all four slots, so discovery must finish the scan.
                    let mut logs = (36..=95)
                        .map(|number| {
                            history_log(
                                &result[0],
                                number as u8,
                                number,
                                timestamp - (100 - number) * 12 + 60,
                            )
                        })
                        .collect::<Vec<_>>();
                    if include_live {
                        logs.push(history_log(&result[0], 1, 100, timestamp + 60));
                    }
                    *result = json!(logs);
                }
                "eth_getBlockByNumber" => {
                    if let Some(number) = request["params"][0].as_str().unwrap().strip_prefix("0x")
                    {
                        let number = u64::from_str_radix(number, 16).unwrap();
                        if number < 100 {
                            if history_unavailable {
                                *result = Value::Null;
                            } else {
                                result["number"] = request["params"][0].clone();
                                result["hash"] =
                                    json!(format!("{:#x}", B256::repeat_byte(number as u8)));
                                result["timestamp"] =
                                    json!(format!("0x{:x}", timestamp - (100 - number) * 12));
                            }
                        }
                    }
                }
                _ => {}
            },
        );
        let (config, mut clients) = clients(&rpc.url).await;
        clients.deployment.auction_seconds = 60;
        let directory = tempfile::tempdir().unwrap();
        let state = StateStore::initialize(
            &directory.path().join("state.json"),
            &config.state_domain_for_signer(Address::repeat_byte(0x55)),
        )
        .unwrap();
        let live = IntentCandidate {
            auction_end_timestamp: rpc.timestamp + 60,
            ..rpc.candidate(1)
        };
        let expected = if include_live { vec![live] } else { Vec::new() };
        let mut admission = IntentAdmission::default();
        admission.defer(
            IntentCandidate {
                swap_id: [95; 32],
                creation_block: 95,
                creation_block_hash: B256::repeat_byte(95),
                auction_end_timestamp: rpc.timestamp,
                ..live
            },
            None,
        );
        for _ in 0..2 {
            rpc.block_reads.lock().unwrap().clear();
            assert_eq!(
                discover_intents(
                    &config,
                    &clients,
                    &state,
                    &HashSet::new(),
                    &mut admission,
                    4
                )
                .await
                .unwrap(),
                expected
            );
            // Only the two log-range anchors and, when present, the live creation
            // header are read. No historical read or its provider probes is needed,
            // including on a repeated scan with a rotated cursor and pruned cache.
            assert_eq!(
                *rpc.block_reads.lock().unwrap(),
                vec![100; if include_live { 3 } else { 2 }]
            );
            assert_eq!(rpc.swap_reads.load(Ordering::Relaxed), 0);
        }
    }
}

#[tokio::test]
async fn discovery_keeps_canonical_hash_and_auction_timestamp_checks_for_live_events() {
    for (replace_hash, expected_error) in [
        (true, "intent creation log block is no longer canonical"),
        (
            false,
            "intent log auction end differs from creation timestamp",
        ),
    ] {
        let rpc = RpcFixture::with_response_override(
            [U256::from(1); 5],
            Bytes::from(vec![b'0'; 95]),
            move |request, result, timestamp| {
                if request["method"] == "eth_getLogs" {
                    let mut log = history_log(
                        &result[0],
                        1,
                        100,
                        timestamp + if replace_hash { 61 } else { 62 },
                    );
                    if replace_hash {
                        log["blockHash"] = json!(format!("{:#x}", B256::repeat_byte(0xbb)));
                    }
                    *result = json!([log]);
                }
            },
        );
        let (config, clients) = clients(&rpc.url).await;
        let directory = tempfile::tempdir().unwrap();
        let state = StateStore::initialize(
            &directory.path().join("state.json"),
            &config.state_domain_for_signer(Address::repeat_byte(0x55)),
        )
        .unwrap();
        let error = discover_intents(
            &config,
            &clients,
            &state,
            &HashSet::new(),
            &mut IntentAdmission::default(),
            4,
        )
        .await
        .unwrap_err();
        assert!(error.to_string().contains(expected_error), "{error:#}");
        assert_eq!(rpc.swap_reads.load(Ordering::Relaxed), 0);
    }
}

#[tokio::test]
async fn same_block_value_order_reaches_resource_admission_without_per_intent_rpc_reads() {
    let rpc = RpcFixture::with_principals([1, 2, 3, 4_000, 10_000].map(U256::from));
    let (config, clients) = clients(&rpc.url).await;
    let directory = tempfile::tempdir().unwrap();
    let state = StateStore::initialize(
        &directory.path().join("state.json"),
        &config.state_domain_for_signer(Address::repeat_byte(0x55)),
    )
    .unwrap();
    let mut admission = IntentAdmission::default();
    let selected = discover_intents(
        &config,
        &clients,
        &state,
        &HashSet::new(),
        &mut admission,
        2,
    )
    .await
    .unwrap();
    // Both large intents were logged after all three small ones.
    assert_eq!(selected, vec![rpc.candidate(5), rpc.candidate(4)]);
    assert_eq!(rpc.swap_reads.load(Ordering::Relaxed), 0);

    let queue = BidAdmissionQueue::default();
    let mut tickets = selected.iter().map(|_| queue.enqueue()).collect::<Vec<_>>();
    let mut low = Box::pin(tickets.pop().unwrap().acquire());
    let high = tickets.pop().unwrap();
    // A faster small preflight cannot grab the wallet/signing gate first.
    assert!(
        tokio::time::timeout(Duration::from_millis(10), &mut low)
            .await
            .is_err()
    );
    let high = tokio::time::timeout(Duration::from_secs(1), high.acquire())
        .await
        .unwrap();
    drop(high);
    drop(
        tokio::time::timeout(Duration::from_secs(1), low)
            .await
            .unwrap(),
    );

    for candidate in selected {
        admission.defer(candidate, Some(Instant::now()));
    }
    let next = discover_intents(
        &config,
        &clients,
        &state,
        &HashSet::new(),
        &mut admission,
        2,
    )
    .await
    .unwrap();
    assert_eq!(next, vec![rpc.candidate(3), rpc.candidate(2)]);
    assert_eq!(rpc.swap_reads.load(Ordering::Relaxed), 0);
}

#[tokio::test]
async fn rejected_high_value_worker_releases_resource_priority_to_the_next_candidate() {
    let rpc = RpcFixture::with_principals([1, 2, 3, 4, 10_000].map(U256::from));
    let (config, clients) = clients(&rpc.url).await;
    let directory = tempfile::tempdir().unwrap();
    let state = StateStore::initialize(
        &directory.path().join("state.json"),
        &config.state_domain_for_signer(Address::repeat_byte(0x55)),
    )
    .unwrap();
    let queue = BidAdmissionQueue::default();
    let high = queue.enqueue();
    let mut low = Box::pin(queue.enqueue().acquire());
    assert!(
        tokio::time::timeout(Duration::from_millis(10), &mut low)
            .await
            .is_err()
    );
    let candidate = rpc.candidate(5);
    let outcome = tokio::time::timeout(
        Duration::from_secs(3),
        run_swap(
            &config,
            &clients,
            &state,
            &NoProofCalls,
            candidate.swap_id,
            Some((candidate, high)),
            false,
        ),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(
        outcome,
        WorkerExit::CandidateDeferred {
            candidate,
            retry_after: None
        }
    );
    drop(
        tokio::time::timeout(Duration::from_secs(1), low)
            .await
            .unwrap(),
    );
    assert!(state.session().unwrap().state.swaps.is_empty());
}

#[tokio::test]
async fn principal_mismatch_is_retryable_and_cannot_poison_an_intents_rejection() {
    let rpc = RpcFixture::new();
    let (config, clients) = clients(&rpc.url).await;
    let directory = tempfile::tempdir().unwrap();
    let state = StateStore::initialize(
        &directory.path().join("state.json"),
        &config.state_domain_for_signer(Address::repeat_byte(0x55)),
    )
    .unwrap();
    let candidate = IntentCandidate {
        eth_principal: U256::from(2),
        ..rpc.candidate(1)
    };
    let outcome = tokio::time::timeout(
        Duration::from_secs(3),
        run_swap(
            &config,
            &clients,
            &state,
            &NoProofCalls,
            candidate.swap_id,
            Some((candidate, BidAdmissionQueue::default().enqueue())),
            false,
        ),
    )
    .await
    .unwrap()
    .unwrap();
    assert!(matches!(
        outcome,
        WorkerExit::CandidateDeferred {
            retry_after: Some(_),
            ..
        }
    ));
    assert!(state.session().unwrap().state.swaps.is_empty());
}

#[tokio::test]
async fn permanently_invalid_workers_release_all_slots_and_discovery_reaches_the_next_intent() {
    let rpc = RpcFixture::new();
    let (config, clients) = clients(&rpc.url).await;
    let directory = tempfile::tempdir().unwrap();
    let state = StateStore::initialize(
        &directory.path().join("state.json"),
        &config.state_domain_for_signer(Address::repeat_byte(0x55)),
    )
    .unwrap();
    let mut admission = IntentAdmission::default();
    let mut running = (1..=4).map(|index| [index; 32]).collect::<HashSet<_>>();
    assert_eq!(available_fresh_swap_slots(&state, &running, 4).unwrap(), 0);
    for index in 1..=4 {
        let candidate = rpc.candidate(index);
        let outcome = tokio::time::timeout(
            Duration::from_secs(3),
            run_swap(
                &config,
                &clients,
                &state,
                &NoProofCalls,
                candidate.swap_id,
                Some((candidate, BidAdmissionQueue::default().enqueue())),
                false,
            ),
        )
        .await
        .expect("a rejected worker retained its slot")
        .unwrap();
        assert_eq!(
            outcome,
            WorkerExit::CandidateDeferred {
                candidate,
                retry_after: None
            }
        );
        running.remove(&candidate.swap_id);
        admission.defer(candidate, None);
    }
    assert_eq!(available_fresh_swap_slots(&state, &running, 4).unwrap(), 4);
    assert!(state.session().unwrap().state.swaps.is_empty());
    let selected = discover_intents(&config, &clients, &state, &running, &mut admission, 4)
        .await
        .unwrap();
    assert_eq!(selected, vec![rpc.candidate(5)]);
}

#[tokio::test]
async fn rpc_failure_releases_a_worker_as_retryable_not_permanently_rejected() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}/", listener.local_addr().unwrap())
        .parse()
        .unwrap();
    drop(listener);
    let (config, clients) = clients(&url).await;
    let directory = tempfile::tempdir().unwrap();
    let state = StateStore::initialize(
        &directory.path().join("state.json"),
        &config.state_domain_for_signer(Address::repeat_byte(0x55)),
    )
    .unwrap();
    let candidate = IntentCandidate {
        swap_id: [1; 32],
        creation_block: 100,
        creation_block_hash: B256::repeat_byte(0xaa),
        eth_principal: U256::from(1),
        auction_end_timestamp: u64::MAX,
    };
    let start = Instant::now();
    let outcome = tokio::time::timeout(
        Duration::from_secs(3),
        run_swap(
            &config,
            &clients,
            &state,
            &NoProofCalls,
            candidate.swap_id,
            Some((candidate, BidAdmissionQueue::default().enqueue())),
            false,
        ),
    )
    .await
    .expect("an RPC failure retained the worker")
    .unwrap();
    let WorkerExit::CandidateDeferred {
        retry_after: Some(retry_after),
        ..
    } = outcome
    else {
        panic!("RPC failure was not deferred for retry")
    };
    assert!(retry_after >= start + Duration::from_secs(config.pricing.poll_seconds));
    assert!(state.session().unwrap().state.swaps.is_empty());
}

#[tokio::test]
async fn replacement_tip_never_poisons_original_intents_rejection_cache() {
    let rpc = RpcFixture::new();
    let (config, clients) = clients(&rpc.url).await;
    let directory = tempfile::tempdir().unwrap();
    let state = StateStore::initialize(
        &directory.path().join("state.json"),
        &config.state_domain_for_signer(Address::repeat_byte(0x55)),
    )
    .unwrap();
    let candidate = IntentCandidate {
        creation_block_hash: B256::repeat_byte(0xbb),
        ..rpc.candidate(1)
    };
    let outcome = tokio::time::timeout(
        Duration::from_secs(3),
        run_swap(
            &config,
            &clients,
            &state,
            &NoProofCalls,
            candidate.swap_id,
            Some((candidate, BidAdmissionQueue::default().enqueue())),
            false,
        ),
    )
    .await
    .unwrap()
    .unwrap();
    assert!(matches!(
        outcome,
        WorkerExit::CandidateDeferred {
            retry_after: Some(_),
            ..
        }
    ));
}

#[test]
fn undersize_classification_preserves_context_and_does_not_match_error_text() {
    let candidate = IntentCandidate {
        swap_id: [1; 32],
        creation_block: 100,
        creation_block_hash: B256::repeat_byte(0xaa),
        eth_principal: U256::from(1),
        auction_end_timestamp: 1_061,
    };
    for reason in [
        UndersizedIntent::FixedSubtraction,
        UndersizedIntent::FixedCosts,
        UndersizedIntent::MinimumProfit,
    ] {
        // A later, unbound preflight snapshot cannot poison this candidate's
        // cache entry: only the runner's creation-bound classification sticks.
        assert!(matches!(
            rejected_candidate_exit(
                Some(candidate),
                false,
                &reason.into(),
                Duration::from_secs(5),
                Instant::now(),
            ),
            Some(WorkerExit::CandidateDeferred {
                retry_after: Some(_),
                ..
            })
        ));
        let error = anyhow::Error::new(reason).context("priced candidate");
        let error = reject_undersize_permanently(error);
        assert!(error.is::<PermanentIntentRejection>());
        assert!(format!("{error:#}").contains(&reason.to_string()));
        // The same wording from an RPC is not a trusted economic diagnosis.
        let error = reject_undersize_permanently(anyhow::anyhow!(reason.to_string()));
        assert!(!error.is::<PermanentIntentRejection>());
    }
    for message in [
        "oracle unavailable",
        "wallet lacks funds",
        "bid exceeds exposure cap",
    ] {
        let error = reject_undersize_permanently(anyhow::anyhow!(message));
        assert!(!error.is::<PermanentIntentRejection>());
    }
}

#[tokio::test]
async fn undersize_workers_release_priority_and_stay_rejected_after_the_cooldown() {
    let recipient = Bytes::from_static(b"4ADT1BtbxqEWeMKp9GgPr2NeyJXXtNxvoDawpyA4WpzFcGcoHUvXeijE66DNfohE9r1bQYaBiQjEtKE7CtkTdLwiDznFzra");
    for (principal, minimum_profit) in [
        (3_000_000_000_000_000_u128, None),
        (100_000_000_000_000_000, Some("1")),
        (1_000_000_000_000_000_000, Some("0.5")),
    ] {
        let rpc = RpcFixture::with_recipient([U256::from(principal); 5], recipient.clone());
        let (mut config, mut clients) = clients(&rpc.url).await;
        config.pricing.poll_seconds = 60;
        if let Some(profit) = minimum_profit {
            config.policy.enable_eth_profitability_check = true;
            config.policy.minimum_profit_eth = profit.to_owned();
            config.policy.estimated_proof_cost_eth = "0.1".to_owned();
            config.policy.estimated_evm_cost_eth = "0.1".to_owned();
        }
        clients.prices = PriceOracle::with_test_quote(&config.pricing, "1", "1");
        let directory = tempfile::tempdir().unwrap();
        let state = StateStore::initialize(
            &directory.path().join("state.json"),
            &config.state_domain_for_signer(Address::repeat_byte(0x55)),
        )
        .unwrap();
        let candidate = rpc.candidate(1);
        let queue = BidAdmissionQueue::default();
        let rejected = queue.enqueue();
        let next = queue.enqueue();
        let outcome = tokio::time::timeout(
            Duration::from_secs(3),
            run_swap(
                &config,
                &clients,
                &state,
                &NoProofCalls,
                candidate.swap_id,
                Some((candidate, rejected)),
                false,
            ),
        )
        .await
        .expect("undersize worker retained its slot")
        .unwrap();
        assert_eq!(
            outcome,
            WorkerExit::CandidateDeferred {
                candidate,
                retry_after: None
            }
        );
        drop(
            tokio::time::timeout(Duration::from_secs(1), next.acquire())
                .await
                .unwrap(),
        );
        assert!(state.session().unwrap().state.swaps.is_empty());
        assert_eq!(
            available_fresh_swap_slots(&state, &HashSet::new(), 4).unwrap(),
            4
        );
        // Every economic rejection occurs at the creation-bound read, before
        // a second preflight snapshot or any wallet/prover work.
        assert_eq!(rpc.swap_reads.load(Ordering::Relaxed), 1);

        let mut admission = IntentAdmission::default();
        admission.selected(candidate);
        admission.defer(candidate, None);
        if minimum_profit.is_none() {
            // The first quote was just below the subtraction threshold. Even
            // a newly viable quote must not revive this auction's rejection.
            clients.prices = PriceOracle::with_test_quote(&config.pricing, "1.02", "1");
            assert!(
                clients
                    .prices
                    .quote()
                    .await
                    .unwrap()
                    .bid_xmr_atomic(&config.pricing, candidate.eth_principal)
                    .unwrap()
                    > 1
            );
        }
        let selected = discover_intents(
            &config,
            &clients,
            &state,
            &HashSet::new(),
            &mut admission,
            4,
        )
        .await
        .unwrap();
        assert_eq!(
            selected,
            (2..=5)
                .map(|index| rpc.candidate(index))
                .collect::<Vec<_>>()
        );
        assert_eq!(rpc.swap_reads.load(Ordering::Relaxed), 1);
        let events = clients.ethereum.intent_events(100, 100).await.unwrap();
        let eligible = admission.eligible_events(
            events,
            &HashSet::new(),
            &HashSet::new(),
            Instant::now() + Duration::from_secs(config.pricing.poll_seconds * 2),
        );
        assert_eq!(
            eligible
                .iter()
                .map(|event| event.swap_id)
                .collect::<Vec<_>>(),
            (2..=5).map(|index| [index; 32]).collect::<Vec<_>>()
        );
    }
}

#[test]
fn reservation_and_committed_work_never_exit_through_candidate_rejection() {
    let candidate = IntentCandidate {
        swap_id: [1; 32],
        creation_block: 100,
        creation_block_hash: B256::repeat_byte(0xaa),
        eth_principal: U256::from(1),
        auction_end_timestamp: 1_061,
    };
    let errors = [
        anyhow::anyhow!("temporary pricing or liquidity failure"),
        anyhow::Error::new(PermanentIntentRejection(anyhow::anyhow!(
            "invalid recipient"
        ))),
        reject_undersize_permanently(UndersizedIntent::FixedSubtraction.into()),
    ];
    for error in errors {
        assert!(
            rejected_candidate_exit(
                Some(candidate),
                true,
                &error,
                Duration::from_secs(5),
                Instant::now()
            )
            .is_none()
        );
        assert!(
            rejected_candidate_exit(None, false, &error, Duration::from_secs(5), Instant::now())
                .is_none()
        );
    }
}
