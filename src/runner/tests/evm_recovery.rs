//! Real workflow regressions with independent private writers and receipt reads.

use std::{thread, time::Duration};

use serde_json::{Value, json};

use super::*;
use crate::{
    ProcessClients,
    ethereum::{
        Deployment, SignedTransaction,
        tests::{
            RpcExpectation, receipt_recovery_contract, rpc_block, rpc_error_result, serve_rpc,
            sp1_route_expectation,
        },
    },
    pricing::PriceOracle,
    rpc::{MoneroDaemon, MoneroWallet},
    workflow::{place_bid, settle},
};

const READY_SWAP: [u8; 32] = [0x22; 32];
const RECEIPT_BLOCK: B256 = B256::repeat_byte(0x66);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ReceiptCase {
    Success,
    IncludedBeforeFreeze,
    Revert,
    Missing,
    ReadFailure,
    WrongHash,
    Shallow,
    Reorg,
    UnusedTxid,
}

struct Fixture {
    config: Config,
    clients: ProcessClients,
    state: StateStore,
    directory: tempfile::TempDir,
    transaction: SignedTransaction,
    servers: Vec<thread::JoinHandle<()>>,
}

impl Fixture {
    fn new(phase: PaymentPhase, receipt: ReceiptCase, acknowledge: bool, terminal: bool) -> Self {
        let mut config = config();
        let signer = test_signer();
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("state.json");
        config.storage.state_file = path.clone();
        let domain = config.state_domain_for_signer(signer.address());
        let state = StateStore::initialize(&path, &domain).unwrap();
        install_committed_record(&state, &config, &signer, phase);
        let transaction = {
            let mut session = state.session().unwrap();
            let record = session
                .state
                .record_mut(&format_swap_id(TEST_SWAP))
                .unwrap();
            record.recovery_required = false; // Crash before receipt/nonce persistence.
            let raw = if phase == PaymentPhase::BidBroadcast {
                record.bid_nonce_consumed = false;
                record.payment_relay_tip = None;
                record.bid_raw_transaction.as_ref().unwrap()
            } else {
                record.settlement_nonce_consumed = false;
                record.settlement_raw_transaction.as_ref().unwrap()
            };
            let transaction = SignedTransaction::from_raw_hex(raw).unwrap();

            // Another swap has already paid XMR and is ready to sign settlement.
            let mut ready = record.clone();
            let artifacts = ArtifactPaths::new(&config, READY_SWAP);
            ready.witness_path = Some(artifacts.witness);
            ready.sdk_proof_path = Some(artifacts.sdk_proof);
            ready.evm_proof_path = Some(artifacts.evm_proof);
            ready.phase = PaymentPhase::ProofReady;
            ready.intent_deadline_timestamp = Some(500);
            ready.bid_nonce_consumed = true;
            ready.bid_broadcast_acknowledged = true;
            ready.payment_txid = Some(format_swap_id([0x32; 32]));
            ready.payment_input_key_images = vec!["52".repeat(32)];
            ready.payment_inputs_reserved = false;
            ready.payment_relay_tip = Some(20);
            ready.payment_height = Some(21);
            ready.settlement_transaction_hash = None;
            ready.settlement_raw_transaction = None;
            ready.settlement_nonce_consumed = false;
            let request_id = format_swap_id([0x72; 32]);
            ready.proof_request_candidates[0].request_id = request_id.clone();
            ready.proof_request_id = Some(request_id);
            let mut input =
                SignedTransaction::from_raw_hex(ready.bid_raw_transaction.as_ref().unwrap())
                    .unwrap()
                    .input;
            input[4..36].copy_from_slice(&READY_SWAP);
            let (hash, raw) = signed_transaction(
                &config,
                &signer,
                transaction.nonce + 1,
                U256::from(1),
                input,
            );
            ready.bid_transaction_hash = Some(hash);
            ready.bid_raw_transaction = Some(raw);
            session
                .state
                .swaps
                .insert(format_swap_id(READY_SWAP), ready);
            session.save().unwrap();
            transaction
        };
        drop(state);
        let state = StateStore::open(&path, &domain).unwrap();
        arm_recovery_after_restart(&state).unwrap();
        assert!(
            state
                .session()
                .unwrap()
                .state
                .ensure_shared_stage_turn(&format_swap_id(READY_SWAP), SharedStage::EthereumSigner,)
                .is_err()
        );

        let mut servers = Vec::new();
        let mut writers = Vec::new();
        let writer_count = if receipt == ReceiptCase::IncludedBeforeFreeze {
            0
        } else {
            2
        };
        for index in 0..writer_count {
            let accepted = acknowledge && index == 0;
            let mut requests = vec![RpcExpectation {
                method: "eth_sendRawTransaction",
                params: json!([transaction.raw_hex()]),
                result: if accepted {
                    json!(format!("{:#x}", transaction.hash))
                } else {
                    rpc_error_result(-32000, "nonce too low", None)
                },
            }];
            if !accepted {
                requests.push(RpcExpectation {
                    method: "eth_getTransactionByHash",
                    params: json!([format!("{:#x}", transaction.hash)]),
                    result: if index == 0 {
                        Value::Null
                    } else {
                        rpc_error_result(-32601, "lookup unavailable", None)
                    },
                });
            }
            let (url, server) = serve_rpc(requests);
            writers.push(url);
            servers.push(server);
        }
        let number = if receipt == ReceiptCase::Shallow {
            1_000
        } else {
            50
        };
        let mut reads = vec![RpcExpectation {
            method: "eth_getTransactionReceipt",
            params: json!([format!("{:#x}", transaction.hash)]),
            result: match receipt {
                ReceiptCase::Missing => Value::Null,
                ReceiptCase::ReadFailure => rpc_error_result(-32000, "receipt unavailable", None),
                _ => json!({
                    "transactionHash": format!("{:#x}", if receipt == ReceiptCase::WrongHash {
                        B256::repeat_byte(0x99)
                    } else { transaction.hash }),
                    "blockNumber": format!("0x{number:x}"),
                    "blockHash": format!("{RECEIPT_BLOCK:#x}"),
                    "status": if receipt == ReceiptCase::Revert { "0x0" } else { "0x1" },
                }),
            },
        }];
        if !terminal && phase == PaymentPhase::BidBroadcast {
            reads.insert(
                0,
                sp1_route_expectation(
                    B256::repeat_byte(0xee),
                    Address::repeat_byte(0x33),
                    receipt == ReceiptCase::IncludedBeforeFreeze,
                ),
            );
        }
        if !matches!(
            receipt,
            ReceiptCase::Missing
                | ReceiptCase::ReadFailure
                | ReceiptCase::WrongHash
                | ReceiptCase::Shallow
        ) {
            reads.push(RpcExpectation {
                method: "eth_getBlockByNumber",
                params: json!([format!("0x{number:x}"), false]),
                result: rpc_block(
                    number,
                    if receipt == ReceiptCase::Reorg {
                        B256::repeat_byte(0x77)
                    } else {
                        RECEIPT_BLOCK
                    },
                ),
            });
        }
        if !terminal
            && phase == PaymentPhase::SettlementBroadcast
            && matches!(receipt, ReceiptCase::Success | ReceiptCase::UnusedTxid)
        {
            reads.push(RpcExpectation {
                method: "eth_call",
                params: json!([{
                    "to": config.ethereum.contract_address,
                    "data": format!("0x{}{}", hex::encode(&keccak256("usedTxid(bytes32)")[..4]), hex::encode(TEST_PAYMENT)),
                }, {"blockHash": format!("{RECEIPT_BLOCK:#x}"), "requireCanonical": true}]),
                result: json!(format!("0x{:064x}", u8::from(receipt == ReceiptCase::Success))),
            });
        }
        let (read_url, reader) = serve_rpc(reads);
        servers.push(reader);
        if receipt == ReceiptCase::IncludedBeforeFreeze {
            // This endpoint expects the receipt read next and rejects any attempted send.
            writers.push(read_url.clone());
        }
        let wallet_url =
            if !terminal && phase == PaymentPhase::BidBroadcast && receipt == ReceiptCase::Revert {
                let key_image = "51".repeat(32);
                let (url, server) = serve_rpc(vec![
                    RpcExpectation {
                        method: "thaw",
                        params: json!({"key_image": key_image}),
                        result: json!({}),
                    },
                    RpcExpectation {
                        method: "frozen",
                        params: json!({"key_image": key_image}),
                        result: json!({"frozen": false}),
                    },
                    RpcExpectation {
                        method: "store",
                        params: json!({}),
                        result: json!({}),
                    },
                ]);
                servers.push(server);
                url
            } else {
                read_url.clone()
            };
        let clients = ProcessClients {
            ethereum: receipt_recovery_contract(
                read_url.clone(),
                writers,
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
                verifier_selector: SP1_GROTH16_SELECTOR,
                minimum_gas_before_refund: U256::from(100_000),
            },
            monero: MoneroDaemon::new(read_url.clone()).unwrap(),
            monero_relays: vec![MoneroDaemon::new(read_url).unwrap()],
            wallet: MoneroWallet::new(wallet_url, None).unwrap(),
            prices: PriceOracle::new(&config.pricing).unwrap(),
        };
        Self {
            config,
            clients,
            state,
            directory,
            transaction,
            servers,
        }
    }

    fn record(&self) -> SwapRecord {
        // Reopen the saved journal rather than trusting the in-memory update.
        let reopened = StateStore::open(
            &self.directory.path().join("state.json"),
            &self.config.state_domain_for_signer(test_signer().address()),
        )
        .unwrap();
        reopened
            .session()
            .unwrap()
            .state
            .record(&format_swap_id(TEST_SWAP))
            .unwrap()
            .unwrap()
            .clone()
    }

    fn assert_consumed(&self) {
        let record = self.record();
        let (consumed, raw) = if self.transaction.nonce == 0 {
            (record.bid_nonce_consumed, record.bid_raw_transaction)
        } else {
            (
                record.settlement_nonce_consumed,
                record.settlement_raw_transaction,
            )
        };
        assert!(consumed);
        assert_eq!(raw.unwrap(), self.transaction.raw_hex());
        self.state
            .session()
            .unwrap()
            .state
            .ensure_shared_stage_turn(&format_swap_id(READY_SWAP), SharedStage::EthereumSigner)
            .unwrap();
    }

    fn finish(self) {
        for server in self.servers {
            server.join().unwrap();
        }
    }
}

#[tokio::test]
async fn receipt_recovery_bid_does_not_require_or_fabricate_writer_acknowledgement() {
    for receipt in [ReceiptCase::Success, ReceiptCase::Revert] {
        let f = Fixture::new(PaymentPhase::BidBroadcast, receipt, false, false);
        let result = place_bid(&f.config, &f.clients, &f.state, TEST_SWAP, 42).await;
        if receipt == ReceiptCase::Success {
            assert!(result.unwrap().succeeded);
        } else {
            assert!(
                result
                    .unwrap_err()
                    .to_string()
                    .contains("bid transaction reverted")
            );
        }
        let record = f.record();
        assert!(!record.bid_broadcast_acknowledged);
        assert_eq!(
            record.phase,
            if receipt == ReceiptCase::Success {
                PaymentPhase::BidConfirmed
            } else {
                PaymentPhase::Expired
            }
        );
        if receipt == ReceiptCase::Revert {
            assert!(!record.payment_inputs_reserved);
        }
        f.assert_consumed();
        f.finish();
    }
}

#[tokio::test]
async fn frozen_route_suppresses_bid_replay_and_recovers_the_existing_receipt() {
    let f = Fixture::new(
        PaymentPhase::BidBroadcast,
        ReceiptCase::IncludedBeforeFreeze,
        false,
        false,
    );
    assert!(
        place_bid(&f.config, &f.clients, &f.state, TEST_SWAP, 42)
            .await
            .unwrap()
            .succeeded
    );
    assert_eq!(f.record().phase, PaymentPhase::BidConfirmed);
    assert!(!f.record().bid_broadcast_acknowledged);
    f.assert_consumed();
    f.finish();
}

#[tokio::test]
async fn receipt_recovery_settlement_survives_rejected_rebroadcast() {
    for receipt in [ReceiptCase::Success, ReceiptCase::Revert] {
        let f = Fixture::new(PaymentPhase::SettlementBroadcast, receipt, false, false);
        let result = settle(&f.clients, &f.state, TEST_SWAP).await;
        if receipt == ReceiptCase::Success {
            assert!(result.unwrap().succeeded);
        } else {
            assert!(
                result
                    .unwrap_err()
                    .to_string()
                    .contains("settlement transaction reverted")
            );
        }
        assert_eq!(
            f.record().phase,
            if receipt == ReceiptCase::Success {
                PaymentPhase::Settled
            } else {
                PaymentPhase::SettlementBroadcast
            }
        );
        f.assert_consumed();
        f.finish();
    }
}

#[tokio::test]
async fn receipt_recovery_terminal_cleanup_clears_both_transaction_kinds() {
    for phase in [
        PaymentPhase::BidBroadcast,
        PaymentPhase::SettlementBroadcast,
    ] {
        for receipt in [ReceiptCase::Success, ReceiptCase::Revert] {
            let f = Fixture::new(phase, receipt, false, true);
            super::super::consume_terminal_evm_nonce(
                &f.state,
                &f.clients.ethereum,
                TEST_SWAP,
                &f.record(),
            )
            .await
            .unwrap();
            assert_eq!(f.record().phase, phase);
            assert!(!f.record().bid_broadcast_acknowledged);
            f.assert_consumed();
            f.finish();
        }
    }
}

#[tokio::test]
async fn receipt_recovery_requires_exact_canonical_receipts_in_every_path() {
    for (phase, terminal) in [
        (PaymentPhase::BidBroadcast, false),
        (PaymentPhase::SettlementBroadcast, false),
        (PaymentPhase::BidBroadcast, true),
        (PaymentPhase::SettlementBroadcast, true),
    ] {
        for receipt in [
            ReceiptCase::Missing,
            ReceiptCase::ReadFailure,
            ReceiptCase::WrongHash,
            ReceiptCase::Shallow,
            ReceiptCase::Reorg,
        ] {
            let f = Fixture::new(phase, receipt, false, terminal);
            let before = fs::read(f.directory.path().join("state.json")).unwrap();
            // Rejected delivery must make just one receipt pass, not enter
            // the three-second polling sleep and delay the worker's retry.
            let result = tokio::time::timeout(Duration::from_secs(2), async {
                if terminal {
                    super::super::consume_terminal_evm_nonce(
                        &f.state,
                        &f.clients.ethereum,
                        TEST_SWAP,
                        &f.record(),
                    )
                    .await
                } else if phase == PaymentPhase::BidBroadcast {
                    place_bid(&f.config, &f.clients, &f.state, TEST_SWAP, 42)
                        .await
                        .map(|_| ())
                } else {
                    settle(&f.clients, &f.state, TEST_SWAP).await.map(|_| ())
                }
            })
            .await
            .expect("unacknowledged delivery must return for retry without a receipt wait");
            let error = format!("{:#}", result.unwrap_err());
            assert!(
                error.contains("no canonical receipt after failed broadcast"),
                "{phase:?} {receipt:?}: {error}"
            );
            assert!(error.contains("nonce too low"), "{error}");
            assert_eq!(
                fs::read(f.directory.path().join("state.json")).unwrap(),
                before
            );
            assert!(
                f.state
                    .session()
                    .unwrap()
                    .state
                    .ensure_shared_stage_turn(
                        &format_swap_id(READY_SWAP),
                        SharedStage::EthereumSigner,
                    )
                    .is_err()
            );
            f.finish();
        }
    }
}

#[tokio::test]
async fn receipt_recovery_still_records_real_writer_acknowledgement() {
    let f = Fixture::new(
        PaymentPhase::BidBroadcast,
        ReceiptCase::Success,
        true,
        false,
    );
    place_bid(&f.config, &f.clients, &f.state, TEST_SWAP, 42)
        .await
        .unwrap();
    assert!(f.record().bid_broadcast_acknowledged);
    f.assert_consumed();
    f.finish();
}

#[tokio::test]
async fn receipt_recovery_preserves_an_earlier_writer_acknowledgement() {
    let f = Fixture::new(
        PaymentPhase::BidBroadcast,
        ReceiptCase::Success,
        false,
        false,
    );
    {
        let mut session = f.state.session().unwrap();
        session
            .state
            .record_mut(&format_swap_id(TEST_SWAP))
            .unwrap()
            .bid_broadcast_acknowledged = true;
        session.save().unwrap();
    }
    place_bid(&f.config, &f.clients, &f.state, TEST_SWAP, 42)
        .await
        .unwrap();
    assert!(f.record().bid_broadcast_acknowledged);
    f.assert_consumed();
    f.finish();
}

#[tokio::test]
async fn receipt_recovery_survives_submission_services_going_offline() {
    let f = Fixture::new(
        PaymentPhase::SettlementBroadcast,
        ReceiptCase::Success,
        false,
        false,
    );
    // Demonstrate the former blocking condition independently: all writers
    // reject replay/lookup even though the reader has the canonical receipt.
    let error = f
        .clients
        .ethereum
        .broadcast(&f.transaction)
        .await
        .unwrap_err();
    assert!(format!("{error:#}").contains("nonce too low"));
    // Those finite writer fixtures now close their listeners. Recovery must
    // also tolerate transport failures, never route raw bytes to the reader.
    settle(&f.clients, &f.state, TEST_SWAP).await.unwrap();
    f.assert_consumed();
    f.finish();
}

#[tokio::test]
async fn receipt_recovery_settlement_still_requires_the_used_txid_check() {
    let f = Fixture::new(
        PaymentPhase::SettlementBroadcast,
        ReceiptCase::UnusedTxid,
        false,
        false,
    );
    let result = settle(&f.clients, &f.state, TEST_SWAP).await;
    assert!(
        result
            .unwrap_err()
            .to_string()
            .contains("confirmed settlement did not consume payment txid")
    );
    assert_eq!(f.record().phase, PaymentPhase::SettlementBroadcast);
    f.finish();
}
