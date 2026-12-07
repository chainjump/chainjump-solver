//! Exact Ethereum contract reads, local EIP-1559 signing, and idempotent raw
//! transaction broadcast.

use std::{
    fmt,
    future::Future,
    str::FromStr as _,
    sync::Arc,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use alloy::{
    consensus::{
        SignableTransaction as _, Transaction as _, TxEip1559, TxEnvelope,
        transaction::SignerRecoverable as _,
    },
    eips::eip2718::{Decodable2718 as _, Encodable2718 as _},
    primitives::{Address, B256, Bytes, TxKind, U256, keccak256},
    rpc::types::AccessList,
    signers::{SignerSync as _, local::PrivateKeySigner},
    sol,
    sol_types::{SolCall as _, SolError as _, SolEvent as _, SolInterface as _, SolValue as _},
};
use anyhow::{Context, Result, bail, ensure};
use reqwest::Client;
use serde::{Deserialize, Deserializer, de::DeserializeOwned};
use serde_json::{Value, json};
use tokio::{
    sync::Mutex,
    time::{sleep, timeout},
};
use url::Url;

use crate::{
    CHAINJUMP_EVM_PROGRAM_VKEY, ETHEREUM_BLOCK_SECONDS, ETHEREUM_CHAIN_ID, ETHEREUM_SP1_GATEWAY,
    SP1_GROTH16_SELECTOR, config::EthereumConfig,
};

const MAX_RPC_RESPONSE_BYTES: usize = 32 * 1024 * 1024;

sol! {
    function routes(bytes4 selector) external view returns (address verifier, bool frozen);

    // The fixed IntentCreated event has nine fields. Scope the allowance to
    // the generated ABI module, not hand-written solver functions.
    #[allow(clippy::too_many_arguments)]
    interface IEthXmrIntentSwap {
        event IntentCreated(
            bytes32 indexed swapId,
            address indexed user,
            bytes recipientAddress,
            uint256 ethPrincipal,
            uint64 minXmrAmount,
            uint64 minPaymentHeight,
            uint128 randomxDifficulty,
            uint256 auctionEndTimestamp,
            uint256 deadlineTimestamp
        );

        struct LiveSwapData {
            address user;
            bytes recipientAddress;
            uint256 ethPrincipal;
            address bestSolver;
            uint64 bestXmrAmount;
            uint64 minPaymentHeight;
            uint128 randomxDifficulty;
            uint256 auctionEndTimestamp;
            uint256 deadlineTimestamp;
        }

        function getSwap(bytes32 swapId) external view returns (LiveSwapData memory swap);
        function placeBid(bytes32 swapId, uint64 bidXmrAmount) external payable;
        function settle(bytes32 swapId, bytes32 txid, bytes32 outputKey, bytes calldata proof) external;
        function usedTxid(bytes32 txid) external view returns (bool consumed);
        function usedOutputKey(bytes32 nullifier) external view returns (bool consumed);
        function SP1_VERIFIER() external view returns (address verifier);
        function PROGRAM_VKEY() external view returns (bytes32 vkey);
        function BOND_BPS() external view returns (uint32 bondBps);
        function AUCTION_SECONDS() external view returns (uint32 auctionSeconds);
        function MIN_SETTLEMENT_WINDOW_SECONDS() external view returns (uint32 seconds_);
        function MAX_SETTLEMENT_WINDOW_SECONDS() external view returns (uint32 seconds_);
        function SP1_VERIFIER_SELECTOR() external view returns (bytes4 selector);
        function MIN_GAS_BEFORE_REFUND() external view returns (uint256 minimumGas);

        error Reentrancy();
        error InvalidVerifier();
        error InvalidProgramVKey();
        error InvalidDeploymentParameters();
        error InvalidRecipientLength();
        error ZeroPrincipal();
        error ZeroIntentField();
        error InvalidSettlementWindow();
        error SwapNotFound();
        error AuctionClosed();
        error AuctionNotEnded();
        error BidTooLow();
        error IncorrectBond(uint256 expected, uint256 actual);
        error InsufficientGasForRefund(uint256 available, uint256 required);
        error NoWinningSolver();
        error SettlementDeadlineReached();
        error SettlementDeadlineNotReached();
        error TransactionAlreadyUsed();
        error OutputAlreadyUsed();
        error ProofVerificationFailed();
        error EthTransferFailed(address recipient, uint256 amount);
    }
}

/// Contract state required by the solver.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LiveSwap {
    pub user: Address,
    pub recipient_address: Vec<u8>,
    pub eth_principal: U256,
    pub best_solver: Address,
    pub best_xmr_amount: u64,
    pub min_payment_height: u64,
    pub randomx_difficulty: u128,
    pub auction_end_timestamp: U256,
    pub deadline_timestamp: U256,
}

/// Reviewed immutable deployment values.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Deployment {
    pub verifier: Address,
    pub program_vkey: B256,
    pub bond_bps: u32,
    pub auction_seconds: u32,
    pub minimum_settlement_window_seconds: u32,
    pub maximum_settlement_window_seconds: u32,
    pub verifier_selector: [u8; 4],
    pub minimum_gas_before_refund: U256,
}

/// EVM clock for the exact block selected for one coherent read operation.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ChainClock {
    pub number: u64,
    pub timestamp: u64,
    pub hash: B256,
    pub base_fee_per_gas: u128,
}

/// Live contract state and the exact canonical block used to read it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LiveSwapSnapshot {
    pub live: LiveSwap,
    pub clock: ChainClock,
}

/// A canonical head can legitimately lag wall time while an auction expires.
/// Use both clocks for fresh exposure, leaving a full block for inclusion. This
/// is only an admission guard, never a reason to abandon a durable signature.
pub(crate) fn ensure_bid_signing_window(
    auction_end_timestamp: U256,
    chain_timestamp: u64,
) -> Result<()> {
    let host_timestamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .context("host clock is before Unix epoch")?
        .as_secs();
    ensure_bid_signing_window_at(auction_end_timestamp, chain_timestamp, host_timestamp)
}

fn ensure_bid_signing_window_at(
    auction_end_timestamp: U256,
    chain_timestamp: u64,
    host_timestamp: u64,
) -> Result<()> {
    let auction_end = u64::try_from(auction_end_timestamp)
        .context("auction timestamp does not fit host clock")?;
    let current_timestamp = chain_timestamp.max(host_timestamp);
    ensure!(
        current_timestamp < auction_end,
        "auction is closed; refusing a fresh bid"
    );
    ensure!(
        auction_end - current_timestamp > ETHEREUM_BLOCK_SECONDS,
        "auction has no full Ethereum block left for bid inclusion"
    );
    Ok(())
}

/// Locally signed raw transaction. Persist this value before broadcasting it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SignedTransaction {
    pub hash: B256,
    pub nonce: u64,
    pub chain_id: Option<u64>,
    pub to: Option<Address>,
    pub signer: Address,
    pub value: U256,
    pub input: Vec<u8>,
    pub raw: Vec<u8>,
}

impl SignedTransaction {
    pub fn raw_hex(&self) -> String {
        format!("0x{}", hex::encode(&self.raw))
    }

    pub fn from_raw_hex(value: &str) -> Result<Self> {
        let raw = decode_data(value)?;
        ensure!(!raw.is_empty(), "signed transaction is empty");
        let envelope =
            TxEnvelope::decode_2718_exact(&raw).context("decoding signed Ethereum transaction")?;
        let signer = envelope
            .recover_signer()
            .context("recovering signed transaction signer")?;
        Ok(Self {
            hash: keccak256(&raw),
            nonce: envelope.nonce(),
            chain_id: envelope.chain_id(),
            to: envelope.to(),
            signer,
            value: envelope.value(),
            input: envelope.input().to_vec(),
            raw,
        })
    }

    pub fn ensure_bid_call(&self, swap_id: [u8; 32], bid_xmr_amount: u64) -> Result<()> {
        let call = IEthXmrIntentSwap::placeBidCall::abi_decode(&self.input)
            .context("decoding signed bid calldata")?;
        ensure!(
            call.swapId == B256::from(swap_id) && call.bidXmrAmount == bid_xmr_amount,
            "signed bid calldata differs from durable swap state"
        );
        ensure!(!self.value.is_zero(), "signed bid omits the solver bond");
        Ok(())
    }

    pub fn ensure_settlement_call(
        &self,
        swap_id: [u8; 32],
        txid: [u8; 32],
        output_key: [u8; 32],
    ) -> Result<()> {
        let call = IEthXmrIntentSwap::settleCall::abi_decode(&self.input)
            .context("decoding signed settlement calldata")?;
        ensure!(
            call.swapId == B256::from(swap_id)
                && call.txid == B256::from(txid)
                && call.outputKey == B256::from(output_key),
            "signed settlement calldata differs from durable swap state"
        );
        ensure!(
            self.value.is_zero(),
            "signed settlement unexpectedly transfers ETH"
        );
        ensure!(
            call.proof.starts_with(&SP1_GROTH16_SELECTOR),
            "signed settlement proof has the wrong SP1 route selector"
        );
        Ok(())
    }
}

/// Receipt after the configured canonical confirmation depth.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ConfirmedReceipt {
    pub transaction_hash: B256,
    pub block_number: u64,
    pub block_hash: B256,
    pub succeeded: bool,
}

/// A mined ETH transfer and the signer's nonce at the checked head.
#[derive(Debug)]
pub struct ConfirmedWithdrawal {
    pub receipt: ConfirmedReceipt,
    pub recipient: Address,
    pub value: U256,
    pub nonce: u64,
    pub next_nonce: u64,
}

/// One canonical intent-discovery event. Its principal and auction end allow
/// ranking and expiry filtering without another RPC; live candidates still
/// require creation-block checks and full intent revalidation through `getSwap`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct IntentCreated {
    pub swap_id: [u8; 32],
    pub block_number: u64,
    pub block_hash: B256,
    pub eth_principal: U256,
    pub auction_end_timestamp: u64,
}

/// Canonical terminal event for one swap.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SwapTerminalEvent {
    pub outcome: SwapTerminalOutcome,
    pub block_number: u64,
    pub block_hash: B256,
    pub transaction_hash: B256,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SwapTerminalOutcome {
    Settled { txid: [u8; 32] },
    Expired,
}

/// One accepted bid event. The last such event before terminal resolution is
/// the contract's authoritative winning solver and amount.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BestBidChanged {
    pub solver: Address,
    pub xmr_amount: u64,
    pub block_number: u64,
    pub transaction_index: u64,
    pub log_index: u64,
}

#[derive(Clone)]
struct EthereumRpc {
    client: Client,
    url: Url,
    index: usize,
    timeout: Duration,
    request_lock: Arc<Mutex<()>>,
    attested: Arc<Mutex<bool>>,
}

#[derive(Clone)]
struct EthereumReadOperation {
    rpc: EthereumRpc,
    clock: ChainClock,
}

enum ReadOperationError {
    /// The endpoint failed to complete the requested read. The complete
    /// operation may restart through another provider at the originally
    /// selected exact block.
    Provider(anyhow::Error),
    /// The provider completed the read and exposed a failed safety invariant.
    /// Retrying against an older provider could hide a real state change.
    Integrity(anyhow::Error),
    /// `eth_call` completed with a recognized EVM execution revert. This is a
    /// state observation, not endpoint failure, and must never be retried at
    /// another provider's older head.
    Semantic(anyhow::Error),
}

type ReadAttempt<T> = std::result::Result<T, ReadOperationError>;

trait ProviderResult<T> {
    fn provider_failure(self) -> ReadAttempt<T>;
}

impl<T> ProviderResult<T> for Result<T> {
    fn provider_failure(self) -> ReadAttempt<T> {
        self.map_err(ReadOperationError::Provider)
    }
}

impl From<anyhow::Error> for ReadOperationError {
    fn from(error: anyhow::Error) -> Self {
        Self::Provider(error)
    }
}

impl ReadOperationError {
    fn context(self, message: impl Into<String>) -> Self {
        let message = message.into();
        match self {
            Self::Provider(error) => Self::Provider(error.context(message)),
            Self::Integrity(error) => Self::Integrity(error.context(message)),
            Self::Semantic(error) => Self::Semantic(error.context(message)),
        }
    }
}

fn integrity_failure(message: impl Into<String>) -> ReadOperationError {
    ReadOperationError::Integrity(anyhow::anyhow!(message.into()))
}

impl EthereumRpc {
    fn new(url: Url, index: usize, timeout: Duration) -> Result<Self> {
        Ok(Self {
            client: Client::builder()
                .timeout(timeout)
                .redirect(reqwest::redirect::Policy::none())
                .build()
                .context("building Ethereum RPC client")?,
            url,
            index,
            timeout,
            request_lock: Arc::new(Mutex::new(())),
            attested: Arc::new(Mutex::new(false)),
        })
    }

    async fn attest(
        &self,
        address: Address,
        expected_code_hash: B256,
        block_hash: B256,
    ) -> Result<()> {
        let mut attested = self.attested.lock().await;
        if *attested {
            tracing::debug!(
                event = "ethereum_provider_attestation_cache_hit",
                provider.index = self.index,
                provider.host = self.url.host_str().unwrap_or("unknown"),
                "Ethereum provider was already attested"
            );
            return Ok(());
        }
        let started = Instant::now();
        tracing::debug!(
            event = "ethereum_provider_attestation_started",
            provider.index = self.index,
            provider.host = self.url.host_str().unwrap_or("unknown"),
            contract.address = %address,
            contract.expected_code_hash = %expected_code_hash,
            "attesting Ethereum provider chain and contract runtime"
        );
        let chain_id = parse_quantity_u64(
            &self
                .request::<String>("eth_chainId", json!([]))
                .await
                .context("checking Ethereum provider chain")?,
        )?;
        ensure!(
            chain_id == ETHEREUM_CHAIN_ID,
            "Ethereum provider is on chain {chain_id}, expected {ETHEREUM_CHAIN_ID}"
        );
        // This exact-hash request is both the runtime attestation and the
        // provider's mandatory EIP-1898 capability test. A provider which
        // cannot honor requireCanonical is never selected for reads.
        let code: String = self
            .request(
                "eth_getCode",
                json!([format!("{address:#x}"), canonical_block(block_hash)]),
            )
            .await
            .context(
                "checking settlement contract code and EIP-1898 support through Ethereum provider",
            )?;
        let code = decode_data(&code)?;
        ensure!(
            !code.is_empty(),
            "settlement address has no contract code through Ethereum provider"
        );
        ensure!(
            keccak256(&code) == expected_code_hash,
            "settlement contract runtime hash is not approved through Ethereum provider"
        );
        *attested = true;
        tracing::info!(
            event = "ethereum_provider_attested",
            provider.index = self.index,
            provider.host = self.url.host_str().unwrap_or("unknown"),
            ethereum.chain_id = chain_id,
            eip1898.block_hash = %block_hash,
            contract.code_bytes = code.len(),
            contract.code_hash = %expected_code_hash,
            elapsed_ms = started.elapsed().as_millis(),
            "attested Ethereum provider"
        );
        Ok(())
    }

    /// Require this endpoint to expose the operation's originally selected
    /// block as canonical before it may serve a failover attempt. The exact
    /// hash binds the copied clock fields, while the numbered lookup proves
    /// that the block remains on this provider's canonical chain.
    async fn ensure_canonical_clock(&self, expected: &ChainClock) -> Result<()> {
        let block: Option<RpcBlock> = self
            .request(
                "eth_getBlockByNumber",
                json!([format!("0x{:x}", expected.number), false]),
            )
            .await?;
        let block = block.with_context(|| {
            format!(
                "Ethereum provider does not serve originally selected block {} ({})",
                expected.number, expected.hash
            )
        })?;
        let observed = parse_clock(block, "failover pin")?;
        ensure!(
            observed == *expected,
            "Ethereum provider does not retain originally selected canonical block {} ({}); observed {} ({})",
            expected.number,
            expected.hash,
            observed.number,
            observed.hash
        );
        tracing::debug!(
            event = "ethereum_failover_block_pin_validated",
            provider.index = self.index,
            provider.host = self.url.host_str().unwrap_or("unknown"),
            block.number = expected.number,
            block.hash = %expected.hash,
            block.timestamp = expected.timestamp,
            block.base_fee_wei_per_gas = %expected.base_fee_per_gas,
            "validated the originally selected canonical block through a failover provider"
        );
        Ok(())
    }

    async fn request<T: DeserializeOwned>(&self, method: &str, params: Value) -> Result<T> {
        timeout(self.timeout, self.request_inner(method, params))
            .await
            .with_context(|| {
                format!(
                    "Ethereum {method} exceeded the configured {} second RPC deadline",
                    self.timeout.as_secs()
                )
            })?
    }

    async fn request_inner<T: DeserializeOwned>(&self, method: &str, params: Value) -> Result<T> {
        let queued_at = Instant::now();
        tracing::debug!(
            event = "ethereum_rpc_queued",
            provider.index = self.index,
            provider.host = self.url.host_str().unwrap_or("unknown"),
            rpc.method = method,
            "queued serialized Ethereum RPC request"
        );
        let _request = self.request_lock.lock().await;
        let started = Instant::now();
        tracing::debug!(
            event = "ethereum_rpc_started",
            provider.index = self.index,
            provider.host = self.url.host_str().unwrap_or("unknown"),
            rpc.method = method,
            rpc.queue_ms = queued_at.elapsed().as_millis(),
            "sending Ethereum RPC request"
        );
        let response = self
            .client
            .post(self.url.clone())
            .json(&json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}))
            .send()
            .await
            .map_err(reqwest::Error::without_url)
            .with_context(|| format!("sending Ethereum {method}"))?;
        let status = response.status();
        let mut response = response;
        let mut bytes = Vec::new();
        while let Some(chunk) = response
            .chunk()
            .await
            .map_err(reqwest::Error::without_url)
            .with_context(|| format!("reading Ethereum {method}"))?
        {
            ensure!(
                bytes.len().saturating_add(chunk.len()) <= MAX_RPC_RESPONSE_BYTES,
                "Ethereum {method} response exceeds {MAX_RPC_RESPONSE_BYTES} bytes"
            );
            bytes.extend_from_slice(&chunk);
        }
        tracing::debug!(
            event = "ethereum_rpc_completed",
            provider.index = self.index,
            provider.host = self.url.host_str().unwrap_or("unknown"),
            rpc.method = method,
            rpc.http_status = status.as_u16(),
            rpc.response_bytes = bytes.len(),
            rpc.elapsed_ms = started.elapsed().as_millis(),
            "received bounded Ethereum RPC response"
        );
        if !status.is_success() {
            let response_body = crate::logging::render_rpc_response_body(&bytes);
            tracing::debug!(
                event = "ethereum_rpc_http_error",
                provider.index = self.index,
                provider.host = self.url.host_str().unwrap_or("unknown"),
                rpc.method = method,
                rpc.http_status = status.as_u16(),
                rpc.response_bytes = bytes.len(),
                rpc.response_body = crate::logging::redact_text(&response_body),
                "Ethereum RPC returned a non-success HTTP response"
            );
            bail!("Ethereum {method} HTTP failure {status}: {response_body}");
        }
        let envelope: RpcEnvelope = match serde_json::from_slice(&bytes) {
            Ok(envelope) => envelope,
            Err(error) => {
                let response_body = crate::logging::render_rpc_response_body(&bytes);
                tracing::debug!(
                    event = "ethereum_rpc_json_decode_failed",
                    provider.index = self.index,
                    provider.host = self.url.host_str().unwrap_or("unknown"),
                    rpc.method = method,
                    rpc.response_bytes = bytes.len(),
                    rpc.response_body = crate::logging::redact_text(&response_body),
                    error = %error,
                    "Ethereum RPC response was not a valid expected JSON envelope"
                );
                return Err(error)
                    .with_context(|| format!("decoding Ethereum {method}: {response_body}"));
            }
        };
        ensure!(
            envelope.jsonrpc.as_deref() == Some("2.0") && envelope.id == Some(Value::from(1)),
            "Ethereum {method} response has the wrong JSON-RPC version or ID"
        );
        if let Some(error) = envelope.error {
            let diagnostic_data = error.data.as_ref().map(Value::to_string);
            tracing::debug!(
                event = "ethereum_rpc_json_error",
                provider.index = self.index,
                provider.host = self.url.host_str().unwrap_or("unknown"),
                rpc.method = method,
                rpc.error_code = error.code,
                rpc.error_message = crate::logging::redact_text(&error.message),
                rpc.error_data = diagnostic_data.as_deref().map(crate::logging::redact_text),
                "Ethereum RPC returned a JSON-RPC error"
            );
            return Err(EthereumJsonRpcError {
                method: method.to_owned(),
                code: error.code,
                message: error.message,
                data: error.data,
            }
            .into());
        }
        let result = envelope
            .result
            .with_context(|| format!("Ethereum {method} omitted result"))?;
        serde_json::from_value(result).with_context(|| format!("decoding Ethereum {method} result"))
    }
}

/// Client bound to one configured chain and contract. The signer is loaded from
/// an owner-only file and never sent to an RPC endpoint.
#[derive(Clone)]
pub struct ChainjumpContract {
    /// Independently eligible exact-block read endpoints.
    rpcs: Vec<EthereumRpc>,
    /// Explicit private submission endpoints, with no read-provider fallback.
    submission_rpcs: Vec<EthereumRpc>,
    expected_code_hash: B256,
    maximum_block_age: Duration,
    maximum_block_future: Duration,
    maximum_provider_block_skew: u64,
    chain_id: u64,
    address: Address,
    signer: Option<PrivateKeySigner>,
    bid_gas_limit: u64,
    settle_gas_limit: u64,
    max_fee_per_gas: u128,
    max_priority_fee_per_gas: u128,
    confirmations: u64,
    receipt_timeout: Duration,
}

impl ChainjumpContract {
    /// Construct the provider set and optionally load the local signer.
    /// Providers are network-attested lazily before their first read so one
    /// unavailable endpoint cannot strand a durable swap.
    pub async fn connect(config: &EthereumConfig, load_signer: bool) -> Result<Self> {
        let rpcs = std::iter::once(&config.rpc_url)
            .chain(config.secondary_rpc_urls.iter())
            .cloned()
            .enumerate()
            .map(|(index, url)| {
                EthereumRpc::new(url, index, Duration::from_secs(config.rpc_timeout_seconds))
            })
            .collect::<Result<Vec<_>>>()?;
        ensure!(
            rpcs.len() >= 2,
            "Ethereum failover requires a primary and a secondary RPC"
        );
        ensure!(
            config.submission_rpc_urls.len() >= 2,
            "Ethereum submission requires two private RPCs"
        );
        let submission_rpcs = config
            .submission_rpc_urls
            .iter()
            .cloned()
            .enumerate()
            .map(|(index, url)| {
                // Reuse the per-endpoint request gate when one service has
                // explicitly been selected for both reads and submissions.
                if let Some(rpc) = rpcs.iter().find(|rpc| rpc.url == url) {
                    return Ok(rpc.clone());
                }
                EthereumRpc::new(url, index, Duration::from_secs(config.rpc_timeout_seconds))
            })
            .collect::<Result<Vec<_>>>()?;
        let address = Address::from_str(&config.contract_address)
            .context("parsing settlement contract address")?;
        let expected_code_hash = B256::from_str(&config.contract_code_keccak)
            .context("parsing configured contract code Keccak")?;
        let signer = if load_signer {
            Some(config.load_signer()?)
        } else {
            None
        };
        let contract = Self {
            rpcs,
            submission_rpcs,
            expected_code_hash,
            maximum_block_age: Duration::from_secs(config.maximum_block_age_seconds),
            maximum_block_future: Duration::from_secs(config.maximum_block_future_seconds),
            maximum_provider_block_skew: config.maximum_provider_block_skew,
            chain_id: ETHEREUM_CHAIN_ID,
            address,
            signer,
            bid_gas_limit: config.bid_gas_limit,
            settle_gas_limit: config.settle_gas_limit,
            max_fee_per_gas: config.max_fee_per_gas_wei()?,
            max_priority_fee_per_gas: config.max_priority_fee_per_gas_wei()?,
            confirmations: config.confirmations,
            receipt_timeout: Duration::from_secs(config.receipt_timeout_seconds),
        };
        tracing::info!(
            event = "ethereum_client_connected",
            ethereum.chain_id = contract.chain_id,
            contract.address = %contract.address,
            provider.count = contract.rpcs.len(),
            submission_provider.count = contract.submission_rpcs.len(),
            provider.rpc_timeout_seconds = config.rpc_timeout_seconds,
            provider.maximum_block_age_seconds = contract.maximum_block_age.as_secs(),
            provider.maximum_block_future_seconds = contract.maximum_block_future.as_secs(),
            signer.loaded = contract.signer.is_some(),
            signer.address = contract
                .signer
                .as_ref()
                .map_or_else(|| "none".to_owned(), |signer| format!("{:#x}", signer.address())),
            gas.bid_limit = contract.bid_gas_limit,
            gas.settle_limit = contract.settle_gas_limit,
            fee.max_wei_per_gas = %contract.max_fee_per_gas,
            fee.priority_wei_per_gas = %contract.max_priority_fee_per_gas,
            confirmations = contract.confirmations,
            receipt_timeout_seconds = contract.receipt_timeout.as_secs(),
            "initialized Ethereum contract client"
        );
        Ok(contract)
    }

    pub const fn address(&self) -> Address {
        self.address
    }

    pub const fn confirmations(&self) -> u64 {
        self.confirmations
    }

    /// Probe every endpoint independently, require chain/runtime/EIP-1898
    /// attestation, and return candidates freshest first. A logical operation
    /// starts on the first candidate. Endpoint failure discards partial
    /// results and may restart through another candidate only at that first
    /// candidate's exact canonical block; semantic call errors stop.
    async fn read_candidates(&self) -> Result<Vec<EthereumReadOperation>> {
        self.read_candidates_from(&self.rpcs).await
    }

    async fn read_candidates_from(
        &self,
        rpcs: &[EthereumRpc],
    ) -> Result<Vec<EthereumReadOperation>> {
        let started = Instant::now();
        let host_timestamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .context("host clock is before Unix epoch")?
            .as_secs();
        let oldest_accepted = host_timestamp.saturating_sub(self.maximum_block_age.as_secs());
        let newest_accepted = host_timestamp.saturating_add(self.maximum_block_future.as_secs());
        let mut requests = tokio::task::JoinSet::new();
        for rpc in rpcs.iter().cloned() {
            let address = self.address;
            let expected_code_hash = self.expected_code_hash;
            requests.spawn(async move {
                let result = async {
                    let block: RpcBlock = rpc
                        .request("eth_getBlockByNumber", json!(["latest", false]))
                        .await?;
                    let clock = parse_clock(block, &format!("provider {} latest", rpc.index))?;
                    ensure!(
                        clock.timestamp >= oldest_accepted,
                        "Ethereum provider latest block is older than the configured host-time bound"
                    );
                    ensure!(
                        clock.timestamp <= newest_accepted,
                        "Ethereum provider latest block is implausibly ahead of host time"
                    );
                    rpc.attest(address, expected_code_hash, clock.hash).await?;
                    Ok(EthereumReadOperation {
                        rpc: rpc.clone(),
                        clock,
                    })
                }
                .await;
                (rpc.index, rpc.url.host_str().unwrap_or("unknown").to_owned(), result)
            });
        }

        let mut candidates = Vec::with_capacity(rpcs.len());
        let mut failures = Vec::new();
        while let Some(joined) = requests.join_next().await {
            let (index, host, result) = joined.context("joining Ethereum provider probe")?;
            match result {
                Ok(candidate) => {
                    tracing::debug!(
                        event = "ethereum_provider_probe_succeeded",
                        provider.index = index,
                        provider.host = host,
                        block.number = candidate.clock.number,
                        block.hash = %candidate.clock.hash,
                        block.timestamp = candidate.clock.timestamp,
                        block.base_fee_wei_per_gas = %candidate.clock.base_fee_per_gas,
                        "provider is eligible for an exact-block read operation"
                    );
                    candidates.push(candidate);
                }
                Err(error) => {
                    let rendered = crate::logging::render_error(&error);
                    tracing::warn!(
                        event = "ethereum_provider_probe_failed",
                        provider.index = index,
                        provider.host = host,
                        error = rendered,
                        "provider is unavailable for this read operation"
                    );
                    failures.push(format!("provider {index}: {error:#}"));
                }
            }
        }
        candidates.sort_by(|left, right| {
            right
                .clock
                .number
                .cmp(&left.clock.number)
                .then_with(|| right.clock.timestamp.cmp(&left.clock.timestamp))
                .then_with(|| left.rpc.index.cmp(&right.rpc.index))
        });
        ensure!(
            !candidates.is_empty(),
            "no configured Ethereum provider is responsive, attested, and EIP-1898 capable: {}",
            failures.join("; ")
        );
        tracing::debug!(
            event = "ethereum_read_candidates_selected",
            provider.eligible_indices = ?candidates.iter().map(|candidate| candidate.rpc.index).collect::<Vec<_>>(),
            provider.eligible_count = candidates.len(),
            provider.failed_count = failures.len(),
            provider.configured_count = rpcs.len(),
            block.freshest = candidates[0].clock.number,
            host.timestamp = host_timestamp,
            block.oldest_accepted_timestamp = oldest_accepted,
            block.newest_accepted_timestamp = newest_accepted,
            elapsed_ms = started.elapsed().as_millis(),
            "ordered independently attested read providers by freshness"
        );
        Ok(candidates)
    }

    async fn execute_read<T, F, Fut>(&self, name: &'static str, operation: F) -> Result<T>
    where
        F: Fn(EthereumReadOperation) -> Fut,
        Fut: Future<Output = ReadAttempt<T>>,
    {
        self.execute_read_from(&self.rpcs, name, operation).await
    }

    async fn execute_read_from<T, F, Fut>(
        &self,
        rpcs: &[EthereumRpc],
        name: &'static str,
        operation: F,
    ) -> Result<T>
    where
        F: Fn(EthereumReadOperation) -> Fut,
        Fut: Future<Output = ReadAttempt<T>>,
    {
        let candidates = self.read_candidates_from(rpcs).await?;
        let selected_clock = candidates[0].clock.clone();
        let mut failures = Vec::new();
        for (attempt_index, candidate) in candidates.into_iter().enumerate() {
            let attempt = attempt_index + 1;
            let pinned_retry = attempt_index != 0;
            let index = candidate.rpc.index;
            let host = candidate.rpc.url.host_str().unwrap_or("unknown").to_owned();
            let probed_block_number = candidate.clock.number;
            let probed_block_hash = candidate.clock.hash;
            let block_number = selected_clock.number;
            let block_hash = selected_clock.hash;
            if pinned_retry
                && let Err(error) = candidate.rpc.ensure_canonical_clock(&selected_clock).await
            {
                let rendered = crate::logging::render_error(&error);
                tracing::warn!(
                    event = "ethereum_read_operation_pin_failed",
                    operation = name,
                    attempt,
                    provider.index = index,
                    provider.host = host,
                    provider.probed_block_number = probed_block_number,
                    provider.probed_block_hash = %probed_block_hash,
                    block.number = block_number,
                    block.hash = %block_hash,
                    error = rendered,
                    "failover provider cannot serve the originally selected canonical block"
                );
                failures.push(format!(
                    "provider {index} cannot serve exact block {block_hash}: {error:#}"
                ));
                continue;
            }
            let read = EthereumReadOperation {
                rpc: candidate.rpc,
                clock: selected_clock.clone(),
            };
            tracing::debug!(
                event = "ethereum_read_operation_started",
                operation = name,
                attempt,
                provider.index = index,
                provider.host = host,
                provider.probed_block_number = probed_block_number,
                provider.probed_block_hash = %probed_block_hash,
                block.number = block_number,
                block.hash = %block_hash,
                retry.same_block = pinned_retry,
                "starting coherent exact-block read operation on one provider"
            );
            match operation(read).await {
                Ok(value) => {
                    tracing::debug!(
                        event = "ethereum_read_operation_completed",
                        operation = name,
                        attempt,
                        provider.index = index,
                        provider.host = host,
                        block.number = block_number,
                        block.hash = %block_hash,
                        retry.same_block = pinned_retry,
                        "completed coherent exact-block read operation"
                    );
                    return Ok(value);
                }
                Err(ReadOperationError::Provider(error)) => {
                    let rendered = crate::logging::render_error(&error);
                    tracing::warn!(
                        event = "ethereum_read_operation_failed_over",
                        operation = name,
                        attempt,
                        provider.index = index,
                        provider.host = host,
                        block.number = block_number,
                        block.hash = %block_hash,
                        retry.same_block = pinned_retry,
                        error = rendered,
                        "discarding the failed operation and retrying it through another provider at the same exact block"
                    );
                    failures.push(format!("provider {index}: {error:#}"));
                }
                Err(ReadOperationError::Integrity(error)) => {
                    let rendered = crate::logging::render_error(&error);
                    tracing::warn!(
                        event = "ethereum_read_operation_integrity_failed",
                        operation = name,
                        attempt,
                        provider.index = index,
                        provider.host = host,
                        block.number = block_number,
                        block.hash = %block_hash,
                        retry.same_block = pinned_retry,
                        error = rendered,
                        "completed exact-block read exposed a safety invariant failure; refusing provider failover"
                    );
                    return Err(error);
                }
                Err(ReadOperationError::Semantic(error)) => {
                    let rendered = crate::logging::render_error(&error);
                    tracing::warn!(
                        event = "ethereum_read_operation_semantic_revert",
                        operation = name,
                        attempt,
                        provider.index = index,
                        provider.host = host,
                        block.number = block_number,
                        block.hash = %block_hash,
                        retry.same_block = pinned_retry,
                        error = rendered,
                        "eth_call completed with an EVM revert; refusing provider failover"
                    );
                    return Err(error);
                }
            }
        }
        bail!(
            "every eligible Ethereum provider failed {name}: {}",
            failures.join("; ")
        )
    }

    /// Admission circuit breaker for new financial exposure. Unresponsive
    /// endpoints are simply unavailable fallbacks; responsive honest endpoints
    /// must remain within the configured lag bound and cannot report different
    /// hashes for the same height. Committed swaps do not use this gate.
    pub async fn ensure_new_exposure_provider_health(&self) -> Result<()> {
        let candidates = self.read_candidates().await?;
        let lowest = candidates
            .iter()
            .map(|candidate| candidate.clock.number)
            .min()
            .context("eligible provider set returned no block")?;
        let highest = candidates[0].clock.number;
        ensure!(
            highest - lowest <= self.maximum_provider_block_skew,
            "responsive Ethereum provider tips differ by more than the configured new-exposure bound"
        );
        for (position, left) in candidates.iter().enumerate() {
            ensure!(
                candidates.iter().skip(position + 1).all(|right| {
                    left.clock.number != right.clock.number || left.clock.hash == right.clock.hash
                }),
                "responsive Ethereum providers report different hashes at the same height"
            );
        }
        tracing::info!(
            event = "ethereum_new_exposure_provider_health_confirmed",
            provider.responsive_count = candidates.len(),
            provider.configured_count = self.rpcs.len(),
            block.lowest = lowest,
            block.highest = highest,
            maximum_provider_block_skew = self.maximum_provider_block_skew,
            "new-exposure provider circuit breaker passed"
        );
        Ok(())
    }

    pub async fn wait_until_block(&self, minimum: u64) -> Result<ChainClock> {
        let started = Instant::now();
        tracing::debug!(
            event = "ethereum_block_wait_started",
            required_block = minimum,
            timeout_seconds = self.receipt_timeout.as_secs(),
            "waiting for the freshest healthy Ethereum provider to reach required block"
        );
        loop {
            ensure!(
                started.elapsed() < self.receipt_timeout,
                "timed out waiting for EVM confirmation block"
            );
            // Every polling iteration probes all configured endpoints again,
            // so a formerly fresh provider which stalls cannot pin this wait.
            let clock = self.latest_clock().await?;
            if clock.number >= minimum {
                tracing::debug!(
                    event = "ethereum_block_wait_completed",
                    required_block = minimum,
                    observed_block = clock.number,
                    elapsed_ms = started.elapsed().as_millis(),
                    "freshest healthy Ethereum provider reached required block"
                );
                return Ok(clock);
            }
            tracing::debug!(
                event = "ethereum_block_wait_pending",
                required_block = minimum,
                observed_block = clock.number,
                remaining_blocks = minimum - clock.number,
                elapsed_ms = started.elapsed().as_millis(),
                retry_seconds = 3,
                "freshest healthy Ethereum provider has not reached required block"
            );
            sleep(Duration::from_secs(3)).await;
        }
    }

    /// Wait until `block_number` has the configured depth, then require its
    /// exact hash to remain canonical. This is used to anchor auction closure
    /// before the irreversible Monero payment.
    pub async fn wait_canonical_confirmations(
        &self,
        block_number: u64,
        block_hash: B256,
    ) -> Result<u64> {
        let started = Instant::now();
        let required = block_number
            .checked_add(self.confirmations - 1)
            .context("EVM confirmation height overflow")?;
        tracing::info!(
            event = "canonical_anchor_confirmation_started",
            anchor.block_number = block_number,
            anchor.block_hash = %block_hash,
            confirmations = self.confirmations,
            required_tip_block = required,
            "waiting for configured canonical depth on exact Ethereum anchor"
        );
        loop {
            ensure!(
                started.elapsed() < self.receipt_timeout,
                "timed out waiting for canonical EVM anchor confirmation"
            );
            let observed_tip = self
                .execute_read(
                    "canonical anchor confirmation poll",
                    move |operation| async move {
                        if operation.clock.number < required {
                            // Candidates are ordered by height, so no later
                            // endpoint can make this polling iteration ready.
                            return Ok(None);
                        }
                        let canonical = operation.block_clock(block_number).await?;
                        if canonical.hash != block_hash {
                            return Err(integrity_failure(
                                "Ethereum anchor block is no longer canonical",
                            ));
                        }
                        Ok(Some(operation.clock.number))
                    },
                )
                .await?;
            if let Some(observed_tip) = observed_tip {
                tracing::info!(
                    event = "canonical_anchor_confirmed",
                    anchor.block_number = block_number,
                    anchor.block_hash = %block_hash,
                    confirmations = self.confirmations,
                    confirmation_block = required,
                    observed_tip_block = observed_tip,
                    elapsed_ms = started.elapsed().as_millis(),
                    "exact Ethereum anchor reached configured canonical depth in one provider operation"
                );
                return Ok(required);
            }
            tracing::debug!(
                event = "canonical_anchor_confirmation_pending",
                anchor.block_number = block_number,
                anchor.block_hash = %block_hash,
                confirmations = self.confirmations,
                required_tip_block = required,
                elapsed_ms = started.elapsed().as_millis(),
                retry_seconds = 3,
                "freshest healthy Ethereum provider has not reached the required anchor depth"
            );
            sleep(Duration::from_secs(3)).await;
        }
    }

    pub fn signer_address(&self) -> Result<Address> {
        self.signer
            .as_ref()
            .map(PrivateKeySigner::address)
            .context("this command requires the Ethereum signer")
    }

    /// Read the pinned gateway route at the latest eligible canonical head. If the
    /// caller just checked a swap, the route read must extend that same chain.
    pub(crate) async fn active_sp1_route_clock(
        &self,
        swap_clock: Option<&ChainClock>,
    ) -> Result<ChainClock> {
        let gateway = Address::from_str(ETHEREUM_SP1_GATEWAY)?;
        self.execute_read("SP1 settlement route", move |operation| async move {
            if let Some(previous) = swap_clock
                && previous.hash != operation.clock.hash
            {
                if operation.clock.number <= previous.number {
                    return Err(integrity_failure(
                        "SP1 route head is behind or conflicts with the swap snapshot",
                    ));
                }
                operation.rpc.ensure_canonical_clock(previous).await?;
            }
            let call = routesCall {
                selector: SP1_GROTH16_SELECTOR.into(),
            };
            let bytes = operation
                .call_at(gateway, call.abi_encode(), None, None, None, None)
                .await?;
            if bytes.len() != 64 {
                return Err(anyhow::anyhow!("expected two ABI words from SP1 routes").into());
            }
            let route =
                routesCall::abi_decode_returns_validate(&bytes).context("decoding SP1 route")?;
            if route.frozen || route.verifier == Address::ZERO {
                return Err(integrity_failure(
                    "SP1 settlement route is frozen or missing",
                ));
            }
            Ok(operation.clock)
        })
        .await
    }

    pub async fn latest_clock(&self) -> Result<ChainClock> {
        let selected = self
            .read_candidates()
            .await?
            .into_iter()
            .next()
            .context("eligible Ethereum provider set returned no clock")?;
        tracing::debug!(
            event = "ethereum_chain_clock_selected",
            provider.index = selected.rpc.index,
            provider.host = selected.rpc.url.host_str().unwrap_or("unknown"),
            clock.number = selected.clock.number,
            clock.hash = %selected.clock.hash,
            clock.timestamp = selected.clock.timestamp,
            clock.base_fee_wei_per_gas = %selected.clock.base_fee_per_gas,
            "selected the freshest healthy provider clock"
        );
        Ok(selected.clock)
    }

    pub async fn block_clock(&self, number: u64) -> Result<ChainClock> {
        self.execute_read("numbered block read", move |operation| async move {
            operation.block_clock(number).await.provider_failure()
        })
        .await
    }

    /// Require a freshly discovered intent to have one canonical successor
    /// and to retain both its creation block and every live term used for bid
    /// preparation. Under the solver's documented reorg model, this is the
    /// final boundary before a bid may be signed.
    pub async fn validate_intent_creation_anchor(
        &self,
        swap_id: [u8; 32],
        creation_block: u64,
        creation_block_hash: B256,
        expected_live: &LiveSwap,
    ) -> Result<()> {
        let successor = creation_block
            .checked_add(1)
            .context("intent creation successor height overflow")?;
        tracing::debug!(
            event = "intent_creation_anchor_validation_started",
            swap_id = %B256::from(swap_id),
            creation.block_number = creation_block,
            creation.block_hash = %creation_block_hash,
            required_successor_block = successor,
            "validating intent creation anchor immediately before bid signing"
        );
        let expected_live = expected_live.clone();
        let clock = self
            .execute_read("intent creation anchor validation", move |operation| {
                let expected_live = expected_live.clone();
                async move {
                    if operation.clock.number < successor {
                        return Err(integrity_failure(
                            "freshest Ethereum provider has not reached the canonical successor of the intent creation block",
                        ));
                    }
                    let canonical_creation = operation.block_clock(creation_block).await?;
                    if canonical_creation.hash != creation_block_hash {
                        return Err(integrity_failure(
                            "intent creation block was replaced before bid signing",
                        ));
                    }
                    let current = operation.live_swap(self.address, swap_id).await?;
                    if current != expected_live {
                        return Err(integrity_failure(
                            "live intent differs from the snapshot used for payment preparation",
                        ));
                    }
                    Ok(operation.clock)
                }
            })
            .await?;
        tracing::info!(
            event = "intent_creation_anchor_validated",
            swap_id = %B256::from(swap_id),
            creation.block_number = creation_block,
            creation.block_hash = %creation_block_hash,
            observed_tip = clock.number,
            "validated intent creation anchor and unchanged live terms"
        );
        Ok(())
    }

    /// Refuse to sign a transaction whose configured cap cannot pay the
    /// current base fee plus its configured priority fee.
    pub fn ensure_fee_cap(&self, clock: &ChainClock) -> Result<()> {
        let required = clock
            .base_fee_per_gas
            .checked_add(self.max_priority_fee_per_gas)
            .context("current EVM fee requirement overflows u128")?;
        tracing::debug!(
            event = "ethereum_fee_cap_checked",
            block.number = clock.number,
            base_fee_wei_per_gas = %clock.base_fee_per_gas,
            priority_fee_wei_per_gas = %self.max_priority_fee_per_gas,
            required_fee_wei_per_gas = %required,
            configured_max_fee_wei_per_gas = %self.max_fee_per_gas,
            sufficient = self.max_fee_per_gas >= required,
            "checked configured EIP-1559 fee cap"
        );
        ensure!(
            self.max_fee_per_gas >= required,
            "configured max fee per gas is below current base fee plus priority fee"
        );
        Ok(())
    }

    pub async fn live_swap(&self, swap_id: [u8; 32]) -> Result<LiveSwap> {
        Ok(self.live_swap_snapshot(swap_id).await?.live)
    }

    /// Read a swap and its chain clock from one provider at one exact block.
    pub async fn live_swap_snapshot(&self, swap_id: [u8; 32]) -> Result<LiveSwapSnapshot> {
        let address = self.address;
        let snapshot = self
            .execute_read("live swap snapshot", move |operation| async move {
                let live = operation.live_swap(address, swap_id).await?;
                Ok(LiveSwapSnapshot {
                    live,
                    clock: operation.clock,
                })
            })
            .await?;
        log_live_swap(swap_id, &snapshot.live, &snapshot.clock);
        Ok(snapshot)
    }

    /// Read a transient intent only when the selected canonical block precedes
    /// its discovery-derived auction end. Checking the clock inside the exact-
    /// block operation ensures an expired/deleted intent exits without calling
    /// `getSwap`, while an open intent and its clock remain one coherent view.
    pub(crate) async fn live_swap_snapshot_before(
        &self,
        swap_id: [u8; 32],
        auction_end_timestamp: u64,
    ) -> Result<Option<LiveSwapSnapshot>> {
        let address = self.address;
        let snapshot = self
            .execute_read(
                "transient live swap snapshot",
                move |operation| async move {
                    if operation.clock.timestamp >= auction_end_timestamp {
                        tracing::debug!(
                            event = "transient_intent_auction_end_observed",
                            swap_id = %B256::from(swap_id),
                            block.number = operation.clock.number,
                            block.hash = %operation.clock.hash,
                            block.timestamp = operation.clock.timestamp,
                            intent.auction_end_timestamp = auction_end_timestamp,
                            "skipping getSwap for an expired transient intent"
                        );
                        return Ok(None);
                    }
                    let live = operation.live_swap(address, swap_id).await?;
                    Ok(Some(LiveSwapSnapshot {
                        live,
                        clock: operation.clock,
                    }))
                },
            )
            .await?;
        if let Some(snapshot) = &snapshot {
            log_live_swap(swap_id, &snapshot.live, &snapshot.clock);
        }
        Ok(snapshot)
    }

    /// Recheck a durable canonical anchor at its already-established depth and
    /// read the live swap at the same selected exact tip. This is the final
    /// coherent read boundary before an irreversible payment relay or durable
    /// loss decision.
    pub async fn live_swap_at_canonical_anchor(
        &self,
        swap_id: [u8; 32],
        anchor_number: u64,
        anchor_hash: B256,
        minimum_tip_number: u64,
    ) -> Result<LiveSwapSnapshot> {
        ensure!(
            minimum_tip_number >= anchor_number,
            "required confirmation tip precedes the swap anchor"
        );
        let address = self.address;
        let snapshot = self
            .execute_read("anchored live swap snapshot", move |operation| async move {
                if operation.clock.number < minimum_tip_number {
                    return Err(integrity_failure(
                        "freshest Ethereum provider is behind the required confirmed swap anchor depth",
                    ));
                }
                let anchor = operation.block_clock(anchor_number).await?;
                if anchor.hash != anchor_hash {
                    return Err(integrity_failure(
                        "durable Ethereum swap anchor is no longer canonical",
                    ));
                }
                let live = operation.live_swap(address, swap_id).await?;
                Ok(LiveSwapSnapshot {
                    live,
                    clock: operation.clock,
                })
            })
            .await?;
        log_live_swap(swap_id, &snapshot.live, &snapshot.clock);
        Ok(snapshot)
    }

    /// Scan a bounded canonical block range through one freshly selected
    /// provider. The range end is read before and after the log query so a
    /// mid-operation reorganization discards the entire result and fails over.
    pub async fn intent_events(&self, from: u64, to: u64) -> Result<Vec<IntentCreated>> {
        ensure!(from <= to, "intent log range is reversed");
        let signature = IEthXmrIntentSwap::IntentCreated::SIGNATURE_HASH;
        let address = self.address;
        let logs = self
            .logs(
                "intent event scan",
                from,
                to,
                json!({
                    "address": format!("{address:#x}"),
                    "fromBlock": format!("0x{from:x}"),
                    "toBlock": format!("0x{to:x}"),
                    "topics": [format!("{signature:#x}")]
                }),
            )
            .await?;
        let events = logs
            .into_iter()
            .map(|log| parse_intent_created(log, self.address, signature, from, to))
            .collect::<Result<Vec<_>>>()?;
        tracing::debug!(
            event = "ethereum_intent_events_observed",
            scan.from_block = from,
            scan.to_block = to,
            event.count = events.len(),
            "decoded IntentCreated events from one stable provider range"
        );
        Ok(events)
    }

    /// Read the unique terminal event for one swap from one stable provider
    /// range. The caller separately waits for canonical confirmation of the
    /// returned block before treating it as loss evidence.
    pub async fn terminal_event(
        &self,
        swap_id: [u8; 32],
        from: u64,
        to: u64,
    ) -> Result<Option<SwapTerminalEvent>> {
        ensure!(from <= to, "terminal event log range is reversed");
        let settled_signature = keccak256(b"SwapSettled(bytes32,bytes32)");
        let expired_signature = keccak256(b"SwapExpired(bytes32)");
        let logs = self
            .logs(
                "terminal event scan",
                from,
                to,
                json!({
                    "address": format!("{:#x}", self.address),
                    "fromBlock": format!("0x{from:x}"),
                    "toBlock": format!("0x{to:x}"),
                    "topics": [[
                        format!("{settled_signature:#x}"),
                        format!("{expired_signature:#x}")
                    ], format!("{:#x}", B256::from(swap_id))]
                }),
            )
            .await?;
        ensure!(
            logs.len() <= 1,
            "contract returned multiple terminal events for one swap"
        );
        let event = logs
            .into_iter()
            .next()
            .map(|log| {
                parse_terminal_event(
                    log,
                    self.address,
                    swap_id,
                    settled_signature,
                    expired_signature,
                    from,
                    to,
                )
            })
            .transpose()?;
        tracing::debug!(
            event = "ethereum_terminal_event_query_completed",
            swap_id = %B256::from(swap_id),
            scan.from_block = from,
            scan.to_block = to,
            event.found = event.is_some(),
            "queried terminal event through one stable provider range"
        );
        Ok(event)
    }

    /// Return the final accepted bid in a bounded stable history range.
    pub async fn last_bid_event(
        &self,
        swap_id: [u8; 32],
        from: u64,
        to: u64,
    ) -> Result<Option<BestBidChanged>> {
        ensure!(from <= to, "bid event log range is reversed");
        let signature = keccak256(b"BestBidChanged(bytes32,address,uint64)");
        let logs = self
            .logs(
                "bid event scan",
                from,
                to,
                json!({
                    "address": format!("{:#x}", self.address),
                    "fromBlock": format!("0x{from:x}"),
                    "toBlock": format!("0x{to:x}"),
                    "topics": [
                        format!("{signature:#x}"),
                        format!("{:#x}", B256::from(swap_id))
                    ]
                }),
            )
            .await?;
        let bids = logs
            .into_iter()
            .map(|log| parse_best_bid_changed(log, self.address, swap_id, signature, from, to))
            .collect::<Result<Vec<_>>>()?;
        ensure!(
            bids.windows(2).all(|pair| {
                (
                    pair[0].block_number,
                    pair[0].transaction_index,
                    pair[0].log_index,
                ) < (
                    pair[1].block_number,
                    pair[1].transaction_index,
                    pair[1].log_index,
                )
            }),
            "BestBidChanged logs are not in strict canonical order"
        );
        let bid_count = bids.len();
        let last = bids.into_iter().last();
        tracing::debug!(
            event = "ethereum_last_bid_event_observed",
            swap_id = %B256::from(swap_id),
            scan.from_block = from,
            scan.to_block = to,
            event.count = bid_count,
            final.solver = last
                .as_ref()
                .map_or_else(|| "none".to_owned(), |bid| format!("{:#x}", bid.solver)),
            final.xmr_atomic = last.as_ref().map(|bid| bid.xmr_amount),
            "decoded BestBidChanged history from one stable provider range"
        );
        Ok(last)
    }

    pub async fn deployment(&self) -> Result<Deployment> {
        let address = self.address;
        self.execute_read(
            "deployment immutable snapshot",
            move |operation| async move {
                let verifier =
                    decode_call_at(&operation, address, IEthXmrIntentSwap::SP1_VERIFIERCall {})
                        .await?;
                let program_vkey =
                    decode_call_at(&operation, address, IEthXmrIntentSwap::PROGRAM_VKEYCall {})
                        .await?;
                let bond_bps =
                    decode_call_at(&operation, address, IEthXmrIntentSwap::BOND_BPSCall {}).await?;
                let auction_seconds = decode_call_at(
                    &operation,
                    address,
                    IEthXmrIntentSwap::AUCTION_SECONDSCall {},
                )
                .await?;
                let minimum_settlement_window_seconds = decode_call_at(
                    &operation,
                    address,
                    IEthXmrIntentSwap::MIN_SETTLEMENT_WINDOW_SECONDSCall {},
                )
                .await?;
                let maximum_settlement_window_seconds = decode_call_at(
                    &operation,
                    address,
                    IEthXmrIntentSwap::MAX_SETTLEMENT_WINDOW_SECONDSCall {},
                )
                .await?;
                let verifier_selector = decode_call_at(
                    &operation,
                    address,
                    IEthXmrIntentSwap::SP1_VERIFIER_SELECTORCall {},
                )
                .await?
                .0;
                let minimum_gas_before_refund = decode_call_at(
                    &operation,
                    address,
                    IEthXmrIntentSwap::MIN_GAS_BEFORE_REFUNDCall {},
                )
                .await?;
                Ok(Deployment {
                    verifier,
                    program_vkey,
                    bond_bps,
                    auction_seconds,
                    minimum_settlement_window_seconds,
                    maximum_settlement_window_seconds,
                    verifier_selector,
                    minimum_gas_before_refund,
                })
            },
        )
        .await
    }

    /// Require the live deployment to use the reviewed guest/gateway route.
    pub async fn verify_reviewed_deployment(&self) -> Result<Deployment> {
        let deployment = self.deployment().await?;
        let expected_gateway = Address::from_str(ETHEREUM_SP1_GATEWAY).expect("constant gateway");
        let expected_vkey =
            B256::from_str(CHAINJUMP_EVM_PROGRAM_VKEY).expect("constant EVM program vkey");
        ensure!(
            deployment.verifier == expected_gateway,
            "contract uses an unreviewed SP1 gateway"
        );
        ensure!(
            deployment.program_vkey == expected_vkey,
            "contract uses an unreviewed guest vkey"
        );
        ensure!(
            deployment.verifier_selector == SP1_GROTH16_SELECTOR,
            "contract uses an unreviewed SP1 verifier selector"
        );
        ensure!(deployment.bond_bps != 0, "contract has a zero bond rate");
        ensure!(
            deployment.auction_seconds != 0,
            "contract has a zero auction duration"
        );
        ensure!(
            deployment.minimum_settlement_window_seconds != 0
                && deployment.minimum_settlement_window_seconds
                    <= deployment.maximum_settlement_window_seconds,
            "contract settlement window bounds are invalid"
        );
        ensure!(
            deployment.minimum_gas_before_refund >= U256::from(100_000),
            "contract refund gas reserve is below reviewed value"
        );
        Ok(deployment)
    }

    pub async fn account_balance(&self, address: Address) -> Result<U256> {
        let value: String = self
            .execute_read("account balance", move |operation| async move {
                operation
                    .rpc
                    .request(
                        "eth_getBalance",
                        json!([format!("{address:#x}"), operation.block_parameter()]),
                    )
                    .await
                    .provider_failure()
            })
            .await?;
        let balance = parse_quantity_u256(&value)?;
        tracing::debug!(
            event = "ethereum_account_balance_observed",
            account.address = %address,
            account.balance_wei = %balance,
            "read Ethereum account balance at an exact canonical block"
        );
        Ok(balance)
    }

    /// Read the mined transfer, canonical receipt, and account nonce together.
    /// A later outgoing transaction must never be silently swept into this handoff.
    pub(crate) async fn confirmed_withdrawal(
        &self,
        hash: B256,
        signer: Address,
    ) -> Result<ConfirmedWithdrawal> {
        self.execute_read("record ETH withdrawal", |operation| async move {
            let receipt: Option<RpcReceipt> = operation
                .rpc
                .request("eth_getTransactionReceipt", json!([hash]))
                .await?;
            let receipt = receipt
                .context("withdrawal receipt unavailable; retry the hash after confirmation")?;
            let receipt = operation
                .validate_canonical_receipt(hash, receipt, self.confirmations)
                .await?;
            let tx: Option<RpcWithdrawal> = operation
                .rpc
                .request("eth_getTransactionByHash", json!([hash]))
                .await?;
            let tx = tx.context("confirmed withdrawal transaction unavailable")?;
            if tx.hash != hash
                || tx.block_hash != receipt.block_hash
                || parse_quantity_u64(&tx.block_number)? != receipt.block_number
            {
                return Err(integrity_failure(
                    "withdrawal transaction differs from its canonical receipt",
                ));
            }
            if tx.from != signer {
                return Err(integrity_failure(
                    "withdrawal sender differs from solver signer",
                ));
            }
            let recipient = tx
                .to
                .ok_or_else(|| integrity_failure("withdrawal transaction has no recipient"))?;
            let value = parse_quantity_u256(&tx.value)?;
            if value.is_zero()
                || tx.input != "0x"
                || !matches!(
                    tx.transaction_type.as_deref(),
                    None | Some("0x0" | "0x1" | "0x2")
                )
            {
                return Err(integrity_failure(
                    "expected a plain, positive native ETH transfer",
                ));
            }
            Ok(ConfirmedWithdrawal {
                receipt,
                recipient,
                value,
                nonce: parse_quantity_u64(&tx.nonce)?,
                next_nonce: operation.account_nonce(signer).await?,
            })
        })
        .await
    }

    pub async fn account_code(&self, address: Address) -> Result<Vec<u8>> {
        let value: String = self
            .execute_read("account code", move |operation| async move {
                operation
                    .rpc
                    .request(
                        "eth_getCode",
                        json!([format!("{address:#x}"), operation.block_parameter()]),
                    )
                    .await
                    .provider_failure()
            })
            .await?;
        let code = decode_data(&value)?;
        tracing::debug!(
            event = "ethereum_account_code_observed",
            account.address = %address,
            account.code_bytes = code.len(),
            account.code_hash = %keccak256(&code),
            "read Ethereum account code at an exact canonical block"
        );
        Ok(code)
    }

    pub async fn transaction_used(&self, txid: [u8; 32]) -> Result<bool> {
        self.transaction_used_inner(txid, None).await
    }

    /// Read all live proof/settlement context from one exact canonical block.
    /// This avoids combining an award from one head, nullifier usage from another,
    /// and a deadline timestamp from a third.
    pub async fn live_swap_and_payment_usage(
        &self,
        swap_id: [u8; 32],
        txid: [u8; 32],
        output_key: Option<[u8; 32]>,
    ) -> Result<(LiveSwapSnapshot, bool)> {
        let address = self.address;
        let (snapshot, used) = self
            .execute_read("live proof context", move |operation| async move {
                let live = operation.live_swap(address, swap_id).await?;
                let used = operation.transaction_used(address, txid, None).await?;
                let output_used = if let Some(output_key) = output_key {
                    decode_call_at(
                        &operation,
                        address,
                        IEthXmrIntentSwap::usedOutputKeyCall {
                            nullifier: output_key_nullifier(&live.recipient_address, output_key),
                        },
                    )
                    .await?
                } else {
                    false
                };
                Ok((
                    LiveSwapSnapshot {
                        live,
                        clock: operation.clock,
                    },
                    used || output_used,
                ))
            })
            .await?;
        log_live_swap(swap_id, &snapshot.live, &snapshot.clock);
        tracing::debug!(
            event = "ethereum_payment_nullifier_usage_observed",
            payment.txid = %B256::from(txid),
            payment.nullifier_used = used,
            block.hash = %snapshot.clock.hash,
            "read settlement nullifiers with live swap context at one exact canonical block"
        );
        Ok((snapshot, used))
    }

    /// Read `usedTxid` at the exact canonical receipt block. This couples the
    /// post-settlement state assertion to the receipt already accepted by the
    /// caller instead of silently moving it to a newer `latest` state.
    pub async fn transaction_used_at(&self, txid: [u8; 32], block_hash: B256) -> Result<bool> {
        self.transaction_used_inner(txid, Some(block_hash)).await
    }

    async fn transaction_used_inner(
        &self,
        txid: [u8; 32],
        block_hash: Option<B256>,
    ) -> Result<bool> {
        let address = self.address;
        let used = self
            .execute_read("settlement txid usage", move |operation| async move {
                operation.transaction_used(address, txid, block_hash).await
            })
            .await?;
        tracing::debug!(
            event = "ethereum_payment_txid_usage_observed",
            payment.txid = %B256::from(txid),
            payment.txid_used = used,
            block.hash = ?block_hash,
            "read settlement txid usage at an exact canonical block"
        );
        Ok(used)
    }

    pub fn solver_bond(principal: U256, bond_bps: u32) -> Result<U256> {
        principal
            .checked_mul(U256::from(bond_bps))
            .map(|product| product / U256::from(10_000))
            .context("solver bond multiplication overflows uint256")
    }

    /// Sign but do not broadcast a bid. The caller must persist the result.
    pub async fn sign_bid(
        &self,
        swap_id: [u8; 32],
        bid_xmr_amount: u64,
        bond: U256,
        auction_end_timestamp: U256,
        local_next_nonce: Option<u64>,
    ) -> Result<SignedTransaction> {
        tracing::info!(
            event = "ethereum_bid_signing_requested",
            swap_id = %B256::from(swap_id),
            bid.xmr_atomic = bid_xmr_amount,
            bid.bond_wei = %bond,
            nonce.local_next = ?local_next_nonce,
            "preparing to simulate and sign bid transaction"
        );
        let calldata = IEthXmrIntentSwap::placeBidCall {
            swapId: B256::from(swap_id),
            bidXmrAmount: bid_xmr_amount,
        }
        .abi_encode();
        self.sign_contract_call(
            calldata,
            bond,
            self.bid_gas_limit,
            local_next_nonce,
            Some(auction_end_timestamp),
        )
        .await
    }

    /// Sign but do not broadcast settlement. The proof must already contain
    /// the route selector required by the contract.
    pub async fn sign_settlement(
        &self,
        swap_id: [u8; 32],
        txid: [u8; 32],
        output_key: [u8; 32],
        proof: Vec<u8>,
        local_next_nonce: Option<u64>,
    ) -> Result<SignedTransaction> {
        ensure!(
            proof.starts_with(&SP1_GROTH16_SELECTOR),
            "settlement proof has the wrong SP1 route selector"
        );
        tracing::info!(
            event = "ethereum_settlement_signing_requested",
            swap_id = %B256::from(swap_id),
            payment.txid = %B256::from(txid),
            proof.bytes = proof.len(),
            nonce.local_next = ?local_next_nonce,
            "preparing to simulate and sign settlement transaction"
        );
        let calldata = IEthXmrIntentSwap::settleCall {
            swapId: B256::from(swap_id),
            txid: B256::from(txid),
            outputKey: B256::from(output_key),
            proof: Bytes::from(proof),
        }
        .abi_encode();
        self.sign_contract_call(
            calldata,
            U256::ZERO,
            self.settle_gas_limit,
            local_next_nonce,
            None,
        )
        .await
    }

    async fn sign_contract_call(
        &self,
        calldata: Vec<u8>,
        value: U256,
        gas_limit: u64,
        local_next_nonce: Option<u64>,
        bid_auction_end_timestamp: Option<U256>,
    ) -> Result<SignedTransaction> {
        let started = Instant::now();
        if let Some(auction_end) = bid_auction_end_timestamp {
            ensure_bid_signing_window(auction_end, 0)?;
        }
        let signer = self
            .signer
            .as_ref()
            .context("this command requires the Ethereum signer")?;
        let signer_address = signer.address();
        let address = self.address;
        tracing::debug!(
            event = "ethereum_transaction_simulation_started",
            signer.address = %signer_address,
            contract.address = %self.address,
            transaction.value_wei = %value,
            transaction.gas_limit = gas_limit,
            transaction.calldata_bytes = calldata.len(),
            "simulating exact contract call and reading confirmed nonce in one exact-block operation"
        );
        let operation_calldata = calldata.clone();
        // Simulations disclose the full bid/proof before signing. Only an
        // endpoint explicitly approved for both exact-block reads and private
        // submission may receive this calldata; ordinary readers are never
        // a fallback, including when every private simulation fails.
        let private_read_rpcs: Vec<_> = self
            .rpcs
            .iter()
            .filter(|read| {
                self.submission_rpcs
                    .iter()
                    .any(|private| private.url == read.url)
            })
            .cloned()
            .collect();
        let (clock, provider_nonce) = self
            .execute_read_from(
                &private_read_rpcs,
                "private transaction signing preflight",
                move |operation| {
                    let calldata = operation_calldata.clone();
                    async move {
                        if let Some(auction_end) = bid_auction_end_timestamp {
                            ensure_bid_signing_window(auction_end, operation.clock.timestamp)
                                .map_err(ReadOperationError::Integrity)?;
                        }
                        operation
                            .call_at(
                                address,
                                calldata,
                                Some(signer_address),
                                Some(value),
                                Some(gas_limit),
                                None,
                            )
                            .await
                            .map_err(|error| {
                                error.context("pre-broadcast eth_call simulation failed")
                            })?;
                        let provider_nonce = if local_next_nonce.is_none() {
                            Some(operation.account_nonce(signer_address).await?)
                        } else {
                            None
                        };
                        Ok((operation.clock, provider_nonce))
                    }
                },
            )
            .await?;
        self.ensure_fee_cap(&clock)?;
        // The exact-block simulation and nonce read may outlast the auction.
        // Recheck wall time immediately before creating any new signature.
        if let Some(auction_end) = bid_auction_end_timestamp {
            ensure_bid_signing_window(auction_end, clock.timestamp)?;
        }
        tracing::debug!(
            event = "ethereum_transaction_simulation_succeeded",
            transaction.value_wei = %value,
            transaction.gas_limit = gas_limit,
            transaction.calldata_bytes = calldata.len(),
            "exact contract call simulation succeeded"
        );
        // The dedicated signer is never used outside this solver. Once the
        // first transaction has been persisted, the durable local sequence is
        // authoritative; provider mempools are allowed to differ. A new state
        // domain initializes once from confirmed state at the selected exact
        // canonical block.
        let nonce = match local_next_nonce {
            Some(nonce) => nonce,
            None => provider_nonce.context("transaction preflight omitted provider nonce")?,
        };
        tracing::debug!(
            event = "ethereum_nonce_selected",
            signer.address = %signer_address,
            transaction.nonce = nonce,
            nonce.source = if local_next_nonce.is_some() {
                "durable_state"
            } else {
                "provider_confirmed_state"
            },
            "selected dedicated signer nonce"
        );
        let transaction = TxEip1559 {
            chain_id: self.chain_id,
            nonce,
            gas_limit,
            max_fee_per_gas: self.max_fee_per_gas,
            max_priority_fee_per_gas: self.max_priority_fee_per_gas,
            to: TxKind::Call(self.address),
            value,
            access_list: AccessList::default(),
            input: Bytes::from(calldata.clone()),
        };
        let signature = signer
            .sign_hash_sync(&transaction.signature_hash())
            .context("signing EIP-1559 transaction")?;
        let signed = transaction.into_signed(signature);
        let mut raw = Vec::new();
        signed.encode_2718(&mut raw);
        let signed = SignedTransaction {
            hash: keccak256(&raw),
            nonce,
            chain_id: Some(self.chain_id),
            to: Some(self.address),
            signer: signer.address(),
            value,
            input: calldata,
            raw,
        };
        tracing::info!(
            event = "ethereum_transaction_signed",
            transaction.hash = %signed.hash,
            transaction.nonce = signed.nonce,
            transaction.signer = %signed.signer,
            transaction.to = ?signed.to,
            transaction.value_wei = %signed.value,
            transaction.calldata_bytes = signed.input.len(),
            transaction.raw_bytes = signed.raw.len(),
            transaction.gas_limit = gas_limit,
            fee.max_wei_per_gas = %self.max_fee_per_gas,
            fee.priority_wei_per_gas = %self.max_priority_fee_per_gas,
            elapsed_ms = started.elapsed().as_millis(),
            "signed EIP-1559 transaction locally; raw bytes are intentionally omitted from logs"
        );
        Ok(signed)
    }

    /// Offer an already persisted raw transaction to every explicit private
    /// submission provider, never to a read-only provider. Errors are tolerated
    /// only when at least one provider accepts or can retrieve the exact local hash. This is a
    /// liveness operation over immutable bytes, not an integrity vote.
    pub async fn broadcast(&self, transaction: &SignedTransaction) -> Result<B256> {
        let started = Instant::now();
        tracing::info!(
            event = "ethereum_broadcast_started",
            transaction.hash = %transaction.hash,
            transaction.nonce = transaction.nonce,
            transaction.raw_bytes = transaction.raw.len(),
            provider.count = self.submission_rpcs.len(),
            "offering exact persisted Ethereum transaction to every private submission provider"
        );
        let mut attempts = tokio::task::JoinSet::new();
        for (index, rpc) in self.submission_rpcs.iter().cloned().enumerate() {
            let raw = transaction.raw.clone();
            let expected = transaction.hash;
            attempts
                .spawn(async move { (index, broadcast_via_provider(&rpc, &raw, expected).await) });
        }
        let mut accepted = 0_usize;
        let mut failures = Vec::new();
        while let Some(attempt) = attempts.join_next().await {
            let (index, result) = attempt.context("joining Ethereum broadcast attempt")?;
            match result {
                Ok(()) => {
                    accepted += 1;
                    tracing::debug!(
                        event = "ethereum_broadcast_provider_accepted",
                        transaction.hash = %transaction.hash,
                        provider.index = index,
                        "provider accepted or already knew exact persisted transaction"
                    );
                }
                Err(error) => {
                    let error_chain = crate::logging::render_error(&error);
                    tracing::warn!(
                        event = "ethereum_broadcast_provider_failed",
                        transaction.hash = %transaction.hash,
                        provider.index = index,
                        error = error_chain,
                        "provider neither accepted nor retrieved exact persisted transaction"
                    );
                    failures.push(format!("provider {index}: {error:#}"));
                }
            }
        }
        ensure!(
            accepted != 0,
            "no configured Ethereum provider accepted the persisted transaction: {}",
            failures.join("; ")
        );
        if !failures.is_empty() {
            tracing::warn!(
                event = "ethereum_broadcast_partially_completed",
                transaction.hash = %transaction.hash,
                provider.accepted_count = accepted,
                provider.failed_count = failures.len(),
                provider.configured_count = self.submission_rpcs.len(),
                elapsed_ms = started.elapsed().as_millis(),
                "persisted Ethereum transaction reached at least one but not every provider"
            );
        } else {
            tracing::info!(
                event = "ethereum_broadcast_completed",
                transaction.hash = %transaction.hash,
                provider.accepted_count = accepted,
                provider.configured_count = self.submission_rpcs.len(),
                elapsed_ms = started.elapsed().as_millis(),
                "persisted Ethereum transaction reached every configured provider"
            );
        }
        Ok(transaction.hash)
    }

    /// Recover an exact canonical receipt even if every private writer rejected
    /// replay or failed its lookup. Without acknowledgement, check readers once
    /// and return promptly if still pending so the worker can retry delivery.
    /// Callers must persist only genuine acknowledgement and release signing
    /// locks before entering this receipt-read phase.
    pub(crate) async fn wait_confirmed_after_broadcast(
        &self,
        transaction_hash: B256,
        broadcast_result: Result<B256>,
    ) -> Result<ConfirmedReceipt> {
        match broadcast_result {
            Ok(_) => self.wait_confirmed(transaction_hash).await,
            Err(error) => {
                let rendered = crate::logging::render_error(&error);
                tracing::warn!(
                    event = "ethereum_broadcast_unacknowledged_receipt_recovery",
                    transaction.hash = %transaction_hash,
                    error = rendered,
                    "private writers did not acknowledge durable bytes; checking canonical receipts without assuming inclusion"
                );
                self.poll_confirmed_receipt(transaction_hash, Instant::now())
                    .await
                    .with_context(|| format!("receipt recovery after failed broadcast: {error:#}"))?
                    .ok_or_else(|| {
                        error.context(
                            "no canonical receipt after failed broadcast; exact-transaction recovery remains required",
                        )
                    })
            }
        }
    }

    pub async fn wait_confirmed(&self, transaction_hash: B256) -> Result<ConfirmedReceipt> {
        self.wait_finalized_receipt(transaction_hash).await
    }

    async fn wait_finalized_receipt(&self, transaction_hash: B256) -> Result<ConfirmedReceipt> {
        let started = Instant::now();
        tracing::info!(
            event = "ethereum_receipt_wait_started",
            transaction.hash = %transaction_hash,
            confirmations = self.confirmations,
            timeout_seconds = self.receipt_timeout.as_secs(),
            provider.configured_count = self.rpcs.len(),
            "waiting for canonical Ethereum transaction receipt"
        );
        loop {
            if started.elapsed() >= self.receipt_timeout {
                tracing::warn!(
                    event = "ethereum_receipt_wait_timed_out",
                    transaction.hash = %transaction_hash,
                    confirmations = self.confirmations,
                    elapsed_ms = started.elapsed().as_millis(),
                    "timed out waiting for canonical EVM receipt; exact-transaction recovery remains required"
                );
                bail!("timed out waiting for EVM receipt");
            }
            if let Some(receipt) = self
                .poll_confirmed_receipt(transaction_hash, started)
                .await?
            {
                return Ok(receipt);
            }
            sleep(Duration::from_secs(3)).await;
        }
    }

    async fn poll_confirmed_receipt(
        &self,
        transaction_hash: B256,
        started: Instant,
    ) -> Result<Option<ConfirmedReceipt>> {
        // Receipts do not accept an EIP-1898 block selector. Probe and
        // order endpoints first, then independently validate the first
        // positive receipt whose exact block is canonical at depth. A
        // null receipt is never authoritative and cannot suppress a
        // positive result from another healthy endpoint.
        let candidates = self.read_candidates().await?;
        let mut null_count = 0_usize;
        let mut failure_count = 0_usize;
        let mut positive_count = 0_usize;
        for operation in candidates {
            let index = operation.rpc.index;
            let receipt = match operation
                .rpc
                .request::<Option<RpcReceipt>>(
                    "eth_getTransactionReceipt",
                    json!([format!("{transaction_hash:#x}")]),
                )
                .await
            {
                Ok(Some(receipt)) => {
                    positive_count += 1;
                    receipt
                }
                Ok(None) => {
                    null_count += 1;
                    tracing::debug!(
                        event = "ethereum_receipt_provider_pending",
                        transaction.hash = %transaction_hash,
                        provider.index = index,
                        provider.head = operation.clock.number,
                        "provider returned a non-authoritative null receipt"
                    );
                    continue;
                }
                Err(error) => {
                    failure_count += 1;
                    let rendered = crate::logging::render_error(&error);
                    tracing::warn!(
                        event = "ethereum_receipt_provider_failed",
                        transaction.hash = %transaction_hash,
                        provider.index = index,
                        error = rendered,
                        "receipt provider failed; checking the next healthy endpoint"
                    );
                    continue;
                }
            };
            let validated = operation
                .validate_canonical_receipt(transaction_hash, receipt, self.confirmations)
                .await;
            match validated {
                Ok(receipt) => {
                    tracing::info!(
                        event = "ethereum_receipt_confirmed",
                        transaction.hash = %receipt.transaction_hash,
                        receipt.block_number = receipt.block_number,
                        receipt.block_hash = %receipt.block_hash,
                        receipt.succeeded = receipt.succeeded,
                        provider.index = index,
                        confirmations = self.confirmations,
                        confirmation_tip_block = operation.clock.number,
                        elapsed_ms = started.elapsed().as_millis(),
                        "one healthy provider returned a matching canonical receipt at configured depth"
                    );
                    return Ok(Some(receipt));
                }
                Err(ReadOperationError::Provider(error)) => {
                    failure_count += 1;
                    let rendered = crate::logging::render_error(&error);
                    tracing::warn!(
                        event = "ethereum_receipt_provider_validation_failed",
                        transaction.hash = %transaction_hash,
                        provider.index = index,
                        provider.host = operation.rpc.url.host_str().unwrap_or("unknown"),
                        provider.head = operation.clock.number,
                        error = rendered,
                        "provider failed while decoding or canonicalizing a positive receipt; checking the next healthy endpoint"
                    );
                    continue;
                }
                Err(ReadOperationError::Integrity(error) | ReadOperationError::Semantic(error)) => {
                    let rendered = crate::logging::render_error(&error);
                    tracing::debug!(
                        event = "ethereum_receipt_positive_observation_rejected",
                        transaction.hash = %transaction_hash,
                        provider.index = index,
                        provider.head = operation.clock.number,
                        error = rendered,
                        "positive receipt exposed pending or inconsistent chain state; refusing to let an older provider hide it"
                    );
                    // A successful positive response is state evidence, not
                    // an endpoint failure. An older provider could still
                    // consider an orphaned receipt canonical, so do not let
                    // failover hide a failed receipt invariant.
                    break;
                }
            }
        }
        tracing::debug!(
            event = "ethereum_receipt_poll_pending",
            transaction.hash = %transaction_hash,
            provider.positive_count = positive_count,
            provider.null_count = null_count,
            provider.failure_count = failure_count,
            elapsed_ms = started.elapsed().as_millis(),
            "no provider supplied a canonical receipt at configured depth"
        );
        Ok(None)
    }

    async fn logs(
        &self,
        name: &'static str,
        _from: u64,
        to: u64,
        filter: Value,
    ) -> Result<Vec<RpcLog>> {
        self.execute_read(name, move |operation| {
            let filter = filter.clone();
            async move {
                if operation.clock.number < to {
                    return Err(integrity_failure(
                        "freshest Ethereum provider is behind the requested log range",
                    ));
                }
                let before = operation.block_clock(to).await?;
                let logs: Vec<RpcLog> = operation
                    .rpc
                    .request("eth_getLogs", json!([filter]))
                    .await?;
                let after = operation.block_clock(to).await?;
                if before.hash != after.hash {
                    return Err(ReadOperationError::Provider(anyhow::anyhow!(
                        "Ethereum log-range anchor changed during the operation"
                    )));
                }
                Ok(logs)
            }
        })
        .await
    }
}

impl EthereumReadOperation {
    fn block_parameter(&self) -> Value {
        canonical_block(self.clock.hash)
    }

    async fn account_nonce(&self, address: Address) -> Result<u64> {
        let nonce: String = self
            .rpc
            .request(
                "eth_getTransactionCount",
                json!([address, self.block_parameter()]),
            )
            .await?;
        parse_quantity_u64(&nonce).context("parsing confirmed Ethereum signer nonce")
    }

    async fn block_clock(&self, number: u64) -> Result<ChainClock> {
        let block: RpcBlock = self
            .rpc
            .request(
                "eth_getBlockByNumber",
                json!([format!("0x{number:x}"), false]),
            )
            .await?;
        let clock = parse_clock(block, "numbered")?;
        ensure!(
            clock.number == number,
            "Ethereum RPC returned the wrong numbered block"
        );
        tracing::debug!(
            event = "ethereum_numbered_block_validated",
            provider.index = self.rpc.index,
            block.number = clock.number,
            block.hash = %clock.hash,
            block.timestamp = clock.timestamp,
            block.base_fee_wei_per_gas = %clock.base_fee_per_gas,
            "validated numbered block through the operation's pinned provider"
        );
        Ok(clock)
    }

    async fn validate_canonical_receipt(
        &self,
        transaction_hash: B256,
        receipt: RpcReceipt,
        confirmations: u64,
    ) -> ReadAttempt<ConfirmedReceipt> {
        // Malformed field encodings are method-specific endpoint failures. A
        // healthy provider may supply the same receipt and its canonical block.
        let status = parse_quantity_u64(&receipt.status).provider_failure()?;
        if status > 1 {
            return Err(ReadOperationError::Provider(anyhow::anyhow!(
                "EVM receipt has an invalid status"
            )));
        }
        let block_number = parse_quantity_u64(&receipt.block_number).provider_failure()?;
        let block_hash = B256::from_str(&receipt.block_hash)
            .context("parsing receipt block hash")
            .provider_failure()?;
        let returned_hash = B256::from_str(&receipt.transaction_hash)
            .context("parsing receipt tx hash")
            .provider_failure()?;
        if returned_hash != transaction_hash {
            return Err(integrity_failure("receipt has the wrong transaction hash"));
        }
        let Some(confirmation_offset) = confirmations.checked_sub(1) else {
            return Err(integrity_failure("EVM confirmation depth underflow"));
        };
        let required = block_number
            .checked_add(confirmation_offset)
            .context("EVM confirmation height overflow")
            .provider_failure()?;
        if self.clock.number < required {
            return Err(integrity_failure(
                "receipt has not reached configured confirmation depth",
            ));
        }
        // A timeout, transport error, malformed result, or wrong numbered
        // block is a failure of this provider's historical-block method. It
        // must not suppress an independently healthy receipt provider.
        let canonical = self.block_clock(block_number).await.provider_failure()?;
        if canonical.hash != block_hash {
            return Err(integrity_failure("receipt block is no longer canonical"));
        }
        Ok(ConfirmedReceipt {
            transaction_hash,
            block_number,
            block_hash,
            succeeded: status == 1,
        })
    }

    async fn call_at(
        &self,
        contract: Address,
        calldata: Vec<u8>,
        from: Option<Address>,
        value: Option<U256>,
        gas_limit: Option<u64>,
        block_hash: Option<B256>,
    ) -> ReadAttempt<Vec<u8>> {
        let mut transaction = serde_json::Map::new();
        transaction.insert("to".into(), json!(format!("{contract:#x}")));
        transaction.insert("data".into(), json!(format!("0x{}", hex::encode(calldata))));
        if let Some(from) = from {
            transaction.insert("from".into(), json!(format!("{from:#x}")));
        }
        if let Some(value) = value {
            transaction.insert("value".into(), json!(format!("0x{value:x}")));
        }
        if let Some(gas_limit) = gas_limit {
            transaction.insert("gas".into(), json!(format!("0x{gas_limit:x}")));
        }
        let block_hash = block_hash.unwrap_or(self.clock.hash);
        let block = canonical_block(block_hash);
        let output: String = self
            .rpc
            .request("eth_call", json!([Value::Object(transaction), block]))
            .await
            .map_err(|error| classify_eth_call_error(error, block_hash))?;
        decode_data(&output).provider_failure()
    }

    async fn live_swap(&self, contract: Address, swap_id: [u8; 32]) -> ReadAttempt<LiveSwap> {
        let output = self
            .call_at(
                contract,
                IEthXmrIntentSwap::getSwapCall {
                    swapId: B256::from(swap_id),
                }
                .abi_encode(),
                None,
                None,
                None,
                None,
            )
            .await?;
        decode_live_swap(&output).provider_failure()
    }

    async fn transaction_used(
        &self,
        contract: Address,
        txid: [u8; 32],
        block_hash: Option<B256>,
    ) -> ReadAttempt<bool> {
        let output = self
            .call_at(
                contract,
                IEthXmrIntentSwap::usedTxidCall {
                    txid: B256::from(txid),
                }
                .abi_encode(),
                None,
                None,
                None,
                block_hash,
            )
            .await?;
        IEthXmrIntentSwap::usedTxidCall::abi_decode_returns(&output)
            .context("decoding usedTxid result")
            .provider_failure()
    }
}

fn canonical_block(block_hash: B256) -> Value {
    json!({
        "blockHash": format!("{block_hash:#x}"),
        "requireCanonical": true
    })
}

fn classify_eth_call_error(error: anyhow::Error, block_hash: B256) -> ReadOperationError {
    let Some(rpc_error) = error.downcast_ref::<EthereumJsonRpcError>() else {
        // Transport, HTTP, timeout, malformed-envelope, and decoding failures
        // are endpoint failures. Another endpoint may restart the complete
        // operation, but only at this originally selected exact block.
        return ReadOperationError::Provider(error);
    };

    let decoded_revert = rpc_error.data.as_ref().and_then(decode_evm_revert_data);
    if let Some(reason) = decoded_revert.or_else(|| {
        rpc_error
            .message
            .to_ascii_lowercase()
            .contains("revert")
            .then(|| format!("provider-reported execution revert: {}", rpc_error.message))
    }) {
        return ReadOperationError::Semantic(error.context(format!(
            "eth_call reverted at canonical block {block_hash}: {reason}"
        )));
    }

    if rpc_error.is_retryable_endpoint_failure() {
        return ReadOperationError::Provider(error.context(
            "Ethereum RPC reported an endpoint rate or capacity failure during eth_call",
        ));
    }

    // A structured JSON-RPC error proves that the endpoint handled the
    // request, but absent recognizable revert semantics it does not prove
    // either endpoint failure or contract state. Keep the exact EIP-1898
    // block fixed if another endpoint is asked to disambiguate it.
    ReadOperationError::Provider(error.context(format!(
        "ambiguous eth_call JSON-RPC failure at canonical block {block_hash}"
    )))
}

fn decode_evm_revert_data(data: &Value) -> Option<String> {
    // Provider error-data shapes are not standardized. Traverse objects and
    // arrays iteratively so nested `originalError.data` forms are supported
    // without recursion proportional to a provider-controlled response.
    let mut pending = vec![data];
    while let Some(value) = pending.pop() {
        match value {
            Value::String(value) => {
                let Some(encoded) = value.strip_prefix("0x") else {
                    continue;
                };
                if encoded.len() < 8 || encoded.len() % 2 != 0 {
                    continue;
                }
                let Ok(bytes) = hex::decode(encoded) else {
                    continue;
                };
                if let Some(reason) = describe_evm_revert(&bytes) {
                    return Some(reason);
                }
            }
            Value::Array(values) => pending.extend(values),
            Value::Object(values) => pending.extend(values.values()),
            Value::Null | Value::Bool(_) | Value::Number(_) => {}
        }
    }
    None
}

fn describe_evm_revert(data: &[u8]) -> Option<String> {
    if let Ok(error) = IEthXmrIntentSwap::IEthXmrIntentSwapErrors::abi_decode_validate(data) {
        let signature =
            IEthXmrIntentSwap::IEthXmrIntentSwapErrors::signature_by_selector(error.selector())?;
        return Some(format!("contract error {signature}"));
    }
    if let Ok(error) = alloy::sol_types::Revert::abi_decode_validate(data) {
        return Some(error.to_string());
    }
    if let Ok(error) = alloy::sol_types::Panic::abi_decode_validate(data) {
        return Some(error.to_string());
    }
    None
}

async fn decode_call_at<C>(
    operation: &EthereumReadOperation,
    contract: Address,
    call: C,
) -> ReadAttempt<C::Return>
where
    C: alloy::sol_types::SolCall,
{
    let output = operation
        .call_at(contract, call.abi_encode(), None, None, None, None)
        .await?;
    C::abi_decode_returns(&output)
        .context("decoding immutable getter")
        .provider_failure()
}

/// Match Solidity's keccak256(abi.encode(bytes recipientAddress, bytes32 outputKey)).
fn output_key_nullifier(recipient_address: &[u8], output_key: [u8; 32]) -> B256 {
    keccak256(
        (
            Bytes::copy_from_slice(recipient_address),
            B256::from(output_key),
        )
            .abi_encode_params(),
    )
}

fn decode_live_swap(output: &[u8]) -> Result<LiveSwap> {
    let swap = IEthXmrIntentSwap::getSwapCall::abi_decode_returns(output)
        .context("decoding getSwap result")?;
    Ok(LiveSwap {
        user: swap.user,
        recipient_address: swap.recipientAddress.to_vec(),
        eth_principal: swap.ethPrincipal,
        best_solver: swap.bestSolver,
        best_xmr_amount: swap.bestXmrAmount,
        min_payment_height: swap.minPaymentHeight,
        randomx_difficulty: swap.randomxDifficulty,
        auction_end_timestamp: swap.auctionEndTimestamp,
        deadline_timestamp: swap.deadlineTimestamp,
    })
}

fn log_live_swap(swap_id: [u8; 32], live: &LiveSwap, clock: &ChainClock) {
    tracing::debug!(
        event = "ethereum_live_swap_observed",
        swap_id = %B256::from(swap_id),
        block.number = clock.number,
        block.hash = %clock.hash,
        intent.user = %live.user,
        intent.eth_principal_wei = %live.eth_principal,
        intent.best_solver = %live.best_solver,
        intent.best_xmr_atomic = live.best_xmr_amount,
        intent.minimum_payment_height = live.min_payment_height,
        intent.randomx_difficulty = %live.randomx_difficulty,
        intent.auction_end_timestamp = %live.auction_end_timestamp,
        intent.deadline_timestamp = %live.deadline_timestamp,
        intent.recipient_bytes = live.recipient_address.len(),
        "read and decoded live swap at one exact block without logging its Monero recipient"
    );
}

async fn broadcast_via_provider(rpc: &EthereumRpc, raw: &[u8], expected_hash: B256) -> Result<()> {
    let result = rpc
        .request::<String>(
            "eth_sendRawTransaction",
            json!([format!("0x{}", hex::encode(raw))]),
        )
        .await;
    match result {
        Ok(hash) => {
            let hash = B256::from_str(&hash).context("parsing broadcast transaction hash")?;
            ensure!(
                hash == expected_hash,
                "RPC returned a different transaction hash"
            );
            tracing::debug!(
                event = "ethereum_raw_transaction_submitted",
                provider.index = rpc.index,
                transaction.hash = %expected_hash,
                transaction.raw_bytes = raw.len(),
                acknowledgement = "send_raw_transaction",
                "provider accepted exact raw Ethereum transaction"
            );
            Ok(())
        }
        Err(send_error) => {
            tracing::debug!(
                event = "ethereum_raw_transaction_submission_ambiguous",
                provider.index = rpc.index,
                transaction.hash = %expected_hash,
                error = %send_error,
                "raw transaction submission failed; checking exact hash visibility"
            );
            let known: Option<RpcKnownTransaction> = rpc
                .request(
                    "eth_getTransactionByHash",
                    json!([format!("{expected_hash:#x}")]),
                )
                .await
                .with_context(|| {
                    format!("broadcast failed ({send_error:#}) and exact-hash lookup also failed")
                })?;
            let known = known.with_context(|| {
                format!("broadcast failed ({send_error:#}) and the exact transaction is unknown")
            })?;
            ensure!(
                B256::from_str(&known.hash).context("parsing retrieved transaction hash")?
                    == expected_hash,
                "provider retrieved a transaction with the wrong hash"
            );
            tracing::debug!(
                event = "ethereum_raw_transaction_recovered",
                provider.index = rpc.index,
                transaction.hash = %expected_hash,
                acknowledgement = "exact_hash_lookup",
                "provider already knew exact raw Ethereum transaction"
            );
            Ok(())
        }
    }
}

#[derive(Deserialize)]
struct RpcEnvelope {
    jsonrpc: Option<String>,
    id: Option<Value>,
    #[serde(default, deserialize_with = "deserialize_present_rpc_result")]
    result: Option<Value>,
    error: Option<RpcError>,
}

fn deserialize_present_rpc_result<'de, D>(
    deserializer: D,
) -> std::result::Result<Option<Value>, D::Error>
where
    D: Deserializer<'de>,
{
    Value::deserialize(deserializer).map(Some)
}

#[derive(Debug, Deserialize)]
struct RpcError {
    code: i64,
    message: String,
    #[serde(default)]
    data: Option<Value>,
}

/// Owned JSON-RPC error payload retained through `anyhow` contexts so the
/// `eth_call` boundary can distinguish EVM execution from endpoint failure.
#[derive(Debug)]
struct EthereumJsonRpcError {
    method: String,
    code: i64,
    message: String,
    data: Option<Value>,
}

impl fmt::Display for EthereumJsonRpcError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "Ethereum {} error {}: {}",
            self.method, self.code, self.message
        )?;
        if let Some(data) = &self.data {
            write!(formatter, "; data: {data}")?;
        }
        Ok(())
    }
}

impl std::error::Error for EthereumJsonRpcError {}

impl EthereumJsonRpcError {
    fn is_retryable_endpoint_failure(&self) -> bool {
        let message = self.message.to_ascii_lowercase();
        self.code == 429
            || self.code == -32_005
            || (self.code == -32_016 && message.contains("rate limit"))
            || (self.code == -32_012 && message.contains("credits"))
            || (self.code == -32_007 && message.contains("request limit reached"))
            || self.code == 1008
            || self.code == -32_055
            || message.contains("rate limit")
            || message.contains("rate exceeded")
            || message.contains("too many requests")
            || message.contains("credits limited")
            || message.contains("request limit")
            || message.contains("maximum number of concurrent requests")
    }
}

#[derive(Debug, Deserialize, Eq, PartialEq)]
struct RpcBlock {
    number: String,
    timestamp: String,
    hash: String,
    #[serde(rename = "baseFeePerGas")]
    base_fee_per_gas: String,
}

#[derive(Debug, Deserialize, Eq, PartialEq)]
#[serde(rename_all = "camelCase")]
struct RpcReceipt {
    transaction_hash: String,
    block_number: String,
    block_hash: String,
    status: String,
}

#[derive(Deserialize)]
struct RpcKnownTransaction {
    hash: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RpcWithdrawal {
    hash: B256,
    block_hash: B256,
    block_number: String,
    from: Address,
    to: Option<Address>,
    nonce: String,
    value: String,
    input: String,
    #[serde(rename = "type")]
    transaction_type: Option<String>,
}

#[derive(Debug, Deserialize, Eq, PartialEq)]
#[serde(rename_all = "camelCase")]
struct RpcLog {
    address: String,
    topics: Vec<String>,
    data: String,
    block_number: String,
    block_hash: String,
    transaction_hash: String,
    transaction_index: String,
    log_index: String,
    #[serde(default)]
    removed: bool,
}

fn parse_intent_created(
    log: RpcLog,
    contract: Address,
    signature: B256,
    from: u64,
    to: u64,
) -> Result<IntentCreated> {
    ensure!(
        !log.removed,
        "Ethereum provider returned a removed intent log"
    );
    let address = Address::from_str(&log.address).context("parsing intent log address")?;
    ensure!(
        address == contract,
        "intent log belongs to another contract"
    );
    ensure!(
        log.topics.len() == 3,
        "IntentCreated log has the wrong topic count"
    );
    ensure!(
        B256::from_str(&log.topics[0]).context("parsing intent event signature")? == signature,
        "intent log has the wrong event signature"
    );
    let data = decode_data(&log.data)?;
    let topics = log
        .topics
        .iter()
        .map(|topic| B256::from_str(topic).context("parsing intent log topic"))
        .collect::<Result<Vec<_>>>()?;
    let decoded = IEthXmrIntentSwap::IntentCreated::decode_raw_log_validate(topics, &data)
        .context("decoding IntentCreated log ABI")?;
    ensure!(
        decoded.encode_data() == data,
        "intent log data is not canonical ABI"
    );
    ensure!(
        !decoded.ethPrincipal.is_zero(),
        "intent log principal is zero"
    );
    B256::from_str(&log.transaction_hash).context("parsing intent log transaction hash")?;
    parse_quantity_u64(&log.transaction_index)?;
    parse_quantity_u64(&log.log_index)?;
    let block_number = parse_quantity_u64(&log.block_number)?;
    ensure!(
        (from..=to).contains(&block_number),
        "intent log is outside the requested block range"
    );
    Ok(IntentCreated {
        swap_id: decoded.swapId.0,
        block_number,
        block_hash: B256::from_str(&log.block_hash).context("parsing intent log block hash")?,
        eth_principal: decoded.ethPrincipal,
        auction_end_timestamp: u64::try_from(decoded.auctionEndTimestamp)
            .context("intent log auction timestamp does not fit host clock")?,
    })
}

#[allow(clippy::too_many_arguments)]
fn parse_terminal_event(
    log: RpcLog,
    contract: Address,
    swap_id: [u8; 32],
    settled_signature: B256,
    expired_signature: B256,
    from: u64,
    to: u64,
) -> Result<SwapTerminalEvent> {
    ensure!(
        !log.removed,
        "Ethereum provider returned a removed terminal log"
    );
    ensure!(
        Address::from_str(&log.address).context("parsing terminal log address")? == contract,
        "terminal log belongs to another contract"
    );
    ensure!(
        log.topics.len() == 2 || log.topics.len() == 3,
        "terminal log has the wrong topic count"
    );
    let signature = B256::from_str(&log.topics[0]).context("parsing terminal event signature")?;
    let logged_swap = B256::from_str(&log.topics[1]).context("parsing terminal event swap ID")?;
    ensure!(
        logged_swap == B256::from(swap_id),
        "terminal log has the wrong swap ID"
    );
    ensure!(
        decode_data(&log.data)?.is_empty(),
        "terminal event unexpectedly contains unindexed data"
    );
    let outcome = if signature == settled_signature {
        ensure!(
            log.topics.len() == 3,
            "SwapSettled log has the wrong topic count"
        );
        SwapTerminalOutcome::Settled {
            txid: B256::from_str(&log.topics[2])
                .context("parsing settled payment txid")?
                .0,
        }
    } else {
        ensure!(
            signature == expired_signature,
            "terminal log has an unknown event signature"
        );
        ensure!(
            log.topics.len() == 2,
            "SwapExpired log has the wrong topic count"
        );
        SwapTerminalOutcome::Expired
    };
    let block_number = parse_quantity_u64(&log.block_number)?;
    ensure!(
        (from..=to).contains(&block_number),
        "terminal log is outside the requested block range"
    );
    parse_quantity_u64(&log.transaction_index)?;
    parse_quantity_u64(&log.log_index)?;
    Ok(SwapTerminalEvent {
        outcome,
        block_number,
        block_hash: B256::from_str(&log.block_hash).context("parsing terminal event block hash")?,
        transaction_hash: B256::from_str(&log.transaction_hash)
            .context("parsing terminal event transaction hash")?,
    })
}

fn parse_best_bid_changed(
    log: RpcLog,
    contract: Address,
    swap_id: [u8; 32],
    signature: B256,
    from: u64,
    to: u64,
) -> Result<BestBidChanged> {
    ensure!(!log.removed, "Ethereum provider returned a removed bid log");
    ensure!(
        Address::from_str(&log.address).context("parsing bid log address")? == contract,
        "bid log belongs to another contract"
    );
    ensure!(
        log.topics.len() == 3,
        "BestBidChanged log has the wrong topic count"
    );
    ensure!(
        B256::from_str(&log.topics[0]).context("parsing bid event signature")? == signature,
        "bid log has the wrong event signature"
    );
    ensure!(
        B256::from_str(&log.topics[1]).context("parsing bid event swap ID")? == B256::from(swap_id),
        "bid log has the wrong swap ID"
    );
    let solver_word = B256::from_str(&log.topics[2]).context("parsing bid event solver")?;
    ensure!(
        solver_word[..12].iter().all(|byte| *byte == 0),
        "bid event solver address is not ABI padded"
    );
    let data = decode_data(&log.data)?;
    ensure!(
        data.len() == 32,
        "BestBidChanged log data is not one ABI word"
    );
    ensure!(
        data[..24].iter().all(|byte| *byte == 0),
        "bid event amount exceeds uint64"
    );
    let xmr_amount = u64::from_be_bytes(
        data[24..]
            .try_into()
            .expect("length was checked as one ABI word"),
    );
    let block_number = parse_quantity_u64(&log.block_number)?;
    ensure!(
        (from..=to).contains(&block_number),
        "bid log is outside the requested block range"
    );
    B256::from_str(&log.block_hash).context("parsing bid event block hash")?;
    B256::from_str(&log.transaction_hash).context("parsing bid event transaction hash")?;
    Ok(BestBidChanged {
        solver: Address::from_slice(&solver_word[12..]),
        xmr_amount,
        block_number,
        transaction_index: parse_quantity_u64(&log.transaction_index)?,
        log_index: parse_quantity_u64(&log.log_index)?,
    })
}

fn parse_clock(block: RpcBlock, description: &str) -> Result<ChainClock> {
    Ok(ChainClock {
        number: parse_quantity_u64(&block.number)?,
        timestamp: parse_quantity_u64(&block.timestamp)?,
        hash: B256::from_str(&block.hash)
            .with_context(|| format!("parsing {description} block hash"))?,
        base_fee_per_gas: u128::try_from(parse_quantity_u256(&block.base_fee_per_gas)?)
            .with_context(|| format!("{description} block base fee does not fit u128"))?,
    })
}

fn parse_quantity_u64(value: &str) -> Result<u64> {
    let digits = value
        .strip_prefix("0x")
        .context("Ethereum quantity is not 0x-prefixed")?;
    ensure!(!digits.is_empty(), "Ethereum quantity is empty");
    ensure!(
        digits == "0" || !digits.starts_with('0'),
        "Ethereum quantity has leading zeroes"
    );
    u64::from_str_radix(digits, 16).context("Ethereum quantity does not fit u64")
}

fn parse_quantity_u256(value: &str) -> Result<U256> {
    let digits = value
        .strip_prefix("0x")
        .context("Ethereum quantity is not 0x-prefixed")?;
    ensure!(!digits.is_empty(), "Ethereum quantity is empty");
    ensure!(
        digits == "0" || !digits.starts_with('0'),
        "Ethereum quantity has leading zeroes"
    );
    U256::from_str_radix(digits, 16).context("Ethereum quantity does not fit uint256")
}

fn decode_data(value: &str) -> Result<Vec<u8>> {
    let digits = value
        .strip_prefix("0x")
        .context("Ethereum data is not 0x-prefixed")?;
    ensure!(
        digits.len().is_multiple_of(2),
        "Ethereum data has odd hex length"
    );
    hex::decode(digits).context("Ethereum data is malformed hex")
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::{
        io::{Read as _, Write as _},
        net::TcpListener,
        thread,
    };

    #[test]
    fn fresh_bid_window_uses_both_clocks_and_reserves_an_inclusion_block() {
        let end = U256::from(1_000);
        for (chain, host) in [(900, 900), (987, 900), (900, 987)] {
            ensure_bid_signing_window_at(end, chain, host).unwrap();
        }
        for (chain, host) in [
            (1_000, 900),
            (900, 1_000),
            (1_001, 900),
            (900, 1_001),
            (988, 900),
            (900, 988),
            (999, 900),
            (900, 999),
        ] {
            assert!(ensure_bid_signing_window_at(end, chain, host).is_err());
        }
        assert!(ensure_bid_signing_window_at(U256::MAX, 0, 0).is_err());
        assert!(ensure_bid_signing_window_at(U256::ZERO, 0, 0).is_err());
        // A fresh exact-block snapshot can remain unchanged while wall time
        // advances during simulation or the final pre-persistence read.
        ensure_bid_signing_window_at(end, 980, 987).unwrap();
        assert!(ensure_bid_signing_window_at(end, 980, 988).is_err());
        assert!(ensure_bid_signing_window_at(end, 980, 1_004).is_err());
        ensure_bid_signing_window_at(U256::from(u64::MAX), u64::MAX - 13, 0).unwrap();
    }

    #[tokio::test]
    async fn sp1_route_read_requires_a_registered_active_verifier() {
        let head = B256::repeat_byte(0xee);
        let verifier = Address::repeat_byte(0x33);
        for (address, frozen, active) in [
            (verifier, false, true),
            (verifier, true, false),
            (Address::ZERO, false, false),
        ] {
            let (url, server) = serve_rpc(vec![sp1_route_expectation(head, address, frozen)]);
            let result = test_contract(url, 2).active_sp1_route_clock(None).await;
            if active {
                assert_eq!(result.unwrap().hash, head);
            } else {
                assert!(
                    result
                        .unwrap_err()
                        .to_string()
                        .contains("frozen or missing")
                );
            }
            server.join().unwrap();
        }

        let active = sp1_route_expectation(head, verifier, false).result;
        for result in [
            json!("0x"),
            json!(format!("{}00", active.as_str().unwrap())),
            rpc_error_result(-32000, "read unavailable", None),
        ] {
            let (url, server) = serve_rpc(vec![RpcExpectation {
                result,
                ..sp1_route_expectation(head, verifier, false)
            }]);
            assert!(
                test_contract(url, 2)
                    .active_sp1_route_clock(None)
                    .await
                    .is_err()
            );
            server.join().unwrap();
        }
    }

    #[tokio::test]
    async fn closed_bid_is_rejected_before_any_provider_request() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap())
            .parse()
            .unwrap();
        let mut contract = test_contract(url, 2);
        contract.signer =
            Some(PrivateKeySigner::from_str(&format!("0x{}", "01".repeat(32))).unwrap());
        let error = contract
            .sign_bid([0x11; 32], 1, U256::from(1), U256::from(1_000), Some(7))
            .await
            .unwrap_err();
        assert!(error.to_string().contains("auction is closed"));
        assert_eq!(
            listener.accept().unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
    }

    #[tokio::test]
    async fn fresh_bid_window_is_checked_after_successful_slow_simulation() {
        for slow in [false, true] {
            let signer = PrivateKeySigner::from_str(&format!("0x{}", "01".repeat(32))).unwrap();
            let calldata = IEthXmrIntentSwap::placeBidCall {
                swapId: B256::repeat_byte(0x11),
                bidXmrAmount: 1,
            }
            .abi_encode();
            let (url, server) = serve_rpc_with_call_delay(
                vec![RpcExpectation {
                    method: "eth_call",
                    params: json!([{
                        "to": format!("{:#x}", Address::repeat_byte(0x88)),
                        "data": format!("0x{}", hex::encode(&calldata)),
                        "from": format!("{:#x}", signer.address()),
                        "value": "0x1",
                        "gas": "0x493e0",
                    }, canonical_block(B256::repeat_byte(0xee))]),
                    result: json!("0x"),
                }],
                if slow {
                    Duration::from_secs(8)
                } else {
                    Duration::ZERO
                },
            );
            let mut contract = test_contract(url, 2);
            contract.signer = Some(signer);
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_secs();
            let result = contract
                .sign_bid([0x11; 32], 1, U256::from(1), U256::from(now + 20), Some(7))
                .await;
            if slow {
                assert!(
                    result
                        .unwrap_err()
                        .to_string()
                        .contains("full Ethereum block")
                );
            } else {
                let signed = result.unwrap();
                assert_eq!(signed.nonce, 7);
                assert_eq!(signed.input, calldata);
            }
            server.join().unwrap();
        }
    }

    #[test]
    fn exact_contract_calldata_matches_solidity_abi() {
        let swap = [0x11; 32];
        let bid = IEthXmrIntentSwap::placeBidCall {
            swapId: B256::from(swap),
            bidXmrAmount: 0x0102_0304_0506_0708,
        }
        .abi_encode();
        assert_eq!(&bid[..4], &keccak256("placeBid(bytes32,uint64)")[..4]);
        assert_eq!(&bid[4..36], &swap);
        assert_eq!(&bid[60..68], &0x0102_0304_0506_0708u64.to_be_bytes());

        let proof = SP1_GROTH16_SELECTOR.to_vec();
        let settle = IEthXmrIntentSwap::settleCall {
            swapId: B256::from(swap),
            txid: B256::repeat_byte(0x22),
            outputKey: B256::repeat_byte(0x33),
            proof: Bytes::from(proof.clone()),
        }
        .abi_encode();
        assert_eq!(
            &settle[..4],
            &keccak256("settle(bytes32,bytes32,bytes32,bytes)")[..4]
        );
        assert_eq!(&settle[68..100], &[0x33; 32]);
        assert_eq!(&settle[100..132], &U256::from(128).to_be_bytes::<32>());
        assert!(settle.windows(4).any(|window| window == proof));
    }

    #[test]
    fn recovered_settlement_requires_the_durable_output_key() {
        let signer = PrivateKeySigner::from_str(&format!("0x{}", "01".repeat(32))).unwrap();
        let transaction = TxEip1559 {
            chain_id: 1,
            nonce: 7,
            gas_limit: 500_000,
            max_fee_per_gas: 10,
            max_priority_fee_per_gas: 1,
            to: TxKind::Call(Address::repeat_byte(0x44)),
            value: U256::ZERO,
            access_list: AccessList::default(),
            input: IEthXmrIntentSwap::settleCall {
                swapId: B256::repeat_byte(0x11),
                txid: B256::repeat_byte(0x22),
                outputKey: B256::repeat_byte(0x33),
                proof: Bytes::from(SP1_GROTH16_SELECTOR.to_vec()),
            }
            .abi_encode()
            .into(),
        };
        let signature = signer
            .sign_hash_sync(&transaction.signature_hash())
            .unwrap();
        let mut raw = Vec::new();
        transaction.into_signed(signature).encode_2718(&mut raw);
        let recovered =
            SignedTransaction::from_raw_hex(&format!("0x{}", hex::encode(raw))).unwrap();
        recovered
            .ensure_settlement_call([0x11; 32], [0x22; 32], [0x33; 32])
            .unwrap();
        assert!(
            recovered
                .ensure_settlement_call([0x11; 32], [0x22; 32], [0x34; 32])
                .is_err()
        );
    }

    #[test]
    fn bond_is_exact_checked_floor_arithmetic() {
        assert_eq!(
            ChainjumpContract::solver_bond(U256::from(99), 100).unwrap(),
            U256::ZERO
        );
        assert_eq!(
            ChainjumpContract::solver_bond(U256::from(10_001), 333).unwrap(),
            U256::from(333)
        );
        assert!(ChainjumpContract::solver_bond(U256::MAX, u32::MAX).is_err());
    }

    #[test]
    fn persisted_signed_transaction_recovers_its_nonce() {
        let signer = PrivateKeySigner::from_str(&format!("0x{}", "01".repeat(32))).unwrap();
        let transaction = TxEip1559 {
            chain_id: 1,
            nonce: 7,
            gas_limit: 21_000,
            max_fee_per_gas: 10,
            max_priority_fee_per_gas: 1,
            to: TxKind::Call(Address::repeat_byte(0x11)),
            value: U256::ZERO,
            access_list: AccessList::default(),
            input: Bytes::new(),
        };
        let signature = signer
            .sign_hash_sync(&transaction.signature_hash())
            .unwrap();
        let signed = transaction.into_signed(signature);
        let mut raw = Vec::new();
        signed.encode_2718(&mut raw);
        let recovered =
            SignedTransaction::from_raw_hex(&format!("0x{}", hex::encode(raw))).unwrap();
        assert_eq!(recovered.nonce, 7);
    }

    #[test]
    fn quantities_are_canonical_and_bounded() {
        assert_eq!(parse_quantity_u64("0x0").unwrap(), 0);
        assert_eq!(parse_quantity_u64("0xff").unwrap(), 255);
        assert!(parse_quantity_u64("0x00").is_err());
        assert!(parse_quantity_u64("ff").is_err());
        assert!(parse_quantity_u64("0x10000000000000000").is_err());
    }

    fn intent_log_data(principal: U256) -> String {
        format!(
            "0x{}",
            hex::encode(
                (
                    Bytes::from(vec![b'1'; 95]),
                    principal,
                    1_u64,
                    100_u64,
                    1_u128,
                    U256::from(1_000),
                    U256::from(8_200),
                )
                    .abi_encode_params()
            )
        )
    }

    #[test]
    fn intent_log_parser_binds_contract_signature_and_range() {
        let contract = Address::repeat_byte(0x11);
        let signature = keccak256(
            b"IntentCreated(bytes32,address,bytes,uint256,uint64,uint64,uint128,uint256,uint256)",
        );
        let swap_id = B256::repeat_byte(0x22);
        let event = parse_intent_created(
            RpcLog {
                address: format!("{contract:#x}"),
                topics: vec![
                    format!("{signature:#x}"),
                    format!("{swap_id:#x}"),
                    format!("0x{}", hex::encode(Address::repeat_byte(0x33).abi_encode())),
                ],
                data: intent_log_data(U256::from(42)),
                block_number: "0x64".to_owned(),
                block_hash: format!("{:#x}", B256::repeat_byte(0x44)),
                transaction_hash: format!("{:#x}", B256::repeat_byte(0x55)),
                transaction_index: "0x0".to_owned(),
                log_index: "0x0".to_owned(),
                removed: false,
            },
            contract,
            signature,
            90,
            110,
        )
        .unwrap();
        assert_eq!(event.swap_id, swap_id.0);
        assert_eq!(event.block_number, 100);
        assert_eq!(event.eth_principal, U256::from(42));
        assert_eq!(event.auction_end_timestamp, 1_000);

        let error = parse_intent_created(
            RpcLog {
                address: format!("{contract:#x}"),
                topics: vec![format!("{signature:#x}")],
                data: "0x01".to_owned(),
                block_number: "0x64".to_owned(),
                block_hash: format!("{:#x}", B256::repeat_byte(0x44)),
                transaction_hash: format!("{:#x}", B256::repeat_byte(0x55)),
                transaction_index: "0x0".to_owned(),
                log_index: "0x0".to_owned(),
                removed: false,
            },
            contract,
            signature,
            90,
            110,
        )
        .unwrap_err();
        assert!(error.to_string().contains("topic count"));
    }

    #[test]
    fn intent_priority_decodes_full_uint256_and_rejects_malformed_abi() {
        let contract = Address::repeat_byte(0x11);
        let signature = IEthXmrIntentSwap::IntentCreated::SIGNATURE_HASH;
        let parse = |data: Vec<u8>| {
            parse_intent_created(
                RpcLog {
                    address: format!("{contract:#x}"),
                    topics: vec![
                        format!("{signature:#x}"),
                        format!("{:#x}", B256::repeat_byte(0x22)),
                        format!("0x{}", hex::encode(Address::repeat_byte(0x33).abi_encode())),
                    ],
                    data: format!("0x{}", hex::encode(data)),
                    block_number: "0x64".into(),
                    block_hash: format!("{:#x}", B256::repeat_byte(0x44)),
                    transaction_hash: format!("{:#x}", B256::repeat_byte(0x55)),
                    transaction_index: "0x0".into(),
                    log_index: "0x0".into(),
                    removed: false,
                },
                contract,
                signature,
                90,
                110,
            )
        };
        let principal = (U256::from(1) << 200) + U256::from(42);
        let valid = decode_data(&intent_log_data(principal)).unwrap();
        assert_eq!(parse(valid.clone()).unwrap().eth_principal, principal);

        let mut maximum_timestamp = valid.clone();
        maximum_timestamp[160..192].copy_from_slice(&U256::from(u64::MAX).to_be_bytes::<32>());
        assert_eq!(
            parse(maximum_timestamp).unwrap().auction_end_timestamp,
            u64::MAX
        );
        let mut overflowing_timestamp = valid.clone();
        overflowing_timestamp[160..192]
            .copy_from_slice(&(U256::from(u64::MAX) + U256::from(1)).to_be_bytes::<32>());
        assert!(
            parse(overflowing_timestamp)
                .unwrap_err()
                .to_string()
                .contains("intent log auction timestamp does not fit host clock")
        );

        let mut trailing = valid.clone();
        trailing.push(0);
        let mut overflowing_uint64 = valid.clone();
        overflowing_uint64[64] = 1;
        let mut invalid_offset = valid.clone();
        invalid_offset[..32].fill(0xff);
        for (description, invalid) in [
            ("empty", vec![]),
            ("truncated head", valid[..32].to_vec()),
            ("truncated dynamic data", valid[..valid.len() - 32].to_vec()),
            ("trailing data", trailing),
            ("uint64 overflow", overflowing_uint64),
            ("invalid dynamic offset", invalid_offset),
            (
                "zero principal",
                decode_data(&intent_log_data(U256::ZERO)).unwrap(),
            ),
        ] {
            assert!(parse(invalid).is_err(), "accepted {description}");
        }
    }

    #[test]
    fn terminal_and_bid_logs_bind_loss_evidence_to_the_exact_swap() {
        let contract = Address::repeat_byte(0x11);
        let swap_id = [0x22; 32];
        let solver = Address::repeat_byte(0x33);
        let expired_signature = keccak256(b"SwapExpired(bytes32)");
        let settled_signature = keccak256(b"SwapSettled(bytes32,bytes32)");
        let transaction_hash = B256::repeat_byte(0x55);
        let block_hash = B256::repeat_byte(0x44);
        let terminal = parse_terminal_event(
            RpcLog {
                address: format!("{contract:#x}"),
                topics: vec![
                    format!("{expired_signature:#x}"),
                    format!("{:#x}", B256::from(swap_id)),
                ],
                data: "0x".into(),
                block_number: "0x64".into(),
                block_hash: format!("{block_hash:#x}"),
                transaction_hash: format!("{transaction_hash:#x}"),
                transaction_index: "0x1".into(),
                log_index: "0x2".into(),
                removed: false,
            },
            contract,
            swap_id,
            settled_signature,
            expired_signature,
            90,
            110,
        )
        .unwrap();
        assert_eq!(terminal.outcome, SwapTerminalOutcome::Expired);
        assert_eq!(terminal.block_number, 100);
        assert_eq!(terminal.block_hash, block_hash);
        assert_eq!(terminal.transaction_hash, transaction_hash);

        let mut solver_word = [0_u8; 32];
        solver_word[12..].copy_from_slice(solver.as_slice());
        let bid_signature = keccak256(b"BestBidChanged(bytes32,address,uint64)");
        let bid = parse_best_bid_changed(
            RpcLog {
                address: format!("{contract:#x}"),
                topics: vec![
                    format!("{bid_signature:#x}"),
                    format!("{:#x}", B256::from(swap_id)),
                    format!("{:#x}", B256::from(solver_word)),
                ],
                data: format!("0x{:064x}", 42_u64),
                block_number: "0x63".into(),
                block_hash: format!("{:#x}", B256::repeat_byte(0x66)),
                transaction_hash: format!("{:#x}", B256::repeat_byte(0x77)),
                transaction_index: "0x3".into(),
                log_index: "0x4".into(),
                removed: false,
            },
            contract,
            swap_id,
            bid_signature,
            90,
            110,
        )
        .unwrap();
        assert_eq!(bid.solver, solver);
        assert_eq!(bid.xmr_amount, 42);
        assert_eq!(
            (bid.block_number, bid.transaction_index, bid.log_index),
            (99, 3, 4)
        );
    }

    #[tokio::test]
    async fn withdrawal_binds_the_confirmed_transaction_and_reads_the_nonce_at_the_same_tip() {
        let hash = B256::repeat_byte(0x11);
        let block = B256::repeat_byte(0x22);
        let signer = Address::repeat_byte(0x33);
        let recipient = Address::repeat_byte(0x44);
        let transfer = json!({
            "hash": hash, "blockHash": block, "blockNumber": "0xa", "nonce": "0x7",
            "from": signer, "to": recipient, "value": "0x2a", "input": "0x", "type": "0x2"
        });
        for change in [
            None,
            Some(("hash", json!(block))),
            Some(("blockHash", json!(hash))),
            Some(("blockNumber", json!("0xb"))),
            Some(("from", json!(recipient))),
            Some(("to", Value::Null)),
            Some(("value", json!("0x0"))),
            Some(("input", json!("0x12"))),
            Some(("type", json!("0x4"))),
        ] {
            let mut tx = transfer.clone();
            if let Some((field, value)) = &change {
                tx[*field] = value.clone();
            }
            let mut calls = vec![
                RpcExpectation {
                    method: "eth_getTransactionReceipt",
                    params: json!([hash]),
                    result: json!({"transactionHash":hash,"blockNumber":"0xa","blockHash":block,"status":"0x1"}),
                },
                RpcExpectation {
                    method: "eth_getBlockByNumber",
                    params: json!(["0xa", false]),
                    result: rpc_block(10, block),
                },
                RpcExpectation {
                    method: "eth_getTransactionByHash",
                    params: json!([hash]),
                    result: tx,
                },
            ];
            if change.is_none() {
                calls.push(RpcExpectation {
                    method: "eth_getTransactionCount",
                    params: json!([signer, canonical_block(B256::repeat_byte(0xee))]),
                    result: json!("0x8"),
                });
            }
            let (url, server) = serve_rpc(calls);
            let result = test_contract(url, 2)
                .confirmed_withdrawal(hash, signer)
                .await;
            if let Some((field, _)) = change {
                assert!(result.is_err(), "accepted invalid withdrawal field {field}");
            } else {
                let withdrawal = result.unwrap();
                assert_eq!((withdrawal.nonce, withdrawal.next_nonce), (7, 8));
                assert_eq!(withdrawal.recipient, recipient);
                assert_eq!(withdrawal.value, U256::from(42));
                assert!(withdrawal.receipt.succeeded);
            }
            server.join().unwrap();
        }
    }

    #[tokio::test]
    async fn confirmed_receipt_is_rechecked_against_the_canonical_block() {
        let transaction_hash = B256::repeat_byte(0x11);
        let receipt_block_hash = B256::repeat_byte(0x22);
        let (url, server) = serve_rpc(vec![
            RpcExpectation {
                method: "eth_getTransactionReceipt",
                params: json!([format!("{transaction_hash:#x}")]),
                result: json!({
                    "transactionHash": format!("{transaction_hash:#x}"),
                    "blockNumber": "0xa",
                    "blockHash": format!("{receipt_block_hash:#x}"),
                    "status": "0x1"
                }),
            },
            RpcExpectation {
                method: "eth_getBlockByNumber",
                params: json!(["0xa", false]),
                result: rpc_block(10, receipt_block_hash),
            },
        ]);
        let contract = test_contract(url, 2);
        let receipt = contract.wait_confirmed(transaction_hash).await.unwrap();
        assert_eq!(receipt.block_number, 10);
        assert_eq!(receipt.block_hash, receipt_block_hash);
        assert!(receipt.succeeded);
        server.join().unwrap();
    }

    #[tokio::test]
    async fn confirmed_receipt_reports_a_revert() {
        let transaction_hash = B256::repeat_byte(0x12);
        let receipt_block_hash = B256::repeat_byte(0x23);
        let (url, server) = serve_rpc(vec![
            RpcExpectation {
                method: "eth_getTransactionReceipt",
                params: json!([format!("{transaction_hash:#x}")]),
                result: json!({
                    "transactionHash": format!("{transaction_hash:#x}"),
                    "blockNumber": "0xa",
                    "blockHash": format!("{receipt_block_hash:#x}"),
                    "status": "0x0"
                }),
            },
            RpcExpectation {
                method: "eth_getBlockByNumber",
                params: json!(["0xa", false]),
                result: rpc_block(10, receipt_block_hash),
            },
        ]);
        let contract = test_contract(url, 2);
        let receipt = contract.wait_confirmed(transaction_hash).await.unwrap();
        assert_eq!(receipt.block_number, 10);
        assert_eq!(receipt.block_hash, receipt_block_hash);
        assert!(!receipt.succeeded);
        server.join().unwrap();
    }

    #[tokio::test]
    async fn confirmed_receipt_rejects_a_reorged_block() {
        let transaction_hash = B256::repeat_byte(0x44);
        let receipt_block_hash = B256::repeat_byte(0x55);
        let (url, server) = serve_rpc(vec![
            RpcExpectation {
                method: "eth_getTransactionReceipt",
                params: json!([format!("{transaction_hash:#x}")]),
                result: json!({
                    "transactionHash": format!("{transaction_hash:#x}"),
                    "blockNumber": "0x20",
                    "blockHash": format!("{receipt_block_hash:#x}"),
                    "status": "0x1"
                }),
            },
            RpcExpectation {
                method: "eth_getBlockByNumber",
                params: json!(["0x20", false]),
                result: rpc_block(32, B256::repeat_byte(0x77)),
            },
        ]);
        let contract = test_contract(url, 2);
        assert!(contract.wait_confirmed(transaction_hash).await.is_err());
        server.join().unwrap();
    }

    #[tokio::test]
    async fn receipt_canonical_hash_mismatch_is_an_integrity_failure() {
        let transaction_hash = B256::repeat_byte(0x78);
        let receipt_block_hash = B256::repeat_byte(0x79);
        let canonical_block_hash = B256::repeat_byte(0x7a);
        let (url, server) = serve_rpc(vec![RpcExpectation {
            method: "eth_getBlockByNumber",
            params: json!(["0xa", false]),
            result: rpc_block(10, canonical_block_hash),
        }]);
        let operation = EthereumReadOperation {
            rpc: EthereumRpc::new(url, 0, Duration::from_secs(2)).unwrap(),
            clock: ChainClock {
                number: 11,
                timestamp: 0x6553_f100,
                hash: B256::repeat_byte(0x7b),
                base_fee_per_gas: 1,
            },
        };
        let receipt = RpcReceipt {
            transaction_hash: format!("{transaction_hash:#x}"),
            block_number: "0xa".into(),
            block_hash: format!("{receipt_block_hash:#x}"),
            status: "0x1".into(),
        };

        let error = operation
            .validate_canonical_receipt(transaction_hash, receipt, 2)
            .await
            .unwrap_err();

        assert!(matches!(error, ReadOperationError::Integrity(_)));
        server.join().unwrap();
    }

    #[tokio::test]
    async fn award_anchor_requires_canonical_confirmation_depth() {
        let anchor_hash = B256::repeat_byte(0x91);
        let (url, server) = serve_rpc(vec![
            RpcExpectation {
                method: "eth_getBlockByNumber",
                params: json!(["latest", false]),
                result: rpc_block(11, B256::repeat_byte(0x92)),
            },
            RpcExpectation {
                method: "eth_getBlockByNumber",
                params: json!(["0xa", false]),
                result: rpc_block(10, anchor_hash),
            },
        ]);
        let contract = test_contract(url, 2);
        assert_eq!(
            contract
                .wait_canonical_confirmations(10, anchor_hash)
                .await
                .unwrap(),
            11
        );
        server.join().unwrap();
    }

    #[tokio::test]
    async fn award_anchor_rejects_a_deep_reorganization() {
        let anchor_hash = B256::repeat_byte(0xa1);
        let (url, server) = serve_rpc(vec![
            RpcExpectation {
                method: "eth_getBlockByNumber",
                params: json!(["latest", false]),
                result: rpc_block(11, B256::repeat_byte(0xa2)),
            },
            RpcExpectation {
                method: "eth_getBlockByNumber",
                params: json!(["0xa", false]),
                result: rpc_block(10, B256::repeat_byte(0xa3)),
            },
        ]);
        let contract = test_contract(url, 2);
        assert!(
            contract
                .wait_canonical_confirmations(10, anchor_hash)
                .await
                .is_err()
        );
        server.join().unwrap();
    }

    #[tokio::test]
    async fn anchor_mismatch_is_not_hidden_by_confirmation_failover() {
        let anchor_hash = B256::repeat_byte(0xa4);
        let (primary_url, primary) = serve_rpc(vec![
            RpcExpectation {
                method: "eth_getBlockByNumber",
                params: json!(["latest", false]),
                result: rpc_block(11, B256::repeat_byte(0xa5)),
            },
            RpcExpectation {
                method: "eth_getBlockByNumber",
                params: json!(["0xa", false]),
                result: rpc_block(10, B256::repeat_byte(0xa6)),
            },
        ]);
        let (secondary_url, secondary) = serve_rpc(vec![RpcExpectation {
            method: "eth_getBlockByNumber",
            params: json!(["latest", false]),
            result: rpc_block(11, B256::repeat_byte(0xa7)),
        }]);
        let contract = test_contract_with_urls(vec![primary_url, secondary_url], 2);

        let error = contract
            .wait_canonical_confirmations(10, anchor_hash)
            .await
            .unwrap_err();

        assert!(
            error
                .to_string()
                .contains("anchor block is no longer canonical")
        );
        primary.join().unwrap();
        secondary.join().unwrap();
    }

    #[tokio::test]
    async fn fresh_intent_anchor_requires_a_canonical_successor_before_live_read() {
        let creation_hash = B256::repeat_byte(0xa4);
        let (url, server) = serve_rpc(vec![RpcExpectation {
            method: "eth_getBlockByNumber",
            params: json!(["latest", false]),
            result: rpc_block(100, creation_hash),
        }]);
        let contract = test_contract(url, 2);
        let error = contract
            .validate_intent_creation_anchor([0x11; 32], 100, creation_hash, &sample_live_swap())
            .await
            .unwrap_err();
        assert!(error.to_string().contains("canonical successor"));
        server.join().unwrap();
    }

    #[tokio::test]
    async fn fresh_intent_anchor_rejects_replaced_creation_block_before_live_read() {
        let observed_hash = B256::repeat_byte(0xa5);
        let replacement_hash = B256::repeat_byte(0xa6);
        let (url, server) = serve_rpc(vec![
            RpcExpectation {
                method: "eth_getBlockByNumber",
                params: json!(["latest", false]),
                result: rpc_block(101, B256::repeat_byte(0xa7)),
            },
            RpcExpectation {
                method: "eth_getBlockByNumber",
                params: json!(["0x64", false]),
                result: rpc_block(100, replacement_hash),
            },
        ]);
        let contract = test_contract(url, 2);
        let error = contract
            .validate_intent_creation_anchor([0x11; 32], 100, observed_hash, &sample_live_swap())
            .await
            .unwrap_err();
        assert!(error.to_string().contains("creation block was replaced"));
        server.join().unwrap();
    }

    #[tokio::test]
    async fn fresh_intent_anchor_binds_every_live_term_at_the_signing_boundary() {
        let swap_id = [0x11; 32];
        let creation_hash = B256::repeat_byte(0xa8);
        let expected = sample_live_swap();
        let mut changed = expected.clone();
        changed.recipient_address.push(0xff);
        let (url, server) = serve_rpc(vec![
            RpcExpectation {
                method: "eth_getBlockByNumber",
                params: json!(["latest", false]),
                result: rpc_block(101, B256::repeat_byte(0xa9)),
            },
            RpcExpectation {
                method: "eth_getBlockByNumber",
                params: json!(["0x64", false]),
                result: rpc_block(100, creation_hash),
            },
            live_swap_expectation(swap_id, &changed, B256::repeat_byte(0xa9)),
        ]);
        let contract = test_contract(url, 2);
        let error = contract
            .validate_intent_creation_anchor(swap_id, 100, creation_hash, &expected)
            .await
            .unwrap_err();
        assert!(error.to_string().contains("live intent differs"));
        server.join().unwrap();
    }

    #[tokio::test]
    async fn fresh_intent_anchor_accepts_exact_snapshot_after_one_successor() {
        let swap_id = [0x11; 32];
        let creation_hash = B256::repeat_byte(0xaa);
        let expected = sample_live_swap();
        let (url, server) = serve_rpc(vec![
            RpcExpectation {
                method: "eth_getBlockByNumber",
                params: json!(["latest", false]),
                result: rpc_block(101, B256::repeat_byte(0xab)),
            },
            RpcExpectation {
                method: "eth_getBlockByNumber",
                params: json!(["0x64", false]),
                result: rpc_block(100, creation_hash),
            },
            live_swap_expectation(swap_id, &expected, B256::repeat_byte(0xab)),
        ]);
        let contract = test_contract(url, 2);
        contract
            .validate_intent_creation_anchor(swap_id, 100, creation_hash, &expected)
            .await
            .unwrap();
        server.join().unwrap();
    }

    #[tokio::test]
    async fn multi_read_operation_discards_partial_results_before_failover() {
        let swap_id = [0x12; 32];
        let creation_hash = B256::repeat_byte(0xac);
        let head_hash = B256::repeat_byte(0xad);
        let expected = sample_live_swap();
        let (primary_url, primary) = serve_rpc(vec![
            RpcExpectation {
                method: "eth_getBlockByNumber",
                params: json!(["latest", false]),
                result: rpc_block(101, head_hash),
            },
            RpcExpectation {
                method: "eth_getBlockByNumber",
                params: json!(["0x64", false]),
                result: rpc_block(100, creation_hash),
            },
            RpcExpectation {
                method: "eth_call",
                params: live_swap_expectation(swap_id, &expected, head_hash).params,
                result: Value::Null,
            },
        ]);
        let (secondary_url, secondary) = serve_rpc(vec![
            RpcExpectation {
                method: "eth_getBlockByNumber",
                params: json!(["latest", false]),
                result: rpc_block(101, head_hash),
            },
            RpcExpectation {
                method: "eth_getBlockByNumber",
                params: json!(["0x65", false]),
                result: rpc_block(101, head_hash),
            },
            RpcExpectation {
                method: "eth_getBlockByNumber",
                params: json!(["0x64", false]),
                result: rpc_block(100, creation_hash),
            },
            live_swap_expectation(swap_id, &expected, head_hash),
        ]);
        let contract = test_contract_with_urls(vec![primary_url, secondary_url], 2);
        contract
            .validate_intent_creation_anchor(swap_id, 100, creation_hash, &expected)
            .await
            .unwrap();
        primary.join().unwrap();
        secondary.join().unwrap();
    }

    #[test]
    fn output_key_nullifier_matches_solidity_fixture() {
        let recipient = b"4AdjxfpurQh3jkGXBaUCK19GEkqd6h4AfeYK9bfu4JT9eRNGSunPdhd43yGQYLWKxshBnnq8nRkFfPcUwfqpihwJM2iZnGr";
        let output_key =
            B256::from_str("9dca9c06dd993da5bd9b83bb90187e0980511ea4d0cce411469c1d1e4702b256")
                .unwrap();
        // Also asserted with Solidity abi.encode in EthXmrIntentSwap.t.sol.
        let expected =
            B256::from_str("d2fb92cffa0569989d39c8b55d8b20178b36ce24900b5d0e7741b11ca194299b")
                .unwrap();
        assert_eq!(output_key_nullifier(recipient, output_key.0), expected);
        assert_ne!(output_key_nullifier(recipient, [0x33; 32]), expected);
    }

    #[tokio::test]
    async fn proof_context_scopes_output_usage_to_live_recipient_at_one_block_hash() {
        let swap_id = [0x14; 32];
        let txid = [0x15; 32];
        let output_key =
            B256::from_str("9dca9c06dd993da5bd9b83bb90187e0980511ea4d0cce411469c1d1e4702b256")
                .unwrap()
                .0;
        let head_hash = B256::repeat_byte(0xb2);
        // One key is consumed for the first recipient but unused for the second.
        // Fixed Solidity-compatible hashes keep the RPC expectation independent
        // of the production hash helper and catch use of a stale recipient.
        for (recipient, nullifier, output_used) in [
            (
                b"4AdjxfpurQh3jkGXBaUCK19GEkqd6h4AfeYK9bfu4JT9eRNGSunPdhd43yGQYLWKxshBnnq8nRkFfPcUwfqpihwJM2iZnGr",
                "d2fb92cffa0569989d39c8b55d8b20178b36ce24900b5d0e7741b11ca194299b",
                true,
            ),
            (
                b"4ADT1BtbxqEWeMKp9GgPr2NeyJXXtNxvoDawpyA4WpzFcGcoHUvXeijE66DNfohE9r1bQYaBiQjEtKE7CtkTdLwiDznFzra",
                "6353e2f497d731dd06e7e7eac24c97d83a0f19273f984a4606495be05c3f0d32",
                false,
            ),
        ] {
            let mut expected = sample_live_swap();
            expected.recipient_address = recipient.to_vec();
            let used_calldata = IEthXmrIntentSwap::usedTxidCall {
                txid: B256::from(txid),
            }
            .abi_encode();
            let unused_txid = IEthXmrIntentSwap::usedTxidCall::abi_encode_returns(&false);
            let (url, server) = serve_rpc(vec![
                RpcExpectation {
                    method: "eth_getBlockByNumber",
                    params: json!(["latest", false]),
                    result: rpc_block(101, head_hash),
                },
                live_swap_expectation(swap_id, &expected, head_hash),
                RpcExpectation {
                    method: "eth_call",
                    params: json!([{
                        "to": format!("{:#x}", Address::repeat_byte(0x88)),
                        "data": format!("0x{}", hex::encode(used_calldata)),
                    }, canonical_block(head_hash)]),
                    result: json!(format!("0x{}", hex::encode(unused_txid))),
                },
                RpcExpectation {
                    method: "eth_call",
                    params: json!([{
                        "to": format!("{:#x}", Address::repeat_byte(0x88)),
                        "data": format!("0x{}", hex::encode(IEthXmrIntentSwap::usedOutputKeyCall {
                            nullifier: B256::from_str(nullifier).unwrap(),
                        }.abi_encode())),
                    }, canonical_block(head_hash)]),
                    result: json!(format!(
                        "0x{}",
                        hex::encode(IEthXmrIntentSwap::usedOutputKeyCall::abi_encode_returns(
                            &output_used
                        ))
                    )),
                },
            ]);
            let contract = test_contract(url, 2);

            let (snapshot, used) = contract
                .live_swap_and_payment_usage(swap_id, txid, Some(output_key))
                .await
                .unwrap();

            assert_eq!(snapshot.live, expected);
            assert_eq!(snapshot.clock.hash, head_hash);
            assert_eq!(used, output_used);
            server.join().unwrap();
        }
    }

    #[tokio::test]
    async fn integrity_failure_is_not_hidden_by_stale_provider_failover() {
        let swap_id = [0x13; 32];
        let creation_hash = B256::repeat_byte(0xae);
        let replacement_hash = B256::repeat_byte(0xaf);
        let expected = sample_live_swap();
        let (primary_url, primary) = serve_rpc(vec![
            RpcExpectation {
                method: "eth_getBlockByNumber",
                params: json!(["latest", false]),
                result: rpc_block(101, B256::repeat_byte(0xb0)),
            },
            RpcExpectation {
                method: "eth_getBlockByNumber",
                params: json!(["0x64", false]),
                result: rpc_block(100, replacement_hash),
            },
        ]);
        // This endpoint participates in freshness discovery but has no
        // operation expectations. An incorrect failover would therefore
        // replace the semantic error below with an all-providers-failed error.
        let (secondary_url, secondary) = serve_rpc(vec![RpcExpectation {
            method: "eth_getBlockByNumber",
            params: json!(["latest", false]),
            result: rpc_block(101, B256::repeat_byte(0xb1)),
        }]);
        let contract = test_contract_with_urls(vec![primary_url, secondary_url], 2);

        let error = contract
            .validate_intent_creation_anchor(swap_id, 100, creation_hash, &expected)
            .await
            .unwrap_err();

        assert!(error.to_string().contains("creation block was replaced"));
        primary.join().unwrap();
        secondary.join().unwrap();
    }

    #[tokio::test]
    async fn transient_snapshot_checks_auction_end_before_get_swap() {
        let swap_id = [0x15; 32];
        let head_hash = B256::repeat_byte(0xb2);
        let auction_end = 1_000;
        // With no eth_call expectation, any getSwap request after the exact
        // cutoff makes the operation fail instead of returning None.
        let (expired_url, expired_server) = serve_rpc(vec![RpcExpectation {
            method: "eth_getBlockByNumber",
            params: json!(["latest", false]),
            result: rpc_block_at(101, head_hash, auction_end),
        }]);
        let contract = test_contract(expired_url, 2);

        let expired = contract
            .live_swap_snapshot_before(swap_id, auction_end)
            .await
            .unwrap();

        assert_eq!(expired, None);
        expired_server.join().unwrap();

        let mut expected = sample_live_swap();
        expected.auction_end_timestamp = U256::from(auction_end);
        let (open_url, open_server) = serve_rpc(vec![
            RpcExpectation {
                method: "eth_getBlockByNumber",
                params: json!(["latest", false]),
                result: rpc_block_at(100, head_hash, auction_end - 1),
            },
            live_swap_expectation(swap_id, &expected, head_hash),
        ]);
        let contract = test_contract(open_url, 2);

        let open = contract
            .live_swap_snapshot_before(swap_id, auction_end)
            .await
            .unwrap()
            .unwrap();

        assert_eq!(open.live, expected);
        assert_eq!(open.clock.timestamp, auction_end - 1);
        open_server.join().unwrap();
    }

    #[tokio::test]
    async fn swap_not_found_revert_is_not_hidden_by_stale_provider_failover() {
        let swap_id = [0x16; 32];
        let fresh_hash = B256::repeat_byte(0xb3);
        let stale_hash = B256::repeat_byte(0xb4);
        let revert = IEthXmrIntentSwap::SwapNotFound {}.abi_encode();
        let (primary_url, primary) = serve_rpc(vec![
            RpcExpectation {
                method: "eth_getBlockByNumber",
                params: json!(["latest", false]),
                result: rpc_block(101, fresh_hash),
            },
            RpcExpectation {
                method: "eth_call",
                params: live_swap_expectation(swap_id, &sample_live_swap(), fresh_hash).params,
                result: rpc_error_result(
                    -32_000,
                    "execution reverted",
                    Some(json!({
                        "originalError": {
                            "data": format!("0x{}", hex::encode(revert))
                        }
                    })),
                ),
            },
        ]);
        // This provider is deliberately older. A semantic revert from the
        // fresher state must not turn into an operation against this head.
        let (secondary_url, secondary) = serve_rpc(vec![RpcExpectation {
            method: "eth_getBlockByNumber",
            params: json!(["latest", false]),
            result: rpc_block(100, stale_hash),
        }]);
        let contract = test_contract_with_urls(vec![primary_url, secondary_url], 2);

        let error = contract.live_swap_snapshot(swap_id).await.unwrap_err();

        assert!(error.to_string().contains("contract error SwapNotFound()"));
        assert!(
            !error
                .to_string()
                .contains("every eligible Ethereum provider")
        );
        assert!(error.downcast_ref::<EthereumJsonRpcError>().is_some());
        primary.join().unwrap();
        secondary.join().unwrap();
    }

    #[tokio::test]
    async fn ambiguous_eth_call_retries_only_at_the_same_block_hash() {
        let swap_id = [0x17; 32];
        let fresh_hash = B256::repeat_byte(0xb5);
        let stale_hash = B256::repeat_byte(0xb6);
        let expected = sample_live_swap();
        let (primary_url, primary) = serve_rpc(vec![
            RpcExpectation {
                method: "eth_getBlockByNumber",
                params: json!(["latest", false]),
                result: rpc_block(101, fresh_hash),
            },
            RpcExpectation {
                method: "eth_call",
                params: live_swap_expectation(swap_id, &expected, fresh_hash).params,
                result: rpc_error_result(
                    -32_603,
                    "upstream temporarily unavailable",
                    Some(json!({"detail": "request outcome is ambiguous"})),
                ),
            },
        ]);
        let (secondary_url, secondary) = serve_rpc(vec![
            RpcExpectation {
                method: "eth_getBlockByNumber",
                params: json!(["latest", false]),
                result: rpc_block(100, stale_hash),
            },
            RpcExpectation {
                method: "eth_getBlockByNumber",
                params: json!(["0x65", false]),
                result: rpc_block(101, fresh_hash),
            },
            // The endpoint may advance after its probe, but the retry remains
            // pinned to the first operation's block instead of using stale_hash.
            live_swap_expectation(swap_id, &expected, fresh_hash),
        ]);
        let contract = test_contract_with_urls(vec![primary_url, secondary_url], 2);

        let snapshot = contract.live_swap_snapshot(swap_id).await.unwrap();

        assert_eq!(snapshot.live, expected);
        assert_eq!(snapshot.clock.number, 101);
        assert_eq!(snapshot.clock.hash, fresh_hash);
        primary.join().unwrap();
        secondary.join().unwrap();
    }

    #[tokio::test]
    async fn transaction_simulation_revert_is_not_retried_at_an_older_head() {
        let fresh_hash = B256::repeat_byte(0xb7);
        let stale_hash = B256::repeat_byte(0xb8);
        let signer = Address::repeat_byte(0x77);
        let contract_address = Address::repeat_byte(0x88);
        let calldata = IEthXmrIntentSwap::placeBidCall {
            swapId: B256::repeat_byte(0x18),
            bidXmrAmount: 42,
        }
        .abi_encode();
        let revert = IEthXmrIntentSwap::AuctionClosed {}.abi_encode();
        let (primary_url, primary) = serve_rpc(vec![
            RpcExpectation {
                method: "eth_getBlockByNumber",
                params: json!(["latest", false]),
                result: rpc_block(101, fresh_hash),
            },
            RpcExpectation {
                method: "eth_call",
                params: json!([{
                    "to": format!("{contract_address:#x}"),
                    "data": format!("0x{}", hex::encode(&calldata)),
                    "from": format!("{signer:#x}"),
                    "value": "0x1",
                    "gas": "0x493e0"
                }, canonical_block(fresh_hash)]),
                result: rpc_error_result(
                    -32_000,
                    "execution reverted",
                    Some(json!(format!("0x{}", hex::encode(revert)))),
                ),
            },
        ]);
        let (secondary_url, secondary) = serve_rpc(vec![RpcExpectation {
            method: "eth_getBlockByNumber",
            params: json!(["latest", false]),
            result: rpc_block(100, stale_hash),
        }]);
        let contract = test_contract_with_urls(vec![primary_url, secondary_url], 2);
        let operation_calldata = calldata.clone();

        let error = contract
            .execute_read("test transaction simulation", move |operation| {
                let calldata = operation_calldata.clone();
                async move {
                    operation
                        .call_at(
                            contract_address,
                            calldata,
                            Some(signer),
                            Some(U256::from(1)),
                            Some(300_000),
                            None,
                        )
                        .await
                        .map(|_| ())
                }
            })
            .await
            .unwrap_err();

        assert!(error.to_string().contains("contract error AuctionClosed()"));
        assert!(
            !error
                .to_string()
                .contains("every eligible Ethereum provider")
        );
        primary.join().unwrap();
        secondary.join().unwrap();
    }

    #[tokio::test]
    async fn new_exposure_rejects_same_height_hash_conflict() {
        let (primary_url, primary) = serve_rpc(vec![RpcExpectation {
            method: "eth_getBlockByNumber",
            params: json!(["latest", false]),
            result: rpc_block(10, B256::repeat_byte(0xb1)),
        }]);
        let (secondary_url, secondary) = serve_rpc(vec![RpcExpectation {
            method: "eth_getBlockByNumber",
            params: json!(["latest", false]),
            result: rpc_block(10, B256::repeat_byte(0xb2)),
        }]);
        let contract = test_contract_with_urls(vec![primary_url, secondary_url], 2);
        let error = contract
            .ensure_new_exposure_provider_health()
            .await
            .unwrap_err();
        assert!(error.to_string().contains("different hashes"));
        primary.join().unwrap();
        secondary.join().unwrap();
    }

    #[tokio::test]
    async fn exact_read_succeeds_without_querying_a_lower_priority_provider() {
        let block_hash = B256::repeat_byte(0xb3);
        let (primary_url, primary) = serve_rpc(vec![
            RpcExpectation {
                method: "eth_getBlockByNumber",
                params: json!(["latest", false]),
                result: rpc_block(11, B256::repeat_byte(0xb4)),
            },
            RpcExpectation {
                method: "eth_getBlockByNumber",
                params: json!(["0xa", false]),
                result: rpc_block(10, block_hash),
            },
        ]);
        let (secondary_url, secondary) = serve_rpc(vec![RpcExpectation {
            method: "eth_getBlockByNumber",
            params: json!(["latest", false]),
            result: rpc_block(10, B256::repeat_byte(0xb5)),
        }]);
        let contract = test_contract_with_urls(vec![primary_url, secondary_url], 2);
        assert_eq!(contract.block_clock(10).await.unwrap().hash, block_hash);
        primary.join().unwrap();
        secondary.join().unwrap();
    }

    #[tokio::test]
    async fn latest_clock_uses_the_freshest_healthy_provider() {
        let freshest_hash = B256::repeat_byte(0xb4);
        let (primary_url, primary) = serve_rpc(vec![RpcExpectation {
            method: "eth_getBlockByNumber",
            params: json!(["latest", false]),
            result: rpc_block(12, freshest_hash),
        }]);
        let (secondary_url, secondary) = serve_rpc(vec![RpcExpectation {
            method: "eth_getBlockByNumber",
            params: json!(["latest", false]),
            result: rpc_block(10, B256::repeat_byte(0xb3)),
        }]);
        let contract = test_contract_with_urls(vec![primary_url, secondary_url], 2);
        let clock = contract.latest_clock().await.unwrap();
        assert_eq!(clock.number, 12);
        assert_eq!(clock.hash, freshest_hash);
        primary.join().unwrap();
        secondary.join().unwrap();
    }

    #[tokio::test]
    async fn provider_head_timestamp_bounds_exclude_stale_and_future_views() {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let (stale_url, stale) = serve_rpc(vec![RpcExpectation {
            method: "eth_getBlockByNumber",
            params: json!(["latest", false]),
            result: rpc_block_at(20, B256::repeat_byte(0xb5), now - 31),
        }]);
        let (current_url, current) = serve_rpc(vec![RpcExpectation {
            method: "eth_getBlockByNumber",
            params: json!(["latest", false]),
            result: rpc_block_at(19, B256::repeat_byte(0xb6), now),
        }]);
        let mut contract = test_contract_with_urls(vec![stale_url, current_url], 2);
        contract.maximum_block_age = Duration::from_secs(30);
        contract.maximum_block_future = Duration::from_secs(5);
        assert_eq!(contract.latest_clock().await.unwrap().number, 19);
        stale.join().unwrap();
        current.join().unwrap();

        let (future_url, future) = serve_rpc(vec![RpcExpectation {
            method: "eth_getBlockByNumber",
            params: json!(["latest", false]),
            result: rpc_block_at(21, B256::repeat_byte(0xb7), now + 60),
        }]);
        let mut contract = test_contract(future_url, 2);
        contract.maximum_block_age = Duration::from_secs(30);
        contract.maximum_block_future = Duration::from_secs(5);
        assert!(contract.latest_clock().await.is_err());
        future.join().unwrap();
    }

    #[tokio::test]
    async fn new_exposure_circuit_breaker_rejects_excessive_skew() {
        let (primary_url, primary) = serve_rpc(vec![RpcExpectation {
            method: "eth_getBlockByNumber",
            params: json!(["latest", false]),
            result: rpc_block(13, B256::repeat_byte(0xb5)),
        }]);
        let (secondary_url, secondary) = serve_rpc(vec![RpcExpectation {
            method: "eth_getBlockByNumber",
            params: json!(["latest", false]),
            result: rpc_block(10, B256::repeat_byte(0xb6)),
        }]);
        let contract = test_contract_with_urls(vec![primary_url, secondary_url], 2);
        assert!(
            contract
                .ensure_new_exposure_provider_health()
                .await
                .is_err()
        );
        primary.join().unwrap();
        secondary.join().unwrap();
    }

    #[tokio::test]
    async fn committed_reads_use_freshest_provider_while_broadcast_fans_out() {
        let freshest_hash = B256::repeat_byte(0xb8);
        let raw = vec![0x02, 0x12, 0x34];
        let transaction_hash = keccak256(&raw);
        let raw_text = format!("0x{}", hex::encode(&raw));
        let (primary_url, primary) = serve_rpc(vec![
            RpcExpectation {
                method: "eth_getBlockByNumber",
                params: json!(["latest", false]),
                result: rpc_block(13, freshest_hash),
            },
            RpcExpectation {
                method: "eth_sendRawTransaction",
                params: json!([raw_text.clone()]),
                result: json!(format!("{transaction_hash:#x}")),
            },
        ]);
        let (secondary_url, secondary) = serve_rpc(vec![
            RpcExpectation {
                method: "eth_getBlockByNumber",
                params: json!(["latest", false]),
                result: rpc_block(10, B256::repeat_byte(0xb7)),
            },
            RpcExpectation {
                method: "eth_sendRawTransaction",
                params: json!([raw_text]),
                result: json!(format!("{transaction_hash:#x}")),
            },
        ]);
        let contract = test_contract_with_urls(vec![primary_url, secondary_url], 2);
        let committed = contract;
        assert_eq!(committed.rpcs.len(), 2);
        assert_eq!(committed.latest_clock().await.unwrap().number, 13);
        let transaction = SignedTransaction {
            hash: transaction_hash,
            nonce: 0,
            chain_id: Some(1),
            to: Some(Address::repeat_byte(0x88)),
            signer: Address::repeat_byte(0x77),
            value: U256::ZERO,
            input: Vec::new(),
            raw,
        };
        assert_eq!(
            committed.broadcast(&transaction).await.unwrap(),
            transaction_hash
        );
        primary.join().unwrap();
        secondary.join().unwrap();
    }

    #[tokio::test]
    async fn repeated_url_slots_probe_and_broadcast_without_duplicate_transactions() {
        let block_hash = B256::repeat_byte(0xb8);
        let raw = vec![0x02, 0x12, 0x34];
        let transaction_hash = keccak256(&raw);
        let raw_text = format!("0x{}", hex::encode(&raw));
        let (url, server) = serve_rpc(vec![
            RpcExpectation {
                method: "eth_getBlockByNumber",
                params: json!(["latest", false]),
                result: rpc_block(13, block_hash),
            },
            RpcExpectation {
                method: "eth_getBlockByNumber",
                params: json!(["latest", false]),
                result: rpc_block(13, block_hash),
            },
            RpcExpectation {
                method: "eth_sendRawTransaction",
                params: json!([raw_text.clone()]),
                result: json!(format!("{transaction_hash:#x}")),
            },
            RpcExpectation {
                method: "eth_sendRawTransaction",
                params: json!([raw_text]),
                result: rpc_error_result(-32000, "already known", None),
            },
            RpcExpectation {
                method: "eth_getTransactionByHash",
                params: json!([format!("{transaction_hash:#x}")]),
                result: json!({"hash": format!("{transaction_hash:#x}")}),
            },
        ]);
        let contract = test_contract_with_urls(vec![url.clone(), url], 2);
        assert_eq!(contract.rpcs.len(), 2);
        assert_eq!(contract.submission_rpcs.len(), 2);
        let clock = contract.latest_clock().await.unwrap();
        assert_eq!((clock.number, clock.hash), (13, block_hash));
        let transaction = SignedTransaction {
            hash: transaction_hash,
            nonce: 7,
            chain_id: Some(1),
            to: Some(contract.address()),
            signer: Address::repeat_byte(0x77),
            value: U256::ZERO,
            input: Vec::new(),
            raw,
        };
        assert_eq!(
            contract.broadcast(&transaction).await.unwrap(),
            transaction_hash
        );
        server.join().unwrap();
    }

    #[tokio::test]
    async fn committed_read_ignores_lagging_provider_without_ancestor_voting() {
        let lagging_hash = B256::repeat_byte(0xbf);
        let latest_hash = B256::repeat_byte(0xc0);
        let (primary_url, primary) = serve_rpc(vec![RpcExpectation {
            method: "eth_getBlockByNumber",
            params: json!(["latest", false]),
            result: rpc_block(13, latest_hash),
        }]);
        let (secondary_url, secondary) = serve_rpc(vec![RpcExpectation {
            method: "eth_getBlockByNumber",
            params: json!(["latest", false]),
            result: rpc_block(13, latest_hash),
        }]);
        let (tertiary_url, tertiary) = serve_rpc(vec![RpcExpectation {
            method: "eth_getBlockByNumber",
            params: json!(["latest", false]),
            result: rpc_block(10, lagging_hash),
        }]);
        let contract = test_contract_with_urls(vec![primary_url, secondary_url, tertiary_url], 2);
        assert_eq!(contract.latest_clock().await.unwrap().hash, latest_hash);
        primary.join().unwrap();
        secondary.join().unwrap();
        tertiary.join().unwrap();
    }

    #[tokio::test]
    async fn failed_read_restarts_on_next_provider_at_selected_block() {
        let latest_hash = B256::repeat_byte(0xb9);
        let numbered_hash = B256::repeat_byte(0xba);
        let (primary_url, primary) = serve_rpc(vec![
            RpcExpectation {
                method: "eth_getBlockByNumber",
                params: json!(["latest", false]),
                result: rpc_block(13, latest_hash),
            },
            RpcExpectation {
                method: "eth_getBlockByNumber",
                params: json!(["0xa", false]),
                result: Value::Null,
            },
        ]);
        let (secondary_url, secondary) = serve_rpc(vec![
            RpcExpectation {
                method: "eth_getBlockByNumber",
                params: json!(["latest", false]),
                result: rpc_block(13, latest_hash),
            },
            RpcExpectation {
                method: "eth_getBlockByNumber",
                params: json!(["0xd", false]),
                result: rpc_block(13, latest_hash),
            },
            RpcExpectation {
                method: "eth_getBlockByNumber",
                params: json!(["0xa", false]),
                result: rpc_block(10, numbered_hash),
            },
        ]);
        let contract = test_contract_with_urls(vec![primary_url, secondary_url], 2);
        let clock = contract.block_clock(10).await.unwrap();
        assert_eq!(clock.number, 10);
        assert_eq!(clock.hash, numbered_hash);
        primary.join().unwrap();
        secondary.join().unwrap();
    }

    #[tokio::test]
    async fn provider_failure_cannot_move_live_read_to_an_older_head() {
        let swap_id = [0x19; 32];
        let fresh_hash = B256::repeat_byte(0xbd);
        let stale_hash = B256::repeat_byte(0xbe);
        let expected = sample_live_swap();
        let (primary_url, primary) = serve_rpc(vec![
            RpcExpectation {
                method: "eth_getBlockByNumber",
                params: json!(["latest", false]),
                result: rpc_block(101, fresh_hash),
            },
            RpcExpectation {
                method: "eth_call",
                params: live_swap_expectation(swap_id, &expected, fresh_hash).params,
                result: Value::Null,
            },
        ]);
        let (secondary_url, secondary) = serve_rpc(vec![
            RpcExpectation {
                method: "eth_getBlockByNumber",
                params: json!(["latest", false]),
                result: rpc_block(100, stale_hash),
            },
            RpcExpectation {
                method: "eth_getBlockByNumber",
                params: json!(["0x65", false]),
                result: Value::Null,
            },
        ]);
        let contract = test_contract_with_urls(vec![primary_url, secondary_url], 2);

        let error = contract.live_swap_snapshot(swap_id).await.unwrap_err();

        assert!(
            error
                .to_string()
                .contains("every eligible Ethereum provider failed")
        );
        assert!(format!("{error:#}").contains("does not serve originally selected block 101"));
        primary.join().unwrap();
        secondary.join().unwrap();
    }

    #[tokio::test]
    async fn canonical_wait_selects_fresh_provider_when_primary_stalls() {
        let stalled_hash = B256::repeat_byte(0xc7);
        let fresh_hash = B256::repeat_byte(0xc8);
        let (primary_url, primary) = serve_rpc(vec![RpcExpectation {
            method: "eth_getBlockByNumber",
            params: json!(["latest", false]),
            result: rpc_block(100, stalled_hash),
        }]);
        let (secondary_url, secondary) = serve_rpc(vec![
            RpcExpectation {
                method: "eth_getBlockByNumber",
                params: json!(["latest", false]),
                result: rpc_block(101, fresh_hash),
            },
            RpcExpectation {
                method: "eth_getBlockByNumber",
                params: json!(["0x64", false]),
                result: rpc_block(100, stalled_hash),
            },
        ]);
        let committed = test_contract_with_urls(vec![primary_url, secondary_url], 2);

        let confirmation = committed
            .wait_canonical_confirmations(100, stalled_hash)
            .await
            .unwrap();

        assert_eq!(confirmation, 101);
        primary.join().unwrap();
        secondary.join().unwrap();
    }

    #[tokio::test]
    async fn read_operation_does_not_vote_on_unused_provider_responses() {
        let latest_hash = B256::repeat_byte(0xbb);
        let (primary_url, primary) = serve_rpc(vec![
            RpcExpectation {
                method: "eth_getBlockByNumber",
                params: json!(["latest", false]),
                result: rpc_block(13, latest_hash),
            },
            RpcExpectation {
                method: "eth_getBlockByNumber",
                params: json!(["0xa", false]),
                result: rpc_block(10, B256::repeat_byte(0xbc)),
            },
        ]);
        let (secondary_url, secondary) = serve_rpc(vec![RpcExpectation {
            method: "eth_getBlockByNumber",
            params: json!(["latest", false]),
            result: rpc_block(13, latest_hash),
        }]);
        let contract = test_contract_with_urls(vec![primary_url, secondary_url], 2);
        let clock = contract.block_clock(10).await.unwrap();
        assert_eq!(clock.hash, B256::repeat_byte(0xbc));
        primary.join().unwrap();
        secondary.join().unwrap();
    }

    #[tokio::test]
    async fn read_operation_requires_one_successful_provider() {
        let latest_hash = B256::repeat_byte(0xbe);
        let (primary_url, primary) = serve_rpc(vec![
            RpcExpectation {
                method: "eth_getBlockByNumber",
                params: json!(["latest", false]),
                result: rpc_block(13, latest_hash),
            },
            RpcExpectation {
                method: "eth_getBlockByNumber",
                params: json!(["0xa", false]),
                result: Value::Null,
            },
        ]);
        let (secondary_url, secondary) = serve_rpc(vec![
            RpcExpectation {
                method: "eth_getBlockByNumber",
                params: json!(["latest", false]),
                result: rpc_block(13, latest_hash),
            },
            RpcExpectation {
                method: "eth_getBlockByNumber",
                params: json!(["0xd", false]),
                result: rpc_block(13, latest_hash),
            },
            RpcExpectation {
                method: "eth_getBlockByNumber",
                params: json!(["0xa", false]),
                result: Value::Null,
            },
        ]);
        let contract = test_contract_with_urls(vec![primary_url, secondary_url], 2);
        let error = contract.block_clock(10).await.unwrap_err();
        assert!(
            error
                .to_string()
                .contains("every eligible Ethereum provider failed")
        );
        primary.join().unwrap();
        secondary.join().unwrap();
    }

    #[tokio::test]
    async fn new_exposure_rejects_provider_skew_without_ancestor_voting() {
        let common_hash = B256::repeat_byte(0xba);
        let (primary_url, primary) = serve_rpc(vec![RpcExpectation {
            method: "eth_getBlockByNumber",
            params: json!(["latest", false]),
            result: rpc_block(13, B256::repeat_byte(0xb9)),
        }]);
        let (secondary_url, secondary) = serve_rpc(vec![RpcExpectation {
            method: "eth_getBlockByNumber",
            params: json!(["latest", false]),
            result: rpc_block(12, B256::repeat_byte(0xbc)),
        }]);
        let (tertiary_url, tertiary) = serve_rpc(vec![RpcExpectation {
            method: "eth_getBlockByNumber",
            params: json!(["latest", false]),
            result: rpc_block(10, common_hash),
        }]);
        let contract = test_contract_with_urls(vec![primary_url, secondary_url, tertiary_url], 2);
        let error = contract
            .ensure_new_exposure_provider_health()
            .await
            .unwrap_err();
        assert!(error.to_string().contains("configured new-exposure bound"));
        primary.join().unwrap();
        secondary.join().unwrap();
        tertiary.join().unwrap();
    }

    #[tokio::test]
    async fn read_can_use_the_only_reachable_eip1898_provider() {
        let runtime = vec![0x60, 0x00];
        let expected_code_hash = keccak256(&runtime);
        let head_hash = B256::repeat_byte(0xbc);
        let (primary_url, primary) = serve_rpc(vec![
            RpcExpectation {
                method: "eth_getBlockByNumber",
                params: json!(["latest", false]),
                result: rpc_block(13, head_hash),
            },
            RpcExpectation {
                method: "eth_chainId",
                params: json!([]),
                result: json!("0x1"),
            },
            RpcExpectation {
                method: "eth_getCode",
                params: json!([
                    format!("{:#x}", Address::repeat_byte(0x88)),
                    canonical_block(head_hash)
                ]),
                result: json!(format!("0x{}", hex::encode(runtime))),
            },
        ]);
        let unavailable = TcpListener::bind("127.0.0.1:0").unwrap();
        let unavailable_url: Url = format!("http://{}", unavailable.local_addr().unwrap())
            .parse()
            .unwrap();
        drop(unavailable);
        let mut contract = test_contract_with_urls(vec![primary_url, unavailable_url], 2);
        contract.expected_code_hash = expected_code_hash;
        for rpc in &mut contract.rpcs {
            rpc.attested = Arc::new(Mutex::new(false));
        }
        let committed = contract;
        assert_eq!(committed.rpcs.len(), 2);
        assert_eq!(committed.latest_clock().await.unwrap().number, 13);
        primary.join().unwrap();
    }

    #[tokio::test]
    async fn first_canonical_positive_receipt_needs_no_provider_vote() {
        let transaction_hash = B256::repeat_byte(0xc1);
        let receipt_hash = B256::repeat_byte(0xc2);
        let head_hash = B256::repeat_byte(0xc0);
        let (primary_url, primary) = serve_rpc(vec![
            RpcExpectation {
                method: "eth_getBlockByNumber",
                params: json!(["latest", false]),
                result: rpc_block(13, head_hash),
            },
            RpcExpectation {
                method: "eth_getTransactionReceipt",
                params: json!([format!("{transaction_hash:#x}")]),
                result: json!({
                    "transactionHash": format!("{transaction_hash:#x}"),
                    "blockNumber": "0xa",
                    "blockHash": format!("{receipt_hash:#x}"),
                    "status": "0x1"
                }),
            },
            RpcExpectation {
                method: "eth_getBlockByNumber",
                params: json!(["0xa", false]),
                result: rpc_block(10, receipt_hash),
            },
        ]);
        let (secondary_url, secondary) = serve_rpc(vec![RpcExpectation {
            method: "eth_getBlockByNumber",
            params: json!(["latest", false]),
            result: rpc_block(13, head_hash),
        }]);
        let contract = test_contract_with_urls(vec![primary_url, secondary_url], 2);
        let receipt = contract.wait_confirmed(transaction_hash).await.unwrap();
        assert_eq!(receipt.block_hash, receipt_hash);
        primary.join().unwrap();
        secondary.join().unwrap();
    }

    #[tokio::test]
    async fn receipt_recovery_tolerates_one_null_provider() {
        let transaction_hash = B256::repeat_byte(0xc4);
        let latest_hash = B256::repeat_byte(0xc5);
        let receipt_block_hash = B256::repeat_byte(0xc6);
        let (primary_url, primary) = serve_rpc(vec![
            RpcExpectation {
                method: "eth_getBlockByNumber",
                params: json!(["latest", false]),
                result: rpc_block(13, latest_hash),
            },
            RpcExpectation {
                method: "eth_getTransactionReceipt",
                params: json!([format!("{transaction_hash:#x}")]),
                result: Value::Null,
            },
        ]);
        let (secondary_url, secondary) = serve_rpc(vec![
            RpcExpectation {
                method: "eth_getBlockByNumber",
                params: json!(["latest", false]),
                result: rpc_block(13, latest_hash),
            },
            RpcExpectation {
                method: "eth_getTransactionReceipt",
                params: json!([format!("{transaction_hash:#x}")]),
                result: json!({
                    "transactionHash": format!("{transaction_hash:#x}"),
                    "blockNumber": "0xa",
                    "blockHash": format!("{receipt_block_hash:#x}"),
                    "status": "0x1"
                }),
            },
            RpcExpectation {
                method: "eth_getBlockByNumber",
                params: json!(["0xa", false]),
                result: rpc_block(10, receipt_block_hash),
            },
        ]);
        let contract = test_contract_with_urls(vec![primary_url, secondary_url], 2);
        let committed = contract;
        let receipt = committed.wait_confirmed(transaction_hash).await.unwrap();
        assert_eq!(receipt.transaction_hash, transaction_hash);
        assert_eq!(receipt.block_hash, receipt_block_hash);
        assert!(receipt.succeeded);
        primary.join().unwrap();
        secondary.join().unwrap();
    }

    #[tokio::test]
    async fn receipt_canonicalization_failure_uses_next_healthy_provider() {
        let transaction_hash = B256::repeat_byte(0xd1);
        let latest_hash = B256::repeat_byte(0xd2);
        let receipt_block_hash = B256::repeat_byte(0xd3);
        let receipt = json!({
            "transactionHash": format!("{transaction_hash:#x}"),
            "blockNumber": "0xa",
            "blockHash": format!("{receipt_block_hash:#x}"),
            "status": "0x1"
        });
        let (primary_url, primary) = serve_rpc(vec![
            RpcExpectation {
                method: "eth_getBlockByNumber",
                params: json!(["latest", false]),
                result: rpc_block(13, latest_hash),
            },
            RpcExpectation {
                method: "eth_getTransactionReceipt",
                params: json!([format!("{transaction_hash:#x}")]),
                result: receipt.clone(),
            },
            RpcExpectation {
                method: "eth_getBlockByNumber",
                params: json!(["0xa", false]),
                // This provider remains healthy for latest and receipt reads
                // but its historical-block method returns a malformed result.
                result: Value::Null,
            },
        ]);
        let (secondary_url, secondary) = serve_rpc(vec![
            RpcExpectation {
                method: "eth_getBlockByNumber",
                params: json!(["latest", false]),
                result: rpc_block(13, latest_hash),
            },
            RpcExpectation {
                method: "eth_getTransactionReceipt",
                params: json!([format!("{transaction_hash:#x}")]),
                result: receipt,
            },
            RpcExpectation {
                method: "eth_getBlockByNumber",
                params: json!(["0xa", false]),
                result: rpc_block(10, receipt_block_hash),
            },
        ]);
        let contract = test_contract_with_urls(vec![primary_url, secondary_url], 2);

        let confirmed = contract.wait_confirmed(transaction_hash).await.unwrap();

        assert_eq!(confirmed.transaction_hash, transaction_hash);
        assert_eq!(confirmed.block_hash, receipt_block_hash);
        assert!(confirmed.succeeded);
        primary.join().unwrap();
        secondary.join().unwrap();
    }

    #[tokio::test]
    async fn receipt_poll_prefers_fresh_provider_when_primary_stalls() {
        let transaction_hash = B256::repeat_byte(0xc9);
        let stalled_hash = B256::repeat_byte(0xca);
        let fresh_hash = B256::repeat_byte(0xcb);
        let receipt_block_hash = B256::repeat_byte(0xcc);
        let (primary_url, primary) = serve_rpc(vec![RpcExpectation {
            method: "eth_getBlockByNumber",
            params: json!(["latest", false]),
            result: rpc_block(100, stalled_hash),
        }]);
        let (secondary_url, secondary) = serve_rpc(vec![
            RpcExpectation {
                method: "eth_getBlockByNumber",
                params: json!(["latest", false]),
                result: rpc_block(103, fresh_hash),
            },
            RpcExpectation {
                method: "eth_getTransactionReceipt",
                params: json!([format!("{transaction_hash:#x}")]),
                result: json!({
                    "transactionHash": format!("{transaction_hash:#x}"),
                    "blockNumber": "0x65",
                    "blockHash": format!("{receipt_block_hash:#x}"),
                    "status": "0x1"
                }),
            },
            RpcExpectation {
                method: "eth_getBlockByNumber",
                params: json!(["0x65", false]),
                result: rpc_block(101, receipt_block_hash),
            },
        ]);
        let committed = test_contract_with_urls(vec![primary_url, secondary_url], 2);

        let receipt = committed.wait_confirmed(transaction_hash).await.unwrap();

        assert_eq!(receipt.transaction_hash, transaction_hash);
        assert_eq!(receipt.block_hash, receipt_block_hash);
        assert!(receipt.succeeded);
        primary.join().unwrap();
        secondary.join().unwrap();
    }

    #[tokio::test]
    async fn signing_simulation_never_discloses_calldata_to_public_readers() {
        for succeeds in [true, false] {
            let public_listener = TcpListener::bind("127.0.0.1:0").unwrap();
            public_listener.set_nonblocking(true).unwrap();
            let public_url = format!("http://{}", public_listener.local_addr().unwrap())
                .parse()
                .unwrap();
            let signer = PrivateKeySigner::from_str(&format!("0x{}", "01".repeat(32))).unwrap();
            let calldata = IEthXmrIntentSwap::settleCall {
                swapId: B256::repeat_byte(0x11),
                txid: B256::repeat_byte(0x22),
                outputKey: B256::repeat_byte(0x33),
                proof: Bytes::from(SP1_GROTH16_SELECTOR.to_vec()),
            }
            .abi_encode();
            let (private_url, server) = serve_rpc(vec![RpcExpectation {
                method: "eth_call",
                params: json!([{
                    "to": format!("{:#x}", Address::repeat_byte(0x88)),
                    "data": format!("0x{}", hex::encode(&calldata)),
                    "from": format!("{:#x}", signer.address()),
                    "value": "0x0",
                    "gas": "0x1e8480",
                }, canonical_block(B256::repeat_byte(0xee))]),
                result: if succeeds { json!("0x") } else { Value::Null },
            }]);
            let mut contract = test_contract_with_urls(vec![public_url, private_url], 2);
            contract.submission_rpcs = vec![contract.rpcs[1].clone()];
            contract.signer = Some(signer);
            let result = contract
                .sign_settlement(
                    [0x11; 32],
                    [0x22; 32],
                    [0x33; 32],
                    SP1_GROTH16_SELECTOR.to_vec(),
                    Some(7),
                )
                .await;
            assert_eq!(result.is_ok(), succeeds);
            if let Ok(signed) = result {
                assert_eq!(signed.nonce, 7);
                assert_eq!(signed.input, calldata);
            }
            server.join().unwrap();
            assert_eq!(
                public_listener.accept().unwrap_err().kind(),
                std::io::ErrorKind::WouldBlock
            );
        }
    }

    #[tokio::test]
    async fn broadcast_never_uses_read_endpoints_even_when_private_submission_fails() {
        for accepted in [true, false] {
            let read_listener = TcpListener::bind("127.0.0.1:0").unwrap();
            read_listener.set_nonblocking(true).unwrap();
            let read_url = format!("http://{}", read_listener.local_addr().unwrap())
                .parse()
                .unwrap();
            let raw = vec![0x02, 0xaa, 0xbb];
            let hash = keccak256(&raw);
            let mut expectations = vec![RpcExpectation {
                method: "eth_sendRawTransaction",
                params: json!([format!("0x{}", hex::encode(&raw))]),
                result: if accepted {
                    json!(format!("{hash:#x}"))
                } else {
                    Value::Null
                },
            }];
            if !accepted {
                expectations.push(RpcExpectation {
                    method: "eth_getTransactionByHash",
                    params: json!([format!("{hash:#x}")]),
                    result: Value::Null,
                });
            }
            let (private_url, server) = serve_rpc(expectations);
            let mut contract = test_contract(read_url, 2);
            contract.submission_rpcs =
                vec![EthereumRpc::new(private_url, 0, Duration::from_secs(2)).unwrap()];
            let transaction = SignedTransaction {
                hash,
                nonce: 0,
                chain_id: Some(1),
                to: Some(Address::repeat_byte(0x88)),
                signer: Address::repeat_byte(0x77),
                value: U256::ZERO,
                input: Vec::new(),
                raw,
            };
            assert_eq!(contract.broadcast(&transaction).await.is_ok(), accepted);
            server.join().unwrap();
            assert_eq!(
                read_listener.accept().unwrap_err().kind(),
                std::io::ErrorKind::WouldBlock
            );
        }
    }

    #[tokio::test]
    async fn raw_broadcast_fans_out_and_survives_primary_rejection() {
        let raw = vec![0x02, 0xaa, 0xbb];
        let transaction_hash = keccak256(&raw);
        let raw_text = format!("0x{}", hex::encode(&raw));
        let (primary_url, primary) = serve_rpc(vec![
            RpcExpectation {
                method: "eth_sendRawTransaction",
                params: json!([raw_text.clone()]),
                // A null cannot decode as the requested string and exercises
                // the provider-specific error/lookup path.
                result: Value::Null,
            },
            RpcExpectation {
                method: "eth_getTransactionByHash",
                params: json!([format!("{transaction_hash:#x}")]),
                result: Value::Null,
            },
        ]);
        let (secondary_url, secondary) = serve_rpc(vec![RpcExpectation {
            method: "eth_sendRawTransaction",
            params: json!([raw_text]),
            result: json!(format!("{transaction_hash:#x}")),
        }]);
        let contract = test_contract_with_urls(vec![primary_url, secondary_url], 2);
        let transaction = SignedTransaction {
            hash: transaction_hash,
            nonce: 0,
            chain_id: Some(1),
            to: Some(Address::repeat_byte(0x88)),
            signer: Address::repeat_byte(0x77),
            value: U256::ZERO,
            input: Vec::new(),
            raw,
        };
        assert_eq!(
            contract.broadcast(&transaction).await.unwrap(),
            transaction_hash
        );
        primary.join().unwrap();
        secondary.join().unwrap();
    }

    #[tokio::test]
    async fn already_known_broadcast_recovery_binds_the_returned_hash() {
        let raw = vec![0x02, 0xcc, 0xdd];
        let transaction_hash = keccak256(&raw);
        let (url, server) = serve_rpc(vec![
            RpcExpectation {
                method: "eth_sendRawTransaction",
                params: json!([format!("0x{}", hex::encode(&raw))]),
                result: Value::Null,
            },
            RpcExpectation {
                method: "eth_getTransactionByHash",
                params: json!([format!("{transaction_hash:#x}")]),
                result: json!({"hash": format!("{:#x}", B256::repeat_byte(0x55))}),
            },
        ]);
        let transaction = SignedTransaction {
            hash: transaction_hash,
            nonce: 0,
            chain_id: Some(1),
            to: Some(Address::repeat_byte(0x88)),
            signer: Address::repeat_byte(0x77),
            value: U256::ZERO,
            input: Vec::new(),
            raw,
        };
        assert!(test_contract(url, 2).broadcast(&transaction).await.is_err());
        server.join().unwrap();
    }

    #[tokio::test]
    async fn rpc_error_preserves_server_message_and_data() {
        let (url, server) = serve_single_http("200 OK", |request| {
            let body = request.split_once("\r\n\r\n").unwrap().1;
            let body: Value = serde_json::from_str(body).unwrap();
            json!({
                "jsonrpc": "2.0",
                "id": body["id"],
                "error": {
                    "code": -32000,
                    "message": "execution reverted: settlement deadline passed",
                    "data": {"revert_data": "0xdeadbeef"}
                }
            })
            .to_string()
        });
        let rpc = EthereumRpc::new(url, 0, Duration::from_secs(30)).unwrap();
        let error = rpc
            .request::<Value>("eth_call", json!([]))
            .await
            .unwrap_err();
        let diagnostic = format!("{error:#}");
        let rpc_error = error.downcast_ref::<EthereumJsonRpcError>().unwrap();
        assert_eq!(rpc_error.method, "eth_call");
        assert_eq!(rpc_error.code, -32_000);
        assert_eq!(rpc_error.data, Some(json!({"revert_data": "0xdeadbeef"})));
        assert!(diagnostic.contains("Ethereum eth_call error -32000"));
        assert!(diagnostic.contains("execution reverted: settlement deadline passed"));
        assert!(diagnostic.contains("\"revert_data\":\"0xdeadbeef\""));
        assert!(!diagnostic.contains("message length"));
        server.join().unwrap();
    }

    #[tokio::test]
    async fn rpc_http_error_preserves_response_body() {
        let response_tail = "provider quota exhausted for the current billing interval";
        let response_body = format!("{}{}", "diagnostic context ".repeat(1_024), response_tail);
        assert!(response_body.len() > 16 * 1_024);
        let (url, server) = serve_single_http("429 Too Many Requests", move |_| response_body);
        let rpc = EthereumRpc::new(url, 0, Duration::from_secs(30)).unwrap();
        let error = rpc
            .request::<Value>("eth_blockNumber", json!([]))
            .await
            .unwrap_err();
        let diagnostic = format!("{error:#}");
        assert!(diagnostic.contains("429 Too Many Requests"));
        assert!(diagnostic.contains(response_tail));
        assert!(!diagnostic.contains("truncated"));
        server.join().unwrap();
    }

    pub(crate) struct RpcExpectation {
        pub(crate) method: &'static str,
        pub(crate) params: Value,
        pub(crate) result: Value,
    }

    pub(crate) fn rpc_error_result(code: i64, message: &str, data: Option<Value>) -> Value {
        json!({
            "__chainjump_test_rpc_error": {
                "code": code,
                "message": message,
                "data": data
            }
        })
    }

    pub(crate) fn rpc_block(number: u64, hash: B256) -> Value {
        rpc_block_at(number, hash, 0x6553_f100)
    }

    pub(crate) fn sp1_route_expectation(
        head: B256,
        verifier: Address,
        frozen: bool,
    ) -> RpcExpectation {
        let selector = hex::encode(&keccak256("routes(bytes4)")[..4]);
        let route = hex::encode(SP1_GROTH16_SELECTOR);
        RpcExpectation {
            method: "eth_call",
            params: json!([{
                "to": ETHEREUM_SP1_GATEWAY.to_ascii_lowercase(),
                "data": format!("0x{selector}{route:0<64}"),
            }, canonical_block(head)]),
            result: json!(format!(
                "0x{}",
                hex::encode((verifier, frozen).abi_encode_params())
            )),
        }
    }

    fn rpc_block_at(number: u64, hash: B256, timestamp: u64) -> Value {
        json!({
            "number": format!("0x{number:x}"),
            "timestamp": format!("0x{timestamp:x}"),
            "hash": format!("{hash:#x}"),
            "baseFeePerGas": "0x1"
        })
    }

    fn sample_live_swap() -> LiveSwap {
        LiveSwap {
            user: Address::repeat_byte(0x10),
            recipient_address: b"recipient-snapshot".to_vec(),
            eth_principal: U256::from(1_000),
            best_solver: Address::repeat_byte(0x20),
            best_xmr_amount: 42,
            min_payment_height: 123,
            randomx_difficulty: 456,
            auction_end_timestamp: U256::from(1_700_000_000_u64),
            deadline_timestamp: U256::from(1_700_000_600_u64),
        }
    }

    fn live_swap_expectation(
        swap_id: [u8; 32],
        live: &LiveSwap,
        block_hash: B256,
    ) -> RpcExpectation {
        let calldata = IEthXmrIntentSwap::getSwapCall {
            swapId: B256::from(swap_id),
        }
        .abi_encode();
        let result =
            IEthXmrIntentSwap::getSwapCall::abi_encode_returns(&IEthXmrIntentSwap::LiveSwapData {
                user: live.user,
                recipientAddress: Bytes::from(live.recipient_address.clone()),
                ethPrincipal: live.eth_principal,
                bestSolver: live.best_solver,
                bestXmrAmount: live.best_xmr_amount,
                minPaymentHeight: live.min_payment_height,
                randomxDifficulty: live.randomx_difficulty,
                auctionEndTimestamp: live.auction_end_timestamp,
                deadlineTimestamp: live.deadline_timestamp,
            });
        RpcExpectation {
            method: "eth_call",
            params: json!([{
                "to": format!("{:#x}", Address::repeat_byte(0x88)),
                "data": format!("0x{}", hex::encode(calldata)),
            }, canonical_block(block_hash)]),
            result: json!(format!("0x{}", hex::encode(result))),
        }
    }

    fn test_contract(url: Url, confirmations: u64) -> ChainjumpContract {
        test_contract_with_urls(vec![url], confirmations)
    }

    fn test_contract_with_urls(urls: Vec<Url>, confirmations: u64) -> ChainjumpContract {
        let rpcs = urls
            .into_iter()
            .enumerate()
            .map(|(index, url)| {
                let mut rpc = EthereumRpc::new(url, index, Duration::from_secs(30))?;
                rpc.attested = Arc::new(Mutex::new(true));
                Ok(rpc)
            })
            .collect::<Result<Vec<_>>>()
            .unwrap();
        ChainjumpContract {
            submission_rpcs: rpcs.clone(),
            rpcs,
            expected_code_hash: B256::ZERO,
            maximum_block_age: Duration::from_secs(u64::MAX),
            maximum_block_future: Duration::from_secs(u64::MAX),
            maximum_provider_block_skew: 2,
            chain_id: 1,
            address: Address::repeat_byte(0x88),
            signer: None,
            bid_gas_limit: 300_000,
            settle_gas_limit: 2_000_000,
            max_fee_per_gas: 100_000_000_000,
            max_priority_fee_per_gas: 3_000_000_000,
            confirmations,
            receipt_timeout: Duration::from_secs(2),
        }
    }

    pub(crate) fn receipt_recovery_contract(
        read_url: Url,
        submission_urls: Vec<Url>,
        signer: PrivateKeySigner,
        address: Address,
    ) -> ChainjumpContract {
        // Keep the required read/submission intersection. The writers can fail
        // their read methods while the independent receipt reader stays healthy.
        let mut read_urls = vec![read_url];
        read_urls.extend(submission_urls.iter().cloned());
        let mut contract = test_contract_with_urls(read_urls, 2);
        contract.submission_rpcs = submission_urls
            .into_iter()
            .enumerate()
            .map(|(index, url)| EthereumRpc::new(url, index, Duration::from_secs(2)).unwrap())
            .collect();
        contract.signer = Some(signer);
        contract.address = address;
        contract
    }

    pub(crate) fn serve_rpc(expectations: Vec<RpcExpectation>) -> (Url, thread::JoinHandle<()>) {
        serve_rpc_with_call_delay(expectations, Duration::ZERO)
    }

    fn serve_rpc_with_call_delay(
        expectations: Vec<RpcExpectation>,
        call_delay: Duration,
    ) -> (Url, thread::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            let mut expectations = std::collections::VecDeque::from(expectations);
            while let Some(expected) = expectations.front() {
                let (mut stream, _) = listener.accept().unwrap();
                stream
                    .set_read_timeout(Some(Duration::from_secs(5)))
                    .unwrap();
                let request = read_http_request(&mut stream);
                let body = request.split_once("\r\n\r\n").unwrap().1;
                let request: Value = serde_json::from_str(body).unwrap();
                assert_eq!(request["jsonrpc"], "2.0");
                if request["method"].as_str().unwrap().starts_with("eth_") {
                    assert_eq!(request["id"], 1);
                } else {
                    // Shared recovery fixtures also exercise wallet thaw/store.
                    assert!(request["id"].as_u64().is_some());
                }
                // Every logical read now begins with an independent latest-tip
                // probe. Older method-focused test vectors omit that setup;
                // serve a deterministic canonical tip without consuming the
                // next method expectation.
                let automatic_probe = request["method"] == "eth_getBlockByNumber"
                    && request["params"] == json!(["latest", false])
                    && !rpc_expectation_matches(expected, &request);
                let result = if automatic_probe {
                    rpc_block(1_000, B256::repeat_byte(0xee))
                } else {
                    let expectation = expectations.pop_front().unwrap();
                    assert_eq!(request["method"], expectation.method);
                    assert!(
                        rpc_params_match(&expectation.params, &request["params"]),
                        "unexpected params for {}: expected {}, received {}",
                        expectation.method,
                        expectation.params,
                        request["params"]
                    );
                    expectation.result
                };
                if request["method"] == "eth_call" && !call_delay.is_zero() {
                    thread::sleep(call_delay);
                }
                let response = if let Some(error) = result.get("__chainjump_test_rpc_error") {
                    json!({
                        "jsonrpc": "2.0",
                        "id": request["id"],
                        "error": error
                    })
                } else {
                    json!({
                        "jsonrpc": "2.0",
                        "id": request["id"],
                        "result": result
                    })
                }
                .to_string();
                write!(
                    stream,
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    response.len(),
                    response
                )
                .unwrap();
                stream.flush().unwrap();
            }
        });
        (format!("http://{address}").parse().unwrap(), server)
    }

    fn rpc_expectation_matches(expectation: &RpcExpectation, request: &Value) -> bool {
        request["method"] == expectation.method
            && rpc_params_match(&expectation.params, &request["params"])
    }

    fn rpc_params_match(expected: &Value, actual: &Value) -> bool {
        if expected == actual {
            return true;
        }
        let (Some(expected), Some(actual)) = (expected.as_array(), actual.as_array()) else {
            return false;
        };
        if expected.len() != actual.len()
            || expected.last() != Some(&Value::String("latest".into()))
        {
            return false;
        }
        let Some(block) = actual.last().and_then(Value::as_object) else {
            return false;
        };
        block.get("requireCanonical") == Some(&Value::Bool(true))
            && block.get("blockHash").and_then(Value::as_str).is_some()
            && expected[..expected.len() - 1] == actual[..actual.len() - 1]
    }

    fn serve_single_http<F>(status: &'static str, handler: F) -> (Url, thread::JoinHandle<()>)
    where
        F: FnOnce(&str) -> String + Send + 'static,
    {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            let request = read_http_request(&mut stream);
            let body = handler(&request);
            write!(
                stream,
                "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            )
            .unwrap();
            stream.flush().unwrap();
        });
        (format!("http://{address}").parse().unwrap(), server)
    }

    fn read_http_request(stream: &mut std::net::TcpStream) -> String {
        let mut request = Vec::new();
        let mut buffer = [0u8; 4096];
        let header_end = loop {
            let read = stream.read(&mut buffer).unwrap();
            assert_ne!(read, 0, "client closed before sending headers");
            request.extend_from_slice(&buffer[..read]);
            if let Some(position) = request.windows(4).position(|window| window == b"\r\n\r\n") {
                break position + 4;
            }
        };
        let headers = std::str::from_utf8(&request[..header_end]).unwrap();
        let content_length: usize = headers
            .lines()
            .find_map(|line| {
                line.to_ascii_lowercase()
                    .strip_prefix("content-length:")
                    .map(str::trim)
                    .map(str::parse)
            })
            .unwrap()
            .unwrap();
        while request.len() < header_end + content_length {
            let read = stream.read(&mut buffer).unwrap();
            assert_ne!(read, 0, "client closed before sending its body");
            request.extend_from_slice(&buffer[..read]);
        }
        request.truncate(header_end + content_length);
        String::from_utf8(request).unwrap()
    }
}
