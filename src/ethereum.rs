//! Exact Ethereum contract reads, local EIP-1559 signing, and idempotent raw
//! transaction broadcast.

use std::{
    fmt::Debug,
    str::FromStr as _,
    sync::Arc,
    time::{Duration, Instant},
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
    sol_types::SolCall as _,
};
use anyhow::{Context, Result, bail, ensure};
use reqwest::Client;
use serde::{Deserialize, de::DeserializeOwned};
use serde_json::{Value, json};
use tokio::{sync::Mutex, time::sleep};
use url::Url;

use crate::{
    CHAINJUMP_PROGRAM_VKEY, ETHEREUM_CHAIN_ID, ETHEREUM_SP1_GATEWAY, SP1_GROTH16_SELECTOR,
    config::EthereumConfig,
};

const MAX_RPC_RESPONSE_BYTES: usize = 32 * 1024 * 1024;

sol! {
    interface IEthXmrIntentSwap {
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
        function settle(bytes32 swapId, bytes32 txid, bytes calldata proof) external;
        function usedTxid(bytes32 txid) external view returns (bool consumed);
        function SP1_VERIFIER() external view returns (address verifier);
        function PROGRAM_VKEY() external view returns (bytes32 vkey);
        function BOND_BPS() external view returns (uint32 bondBps);
        function AUCTION_SECONDS() external view returns (uint32 auctionSeconds);
        function MIN_SETTLEMENT_WINDOW_SECONDS() external view returns (uint32 seconds_);
        function MAX_SETTLEMENT_WINDOW_SECONDS() external view returns (uint32 seconds_);
        function SP1_VERIFIER_SELECTOR() external view returns (bytes4 selector);
        function MIN_GAS_BEFORE_REFUND() external view returns (uint256 minimumGas);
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

/// EVM clock for the current provider view. In the strict new-exposure view,
/// `number` and `hash` identify the lowest common tip while timestamp and base
/// fee use the greatest safe value within the configured skew bound. A durable
/// swap's narrowed view instead returns its freshest selected cohort tip.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ChainClock {
    pub number: u64,
    pub timestamp: u64,
    pub hash: B256,
    pub base_fee_per_gas: u128,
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

    pub fn ensure_settlement_call(&self, swap_id: [u8; 32], txid: [u8; 32]) -> Result<()> {
        let call = IEthXmrIntentSwap::settleCall::abi_decode(&self.input)
            .context("decoding signed settlement calldata")?;
        ensure!(
            call.swapId == B256::from(swap_id) && call.txid == B256::from(txid),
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

/// One canonical intent-discovery event. Full intent terms are always read
/// back through `getSwap`; logs only provide the durable discovery key.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct IntentCreated {
    pub swap_id: [u8; 32],
    pub block_number: u64,
    pub block_hash: B256,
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
    request_lock: Arc<Mutex<()>>,
    attested: Arc<Mutex<bool>>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ProviderReadPolicy {
    /// New exposure requires every configured provider to attest and answer.
    StrictAll,
    /// A durable swap may continue through any nonempty agreeing subset of the
    /// freshly selected, attested provider cohort.
    AvailableAgreement,
}

impl ProviderReadPolicy {
    const fn name(self) -> &'static str {
        match self {
            Self::StrictAll => "strict_all",
            Self::AvailableAgreement => "available_agreement",
        }
    }
}

impl EthereumRpc {
    fn new(url: Url, index: usize) -> Result<Self> {
        Ok(Self {
            client: Client::builder()
                .timeout(Duration::from_secs(30))
                .redirect(reqwest::redirect::Policy::none())
                .build()
                .context("building Ethereum RPC client")?,
            url,
            index,
            request_lock: Arc::new(Mutex::new(())),
            attested: Arc::new(Mutex::new(false)),
        })
    }

    async fn attest(&self, address: Address, expected_code_hash: B256) -> Result<()> {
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
        let code: String = self
            .request("eth_getCode", json!([format!("{address:#x}"), "latest"]))
            .await
            .context("checking settlement contract code through Ethereum provider")?;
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
            contract.code_bytes = code.len(),
            contract.code_hash = %expected_code_hash,
            elapsed_ms = started.elapsed().as_millis(),
            "attested Ethereum provider"
        );
        Ok(())
    }

    async fn request<T: for<'de> Deserialize<'de>>(
        &self,
        method: &str,
        params: Value,
    ) -> Result<T> {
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
        let envelope: RpcEnvelope<T> = match serde_json::from_slice(&bytes) {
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
            if let Some(data) = diagnostic_data {
                bail!(
                    "Ethereum {method} error {}: {}; data: {data}",
                    error.code,
                    error.message
                );
            }
            bail!("Ethereum {method} error {}: {}", error.code, error.message);
        }
        envelope
            .result
            .with_context(|| format!("Ethereum {method} omitted result"))
    }
}

/// Client bound to one configured chain and contract. The signer is loaded from
/// an owner-only file and never sent to an RPC endpoint.
#[derive(Clone)]
pub struct ChainjumpContract {
    /// RPCs used for reads in this view. The ordinary view contains every
    /// configured provider; an in-progress view contains only the agreeing
    /// providers at the freshest reachable tip.
    rpcs: Vec<EthereumRpc>,
    /// Every configured RPC remains a broadcast target even when reads have
    /// been narrowed to the freshest provider cohort.
    broadcast_rpcs: Vec<EthereumRpc>,
    /// Strict for new exposure; failure-tolerant with the existing agreement
    /// and canonical checks applied to every successful durable-swap response.
    read_policy: ProviderReadPolicy,
    expected_code_hash: B256,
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
    /// Providers are network-attested lazily before their first read so a
    /// durable swap can start while another configured endpoint is offline.
    pub async fn connect(config: &EthereumConfig, load_signer: bool) -> Result<Self> {
        let rpcs = std::iter::once(&config.rpc_url)
            .chain(config.secondary_rpc_urls.iter())
            .cloned()
            .enumerate()
            .map(|(index, url)| EthereumRpc::new(url, index))
            .collect::<Result<Vec<_>>>()?;
        ensure!(
            rpcs.len() >= 2,
            "Ethereum provider agreement requires a primary and a secondary RPC"
        );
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
            rpcs: rpcs.clone(),
            broadcast_rpcs: rpcs,
            read_policy: ProviderReadPolicy::StrictAll,
            expected_code_hash,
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

    pub(crate) fn has_full_provider_view(&self) -> bool {
        self.read_policy == ProviderReadPolicy::StrictAll
            && self.rpcs.len() == self.broadcast_rpcs.len()
    }

    async fn request_all<T>(&self, method: &str, params: Value) -> Result<Vec<(usize, T)>>
    where
        T: DeserializeOwned + Send + 'static,
    {
        tracing::debug!(
            event = "ethereum_provider_request_all_started",
            rpc.method = method,
            provider.count = self.rpcs.len(),
            provider.read_policy = self.read_policy.name(),
            "starting attested Ethereum provider-view request"
        );
        request_from(
            &self.rpcs,
            method,
            params,
            self.address,
            self.expected_code_hash,
            self.read_policy,
        )
        .await
    }

    async fn request_consensus<T>(&self, method: &str, params: Value) -> Result<T>
    where
        T: DeserializeOwned + Debug + PartialEq + Send + 'static,
    {
        let mut values = self.request_all::<T>(method, params).await?;
        let first = &values
            .first()
            .context("Ethereum provider set returned no response")?
            .1;
        ensure!(
            values.iter().skip(1).all(|(_, value)| value == first),
            "Ethereum providers disagree on {method}"
        );
        let successful_indices = values.iter().map(|(index, _)| *index).collect::<Vec<_>>();
        tracing::debug!(
            event = "ethereum_provider_consensus_reached",
            rpc.method = method,
            provider.successful_indices = ?successful_indices,
            provider.successful_count = values.len(),
            provider.selected_count = self.rpcs.len(),
            provider.read_policy = self.read_policy.name(),
            "successful Ethereum providers returned an identical decoded value"
        );
        Ok(values.remove(0).1)
    }

    /// Build the Ethereum view used after a bid has become durable.
    ///
    /// Provider skew and an unavailable endpoint must stop new exposure, but
    /// must not strand a committed swap. This view therefore selects the
    /// highest reachable provider cohort, while still rejecting an ambiguous
    /// highest block or a fork visible at any responsive lagging tip.
    /// Subsequent reads continue through any nonempty subset which still
    /// answers successfully, with every successful result retained for the
    /// existing method-specific agreement and canonical checks.
    /// Long block-height and receipt waits rebuild this view from every
    /// configured provider before each committed-recovery polling iteration.
    /// Signed transaction bytes continue to be offered to every configured
    /// provider, including lagging providers outside the read cohort.
    pub(crate) async fn freshest_provider_view(&self) -> Result<Self> {
        let started = Instant::now();
        tracing::debug!(
            event = "freshest_provider_selection_started",
            provider.configured_count = self.broadcast_rpcs.len(),
            "querying every configured Ethereum provider for its latest tip"
        );
        let mut requests = tokio::task::JoinSet::new();
        for (index, rpc) in self.broadcast_rpcs.iter().cloned().enumerate() {
            let address = self.address;
            let expected_code_hash = self.expected_code_hash;
            requests.spawn(async move {
                let result = async {
                    rpc.attest(address, expected_code_hash).await?;
                    rpc.request::<RpcBlock>("eth_getBlockByNumber", json!(["latest", false]))
                        .await
                }
                .await;
                (index, result)
            });
        }

        let mut responsive = Vec::with_capacity(self.broadcast_rpcs.len());
        let mut failures = Vec::new();
        while let Some(result) = requests.join_next().await {
            let (index, result) = result.context("joining Ethereum provider tip request")?;
            match result {
                Ok(block) => {
                    let clock = parse_clock(block, &format!("provider {index} latest"))?;
                    tracing::debug!(
                        event = "ethereum_provider_tip_observed",
                        provider.index = index,
                        block.number = clock.number,
                        block.hash = %clock.hash,
                        block.timestamp = clock.timestamp,
                        block.base_fee_wei_per_gas = %clock.base_fee_per_gas,
                        "observed attested Ethereum provider tip"
                    );
                    responsive.push((index, clock));
                }
                Err(error) => {
                    let error_chain = crate::logging::render_error(&error);
                    tracing::debug!(
                        event = "ethereum_provider_tip_failed",
                        provider.index = index,
                        error = error_chain,
                        "configured Ethereum provider did not return a usable tip"
                    );
                    failures.push(format!("provider {index}: {error:#}"));
                }
            }
        }
        responsive.sort_by_key(|(index, _)| *index);
        ensure!(
            !responsive.is_empty(),
            "no configured Ethereum provider returned a usable latest block: {}",
            failures.join("; ")
        );

        let lowest = responsive
            .iter()
            .map(|(_, clock)| clock.number)
            .min()
            .context("responsive Ethereum provider set returned no clock")?;
        let highest = responsive
            .iter()
            .map(|(_, clock)| clock.number)
            .max()
            .context("responsive Ethereum provider set returned no clock")?;
        let mut highest_clocks = responsive
            .iter()
            .filter(|(_, clock)| clock.number == highest);
        let (_, selected) = highest_clocks
            .next()
            .context("responsive Ethereum provider set omitted its highest clock")?;
        ensure!(
            highest_clocks.all(|(_, clock)| clock == selected),
            "freshest Ethereum providers disagree on the highest observed block"
        );
        ensure!(
            responsive.iter().all(|(_, clock)| {
                clock.number == highest || clock.timestamp <= selected.timestamp
            }),
            "Ethereum provider timestamps are not monotonic across the observed tip range"
        );

        // A provider which is merely behind must expose the same canonical
        // block through at least one fresher provider. Every successful
        // response must match the lagging provider's already observed exact
        // tip. Checking each distinct lagging height catches a visible
        // intermediate fork without letting a failed endpoint strand an
        // already committed swap.
        let mut lagging_heights = responsive
            .iter()
            .filter_map(|(_, clock)| (clock.number < highest).then_some(clock.number))
            .collect::<Vec<_>>();
        lagging_heights.sort_unstable();
        lagging_heights.dedup();
        for height in &lagging_heights {
            let ancestor_rpcs = responsive
                .iter()
                .filter(|(_, clock)| clock.number >= *height)
                .map(|(index, _)| self.broadcast_rpcs[*index].clone())
                .collect::<Vec<_>>();
            let lagging_anchor = responsive
                .iter()
                .find_map(|(_, clock)| (clock.number == *height).then_some(clock))
                .context("responsive provider set omitted its lagging-tip anchor")?;
            ensure!(
                responsive
                    .iter()
                    .filter(|(_, clock)| clock.number == *height)
                    .all(|(_, clock)| clock == lagging_anchor),
                "responsive Ethereum providers disagree on a lagging provider block"
            );
            let blocks = request_from::<RpcBlock>(
                &ancestor_rpcs,
                "eth_getBlockByNumber",
                json!([format!("0x{height:x}"), false]),
                self.address,
                self.expected_code_hash,
                ProviderReadPolicy::AvailableAgreement,
            )
            .await?;
            let ancestors = blocks
                .into_iter()
                .map(|(provider_index, block)| {
                    parse_clock(
                        block,
                        &format!("responsive provider {provider_index} lagging-tip ancestor"),
                    )
                    .map(|clock| (provider_index, clock))
                })
                .collect::<Result<Vec<_>>>()?;
            ensure!(
                ancestors.iter().all(|(_, clock)| clock.number == *height),
                "Ethereum provider returned the wrong lagging-tip block"
            );
            ensure!(
                ancestors.iter().all(|(_, clock)| clock == lagging_anchor),
                "responsive Ethereum providers do not share a lagging provider block"
            );
            ensure!(
                ancestors.iter().any(|(provider_index, _)| {
                    responsive
                        .iter()
                        .any(|(index, clock)| index == provider_index && clock.number > *height)
                }),
                "no fresher Ethereum provider returned the lagging-tip ancestor"
            );
            tracing::debug!(
                event = "ethereum_lagging_tip_anchor_validated",
                block.number = height,
                block.hash = %lagging_anchor.hash,
                provider.count = ancestors.len(),
                "validated lagging provider tip through the responding fresher provider subset"
            );
        }

        let selected_rpcs = responsive
            .iter()
            .filter(|(_, clock)| clock.number == highest)
            .map(|(index, _)| self.broadcast_rpcs[*index].clone())
            .collect::<Vec<_>>();
        let selected_indices = selected_rpcs
            .iter()
            .map(|rpc| rpc.index)
            .collect::<Vec<_>>();
        if selected_rpcs.len() != self.broadcast_rpcs.len() || !failures.is_empty() {
            tracing::warn!(
                event = "freshest_provider_view_narrowed",
                provider.selected_indices = ?selected_indices,
                provider.selected_count = selected_rpcs.len(),
                provider.configured_count = self.broadcast_rpcs.len(),
                provider.failed_count = failures.len(),
                block.highest = highest,
                block.lowest_responsive = lowest,
                lagging_anchor_count = lagging_heights.len(),
                elapsed_ms = started.elapsed().as_millis(),
                "freshest in-progress view excluded unavailable or lagging providers; fresh intent admission remains strict"
            );
        } else {
            tracing::debug!(
                event = "freshest_provider_view_selected",
                provider.selected_indices = ?selected_indices,
                provider.selected_count = selected_rpcs.len(),
                block.number = highest,
                block.hash = %selected.hash,
                elapsed_ms = started.elapsed().as_millis(),
                "selected all configured providers at one freshest agreeing tip"
            );
        }
        let mut view = self.clone();
        view.rpcs = selected_rpcs;
        view.read_policy = ProviderReadPolicy::AvailableAgreement;
        Ok(view)
    }

    /// Refresh a committed recovery view at the boundary of one polling
    /// iteration. Strict pre-exposure callers retain their original complete
    /// provider set; recovery callers reconsider every configured provider so
    /// a responsive endpoint whose tip has stalled cannot pin a long wait.
    async fn polling_read_view(&self) -> Result<Self> {
        match self.read_policy {
            ProviderReadPolicy::StrictAll => Ok(self.clone()),
            ProviderReadPolicy::AvailableAgreement => self
                .freshest_provider_view()
                .await
                .context("refreshing freshest Ethereum provider view for recovery polling"),
        }
    }

    pub async fn wait_until_block(&self, minimum: u64) -> Result<ChainClock> {
        let started = Instant::now();
        tracing::debug!(
            event = "ethereum_block_wait_started",
            required_block = minimum,
            timeout_seconds = self.receipt_timeout.as_secs(),
            "waiting for Ethereum provider view to reach required block"
        );
        loop {
            ensure!(
                started.elapsed() < self.receipt_timeout,
                "timed out waiting for EVM confirmation block"
            );
            let view = self.polling_read_view().await?;
            let clock = view.latest_clock().await?;
            if clock.number >= minimum {
                tracing::debug!(
                    event = "ethereum_block_wait_completed",
                    required_block = minimum,
                    observed_block = clock.number,
                    provider.selected_count = view.rpcs.len(),
                    provider.read_policy = view.read_policy.name(),
                    elapsed_ms = started.elapsed().as_millis(),
                    "Ethereum provider view reached required block"
                );
                return Ok(clock);
            }
            tracing::debug!(
                event = "ethereum_block_wait_pending",
                required_block = minimum,
                observed_block = clock.number,
                remaining_blocks = minimum - clock.number,
                provider.selected_count = view.rpcs.len(),
                provider.read_policy = view.read_policy.name(),
                elapsed_ms = started.elapsed().as_millis(),
                retry_seconds = 3,
                "Ethereum provider view has not reached required block"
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
        self.wait_until_block(required).await?;
        // The wait may have outlived its initial recovery cohort. Reselect once
        // more for the exact canonical-anchor check instead of returning to
        // the action's older fixed view.
        let view = self.polling_read_view().await?;
        let canonical = view.block_clock(block_number).await?;
        ensure!(
            canonical.hash == block_hash,
            "award anchor block is no longer canonical"
        );
        tracing::info!(
            event = "canonical_anchor_confirmed",
            anchor.block_number = block_number,
            anchor.block_hash = %block_hash,
            confirmations = self.confirmations,
            confirmation_block = required,
            "exact Ethereum anchor reached configured canonical depth"
        );
        Ok(required)
    }

    pub fn signer_address(&self) -> Result<Address> {
        self.signer
            .as_ref()
            .map(PrivateKeySigner::address)
            .context("this command requires the Ethereum signer")
    }

    pub async fn latest_clock(&self) -> Result<ChainClock> {
        let blocks = self
            .request_all::<RpcBlock>("eth_getBlockByNumber", json!(["latest", false]))
            .await?;
        let clocks = blocks
            .into_iter()
            .map(|(provider_index, block)| {
                parse_clock(block, &format!("provider {provider_index} latest"))
            })
            .collect::<Result<Vec<_>>>()?;
        let lowest = clocks
            .iter()
            .map(|clock| clock.number)
            .min()
            .context("Ethereum provider set returned no clock")?;
        let highest = clocks
            .iter()
            .map(|clock| clock.number)
            .max()
            .context("Ethereum provider set returned no clock")?;
        ensure!(
            highest - lowest <= self.maximum_provider_block_skew,
            "Ethereum provider tips disagree by more than the configured bound"
        );
        // Agreement on the lowest shared height prevents slightly skewed
        // provider views from silently following different forks. Equal latest
        // clocks already carry the same block identity and need no extra call.
        let common = if clocks.len() > 1
            && !(lowest == highest && clocks.iter().skip(1).all(|clock| clock == &clocks[0]))
        {
            self.block_clock(lowest).await?
        } else {
            clocks[0].clone()
        };
        let mut highest_clocks = clocks.iter().filter(|clock| clock.number == highest);
        let selected = highest_clocks
            .next()
            .context("Ethereum provider set omitted its highest clock")?;
        ensure!(
            highest_clocks.all(|clock| clock == selected),
            "Ethereum providers disagree on the highest observed block"
        );
        ensure!(
            clocks
                .iter()
                .all(|clock| clock.number == highest || clock.timestamp <= selected.timestamp),
            "Ethereum provider timestamps are not monotonic across the observed tip range"
        );
        let mut conservative = common;
        conservative.timestamp = selected.timestamp;
        conservative.base_fee_per_gas = clocks
            .iter()
            .map(|clock| clock.base_fee_per_gas)
            .max()
            .context("Ethereum provider set omitted base fee")?;
        tracing::debug!(
            event = "ethereum_chain_clock_selected",
            provider.count = clocks.len(),
            block.lowest = lowest,
            block.highest = highest,
            clock.number = conservative.number,
            clock.hash = %conservative.hash,
            clock.timestamp = conservative.timestamp,
            clock.base_fee_wei_per_gas = %conservative.base_fee_per_gas,
            strict_skew_limit = self.maximum_provider_block_skew,
            "selected conservative Ethereum clock for current provider view"
        );
        Ok(conservative)
    }

    pub async fn block_clock(&self, number: u64) -> Result<ChainClock> {
        let block: RpcBlock = self
            .request_consensus(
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
            block.number = clock.number,
            block.hash = %clock.hash,
            block.timestamp = clock.timestamp,
            block.base_fee_wei_per_gas = %clock.base_fee_per_gas,
            provider.selected_count = self.rpcs.len(),
            provider.read_policy = self.read_policy.name(),
            "validated exact numbered block under the current provider read policy"
        );
        Ok(clock)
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
        let clock = self.latest_clock().await?;
        ensure!(
            clock.number >= successor,
            "Ethereum providers have not reached the canonical successor of the intent creation block"
        );
        let canonical_creation = self.block_clock(creation_block).await?;
        ensure!(
            canonical_creation.hash == creation_block_hash,
            "intent creation block was replaced before bid signing"
        );
        let current = self.live_swap(swap_id).await?;
        ensure!(
            &current == expected_live,
            "live intent differs from the snapshot used for payment preparation"
        );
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
        let output = self
            .call(
                IEthXmrIntentSwap::getSwapCall {
                    swapId: B256::from(swap_id),
                }
                .abi_encode(),
                None,
                None,
            )
            .await?;
        let decoded = IEthXmrIntentSwap::getSwapCall::abi_decode_returns(&output)
            .context("decoding getSwap result")?;
        let swap = decoded;
        let live = LiveSwap {
            user: swap.user,
            recipient_address: swap.recipientAddress.to_vec(),
            eth_principal: swap.ethPrincipal,
            best_solver: swap.bestSolver,
            best_xmr_amount: swap.bestXmrAmount,
            min_payment_height: swap.minPaymentHeight,
            randomx_difficulty: swap.randomxDifficulty,
            auction_end_timestamp: swap.auctionEndTimestamp,
            deadline_timestamp: swap.deadlineTimestamp,
        };
        tracing::debug!(
            event = "ethereum_live_swap_observed",
            swap_id = %B256::from(swap_id),
            intent.user = %live.user,
            intent.eth_principal_wei = %live.eth_principal,
            intent.best_solver = %live.best_solver,
            intent.best_xmr_atomic = live.best_xmr_amount,
            intent.minimum_payment_height = live.min_payment_height,
            intent.randomx_difficulty = %live.randomx_difficulty,
            intent.auction_end_timestamp = %live.auction_end_timestamp,
            intent.deadline_timestamp = %live.deadline_timestamp,
            intent.recipient_bytes = live.recipient_address.len(),
            "read and decoded live swap without logging its Monero recipient"
        );
        Ok(live)
    }

    /// Scan a bounded canonical block range for this deployment's intent
    /// creation events, requiring every Ethereum provider to return the exact
    /// same ordered log set.
    pub async fn intent_events(&self, from: u64, to: u64) -> Result<Vec<IntentCreated>> {
        ensure!(from <= to, "intent log range is reversed");
        let signature = keccak256(
            b"IntentCreated(bytes32,address,bytes,uint256,uint64,uint64,uint128,uint256,uint256)",
        );
        let logs: Vec<RpcLog> = self
            .request_consensus(
                "eth_getLogs",
                json!([{
                    "address": format!("{:#x}", self.address),
                    "fromBlock": format!("0x{from:x}"),
                    "toBlock": format!("0x{to:x}"),
                    "topics": [format!("{signature:#x}")]
                }]),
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
            "decoded provider-agreed IntentCreated events"
        );
        Ok(events)
    }

    /// Read the unique terminal event for one swap under the current provider
    /// policy. The caller separately waits for canonical confirmation of the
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
        let logs: Vec<RpcLog> = self
            .request_consensus(
                "eth_getLogs",
                json!([{
                    "address": format!("{:#x}", self.address),
                    "fromBlock": format!("0x{from:x}"),
                    "toBlock": format!("0x{to:x}"),
                    "topics": [[
                        format!("{settled_signature:#x}"),
                        format!("{expired_signature:#x}")
                    ], format!("{:#x}", B256::from(swap_id))]
                }]),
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
            "queried provider-agreed terminal event"
        );
        Ok(event)
    }

    /// Return the final accepted bid in a bounded history range. Exact log
    /// ordering and contents must agree across providers.
    pub async fn last_bid_event(
        &self,
        swap_id: [u8; 32],
        from: u64,
        to: u64,
    ) -> Result<Option<BestBidChanged>> {
        ensure!(from <= to, "bid event log range is reversed");
        let signature = keccak256(b"BestBidChanged(bytes32,address,uint64)");
        let logs: Vec<RpcLog> = self
            .request_consensus(
                "eth_getLogs",
                json!([{
                    "address": format!("{:#x}", self.address),
                    "fromBlock": format!("0x{from:x}"),
                    "toBlock": format!("0x{to:x}"),
                    "topics": [
                        format!("{signature:#x}"),
                        format!("{:#x}", B256::from(swap_id))
                    ]
                }]),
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
            "decoded provider-agreed BestBidChanged history"
        );
        Ok(last)
    }

    pub async fn deployment(&self) -> Result<Deployment> {
        let verifier = self
            .decode_call(IEthXmrIntentSwap::SP1_VERIFIERCall {})
            .await?;
        let program_vkey = self
            .decode_call(IEthXmrIntentSwap::PROGRAM_VKEYCall {})
            .await?;
        let bond_bps = self.decode_call(IEthXmrIntentSwap::BOND_BPSCall {}).await?;
        let auction_seconds = self
            .decode_call(IEthXmrIntentSwap::AUCTION_SECONDSCall {})
            .await?;
        let minimum_settlement_window_seconds = self
            .decode_call(IEthXmrIntentSwap::MIN_SETTLEMENT_WINDOW_SECONDSCall {})
            .await?;
        let maximum_settlement_window_seconds = self
            .decode_call(IEthXmrIntentSwap::MAX_SETTLEMENT_WINDOW_SECONDSCall {})
            .await?;
        let verifier_selector = self
            .decode_call(IEthXmrIntentSwap::SP1_VERIFIER_SELECTORCall {})
            .await?
            .0;
        let minimum_gas_before_refund = self
            .decode_call(IEthXmrIntentSwap::MIN_GAS_BEFORE_REFUNDCall {})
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
    }

    /// Require the live deployment to use the reviewed guest/gateway route.
    pub async fn verify_reviewed_deployment(&self) -> Result<Deployment> {
        let deployment = self.deployment().await?;
        let expected_gateway = Address::from_str(ETHEREUM_SP1_GATEWAY).expect("constant gateway");
        let expected_vkey = B256::from_str(CHAINJUMP_PROGRAM_VKEY).expect("constant vkey");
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
            .request_consensus("eth_getBalance", json!([format!("{address:#x}"), "latest"]))
            .await?;
        let balance = parse_quantity_u256(&value)?;
        tracing::debug!(
            event = "ethereum_account_balance_observed",
            account.address = %address,
            account.balance_wei = %balance,
            "read provider-agreed Ethereum account balance"
        );
        Ok(balance)
    }

    pub async fn account_code(&self, address: Address) -> Result<Vec<u8>> {
        let value: String = self
            .request_consensus("eth_getCode", json!([format!("{address:#x}"), "latest"]))
            .await?;
        let code = decode_data(&value)?;
        tracing::debug!(
            event = "ethereum_account_code_observed",
            account.address = %address,
            account.code_bytes = code.len(),
            account.code_hash = %keccak256(&code),
            "read provider-agreed Ethereum account code"
        );
        Ok(code)
    }

    pub async fn transaction_used(&self, txid: [u8; 32]) -> Result<bool> {
        let output = self
            .call(
                IEthXmrIntentSwap::usedTxidCall {
                    txid: B256::from(txid),
                }
                .abi_encode(),
                None,
                None,
            )
            .await?;
        let used = IEthXmrIntentSwap::usedTxidCall::abi_decode_returns(&output)
            .context("decoding usedTxid result")?;
        tracing::debug!(
            event = "ethereum_payment_txid_usage_observed",
            payment.txid = %B256::from(txid),
            payment.txid_used = used,
            "read provider-agreed settlement txid usage"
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
        self.sign_contract_call(calldata, bond, self.bid_gas_limit, local_next_nonce)
            .await
    }

    /// Sign but do not broadcast settlement. The proof must already contain
    /// the route selector required by the contract.
    pub async fn sign_settlement(
        &self,
        swap_id: [u8; 32],
        txid: [u8; 32],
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
            proof: Bytes::from(proof),
        }
        .abi_encode();
        self.sign_contract_call(
            calldata,
            U256::ZERO,
            self.settle_gas_limit,
            local_next_nonce,
        )
        .await
    }

    async fn sign_contract_call(
        &self,
        calldata: Vec<u8>,
        value: U256,
        gas_limit: u64,
        local_next_nonce: Option<u64>,
    ) -> Result<SignedTransaction> {
        let started = Instant::now();
        let signer = self
            .signer
            .as_ref()
            .context("this command requires the Ethereum signer")?;
        let clock = self.latest_clock().await?;
        self.ensure_fee_cap(&clock)?;
        tracing::debug!(
            event = "ethereum_transaction_simulation_started",
            signer.address = %signer.address(),
            contract.address = %self.address,
            transaction.value_wei = %value,
            transaction.gas_limit = gas_limit,
            transaction.calldata_bytes = calldata.len(),
            chain.block_number = clock.number,
            "simulating exact contract call before local signing"
        );
        self.call_with_gas(
            calldata.clone(),
            Some(signer.address()),
            Some(value),
            Some(gas_limit),
        )
        .await
        .context("pre-broadcast eth_call simulation failed")?;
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
        // domain initializes once from confirmed state at the common block.
        let nonce = match local_next_nonce {
            Some(nonce) => nonce,
            None => {
                let nonce: String = self
                    .request_consensus(
                        "eth_getTransactionCount",
                        json!([
                            format!("{:#x}", signer.address()),
                            format!("0x{:x}", clock.number)
                        ]),
                    )
                    .await?;
                parse_quantity_u64(&nonce).context("parsing confirmed Ethereum signer nonce")?
            }
        };
        tracing::debug!(
            event = "ethereum_nonce_selected",
            signer.address = %signer.address(),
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

    /// Offer an already persisted raw transaction to every configured
    /// provider. Provider-specific errors are tolerated only when at least one
    /// provider accepts or can retrieve the exact local hash. This is a
    /// liveness operation over immutable bytes, not an integrity vote.
    pub async fn broadcast(&self, transaction: &SignedTransaction) -> Result<B256> {
        let started = Instant::now();
        tracing::info!(
            event = "ethereum_broadcast_started",
            transaction.hash = %transaction.hash,
            transaction.nonce = transaction.nonce,
            transaction.raw_bytes = transaction.raw.len(),
            provider.count = self.broadcast_rpcs.len(),
            "offering exact persisted Ethereum transaction to every configured provider"
        );
        let mut attempts = tokio::task::JoinSet::new();
        for (index, rpc) in self.broadcast_rpcs.iter().cloned().enumerate() {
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
                provider.configured_count = self.broadcast_rpcs.len(),
                elapsed_ms = started.elapsed().as_millis(),
                "persisted Ethereum transaction reached at least one but not every provider"
            );
        } else {
            tracing::info!(
                event = "ethereum_broadcast_completed",
                transaction.hash = %transaction.hash,
                provider.accepted_count = accepted,
                provider.configured_count = self.broadcast_rpcs.len(),
                elapsed_ms = started.elapsed().as_millis(),
                "persisted Ethereum transaction reached every configured provider"
            );
        }
        Ok(transaction.hash)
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
            provider.selected_count = self.rpcs.len(),
            provider.read_policy = self.read_policy.name(),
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
            let view = self.polling_read_view().await?;
            let receipts = view
                .request_all::<Option<RpcReceipt>>(
                    "eth_getTransactionReceipt",
                    json!([format!("{transaction_hash:#x}")]),
                )
                .await?;
            let observed_count = receipts
                .iter()
                .filter(|(_, receipt)| receipt.is_some())
                .count();
            tracing::debug!(
                event = "ethereum_receipt_poll_completed",
                transaction.hash = %transaction_hash,
                provider.successful_count = receipts.len(),
                provider.selected_count = view.rpcs.len(),
                provider.read_policy = view.read_policy.name(),
                provider.receipt_count = observed_count,
                elapsed_ms = started.elapsed().as_millis(),
                "polled current provider view for transaction receipt"
            );
            if receipts.iter().any(|(_, receipt)| receipt.is_some())
                && receipts.iter().any(|(_, receipt)| receipt.is_none())
            {
                tracing::debug!(
                    event = "ethereum_receipt_provider_visibility_mixed",
                    transaction.hash = %transaction_hash,
                    provider.receipt_count = observed_count,
                    provider.successful_count = receipts.len(),
                    provider.selected_count = view.rpcs.len(),
                    retry_seconds = 3,
                    "successful providers returned mixed receipt visibility"
                );
                sleep(Duration::from_secs(3)).await;
                continue;
            }
            if let Some(receipt) = receipts.first().and_then(|(_, receipt)| receipt.as_ref()) {
                ensure!(
                    receipts
                        .iter()
                        .skip(1)
                        .all(|(_, candidate)| candidate.as_ref() == Some(receipt)),
                    "Ethereum providers disagree on the transaction receipt"
                );
                let status = parse_quantity_u64(&receipt.status)?;
                ensure!(status <= 1, "EVM receipt has an invalid status");
                let block_number = parse_quantity_u64(&receipt.block_number)?;
                let block_hash =
                    B256::from_str(&receipt.block_hash).context("parsing receipt block hash")?;
                let returned_hash =
                    B256::from_str(&receipt.transaction_hash).context("parsing receipt tx hash")?;
                ensure!(
                    returned_hash == transaction_hash,
                    "receipt has the wrong transaction hash"
                );
                let clock = view.latest_clock().await?;
                let required = block_number
                    .checked_add(self.confirmations - 1)
                    .context("EVM confirmation height overflow")?;
                tracing::debug!(
                    event = "ethereum_receipt_observed",
                    transaction.hash = %transaction_hash,
                    receipt.block_number = block_number,
                    receipt.block_hash = %block_hash,
                    receipt.succeeded = status == 1,
                    confirmations = self.confirmations,
                    required_tip_block = required,
                    observed_tip_block = clock.number,
                    "observed matching Ethereum receipt"
                );
                if clock.number >= required {
                    let canonical = view.block_clock(block_number).await?;
                    ensure!(
                        canonical.hash == block_hash,
                        "receipt block is no longer canonical"
                    );
                    let receipt = ConfirmedReceipt {
                        transaction_hash,
                        block_number,
                        block_hash,
                        succeeded: status == 1,
                    };
                    tracing::info!(
                        event = "ethereum_receipt_confirmed",
                        transaction.hash = %receipt.transaction_hash,
                        receipt.block_number = receipt.block_number,
                        receipt.block_hash = %receipt.block_hash,
                        receipt.succeeded = receipt.succeeded,
                        confirmations = self.confirmations,
                        confirmation_tip_block = clock.number,
                        elapsed_ms = started.elapsed().as_millis(),
                        "Ethereum receipt reached configured canonical depth"
                    );
                    return Ok(receipt);
                }
                tracing::debug!(
                    event = "ethereum_receipt_confirmation_pending",
                    transaction.hash = %transaction_hash,
                    receipt.block_number = block_number,
                    required_tip_block = required,
                    observed_tip_block = clock.number,
                    remaining_blocks = required - clock.number,
                    retry_seconds = 3,
                    "receipt exists but has not reached configured canonical depth"
                );
            } else {
                tracing::debug!(
                    event = "ethereum_receipt_not_found",
                    transaction.hash = %transaction_hash,
                    retry_seconds = 3,
                    "transaction receipt is not yet visible"
                );
            }
            sleep(Duration::from_secs(3)).await;
        }
    }

    async fn call(
        &self,
        calldata: Vec<u8>,
        from: Option<Address>,
        value: Option<U256>,
    ) -> Result<Vec<u8>> {
        self.call_with_gas(calldata, from, value, None).await
    }

    async fn call_with_gas(
        &self,
        calldata: Vec<u8>,
        from: Option<Address>,
        value: Option<U256>,
        gas_limit: Option<u64>,
    ) -> Result<Vec<u8>> {
        let calldata_bytes = calldata.len();
        tracing::debug!(
            event = "ethereum_contract_call_started",
            contract.address = %self.address,
            call.calldata_bytes = calldata_bytes,
            call.from = ?from,
            call.value_wei = ?value,
            call.gas_limit = ?gas_limit,
            provider.selected_count = self.rpcs.len(),
            provider.read_policy = self.read_policy.name(),
            "executing provider-agreed eth_call without logging calldata"
        );
        let mut transaction = serde_json::Map::new();
        transaction.insert("to".into(), json!(format!("{:#x}", self.address)));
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
        let output: String = self
            .request_consensus("eth_call", json!([Value::Object(transaction), "latest"]))
            .await?;
        let output = decode_data(&output)?;
        tracing::debug!(
            event = "ethereum_contract_call_completed",
            contract.address = %self.address,
            call.calldata_bytes = calldata_bytes,
            call.output_bytes = output.len(),
            "decoded provider-agreed eth_call result"
        );
        Ok(output)
    }

    async fn decode_call<C>(&self, call: C) -> Result<C::Return>
    where
        C: alloy::sol_types::SolCall,
    {
        let output = self.call(call.abi_encode(), None, None).await?;
        C::abi_decode_returns(&output).context("decoding immutable getter")
    }
}

async fn request_from<T>(
    rpcs: &[EthereumRpc],
    method: &str,
    params: Value,
    address: Address,
    expected_code_hash: B256,
    policy: ProviderReadPolicy,
) -> Result<Vec<(usize, T)>>
where
    T: DeserializeOwned + Send + 'static,
{
    let started = Instant::now();
    tracing::debug!(
        event = "ethereum_parallel_request_started",
        rpc.method = method,
        provider.count = rpcs.len(),
        provider.read_policy = policy.name(),
        "dispatching Ethereum request to provider view"
    );
    let mut requests = tokio::task::JoinSet::new();
    for rpc in rpcs.iter().cloned() {
        let index = rpc.index;
        let host = rpc.url.host_str().unwrap_or("unknown").to_owned();
        let method = method.to_owned();
        let params = params.clone();
        requests.spawn(async move {
            let result = async {
                rpc.attest(address, expected_code_hash).await?;
                rpc.request::<T>(&method, params).await
            }
            .await;
            (index, host, result)
        });
    }
    let mut values = Vec::with_capacity(rpcs.len());
    let mut failures = Vec::new();
    while let Some(result) = requests.join_next().await {
        let (index, host, result) = result.context("joining Ethereum provider request")?;
        match result {
            Ok(value) => values.push((index, value)),
            Err(error) => {
                let error_chain = crate::logging::render_error(&error);
                tracing::debug!(
                    event = "ethereum_provider_read_failed",
                    provider.index = index,
                    provider.host = host,
                    provider.read_policy = policy.name(),
                    rpc.method = method,
                    error = error_chain,
                    "Ethereum provider did not return a usable read response"
                );
                failures.push((index, error));
            }
        }
    }
    values.sort_by_key(|(index, _)| *index);
    failures.sort_by_key(|(index, _)| *index);
    ensure!(
        values.len() + failures.len() == rpcs.len(),
        "Ethereum provider response count mismatch"
    );
    let successful_indices = values.iter().map(|(index, _)| *index).collect::<Vec<_>>();
    let failed_indices = failures.iter().map(|(index, _)| *index).collect::<Vec<_>>();
    if policy == ProviderReadPolicy::StrictAll && !failures.is_empty() {
        let (index, error) = failures.remove(0);
        return Err(error).with_context(|| {
            format!(
                "Ethereum provider {index} failed {method}; failed provider indices: {failed_indices:?}"
            )
        });
    }
    if values.is_empty() {
        let (index, error) = failures
            .into_iter()
            .next()
            .context("Ethereum provider view contained no endpoint")?;
        return Err(error).with_context(|| {
            format!(
                "no attested Ethereum provider successfully completed {method}; first failed provider {index}; failed provider indices: {failed_indices:?}"
            )
        });
    }
    if !failures.is_empty() {
        tracing::warn!(
            event = "ethereum_provider_read_partially_completed",
            rpc.method = method,
            provider.successful_indices = ?successful_indices,
            provider.failed_indices = ?failed_indices,
            provider.successful_count = values.len(),
            provider.failed_count = failures.len(),
            provider.selected_count = rpcs.len(),
            provider.read_policy = policy.name(),
            elapsed_ms = started.elapsed().as_millis(),
            "retained the successful committed-read subset for agreement validation"
        );
    }
    tracing::debug!(
        event = "ethereum_parallel_request_completed",
        rpc.method = method,
        provider.successful_indices = ?successful_indices,
        provider.successful_count = values.len(),
        provider.failed_count = failed_indices.len(),
        provider.selected_count = rpcs.len(),
        provider.read_policy = policy.name(),
        elapsed_ms = started.elapsed().as_millis(),
        "received usable Ethereum responses under the current read policy"
    );
    Ok(values)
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
struct RpcEnvelope<T> {
    jsonrpc: Option<String>,
    id: Option<Value>,
    result: Option<T>,
    error: Option<RpcError>,
}

#[derive(Deserialize)]
struct RpcError {
    code: i64,
    message: String,
    #[serde(default)]
    data: Option<Value>,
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
    ensure!(
        !decode_data(&log.data)?.is_empty(),
        "intent log data is empty"
    );
    B256::from_str(&log.transaction_hash).context("parsing intent log transaction hash")?;
    parse_quantity_u64(&log.transaction_index)?;
    parse_quantity_u64(&log.log_index)?;
    let swap_id = B256::from_str(&log.topics[1]).context("parsing intent log swap ID")?;
    let block_number = parse_quantity_u64(&log.block_number)?;
    ensure!(
        (from..=to).contains(&block_number),
        "intent log is outside the requested block range"
    );
    Ok(IntentCreated {
        swap_id: swap_id.0,
        block_number,
        block_hash: B256::from_str(&log.block_hash).context("parsing intent log block hash")?,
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
mod tests {
    use super::*;
    use std::{
        io::{Read as _, Write as _},
        net::TcpListener,
        thread,
    };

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
            proof: Bytes::from(proof.clone()),
        }
        .abi_encode();
        assert_eq!(
            &settle[..4],
            &keccak256("settle(bytes32,bytes32,bytes)")[..4]
        );
        assert!(settle.windows(4).any(|window| window == proof));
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
                    format!("{:#x}", B256::repeat_byte(0x33)),
                ],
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
        .unwrap();
        assert_eq!(event.swap_id, swap_id.0);
        assert_eq!(event.block_number, 100);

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
                params: json!(["latest", false]),
                result: rpc_block(11, B256::repeat_byte(0x33)),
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
                params: json!(["latest", false]),
                result: rpc_block(11, B256::repeat_byte(0x34)),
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
                params: json!(["latest", false]),
                result: rpc_block(33, B256::repeat_byte(0x66)),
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
            live_swap_expectation(swap_id, &changed),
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
            live_swap_expectation(swap_id, &expected),
        ]);
        let contract = test_contract(url, 2);
        contract
            .validate_intent_creation_anchor(swap_id, 100, creation_hash, &expected)
            .await
            .unwrap();
        server.join().unwrap();
    }

    #[tokio::test]
    async fn secondary_provider_disagreement_fails_closed() {
        let (primary_url, primary) = serve_rpc(vec![RpcExpectation {
            method: "eth_getBlockByNumber",
            params: json!(["0xa", false]),
            result: rpc_block(10, B256::repeat_byte(0xb1)),
        }]);
        let (secondary_url, secondary) = serve_rpc(vec![RpcExpectation {
            method: "eth_getBlockByNumber",
            params: json!(["0xa", false]),
            result: rpc_block(10, B256::repeat_byte(0xb2)),
        }]);
        let contract = test_contract_with_urls(vec![primary_url, secondary_url], 2);
        assert!(contract.block_clock(10).await.is_err());
        primary.join().unwrap();
        secondary.join().unwrap();
    }

    #[tokio::test]
    async fn strict_view_rejects_a_failed_provider_despite_a_healthy_response() {
        let block_hash = B256::repeat_byte(0xb3);
        let (primary_url, primary) = serve_rpc(vec![RpcExpectation {
            method: "eth_getBlockByNumber",
            params: json!(["0xa", false]),
            result: rpc_block(10, block_hash),
        }]);
        let (secondary_url, secondary) = serve_rpc(vec![RpcExpectation {
            method: "eth_getBlockByNumber",
            params: json!(["0xa", false]),
            result: Value::Null,
        }]);
        let contract = test_contract_with_urls(vec![primary_url, secondary_url], 2);
        let error = contract.block_clock(10).await.unwrap_err();
        assert!(error.to_string().contains("provider 1 failed"));
        primary.join().unwrap();
        secondary.join().unwrap();
    }

    #[tokio::test]
    async fn latest_clock_uses_lowest_agreed_provider_height() {
        let common_hash = B256::repeat_byte(0xb3);
        let (primary_url, primary) = serve_rpc(vec![
            RpcExpectation {
                method: "eth_getBlockByNumber",
                params: json!(["latest", false]),
                result: rpc_block(12, B256::repeat_byte(0xb4)),
            },
            RpcExpectation {
                method: "eth_getBlockByNumber",
                params: json!(["0xa", false]),
                result: rpc_block(10, common_hash),
            },
        ]);
        let (secondary_url, secondary) = serve_rpc(vec![
            RpcExpectation {
                method: "eth_getBlockByNumber",
                params: json!(["latest", false]),
                result: rpc_block(10, common_hash),
            },
            RpcExpectation {
                method: "eth_getBlockByNumber",
                params: json!(["0xa", false]),
                result: rpc_block(10, common_hash),
            },
        ]);
        let contract = test_contract_with_urls(vec![primary_url, secondary_url], 2);
        let clock = contract.latest_clock().await.unwrap();
        assert_eq!(clock.number, 10);
        assert_eq!(clock.hash, common_hash);
        primary.join().unwrap();
        secondary.join().unwrap();
    }

    #[tokio::test]
    async fn latest_clock_accepts_two_block_skew_but_rejects_three() {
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
        assert!(contract.latest_clock().await.is_err());
        primary.join().unwrap();
        secondary.join().unwrap();
    }

    #[tokio::test]
    async fn committed_view_uses_freshest_common_chain_beyond_new_work_skew() {
        let common_hash = B256::repeat_byte(0xb7);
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
                method: "eth_getBlockByNumber",
                params: json!(["0xa", false]),
                result: rpc_block(10, common_hash),
            },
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
                result: rpc_block(10, common_hash),
            },
            RpcExpectation {
                method: "eth_getBlockByNumber",
                params: json!(["0xa", false]),
                result: rpc_block(10, common_hash),
            },
            RpcExpectation {
                method: "eth_sendRawTransaction",
                params: json!([raw_text]),
                result: json!(format!("{transaction_hash:#x}")),
            },
        ]);
        let contract = test_contract_with_urls(vec![primary_url, secondary_url], 2);
        let committed = contract.freshest_provider_view().await.unwrap();
        assert_eq!(committed.rpcs.len(), 1);
        assert_eq!(committed.broadcast_rpcs.len(), 2);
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
    async fn committed_selection_tolerates_failed_common_anchor_endpoints() {
        let lagging_hash = B256::repeat_byte(0xbf);
        let latest_hash = B256::repeat_byte(0xc0);
        let (primary_url, primary) = serve_rpc(vec![
            RpcExpectation {
                method: "eth_getBlockByNumber",
                params: json!(["latest", false]),
                result: rpc_block(13, latest_hash),
            },
            RpcExpectation {
                method: "eth_getBlockByNumber",
                params: json!(["0xa", false]),
                result: rpc_block(10, lagging_hash),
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
                params: json!(["0xa", false]),
                result: Value::Null,
            },
        ]);
        let (tertiary_url, tertiary) = serve_rpc(vec![
            RpcExpectation {
                method: "eth_getBlockByNumber",
                params: json!(["latest", false]),
                result: rpc_block(10, lagging_hash),
            },
            RpcExpectation {
                method: "eth_getBlockByNumber",
                params: json!(["0xa", false]),
                result: Value::Null,
            },
        ]);
        let contract = test_contract_with_urls(vec![primary_url, secondary_url, tertiary_url], 2);
        let committed = contract.freshest_provider_view().await.unwrap();
        assert_eq!(
            committed
                .rpcs
                .iter()
                .map(|rpc| rpc.index)
                .collect::<Vec<_>>(),
            vec![0, 1]
        );
        primary.join().unwrap();
        secondary.join().unwrap();
        tertiary.join().unwrap();
    }

    #[tokio::test]
    async fn committed_view_continues_through_an_agreeing_healthy_subset() {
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
                result: rpc_block(10, numbered_hash),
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
                params: json!(["0xa", false]),
                result: Value::Null,
            },
        ]);
        let contract = test_contract_with_urls(vec![primary_url, secondary_url], 2);
        let committed = contract.freshest_provider_view().await.unwrap();
        assert_eq!(committed.rpcs.len(), 2);
        assert!(!committed.has_full_provider_view());
        let clock = committed.block_clock(10).await.unwrap();
        assert_eq!(clock.number, 10);
        assert_eq!(clock.hash, numbered_hash);
        primary.join().unwrap();
        secondary.join().unwrap();
    }

    #[tokio::test]
    async fn committed_canonical_wait_reselects_when_the_original_cohort_stalls() {
        let stalled_hash = B256::repeat_byte(0xc7);
        let fresh_hash = B256::repeat_byte(0xc8);
        let (primary_url, primary) = serve_rpc(vec![
            RpcExpectation {
                method: "eth_getBlockByNumber",
                params: json!(["latest", false]),
                result: rpc_block(100, stalled_hash),
            },
            RpcExpectation {
                method: "eth_getBlockByNumber",
                params: json!(["0x64", false]),
                result: rpc_block(100, stalled_hash),
            },
            RpcExpectation {
                method: "eth_getBlockByNumber",
                params: json!(["latest", false]),
                result: rpc_block(100, stalled_hash),
            },
            RpcExpectation {
                method: "eth_getBlockByNumber",
                params: json!(["0x64", false]),
                result: rpc_block(100, stalled_hash),
            },
        ]);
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
            RpcExpectation {
                method: "eth_getBlockByNumber",
                params: json!(["latest", false]),
                result: rpc_block(101, fresh_hash),
            },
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
            RpcExpectation {
                method: "eth_getBlockByNumber",
                params: json!(["0x64", false]),
                result: rpc_block(100, stalled_hash),
            },
        ]);
        let mut committed = test_contract_with_urls(vec![primary_url, secondary_url], 2);
        committed.rpcs = vec![committed.broadcast_rpcs[0].clone()];
        committed.read_policy = ProviderReadPolicy::AvailableAgreement;

        let confirmation = committed
            .wait_canonical_confirmations(100, stalled_hash)
            .await
            .unwrap();

        assert_eq!(confirmation, 101);
        primary.join().unwrap();
        secondary.join().unwrap();
    }

    #[tokio::test]
    async fn committed_view_still_rejects_conflicting_successful_responses() {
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
        let (secondary_url, secondary) = serve_rpc(vec![
            RpcExpectation {
                method: "eth_getBlockByNumber",
                params: json!(["latest", false]),
                result: rpc_block(13, latest_hash),
            },
            RpcExpectation {
                method: "eth_getBlockByNumber",
                params: json!(["0xa", false]),
                result: rpc_block(10, B256::repeat_byte(0xbd)),
            },
        ]);
        let contract = test_contract_with_urls(vec![primary_url, secondary_url], 2);
        let committed = contract.freshest_provider_view().await.unwrap();
        let error = committed.block_clock(10).await.unwrap_err();
        assert!(error.to_string().contains("providers disagree"));
        primary.join().unwrap();
        secondary.join().unwrap();
    }

    #[tokio::test]
    async fn committed_view_requires_one_successful_attested_response() {
        let latest_hash = B256::repeat_byte(0xbe);
        let provider = || {
            vec![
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
            ]
        };
        let (primary_url, primary) = serve_rpc(provider());
        let (secondary_url, secondary) = serve_rpc(provider());
        let contract = test_contract_with_urls(vec![primary_url, secondary_url], 2);
        let committed = contract.freshest_provider_view().await.unwrap();
        let error = committed.block_clock(10).await.unwrap_err();
        assert!(
            error
                .to_string()
                .contains("no attested Ethereum provider successfully completed")
        );
        primary.join().unwrap();
        secondary.join().unwrap();
    }

    #[tokio::test]
    async fn committed_view_rejects_a_visible_fork() {
        let common_hash = B256::repeat_byte(0xba);
        let (primary_url, primary) = serve_rpc(vec![
            RpcExpectation {
                method: "eth_getBlockByNumber",
                params: json!(["latest", false]),
                result: rpc_block(13, B256::repeat_byte(0xb9)),
            },
            RpcExpectation {
                method: "eth_getBlockByNumber",
                params: json!(["0xa", false]),
                result: rpc_block(10, common_hash),
            },
            RpcExpectation {
                method: "eth_getBlockByNumber",
                params: json!(["0xc", false]),
                result: rpc_block(12, B256::repeat_byte(0xbb)),
            },
        ]);
        let (secondary_url, secondary) = serve_rpc(vec![
            RpcExpectation {
                method: "eth_getBlockByNumber",
                params: json!(["latest", false]),
                result: rpc_block(12, B256::repeat_byte(0xbc)),
            },
            RpcExpectation {
                method: "eth_getBlockByNumber",
                params: json!(["0xa", false]),
                result: rpc_block(10, common_hash),
            },
            RpcExpectation {
                method: "eth_getBlockByNumber",
                params: json!(["0xc", false]),
                result: rpc_block(12, B256::repeat_byte(0xbc)),
            },
        ]);
        let (tertiary_url, tertiary) = serve_rpc(vec![
            RpcExpectation {
                method: "eth_getBlockByNumber",
                params: json!(["latest", false]),
                result: rpc_block(10, common_hash),
            },
            RpcExpectation {
                method: "eth_getBlockByNumber",
                params: json!(["0xa", false]),
                result: rpc_block(10, common_hash),
            },
        ]);
        let contract = test_contract_with_urls(vec![primary_url, secondary_url, tertiary_url], 2);
        let error = contract.freshest_provider_view().await.err().unwrap();
        assert!(error.to_string().contains("lagging provider block"));
        primary.join().unwrap();
        secondary.join().unwrap();
        tertiary.join().unwrap();
    }

    #[tokio::test]
    async fn committed_view_can_use_the_only_reachable_provider() {
        let runtime = vec![0x60, 0x00];
        let expected_code_hash = keccak256(&runtime);
        let (primary_url, primary) = serve_rpc(vec![
            RpcExpectation {
                method: "eth_chainId",
                params: json!([]),
                result: json!("0x1"),
            },
            RpcExpectation {
                method: "eth_getCode",
                params: json!([format!("{:#x}", Address::repeat_byte(0x88)), "latest"]),
                result: json!(format!("0x{}", hex::encode(runtime))),
            },
            RpcExpectation {
                method: "eth_getBlockByNumber",
                params: json!(["latest", false]),
                result: rpc_block(13, B256::repeat_byte(0xbc)),
            },
            RpcExpectation {
                method: "eth_getBlockByNumber",
                params: json!(["latest", false]),
                result: rpc_block(13, B256::repeat_byte(0xbc)),
            },
        ]);
        let unavailable = TcpListener::bind("127.0.0.1:0").unwrap();
        let unavailable_url: Url = format!("http://{}", unavailable.local_addr().unwrap())
            .parse()
            .unwrap();
        drop(unavailable);
        let mut contract = test_contract_with_urls(vec![primary_url, unavailable_url], 2);
        contract.expected_code_hash = expected_code_hash;
        for rpc in &mut contract.broadcast_rpcs {
            rpc.attested = Arc::new(Mutex::new(false));
        }
        let committed = contract.freshest_provider_view().await.unwrap();
        assert_eq!(committed.rpcs.len(), 1);
        assert_eq!(committed.latest_clock().await.unwrap().number, 13);
        primary.join().unwrap();
    }

    #[tokio::test]
    async fn secondary_receipt_disagreement_fails_closed() {
        let transaction_hash = B256::repeat_byte(0xc1);
        let receipt = |block_hash: B256| RpcExpectation {
            method: "eth_getTransactionReceipt",
            params: json!([format!("{transaction_hash:#x}")]),
            result: json!({
                "transactionHash": format!("{transaction_hash:#x}"),
                "blockNumber": "0xa",
                "blockHash": format!("{block_hash:#x}"),
                "status": "0x1"
            }),
        };
        let (primary_url, primary) = serve_rpc(vec![receipt(B256::repeat_byte(0xc2))]);
        let (secondary_url, secondary) = serve_rpc(vec![receipt(B256::repeat_byte(0xc3))]);
        let contract = test_contract_with_urls(vec![primary_url, secondary_url], 2);
        assert!(contract.wait_confirmed(transaction_hash).await.is_err());
        primary.join().unwrap();
        secondary.join().unwrap();
    }

    #[tokio::test]
    async fn committed_receipt_recovery_tolerates_one_failed_provider() {
        let transaction_hash = B256::repeat_byte(0xc4);
        let latest_hash = B256::repeat_byte(0xc5);
        let receipt_block_hash = B256::repeat_byte(0xc6);
        let receipt = RpcExpectation {
            method: "eth_getTransactionReceipt",
            params: json!([format!("{transaction_hash:#x}")]),
            result: json!({
                "transactionHash": format!("{transaction_hash:#x}"),
                "blockNumber": "0xa",
                "blockHash": format!("{receipt_block_hash:#x}"),
                "status": "0x1"
            }),
        };
        let (primary_url, primary) = serve_rpc(vec![
            RpcExpectation {
                method: "eth_getBlockByNumber",
                params: json!(["latest", false]),
                result: rpc_block(13, latest_hash),
            },
            RpcExpectation {
                method: "eth_getBlockByNumber",
                params: json!(["latest", false]),
                result: rpc_block(13, latest_hash),
            },
            receipt,
            RpcExpectation {
                method: "eth_getBlockByNumber",
                params: json!(["latest", false]),
                result: rpc_block(13, latest_hash),
            },
            RpcExpectation {
                method: "eth_getBlockByNumber",
                params: json!(["0xa", false]),
                result: rpc_block(10, receipt_block_hash),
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
                params: json!(["latest", false]),
                result: rpc_block(13, latest_hash),
            },
            RpcExpectation {
                method: "eth_getTransactionReceipt",
                params: json!([format!("{transaction_hash:#x}")]),
                result: Value::Null,
            },
            RpcExpectation {
                method: "eth_getBlockByNumber",
                params: json!(["latest", false]),
                result: rpc_block(13, latest_hash),
            },
            RpcExpectation {
                method: "eth_getBlockByNumber",
                params: json!(["0xa", false]),
                result: rpc_block(10, receipt_block_hash),
            },
        ]);
        let contract = test_contract_with_urls(vec![primary_url, secondary_url], 2);
        let committed = contract.freshest_provider_view().await.unwrap();
        let receipt = committed.wait_confirmed(transaction_hash).await.unwrap();
        assert_eq!(receipt.transaction_hash, transaction_hash);
        assert_eq!(receipt.block_hash, receipt_block_hash);
        assert!(receipt.succeeded);
        primary.join().unwrap();
        secondary.join().unwrap();
    }

    #[tokio::test]
    async fn committed_receipt_wait_reselects_when_the_original_cohort_stalls() {
        let transaction_hash = B256::repeat_byte(0xc9);
        let stalled_hash = B256::repeat_byte(0xca);
        let fresh_hash = B256::repeat_byte(0xcb);
        let receipt_block_hash = B256::repeat_byte(0xcc);
        let (primary_url, primary) = serve_rpc(vec![
            RpcExpectation {
                method: "eth_getBlockByNumber",
                params: json!(["latest", false]),
                result: rpc_block(100, stalled_hash),
            },
            RpcExpectation {
                method: "eth_getBlockByNumber",
                params: json!(["0x64", false]),
                result: rpc_block(100, stalled_hash),
            },
        ]);
        let (secondary_url, secondary) = serve_rpc(vec![
            RpcExpectation {
                method: "eth_getBlockByNumber",
                params: json!(["latest", false]),
                result: rpc_block(103, fresh_hash),
            },
            RpcExpectation {
                method: "eth_getBlockByNumber",
                params: json!(["0x64", false]),
                result: rpc_block(100, stalled_hash),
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
                params: json!(["latest", false]),
                result: rpc_block(103, fresh_hash),
            },
            RpcExpectation {
                method: "eth_getBlockByNumber",
                params: json!(["0x65", false]),
                result: rpc_block(101, receipt_block_hash),
            },
        ]);
        let mut committed = test_contract_with_urls(vec![primary_url, secondary_url], 2);
        committed.rpcs = vec![committed.broadcast_rpcs[0].clone()];
        committed.read_policy = ProviderReadPolicy::AvailableAgreement;

        let receipt = committed.wait_confirmed(transaction_hash).await.unwrap();

        assert_eq!(receipt.transaction_hash, transaction_hash);
        assert_eq!(receipt.block_hash, receipt_block_hash);
        assert!(receipt.succeeded);
        primary.join().unwrap();
        secondary.join().unwrap();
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
        let rpc = EthereumRpc::new(url, 0).unwrap();
        let error = rpc
            .request::<Value>("eth_call", json!([]))
            .await
            .unwrap_err();
        let diagnostic = format!("{error:#}");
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
        let rpc = EthereumRpc::new(url, 0).unwrap();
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

    struct RpcExpectation {
        method: &'static str,
        params: Value,
        result: Value,
    }

    fn rpc_block(number: u64, hash: B256) -> Value {
        json!({
            "number": format!("0x{number:x}"),
            "timestamp": "0x6553f100",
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

    fn live_swap_expectation(swap_id: [u8; 32], live: &LiveSwap) -> RpcExpectation {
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
            }, "latest"]),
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
                let mut rpc = EthereumRpc::new(url, index)?;
                rpc.attested = Arc::new(Mutex::new(true));
                Ok(rpc)
            })
            .collect::<Result<Vec<_>>>()
            .unwrap();
        ChainjumpContract {
            rpcs: rpcs.clone(),
            broadcast_rpcs: rpcs,
            read_policy: ProviderReadPolicy::StrictAll,
            expected_code_hash: B256::ZERO,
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

    fn serve_rpc(expectations: Vec<RpcExpectation>) -> (Url, thread::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            for expectation in expectations {
                let (mut stream, _) = listener.accept().unwrap();
                stream
                    .set_read_timeout(Some(Duration::from_secs(5)))
                    .unwrap();
                let request = read_http_request(&mut stream);
                let body = request.split_once("\r\n\r\n").unwrap().1;
                let request: Value = serde_json::from_str(body).unwrap();
                assert_eq!(request["jsonrpc"], "2.0");
                assert_eq!(request["id"], 1);
                assert_eq!(request["method"], expectation.method);
                assert_eq!(request["params"], expectation.params);
                let response = json!({
                    "jsonrpc": "2.0",
                    "id": request["id"],
                    "result": expectation.result
                })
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
