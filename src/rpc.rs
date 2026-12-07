//! Minimal strict clients for the pinned Monero daemon and wallet RPC methods.

use std::{
    convert::TryFrom as _,
    sync::Arc,
    sync::atomic::{AtomicU64, Ordering},
    time::Instant,
};

use anyhow::{Context, Result, bail, ensure};
use http_auth::{PasswordClient, PasswordParams};
use reqwest::{Client, StatusCode, header};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};
use tokio::sync::Mutex;
use url::Url;
use zeroize::Zeroizing;

pub use crate::monero_rpc::MoneroDaemon;

static REQUEST_ID: AtomicU64 = AtomicU64::new(1);
const MAX_RPC_RESPONSE_BYTES: usize = 32 * 1024 * 1024;

/// Optional HTTP Basic/Digest credentials. Passwords are zeroized on drop.
#[derive(Clone)]
pub struct RpcCredentials {
    username: String,
    password: Zeroizing<String>,
}

impl RpcCredentials {
    pub fn new(username: String, password: Zeroizing<String>) -> Self {
        Self { username, password }
    }
}

/// HTTP JSON client with optional RFC-compliant challenge authentication.
#[derive(Clone)]
pub struct HttpJsonClient {
    client: Client,
    base_url: Url,
    credentials: Option<RpcCredentials>,
    request_lock: Arc<Mutex<()>>,
}

impl HttpJsonClient {
    pub(crate) fn url(&self) -> &Url {
        &self.base_url
    }

    pub fn new(base_url: Url, credentials: Option<RpcCredentials>) -> Result<Self> {
        let client = Client::builder()
            .timeout(std::time::Duration::from_secs(30))
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .context("building HTTP RPC client")?;
        Ok(Self {
            client,
            base_url,
            credentials,
            request_lock: Arc::new(Mutex::new(())),
        })
    }

    async fn post<T: DeserializeOwned>(
        &self,
        endpoint: &Url,
        operation: &str,
        body: &[u8],
    ) -> Result<T> {
        let queued_at = Instant::now();
        tracing::debug!(
            event = "monero_rpc_queued",
            rpc.operation = operation,
            rpc.host = endpoint.host_str().unwrap_or("unknown"),
            rpc.request_bytes = body.len(),
            rpc.authentication_configured = self.credentials.is_some(),
            "queued serialized Monero RPC request"
        );
        let _request = self.request_lock.lock().await;
        let started = Instant::now();
        tracing::debug!(
            event = "monero_rpc_started",
            rpc.operation = operation,
            rpc.host = endpoint.host_str().unwrap_or("unknown"),
            rpc.queue_ms = queued_at.elapsed().as_millis(),
            rpc.request_bytes = body.len(),
            "sending Monero RPC request"
        );
        let response = self
            .client
            .post(endpoint.clone())
            .header(header::CONTENT_TYPE, "application/json")
            .body(body.to_vec())
            .send()
            .await
            .map_err(reqwest::Error::without_url)
            .with_context(|| format!("sending {operation} RPC request"))?;

        let mut authentication_challenged = false;
        let response = if response.status() == StatusCode::UNAUTHORIZED {
            authentication_challenged = true;
            tracing::debug!(
                event = "monero_rpc_authentication_challenged",
                rpc.operation = operation,
                rpc.host = endpoint.host_str().unwrap_or("unknown"),
                "Monero RPC requested challenge authentication"
            );
            let credentials = self.credentials.as_ref().context(
                "RPC endpoint requested authentication but no credentials are configured",
            )?;
            let challenge = response
                .headers()
                .get(header::WWW_AUTHENTICATE)
                .context("RPC authentication response omitted WWW-Authenticate")?
                .to_str()
                .context("RPC authentication challenge is not ASCII")?;
            let mut password_client = PasswordClient::try_from(challenge).map_err(|error| {
                anyhow::anyhow!("unsupported RPC authentication challenge: {error}")
            })?;
            let uri = match endpoint.query() {
                Some(query) => format!("{}?{query}", endpoint.path()),
                None => endpoint.path().to_owned(),
            };
            let authorization = password_client
                .respond(&PasswordParams {
                    username: &credentials.username,
                    password: &credentials.password,
                    uri: &uri,
                    method: "POST",
                    body: Some(body),
                })
                .map_err(|error| anyhow::anyhow!("constructing RPC authorization: {error}"))?;
            // Monero binds Digest nonces to the connection. Drain the challenge
            // before asking the pool to reuse that connection for authentication.
            let mut response = response;
            let mut challenge_bytes = 0usize;
            while let Some(chunk) = response
                .chunk()
                .await
                .map_err(reqwest::Error::without_url)
                .with_context(|| format!("reading {operation} RPC authentication challenge"))?
            {
                challenge_bytes = challenge_bytes.saturating_add(chunk.len());
                ensure!(
                    challenge_bytes <= MAX_RPC_RESPONSE_BYTES,
                    "{operation} RPC authentication challenge exceeds {MAX_RPC_RESPONSE_BYTES} bytes"
                );
            }
            self.client
                .post(endpoint.clone())
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::AUTHORIZATION, authorization)
                .body(body.to_vec())
                .send()
                .await
                .map_err(reqwest::Error::without_url)
                .with_context(|| format!("sending authenticated {operation} RPC request"))?
        } else {
            response
        };

        let status = response.status();
        let mut response = response;
        let mut bytes = Vec::new();
        while let Some(chunk) = response
            .chunk()
            .await
            .map_err(reqwest::Error::without_url)
            .with_context(|| format!("reading {operation} RPC response"))?
        {
            ensure!(
                bytes.len().saturating_add(chunk.len()) <= MAX_RPC_RESPONSE_BYTES,
                "{operation} RPC response exceeds {MAX_RPC_RESPONSE_BYTES} bytes"
            );
            bytes.extend_from_slice(&chunk);
        }
        tracing::debug!(
            event = "monero_rpc_completed",
            rpc.operation = operation,
            rpc.host = endpoint.host_str().unwrap_or("unknown"),
            rpc.http_status = status.as_u16(),
            rpc.response_bytes = bytes.len(),
            rpc.authentication_challenged = authentication_challenged,
            rpc.elapsed_ms = started.elapsed().as_millis(),
            "received bounded Monero RPC response"
        );
        if !status.is_success() {
            let response_body = crate::logging::render_rpc_response_body(&bytes);
            tracing::debug!(
                event = "monero_rpc_http_error",
                rpc.operation = operation,
                rpc.host = endpoint.host_str().unwrap_or("unknown"),
                rpc.http_status = status.as_u16(),
                rpc.response_bytes = bytes.len(),
                rpc.response_body = crate::logging::redact_text(&response_body),
                "Monero RPC returned a non-success HTTP response"
            );
            bail!("{operation} RPC HTTP failure {status}: {response_body}");
        }
        match serde_json::from_slice(&bytes) {
            Ok(value) => Ok(value),
            Err(error) => {
                let response_body = crate::logging::render_rpc_response_body(&bytes);
                tracing::debug!(
                    event = "monero_rpc_json_decode_failed",
                    rpc.operation = operation,
                    rpc.host = endpoint.host_str().unwrap_or("unknown"),
                    rpc.response_bytes = bytes.len(),
                    rpc.response_body = crate::logging::redact_text(&response_body),
                    error = %error,
                    "Monero RPC response was not valid expected JSON"
                );
                Err(error)
                    .with_context(|| format!("decoding {operation} RPC JSON: {response_body}"))
            }
        }
    }

    pub async fn json_rpc<T: DeserializeOwned>(&self, method: &str, params: Value) -> Result<T> {
        let endpoint = endpoint(&self.base_url, "json_rpc")?;
        let request_id = REQUEST_ID.fetch_add(1, Ordering::Relaxed);
        let body = serde_json::to_vec(&json!({
            "jsonrpc": "2.0",
            "id": request_id,
            "method": method,
            "params": params,
        }))
        .context("encoding JSON-RPC request")?;
        let envelope: JsonRpcEnvelope<T> = self.post(&endpoint, method, &body).await?;
        ensure!(
            envelope.jsonrpc.as_deref() == Some("2.0"),
            "{method} JSON-RPC response has the wrong version"
        );
        ensure!(
            envelope.id == Some(Value::from(request_id)),
            "{method} JSON-RPC response has the wrong request ID"
        );
        if let Some(error) = envelope.error {
            let diagnostic_data = error.data.as_ref().map(Value::to_string);
            tracing::debug!(
                event = "monero_rpc_json_error",
                rpc.operation = method,
                rpc.host = endpoint.host_str().unwrap_or("unknown"),
                rpc.error_code = error.code,
                rpc.error_message = crate::logging::redact_text(&error.message),
                rpc.error_data = diagnostic_data.as_deref().map(crate::logging::redact_text),
                "Monero RPC returned a JSON-RPC error"
            );
            return Err(RpcMethodError {
                method: method.to_owned(),
                code: error.code,
                message: error.message,
                details: diagnostic_data.map_or_else(String::new, |data| format!("; data: {data}")),
            }
            .into());
        }
        envelope
            .result
            .with_context(|| format!("{method} JSON-RPC response omitted result"))
    }

    pub async fn endpoint<T: DeserializeOwned, B: Serialize>(
        &self,
        path: &str,
        body: &B,
    ) -> Result<T> {
        let endpoint = endpoint(&self.base_url, path)?;
        let body = serde_json::to_vec(body).context("encoding RPC request")?;
        self.post(&endpoint, path, &body).await
    }
}

#[derive(Deserialize)]
struct JsonRpcEnvelope<T> {
    jsonrpc: Option<String>,
    id: Option<Value>,
    result: Option<T>,
    error: Option<JsonRpcError>,
}

#[derive(Deserialize)]
struct JsonRpcError {
    code: i64,
    message: String,
    #[serde(default)]
    data: Option<Value>,
}

#[derive(Debug, thiserror::Error)]
#[error("{method} JSON-RPC error {code}: {message}{details}")]
struct RpcMethodError {
    method: String,
    code: i64,
    message: String,
    details: String,
}

impl MoneroDaemon {
    pub async fn info(&self) -> Result<DaemonInfo> {
        self.request(|daemon| async move {
            let info: DaemonInfo = daemon.http.endpoint("get_info", &json!({})).await?;
            validate_status(&info.status, info.untrusted)?;
            ensure!(info.mainnet, "Monero daemon is not on mainnet");
            ensure!(!info.busy_syncing, "Monero daemon is still syncing");
            ensure!(
                info.synchronized,
                "Monero daemon does not report synchronized state"
            );
            ensure!(
                info.height != 0,
                "Monero daemon returned zero blockchain height"
            );
            ensure!(
                is_hash(&info.top_block_hash),
                "Monero daemon returned a malformed top block hash"
            );
            tracing::debug!(
                event = "monero_daemon_info_validated",
                chain.height = info.height,
                chain.target_height = info.target_height,
                chain.top_block_hash = info.top_block_hash,
                chain.mainnet = info.mainnet,
                chain.synchronized = info.synchronized,
                "validated trusted Monero daemon status"
            );
            daemon.observe_tip(info.height - 1)?;
            Ok(info)
        })
        .await
    }

    pub async fn block(&self, height: u64, fill_pow_hash: bool) -> Result<DaemonBlock> {
        self.request(|daemon| async move {
            let result: GetBlockResult = daemon
                .http
                .json_rpc(
                    "get_block",
                    json!({"height": height, "fill_pow_hash": fill_pow_hash}),
                )
                .await?;
            validate_status(&result.status, result.untrusted)?;
            let decoded: BlockJson = serde_json::from_str(&result.json)
                .context("decoding daemon's embedded block JSON")?;
            ensure!(
                result.block_header.height == height,
                "daemon returned the wrong block height"
            );
            ensure!(
                decoded.major_version == result.block_header.major_version,
                "block version mismatch"
            );
            ensure!(
                decoded.minor_version == result.block_header.minor_version,
                "block minor version mismatch"
            );
            ensure!(
                decoded.timestamp == result.block_header.timestamp,
                "block timestamp mismatch"
            );
            ensure!(
                decoded.prev_id == result.block_header.prev_hash,
                "block previous hash mismatch"
            );
            ensure!(
                decoded.nonce == result.block_header.nonce,
                "block nonce mismatch"
            );
            ensure!(
                u64::try_from(decoded.tx_hashes.len())
                    .context("block transaction count overflow")?
                    == result.block_header.num_txes,
                "block transaction count mismatch"
            );
            ensure!(
                result
                    .miner_tx_hash
                    .eq_ignore_ascii_case(&result.block_header.miner_tx_hash),
                "miner transaction hash mismatch"
            );
            let mut block = DaemonBlock {
                height,
                blob_hex: result.blob,
                block_hash: result.block_header.hash,
                major_version: result.block_header.major_version,
                minor_version: result.block_header.minor_version,
                timestamp: result.block_header.timestamp,
                previous_hash: result.block_header.prev_hash,
                nonce: result.block_header.nonce,
                miner_tx_hash: result.miner_tx_hash,
                tx_hashes: decoded.tx_hashes,
                pow_hash: nonempty(result.block_header.pow_hash),
                wide_difficulty: result.block_header.wide_difficulty,
                orphan: result.block_header.orphan_status,
            };
            if fill_pow_hash {
                if block.pow_hash.is_none() {
                    block.pow_hash = Some(daemon.local_pow_hash(&block).await?);
                }
                ensure!(
                    block.pow_hash.as_deref().is_some_and(is_hash),
                    "daemon returned malformed requested RandomX PoW hash"
                );
            }
            tracing::debug!(
                event = "monero_block_validated",
                block.height = block.height,
                block.hash = block.block_hash,
                block.timestamp = block.timestamp,
                block.transaction_count = block.tx_hashes.len(),
                block.orphan = block.orphan,
                block.pow_hash_requested = fill_pow_hash,
                block.pow_hash_present = block.pow_hash.is_some(),
                block.wide_difficulty = block.wide_difficulty,
                "validated trusted Monero block"
            );
            Ok(block)
        })
        .await
    }

    pub async fn header(&self, height: u64, fill_pow_hash: bool) -> Result<BlockHeader> {
        self.request(|daemon| async move {
            let result: GetHeaderResult = daemon
                .http
                .json_rpc(
                    "get_block_header_by_height",
                    json!({"height": height, "fill_pow_hash": fill_pow_hash}),
                )
                .await?;
            validate_status(&result.status, result.untrusted)?;
            ensure!(
                result.block_header.height == height,
                "daemon returned the wrong block height"
            );
            tracing::debug!(
                event = "monero_block_header_validated",
                block.height = result.block_header.height,
                block.hash = result.block_header.hash,
                block.timestamp = result.block_header.timestamp,
                block.orphan = result.block_header.orphan_status,
                block.pow_hash_requested = fill_pow_hash,
                block.wide_difficulty = result.block_header.wide_difficulty,
                "validated trusted Monero block header"
            );
            Ok(result.block_header)
        })
        .await
    }

    pub async fn transactions(
        &self,
        hashes: &[String],
        prune: bool,
    ) -> Result<Vec<DaemonTransaction>> {
        self.request(|daemon| async move {
            ensure!(!hashes.is_empty(), "transaction request must not be empty");
            let result: GetTransactionsResult = daemon
                .http
                .endpoint(
                    "get_transactions",
                    &json!({
                        "txs_hashes": hashes,
                        "decode_as_json": false,
                        "prune": prune,
                        // Monero leaves `as_hex` empty whenever `split` is true.
                        // Payment transactions need the split-pruned form. A
                        // miner transaction is requested unsplit, although some
                        // monerod releases still put its complete (non-prunable)
                        // coinbase blob in `pruned_as_hex`.
                        "split": prune,
                    }),
                )
                .await?;
            validate_status(&result.status, result.untrusted)?;
            ensure!(
                result.missed_tx.is_empty(),
                "daemon did not find transactions: {:?}",
                result.missed_tx
            );
            ensure!(
                result.txs.len() == hashes.len(),
                "daemon returned the wrong transaction count"
            );
            tracing::debug!(
                event = "monero_transactions_validated",
                transaction.count = result.txs.len(),
                transaction.pruned = prune,
                transaction.pool_count = result.txs.iter().filter(|tx| tx.in_pool).count(),
                transaction.double_spend_count =
                    result.txs.iter().filter(|tx| tx.double_spend_seen).count(),
                "validated requested Monero transactions"
            );
            Ok(result.txs)
        })
        .await
    }

    /// Observe one exact transaction without treating a well-formed `missed_tx`
    /// response as an RPC failure. Autonomous payment confirmation and
    /// stopped-service terminal recovery both need to distinguish absence from
    /// an unavailable or malformed daemon response.
    pub(crate) async fn transaction_observation(
        &self,
        hash: &str,
        prune: bool,
    ) -> Result<Option<DaemonTransaction>> {
        self.request(|daemon| async move {
            ensure!(
                is_hash(hash) && hash == hash.to_ascii_lowercase(),
                "observed Monero transaction ID must be canonical lowercase hex"
            );
            let result: GetTransactionsResult = daemon
                .http
                .endpoint(
                    "get_transactions",
                    &json!({
                        "txs_hashes": [hash],
                        "decode_as_json": false,
                        "prune": prune,
                        "split": prune,
                    }),
                )
                .await?;
            validate_status(&result.status, result.untrusted)?;

            let transaction = match (result.txs.as_slice(), result.missed_tx.as_slice()) {
                ([transaction], []) => {
                    ensure!(
                        transaction.tx_hash == hash,
                        "daemon returned a different observed transaction"
                    );
                    ensure!(
                        transaction.in_pool || transaction.block_height != 0,
                        "daemon returned an observed transaction that is neither pooled nor included"
                    );
                    // `monerod` omits `block_height` from an in-pool transaction's
                    // JSON representation, so serde's field default represents the
                    // missing inclusion height as zero.
                    ensure!(
                        !transaction.in_pool || transaction.block_height == 0,
                        "daemon returned a pooled transaction with an inclusion height"
                    );
                    Some(transaction.clone())
                }
                ([], [missed]) => {
                    ensure!(
                        missed == hash,
                        "daemon reported a different missing transaction"
                    );
                    None
                }
                _ => bail!("daemon returned inconsistent exact-transaction observation counts"),
            };
            tracing::debug!(
                event = "monero_transaction_observation_validated",
                payment.txid = hash,
                payment.found = transaction.is_some(),
                payment.in_pool = transaction.as_ref().is_some_and(|tx| tx.in_pool),
                payment.block_height = transaction.as_ref().map(|tx| tx.block_height),
                "validated one exact Monero transaction observation"
            );
            Ok(transaction)
        })
        .await
    }

    /// Return the trusted daemon's status for every exact payment input key
    /// image. An operator-authorized abandonment may proceed only when every
    /// image is currently unspent; pooled or included conflicts remain fatal.
    pub(crate) async fn key_image_spent_statuses(
        &self,
        key_images: &[String],
    ) -> Result<Vec<KeyImageSpentStatus>> {
        self.request(|daemon| async move {
            ensure!(
                !key_images.is_empty(),
                "key-image request must not be empty"
            );
            let mut unique = std::collections::HashSet::new();
            for key_image in key_images {
                ensure_key_image(key_image)?;
                ensure!(
                    unique.insert(key_image),
                    "key-image request contains a duplicate"
                );
            }
            let result: IsKeyImageSpentResult = daemon
                .http
                .endpoint("is_key_image_spent", &json!({"key_images": key_images}))
                .await?;
            validate_status(&result.status, result.untrusted)?;
            ensure!(
                result.spent_status.len() == key_images.len(),
                "daemon returned the wrong key-image status count"
            );
            let statuses = result
                .spent_status
                .into_iter()
                .map(|status| match status {
                    0 => Ok(KeyImageSpentStatus::Unspent),
                    1 => Ok(KeyImageSpentStatus::SpentInBlockchain),
                    2 => Ok(KeyImageSpentStatus::SpentInPool),
                    _ => bail!("daemon returned an unknown key-image spent status"),
                })
                .collect::<Result<Vec<_>>>()?;
            tracing::debug!(
                event = "monero_key_image_statuses_validated",
                input.count = statuses.len(),
                input.unspent_count = statuses
                    .iter()
                    .filter(|status| **status == KeyImageSpentStatus::Unspent)
                    .count(),
                input.pool_spent_count = statuses
                    .iter()
                    .filter(|status| **status == KeyImageSpentStatus::SpentInPool)
                    .count(),
                input.chain_spent_count = statuses
                    .iter()
                    .filter(|status| **status == KeyImageSpentStatus::SpentInBlockchain)
                    .count(),
                "validated exact Monero key-image spent statuses"
            );
            Ok(statuses)
        })
        .await
    }

    /// Ask this daemon to propagate an already-signed transaction. The daemon
    /// performs its normal transaction and sanity checks; acceptance alone is
    /// never treated as trusted chain evidence.
    pub async fn send_raw_transaction(&self, tx_blob: &str) -> Result<()> {
        ensure!(is_hex_blob(tx_blob), "raw Monero transaction is malformed");
        let result = self
            .pin()?
            .request(|daemon| async move {
                let result: SendRawTransactionResult = daemon
                    .http
                    .endpoint(
                        "send_raw_transaction",
                        &json!({
                            "tx_as_hex": tx_blob,
                            "do_not_relay": false,
                            "do_sanity_checks": true,
                        }),
                    )
                    .await?;
                ensure!(
                    !result.untrusted,
                    "Monero RPC response came from an untrusted bootstrap daemon"
                );
                ensure!(
                    matches!(result.status.as_str(), "OK" | "Failed"),
                    "Monero RPC status is not OK: {}",
                    result.status
                );
                Ok(result)
            })
            .await?;
        // A transaction rejection is not an RPC outage. The same daemon may
        // still supply the inclusion data needed to finish this payment.
        ensure!(
            result.status == "OK"
                && !result.double_spend
                && !result.fee_too_low
                && !result.invalid_input
                && !result.invalid_output
                && !result.low_mixin
                && !result.nonzero_unlock_time
                && !result.not_relayed
                && !result.overspend
                && !result.sanity_check_failed
                && !result.too_big
                && !result.too_few_outputs
                && !result.tx_extra_too_big,
            "remote Monero daemon rejected transaction propagation ({}): {}",
            result.status,
            result.reason
        );
        tracing::info!(
            event = "monero_raw_transaction_accepted",
            transaction.encoded_bytes = tx_blob.len() / 2,
            "configured daemon accepted stored Monero transaction"
        );
        Ok(())
    }
}

/// Monero wallet endpoint.
#[derive(Clone)]
pub struct MoneroWallet {
    http: HttpJsonClient,
    pub(crate) daemon_ca_file: std::path::PathBuf,
}

impl MoneroWallet {
    pub fn new(url: Url, credentials: Option<RpcCredentials>) -> Result<Self> {
        Ok(Self {
            http: HttpJsonClient::new(url, credentials)?,
            daemon_ca_file: crate::config::default_wallet_daemon_ca_file(),
        })
    }

    pub(crate) async fn select_daemon(&self, daemon: &MoneroDaemon) -> Result<()> {
        let operation = crate::operation::acquire_monero_operation().await;
        self.set_daemon(daemon, &operation).await.map(|_| ())
    }

    async fn daemon_fingerprints(&self, url: &Url) -> Result<Vec<String>> {
        if url.scheme() != "https" {
            return Ok(Vec::new());
        }
        let roots = reqwest::Certificate::from_pem_bundle(
            &std::fs::read(&self.daemon_ca_file).context("reading daemon TLS CA bundle")?,
        )
        .context("parsing daemon TLS CA bundle")?;
        ensure!(
            !roots.is_empty(),
            "daemon TLS CA bundle contains no certificates"
        );
        // A fresh client revalidates the chain and hostname, including after certificate renewal.
        let response = Client::builder()
            .timeout(std::time::Duration::from_secs(30))
            .redirect(reqwest::redirect::Policy::none())
            .https_only(true)
            .tls_certs_only(roots)
            .tls_info(true)
            .build()
            .context("building daemon TLS verification client")?
            .get(url.clone())
            .send()
            .await
            .map_err(reqwest::Error::without_url)
            .context("verifying daemon TLS certificate")?;
        // HTTP status/body are irrelevant: only the authenticated peer certificate is needed.
        let certificate = response
            .extensions()
            .get::<reqwest::tls::TlsInfo>()
            .and_then(|info| info.peer_certificate())
            .context("daemon TLS response omitted its peer certificate")?;
        Ok(vec![hex::encode(Sha256::digest(certificate))])
    }

    /// Call while holding the existing workflow wallet-operation gate.
    pub(crate) async fn set_daemon(
        &self,
        daemon: &MoneroDaemon,
        _operation: &crate::operation::OperationGuard,
    ) -> Result<MoneroDaemon> {
        if !daemon.managed() {
            return Ok(daemon.clone());
        }
        let endpoint = daemon.pin()?;
        let url = endpoint.url();
        let fingerprints = self.daemon_fingerprints(url).await?;
        let params = endpoint.wallet_daemon_params(fingerprints).await?;
        self.apply_daemon_params(params)
            .await
            .context("selecting the wallet's Monero daemon")?;
        tracing::info!(
            event = "monero_wallet_daemon_selected",
            daemon.host = url.host_str().unwrap_or_default(),
            daemon.port = url.port_or_known_default().unwrap_or(0),
            daemon.tls = url.scheme() == "https",
            "wallet accepted the selected Monero recovery endpoint"
        );
        Ok(endpoint)
    }

    async fn apply_daemon_params(&self, mut params: Value) -> Result<()> {
        let Err(error) = self
            .http
            .json_rpc::<Value>("set_daemon", params.clone())
            .await
        else {
            return Ok(());
        };
        // v0.18.5.4 returns an empty code-zero JSON-RPC error when loading a
        // client key throws, e.g. if wallet RPC runs in a separate filesystem.
        // Retry only that wallet reply, using the same address and server pin.
        let wallet_setup_error = error
            .downcast_ref::<RpcMethodError>()
            .is_some_and(|reply| reply.code == 0 && reply.message.is_empty());
        if !wallet_setup_error || params.get("ssl_private_key_path").is_none() {
            return Err(error);
        }
        let fields = params
            .as_object_mut()
            .expect("set_daemon parameters are an object");
        fields.remove("ssl_private_key_path");
        fields.remove("ssl_certificate_path");
        tracing::warn!(
            "wallet rejected the local TLS identity; retrying with wallet-generated client credentials"
        );
        self.http.json_rpc::<Value>("set_daemon", params).await?;
        Ok(())
    }

    pub async fn validate_address(&self, address: &str) -> Result<WalletAddressValidation> {
        let result: WalletAddressValidation = self
            .http
            .json_rpc(
                "validate_address",
                json!({
                    "address": address,
                    "any_net_type": false,
                    "allow_openalias": false,
                }),
            )
            .await?;
        tracing::debug!(
            event = "monero_address_validated",
            address.valid = result.valid,
            address.integrated = result.integrated,
            address.subaddress = result.subaddress,
            address.nettype = result.nettype,
            "wallet validated recipient address without logging it"
        );
        Ok(result)
    }

    /// Return and strictly validate the primary address of account zero.
    pub async fn primary_address(&self) -> Result<String> {
        let result: WalletAddresses = self
            .http
            .json_rpc(
                "get_address",
                json!({"account_index": 0, "address_index": [0]}),
            )
            .await?;
        ensure!(
            result.address.len() == 95 && result.address.is_ascii(),
            "wallet returned a malformed account address"
        );
        ensure!(
            result.addresses.len() == 1
                && result.addresses[0].address_index == 0
                && result.addresses[0].address == result.address,
            "wallet returned an inconsistent primary account address"
        );
        tracing::debug!(
            event = "monero_wallet_identity_validated",
            "validated account-zero primary wallet address without logging it"
        );
        Ok(result.address)
    }

    pub async fn height(&self) -> Result<u64> {
        let result: WalletHeight = self.http.json_rpc("get_height", json!({})).await?;
        ensure!(result.height != 0, "wallet returned zero blockchain height");
        tracing::debug!(
            event = "monero_wallet_height_observed",
            wallet.height = result.height,
            "observed Monero wallet height"
        );
        Ok(result.height)
    }

    pub async fn balance(&self) -> Result<WalletBalance> {
        let balance: WalletBalance = self
            .http
            // `strict = false` excludes inputs spent by an unconfirmed outgoing
            // transaction, matching the wallet's transaction-selection rules.
            // `strict = true` excludes them only after their spend is mined.
            .json_rpc("get_balance", json!({"account_index": 0, "strict": false}))
            .await?;
        tracing::debug!(
            event = "monero_wallet_balance_observed",
            wallet.balance_atomic = balance.balance,
            wallet.unlocked_balance_atomic = balance.unlocked_balance,
            wallet.blocks_to_unlock = balance.blocks_to_unlock,
            "observed account-zero Monero wallet balance"
        );
        Ok(balance)
    }

    /// Create and sign exactly one unrelayed transaction. The returned secret
    /// keys are used immediately to construct durable recovery proof material
    /// before the transaction can be relayed.
    pub async fn prepare_transfer(
        &self,
        request: &TransferRequest<'_>,
    ) -> Result<PreparedTransfer> {
        let transfer: PreparedTransfer = self
            .http
            .json_rpc(
                "transfer",
                json!({
                    "destinations": [{
                        "amount": request.amount,
                        "address": request.address,
                    }],
                    "account_index": 0,
                    "priority": request.priority,
                    "ring_size": 16,
                    "unlock_time": 0,
                    "get_tx_key": true,
                    "get_tx_hex": true,
                    "get_tx_metadata": true,
                    "do_not_relay": true,
                }),
            )
            .await?;
        ensure!(
            is_hash(&transfer.tx_hash),
            "wallet returned malformed payment txid"
        );
        ensure!(
            is_hex_blob(&transfer.tx_metadata),
            "wallet omitted or malformed relay metadata"
        );
        ensure!(
            is_hex_blob(&transfer.tx_blob),
            "wallet omitted or malformed raw transaction"
        );
        ensure!(
            is_hex_blob(&transfer.tx_key) && transfer.tx_key.len().is_multiple_of(64),
            "wallet omitted or returned malformed payment transaction keys"
        );
        ensure!(
            transfer.amount == request.amount,
            "wallet prepared a different destination amount"
        );
        ensure!(
            !transfer.spent_key_images.key_images.is_empty(),
            "wallet omitted payment input key images"
        );
        let mut unique = std::collections::HashSet::new();
        ensure!(
            transfer
                .spent_key_images
                .key_images
                .iter()
                .all(|key_image| {
                    key_image.len() == 64
                        && key_image.bytes().all(|byte| byte.is_ascii_hexdigit())
                        && key_image == &key_image.to_ascii_lowercase()
                        && unique.insert(key_image)
                }),
            "wallet returned malformed or duplicate payment input key images"
        );
        tracing::info!(
            event = "monero_payment_prepared",
            payment.txid = transfer.tx_hash,
            payment.amount_atomic = transfer.amount,
            payment.fee_atomic = transfer.fee,
            payment.input_count = transfer.spent_key_images.key_images.len(),
            payment.metadata_bytes = transfer.tx_metadata.len() / 2,
            payment.raw_transaction_bytes = transfer.tx_blob.len() / 2,
            payment.priority = request.priority,
            payment.relayed = false,
            "wallet constructed one signed, unrelayed Monero payment"
        );
        Ok(transfer)
    }

    /// Sweep one exact unlocked output back to the wallet as the fixed set of
    /// self-owned maintenance outputs without relaying it. The caller must
    /// durably journal and independently parse the returned signed bytes
    /// before invoking `relay_transfer`.
    pub(crate) async fn prepare_sweep_single(
        &self,
        request: &SweepSingleRequest<'_>,
    ) -> Result<PreparedTransfer> {
        ensure_key_image(request.key_image)?;
        let transfer: PreparedTransfer = self
            .http
            .json_rpc(
                "sweep_single",
                json!({
                    "address": request.address,
                    "priority": request.priority,
                    "outputs": crate::OUTPUT_REBALANCE_FANOUT,
                    "ring_size": 16,
                    "unlock_time": 0,
                    "get_tx_key": true,
                    "key_image": request.key_image,
                    "do_not_relay": true,
                    "get_tx_hex": true,
                    "get_tx_metadata": true,
                }),
            )
            .await?;
        ensure!(
            is_hash(&transfer.tx_hash),
            "wallet returned malformed rebalance txid"
        );
        ensure!(
            is_hex_blob(&transfer.tx_metadata),
            "wallet omitted or returned malformed rebalance relay metadata"
        );
        ensure!(
            is_hex_blob(&transfer.tx_blob),
            "wallet omitted or returned malformed raw rebalance transaction"
        );
        ensure!(
            is_hex_blob(&transfer.tx_key) && transfer.tx_key.len().is_multiple_of(64),
            "wallet omitted or returned malformed rebalance transaction keys"
        );
        ensure!(
            transfer.amount != 0,
            "wallet prepared a zero-value rebalance transaction"
        );
        ensure!(
            transfer.spent_key_images.key_images.as_slice() == [request.key_image],
            "wallet rebalance did not spend exactly the requested output"
        );
        tracing::info!(
            event = "monero_output_rebalance_prepared",
            rebalance.txid = transfer.tx_hash,
            rebalance.amount_atomic = transfer.amount,
            rebalance.fee_atomic = transfer.fee,
            rebalance.input_count = 1,
            rebalance.output_count = crate::OUTPUT_REBALANCE_FANOUT,
            rebalance.metadata_bytes = transfer.tx_metadata.len() / 2,
            rebalance.raw_transaction_bytes = transfer.tx_blob.len() / 2,
            rebalance.priority = request.priority,
            rebalance.relayed = false,
            "wallet constructed one signed, unrelayed output rebalance"
        );
        Ok(transfer)
    }

    pub async fn freeze_output(&self, key_image: &str) -> Result<()> {
        ensure_key_image(key_image)?;
        let _: EmptyWalletResponse = self
            .http
            .json_rpc("freeze", json!({"key_image": key_image}))
            .await?;
        tracing::debug!(
            event = "monero_output_frozen",
            "wallet froze one reserved output without logging its key image"
        );
        Ok(())
    }

    pub async fn thaw_output(&self, key_image: &str) -> Result<()> {
        ensure_key_image(key_image)?;
        let _: EmptyWalletResponse = self
            .http
            .json_rpc("thaw", json!({"key_image": key_image}))
            .await?;
        tracing::debug!(
            event = "monero_output_thawed",
            "wallet thawed one released output without logging its key image"
        );
        Ok(())
    }

    pub async fn output_frozen(&self, key_image: &str) -> Result<bool> {
        ensure_key_image(key_image)?;
        let result: FrozenOutput = self
            .http
            .json_rpc("frozen", json!({"key_image": key_image}))
            .await?;
        tracing::debug!(
            event = "monero_output_freeze_checked",
            output.frozen = result.frozen,
            "checked one output freeze flag without logging its key image"
        );
        Ok(result.frozen)
    }

    /// Return every confirmed, unspent output in account zero. An empty
    /// subaddress filter deliberately covers the whole account, while the
    /// transfer type includes both unlocked and time-locked outputs.
    pub(crate) async fn unspent_outputs(&self) -> Result<Vec<WalletOutput>> {
        let result: IncomingTransfers = self
            .http
            .json_rpc(
                "incoming_transfers",
                json!({
                    "transfer_type": "available",
                    "account_index": 0,
                    "subaddr_indices": [],
                }),
            )
            .await?;
        let mut unique = std::collections::HashSet::new();
        let mut outputs = Vec::with_capacity(result.transfers.len());
        for transfer in result.transfers {
            ensure!(
                !transfer.spent,
                "wallet returned a spent output in its available transfer set"
            );
            ensure_key_image(&transfer.key_image)?;
            ensure!(
                unique.insert(transfer.key_image.clone()),
                "wallet returned a duplicate available output key image"
            );
            outputs.push(WalletOutput {
                amount: transfer.amount,
                key_image: transfer.key_image,
                unlocked: transfer.unlocked,
                frozen: transfer.frozen,
            });
        }
        tracing::debug!(
            event = "monero_unspent_outputs_observed",
            output.count = outputs.len(),
            output.unlocked_count = outputs.iter().filter(|output| output.unlocked).count(),
            output.frozen_count = outputs.iter().filter(|output| output.frozen).count(),
            "enumerated unspent account-zero outputs without logging key images"
        );
        Ok(outputs)
    }

    /// Return every explicitly frozen, unspent output in account zero.
    pub async fn frozen_unspent_output_key_images(&self) -> Result<Vec<String>> {
        Ok(self
            .unspent_outputs()
            .await?
            .into_iter()
            .filter(|output| output.frozen)
            .map(|output| output.key_image)
            .collect())
    }

    /// Persist the wallet cache after changing output freeze flags.
    pub async fn store(&self) -> Result<()> {
        let _: EmptyWalletResponse = self.http.json_rpc("store", json!({})).await?;
        tracing::info!(
            event = "monero_wallet_cache_stored",
            "wallet persisted its cache after freeze-state changes"
        );
        Ok(())
    }

    pub async fn relay_transfer(&self, tx_metadata: &str) -> Result<String> {
        let result: RelayTransfer = self
            .http
            .json_rpc("relay_tx", json!({"hex": tx_metadata}))
            .await?;
        ensure!(
            is_hash(&result.tx_hash),
            "wallet returned malformed relayed txid"
        );
        tracing::info!(
            event = "monero_payment_relay_accepted",
            payment.txid = result.tx_hash,
            "wallet accepted the stored payment for relay"
        );
        Ok(result.tx_hash)
    }

    /// Verify a supplied transaction proof against the transaction fetched by
    /// the wallet's daemon. This does not use wallet history or cached tx keys.
    pub async fn check_transaction_proof(
        &self,
        txid: &str,
        address: &str,
        message: &str,
        signature: &str,
    ) -> Result<CheckedTransactionProof> {
        let result: CheckTransactionProof = self
            .http
            .json_rpc(
                "check_tx_proof",
                json!({
                    "txid": txid,
                    "address": address,
                    "message": message,
                    "signature": signature,
                }),
            )
            .await?;
        ensure!(result.good, "wallet rejected the durable payment proof");
        ensure!(
            !result.in_pool || result.confirmations == 0,
            "wallet returned confirmations for a pooled payment"
        );
        let checked = CheckedTransactionProof {
            received: result.received,
            in_pool: result.in_pool,
            confirmations: result.confirmations,
        };
        tracing::debug!(
            event = "monero_payment_proof_checked",
            payment.txid = txid,
            payment.received_atomic = checked.received,
            payment.in_pool = checked.in_pool,
            payment.confirmations = checked.confirmations,
            "wallet verified durable payment proof against its daemon"
        );
        Ok(checked)
    }
}

#[derive(Clone, Debug, Deserialize)]
pub struct DaemonInfo {
    pub height: u64,
    #[serde(default)]
    pub target_height: u64,
    #[serde(default)]
    pub top_block_hash: String,
    #[serde(default)]
    pub busy_syncing: bool,
    #[serde(default)]
    pub synchronized: bool,
    #[serde(default)]
    pub mainnet: bool,
    pub status: String,
    #[serde(default)]
    pub untrusted: bool,
}

#[derive(Clone, Debug)]
pub struct DaemonBlock {
    pub height: u64,
    pub blob_hex: String,
    pub block_hash: String,
    pub major_version: u64,
    pub minor_version: u64,
    pub timestamp: u64,
    pub previous_hash: String,
    pub nonce: u32,
    pub miner_tx_hash: String,
    pub tx_hashes: Vec<String>,
    pub pow_hash: Option<String>,
    pub wide_difficulty: String,
    pub orphan: bool,
}

#[derive(Clone, Debug, Deserialize)]
pub struct BlockHeader {
    pub hash: String,
    pub height: u64,
    pub major_version: u64,
    pub minor_version: u64,
    pub timestamp: u64,
    pub prev_hash: String,
    pub nonce: u32,
    pub miner_tx_hash: String,
    #[serde(default)]
    pub num_txes: u64,
    #[serde(default)]
    pub orphan_status: bool,
    #[serde(default)]
    pub pow_hash: String,
    pub wide_difficulty: String,
}

#[derive(Clone, Deserialize)]
pub struct DaemonTransaction {
    #[serde(default)]
    pub as_hex: String,
    #[serde(default)]
    pub pruned_as_hex: String,
    #[serde(default)]
    pub prunable_hash: String,
    #[serde(default)]
    pub tx_hash: String,
    #[serde(default)]
    pub block_height: u64,
    #[serde(default)]
    pub block_timestamp: u64,
    #[serde(default)]
    pub in_pool: bool,
    #[serde(default)]
    pub double_spend_seen: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum KeyImageSpentStatus {
    Unspent,
    SpentInBlockchain,
    SpentInPool,
}

#[derive(Clone, Debug, Deserialize)]
pub struct WalletAddressValidation {
    pub valid: bool,
    pub integrated: bool,
    pub subaddress: bool,
    pub nettype: String,
    #[serde(default)]
    pub openalias_address: String,
}

#[derive(Clone, Debug, Deserialize)]
pub struct WalletBalance {
    pub balance: u64,
    pub unlocked_balance: u64,
    #[serde(default)]
    pub blocks_to_unlock: u64,
}

#[derive(Deserialize)]
struct WalletAddresses {
    address: String,
    addresses: Vec<WalletAddressEntry>,
}

#[derive(Deserialize)]
struct WalletAddressEntry {
    address: String,
    address_index: u32,
}

#[derive(Deserialize)]
struct WalletHeight {
    height: u64,
}

pub struct TransferRequest<'a> {
    pub address: &'a str,
    pub amount: u64,
    pub priority: u32,
}

pub(crate) struct SweepSingleRequest<'a> {
    pub address: &'a str,
    pub key_image: &'a str,
    pub priority: u32,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct WalletOutput {
    pub amount: u64,
    pub key_image: String,
    pub unlocked: bool,
    pub frozen: bool,
}

#[derive(Clone, Deserialize)]
pub struct PreparedTransfer {
    pub amount: u64,
    pub fee: u64,
    pub tx_hash: String,
    pub tx_key: Zeroizing<String>,
    pub tx_metadata: String,
    pub tx_blob: String,
    pub spent_key_images: SpentKeyImages,
}

#[derive(Clone, Deserialize)]
pub struct SpentKeyImages {
    pub key_images: Vec<String>,
}

#[derive(Clone, Debug)]
pub struct CheckedTransactionProof {
    pub received: u64,
    pub in_pool: bool,
    pub confirmations: u64,
}

#[derive(Deserialize)]
struct GetBlockResult {
    blob: String,
    block_header: BlockHeader,
    miner_tx_hash: String,
    json: String,
    status: String,
    #[serde(default)]
    untrusted: bool,
}

#[derive(Deserialize)]
struct BlockJson {
    major_version: u64,
    minor_version: u64,
    timestamp: u64,
    prev_id: String,
    nonce: u32,
    #[serde(default)]
    tx_hashes: Vec<String>,
}

#[derive(Deserialize)]
struct GetHeaderResult {
    block_header: BlockHeader,
    status: String,
    #[serde(default)]
    untrusted: bool,
}

#[derive(Deserialize)]
struct GetTransactionsResult {
    #[serde(default)]
    missed_tx: Vec<String>,
    #[serde(default)]
    txs: Vec<DaemonTransaction>,
    status: String,
    #[serde(default)]
    untrusted: bool,
}

#[derive(Deserialize)]
struct IsKeyImageSpentResult {
    spent_status: Vec<u8>,
    status: String,
    #[serde(default)]
    untrusted: bool,
}

#[derive(Deserialize)]
struct SendRawTransactionResult {
    status: String,
    #[serde(default)]
    untrusted: bool,
    #[serde(default)]
    double_spend: bool,
    #[serde(default)]
    fee_too_low: bool,
    #[serde(default)]
    invalid_input: bool,
    #[serde(default)]
    invalid_output: bool,
    #[serde(default)]
    low_mixin: bool,
    #[serde(default)]
    nonzero_unlock_time: bool,
    #[serde(default)]
    not_relayed: bool,
    #[serde(default)]
    overspend: bool,
    #[serde(default)]
    sanity_check_failed: bool,
    #[serde(default)]
    too_big: bool,
    #[serde(default)]
    too_few_outputs: bool,
    #[serde(default)]
    tx_extra_too_big: bool,
    #[serde(default)]
    reason: String,
}

#[derive(Deserialize)]
struct RelayTransfer {
    tx_hash: String,
}

#[derive(Deserialize)]
struct CheckTransactionProof {
    good: bool,
    received: u64,
    in_pool: bool,
    confirmations: u64,
}

#[derive(Deserialize)]
struct EmptyWalletResponse {}

#[derive(Deserialize)]
struct FrozenOutput {
    frozen: bool,
}

#[derive(Deserialize)]
struct IncomingTransfers {
    // Official monero-wallet-rpc omits this field when the selected transfer
    // set is empty, including while a just-relayed sweep is still in the pool.
    #[serde(default)]
    transfers: Vec<IncomingTransfer>,
}

#[derive(Deserialize)]
struct IncomingTransfer {
    amount: u64,
    spent: bool,
    key_image: String,
    unlocked: bool,
    frozen: bool,
}

fn ensure_key_image(key_image: &str) -> Result<()> {
    ensure!(
        key_image.len() == 64
            && key_image.bytes().all(|byte| byte.is_ascii_hexdigit())
            && key_image == key_image.to_ascii_lowercase(),
        "Monero key image must be canonical lowercase 32-byte hex"
    );
    Ok(())
}

fn endpoint(base: &Url, method_path: &str) -> Result<Url> {
    let mut endpoint = base.clone();
    endpoint.set_query(None);
    endpoint.set_fragment(None);
    let current = endpoint.path().trim_end_matches('/');
    if !current.ends_with(method_path) {
        let prefix = if current.is_empty() { "" } else { current };
        endpoint.set_path(&format!("{prefix}/{method_path}"));
    }
    Ok(endpoint)
}

fn validate_status(status: &str, untrusted: bool) -> Result<()> {
    ensure!(status == "OK", "Monero RPC status is not OK: {status}");
    ensure!(
        !untrusted,
        "Monero RPC response came from an untrusted bootstrap daemon"
    );
    Ok(())
}

fn nonempty(value: String) -> Option<String> {
    (!value.is_empty()).then_some(value)
}

fn is_hash(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|byte| byte.is_ascii_hexdigit())
}

fn is_hex_blob(value: &str) -> bool {
    !value.is_empty()
        && value.len().is_multiple_of(2)
        && value.bytes().all(|byte| byte.is_ascii_hexdigit())
}

#[cfg(test)]
mod tests {
    use super::{
        HttpJsonClient, KeyImageSpentStatus, MoneroDaemon, MoneroWallet, RpcCredentials,
        SweepSingleRequest, TransferRequest, endpoint, is_hash,
    };
    use serde_json::{Value, json};
    use std::{
        io::{Read as _, Write as _},
        net::TcpListener,
        thread,
        time::Duration,
    };

    #[test]
    fn endpoint_preserves_reverse_proxy_prefix() {
        let base = "https://example.invalid/monero".parse().unwrap();
        assert_eq!(
            endpoint(&base, "json_rpc").unwrap().as_str(),
            "https://example.invalid/monero/json_rpc"
        );
        let exact = "https://example.invalid/monero/json_rpc".parse().unwrap();
        assert_eq!(endpoint(&exact, "json_rpc").unwrap(), exact);
    }

    #[test]
    fn hashes_are_exact_unprefixed_bytes() {
        assert!(is_hash(&"ab".repeat(32)));
        assert!(!is_hash(&format!("0x{}", "ab".repeat(32))));
        assert!(!is_hash(&"ab".repeat(31)));
    }

    #[tokio::test]
    async fn wallet_tls_unreadable_identity_retries_only_the_client_credentials() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let wallet_url = format!("http://{}", listener.local_addr().unwrap())
            .parse()
            .unwrap();
        let expected = json!({
            "address": "https://daemon.example/",
            "trusted": true,
            "ssl_support": "enabled",
            "ssl_allow_any_cert": false,
            "ssl_ca_file": "",
            "ssl_allowed_fingerprints": ["aa".repeat(32)],
        });
        let mut with_identity = expected.clone();
        with_identity["ssl_private_key_path"] = "/test/client.key".into();
        with_identity["ssl_certificate_path"] = "/test/client.crt".into();
        let request = with_identity.clone();
        let server = thread::spawn(move || {
            for (params, retry) in [(with_identity, false), (expected, true)] {
                serve_request(&listener, "200 OK", |request| {
                    let body: Value =
                        serde_json::from_str(request.split_once("\r\n\r\n").unwrap().1).unwrap();
                    assert_eq!(body["method"], "set_daemon");
                    assert_eq!(body["params"], params);
                    if retry {
                        json!({"jsonrpc": "2.0", "id": body["id"], "result": {}}).to_string()
                    } else {
                        json!({"jsonrpc": "2.0", "id": body["id"], "error": {"code": 0, "message": ""}}).to_string()
                    }
                });
            }
        });
        MoneroWallet::new(wallet_url, None)
            .unwrap()
            .apply_daemon_params(request)
            .await
            .unwrap();
        server.join().unwrap();
    }

    #[tokio::test]
    async fn wallet_tls_other_wallet_errors_propagate_without_retry() {
        let (url, server) = serve_once(|request| {
            let body: Value =
                serde_json::from_str(request.split_once("\r\n\r\n").unwrap().1).unwrap();
            json!({"jsonrpc": "2.0", "id": body["id"], "error": {"code": -13, "message": "no wallet file"}}).to_string()
        });
        let error = MoneroWallet::new(url, None).unwrap()
            .apply_daemon_params(json!({"ssl_private_key_path": "/test/client.key", "ssl_certificate_path": "/test/client.crt"}))
            .await.unwrap_err();
        assert!(
            error
                .to_string()
                .contains("JSON-RPC error -13: no wallet file")
        );
        server.join().unwrap();
    }

    #[tokio::test]
    async fn json_rpc_uses_prefixed_path_and_validates_envelope() {
        let (url, server) = serve_once(|request| {
            assert!(request.starts_with("POST /proxy/json_rpc HTTP/1.1\r\n"));
            let body = request.split_once("\r\n\r\n").unwrap().1;
            let body: Value = serde_json::from_str(body).unwrap();
            assert_eq!(body["jsonrpc"], "2.0");
            assert_eq!(body["method"], "get_balance");
            json!({
                "jsonrpc": "2.0",
                "id": body["id"],
                "result": {"balance": 7}
            })
            .to_string()
        });
        let client = HttpJsonClient::new(url, None).unwrap();
        let result: Value = client.json_rpc("get_balance", json!({})).await.unwrap();
        assert_eq!(result["balance"], 7);
        server.join().unwrap();
    }

    #[tokio::test]
    async fn json_rpc_rejects_mismatched_response_id() {
        let (url, server) = serve_once(|request| {
            let body = request.split_once("\r\n\r\n").unwrap().1;
            let body: Value = serde_json::from_str(body).unwrap();
            json!({
                "jsonrpc": "2.0",
                "id": body["id"].as_u64().unwrap() + 1,
                "result": null
            })
            .to_string()
        });
        let client = HttpJsonClient::new(url, None).unwrap();
        assert!(
            client
                .json_rpc::<Value>("get_balance", json!({}))
                .await
                .is_err()
        );
        server.join().unwrap();
    }

    #[tokio::test]
    async fn digest_authentication_reuses_connection_after_delayed_challenge_body() {
        use std::io::{BufRead as _, BufReader};

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(3)))
                .unwrap();
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut original_body = Vec::new();
            for authenticated in [false, true] {
                let mut headers = String::new();
                loop {
                    let mut line = String::new();
                    assert_ne!(reader.read_line(&mut line).unwrap(), 0);
                    headers.push_str(&line);
                    if line == "\r\n" {
                        break;
                    }
                }
                let headers = headers.to_ascii_lowercase();
                assert_eq!(headers.contains("authorization: digest "), authenticated);
                let length: usize = headers
                    .lines()
                    .find_map(|line| {
                        line.strip_prefix("content-length:")
                            .map(|v| v.trim().parse().unwrap())
                    })
                    .unwrap();
                let mut body = vec![0; length];
                reader.read_exact(&mut body).unwrap();
                if !authenticated {
                    original_body = body;
                    write!(stream, "HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Digest realm=\"wallet\", nonce=\"connection-bound\", algorithm=MD5, qop=\"auth\"\r\nContent-Length: 9\r\n\r\n").unwrap();
                    stream.flush().unwrap();
                    thread::sleep(Duration::from_millis(100));
                    stream.write_all(b"challenge").unwrap();
                } else {
                    assert_eq!(body, original_body);
                    assert!(headers.contains("nonce=\"connection-bound\""));
                    let body: Value = serde_json::from_slice(&body).unwrap();
                    let response =
                        json!({"jsonrpc": "2.0", "id": body["id"], "result": {"height": 7}})
                            .to_string();
                    write!(
                        stream,
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        response.len(),
                        response
                    )
                    .unwrap();
                }
                stream.flush().unwrap();
            }
        });
        let client = HttpJsonClient::new(
            format!("http://{address}").parse().unwrap(),
            Some(RpcCredentials::new("test".into(), "test".to_owned().into())),
        )
        .unwrap();
        let result: Value = tokio::time::timeout(
            Duration::from_secs(2),
            client.json_rpc("get_height", json!({})),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(result["height"], 7);
        server.join().unwrap();
    }

    #[tokio::test]
    async fn json_rpc_error_preserves_server_message_and_data() {
        let (url, server) = serve_once(|request| {
            let body = request.split_once("\r\n\r\n").unwrap().1;
            let body: Value = serde_json::from_str(body).unwrap();
            json!({
                "jsonrpc": "2.0",
                "id": body["id"],
                "error": {
                    "code": -4,
                    "message": "not enough unlocked money: available 12, needed 34",
                    "data": {"available": 12, "needed": 34}
                }
            })
            .to_string()
        });
        let client = HttpJsonClient::new(url, None).unwrap();
        let error = client
            .json_rpc::<Value>("transfer", json!({}))
            .await
            .unwrap_err();
        let diagnostic = format!("{error:#}");
        assert!(diagnostic.contains("JSON-RPC error -4"));
        assert!(diagnostic.contains("not enough unlocked money: available 12, needed 34"));
        assert!(diagnostic.contains("\"available\":12"));
        assert!(diagnostic.contains("\"needed\":34"));
        assert!(!diagnostic.contains("message length"));
        server.join().unwrap();
    }

    #[tokio::test]
    async fn http_error_preserves_response_body() {
        let response_tail = "wallet backend unavailable: database is locked";
        let response_body = format!("{}{}", "diagnostic context ".repeat(1_024), response_tail);
        assert!(response_body.len() > 16 * 1_024);
        let (url, server) =
            serve_once_with_status("503 Service Unavailable", move |_| response_body);
        let client = HttpJsonClient::new(url, None).unwrap();
        let error = client
            .endpoint::<Value, _>("get_info", &json!({}))
            .await
            .unwrap_err();
        let diagnostic = format!("{error:#}");
        assert!(diagnostic.contains("503 Service Unavailable"));
        assert!(diagnostic.contains(response_tail));
        assert!(!diagnostic.contains("truncated"));
        server.join().unwrap();
    }

    #[tokio::test]
    async fn daemon_info_rejects_bootstrap_responses() {
        let (url, server) = serve_once(|request| {
            assert!(request.starts_with("POST /proxy/get_info HTTP/1.1\r\n"));
            json!({
                "height": 100,
                "top_block_hash": "11".repeat(32),
                "busy_syncing": false,
                "synchronized": true,
                "mainnet": true,
                "status": "OK",
                "untrusted": true
            })
            .to_string()
        });
        assert!(MoneroDaemon::new(url).unwrap().info().await.is_err());
        server.join().unwrap();
    }

    #[tokio::test]
    async fn exact_transaction_observation_distinguishes_presence_from_absence() {
        let txid = "11".repeat(32);
        let found_txid = txid.clone();
        let (url, server) = serve_once(move |request| {
            assert!(request.starts_with("POST /proxy/get_transactions HTTP/1.1\r\n"));
            let body: Value =
                serde_json::from_str(request.split_once("\r\n\r\n").unwrap().1).unwrap();
            assert_eq!(body["txs_hashes"], json!([found_txid]));
            json!({
                "status": "OK",
                "untrusted": false,
                "missed_tx": [],
                "txs": [{
                    "tx_hash": txid,
                    "block_height": 123,
                    "in_pool": false,
                    "double_spend_seen": false
                }]
            })
            .to_string()
        });
        let observed = MoneroDaemon::new(url)
            .unwrap()
            .transaction_observation(&"11".repeat(32), true)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(observed.block_height, 123);
        server.join().unwrap();

        let pooled_txid = "22".repeat(32);
        let expected_pooled = pooled_txid.clone();
        let (url, server) = serve_once(move |request| {
            let body: Value =
                serde_json::from_str(request.split_once("\r\n\r\n").unwrap().1).unwrap();
            assert_eq!(body["txs_hashes"], json!([expected_pooled]));
            json!({
                "status": "OK",
                "untrusted": false,
                "missed_tx": [],
                "txs": [{
                    "tx_hash": pooled_txid,
                    "in_pool": true,
                    "double_spend_seen": false
                }]
            })
            .to_string()
        });
        let observed = MoneroDaemon::new(url)
            .unwrap()
            .transaction_observation(&"22".repeat(32), true)
            .await
            .unwrap()
            .unwrap();
        assert!(observed.in_pool);
        assert_eq!(observed.block_height, 0);
        server.join().unwrap();

        let missing_txid = "33".repeat(32);
        let expected_missing = missing_txid.clone();
        let (url, server) = serve_once(move |request| {
            let body: Value =
                serde_json::from_str(request.split_once("\r\n\r\n").unwrap().1).unwrap();
            assert_eq!(body["txs_hashes"], json!([expected_missing]));
            json!({
                "status": "OK",
                "untrusted": false,
                "missed_tx": [missing_txid],
                "txs": []
            })
            .to_string()
        });
        assert!(
            MoneroDaemon::new(url)
                .unwrap()
                .transaction_observation(&"33".repeat(32), true)
                .await
                .unwrap()
                .is_none()
        );
        server.join().unwrap();
    }

    #[tokio::test]
    async fn daemon_key_image_statuses_are_exact_and_bounded() {
        let key_images = vec!["33".repeat(32), "44".repeat(32), "55".repeat(32)];
        let expected = key_images.clone();
        let (url, server) = serve_once(move |request| {
            assert!(request.starts_with("POST /proxy/is_key_image_spent HTTP/1.1\r\n"));
            let body: Value =
                serde_json::from_str(request.split_once("\r\n\r\n").unwrap().1).unwrap();
            assert_eq!(body["key_images"], json!(expected));
            json!({
                "status": "OK",
                "untrusted": false,
                "spent_status": [0, 1, 2]
            })
            .to_string()
        });
        assert_eq!(
            MoneroDaemon::new(url)
                .unwrap()
                .key_image_spent_statuses(&key_images)
                .await
                .unwrap(),
            vec![
                KeyImageSpentStatus::Unspent,
                KeyImageSpentStatus::SpentInBlockchain,
                KeyImageSpentStatus::SpentInPool,
            ]
        );
        server.join().unwrap();
    }

    #[tokio::test]
    async fn wallet_preparation_requests_and_retains_exact_raw_transaction() {
        let (url, server) = serve_once(|request| {
            let body: Value =
                serde_json::from_str(request.split_once("\r\n\r\n").unwrap().1).unwrap();
            assert_eq!(body["method"], "transfer");
            assert_eq!(body["params"]["get_tx_key"], true);
            assert_eq!(body["params"]["get_tx_hex"], true);
            assert_eq!(body["params"]["get_tx_metadata"], true);
            assert_eq!(body["params"]["do_not_relay"], true);
            json!({
                "jsonrpc": "2.0",
                "id": body["id"],
                "result": {
                    "amount": 42,
                    "fee": 3,
                    "tx_hash": "11".repeat(32),
                    "tx_key": "22".repeat(32),
                    "tx_metadata": "aabb",
                    "tx_blob": "ccdd",
                    "spent_key_images": {"key_images": ["33".repeat(32)]}
                }
            })
            .to_string()
        });
        let wallet = MoneroWallet::new(url, None).unwrap();
        let prepared = wallet
            .prepare_transfer(&TransferRequest {
                address: &"4".repeat(95),
                amount: 42,
                priority: 1,
            })
            .await
            .unwrap();
        assert_eq!(prepared.tx_blob, "ccdd");
        assert_eq!(prepared.spent_key_images.key_images, vec!["33".repeat(32)]);
        server.join().unwrap();
    }

    #[tokio::test]
    async fn one_payment_may_reserve_multiple_wallet_inputs_without_batching_destinations() {
        let (url, server) = serve_once(|request| {
            let body: Value =
                serde_json::from_str(request.split_once("\r\n\r\n").unwrap().1).unwrap();
            assert_eq!(body["method"], "transfer");
            assert_eq!(body["params"]["destinations"].as_array().unwrap().len(), 1);
            assert_eq!(body["params"]["do_not_relay"], true);
            json!({
                "jsonrpc": "2.0",
                "id": body["id"],
                "result": {
                    "amount": 42,
                    "fee": 3,
                    "tx_hash": "11".repeat(32),
                    "tx_key": "22".repeat(32),
                    "tx_metadata": "aabb",
                    "tx_blob": "ccdd",
                    "spent_key_images": {"key_images": [
                        "33".repeat(32),
                        "44".repeat(32)
                    ]}
                }
            })
            .to_string()
        });
        let wallet = MoneroWallet::new(url, None).unwrap();
        let prepared = wallet
            .prepare_transfer(&TransferRequest {
                address: &"4".repeat(95),
                amount: 42,
                priority: 1,
            })
            .await
            .unwrap();
        assert_eq!(prepared.spent_key_images.key_images.len(), 2);
        server.join().unwrap();
    }

    #[tokio::test]
    async fn wallet_sweeps_one_exact_output_into_fixed_unrelayed_fanout() {
        let key_image = "33".repeat(32);
        let response_key_image = key_image.clone();
        let (url, server) = serve_once(move |request| {
            let body: Value =
                serde_json::from_str(request.split_once("\r\n\r\n").unwrap().1).unwrap();
            assert_eq!(body["method"], "sweep_single");
            assert_eq!(body["params"]["address"], "4".repeat(95));
            assert_eq!(body["params"]["key_image"], response_key_image);
            assert_eq!(body["params"]["outputs"], crate::OUTPUT_REBALANCE_FANOUT);
            assert_eq!(body["params"]["ring_size"], 16);
            assert_eq!(body["params"]["unlock_time"], 0);
            assert_eq!(body["params"]["do_not_relay"], true);
            assert_eq!(body["params"]["get_tx_hex"], true);
            assert_eq!(body["params"]["get_tx_metadata"], true);
            json!({
                "jsonrpc": "2.0",
                "id": body["id"],
                "result": {
                    "amount": 97,
                    "fee": 3,
                    "tx_hash": "11".repeat(32),
                    "tx_key": "22".repeat(32),
                    "tx_metadata": "aabb",
                    "tx_blob": "ccdd",
                    "spent_key_images": {"key_images": [response_key_image]}
                }
            })
            .to_string()
        });
        let wallet = MoneroWallet::new(url, None).unwrap();
        let prepared = wallet
            .prepare_sweep_single(&SweepSingleRequest {
                address: &"4".repeat(95),
                key_image: &key_image,
                priority: 2,
            })
            .await
            .unwrap();
        assert_eq!(prepared.amount, 97);
        assert_eq!(prepared.fee, 3);
        assert_eq!(prepared.spent_key_images.key_images, vec![key_image]);
        server.join().unwrap();
    }

    #[tokio::test]
    async fn wallet_output_reservation_uses_official_key_image_methods() {
        let key_image = "33".repeat(32);
        for (method, result) in [
            ("freeze", json!({})),
            ("frozen", json!({"frozen": true})),
            ("thaw", json!({})),
        ] {
            let expected_key_image = key_image.clone();
            let (url, server) = serve_once(move |request| {
                let body: Value =
                    serde_json::from_str(request.split_once("\r\n\r\n").unwrap().1).unwrap();
                assert_eq!(body["method"], method);
                assert_eq!(body["params"]["key_image"], expected_key_image);
                json!({"jsonrpc": "2.0", "id": body["id"], "result": result}).to_string()
            });
            let wallet = MoneroWallet::new(url, None).unwrap();
            match method {
                "freeze" => wallet.freeze_output(&key_image).await.unwrap(),
                "frozen" => assert!(wallet.output_frozen(&key_image).await.unwrap()),
                "thaw" => wallet.thaw_output(&key_image).await.unwrap(),
                _ => unreachable!("fixed method list"),
            }
            server.join().unwrap();
        }
    }

    #[tokio::test]
    async fn wallet_accepts_omitted_or_empty_available_transfer_list() {
        for result in [json!({}), json!({"transfers": []})] {
            let (url, server) = serve_once(move |request| {
                let body: Value =
                    serde_json::from_str(request.split_once("\r\n\r\n").unwrap().1).unwrap();
                assert_eq!(body["method"], "incoming_transfers");
                assert_eq!(body["params"]["transfer_type"], "available");
                json!({"jsonrpc": "2.0", "id": body["id"], "result": result}).to_string()
            });
            let wallet = MoneroWallet::new(url, None).unwrap();
            assert!(
                wallet
                    .frozen_unspent_output_key_images()
                    .await
                    .unwrap()
                    .is_empty()
            );
            server.join().unwrap();
        }
    }

    #[tokio::test]
    async fn wallet_rejects_malformed_available_transfer_list() {
        for result in [
            json!({"transfers": null}),
            json!({"transfers": {}}),
            json!({"transfers": [{}]}),
        ] {
            let (url, server) = serve_once(move |request| {
                let body: Value =
                    serde_json::from_str(request.split_once("\r\n\r\n").unwrap().1).unwrap();
                json!({"jsonrpc": "2.0", "id": body["id"], "result": result}).to_string()
            });
            assert!(
                MoneroWallet::new(url, None)
                    .unwrap()
                    .unspent_outputs()
                    .await
                    .is_err()
            );
            server.join().unwrap();
        }
    }

    #[tokio::test]
    async fn wallet_enumerates_only_frozen_available_account_zero_outputs() {
        let frozen = "33".repeat(32);
        let available = "44".repeat(32);
        let response_frozen = frozen.clone();
        let response_available = available.clone();
        let (url, server) = serve_once(move |request| {
            let body: Value =
                serde_json::from_str(request.split_once("\r\n\r\n").unwrap().1).unwrap();
            assert_eq!(body["method"], "incoming_transfers");
            assert_eq!(body["params"]["transfer_type"], "available");
            assert_eq!(body["params"]["account_index"], 0);
            assert_eq!(body["params"]["subaddr_indices"], json!([]));
            json!({
                "jsonrpc": "2.0",
                "id": body["id"],
                "result": {"transfers": [
                    {"amount": 12, "spent": false, "key_image": response_frozen, "unlocked": false, "frozen": true},
                    {"amount": 34, "spent": false, "key_image": response_available, "unlocked": true, "frozen": false}
                ]}
            })
            .to_string()
        });
        let wallet = MoneroWallet::new(url, None).unwrap();
        assert_eq!(
            wallet.frozen_unspent_output_key_images().await.unwrap(),
            vec![frozen]
        );
        server.join().unwrap();
    }

    #[tokio::test]
    async fn wallet_rejects_inconsistent_available_output_inventory() {
        for transfers in [
            json!([{
                "amount": 1,
                "spent": true,
                "key_image": "33".repeat(32),
                "unlocked": true,
                "frozen": true
            }]),
            json!([{
                "amount": 1,
                "spent": false,
                "key_image": "AA".repeat(32),
                "unlocked": true,
                "frozen": true
            }]),
            json!([
                {"amount": 1, "spent": false, "key_image": "33".repeat(32), "unlocked": true, "frozen": true},
                {"amount": 2, "spent": false, "key_image": "33".repeat(32), "unlocked": false, "frozen": true}
            ]),
        ] {
            let (url, server) = serve_once(move |request| {
                let body: Value =
                    serde_json::from_str(request.split_once("\r\n\r\n").unwrap().1).unwrap();
                json!({
                    "jsonrpc": "2.0",
                    "id": body["id"],
                    "result": {"transfers": transfers}
                })
                .to_string()
            });
            assert!(
                MoneroWallet::new(url, None)
                    .unwrap()
                    .frozen_unspent_output_key_images()
                    .await
                    .is_err()
            );
            server.join().unwrap();
        }
    }

    #[tokio::test]
    async fn wallet_store_uses_the_explicit_cache_persistence_rpc() {
        let (url, server) = serve_once(|request| {
            let body: Value =
                serde_json::from_str(request.split_once("\r\n\r\n").unwrap().1).unwrap();
            assert_eq!(body["method"], "store");
            assert_eq!(body["params"], json!({}));
            json!({"jsonrpc": "2.0", "id": body["id"], "result": {}}).to_string()
        });
        MoneroWallet::new(url, None).unwrap().store().await.unwrap();
        server.join().unwrap();
    }

    #[tokio::test]
    async fn wallet_identity_and_height_use_official_read_methods() {
        let expected = "4".repeat(95);
        let response_address = expected.clone();
        let (url, server) = serve_once(move |request| {
            let body: Value =
                serde_json::from_str(request.split_once("\r\n\r\n").unwrap().1).unwrap();
            assert_eq!(body["method"], "get_address");
            assert_eq!(body["params"]["account_index"], 0);
            assert_eq!(body["params"]["address_index"], json!([0]));
            json!({
                "jsonrpc": "2.0",
                "id": body["id"],
                "result": {
                    "address": response_address,
                    "addresses": [{
                        "address": expected,
                        "address_index": 0,
                        "label": "Primary account",
                        "used": false
                    }]
                }
            })
            .to_string()
        });
        let wallet = MoneroWallet::new(url, None).unwrap();
        assert_eq!(wallet.primary_address().await.unwrap(), "4".repeat(95));
        server.join().unwrap();

        let (url, server) = serve_once(|request| {
            let body: Value =
                serde_json::from_str(request.split_once("\r\n\r\n").unwrap().1).unwrap();
            assert_eq!(body["method"], "get_height");
            json!({
                "jsonrpc": "2.0",
                "id": body["id"],
                "result": {"height": 123}
            })
            .to_string()
        });
        let wallet = MoneroWallet::new(url, None).unwrap();
        assert_eq!(wallet.height().await.unwrap(), 123);
        server.join().unwrap();
    }

    #[tokio::test]
    async fn wallet_balance_uses_current_spendability() {
        let (url, server) = serve_once(|request| {
            let body: Value =
                serde_json::from_str(request.split_once("\r\n\r\n").unwrap().1).unwrap();
            assert_eq!(body["method"], "get_balance");
            assert_eq!(body["params"]["account_index"], 0);
            assert_eq!(body["params"]["strict"], false);
            json!({
                "jsonrpc": "2.0",
                "id": body["id"],
                "result": {
                    "balance": 5_000_000_000_000_u64,
                    "unlocked_balance": 0,
                    "blocks_to_unlock": 10
                }
            })
            .to_string()
        });
        let wallet = MoneroWallet::new(url, None).unwrap();
        let balance = wallet.balance().await.unwrap();
        assert_eq!(balance.balance, 5_000_000_000_000);
        assert_eq!(balance.unlocked_balance, 0);
        assert_eq!(balance.blocks_to_unlock, 10);
        server.join().unwrap();
    }

    #[tokio::test]
    async fn raw_transaction_rebroadcast_uses_daemon_sanity_checks() {
        let (url, server) = serve_once(|request| {
            assert!(request.starts_with("POST /proxy/send_raw_transaction HTTP/1.1\r\n"));
            let body: Value =
                serde_json::from_str(request.split_once("\r\n\r\n").unwrap().1).unwrap();
            assert_eq!(body["tx_as_hex"], "aabb");
            assert_eq!(body["do_not_relay"], false);
            assert_eq!(body["do_sanity_checks"], true);
            json!({"status": "OK", "untrusted": false}).to_string()
        });
        MoneroDaemon::new(url)
            .unwrap()
            .send_raw_transaction("aabb")
            .await
            .unwrap();
        server.join().unwrap();
    }

    fn serve_once<F>(handler: F) -> (url::Url, thread::JoinHandle<()>)
    where
        F: FnOnce(&str) -> String + Send + 'static,
    {
        serve_once_with_status("200 OK", handler)
    }

    fn serve_once_with_status<F>(
        status: &'static str,
        handler: F,
    ) -> (url::Url, thread::JoinHandle<()>)
    where
        F: FnOnce(&str) -> String + Send + 'static,
    {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let server = thread::spawn(move || serve_request(&listener, status, handler));
        (format!("http://{address}/proxy").parse().unwrap(), server)
    }

    fn serve_request(listener: &TcpListener, status: &str, handler: impl FnOnce(&str) -> String) {
        let (mut stream, _) = listener.accept().unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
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
        let request = String::from_utf8(request).unwrap();
        let body = handler(&request);
        write!(
            stream,
            "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body.len(),
            body
        )
        .unwrap();
        stream.flush().unwrap();
    }
}
