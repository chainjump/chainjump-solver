//! Minimal SP1 mainnet write path with no application-level retry.
//!
//! SP1 SDK 6.10.0 retries `request_proof` for 120 seconds and obtains a new
//! requester nonce inside every retry. The solver instead uploads stdin first,
//! durably records one exact signed request, and invokes only those same bytes.

use std::{
    collections::HashSet,
    str::FromStr as _,
    time::{Duration, Instant},
};

use alloy::primitives::{Address, B256};
use anyhow::{Context, Result, ensure};
use bincode::Options as _;
use num_bigint::BigUint;
use prost::Message as _;
use sha2::{Digest as _, Sha256};
use sp1_sdk::{
    ProofFromNetwork, SP1_CIRCUIT_VERSION, SP1Proof, SP1ProofWithPublicValues, SP1Stdin,
    network::{
        proto::{
            GetProofRequestStatusResponse,
            artifact::{
                ArtifactType, CreateArtifactRequest, artifact_store_client::ArtifactStoreClient,
            },
            auction_network::prover_network_client::ProverNetworkClient,
            auction_types::{
                FulfillmentStatus, FulfillmentStrategy, GetProofRequestStatusRequest,
                GetProofRequestStatusResponse as AuctionProofRequestStatus,
                GetTransactionDetailsRequest, MessageFormat, ProofMode, RequestProofRequest,
                RequestProofRequestBody, TransactionVariant,
            },
        },
        signer::NetworkSigner,
    },
};
use tokio::time::timeout;
use tonic::transport::{Channel, ClientTlsConfig, Endpoint};

use crate::{
    MAX_PROOF_NETWORK_URI_BYTES, MAX_SIGNED_PROOF_REQUEST_BYTES, PROOF_REQUEST_DOMAIN_BYTES,
};

/// A Groth16 network proof is normally only a few kilobytes. This generous
/// fixed ceiling bounds both HTTP buffering and bincode allocation without
/// adding another operator setting to the pinned proof format.
pub(crate) const MAX_PROOF_ARTIFACT_BYTES: usize = 8 * 1024 * 1024;
/// Status lookup and the bounded artifact transfer share this deadline.
const PROOF_STATUS_DOWNLOAD_TIMEOUT: Duration = Duration::from_secs(10);
/// Decoding gets an independent budget so a slow transfer cannot consume it.
const PROOF_DESERIALIZATION_TIMEOUT: Duration = Duration::from_secs(10);
/// `ProofFromNetwork` starts with the fixed-width bincode discriminant for
/// `SP1Proof`; the pinned SDK declares Groth16 as variant three.
const GROTH16_BINCODE_VARIANT: u32 = 3;
/// Five BN254 public inputs are parsed as decimal integers by the pinned SDK.
/// A 256-bit integer has at most 78 decimal digits.
const MAX_BN254_PUBLIC_INPUT_DECIMAL_BYTES: usize = 78;
/// 96 bytes of metadata followed by the fixed 256-byte Groth16 proof.
const GROTH16_ENCODED_PROOF_HEX_BYTES: usize = (96 + 256) * 2;
const NETWORK_SIGNATURE_BYTES: usize = 65;

#[derive(Debug, thiserror::Error)]
#[error("SP1 proof artifact processing is retryable: {0}")]
pub(crate) struct RetryableArtifactError(&'static str);

#[derive(Debug, thiserror::Error)]
#[error("SP1 returned a deterministically invalid proof artifact: {reason}")]
pub(crate) struct DeterministicallyInvalidArtifact {
    reason: &'static str,
    /// Complete malformed bodies carry a digest and require one identical
    /// re-observation before permanent rejection.
    digest: String,
}

impl DeterministicallyInvalidArtifact {
    fn malformed(reason: &'static str, artifact: &[u8]) -> Self {
        Self {
            reason,
            digest: hex::encode(Sha256::digest(artifact)),
        }
    }

    pub(crate) fn digest(&self) -> &str {
        &self.digest
    }
}

pub(crate) struct OneShotProofRequest<'a> {
    pub nonce: u64,
    pub version: &'a str,
    pub vk_hash: B256,
    pub stdin_uri: &'a str,
    pub deadline: u64,
    pub cycle_limit: u64,
    pub gas_limit: u64,
    pub minimum_auction_period: u64,
    pub whitelist: &'a [Address],
    pub auctioneer: Address,
    pub executor: Address,
    pub verifier: Address,
    pub treasury: Address,
    pub public_values_hash: &'a [u8],
    pub base_fee: u64,
    pub maximum_price_per_pgu: u64,
    pub domain: &'a [u8],
}

/// Exact signed protobuf bytes for one nonce-bound paid request. Persisting
/// these bytes lets crash recovery replay the same authorization without ever
/// creating a fresh request or nonce inside an SDK retry loop.
pub(crate) struct SignedProofRequest(RequestProofRequest);

impl SignedProofRequest {
    pub(crate) fn encode(&self) -> Vec<u8> {
        self.0.encode_to_vec()
    }

    pub(crate) fn decode(encoded: &[u8]) -> Result<Self> {
        ensure!(
            !encoded.is_empty() && encoded.len() <= MAX_SIGNED_PROOF_REQUEST_BYTES,
            "durable signed SP1 request exceeds its fixed size limit"
        );
        Ok(Self(
            RequestProofRequest::decode(encoded)
                .context("decoding durable signed SP1 proof request")?,
        ))
    }

    pub(crate) fn execution_limits(&self) -> Result<(u64, u64)> {
        let body = self
            .0
            .body
            .as_ref()
            .context("durable signed SP1 request omitted its body")?;
        Ok((body.cycle_limit, body.gas_limit))
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn ensure_recovery_binding(
        &self,
        nonce: u64,
        version: &str,
        vk_hash: B256,
        stdin_uri: &str,
        deadline: u64,
        cycle_limit: u64,
        gas_limit: u64,
        minimum_auction_period: u64,
        public_values_hash: &[u8],
        base_fee: u64,
        maximum_price_per_pgu: u64,
    ) -> Result<()> {
        self.ensure_storage_shape(stdin_uri)?;
        let body = self
            .0
            .body
            .as_ref()
            .context("durable signed SP1 request omitted its body")?;
        ensure!(
            self.0.format == MessageFormat::Binary as i32
                && !self.0.signature.is_empty()
                && body.nonce == nonce
                && body.version == format!("sp1-{version}")
                && body.vk_hash == vk_hash.as_slice()
                && body.mode == ProofMode::Groth16 as i32
                && body.strategy == FulfillmentStrategy::Auction as i32
                && body.stdin_uri == stdin_uri
                && body.deadline == deadline
                && body.cycle_limit == cycle_limit
                && body.gas_limit == gas_limit
                && body.min_auction_period == minimum_auction_period
                && body.public_values_hash.as_deref() == Some(public_values_hash)
                && body.base_fee == base_fee.to_string()
                && body.max_price_per_pgu == maximum_price_per_pgu.to_string()
                && body.variant == TransactionVariant::RequestVariant as i32
                && !body.stdin_private,
            "durable signed SP1 request differs from its proof attempt"
        );
        Ok(())
    }

    fn ensure_storage_shape(&self, expected_stdin_uri: &str) -> Result<()> {
        ensure_bounded_ascii_uri(expected_stdin_uri, "SP1 stdin artifact URI")?;
        let body = self
            .0
            .body
            .as_ref()
            .context("durable signed SP1 request omitted its body")?;
        ensure!(
            self.0.format == MessageFormat::Binary as i32
                && self.0.signature.len() == NETWORK_SIGNATURE_BYTES
                && body.stdin_uri == expected_stdin_uri
                && body.domain.len() == PROOF_REQUEST_DOMAIN_BYTES
                && body.auctioneer.len() == Address::len_bytes()
                && body.executor.len() == Address::len_bytes()
                && body.verifier.len() == Address::len_bytes()
                && body.treasury.len() == Address::len_bytes()
                && body
                    .public_values_hash
                    .as_deref()
                    .is_some_and(|hash| hash.len() == 32)
                && prover_whitelist_has_valid_shape(&body.whitelist)
                && !body.stdin_private,
            "durable signed SP1 request has malformed fixed-width fields"
        );
        ensure!(
            self.0.encoded_len() <= MAX_SIGNED_PROOF_REQUEST_BYTES,
            "durable signed SP1 request exceeds its fixed size limit"
        );
        Ok(())
    }
}

/// Repeat proof-request storage bounds while validating every durable state
/// snapshot, not only when the request is initially constructed.
#[cfg(test)]
pub(crate) fn validate_durable_signed_request(
    encoded: &[u8],
    expected_stdin_uri: &str,
) -> Result<()> {
    SignedProofRequest::decode(encoded)?.ensure_storage_shape(expected_stdin_uri)
}

pub(crate) struct OneShotProofClient {
    signer: NetworkSigner,
    network: ProverNetworkClient<Channel>,
    artifacts: ArtifactStoreClient<Channel>,
    http: reqwest::Client,
}

impl OneShotProofClient {
    pub(crate) fn new(signer: NetworkSigner, rpc_url: &str) -> Result<Self> {
        let rpc_host = reqwest::Url::parse(rpc_url)
            .ok()
            .and_then(|url| url.host_str().map(str::to_owned))
            .unwrap_or_else(|| "unknown".to_owned());
        tracing::info!(
            event = "sp1_one_shot_client_initialized",
            provider.host = rpc_host,
            provider.tls = rpc_url.starts_with("https://"),
            status_download_timeout_ms = PROOF_STATUS_DOWNLOAD_TIMEOUT.as_millis(),
            deserialization_timeout_ms = PROOF_DESERIALIZATION_TIMEOUT.as_millis(),
            maximum_artifact_bytes = MAX_PROOF_ARTIFACT_BYTES,
            "initialized bounded one-shot SP1 network client"
        );
        let mut endpoint = Endpoint::new(rpc_url.to_owned())?
            .timeout(Duration::from_secs(60))
            .connect_timeout(Duration::from_secs(15))
            .keep_alive_while_idle(true)
            .http2_keep_alive_interval(Duration::from_secs(15))
            .keep_alive_timeout(Duration::from_secs(15))
            .tcp_keepalive(Some(Duration::from_secs(60)))
            .tcp_nodelay(true);
        if rpc_url.starts_with("https://") {
            endpoint = endpoint.tls_config(ClientTlsConfig::new().with_enabled_roots())?;
        }
        let http = reqwest::Client::builder()
            .pool_max_idle_per_host(0)
            .pool_idle_timeout(Duration::from_secs(240))
            .timeout(Duration::from_secs(60))
            .build()
            .context("building SP1 artifact HTTP client")?;
        let channel = endpoint.connect_lazy();
        Ok(Self {
            signer,
            network: ProverNetworkClient::new(channel.clone()),
            artifacts: ArtifactStoreClient::new(channel),
            http,
        })
    }

    /// Upload stdin before any paid attempt is recorded. Repeating this after
    /// a crash can create an unused artifact but cannot create a paid request.
    pub(crate) async fn upload_stdin(&mut self, stdin: &SP1Stdin) -> Result<String> {
        let started = Instant::now();
        tracing::debug!(
            event = "sp1_stdin_upload_started",
            "requesting an upload location for proof stdin"
        );
        let signature = self.signer.sign_message(b"create_artifact").await?;
        let mut signature = signature.as_bytes().to_vec();
        let recovery_id = signature
            .last_mut()
            .context("SP1 artifact signature is empty")?;
        *recovery_id = recovery_id
            .checked_add(27)
            .context("SP1 artifact recovery ID overflow")?;

        let response = self
            .artifacts
            .create_artifact(CreateArtifactRequest {
                signature,
                artifact_type: ArtifactType::Stdin.into(),
            })
            .await
            .context("creating SP1 stdin artifact")?
            .into_inner();
        ensure_bounded_ascii_uri(&response.artifact_uri, "SP1 stdin artifact URI")?;
        ensure_bounded_ascii_uri(
            &response.artifact_presigned_url,
            "SP1 stdin artifact upload URL",
        )?;

        let serialized = bincode::serialize(stdin).context("serializing SP1 stdin")?;
        let compressed =
            zstd::encode_all(serialized.as_slice(), 3).context("compressing SP1 stdin")?;
        tracing::debug!(
            event = "sp1_stdin_serialized",
            stdin.serialized_bytes = serialized.len(),
            stdin.compressed_bytes = compressed.len(),
            artifact.uri_bytes = response.artifact_uri.len(),
            artifact.upload_url_bytes = response.artifact_presigned_url.len(),
            "serialized proof stdin without logging its contents or artifact URLs"
        );
        let compressed_bytes = compressed.len();
        let upload = self
            .http
            .put(&response.artifact_presigned_url)
            .body(compressed)
            .send()
            .await
            .map_err(|_| anyhow::anyhow!("SP1 stdin artifact upload transport failed"))?;
        let status = upload.status();
        tracing::debug!(
            event = "sp1_stdin_upload_response",
            http.status = %status,
            elapsed_ms = started.elapsed().as_millis(),
            "received SP1 stdin upload response"
        );
        ensure!(
            status.is_success(),
            "SP1 stdin upload failed with HTTP {}",
            status
        );
        tracing::info!(
            event = "sp1_stdin_upload_completed",
            stdin.serialized_bytes = serialized.len(),
            stdin.compressed_bytes = compressed_bytes,
            artifact.uri_bytes = response.artifact_uri.len(),
            elapsed_ms = started.elapsed().as_millis(),
            "uploaded proof stdin; URI and witness contents are intentionally omitted"
        );
        Ok(response.artifact_uri)
    }

    /// Prepare and sign one paid request without contacting the network. The
    /// caller persists the exact result before invoking the RPC.
    pub(crate) async fn sign_proof_request(
        &self,
        request: &OneShotProofRequest<'_>,
    ) -> Result<SignedProofRequest> {
        let started = Instant::now();
        tracing::debug!(
            event = "sp1_proof_request_signing_started",
            requester_nonce = request.nonce,
            circuit.version = request.version,
            network.vk_hash = %request.vk_hash,
            request.deadline = request.deadline,
            request.cycle_limit = request.cycle_limit,
            request.gas_limit = request.gas_limit,
            request.minimum_auction_period_seconds = request.minimum_auction_period,
            request.prover_whitelist_count = request.whitelist.len(),
            request.base_fee_wei = request.base_fee,
            request.maximum_price_per_pgu_wei = request.maximum_price_per_pgu,
            stdin.uri_bytes = request.stdin_uri.len(),
            "signing one nonce-bound SP1 request without logging stdin URI, stdin, or signature"
        );
        ensure_bounded_ascii_uri(request.stdin_uri, "SP1 stdin artifact URI")?;
        ensure!(
            !request.whitelist.is_empty()
                && request.whitelist.iter().collect::<HashSet<_>>().len()
                    == request.whitelist.len(),
            "SP1 prover whitelist must be nonempty and duplicate-free"
        );
        ensure!(
            request.domain.len() == PROOF_REQUEST_DOMAIN_BYTES,
            "SP1 request domain is not 32 bytes"
        );
        let body = RequestProofRequestBody {
            nonce: request.nonce,
            version: format!("sp1-{}", request.version),
            vk_hash: request.vk_hash.to_vec(),
            mode: ProofMode::Groth16.into(),
            strategy: FulfillmentStrategy::Auction.into(),
            stdin_uri: request.stdin_uri.to_owned(),
            deadline: request.deadline,
            cycle_limit: request.cycle_limit,
            gas_limit: request.gas_limit,
            min_auction_period: request.minimum_auction_period,
            whitelist: request
                .whitelist
                .iter()
                .map(|address| address.to_vec())
                .collect(),
            domain: request.domain.to_vec(),
            auctioneer: request.auctioneer.to_vec(),
            executor: request.executor.to_vec(),
            verifier: request.verifier.to_vec(),
            treasury: request.treasury.to_vec(),
            public_values_hash: Some(request.public_values_hash.to_vec()),
            base_fee: request.base_fee.to_string(),
            max_price_per_pgu: request.maximum_price_per_pgu.to_string(),
            variant: TransactionVariant::RequestVariant.into(),
            stdin_private: false,
        };
        let signature = self
            .signer
            .sign_message(&body.encode_to_vec())
            .await?
            .as_bytes()
            .to_vec();
        let signed_request = SignedProofRequest(RequestProofRequest {
            format: MessageFormat::Binary.into(),
            signature,
            body: Some(body),
        });
        signed_request.ensure_storage_shape(request.stdin_uri)?;
        tracing::info!(
            event = "sp1_proof_request_signed",
            requester_nonce = request.nonce,
            request.deadline = request.deadline,
            request.prover_whitelist_count = request.whitelist.len(),
            request.encoded_bytes = signed_request.0.encoded_len(),
            elapsed_ms = started.elapsed().as_millis(),
            "signed exact SP1 request bytes for durable precommit"
        );
        Ok(signed_request)
    }

    /// Invoke one already-signed paid request once. Recovery may call this
    /// again only with the identical persisted bytes; the requester nonce
    /// therefore still authorizes at most one protocol request.
    pub(crate) async fn send_signed_proof_request_once(
        &mut self,
        request: SignedProofRequest,
    ) -> Result<B256> {
        let started = Instant::now();
        let body = request
            .0
            .body
            .as_ref()
            .context("signed SP1 proof request omitted its body")?;
        let nonce = body.nonce;
        let deadline = body.deadline;
        let encoded_bytes = request.0.encoded_len();
        tracing::warn!(
            event = "sp1_proof_request_invocation_started",
            requester_nonce = nonce,
            request.deadline = deadline,
            request.encoded_bytes = encoded_bytes,
            "invoking exact durably precommitted paid SP1 request"
        );
        let response = self
            .network
            .request_proof(request.0)
            .await
            .context("sending one-shot SP1 proof request")?
            .into_inner();
        let request_id = response
            .body
            .context("SP1 proof response omitted its body")?
            .request_id;
        ensure!(
            request_id.len() == 32,
            "SP1 proof request ID is not 32 bytes"
        );
        let request_id = B256::from_slice(&request_id);
        tracing::info!(
            event = "sp1_proof_request_invocation_completed",
            requester_nonce = nonce,
            request.id = %request_id,
            request.deadline = deadline,
            elapsed_ms = started.elapsed().as_millis(),
            "SP1 accepted exact paid proof request"
        );
        Ok(request_id)
    }

    /// Read one request status and, when fulfilled, retrieve its untrusted
    /// artifact under one transfer deadline and a hard streaming limit. The
    /// caller decodes outside the shared client lock.
    pub(crate) async fn get_proof_request_status_bounded(
        &mut self,
        request_id: B256,
    ) -> Result<(GetProofRequestStatusResponse, Option<Vec<u8>>)> {
        let started = Instant::now();
        tracing::debug!(
            event = "sp1_proof_status_poll_started",
            request.id = %request_id,
            "polling bounded SP1 request status"
        );
        let (status, artifact) = timeout(PROOF_STATUS_DOWNLOAD_TIMEOUT, async {
            let status = self
                .network
                .get_proof_request_status(GetProofRequestStatusRequest {
                    request_id: request_id.to_vec(),
                })
                .await
                .map_err(|_| RetryableArtifactError("status lookup failed"))?
                .into_inner();
            let artifact = match fulfilled_proof_uri(&status)? {
                Some(uri) => Some(self.download_proof_artifact_bounded(uri).await?),
                None => None,
            };
            Ok::<_, anyhow::Error>((status, artifact))
        })
        .await
        .map_err(|_| RetryableArtifactError("status and download exceeded 10 seconds"))??;

        tracing::debug!(
            event = "sp1_proof_status_poll_completed",
            request.id = %request_id,
            fulfillment_status = status.fulfillment_status,
            execution_status = status.execution_status,
            request.deadline = status.deadline,
            proof_uri_present = status.proof_uri.is_some(),
            artifact.bytes = artifact.as_ref().map_or(0, Vec::len),
            elapsed_ms = started.elapsed().as_millis(),
            "received SP1 request status without logging proof artifact URI"
        );
        Ok((status.into(), artifact))
    }

    async fn download_proof_artifact_bounded(&self, uri: &str) -> Result<Vec<u8>> {
        let started = Instant::now();
        let artifact_host = reqwest::Url::parse(uri)
            .ok()
            .and_then(|url| url.host_str().map(str::to_owned))
            .unwrap_or_else(|| "unknown".to_owned());
        tracing::debug!(
            event = "sp1_proof_artifact_download_started",
            artifact.host = artifact_host,
            artifact.uri_bytes = uri.len(),
            maximum_bytes = MAX_PROOF_ARTIFACT_BYTES,
            "downloading bounded proof artifact without logging its signed URI"
        );
        let mut response = self
            .http
            .get(uri)
            .send()
            .await
            .map_err(|_| RetryableArtifactError("download transport failed"))?;
        let status = response.status();
        tracing::debug!(
            event = "sp1_proof_artifact_download_response",
            http.status = %status,
            content_length = ?response.content_length(),
            "received proof artifact response headers"
        );
        if !response.status().is_success() {
            return Err(RetryableArtifactError("download returned a non-success status").into());
        }
        let capacity = artifact_initial_capacity(response.content_length())?;
        let mut artifact = Vec::with_capacity(capacity);
        while let Some(chunk) = response
            .chunk()
            .await
            .map_err(|_| RetryableArtifactError("artifact stream failed"))?
        {
            append_artifact_chunk(&mut artifact, &chunk)?;
        }
        tracing::info!(
            event = "sp1_proof_artifact_download_completed",
            artifact.bytes = artifact.len(),
            elapsed_ms = started.elapsed().as_millis(),
            "downloaded bounded SP1 proof artifact"
        );
        Ok(artifact)
    }

    /// Bind a history result to the requester nonce which was durable before
    /// submission. This read is also one-shot; failure cannot authorize a new
    /// paid attempt.
    pub(crate) async fn transaction_nonce(
        &mut self,
        tx_hash: &[u8],
        request_id: B256,
        requester: Address,
    ) -> Result<u64> {
        let started = Instant::now();
        ensure!(tx_hash.len() == 32, "SP1 transaction hash is not 32 bytes");
        tracing::debug!(
            event = "sp1_transaction_nonce_lookup_started",
            request.id = %request_id,
            transaction.hash = %B256::from_slice(tx_hash),
            requester = %requester,
            "binding recovered SP1 history to requester nonce"
        );
        let transaction = self
            .network
            .get_transaction_details(GetTransactionDetailsRequest {
                tx_hash: tx_hash.to_vec(),
            })
            .await
            .context("querying SP1 request transaction details")?
            .into_inner()
            .transaction
            .context("SP1 omitted request transaction details")?;
        ensure!(
            transaction.tx_hash == tx_hash,
            "SP1 transaction details returned the wrong hash"
        );
        ensure!(
            transaction.sender == requester.as_slice(),
            "SP1 request transaction belongs to another requester"
        );
        ensure!(
            transaction
                .request_id
                .as_deref()
                .is_none_or(|candidate| candidate == request_id.as_slice()),
            "SP1 transaction details returned the wrong request ID"
        );
        tracing::debug!(
            event = "sp1_transaction_nonce_lookup_completed",
            request.id = %request_id,
            requester_nonce = transaction.nonce,
            elapsed_ms = started.elapsed().as_millis(),
            "bound SP1 history result to requester nonce"
        );
        Ok(transaction.nonce)
    }
}

fn fulfilled_proof_uri(status: &AuctionProofRequestStatus) -> Result<Option<&str>> {
    if status.fulfillment_status != FulfillmentStatus::Fulfilled as i32 {
        return Ok(None);
    }
    let uri = status.proof_uri.as_deref().ok_or(RetryableArtifactError(
        "fulfilled status temporarily omitted its proof URI",
    ))?;
    if uri.len() > MAX_PROOF_NETWORK_URI_BYTES || !uri.is_ascii() {
        return Err(RetryableArtifactError(
            "proof artifact URI exceeds its fixed size or character limit",
        )
        .into());
    }
    Ok(Some(uri))
}

/// Decode one complete bounded body outside the shared SP1 client lock. Task
/// scheduling and decoding get a fresh fixed budget independent of download
/// latency.
pub(crate) async fn decode_proof_artifact_bounded(
    artifact: Vec<u8>,
) -> Result<SP1ProofWithPublicValues> {
    let started = Instant::now();
    let artifact_bytes = artifact.len();
    let deserialization =
        tokio::task::spawn_blocking(move || deserialize_proof_artifact_bounded(&artifact));
    let result = match timeout(PROOF_DESERIALIZATION_TIMEOUT, deserialization).await {
        Ok(Ok(result)) => Ok(result?),
        Ok(Err(_)) => Err(RetryableArtifactError("deserializer task failed").into()),
        Err(_) => Err(RetryableArtifactError("deserialization exceeded 10 seconds").into()),
    };
    tracing::debug!(
        event = "sp1_proof_artifact_decoded",
        artifact.bytes = artifact_bytes,
        valid_shape = result.is_ok(),
        elapsed_ms = started.elapsed().as_millis(),
        "completed bounded network-proof deserialization"
    );
    result
}

/// Decode a solver-written SDK proof without using the SDK's unbounded
/// `load` helper. This is used only to recover an atomically installed final
/// artifact whose corresponding state update may have been interrupted.
pub(crate) async fn decode_saved_sdk_proof_bounded(
    artifact: Vec<u8>,
) -> Result<SP1ProofWithPublicValues> {
    let started = Instant::now();
    let artifact_bytes = artifact.len();
    let deserialization =
        tokio::task::spawn_blocking(move || deserialize_saved_sdk_proof_bounded(&artifact));
    let result = match timeout(PROOF_DESERIALIZATION_TIMEOUT, deserialization).await {
        Ok(Ok(result)) => Ok(result?),
        Ok(Err(_)) => Err(RetryableArtifactError("SDK proof deserializer task failed").into()),
        Err(_) => {
            Err(RetryableArtifactError("SDK proof deserialization exceeded 10 seconds").into())
        }
    };
    tracing::debug!(
        event = "sp1_saved_proof_decoded",
        artifact.bytes = artifact_bytes,
        valid_shape = result.is_ok(),
        elapsed_ms = started.elapsed().as_millis(),
        "completed bounded saved-proof deserialization"
    );
    result
}

fn deserialize_proof_artifact_bounded(artifact: &[u8]) -> Result<SP1ProofWithPublicValues> {
    if artifact.len() > MAX_PROOF_ARTIFACT_BYTES {
        return Err(RetryableArtifactError("decoded input exceeds 8 MiB").into());
    }
    let encoded_variant = artifact
        .get(..std::mem::size_of::<u32>())
        .and_then(|bytes| bytes.try_into().ok())
        .map(u32::from_le_bytes)
        .ok_or_else(|| {
            DeterministicallyInvalidArtifact::malformed("proof encoding is truncated", artifact)
        })?;
    if encoded_variant != GROTH16_BINCODE_VARIANT {
        return Err(
            DeterministicallyInvalidArtifact::malformed("proof is not Groth16", artifact).into(),
        );
    }
    let mut proof: ProofFromNetwork = bincode::DefaultOptions::new()
        .with_fixint_encoding()
        // Match the pinned SDK's fulfilled-proof decoder: any redundant suffix
        // remains inside the 8 MiB transfer/decoder bound and is not part of
        // the decoded proof which is subsequently verified.
        .allow_trailing_bytes()
        .with_limit(MAX_PROOF_ARTIFACT_BYTES as u64)
        .deserialize(artifact)
        .map_err(|_| {
            DeterministicallyInvalidArtifact::malformed("bounded bincode decoding failed", artifact)
        })?;
    ensure_network_proof_shape_and_strip_raw(&mut proof, artifact)?;
    Ok(proof.into())
}

fn deserialize_saved_sdk_proof_bounded(artifact: &[u8]) -> Result<SP1ProofWithPublicValues> {
    if artifact.len() > MAX_PROOF_ARTIFACT_BYTES {
        return Err(RetryableArtifactError("saved SDK proof exceeds 8 MiB").into());
    }
    let mut proof: SP1ProofWithPublicValues = bincode::DefaultOptions::new()
        .with_fixint_encoding()
        .reject_trailing_bytes()
        .with_limit(MAX_PROOF_ARTIFACT_BYTES as u64)
        .deserialize(artifact)
        .map_err(|_| {
            DeterministicallyInvalidArtifact::malformed(
                "bounded SDK proof decoding failed",
                artifact,
            )
        })?;
    if proof.tee_proof.is_some() {
        return Err(DeterministicallyInvalidArtifact::malformed(
            "saved network proof unexpectedly contains a TEE proof",
            artifact,
        )
        .into());
    }
    ensure_sp1_proof_shape_and_strip_raw(&proof.sp1_version, &mut proof.proof, artifact)?;
    Ok(proof)
}

fn ensure_network_proof_shape_and_strip_raw(
    proof: &mut ProofFromNetwork,
    artifact: &[u8],
) -> std::result::Result<(), DeterministicallyInvalidArtifact> {
    ensure_sp1_proof_shape_and_strip_raw(&proof.sp1_version, &mut proof.proof, artifact)
}

fn ensure_sp1_proof_shape_and_strip_raw(
    sp1_version: &str,
    proof: &mut SP1Proof,
    artifact: &[u8],
) -> std::result::Result<(), DeterministicallyInvalidArtifact> {
    if sp1_version != SP1_CIRCUIT_VERSION {
        return Err(DeterministicallyInvalidArtifact::malformed(
            "proof uses an unexpected SP1 circuit version",
            artifact,
        ));
    }
    let SP1Proof::Groth16(groth16) = proof else {
        return Err(DeterministicallyInvalidArtifact::malformed(
            "proof is not Groth16",
            artifact,
        ));
    };
    for input in &mut groth16.public_inputs {
        if !normalize_bounded_decimal(input) {
            return Err(DeterministicallyInvalidArtifact::malformed(
                "Groth16 public input is not a bounded decimal",
                artifact,
            ));
        }
    }
    if groth16.encoded_proof.len() != GROTH16_ENCODED_PROOF_HEX_BYTES
        || !groth16
            .encoded_proof
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit())
    {
        return Err(DeterministicallyInvalidArtifact::malformed(
            "Groth16 encoded proof has an invalid shape",
            artifact,
        ));
    }

    // The release verifier and on-chain encoding use only `encoded_proof`.
    // Removing the untrusted development-only representation prevents it from
    // reaching persistence or any later verifier path.
    groth16.raw_proof.clear();
    Ok(())
}

fn normalize_bounded_decimal(value: &mut String) -> bool {
    if value.is_empty() || value.len() > MAX_BN254_PUBLIC_INPUT_DECIMAL_BYTES {
        return false;
    }
    let Ok(number) = BigUint::from_str(value) else {
        return false;
    };
    *value = number.to_str_radix(10);
    true
}

/// Empty remains valid only for recovery of requests signed by older solver
/// versions. New requests are separately required to carry a nonempty list.
fn prover_whitelist_has_valid_shape(whitelist: &[Vec<u8>]) -> bool {
    whitelist
        .iter()
        .all(|address| address.len() == Address::len_bytes())
        && whitelist
            .iter()
            .map(Vec::as_slice)
            .collect::<HashSet<_>>()
            .len()
            == whitelist.len()
}

fn ensure_bounded_ascii_uri(value: &str, description: &str) -> Result<()> {
    ensure!(
        !value.is_empty() && value.len() <= MAX_PROOF_NETWORK_URI_BYTES && value.is_ascii(),
        "{description} is empty or exceeds its fixed size or character limit"
    );
    Ok(())
}

fn artifact_initial_capacity(content_length: Option<u64>) -> Result<usize> {
    let Some(length) = content_length else {
        return Ok(0);
    };
    if length > MAX_PROOF_ARTIFACT_BYTES as u64 {
        return Err(RetryableArtifactError("declared size exceeds 8 MiB").into());
    }
    usize::try_from(length).context("bounded proof artifact length does not fit usize")
}

fn append_artifact_chunk(artifact: &mut Vec<u8>, chunk: &[u8]) -> Result<()> {
    let next_length = artifact
        .len()
        .checked_add(chunk.len())
        .ok_or(RetryableArtifactError("streamed size overflowed"))?;
    if next_length > MAX_PROOF_ARTIFACT_BYTES {
        return Err(RetryableArtifactError("streamed size exceeds 8 MiB").into());
    }
    artifact.extend_from_slice(chunk);
    Ok(())
}

#[cfg(test)]
mod tests {
    use alloy::primitives::{Address, B256};
    use bincode::Options as _;
    use prost::Message as _;
    use sha2::{Digest as _, Sha256};
    use sp1_sdk::network::proto::auction_types::{
        FulfillmentStatus, FulfillmentStrategy,
        GetProofRequestStatusResponse as AuctionProofRequestStatus, MessageFormat, ProofMode,
        RequestProofRequest, RequestProofRequestBody, TransactionVariant,
    };
    use sp1_sdk::network::signer::NetworkSigner;
    use sp1_sdk::{ProofFromNetwork, SP1_CIRCUIT_VERSION, SP1Proof, SP1PublicValues};

    use super::{
        DeterministicallyInvalidArtifact, GROTH16_ENCODED_PROOF_HEX_BYTES,
        MAX_BN254_PUBLIC_INPUT_DECIMAL_BYTES, MAX_PROOF_ARTIFACT_BYTES, OneShotProofClient,
        OneShotProofRequest, RetryableArtifactError, SignedProofRequest, append_artifact_chunk,
        artifact_initial_capacity, deserialize_proof_artifact_bounded,
        deserialize_saved_sdk_proof_bounded, ensure_bounded_ascii_uri,
        ensure_network_proof_shape_and_strip_raw, fulfilled_proof_uri, normalize_bounded_decimal,
        prover_whitelist_has_valid_shape, validate_durable_signed_request,
    };
    use crate::{
        MAX_PROOF_NETWORK_URI_BYTES, MAX_SIGNED_PROOF_REQUEST_BYTES, PROOF_REQUEST_DOMAIN_BYTES,
    };

    const STDIN_URI: &str = "stdins/chainjump-test";

    fn request_with(uri: &str) -> RequestProofRequest {
        RequestProofRequest {
            format: MessageFormat::Binary.into(),
            signature: vec![0x11; 65],
            body: Some(RequestProofRequestBody {
                nonce: 7,
                vk_hash: vec![0x22; 32],
                version: format!("sp1-{SP1_CIRCUIT_VERSION}"),
                mode: ProofMode::Groth16.into(),
                strategy: FulfillmentStrategy::Auction.into(),
                stdin_uri: uri.to_owned(),
                deadline: 200,
                cycle_limit: 300,
                gas_limit: 400,
                min_auction_period: 5,
                whitelist: vec![
                    vec![0x90; Address::len_bytes()],
                    vec![0x91; Address::len_bytes()],
                ],
                domain: vec![0x33; PROOF_REQUEST_DOMAIN_BYTES],
                auctioneer: vec![0x44; Address::len_bytes()],
                executor: vec![0x55; Address::len_bytes()],
                verifier: vec![0x66; Address::len_bytes()],
                treasury: vec![0x77; Address::len_bytes()],
                public_values_hash: Some(vec![0x88; 32]),
                base_fee: "9".into(),
                max_price_per_pgu: "10".into(),
                variant: TransactionVariant::RequestVariant.into(),
                stdin_private: false,
            }),
        }
    }

    fn valid_network_proof() -> ProofFromNetwork {
        let mut proof = SP1Proof::Groth16(Default::default());
        let SP1Proof::Groth16(groth16) = &mut proof else {
            unreachable!("constructed Groth16 proof")
        };
        groth16.public_inputs = std::array::from_fn(|index| index.to_string());
        groth16.encoded_proof = "ab".repeat(GROTH16_ENCODED_PROOF_HEX_BYTES / 2);
        groth16.raw_proof = "untrusted development representation".into();
        ProofFromNetwork {
            proof,
            public_values: SP1PublicValues::new(),
            sp1_version: SP1_CIRCUIT_VERSION.to_owned(),
        }
    }

    #[tokio::test]
    async fn newly_signed_request_carries_the_exact_whitelist() {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let signer = NetworkSigner::local(
            "0x0000000000000000000000000000000000000000000000000000000000000001",
        )
        .unwrap();
        let client = OneShotProofClient::new(signer, "https://rpc.example.invalid").unwrap();
        let whitelist = [Address::repeat_byte(0x90), Address::repeat_byte(0x91)];
        let signed = client
            .sign_proof_request(&OneShotProofRequest {
                nonce: 7,
                version: SP1_CIRCUIT_VERSION,
                vk_hash: B256::repeat_byte(0x22),
                stdin_uri: STDIN_URI,
                deadline: 200,
                cycle_limit: 300,
                gas_limit: 400,
                minimum_auction_period: 5,
                whitelist: &whitelist,
                auctioneer: Address::repeat_byte(0x44),
                executor: Address::repeat_byte(0x55),
                verifier: Address::repeat_byte(0x66),
                treasury: Address::repeat_byte(0x77),
                public_values_hash: &[0x88; 32],
                base_fee: 9,
                maximum_price_per_pgu: 10,
                domain: &[0x33; PROOF_REQUEST_DOMAIN_BYTES],
            })
            .await
            .unwrap();
        assert_eq!(
            signed.0.body.unwrap().whitelist,
            whitelist
                .iter()
                .map(|address| address.to_vec())
                .collect::<Vec<_>>()
        );
    }

    #[test]
    fn durable_signed_request_is_exactly_bound_and_bounded() {
        let encoded = request_with(STDIN_URI).encode_to_vec();
        validate_durable_signed_request(&encoded, STDIN_URI).unwrap();
        let signed = SignedProofRequest::decode(&encoded).unwrap();
        assert_eq!(signed.execution_limits().unwrap(), (300, 400));
        signed
            .ensure_recovery_binding(
                7,
                SP1_CIRCUIT_VERSION,
                B256::repeat_byte(0x22),
                STDIN_URI,
                200,
                300,
                400,
                5,
                &[0x88; 32],
                9,
                10,
            )
            .unwrap();

        assert!(
            signed
                .ensure_recovery_binding(
                    7,
                    SP1_CIRCUIT_VERSION,
                    B256::repeat_byte(0x22),
                    STDIN_URI,
                    200,
                    300,
                    400,
                    5,
                    &[0x88; 32],
                    10,
                    10,
                )
                .is_err()
        );
        assert!(validate_durable_signed_request(&encoded, "stdins/other").is_err());
        assert!(
            SignedProofRequest::decode(&vec![0_u8; MAX_SIGNED_PROOF_REQUEST_BYTES + 1]).is_err()
        );
    }

    #[test]
    fn durable_request_rejects_malformed_fixed_width_fields() {
        let mutations: [fn(&mut RequestProofRequestBody); 3] = [
            |body: &mut RequestProofRequestBody| body.domain.pop().map(|_| ()).unwrap(),
            |body: &mut RequestProofRequestBody| body.auctioneer.pop().map(|_| ()).unwrap(),
            |body: &mut RequestProofRequestBody| body.public_values_hash = Some(vec![0; 31]),
        ];
        for mutate in mutations {
            let mut request = request_with(STDIN_URI);
            mutate(request.body.as_mut().unwrap());
            assert!(validate_durable_signed_request(&request.encode_to_vec(), STDIN_URI).is_err());
        }

        let mut request = request_with(STDIN_URI);
        request.signature.pop();
        assert!(validate_durable_signed_request(&request.encode_to_vec(), STDIN_URI).is_err());

        let mut request = request_with(STDIN_URI);
        request.body.as_mut().unwrap().whitelist[0].pop();
        assert!(validate_durable_signed_request(&request.encode_to_vec(), STDIN_URI).is_err());

        let mut request = request_with(STDIN_URI);
        request.body.as_mut().unwrap().whitelist[1] = vec![0x90; Address::len_bytes()];
        assert!(validate_durable_signed_request(&request.encode_to_vec(), STDIN_URI).is_err());
    }

    #[test]
    fn legacy_empty_whitelist_remains_recoverable() {
        let mut request = request_with(STDIN_URI);
        request.body.as_mut().unwrap().whitelist.clear();
        validate_durable_signed_request(&request.encode_to_vec(), STDIN_URI).unwrap();
        assert!(prover_whitelist_has_valid_shape(&[]));
    }

    #[test]
    fn proof_uris_have_a_small_ascii_boundary() {
        ensure_bounded_ascii_uri(&"a".repeat(MAX_PROOF_NETWORK_URI_BYTES), "URI").unwrap();
        assert!(ensure_bounded_ascii_uri("", "URI").is_err());
        assert!(
            ensure_bounded_ascii_uri(&"a".repeat(MAX_PROOF_NETWORK_URI_BYTES + 1), "URI").is_err()
        );
        assert!(ensure_bounded_ascii_uri("stdins/é", "URI").is_err());
    }

    #[test]
    fn fulfilled_status_uri_omissions_and_bad_shapes_remain_retryable() {
        let mut status = AuctionProofRequestStatus {
            fulfillment_status: FulfillmentStatus::Fulfilled.into(),
            ..Default::default()
        };
        let error = fulfilled_proof_uri(&status).unwrap_err();
        assert!(error.downcast_ref::<RetryableArtifactError>().is_some());

        status.proof_uri = Some("a".repeat(MAX_PROOF_NETWORK_URI_BYTES + 1));
        let error = fulfilled_proof_uri(&status).unwrap_err();
        assert!(error.downcast_ref::<RetryableArtifactError>().is_some());

        status.proof_uri = Some("https://proof.invalid/artifact".into());
        assert_eq!(
            fulfilled_proof_uri(&status).unwrap(),
            Some("https://proof.invalid/artifact")
        );
        status.fulfillment_status = FulfillmentStatus::Assigned.into();
        assert_eq!(fulfilled_proof_uri(&status).unwrap(), None);
    }

    #[test]
    fn declared_and_streamed_size_violations_are_retryable() {
        assert_eq!(
            artifact_initial_capacity(Some(MAX_PROOF_ARTIFACT_BYTES as u64)).unwrap(),
            MAX_PROOF_ARTIFACT_BYTES
        );
        let error =
            artifact_initial_capacity(Some(MAX_PROOF_ARTIFACT_BYTES as u64 + 1)).unwrap_err();
        assert!(error.downcast_ref::<RetryableArtifactError>().is_some());

        let mut artifact = vec![0_u8; MAX_PROOF_ARTIFACT_BYTES];
        append_artifact_chunk(&mut artifact, &[]).unwrap();
        let error = append_artifact_chunk(&mut artifact, &[1]).unwrap_err();
        assert!(error.downcast_ref::<RetryableArtifactError>().is_some());
        assert_eq!(artifact.len(), MAX_PROOF_ARTIFACT_BYTES);

        let error = deserialize_proof_artifact_bounded(&vec![0_u8; MAX_PROOF_ARTIFACT_BYTES + 1])
            .unwrap_err();
        assert!(error.downcast_ref::<RetryableArtifactError>().is_some());
    }

    #[test]
    fn complete_malformed_artifacts_have_a_stable_digest() {
        let artifact = b"not a proof";
        let first = deserialize_proof_artifact_bounded(artifact).unwrap_err();
        let second = deserialize_proof_artifact_bounded(artifact).unwrap_err();
        let first = first
            .downcast_ref::<DeterministicallyInvalidArtifact>()
            .unwrap();
        let second = second
            .downcast_ref::<DeterministicallyInvalidArtifact>()
            .unwrap();
        assert_eq!(first.digest(), hex::encode(Sha256::digest(artifact)));
        assert_eq!(first.digest(), second.digest());
    }

    #[test]
    fn proof_shape_is_bounded_before_sdk_verification() {
        let mut proof = valid_network_proof();
        ensure_network_proof_shape_and_strip_raw(&mut proof, b"artifact").unwrap();
        let SP1Proof::Groth16(groth16) = proof.proof else {
            unreachable!("constructed Groth16 proof")
        };
        assert!(groth16.raw_proof.is_empty());

        let mut wrong_version = valid_network_proof();
        wrong_version.sp1_version = "unexpected".into();
        assert!(ensure_network_proof_shape_and_strip_raw(&mut wrong_version, b"version").is_err());

        let mut oversized_input = valid_network_proof();
        let SP1Proof::Groth16(groth16) = &mut oversized_input.proof else {
            unreachable!("constructed Groth16 proof")
        };
        groth16.public_inputs[0] = "9".repeat(MAX_BN254_PUBLIC_INPUT_DECIMAL_BYTES + 1);
        assert!(ensure_network_proof_shape_and_strip_raw(&mut oversized_input, b"input").is_err());

        let mut alternate_input = valid_network_proof();
        let SP1Proof::Groth16(groth16) = &mut alternate_input.proof else {
            unreachable!("constructed Groth16 proof")
        };
        groth16.public_inputs[0] = "01".into();
        ensure_network_proof_shape_and_strip_raw(&mut alternate_input, b"input").unwrap();
        let SP1Proof::Groth16(groth16) = alternate_input.proof else {
            unreachable!("validated Groth16 proof")
        };
        assert_eq!(groth16.public_inputs[0], "1");

        let mut wrong_encoding = valid_network_proof();
        let SP1Proof::Groth16(groth16) = &mut wrong_encoding.proof else {
            unreachable!("constructed Groth16 proof")
        };
        groth16.encoded_proof.pop();
        assert!(
            ensure_network_proof_shape_and_strip_raw(&mut wrong_encoding, b"encoding").is_err()
        );
    }

    #[test]
    fn bounded_bincode_accepts_only_shaped_groth16() {
        let proof = valid_network_proof();
        let mut artifact = bincode::DefaultOptions::new()
            .with_fixint_encoding()
            .serialize(&proof)
            .unwrap();
        artifact.extend_from_slice(b"bounded redundant suffix");
        let decoded = deserialize_proof_artifact_bounded(&artifact).unwrap();
        let SP1Proof::Groth16(groth16) = decoded.proof else {
            unreachable!("validated Groth16 proof")
        };
        assert!(groth16.raw_proof.is_empty());
    }

    #[test]
    fn solver_sdk_artifact_is_loaded_with_the_same_bounds_and_shape_checks() {
        let network = valid_network_proof();
        let saved: sp1_sdk::SP1ProofWithPublicValues = network.into();
        let artifact = bincode::serialize(&saved).unwrap();
        let decoded = deserialize_saved_sdk_proof_bounded(&artifact).unwrap();
        let SP1Proof::Groth16(groth16) = decoded.proof else {
            unreachable!("validated Groth16 proof")
        };
        assert!(groth16.raw_proof.is_empty());

        let mut with_tee = saved;
        with_tee.tee_proof = Some(vec![1]);
        let artifact = bincode::serialize(&with_tee).unwrap();
        assert!(deserialize_saved_sdk_proof_bounded(&artifact).is_err());
    }

    #[test]
    fn bounded_decimal_normalization_matches_the_sdk_numeric_parser() {
        for (encoded, canonical) in [
            ("0", "0"),
            ("00", "0"),
            ("01", "1"),
            ("+01", "1"),
            ("1_0", "10"),
        ] {
            let mut value = encoded.to_owned();
            assert!(normalize_bounded_decimal(&mut value));
            assert_eq!(value, canonical);
        }

        let mut maximum = "9".repeat(MAX_BN254_PUBLIC_INPUT_DECIMAL_BYTES);
        assert!(normalize_bounded_decimal(&mut maximum));
        for encoded in ["", "1e2", "_1"] {
            let mut value = encoded.to_owned();
            assert!(!normalize_bounded_decimal(&mut value));
        }
        let mut oversized = "9".repeat(MAX_BN254_PUBLIC_INPUT_DECIMAL_BYTES + 1);
        assert!(!normalize_bounded_decimal(&mut oversized));
    }
}
