//! Minimal SP1 mainnet write path with no application-level retry.
//!
//! SP1 SDK 6.3.1 retries `request_proof` for 120 seconds and obtains a new
//! requester nonce inside every retry. The solver instead uploads stdin first,
//! durably records one nonce, and invokes the generated paid RPC exactly once.

use std::time::{Duration, Instant};

use alloy::primitives::{Address, B256};
use anyhow::{Context, Result, ensure};
use bincode::Options as _;
use prost::Message as _;
use sp1_sdk::{
    ProofFromNetwork, SP1Proof, SP1ProofWithPublicValues, SP1Stdin,
    network::{
        proto::{
            GetProofRequestStatusResponse,
            artifact::{
                ArtifactType, CreateArtifactRequest, artifact_store_client::ArtifactStoreClient,
            },
            auction_network::prover_network_client::ProverNetworkClient,
            auction_types::{
                FulfillmentStatus, FulfillmentStrategy, GetProofRequestStatusRequest,
                GetTransactionDetailsRequest, MessageFormat, ProofMode, RequestProofRequest,
                RequestProofRequestBody, TransactionVariant,
            },
        },
        signer::NetworkSigner,
    },
};
use tokio::time::timeout;
use tonic::transport::{Channel, ClientTlsConfig, Endpoint};

/// A Groth16 network proof is normally only a few kilobytes. This generous
/// fixed ceiling bounds both HTTP buffering and bincode allocation without
/// adding another operator setting to the pinned proof format.
const MAX_PROOF_ARTIFACT_BYTES: usize = 8 * 1024 * 1024;
/// Status RPC, artifact transfer, and deserialization share this one deadline.
const PROOF_STATUS_TOTAL_TIMEOUT: Duration = Duration::from_secs(10);
/// `ProofFromNetwork` starts with the fixed-width bincode discriminant for
/// `SP1Proof`; the pinned SDK declares Groth16 as variant three.
const GROTH16_BINCODE_VARIANT: u32 = 3;

#[derive(Debug, thiserror::Error)]
#[error("SP1 returned an unusable proof artifact: {0}")]
pub(crate) struct InvalidProofArtifact(&'static str);

pub(crate) struct OneShotProofRequest<'a> {
    pub nonce: u64,
    pub version: &'a str,
    pub vk_hash: B256,
    pub stdin_uri: &'a str,
    pub deadline: u64,
    pub cycle_limit: u64,
    pub gas_limit: u64,
    pub minimum_auction_period: u64,
    pub auctioneer: Address,
    pub executor: Address,
    pub verifier: Address,
    pub treasury: Address,
    pub public_values_hash: &'a [u8],
    pub base_fee: u64,
    pub maximum_price_per_pgu: u64,
    pub domain: &'a [u8],
}

pub(crate) struct OneShotProofClient {
    signer: NetworkSigner,
    network: ProverNetworkClient<Channel>,
    artifacts: ArtifactStoreClient<Channel>,
    http: reqwest::Client,
}

impl OneShotProofClient {
    pub(crate) fn new(signer: NetworkSigner, rpc_url: &str) -> Result<Self> {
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
        ensure!(
            !response.artifact_uri.is_empty() && !response.artifact_presigned_url.is_empty(),
            "SP1 returned incomplete artifact upload details"
        );

        let serialized = bincode::serialize(stdin).context("serializing SP1 stdin")?;
        let compressed =
            zstd::encode_all(serialized.as_slice(), 3).context("compressing SP1 stdin")?;
        let upload = self
            .http
            .put(&response.artifact_presigned_url)
            .body(compressed)
            .send()
            .await
            .map_err(|_| anyhow::anyhow!("SP1 stdin artifact upload transport failed"))?;
        ensure!(
            upload.status().is_success(),
            "SP1 stdin upload failed with HTTP {}",
            upload.status()
        );
        Ok(response.artifact_uri)
    }

    /// Send one signed paid request with the caller's already-durable nonce.
    /// There is intentionally no retry loop around this RPC.
    pub(crate) async fn request_proof_once(
        &mut self,
        request: &OneShotProofRequest<'_>,
    ) -> Result<B256> {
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
            // The protocol defines an empty whitelist as open to every prover.
            whitelist: Vec::new(),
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
        let response = self
            .network
            .request_proof(RequestProofRequest {
                format: MessageFormat::Binary.into(),
                signature,
                body: Some(body),
            })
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
        Ok(B256::from_slice(&request_id))
    }

    /// Read one request status and, when fulfilled, retrieve its untrusted
    /// proof under one total deadline and a hard streaming/deserialization
    /// limit. There is intentionally no SDK retry or unbounded `bytes()` call.
    pub(crate) async fn get_proof_request_status_bounded(
        &mut self,
        request_id: B256,
    ) -> Result<(
        GetProofRequestStatusResponse,
        Option<SP1ProofWithPublicValues>,
    )> {
        let started = Instant::now();
        let (status, artifact) = timeout(PROOF_STATUS_TOTAL_TIMEOUT, async {
            let status = self
                .network
                .get_proof_request_status(GetProofRequestStatusRequest {
                    request_id: request_id.to_vec(),
                })
                .await
                .context("querying SP1 proof request status")?
                .into_inner();
            let artifact = if status.fulfillment_status == FulfillmentStatus::Fulfilled as i32 {
                let uri = status.proof_uri.as_deref().ok_or(InvalidProofArtifact(
                    "fulfilled request omitted its proof URI",
                ))?;
                Some(self.download_proof_artifact_bounded(uri).await?)
            } else {
                None
            };
            Ok::<_, anyhow::Error>((status, artifact))
        })
        .await
        .context("SP1 status and proof download exceeded the 10-second total timeout")??;

        let proof = if let Some(artifact) = artifact {
            let remaining = PROOF_STATUS_TOTAL_TIMEOUT
                .checked_sub(started.elapsed())
                .context("SP1 proof download consumed the total processing timeout")?;
            let deserialization =
                tokio::task::spawn_blocking(move || deserialize_proof_artifact_bounded(&artifact));
            let proof = match timeout(remaining, deserialization).await {
                Ok(Ok(result)) => result?,
                Ok(Err(_)) => {
                    return Err(InvalidProofArtifact("deserializer task failed").into());
                }
                Err(_) => {
                    return Err(InvalidProofArtifact("deserialization exceeded 10 seconds").into());
                }
            };
            Some(proof)
        } else {
            None
        };
        Ok((status.into(), proof))
    }

    async fn download_proof_artifact_bounded(&self, uri: &str) -> Result<Vec<u8>> {
        let mut response = self
            .http
            .get(uri)
            .send()
            .await
            .map_err(|_| anyhow::anyhow!("SP1 proof artifact download failed"))?;
        ensure!(
            response.status().is_success(),
            "SP1 proof artifact download failed with HTTP {}",
            response.status()
        );
        if response
            .content_length()
            .is_some_and(|length| length > MAX_PROOF_ARTIFACT_BYTES as u64)
        {
            return Err(InvalidProofArtifact("declared size exceeds 8 MiB").into());
        }

        let capacity = response
            .content_length()
            .map(|length| usize::try_from(length).expect("bounded artifact length fits usize"))
            .unwrap_or(0);
        let mut artifact = Vec::with_capacity(capacity);
        while let Some(chunk) = response
            .chunk()
            .await
            .map_err(|_| anyhow::anyhow!("reading SP1 proof artifact failed"))?
        {
            let next_length = artifact
                .len()
                .checked_add(chunk.len())
                .ok_or(InvalidProofArtifact("streamed size overflowed"))?;
            if next_length > MAX_PROOF_ARTIFACT_BYTES {
                return Err(InvalidProofArtifact("streamed size exceeds 8 MiB").into());
            }
            artifact.extend_from_slice(&chunk);
        }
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
        ensure!(tx_hash.len() == 32, "SP1 transaction hash is not 32 bytes");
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
        Ok(transaction.nonce)
    }
}

fn deserialize_proof_artifact_bounded(
    artifact: &[u8],
) -> std::result::Result<SP1ProofWithPublicValues, InvalidProofArtifact> {
    if artifact.len() > MAX_PROOF_ARTIFACT_BYTES {
        return Err(InvalidProofArtifact("decoded input exceeds 8 MiB"));
    }
    let encoded_variant = artifact
        .get(..std::mem::size_of::<u32>())
        .and_then(|bytes| bytes.try_into().ok())
        .map(u32::from_le_bytes)
        .ok_or(InvalidProofArtifact("proof encoding is truncated"))?;
    if encoded_variant != GROTH16_BINCODE_VARIANT {
        return Err(InvalidProofArtifact("proof is not Groth16"));
    }
    let proof: ProofFromNetwork = bincode::DefaultOptions::new()
        .with_fixint_encoding()
        .reject_trailing_bytes()
        .with_limit(MAX_PROOF_ARTIFACT_BYTES as u64)
        .deserialize(artifact)
        .map_err(|_| InvalidProofArtifact("bounded bincode decoding failed"))?;
    if !matches!(proof.proof, SP1Proof::Groth16(_)) {
        return Err(InvalidProofArtifact("proof is not Groth16"));
    }
    Ok(proof.into())
}
