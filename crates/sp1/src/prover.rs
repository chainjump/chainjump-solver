//! Paid SP1 network proof orchestration used by the state-driven solver.

use std::{
    collections::HashSet,
    fs,
    io::{self, Read as _},
    path::Path,
    str::FromStr as _,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use alloy::primitives::{Address, B256};
use anyhow::{Context, Result, bail, ensure};
use chainjump_protocol::{PublicValues, Statement, Witness};
use sha2::{Digest as _, Sha256};
use sp1_sdk::{
    Elf, HashableKey as _, NetworkProver, Prover as _, ProvingKey as _, SP1_CIRCUIT_VERSION,
    SP1Proof, SP1ProofWithPublicValues, SP1PublicValues, SP1Stdin,
    network::{
        NetworkClient, NetworkMode,
        proto::{
            GetFilteredProofRequestsResponse, GetProofRequestParamsResponse as ParamsResponse,
            auction_types::{
                ExecutionStatus, FulfillmentStatus, FulfillmentStrategy, ProofMode,
                ProofRequest as NetworkProofRequest,
            },
        },
        signer::NetworkSigner,
    },
};
use tokio::{
    sync::{Mutex, OnceCell},
    time::sleep,
};

use crate::{
    CHAINJUMP_CYCLE_LIMIT, CHAINJUMP_ELF_SHA256, CHAINJUMP_PGU_LIMIT, CHAINJUMP_PROGRAM_VKEY,
    Config, MAX_PROOF_REQUEST_ATTEMPTS, PROOF_REQUEST_CLOCK_SKEW_SECONDS, SP1_GROTH16_SELECTOR,
    artifacts::{
        ArtifactPaths, create_private_atomic_temporary, install_private_atomic_temporary,
        private_atomic_temporary_path, write_private_atomic,
    },
    clients::ProcessClients,
    config::{PGU_PER_PROOF_PRICE_UNIT, PROVE_WEI_PER_PROVE, read_secret_file},
    operation::acquire_prover_operation,
    proof_network::{
        DeterministicallyInvalidArtifact, MAX_PROOF_ARTIFACT_BYTES, OneShotProofClient,
        OneShotProofRequest, RetryableArtifactError, SignedProofRequest,
        decode_proof_artifact_bounded, decode_saved_sdk_proof_bounded,
    },
    state::{
        PaymentPhase, ProofRequestCandidate, ProofSubmissionAttempt, ProofSubmissionStatus,
        SharedStage, StateSession, StateStore, SwapRecord, proof_candidate_timing_is_valid,
    },
    workflow::{ensure_before_settlement_deadline, parse_bytes32},
};
use chainjump_solver::{ProofService, proof::ProofFuture};

const AMBIGUOUS_REQUEST_REPLAY_INTERVAL: Duration = Duration::from_secs(30);
const MAX_SUBMISSION_HISTORY_PAGES: u32 = 100;
const ARTIFACT_QUICK_RETRY_LIMIT: u32 = 3;
const ARTIFACT_SLOW_RETRY_SECONDS: u64 = 30;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum AmbiguousSubmissionAction {
    Wait,
    ReplayExactRequest,
    ResolveTombstone,
}

#[derive(Clone, Debug)]
pub struct NetworkQuote {
    pub requester: String,
    pub balance_wei: u128,
    pub market_price_per_pgu_wei: u128,
    pub market_price_as_of: u64,
    pub base_fee_wei: u64,
    pub configured_price_per_pgu_wei: u64,
    pub pgu_limit: u64,
    pub maximum_cost_wei: u128,
    pub maximum_total_cost_cap_wei: u128,
    pub requester_balance_cushion_wei: u128,
    auctioneer: Address,
    executor: Address,
    verifier: Address,
    treasury: Address,
    domain: Vec<u8>,
}

/// Render SP1's 18-decimal base-unit amounts in operator-facing PROVE units.
pub fn format_prove(amount_wei: u128) -> String {
    let whole = amount_wei / PROVE_WEI_PER_PROVE;
    let remainder = amount_wei % PROVE_WEI_PER_PROVE;
    if remainder == 0 {
        return whole.to_string();
    }
    let fractional = format!("{remainder:018}");
    format!("{whole}.{}", fractional.trim_end_matches('0'))
}

/// Render an SDK price in operator-facing PROVE per billion PGU.
pub fn format_prove_per_billion_pgu(amount_wei_per_pgu: u128) -> String {
    let scale = PROVE_WEI_PER_PROVE / PGU_PER_PROOF_PRICE_UNIT;
    let whole = amount_wei_per_pgu / scale;
    let remainder = amount_wei_per_pgu % scale;
    if remainder == 0 {
        return whole.to_string();
    }
    let fractional = format!("{remainder:09}");
    format!("{whole}.{}", fractional.trim_end_matches('0'))
}

struct ProofJob {
    witness: Vec<u8>,
    expected_public_values: Vec<u8>,
    statement: Statement,
    txid: [u8; 32],
}

#[derive(Clone, Copy)]
struct ProofOutputPaths<'a> {
    sdk: &'a Path,
    evm: &'a Path,
    managed: &'a ArtifactPaths,
}

/// Process-owned SP1 client set implementing the core proof boundary.
pub struct Sp1ProofService {
    clients: OnceCell<ProverClients>,
}

impl Sp1ProofService {
    /// Construct the adapter without contacting the network.
    pub fn new() -> Result<Self> {
        ensure_release_circuit_mode()?;
        Ok(Self {
            clients: OnceCell::new(),
        })
    }

    async fn prover(&self, config: &Config) -> Result<&ProverClients> {
        self.clients
            .get_or_try_init(|| ProverClients::new(config))
            .await
    }
}

struct ProverClients {
    requester: Address,
    client: Mutex<NetworkClient>,
    one_shot: Mutex<OneShotProofClient>,
    prover: Mutex<NetworkProver>,
    elf: Vec<u8>,
    proving_key: OnceCell<sp1_sdk::SP1ProvingKey>,
}

impl ProverClients {
    pub(crate) async fn new(config: &Config) -> Result<Self> {
        ensure_release_circuit_mode()?;
        install_crypto_provider();
        let elf = load_approved_elf(&config.proof.elf_path)?;
        let signer = read_network_signer(config)?;
        let requester = signer.address();
        let client = NetworkClient::new(
            signer.clone(),
            config.proof.network_rpc_url.as_str(),
            NetworkMode::Mainnet,
        );
        let one_shot =
            OneShotProofClient::new(signer.clone(), config.proof.network_rpc_url.as_str())?;
        let prover = NetworkProver::new(
            signer,
            config.proof.network_rpc_url.as_str(),
            NetworkMode::Mainnet,
        )
        .await;
        Ok(Self {
            requester,
            client: Mutex::new(client),
            one_shot: Mutex::new(one_shot),
            prover: Mutex::new(prover),
            elf,
            proving_key: OnceCell::new(),
        })
    }

    async fn proving_key(&self) -> Result<&sp1_sdk::SP1ProvingKey> {
        self.proving_key
            .get_or_try_init(|| async {
                let prover = self.prover.lock().await;
                let proving_key = prover
                    .setup(Elf::from(self.elf.clone()))
                    .await
                    .context("setting up reviewed Chainjump ELF")?;
                ensure_approved_vkey(&proving_key.verifying_key().bytes32())?;
                Ok(proving_key)
            })
            .await
    }
}

struct NetworkProofContext<'a> {
    job: ProofJob,
    clients: &'a ProverClients,
}

/// Submit, recover, or resume the bounded set of proof requests associated
/// with a swap. This is the state-driven entry point used by the runner.
pub async fn advance_proof(
    config: &Config,
    service: &Sp1ProofService,
    clients: &ProcessClients,
    state: &StateStore,
    swap_id: [u8; 32],
    sdk_proof_path: &Path,
    evm_proof_path: &Path,
) -> Result<B256> {
    let key = format!("0x{}", hex::encode(swap_id));
    let phase = {
        let store = open_state(state)?;
        store
            .state
            .record(&key)?
            .context("swap has no local state")?
            .phase
    };
    match phase {
        PaymentPhase::WitnessBuilt => {
            submit(
                config,
                service,
                clients,
                state,
                swap_id,
                sdk_proof_path,
                evm_proof_path,
            )
            .await
        }
        PaymentPhase::ProofSubmitting | PaymentPhase::ProofRequested => {
            resume(
                config,
                service,
                clients,
                state,
                swap_id,
                sdk_proof_path,
                evm_proof_path,
            )
            .await
        }
        phase if phase >= PaymentPhase::ProofReady => {
            let store = open_state(state)?;
            B256::from_str(
                store
                    .state
                    .record(&key)?
                    .and_then(|record| record.proof_request_id.as_deref())
                    .context("proof-ready state omitted request ID")?,
            )
            .context("parsing proof request ID")
        }
        _ => bail!("swap has not reached proof submission"),
    }
}

/// Read-only account and request-cap check.
pub async fn account(config: &Config, service: &Sp1ProofService) -> Result<NetworkQuote> {
    let prover = service.prover(config).await?;
    query_quote(config, prover, format!("{:#x}", prover.requester)).await
}

/// Verify the complete paid-prover trust path before accepting new swap risk.
/// This is deliberately read/idempotent-only from the solver's perspective:
/// program registration is safe to repeat and no proof request is created.
pub(crate) async fn ensure_prebid_ready(
    config: &Config,
    service: &Sp1ProofService,
) -> Result<NetworkQuote> {
    let prover = service.prover(config).await?;
    ensure_program_registered(prover).await?;
    query_quote(config, prover, format!("{:#x}", prover.requester)).await
}

/// Start proof generation from `witness_built` and drive it through local
/// verification. Every paid RPC is precommitted to durable state.
pub async fn submit(
    config: &Config,
    service: &Sp1ProofService,
    clients: &ProcessClients,
    state: &StateStore,
    swap_id: [u8; 32],
    sdk_proof_path: &Path,
    evm_proof_path: &Path,
) -> Result<B256> {
    let key = format!("0x{}", hex::encode(swap_id));
    {
        let store = open_state(state)?;
        let record = store
            .state
            .record(&key)?
            .context("swap has no local state")?;
        ensure!(
            record.phase == PaymentPhase::WitnessBuilt,
            "proof submission is allowed only from witness_built"
        );
    }
    drive_proof(
        config,
        service,
        clients,
        state,
        swap_id,
        sdk_proof_path,
        evm_proof_path,
    )
    .await
}

async fn ensure_context_program_registered(context: &NetworkProofContext<'_>) -> Result<()> {
    ensure_program_registered(context.clients).await
}

async fn ensure_program_registered(clients: &ProverClients) -> Result<()> {
    let proving_key = clients.proving_key().await?;
    let expected = B256::from_str(CHAINJUMP_PROGRAM_VKEY)?;
    let registered = {
        let prover = clients.prover.lock().await;
        prover
            .register_program(proving_key.verifying_key(), proving_key.elf())
            .await
            .context("registering the reviewed Chainjump program")?
    };
    ensure!(
        registered == expected,
        "SP1 registered an unexpected program vkey"
    );
    ensure!(
        clients
            .client
            .lock()
            .await
            .get_program(expected)
            .await
            .context("confirming reviewed Chainjump program registration")?
            .is_some(),
        "reviewed Chainjump program registration is not visible"
    );
    Ok(())
}

fn network_proof_context<'a>(
    clients: &'a ProverClients,
    state: &StateStore,
    swap_id: [u8; 32],
) -> Result<NetworkProofContext<'a>> {
    let job = load_job(state, swap_id, PaymentPhase::WitnessBuilt)?;
    Ok(NetworkProofContext { job, clients })
}

#[derive(Default)]
struct CandidatePoll {
    timely: bool,
    possible: bool,
    next_poll_at: Option<u64>,
}

impl CandidatePoll {
    fn schedule(&mut self, timestamp: u64) {
        self.next_poll_at = Some(
            self.next_poll_at
                .map_or(timestamp, |current| current.min(timestamp)),
        );
    }

    fn delay(&self, now: u64) -> Duration {
        Duration::from_secs(
            self.next_poll_at
                .unwrap_or(now.saturating_add(2))
                .saturating_sub(now)
                .max(1),
        )
    }
}

async fn drive_proof(
    config: &Config,
    service: &Sp1ProofService,
    process_clients: &ProcessClients,
    state: &StateStore,
    swap_id: [u8; 32],
    sdk_proof_path: &Path,
    evm_proof_path: &Path,
) -> Result<B256> {
    let context = network_proof_context(service.prover(config).await?, state, swap_id)?;
    ensure_context_program_registered(&context).await?;
    ensure_stdin_uri(state, swap_id, &context).await?;
    let managed_artifacts = ArtifactPaths::new(config, swap_id);
    let output_paths = ProofOutputPaths {
        sdk: sdk_proof_path,
        evm: evm_proof_path,
        managed: &managed_artifacts,
    };
    let mut orphan_final_examined = false;

    loop {
        // A previously known candidate may become valid while a replacement
        // response is ambiguous. Always give it the first chance to settle;
        // requester-nonce recovery is independent of proof validity.
        let (verified, poll) = poll_candidates(
            config,
            state,
            swap_id,
            &context,
            ProofOutputPaths {
                sdk: output_paths.sdk,
                evm: output_paths.evm,
                managed: output_paths.managed,
            },
            &mut orphan_final_examined,
        )
        .await?;
        if let Some(request_id) = verified {
            return Ok(request_id);
        }
        if refresh_candidates(config, state, swap_id, context.clients).await? {
            // Newly discovered candidates must be polled before replaying or
            // allocating any request.
            continue;
        }
        if !resolve_pending_submission(config, state, swap_id, &context).await? {
            sleep(Duration::from_secs(2)).await;
            continue;
        }
        if poll.timely {
            sleep(poll.delay(unix_time()?)).await;
            continue;
        }

        let attempts = {
            let store = open_state(state)?;
            proof_request_attempt_count(
                store
                    .state
                    .record(&format!("0x{}", hex::encode(swap_id)))?
                    .context("swap has no local state")?,
            )
        };
        if attempts < MAX_PROOF_REQUEST_ATTEMPTS {
            request_new_proof_attempt(config, process_clients, state, swap_id, &context).await?;
            sleep(Duration::from_secs(2)).await;
            continue;
        }
        if poll.possible {
            sleep(poll.delay(unix_time()?)).await;
            continue;
        }
        bail!(
            "all {MAX_PROOF_REQUEST_ATTEMPTS} proof attempts are exhausted without a locally valid proof"
        );
    }
}

async fn ensure_stdin_uri(
    state: &StateStore,
    swap_id: [u8; 32],
    context: &NetworkProofContext<'_>,
) -> Result<()> {
    let key = format!("0x{}", hex::encode(swap_id));
    if open_state(state)?
        .state
        .record(&key)?
        .context("swap has no local state")?
        .proof_stdin_uri
        .is_some()
    {
        return Ok(());
    }

    let mut stdin = SP1Stdin::new();
    stdin.write_vec(context.job.witness.clone());
    let uri = context
        .clients
        .one_shot
        .lock()
        .await
        .upload_stdin(&stdin)
        .await
        .context("uploading Chainjump witness before paid proof submission")?;
    let mut store = open_state(state)?;
    let record = store
        .state
        .record(&key)?
        .context("swap has no local state")?;
    ensure!(
        record.phase == PaymentPhase::WitnessBuilt,
        "proof phase changed while uploading stdin"
    );
    if record.proof_stdin_uri.is_none() {
        store.state.record_mut(&key)?.proof_stdin_uri = Some(uri);
        store.save()?;
    }
    Ok(())
}

async fn request_new_proof_attempt(
    config: &Config,
    process_clients: &ProcessClients,
    state: &StateStore,
    swap_id: [u8; 32],
    context: &NetworkProofContext<'_>,
) -> Result<()> {
    let _irreversible = acquire_prover_operation().await;
    let key = format!("0x{}", hex::encode(swap_id));
    {
        let store = open_state(state)?;
        store
            .state
            .ensure_shared_stage_turn(&key, SharedStage::Prover)?;
        let record = store
            .state
            .record(&key)?
            .context("swap has no local state")?;
        ensure!(
            matches!(
                record.phase,
                PaymentPhase::WitnessBuilt
                    | PaymentPhase::ProofSubmitting
                    | PaymentPhase::ProofRequested
            ),
            "proof submission phase changed"
        );
        ensure!(
            proof_request_attempt_count(record) < MAX_PROOF_REQUEST_ATTEMPTS,
            "proof submission attempt limit reached"
        );
        ensure!(
            !record.proof_submission_pending,
            "the previous proof submission response is unresolved"
        );
        ensure!(
            !store.state.swaps.iter().any(|(candidate_key, candidate)| {
                candidate_key != &key && candidate.proof_submission_pending
            }),
            "another swap has an unresolved proof submission response"
        );
    }

    ensure_live_proof_context(process_clients.ethereum(), &context.job).await?;
    let requester = format!("{:#x}", context.clients.requester);
    // Acquire the exact RPC client before defining the signed request window.
    // Status/download and history-detail work shares this mutex, so releasing
    // it between signing, the durable invocation marker, and the RPC could
    // consume the complete request window without ever sending these bytes.
    let mut one_shot = context.clients.one_shot.lock().await;
    // Queueing may have consumed material wall time. Refresh every live and
    // economic boundary only after client ownership, before authorizing cost.
    ensure_live_proof_context(process_clients.ethereum(), &context.job).await?;
    let quote = query_quote(config, context.clients, requester).await?;
    let nonce = context.clients.client.lock().await.get_nonce().await?;
    let started_at = unix_time()?;
    let deadline = started_at
        .checked_add(config.proof.request_timeout_seconds)
        .context("proof request deadline overflow")?;
    let stdin_uri = open_state(state)?
        .state
        .record(&key)?
        .context("swap has no local state")?
        .proof_stdin_uri
        .clone()
        .context("proof stdin artifact URI is missing")?;
    let expected_public_values_hash =
        SP1PublicValues::from(&context.job.expected_public_values).hash();
    let signed_request = one_shot
        .sign_proof_request(&OneShotProofRequest {
            nonce,
            version: SP1_CIRCUIT_VERSION,
            vk_hash: B256::from_str(CHAINJUMP_PROGRAM_VKEY)
                .context("parsing approved program vkey")?,
            stdin_uri: &stdin_uri,
            deadline,
            cycle_limit: CHAINJUMP_CYCLE_LIMIT,
            gas_limit: CHAINJUMP_PGU_LIMIT,
            minimum_auction_period: config.proof.minimum_auction_period_seconds,
            auctioneer: quote.auctioneer,
            executor: quote.executor,
            verifier: quote.verifier,
            treasury: quote.treasury,
            public_values_hash: &expected_public_values_hash,
            base_fee: quote.base_fee_wei,
            maximum_price_per_pgu: quote.configured_price_per_pgu_wei,
            domain: &quote.domain,
        })
        .await
        .context("signing one-shot SP1 proof request before durable precommit")?;
    let signed_request = format!("0x{}", hex::encode(signed_request.encode()));
    let attempt_number = {
        let mut store = open_state(state)?;
        store
            .state
            .ensure_shared_stage_turn(&key, SharedStage::Prover)?;
        ensure!(
            !store.state.swaps.iter().any(|(candidate_key, candidate)| {
                candidate_key != &key && candidate.proof_submission_pending
            }),
            "another swap acquired the proof requester"
        );
        let record = store.state.record_mut(&key)?;
        ensure!(
            proof_request_attempt_count(record) < MAX_PROOF_REQUEST_ATTEMPTS,
            "proof submission attempt limit reached"
        );
        ensure!(
            !record.proof_submission_pending,
            "the previous proof submission response is unresolved"
        );
        ensure!(
            record.proof_stdin_uri.as_deref() == Some(stdin_uri.as_str()),
            "proof stdin artifact changed while signing its request"
        );
        record
            .proof_submission_attempts
            .retain(|attempt| attempt.status != ProofSubmissionStatus::DefinitelyNotSent);
        record
            .proof_submission_attempts
            .push(ProofSubmissionAttempt {
                requester_nonce: nonce,
                started_at,
                deadline,
                base_fee_wei: quote.base_fee_wei,
                maximum_price_per_pgu_wei: quote.configured_price_per_pgu_wei,
                signed_request,
                status: ProofSubmissionStatus::Prepared,
                last_sent_at: None,
            });
        record.proof_submission_pending = true;
        if record.phase == PaymentPhase::WitnessBuilt {
            record.advance(PaymentPhase::ProofSubmitting)?;
        }
        let attempt_number = record.proof_submission_attempts.len();
        store.save()?;
        attempt_number
    };

    let request_id = invoke_pending_proof_request_once_with_client(
        config,
        state,
        swap_id,
        context,
        &mut one_shot,
    )
    .await
    .with_context(|| {
        format!(
            "one-shot proof attempt {}/{} has an unresolved response",
            attempt_number, MAX_PROOF_REQUEST_ATTEMPTS
        )
    })?;
    drop(one_shot);
    record_proof_request_response(state, swap_id, request_id)
}

async fn invoke_pending_proof_request_once(
    config: &Config,
    state: &StateStore,
    swap_id: [u8; 32],
    context: &NetworkProofContext<'_>,
) -> Result<B256> {
    // Queue for the shared network client before changing durable state. If
    // the signed window expires while another status/history call owns the
    // client, the attempt remains provably Prepared and does not consume a
    // paid-attempt slot.
    let mut one_shot = context.clients.one_shot.lock().await;
    invoke_pending_proof_request_once_with_client(config, state, swap_id, context, &mut one_shot)
        .await
}

async fn invoke_pending_proof_request_once_with_client(
    config: &Config,
    state: &StateStore,
    swap_id: [u8; 32],
    context: &NetworkProofContext<'_>,
    one_shot: &mut OneShotProofClient,
) -> Result<B256> {
    let key = format!("0x{}", hex::encode(swap_id));
    // This timestamp is deliberately sampled only after the client is owned.
    let now = unix_time()?;
    let (signed_request, attempt) = {
        let store = open_state(state)?;
        let record = store
            .state
            .record(&key)?
            .context("swap has no local state")?;
        ensure!(
            record.proof_submission_pending,
            "proof request invocation has no pending attempt"
        );
        let attempt = record
            .proof_submission_attempts
            .last()
            .cloned()
            .context("proof request invocation has no durable attempt")?;
        ensure!(
            matches!(
                attempt.status,
                ProofSubmissionStatus::Prepared | ProofSubmissionStatus::Ambiguous
            ),
            "proof request is not eligible for invocation"
        );
        ensure!(
            now >= attempt.started_at && now < attempt.deadline,
            "proof request invocation time is outside its durable window"
        );
        let encoded = hex::decode(attempt.signed_request.trim_start_matches("0x"))
            .context("decoding durable signed SP1 request bytes")?;
        let signed_request = SignedProofRequest::decode(&encoded)?;
        let stdin_uri = record
            .proof_stdin_uri
            .as_deref()
            .context("proof stdin artifact URI is missing")?;
        let public_values_hash = SP1PublicValues::from(&context.job.expected_public_values).hash();
        signed_request.ensure_recovery_binding(
            attempt.requester_nonce,
            SP1_CIRCUIT_VERSION,
            B256::from_str(CHAINJUMP_PROGRAM_VKEY).context("parsing approved program vkey")?,
            stdin_uri,
            attempt.deadline,
            CHAINJUMP_CYCLE_LIMIT,
            CHAINJUMP_PGU_LIMIT,
            config.proof.minimum_auction_period_seconds,
            &public_values_hash,
            attempt.base_fee_wei,
            attempt.maximum_price_per_pgu_wei,
        )?;
        (signed_request, attempt)
    };

    {
        let mut store = open_state(state)?;
        store
            .state
            .ensure_shared_stage_turn(&key, SharedStage::Prover)?;
        let current = store
            .state
            .record_mut(&key)?
            .proof_submission_attempts
            .last_mut()
            .context("proof request invocation lost its durable attempt")?;
        ensure!(
            current.requester_nonce == attempt.requester_nonce
                && current.deadline == attempt.deadline
                && matches!(
                    current.status,
                    ProofSubmissionStatus::Prepared | ProofSubmissionStatus::Ambiguous
                ),
            "proof request attempt changed before invocation"
        );
        current.status = ProofSubmissionStatus::Ambiguous;
        current.last_sent_at = Some(now);
        store.save()?;
    }

    one_shot
        .send_signed_proof_request_once(signed_request)
        .await
}

fn record_proof_request_response(
    state: &StateStore,
    swap_id: [u8; 32],
    request_id: B256,
) -> Result<()> {
    let key = format!("0x{}", hex::encode(swap_id));
    let mut store = open_state(state)?;
    let record = store.state.record_mut(&key)?;
    let attempt = record
        .proof_submission_attempts
        .last_mut()
        .context("proof response has no durable submission attempt")?;
    ensure!(
        attempt.status == ProofSubmissionStatus::Ambiguous,
        "proof response does not match an invoked attempt"
    );
    let requester_nonce = attempt.requester_nonce;
    let deadline = attempt.deadline;
    let created_at = unix_time()?.clamp(attempt.started_at, deadline.saturating_sub(1));
    attempt.status = ProofSubmissionStatus::Confirmed;
    merge_candidate(
        record,
        new_proof_candidate(request_id, requester_nonce, created_at, deadline),
    )?;
    record.proof_submission_pending = false;
    if record.phase == PaymentPhase::ProofSubmitting {
        record.advance(PaymentPhase::ProofRequested)?;
    }
    store.save()
}

async fn refresh_candidates(
    config: &Config,
    state: &StateStore,
    swap_id: [u8; 32],
    clients: &ProverClients,
) -> Result<bool> {
    let key = format!("0x{}", hex::encode(swap_id));
    let (attempts, stdin_uri, assigned_request_ids) = {
        let store = open_state(state)?;
        let record = store
            .state
            .record(&key)?
            .context("swap has no local state")?;
        if record.proof_submission_attempts.is_empty() {
            return Ok(false);
        }
        let needs_discovery = record.proof_submission_pending
            || record
                .proof_submission_attempts
                .iter()
                .any(|attempt| attempt.status == ProofSubmissionStatus::Ambiguous);
        if !needs_discovery {
            return Ok(false);
        }
        let assigned = store
            .state
            .swaps
            .iter()
            .filter(|(candidate_key, _)| *candidate_key != &key)
            .flat_map(|(_, candidate)| candidate.proof_request_candidates.iter())
            .filter_map(|candidate| B256::from_str(&candidate.request_id).ok())
            .map(|request_id| request_id.to_vec())
            .collect::<HashSet<_>>();
        (
            record.proof_submission_attempts.clone(),
            record
                .proof_stdin_uri
                .clone()
                .context("proof stdin artifact URI is missing")?,
            assigned,
        )
    };
    let recovered = discover_submitted_requests(
        config,
        clients,
        &stdin_uri,
        &attempts,
        &assigned_request_ids,
    )
    .await?;
    if recovered.is_empty() {
        return Ok(false);
    }

    let mut store = open_state(state)?;
    let record = store.state.record_mut(&key)?;
    let mut changed = false;
    for candidate in recovered {
        let requester_nonce = candidate.requester_nonce;
        let deadline = candidate.deadline;
        changed |= merge_candidate(record, candidate)?;
        let attempt = record
            .proof_submission_attempts
            .iter_mut()
            .find(|attempt| {
                attempt.requester_nonce == requester_nonce && attempt.deadline == deadline
            })
            .context("recovered proof request has no durable submission attempt")?;
        if attempt.status != ProofSubmissionStatus::Confirmed {
            attempt.status = ProofSubmissionStatus::Confirmed;
            changed = true;
        }
    }
    if record.proof_submission_pending
        && record
            .proof_submission_attempts
            .last()
            .is_some_and(|latest| latest.status == ProofSubmissionStatus::Confirmed)
    {
        record.proof_submission_pending = false;
        changed = true;
    }
    if record.phase == PaymentPhase::ProofSubmitting && !record.proof_request_candidates.is_empty()
    {
        record.advance(PaymentPhase::ProofRequested)?;
        changed = true;
    }
    if changed {
        store.save()?;
    }
    Ok(changed)
}

async fn discover_submitted_requests(
    config: &Config,
    clients: &ProverClients,
    stdin_uri: &str,
    attempts: &[ProofSubmissionAttempt],
    assigned_request_ids: &HashSet<Vec<u8>>,
) -> Result<Vec<ProofRequestCandidate>> {
    let now = unix_time()?;
    let started_at = attempts
        .iter()
        .map(|attempt| attempt.started_at)
        .min()
        .context("proof submission history is empty")?;
    let vk_hash = B256::from_str(CHAINJUMP_PROGRAM_VKEY)
        .context("parsing approved program vkey")?
        .to_vec();
    let mut requests = Vec::new();
    let mut page = 1u32;
    loop {
        let response = clients
            .client
            .lock()
            .await
            .get_filtered_proof_requests(
                Some(format!("sp1-{SP1_CIRCUIT_VERSION}")),
                None,
                None,
                None,
                Some(vk_hash.clone()),
                Some(clients.requester.to_vec()),
                None,
                Some(started_at.saturating_sub(PROOF_REQUEST_CLOCK_SKEW_SECONDS)),
                Some(now.saturating_add(PROOF_REQUEST_CLOCK_SKEW_SECONDS)),
                Some(100),
                Some(page),
                Some(ProofMode::Groth16 as i32),
                None,
                None,
                None,
                None,
            )
            .await
            .context("discovering proof requests after submission")?;
        let GetFilteredProofRequestsResponse::Auction(response) = response else {
            bail!("SP1 mainnet returned a non-auction request list");
        };
        let page_len = response.requests.len();
        requests.extend(response.requests);
        if page_len < 100 {
            break;
        }
        ensure!(
            page < MAX_SUBMISSION_HISTORY_PAGES,
            "SP1 proof history exceeds the bounded recovery scan"
        );
        page += 1;
    }
    let mut requests = requests
        .into_iter()
        .filter(|request| {
            !assigned_request_ids.contains(&request.request_id)
                && is_recovery_candidate(
                    config,
                    request,
                    clients.requester.as_slice(),
                    &vk_hash,
                    stdin_uri,
                    attempts,
                    now,
                )
        })
        .collect::<Vec<_>>();
    requests.sort_by_key(|request| {
        (
            request.fulfillment_status != FulfillmentStatus::Fulfilled as i32,
            request.created_at,
            request.request_id.clone(),
        )
    });

    let mut recovered = Vec::with_capacity(requests.len());
    let mut one_shot = clients.one_shot.lock().await;
    for request in requests {
        let request_id = B256::from_slice(&request.request_id);
        let Ok(nonce) = one_shot
            .transaction_nonce(&request.tx_hash, request_id, clients.requester)
            .await
        else {
            // A history/detail indexing race must not hide another fulfilled
            // duplicate or authorize a replacement. The untracked durable
            // attempt remains timely until its deadline and is retried later.
            continue;
        };
        let Some(attempt) = attempts.iter().find(|attempt| {
            matches!(
                attempt.status,
                ProofSubmissionStatus::Ambiguous | ProofSubmissionStatus::Confirmed
            ) && attempt.requester_nonce == nonce
                && request_matches_attempt(&request, attempt)
        }) else {
            continue;
        };
        recovered.push(new_proof_candidate(
            request_id,
            nonce,
            request.created_at,
            attempt.deadline,
        ));
    }
    Ok(recovered)
}

fn is_recovery_candidate(
    config: &Config,
    request: &NetworkProofRequest,
    requester: &[u8],
    vk_hash: &[u8],
    stdin_uri: &str,
    attempts: &[ProofSubmissionAttempt],
    now: u64,
) -> bool {
    request.request_id.len() == 32
        && request.tx_hash.len() == 32
        && request.requester == requester
        && request.vk_hash == vk_hash
        && request.version == format!("sp1-{SP1_CIRCUIT_VERSION}")
        && request.mode == ProofMode::Groth16 as i32
        && request.strategy == FulfillmentStrategy::Auction as i32
        && request.stdin_uri == stdin_uri
        && !request.stdin_private
        && request.cycle_limit == CHAINJUMP_CYCLE_LIMIT
        && request.gas_limit == CHAINJUMP_PGU_LIMIT
        && request.min_auction_period == config.proof.minimum_auction_period_seconds
        && request.created_at <= now.saturating_add(PROOF_REQUEST_CLOCK_SKEW_SECONDS)
        && attempts.iter().any(|attempt| {
            matches!(
                attempt.status,
                ProofSubmissionStatus::Ambiguous | ProofSubmissionStatus::Confirmed
            ) && request_matches_attempt(request, attempt)
        })
}

fn request_matches_attempt(
    request: &NetworkProofRequest,
    attempt: &ProofSubmissionAttempt,
) -> bool {
    let base_fee = attempt.base_fee_wei.to_string();
    let maximum_price = attempt.maximum_price_per_pgu_wei.to_string();
    proof_candidate_timing_is_valid(request.created_at, request.deadline)
        && request.created_at
            >= attempt
                .started_at
                .saturating_sub(PROOF_REQUEST_CLOCK_SKEW_SECONDS)
        && request.created_at <= attempt.deadline
        && request.deadline == attempt.deadline
        && request.base_fee.as_deref() == Some(base_fee.as_str())
        && request.max_price_per_pgu.as_deref() == Some(maximum_price.as_str())
}

fn new_proof_candidate(
    request_id: B256,
    requester_nonce: u64,
    created_at: u64,
    deadline: u64,
) -> ProofRequestCandidate {
    ProofRequestCandidate {
        request_id: format!("{request_id:#x}"),
        requester_nonce,
        created_at,
        deadline,
        locally_rejected: false,
        artifact_retry_count: 0,
        artifact_next_retry_at: None,
        malformed_artifact_sha256: None,
        malformed_artifact_observations: 0,
    }
}

fn merge_candidate(record: &mut SwapRecord, candidate: ProofRequestCandidate) -> Result<bool> {
    if let Some(existing) = record.proof_request_candidates.iter_mut().find(|existing| {
        existing
            .request_id
            .eq_ignore_ascii_case(&candidate.request_id)
    }) {
        let changed = existing.requester_nonce != candidate.requester_nonce
            || existing.created_at != candidate.created_at
            || existing.deadline != candidate.deadline;
        existing.requester_nonce = candidate.requester_nonce;
        existing.created_at = candidate.created_at;
        existing.deadline = candidate.deadline;
        return Ok(changed);
    }
    record.proof_request_candidates.push(candidate);
    Ok(true)
}

async fn resolve_pending_submission(
    config: &Config,
    state: &StateStore,
    swap_id: [u8; 32],
    context: &NetworkProofContext<'_>,
) -> Result<bool> {
    let key = format!("0x{}", hex::encode(swap_id));
    let latest = {
        let mut store = open_state(state)?;
        let (pending, latest, has_candidate) = {
            let record = store
                .state
                .record(&key)?
                .context("swap has no local state")?;
            let latest = record.proof_submission_attempts.last().cloned();
            let has_candidate = latest.as_ref().is_some_and(|latest| {
                record.proof_request_candidates.iter().any(|candidate| {
                    candidate.requester_nonce == latest.requester_nonce
                        && candidate.deadline == latest.deadline
                })
            });
            (record.proof_submission_pending, latest, has_candidate)
        };
        if !pending {
            return Ok(true);
        }
        let latest = latest.context("pending proof submission has no attempt")?;
        if has_candidate {
            let record = store.state.record_mut(&key)?;
            record
                .proof_submission_attempts
                .last_mut()
                .context("pending proof submission has no attempt")?
                .status = ProofSubmissionStatus::Confirmed;
            record.proof_submission_pending = false;
            store.save()?;
            return Ok(true);
        }
        latest.clone()
    };

    let now = unix_time()?;
    if latest.status == ProofSubmissionStatus::Prepared {
        if now >= latest.deadline {
            let mut store = open_state(state)?;
            let record = store.state.record_mut(&key)?;
            let current = record
                .proof_submission_attempts
                .last()
                .context("prepared proof submission has no attempt")?;
            ensure!(
                current.status == ProofSubmissionStatus::Prepared
                    && current.requester_nonce == latest.requester_nonce
                    && current.deadline == latest.deadline,
                "prepared proof attempt changed"
            );
            record
                .proof_submission_attempts
                .last_mut()
                .expect("checked prepared proof attempt")
                .status = ProofSubmissionStatus::DefinitelyNotSent;
            record.proof_submission_pending = false;
            store.save()?;
            return Ok(true);
        }
        let _irreversible = acquire_prover_operation().await;
        let request_id = invoke_pending_proof_request_once(config, state, swap_id, context).await?;
        record_proof_request_response(state, swap_id, request_id)?;
        return Ok(true);
    }
    ensure!(
        latest.status == ProofSubmissionStatus::Ambiguous,
        "pending proof submission is already confirmed"
    );

    let current_nonce = context.clients.client.lock().await.get_nonce().await?;
    match ambiguous_submission_action(&latest, current_nonce, now)? {
        AmbiguousSubmissionAction::ResolveTombstone => {
            let mut store = open_state(state)?;
            let record = store.state.record_mut(&key)?;
            ensure!(
                record.proof_submission_pending,
                "proof submission response was resolved concurrently"
            );
            let current = record
                .proof_submission_attempts
                .last()
                .context("pending proof submission has no attempt")?;
            ensure!(
                current.status == ProofSubmissionStatus::Ambiguous
                    && current.requester_nonce == latest.requester_nonce
                    && current.deadline == latest.deadline,
                "pending proof attempt changed"
            );
            // An advanced nonce lets the dedicated requester safely move on while
            // history catches up. An unchanged nonce never proves non-commitment;
            // at the request deadline the attempt remains an eligible tombstone
            // and conservatively consumes one of the three paid-attempt slots.
            record.proof_submission_pending = false;
            store.save()?;
            return Ok(true);
        }
        AmbiguousSubmissionAction::Wait => return Ok(false),
        AmbiguousSubmissionAction::ReplayExactRequest => {}
    }

    // The nonce is still available and history has no candidate. Reinvoke only
    // the exact signed bytes already durable for this attempt. Protocol nonce
    // uniqueness makes this idempotent even if the earlier handler commits
    // after the client lost its response.
    let _irreversible = acquire_prover_operation().await;
    let request_id = invoke_pending_proof_request_once(config, state, swap_id, context).await?;
    record_proof_request_response(state, swap_id, request_id)?;
    Ok(true)
}

fn ambiguous_submission_action(
    attempt: &ProofSubmissionAttempt,
    current_nonce: u64,
    now: u64,
) -> Result<AmbiguousSubmissionAction> {
    ensure!(
        attempt.status == ProofSubmissionStatus::Ambiguous,
        "pending proof submission is not ambiguous"
    );
    ensure!(
        current_nonce >= attempt.requester_nonce,
        "SP1 requester nonce moved backwards"
    );
    if current_nonce > attempt.requester_nonce || now >= attempt.deadline {
        return Ok(AmbiguousSubmissionAction::ResolveTombstone);
    }
    let replay_at = attempt
        .last_sent_at
        .context("ambiguous proof attempt omitted its invocation time")?
        .saturating_add(AMBIGUOUS_REQUEST_REPLAY_INTERVAL.as_secs());
    if now < replay_at {
        Ok(AmbiguousSubmissionAction::Wait)
    } else {
        Ok(AmbiguousSubmissionAction::ReplayExactRequest)
    }
}

/// Resolve the requester-nonce tombstone after a different candidate has
/// already supplied the proof used for settlement. No request is sent or
/// replayed from this path: a prepared attempt is retired as provably unsent,
/// while an invoked attempt continues reserving the requester until history,
/// nonce advancement, or its immutable request deadline resolves it.
pub(crate) async fn resolve_terminal_proof_submission(
    config: &Config,
    service: &Sp1ProofService,
    _process_clients: &ProcessClients,
    state: &StateStore,
    swap_id: [u8; 32],
) -> Result<bool> {
    let key = format!("0x{}", hex::encode(swap_id));
    let latest = {
        let store = open_state(state)?;
        let record = store
            .state
            .record(&key)?
            .context("terminal proof tombstone has no swap state")?;
        ensure!(
            matches!(record.phase, PaymentPhase::Settled | PaymentPhase::Expired),
            "proof tombstone cleanup requires a terminal swap"
        );
        if !record.proof_submission_pending {
            return Ok(true);
        }
        record
            .proof_submission_attempts
            .last()
            .cloned()
            .context("terminal proof tombstone has no durable attempt")?
    };

    if latest.status == ProofSubmissionStatus::Prepared {
        let mut store = open_state(state)?;
        let record = store.state.record_mut(&key)?;
        ensure!(
            record.proof_submission_pending,
            "terminal prepared proof tombstone was already resolved"
        );
        let current = record
            .proof_submission_attempts
            .last_mut()
            .context("terminal prepared proof tombstone disappeared")?;
        ensure!(
            current.status == ProofSubmissionStatus::Prepared
                && current.requester_nonce == latest.requester_nonce
                && current.deadline == latest.deadline,
            "terminal prepared proof tombstone changed"
        );
        current.status = ProofSubmissionStatus::DefinitelyNotSent;
        record.proof_submission_pending = false;
        store.save()?;
        return Ok(true);
    }
    ensure!(
        latest.status == ProofSubmissionStatus::Ambiguous,
        "terminal pending proof attempt is neither prepared nor ambiguous"
    );

    let now = unix_time()?;
    if now < latest.deadline {
        let clients = service.prover(config).await?;
        refresh_candidates(config, state, swap_id, clients).await?;
        if !open_state(state)?
            .state
            .record(&key)?
            .context("terminal proof tombstone disappeared during discovery")?
            .proof_submission_pending
        {
            return Ok(true);
        }

        let current_nonce = clients.client.lock().await.get_nonce().await?;
        ensure!(
            current_nonce >= latest.requester_nonce,
            "SP1 requester nonce moved backwards"
        );
        if current_nonce == latest.requester_nonce {
            return Ok(false);
        }
    }

    let mut store = open_state(state)?;
    let record = store.state.record_mut(&key)?;
    let current = record
        .proof_submission_attempts
        .last()
        .context("terminal ambiguous proof tombstone disappeared")?;
    ensure!(
        record.proof_submission_pending
            && current.status == ProofSubmissionStatus::Ambiguous
            && current.requester_nonce == latest.requester_nonce
            && current.deadline == latest.deadline,
        "terminal ambiguous proof tombstone changed"
    );
    // Once the nonce has advanced, no later handler can consume this nonce.
    // At the signed deadline the request is likewise no longer admissible.
    record.proof_submission_pending = false;
    store.save()?;
    Ok(true)
}

async fn poll_candidates(
    config: &Config,
    state: &StateStore,
    swap_id: [u8; 32],
    context: &NetworkProofContext<'_>,
    output_paths: ProofOutputPaths<'_>,
    orphan_final_examined: &mut bool,
) -> Result<(Option<B256>, CandidatePoll)> {
    let key = format!("0x{}", hex::encode(swap_id));
    let (candidates, attempts, settlement_deadline) = {
        let store = open_state(state)?;
        let record = store
            .state
            .record(&key)?
            .context("swap has no local state")?;
        (
            record.proof_request_candidates.clone(),
            record.proof_submission_attempts.clone(),
            record
                .intent_deadline_timestamp
                .context("proof state omitted settlement deadline")?,
        )
    };
    let mut poll = CandidatePoll::default();
    let now = unix_time()?;
    for attempt in &attempts {
        let tracked = candidates.iter().any(|candidate| {
            candidate.requester_nonce == attempt.requester_nonce
                && candidate.deadline == attempt.deadline
        });
        if attempt.status == ProofSubmissionStatus::Ambiguous
            && !tracked
            && now < settlement_deadline
        {
            poll.possible = true;
            if now < attempt.deadline {
                poll.timely = true;
                poll.schedule(now.saturating_add(2));
            } else {
                poll.schedule(now.saturating_add(ARTIFACT_SLOW_RETRY_SECONDS));
            }
        }
    }

    // A fulfilled response is copied to a deterministic request-specific file
    // before it is decoded. Prefer every such local copy to another network
    // read, and repeat all shape, public-value, vkey, Groth16, and route checks.
    let mut skip_network = HashSet::new();
    for candidate in &candidates {
        if candidate.locally_rejected || now >= settlement_deadline {
            continue;
        }
        if candidate
            .artifact_next_retry_at
            .is_some_and(|retry_at| now < retry_at)
        {
            continue;
        }
        let request_id =
            B256::from_str(&candidate.request_id).context("parsing proof request candidate ID")?;
        let recovery_path = output_paths.managed.downloaded_proof(request_id.into());
        let artifact = match read_local_artifact_bounded(&recovery_path)? {
            LocalArtifact::Missing => continue,
            LocalArtifact::Oversized => {
                remove_managed_artifact(&recovery_path, "oversized downloaded proof")?;
                eprintln!(
                    "warning: removed oversized local proof recovery artifact {}",
                    recovery_path.display()
                );
                continue;
            }
            LocalArtifact::Bytes(artifact) => artifact,
        };
        let proof = match decode_proof_artifact_bounded(artifact).await {
            Ok(proof) => proof,
            Err(error) => {
                if error
                    .downcast_ref::<DeterministicallyInvalidArtifact>()
                    .is_some()
                {
                    // This is the same already-observed response, not a second
                    // independent malformed observation. Discard it before
                    // retrying the network and do not advance the digest count.
                    remove_managed_artifact(&recovery_path, "malformed downloaded proof")?;
                }
                apply_candidate_artifact_retry(
                    &mut poll,
                    defer_candidate_artifact_retry(
                        state,
                        swap_id,
                        request_id,
                        now,
                        settlement_deadline,
                        None,
                    )?,
                    candidate.created_at < candidate.deadline,
                );
                skip_network.insert(request_id);
                continue;
            }
        };
        if let Some(evm_bytes) =
            locally_verify_candidate(context.clients, &proof, &context.job.expected_public_values)
                .await?
        {
            save_verified_candidate(state, swap_id, request_id, &proof, &evm_bytes, output_paths)?;
            remove_recovery_after_state_save(&recovery_path);
            return Ok((Some(request_id), poll));
        }
        remove_managed_artifact(&recovery_path, "locally invalid downloaded proof")?;
        reject_candidate(state, swap_id, request_id)?;
        skip_network.insert(request_id);
    }

    // Older versions could crash after atomically installing the final SDK
    // proof but before saving ProofReady. It has no request-id sidecar, so try
    // it once per drive invocation and associate a fully verified proof with
    // any still-eligible candidate for this same swap.
    if !*orphan_final_examined && now < settlement_deadline {
        if let Some(candidate) = candidates.iter().find(|candidate| {
            !candidate.locally_rejected
                && !candidate
                    .artifact_next_retry_at
                    .is_some_and(|retry_at| now < retry_at)
        }) {
            let request_id = B256::from_str(&candidate.request_id)
                .context("parsing proof request candidate ID")?;
            match read_local_artifact_bounded(output_paths.sdk)? {
                LocalArtifact::Missing => *orphan_final_examined = true,
                LocalArtifact::Oversized => {
                    *orphan_final_examined = true;
                    eprintln!(
                        "warning: ignoring oversized orphan SDK proof {}",
                        output_paths.sdk.display()
                    );
                }
                LocalArtifact::Bytes(artifact) => {
                    *orphan_final_examined = true;
                    match decode_saved_sdk_proof_bounded(artifact).await {
                        Ok(proof) => {
                            if let Some(evm_bytes) = locally_verify_candidate(
                                context.clients,
                                &proof,
                                &context.job.expected_public_values,
                            )
                            .await?
                            {
                                save_verified_candidate(
                                    state,
                                    swap_id,
                                    request_id,
                                    &proof,
                                    &evm_bytes,
                                    output_paths,
                                )?;
                                return Ok((Some(request_id), poll));
                            }
                            eprintln!(
                                "warning: ignoring orphan SDK proof that failed full local verification: {}",
                                output_paths.sdk.display()
                            );
                        }
                        Err(error)
                            if error
                                .downcast_ref::<DeterministicallyInvalidArtifact>()
                                .is_some() =>
                        {
                            eprintln!(
                                "warning: ignoring malformed orphan SDK proof {}: {error:#}",
                                output_paths.sdk.display()
                            );
                        }
                        Err(_error) => {
                            *orphan_final_examined = false;
                            apply_candidate_artifact_retry(
                                &mut poll,
                                defer_candidate_artifact_retry(
                                    state,
                                    swap_id,
                                    request_id,
                                    now,
                                    settlement_deadline,
                                    None,
                                )?,
                                candidate.created_at < candidate.deadline,
                            );
                            skip_network.insert(request_id);
                        }
                    }
                }
            }
        } else if candidates
            .iter()
            .all(|candidate| candidate.locally_rejected)
        {
            *orphan_final_examined = true;
        }
    }

    for candidate in candidates {
        if candidate.locally_rejected {
            continue;
        }
        if now >= settlement_deadline {
            continue;
        }
        if candidate
            .artifact_next_retry_at
            .is_some_and(|retry_at| now < retry_at)
        {
            let retry_at = candidate
                .artifact_next_retry_at
                .expect("checked retry timestamp");
            if retry_at < settlement_deadline {
                poll.possible = true;
                poll.timely |= candidate.created_at < candidate.deadline
                    && candidate.artifact_retry_count <= ARTIFACT_QUICK_RETRY_LIMIT;
                poll.schedule(retry_at);
            }
            continue;
        }
        let request_id =
            B256::from_str(&candidate.request_id).context("parsing proof request candidate ID")?;
        if skip_network.contains(&request_id) {
            continue;
        }
        let status_result = context
            .clients
            .one_shot
            .lock()
            .await
            .get_proof_request_status_bounded(request_id)
            .await;
        let (status, artifact) = match status_result {
            Ok(result) => result,
            Err(error) => {
                if let Some(invalid) = error.downcast_ref::<DeterministicallyInvalidArtifact>() {
                    apply_candidate_artifact_retry(
                        &mut poll,
                        defer_candidate_artifact_retry(
                            state,
                            swap_id,
                            request_id,
                            now,
                            settlement_deadline,
                            Some(invalid.digest()),
                        )?,
                        candidate.created_at < candidate.deadline,
                    );
                } else {
                    let _retryable = error.downcast_ref::<RetryableArtifactError>();
                    apply_candidate_artifact_retry(
                        &mut poll,
                        defer_candidate_artifact_retry(
                            state,
                            swap_id,
                            request_id,
                            now,
                            settlement_deadline,
                            None,
                        )?,
                        candidate.created_at < candidate.deadline,
                    );
                }
                continue;
            }
        };
        if status.deadline() != candidate.deadline {
            apply_candidate_artifact_retry(
                &mut poll,
                defer_candidate_artifact_retry(
                    state,
                    swap_id,
                    request_id,
                    now,
                    settlement_deadline,
                    None,
                )?,
                candidate.created_at < candidate.deadline,
            );
            continue;
        }
        let (Ok(fulfillment), Ok(execution)) = (
            FulfillmentStatus::try_from(status.fulfillment_status()),
            ExecutionStatus::try_from(status.execution_status()),
        ) else {
            apply_candidate_artifact_retry(
                &mut poll,
                defer_candidate_artifact_retry(
                    state,
                    swap_id,
                    request_id,
                    now,
                    settlement_deadline,
                    None,
                )?,
                candidate.created_at < candidate.deadline,
            );
            continue;
        };
        if fulfillment == FulfillmentStatus::Fulfilled {
            let Some(artifact) = artifact else {
                apply_candidate_artifact_retry(
                    &mut poll,
                    defer_candidate_artifact_retry(
                        state,
                        swap_id,
                        request_id,
                        now,
                        settlement_deadline,
                        None,
                    )?,
                    candidate.created_at < candidate.deadline,
                );
                continue;
            };
            let recovery_path = output_paths.managed.downloaded_proof(request_id.into());
            write_private_atomic(
                &recovery_path,
                &artifact,
                "downloaded SP1 proof recovery artifact",
            )?;
            let proof = match decode_proof_artifact_bounded(artifact).await {
                Ok(proof) => proof,
                Err(error) => {
                    let malformed_digest = error
                        .downcast_ref::<DeterministicallyInvalidArtifact>()
                        .map(|invalid| invalid.digest().to_owned());
                    if malformed_digest.is_some() {
                        // Do not leave a malformed response where restart
                        // recovery could mistake it for a fresh observation.
                        remove_managed_artifact(&recovery_path, "malformed downloaded proof")?;
                    }
                    apply_candidate_artifact_retry(
                        &mut poll,
                        defer_candidate_artifact_retry(
                            state,
                            swap_id,
                            request_id,
                            now,
                            settlement_deadline,
                            malformed_digest.as_deref(),
                        )?,
                        candidate.created_at < candidate.deadline,
                    );
                    continue;
                }
            };
            if let Some(evm_bytes) = locally_verify_candidate(
                context.clients,
                &proof,
                &context.job.expected_public_values,
            )
            .await?
            {
                save_verified_candidate(
                    state,
                    swap_id,
                    request_id,
                    &proof,
                    &evm_bytes,
                    output_paths,
                )?;
                remove_recovery_after_state_save(&recovery_path);
                return Ok((Some(request_id), poll));
            }
            remove_managed_artifact(&recovery_path, "locally invalid downloaded proof")?;
            reject_candidate(state, swap_id, request_id)?;
            continue;
        }

        clear_candidate_artifact_retry(state, swap_id, request_id)?;
        let terminal = matches!(
            fulfillment,
            FulfillmentStatus::Unfulfillable
                | FulfillmentStatus::Reverted
                | FulfillmentStatus::Expired
        ) || matches!(
            execution,
            ExecutionStatus::Unexecutable | ExecutionStatus::ValidationFailed
        );
        let before_deadline = candidate.created_at < candidate.deadline && now < candidate.deadline;
        if !terminal && before_deadline {
            poll.possible = true;
            poll.timely |= match fulfillment {
                FulfillmentStatus::Requested => {
                    now < candidate
                        .created_at
                        .saturating_add(config.proof.auction_timeout_seconds)
                }
                FulfillmentStatus::Assigned | FulfillmentStatus::UnspecifiedFulfillmentStatus => {
                    true
                }
                _ => false,
            };
            poll.schedule(now.saturating_add(2));
        }
    }
    Ok((None, poll))
}

enum LocalArtifact {
    Missing,
    Oversized,
    Bytes(Vec<u8>),
}

fn read_local_artifact_bounded(path: &Path) -> Result<LocalArtifact> {
    let file = match fs::File::open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            return Ok(LocalArtifact::Missing);
        }
        Err(error) => {
            return Err(error)
                .with_context(|| format!("opening local proof artifact {}", path.display()));
        }
    };
    let length = file
        .metadata()
        .with_context(|| format!("inspecting local proof artifact {}", path.display()))?
        .len();
    if length > MAX_PROOF_ARTIFACT_BYTES as u64 {
        return Ok(LocalArtifact::Oversized);
    }
    let mut bytes = Vec::with_capacity(length as usize);
    file.take(MAX_PROOF_ARTIFACT_BYTES as u64 + 1)
        .read_to_end(&mut bytes)
        .with_context(|| format!("reading local proof artifact {}", path.display()))?;
    if bytes.len() > MAX_PROOF_ARTIFACT_BYTES {
        return Ok(LocalArtifact::Oversized);
    }
    Ok(LocalArtifact::Bytes(bytes))
}

fn remove_managed_artifact(path: &Path, description: &str) -> Result<()> {
    let temporary = private_atomic_temporary_path(path)?;
    let mut removed = false;
    for candidate in [path, temporary.as_path()] {
        match fs::remove_file(candidate) {
            Ok(()) => removed = true,
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => {
                return Err(error)
                    .with_context(|| format!("removing {description} {}", candidate.display()));
            }
        }
    }
    if removed {
        let parent = path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        fs::File::open(parent)
            .with_context(|| format!("opening {description} directory {}", parent.display()))?
            .sync_all()
            .with_context(|| format!("syncing {description} directory {}", parent.display()))?;
    }
    Ok(())
}

fn remove_recovery_after_state_save(path: &Path) {
    if let Err(error) = remove_managed_artifact(path, "downloaded proof recovery artifact") {
        eprintln!(
            "warning: ProofReady is durable but its redundant recovery artifact could not be removed: {error:#}"
        );
    }
}

struct ArtifactRetry {
    timely: bool,
    possible: bool,
    next_retry_at: Option<u64>,
}

fn apply_candidate_artifact_retry(
    poll: &mut CandidatePoll,
    retry: ArtifactRetry,
    request_can_be_timely: bool,
) {
    poll.timely |= retry.timely && request_can_be_timely;
    poll.possible |= retry.possible;
    if let Some(next_retry_at) = retry.next_retry_at {
        poll.schedule(next_retry_at);
    }
}

fn defer_candidate_artifact_retry(
    state: &StateStore,
    swap_id: [u8; 32],
    request_id: B256,
    now: u64,
    settlement_deadline: u64,
    malformed_digest: Option<&str>,
) -> Result<ArtifactRetry> {
    let key = format!("0x{}", hex::encode(swap_id));
    let request_text = format!("{request_id:#x}");
    let mut store = open_state(state)?;
    let candidate = store
        .state
        .record_mut(&key)?
        .proof_request_candidates
        .iter_mut()
        .find(|candidate| candidate.request_id.eq_ignore_ascii_case(&request_text))
        .context("retryable proof artifact is absent from candidate history")?;
    if candidate.locally_rejected {
        return Ok(ArtifactRetry {
            timely: false,
            possible: false,
            next_retry_at: None,
        });
    }
    candidate.artifact_retry_count = candidate.artifact_retry_count.saturating_add(1);
    if let Some(digest) = malformed_digest {
        if candidate.malformed_artifact_sha256.as_deref() == Some(digest) {
            candidate.malformed_artifact_observations =
                candidate.malformed_artifact_observations.saturating_add(1);
        } else {
            candidate.malformed_artifact_sha256 = Some(digest.to_owned());
            candidate.malformed_artifact_observations = 1;
        }
        if candidate.malformed_artifact_observations >= 2 {
            candidate.locally_rejected = true;
            candidate.artifact_next_retry_at = None;
            store.save()?;
            return Ok(ArtifactRetry {
                timely: false,
                possible: false,
                next_retry_at: None,
            });
        }
    }

    let quick = candidate.artifact_retry_count <= ARTIFACT_QUICK_RETRY_LIMIT;
    let delay = if quick {
        2u64.saturating_pow(candidate.artifact_retry_count)
    } else {
        ARTIFACT_SLOW_RETRY_SECONDS
    };
    let next_retry_at = now.saturating_add(delay);
    candidate.artifact_next_retry_at = Some(next_retry_at);
    store.save()?;
    let possible = next_retry_at < settlement_deadline;
    Ok(ArtifactRetry {
        timely: quick && possible,
        possible,
        next_retry_at: possible.then_some(next_retry_at),
    })
}

fn clear_candidate_artifact_retry(
    state: &StateStore,
    swap_id: [u8; 32],
    request_id: B256,
) -> Result<()> {
    let key = format!("0x{}", hex::encode(swap_id));
    let request_text = format!("{request_id:#x}");
    let mut store = open_state(state)?;
    let candidate = store
        .state
        .record_mut(&key)?
        .proof_request_candidates
        .iter_mut()
        .find(|candidate| candidate.request_id.eq_ignore_ascii_case(&request_text))
        .context("proof artifact retry reset is absent from candidate history")?;
    if candidate.artifact_retry_count == 0
        && candidate.artifact_next_retry_at.is_none()
        && candidate.malformed_artifact_sha256.is_none()
        && candidate.malformed_artifact_observations == 0
    {
        return Ok(());
    }
    candidate.artifact_retry_count = 0;
    candidate.artifact_next_retry_at = None;
    candidate.malformed_artifact_sha256 = None;
    candidate.malformed_artifact_observations = 0;
    store.save()
}

fn proof_request_attempt_count(record: &SwapRecord) -> usize {
    record
        .proof_submission_attempts
        .iter()
        .filter(|attempt| {
            matches!(
                attempt.status,
                ProofSubmissionStatus::Ambiguous | ProofSubmissionStatus::Confirmed
            )
        })
        .count()
}

async fn locally_verify_candidate(
    clients: &ProverClients,
    proof: &SP1ProofWithPublicValues,
    expected_public_values: &[u8],
) -> Result<Option<Vec<u8>>> {
    if !matches!(&proof.proof, SP1Proof::Groth16(_))
        || proof.public_values.as_slice() != expected_public_values
    {
        return Ok(None);
    }
    let proving_key = clients.proving_key().await?;
    if clients
        .prover
        .lock()
        .await
        .verify(proof, proving_key.verifying_key(), None)
        .is_err()
    {
        return Ok(None);
    }
    let evm_bytes = proof.bytes();
    if !evm_bytes.starts_with(&SP1_GROTH16_SELECTOR) {
        return Ok(None);
    }
    Ok(Some(evm_bytes))
}

fn save_verified_candidate(
    state: &StateStore,
    swap_id: [u8; 32],
    request_id: B256,
    proof: &SP1ProofWithPublicValues,
    evm_bytes: &[u8],
    output_paths: ProofOutputPaths<'_>,
) -> Result<()> {
    save_sdk_proof(proof, output_paths.sdk)?;
    write_private_atomic(
        output_paths.evm,
        format!("0x{}\n", hex::encode(evm_bytes)).as_bytes(),
        "EVM proof",
    )?;

    let key = format!("0x{}", hex::encode(swap_id));
    let request_text = format!("{request_id:#x}");
    let mut store = open_state(state)?;
    let record = store.state.record_mut(&key)?;
    ensure!(
        record.proof_request_candidates.iter().any(|candidate| {
            !candidate.locally_rejected && candidate.request_id.eq_ignore_ascii_case(&request_text)
        }),
        "verified proof request is absent from candidate history"
    );
    // A different attempt may still have an ambiguous response. That durable
    // tombstone continues to reserve the requester nonce, but it cannot make
    // this independently verified candidate unsafe for settlement.
    reconcile_pending_submission_after_verified_candidate(record);
    record.proof_request_id = Some(request_text);
    record.sdk_proof_path = Some(output_paths.sdk.to_path_buf());
    record.evm_proof_path = Some(output_paths.evm.to_path_buf());
    record.advance(PaymentPhase::ProofReady)?;
    store.save()
}

fn reconcile_pending_submission_after_verified_candidate(record: &mut SwapRecord) {
    if !record.proof_submission_pending {
        return;
    }
    let Some(latest) = record.proof_submission_attempts.last_mut() else {
        return;
    };
    // A prepared request was provably never invoked and can be retired. An
    // ambiguous request remains a requester-nonce tombstone, but it does not
    // prevent an older candidate's independently verified proof from settling.
    if latest.status == ProofSubmissionStatus::Prepared {
        latest.status = ProofSubmissionStatus::DefinitelyNotSent;
        record.proof_submission_pending = false;
    }
}

fn reject_candidate(state: &StateStore, swap_id: [u8; 32], request_id: B256) -> Result<()> {
    let key = format!("0x{}", hex::encode(swap_id));
    let request_text = format!("{request_id:#x}");
    let mut store = open_state(state)?;
    let candidate = store
        .state
        .record_mut(&key)?
        .proof_request_candidates
        .iter_mut()
        .find(|candidate| candidate.request_id.eq_ignore_ascii_case(&request_text))
        .context("locally rejected proof is absent from candidate history")?;
    candidate.locally_rejected = true;
    candidate.artifact_next_retry_at = None;
    store.save()
}

fn unix_time() -> Result<u64> {
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .context("system clock is before the Unix epoch")?
        .as_secs())
}

/// Resume all durable candidates and use another bounded attempt only if none
/// can still produce a timely proof.
pub async fn resume(
    config: &Config,
    service: &Sp1ProofService,
    clients: &ProcessClients,
    state: &StateStore,
    swap_id: [u8; 32],
    sdk_proof_path: &Path,
    evm_proof_path: &Path,
) -> Result<B256> {
    let key = format!("0x{}", hex::encode(swap_id));
    let phase = open_state(state)?
        .state
        .record(&key)?
        .context("swap has no local state")?
        .phase;
    ensure!(
        matches!(
            phase,
            PaymentPhase::ProofSubmitting | PaymentPhase::ProofRequested
        ),
        "proof resume is allowed only while proof generation is pending"
    );
    drive_proof(
        config,
        service,
        clients,
        state,
        swap_id,
        sdk_proof_path,
        evm_proof_path,
    )
    .await
}

/// Manually add a request ID to automatic multi-candidate recovery. Local
/// public-values and proof verification remain mandatory.
pub fn adopt_request(state: &StateStore, swap_id: [u8; 32], request_id: B256) -> Result<()> {
    let key = format!("0x{}", hex::encode(swap_id));
    let mut store = open_state(state)?;
    let record = store.state.record_mut(&key)?;
    ensure!(
        matches!(
            record.phase,
            PaymentPhase::ProofSubmitting | PaymentPhase::ProofRequested
        ),
        "request adoption requires pending proof generation"
    );
    // An explicitly supplied request ID is operator evidence that the latest
    // invoked precommit created a request. A merely prepared request cannot be
    // adopted because it was provably never sent.
    let latest = record
        .proof_submission_attempts
        .last_mut()
        .context("request adoption has no durable proof attempt")?;
    ensure!(
        latest.status == ProofSubmissionStatus::Ambiguous,
        "request adoption requires an ambiguous invoked attempt"
    );
    latest.status = ProofSubmissionStatus::Confirmed;
    let latest = latest.clone();
    merge_candidate(
        record,
        new_proof_candidate(
            request_id,
            latest.requester_nonce,
            latest.started_at,
            latest.deadline,
        ),
    )?;
    record.proof_submission_pending = false;
    if record.phase == PaymentPhase::ProofSubmitting {
        record.advance(PaymentPhase::ProofRequested)?;
    }
    store.save()
}

fn load_job(
    state: &StateStore,
    swap_id: [u8; 32],
    minimum_phase: PaymentPhase,
) -> Result<ProofJob> {
    let key = format!("0x{}", hex::encode(swap_id));
    let store = open_state(state)?;
    let record = store
        .state
        .record(&key)?
        .context("swap has no local state")?;
    ensure!(
        record.phase >= minimum_phase,
        "swap has not reached the required proof phase"
    );
    let witness_path = record
        .witness_path
        .as_deref()
        .context("state omitted witness path")?;
    let witness = fs::read(witness_path)
        .with_context(|| format!("reading witness {}", witness_path.display()))?;
    let digest = hex::encode(Sha256::digest(&witness));
    ensure!(
        record.witness_sha256.as_deref() == Some(&digest),
        "witness digest does not match state"
    );
    let decoded = Witness::decode(&witness)
        .map_err(|error| anyhow::anyhow!("decoding canonical witness: {error:?}"))?;
    ensure!(
        decoded.statement.swap_id == swap_id,
        "witness belongs to another swap"
    );
    let txid = parse_bytes32(
        record
            .payment_txid
            .as_deref()
            .context("state omitted payment txid")?,
        "payment txid",
    )?;
    let statement = decoded.statement;
    let expected_public_values = PublicValues {
        statement: statement.clone(),
        txid,
    }
    .abi_encode();
    Ok(ProofJob {
        witness,
        expected_public_values,
        statement,
        txid,
    })
}

async fn ensure_live_proof_context(
    contract: &crate::ethereum::ChainjumpContract,
    job: &ProofJob,
) -> Result<()> {
    let live = contract.live_swap(job.statement.swap_id).await?;
    ensure!(
        live.best_solver == contract.signer_address()?,
        "configured Ethereum signer is no longer the awarded solver"
    );
    ensure!(
        live.recipient_address == job.statement.recipient_address,
        "live recipient differs from the proof witness"
    );
    ensure!(
        live.best_xmr_amount == job.statement.winning_xmr_amount
            && live.min_payment_height == job.statement.min_payment_height
            && live.randomx_difficulty == job.statement.randomx_difficulty,
        "live award terms differ from the proof witness"
    );
    ensure!(
        !contract.transaction_used(job.txid).await?,
        "payment txid was consumed before proof submission"
    );
    let clock = contract.latest_clock().await?;
    contract.ensure_fee_cap(&clock)?;
    let auction_end = u64::try_from(live.auction_end_timestamp)
        .context("auction timestamp does not fit host clock")?;
    ensure!(clock.timestamp >= auction_end, "award is not final yet");
    ensure_before_settlement_deadline(
        live.deadline_timestamp,
        clock.timestamp,
        "buy or recover a proof",
    )?;
    Ok(())
}

async fn query_quote(
    config: &Config,
    clients: &ProverClients,
    requester: String,
) -> Result<NetworkQuote> {
    let maximum_price_per_pgu_wei = config.proof.maximum_price_per_pgu_wei()?;
    let maximum_total_cost_wei = config.proof.maximum_total_cost_wei()?;
    let client = clients.client.lock().await;
    let balance = client
        .get_balance()
        .await
        .context("querying requester balance")?;
    let balance_wei = balance
        .to_string()
        .parse::<u128>()
        .context("requester balance does not fit u128")?;
    let market = client
        .get_market_price_per_pgu()
        .await
        .context("querying current PGU market price")?;
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .context("system clock is before the Unix epoch")?
        .as_secs();
    ensure!(
        market.as_of <= now.saturating_add(30),
        "SP1 market quote timestamp is implausibly far in the future"
    );
    ensure!(
        now.saturating_sub(market.as_of) <= config.proof.maximum_market_price_age_seconds,
        "SP1 market quote is stale"
    );
    ensure!(
        market.wei <= u128::from(maximum_price_per_pgu_wei),
        "current SP1 market price exceeds the configured cap"
    );
    let params = client
        .get_proof_request_params(sp1_sdk::SP1ProofMode::Groth16.into())
        .await
        .context("querying Groth16 request parameters")?;
    let ParamsResponse::Auction(params) = params else {
        bail!("SP1 mainnet did not return auction request parameters");
    };
    ensure!(
        params.domain.len() == crate::PROOF_REQUEST_DOMAIN_BYTES,
        "SP1 request domain is not 32 bytes"
    );
    ensure!(
        params.tick_size != 0,
        "SP1 network returned a zero price tick"
    );
    ensure!(
        maximum_price_per_pgu_wei.is_multiple_of(params.tick_size),
        "configured proof price cap is not aligned to the network tick"
    );
    let rpc_price = parse_u64(&params.max_price_per_pgu, "RPC max price per PGU")?;
    ensure!(
        maximum_price_per_pgu_wei >= rpc_price,
        "configured proof price cap is below the current RPC quote"
    );
    let base_fee = parse_u64(&params.base_fee, "Groth16 base fee")?;
    let maximum_cost = maximum_proof_request_cost(
        base_fee,
        maximum_price_per_pgu_wei,
        CHAINJUMP_PGU_LIMIT,
        maximum_total_cost_wei,
    )?;
    ensure!(
        balance_wei >= maximum_cost,
        "requester balance is below maximum proof cost"
    );
    let auctioneer = parse_network_address(&params.auctioneer, "auctioneer")?;
    let executor = parse_network_address(&params.executor, "executor")?;
    let verifier = parse_network_address(&params.verifier, "verifier")?;
    let treasury = parse_network_address(&params.treasury, "treasury")?;
    Ok(NetworkQuote {
        requester,
        balance_wei,
        market_price_per_pgu_wei: market.wei,
        market_price_as_of: market.as_of,
        base_fee_wei: base_fee,
        configured_price_per_pgu_wei: maximum_price_per_pgu_wei,
        pgu_limit: CHAINJUMP_PGU_LIMIT,
        maximum_cost_wei: maximum_cost,
        maximum_total_cost_cap_wei: config.proof.maximum_total_cost_wei()?,
        requester_balance_cushion_wei: config.proof.requester_balance_cushion_wei()?,
        auctioneer,
        executor,
        verifier,
        treasury,
        domain: params.domain,
    })
}

fn parse_network_address(value: &[u8], description: &str) -> Result<Address> {
    ensure!(
        value.len() == Address::len_bytes(),
        "SP1 {description} address is not 20 bytes"
    );
    Ok(Address::from_slice(value))
}

fn read_network_signer(config: &Config) -> Result<NetworkSigner> {
    let key = read_secret_file(&config.proof.requester_key_file)?;
    NetworkSigner::local(key.trim()).context("parsing SP1 requester private key")
}

fn load_approved_elf(path: &Path) -> Result<Vec<u8>> {
    let elf = fs::read(path).with_context(|| format!("reading guest ELF {}", path.display()))?;
    let digest = hex::encode(Sha256::digest(&elf));
    ensure!(
        digest == CHAINJUMP_ELF_SHA256,
        "guest ELF SHA-256 is not approved"
    );
    Ok(elf)
}

fn ensure_approved_vkey(vkey: &str) -> Result<()> {
    ensure!(
        vkey.eq_ignore_ascii_case(CHAINJUMP_PROGRAM_VKEY),
        "derived program vkey is not approved"
    );
    Ok(())
}

fn save_sdk_proof(proof: &SP1ProofWithPublicValues, path: &Path) -> Result<()> {
    let temporary = create_private_atomic_temporary(path, "SDK proof")?;
    proof
        .save(temporary.path())
        .with_context(|| format!("saving temporary SDK proof for {}", path.display()))?;
    install_private_atomic_temporary(temporary, path, "SDK proof")
}

fn open_state(state: &StateStore) -> Result<StateSession<'_>> {
    state.session()
}

fn parse_u64(value: &str, description: &str) -> Result<u64> {
    value
        .parse()
        .with_context(|| format!("parsing {description}: {value}"))
}

fn maximum_proof_request_cost(
    base_fee: u64,
    maximum_price_per_pgu: u64,
    pgu_limit: u64,
    maximum_total_cost: u128,
) -> Result<u128> {
    let cost = u128::from(base_fee)
        .checked_add(
            u128::from(maximum_price_per_pgu)
                .checked_mul(u128::from(pgu_limit))
                .context("proof request variable cost overflow")?,
        )
        .context("proof request cost overflow")?;
    ensure!(
        cost <= maximum_total_cost,
        "proof request cap exceeds configured maximum total cost"
    );
    Ok(cost)
}

fn install_crypto_provider() {
    let _ = rustls::crypto::ring::default_provider().install_default();
}

pub fn ensure_release_circuit_mode() -> Result<()> {
    let mode = std::env::var("SP1_CIRCUIT_MODE").ok();
    ensure_release_circuit_mode_value(mode.as_deref())
}

impl ProofService for Sp1ProofService {
    fn ensure_prebid_ready<'a>(&'a self, config: &'a Config) -> ProofFuture<'a, u128> {
        Box::pin(async move {
            Ok(crate::prover::ensure_prebid_ready(config, self)
                .await?
                .balance_wei)
        })
    }

    fn requester_balance<'a>(&'a self, config: &'a Config) -> ProofFuture<'a, u128> {
        Box::pin(async move { Ok(account(config, self).await?.balance_wei) })
    }

    fn advance_proof<'a>(
        &'a self,
        config: &'a Config,
        clients: &'a ProcessClients,
        state: &'a StateStore,
        swap_id: [u8; 32],
        sdk_proof_path: &'a Path,
        evm_proof_path: &'a Path,
    ) -> ProofFuture<'a, B256> {
        Box::pin(crate::prover::advance_proof(
            config,
            self,
            clients,
            state,
            swap_id,
            sdk_proof_path,
            evm_proof_path,
        ))
    }

    fn resolve_terminal_submission<'a>(
        &'a self,
        config: &'a Config,
        clients: &'a ProcessClients,
        state: &'a StateStore,
        swap_id: [u8; 32],
    ) -> ProofFuture<'a, bool> {
        Box::pin(resolve_terminal_proof_submission(
            config, self, clients, state, swap_id,
        ))
    }
}

fn ensure_release_circuit_mode_value(mode: Option<&str>) -> Result<()> {
    ensure!(
        mode != Some("dev"),
        "SP1_CIRCUIT_MODE=dev is forbidden in the production solver"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::{fs, str::FromStr as _};

    use alloy::primitives::{Address, B256};
    use prost::Message as _;
    use sp1_sdk::{
        SP1_CIRCUIT_VERSION,
        network::proto::auction_types::{
            FulfillmentStrategy, MessageFormat, ProofMode, ProofRequest, RequestProofRequest,
            RequestProofRequestBody, TransactionVariant,
        },
    };

    use super::{
        AmbiguousSubmissionAction, ArtifactRetry, CandidatePoll, LocalArtifact,
        MAX_PROOF_ARTIFACT_BYTES, ambiguous_submission_action, apply_candidate_artifact_retry,
        clear_candidate_artifact_retry, defer_candidate_artifact_retry, ensure_approved_vkey,
        ensure_release_circuit_mode_value, format_prove, format_prove_per_billion_pgu,
        is_recovery_candidate, load_approved_elf, maximum_proof_request_cost, merge_candidate,
        new_proof_candidate, proof_request_attempt_count, read_local_artifact_bounded,
        reconcile_pending_submission_after_verified_candidate,
    };
    use crate::{
        CHAINJUMP_CYCLE_LIMIT, CHAINJUMP_PGU_LIMIT, CHAINJUMP_PROGRAM_VKEY, Config,
        state::{
            PaymentPhase, ProofRequestCandidate, ProofSubmissionAttempt, ProofSubmissionStatus,
            StateStore, SwapRecord,
        },
    };

    const STDIN_URI: &str = "stdins/chainjump-test";

    fn config() -> Config {
        toml::from_str(include_str!("../../../config/example.toml")).unwrap()
    }

    #[test]
    fn formats_operator_facing_prove_units() {
        assert_eq!(format_prove(10_000_000_000_000_000_000), "10");
        assert_eq!(format_prove(1_250_000_000_000_000_000), "1.25");
        assert_eq!(format_prove_per_billion_pgu(1_000_000_000), "1");
        assert_eq!(format_prove_per_billion_pgu(1), "0.000000001");
        assert_eq!(
            format_prove_per_billion_pgu(u128::MAX),
            "340282366920938463463374607431.768211455"
        );
    }

    fn matching_attempt(config: &Config, started_at: u64) -> ProofSubmissionAttempt {
        ProofSubmissionAttempt {
            requester_nonce: 7,
            started_at,
            deadline: started_at + config.proof.request_timeout_seconds,
            base_fee_wei: 10,
            maximum_price_per_pgu_wei: config.proof.maximum_price_per_pgu_wei().unwrap(),
            signed_request: valid_signed_proof_request(STDIN_URI),
            status: ProofSubmissionStatus::Ambiguous,
            last_sent_at: Some(started_at),
        }
    }

    fn valid_signed_proof_request(stdin_uri: &str) -> String {
        let request = RequestProofRequest {
            format: MessageFormat::Binary.into(),
            signature: vec![0; 65],
            body: Some(RequestProofRequestBody {
                nonce: 7,
                vk_hash: vec![0; 32],
                version: format!("sp1-{SP1_CIRCUIT_VERSION}"),
                mode: ProofMode::Groth16.into(),
                strategy: FulfillmentStrategy::Auction.into(),
                stdin_uri: stdin_uri.into(),
                deadline: 2,
                cycle_limit: 1,
                gas_limit: 1,
                min_auction_period: 1,
                whitelist: Vec::new(),
                domain: vec![0; 32],
                auctioneer: vec![0; 20],
                executor: vec![0; 20],
                verifier: vec![0; 20],
                public_values_hash: Some(vec![0; 32]),
                base_fee: "0".into(),
                max_price_per_pgu: "1".into(),
                variant: TransactionVariant::RequestVariant.into(),
                treasury: vec![0; 20],
                stdin_private: false,
            }),
        };
        format!("0x{}", hex::encode(request.encode_to_vec()))
    }

    fn retry_state() -> (tempfile::TempDir, StateStore, [u8; 32], B256) {
        let config = config();
        let directory = tempfile::tempdir().unwrap();
        let state = StateStore::open(
            &directory.path().join("state.json"),
            &config.state_domain_for_signer(Address::repeat_byte(0x44)),
        )
        .unwrap();
        let swap_id = [0x11; 32];
        let request_id = B256::repeat_byte(0x22);
        let key = format!("{:#x}", B256::from(swap_id));
        let mut session = state.session().unwrap();
        let record = session.state.record_mut(&key).unwrap();
        record.phase = PaymentPhase::Expired;
        record.proof_stdin_uri = Some(STDIN_URI.into());
        record.proof_submission_attempts = vec![ProofSubmissionAttempt {
            requester_nonce: 7,
            started_at: 100,
            deadline: 2_000,
            base_fee_wei: 10,
            maximum_price_per_pgu_wei: 11,
            signed_request: valid_signed_proof_request(STDIN_URI),
            status: ProofSubmissionStatus::Confirmed,
            last_sent_at: Some(100),
        }];
        record.proof_request_candidates = vec![ProofRequestCandidate {
            request_id: format!("{request_id:#x}"),
            requester_nonce: 7,
            created_at: 100,
            deadline: 2_000,
            locally_rejected: false,
            artifact_retry_count: 0,
            artifact_next_retry_at: None,
            malformed_artifact_sha256: None,
            malformed_artifact_observations: 0,
        }];
        session.save().unwrap();
        drop(session);
        (directory, state, swap_id, request_id)
    }

    fn matching_request(
        config: &Config,
        requester: &[u8],
        attempt: &ProofSubmissionAttempt,
    ) -> ProofRequest {
        ProofRequest {
            request_id: vec![0x11; 32],
            tx_hash: vec![0x12; 32],
            vk_hash: B256::from_str(CHAINJUMP_PROGRAM_VKEY).unwrap().to_vec(),
            version: format!("sp1-{SP1_CIRCUIT_VERSION}"),
            mode: ProofMode::Groth16 as i32,
            strategy: FulfillmentStrategy::Auction as i32,
            stdin_uri: "stdins/chainjump-test".into(),
            deadline: attempt.deadline,
            cycle_limit: CHAINJUMP_CYCLE_LIMIT,
            requester: requester.to_vec(),
            created_at: attempt.started_at,
            gas_limit: CHAINJUMP_PGU_LIMIT,
            min_auction_period: config.proof.minimum_auction_period_seconds,
            base_fee: Some(attempt.base_fee_wei.to_string()),
            max_price_per_pgu: Some(attempt.maximum_price_per_pgu_wei.to_string()),
            ..Default::default()
        }
    }

    #[test]
    fn reviewed_elf_and_vkey_are_fail_closed() {
        assert!(
            load_approved_elf(std::path::Path::new(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/../../../chainjump/artifacts/chainjump-program"
            )))
            .is_ok()
        );
        assert!(load_approved_elf(std::path::Path::new("Cargo.toml")).is_err());
        assert!(ensure_approved_vkey(CHAINJUMP_PROGRAM_VKEY).is_ok());
        assert!(ensure_approved_vkey(&format!("0x{}", "00".repeat(32))).is_err());
    }

    #[test]
    fn interrupted_request_discovery_matches_every_paid_request_cap() {
        let config = config();
        let requester = [0x22; 20];
        let started_at = 1_800_000_000;
        let vk_hash = B256::from_str(CHAINJUMP_PROGRAM_VKEY).unwrap();
        let attempt = matching_attempt(&config, started_at);
        let mut request = matching_request(&config, &requester, &attempt);
        assert!(is_recovery_candidate(
            &config,
            &request,
            &requester,
            vk_hash.as_slice(),
            "stdins/chainjump-test",
            std::slice::from_ref(&attempt),
            started_at + 10,
        ));

        request.deadline += 1;
        assert!(!is_recovery_candidate(
            &config,
            &request,
            &requester,
            vk_hash.as_slice(),
            "stdins/chainjump-test",
            std::slice::from_ref(&attempt),
            started_at + 10,
        ));

        request.deadline = attempt.deadline;
        request.stdin_uri = "stdins/another-input".into();
        assert!(!is_recovery_candidate(
            &config,
            &request,
            &requester,
            vk_hash.as_slice(),
            "stdins/chainjump-test",
            std::slice::from_ref(&attempt),
            started_at + 10,
        ));
    }

    #[test]
    fn recovery_requires_exact_attempt_limits_status_and_clock_window() {
        let config = config();
        let requester = [0x22; 20];
        let started_at = 1_800_000_000;
        let vk_hash = B256::from_str(CHAINJUMP_PROGRAM_VKEY).unwrap();
        let mut attempt = matching_attempt(&config, started_at);
        let mut request = matching_request(&config, &requester, &attempt);

        request.created_at = started_at - crate::PROOF_REQUEST_CLOCK_SKEW_SECONDS;
        assert!(is_recovery_candidate(
            &config,
            &request,
            &requester,
            vk_hash.as_slice(),
            STDIN_URI,
            std::slice::from_ref(&attempt),
            started_at,
        ));
        request.created_at -= 1;
        assert!(!is_recovery_candidate(
            &config,
            &request,
            &requester,
            vk_hash.as_slice(),
            STDIN_URI,
            std::slice::from_ref(&attempt),
            started_at,
        ));

        request.created_at = attempt.deadline;
        assert!(is_recovery_candidate(
            &config,
            &request,
            &requester,
            vk_hash.as_slice(),
            STDIN_URI,
            std::slice::from_ref(&attempt),
            attempt.deadline,
        ));
        request.created_at = attempt.deadline + 1;
        assert!(!is_recovery_candidate(
            &config,
            &request,
            &requester,
            vk_hash.as_slice(),
            STDIN_URI,
            std::slice::from_ref(&attempt),
            attempt.deadline + 1,
        ));

        request.created_at = started_at;
        request.base_fee = Some((attempt.base_fee_wei + 1).to_string());
        assert!(!is_recovery_candidate(
            &config,
            &request,
            &requester,
            vk_hash.as_slice(),
            STDIN_URI,
            std::slice::from_ref(&attempt),
            started_at,
        ));
        request.base_fee = Some(attempt.base_fee_wei.to_string());
        request.max_price_per_pgu = Some((attempt.maximum_price_per_pgu_wei + 1).to_string());
        assert!(!is_recovery_candidate(
            &config,
            &request,
            &requester,
            vk_hash.as_slice(),
            STDIN_URI,
            std::slice::from_ref(&attempt),
            started_at,
        ));

        request.max_price_per_pgu = Some(attempt.maximum_price_per_pgu_wei.to_string());
        attempt.status = ProofSubmissionStatus::Prepared;
        assert!(!is_recovery_candidate(
            &config,
            &request,
            &requester,
            vk_hash.as_slice(),
            STDIN_URI,
            std::slice::from_ref(&attempt),
            started_at,
        ));
    }

    #[test]
    fn total_proof_cost_includes_the_validated_base_fee() {
        assert_eq!(maximum_proof_request_cost(10, 3, 4, 22).unwrap(), 22);
        assert!(maximum_proof_request_cost(11, 3, 4, 22).is_err());
        assert!(maximum_proof_request_cost(u64::MAX, u64::MAX, u64::MAX, u128::MAX).is_ok());
    }

    #[test]
    fn ambiguous_attempt_never_becomes_definitely_unsent_from_nonce_observation() {
        let attempt = ProofSubmissionAttempt {
            requester_nonce: 7,
            started_at: 100,
            deadline: 200,
            base_fee_wei: 1,
            maximum_price_per_pgu_wei: 1,
            signed_request: valid_signed_proof_request(STDIN_URI),
            status: ProofSubmissionStatus::Ambiguous,
            last_sent_at: Some(100),
        };
        assert_eq!(
            ambiguous_submission_action(&attempt, 7, 129).unwrap(),
            AmbiguousSubmissionAction::Wait
        );
        assert_eq!(
            ambiguous_submission_action(&attempt, 7, 130).unwrap(),
            AmbiguousSubmissionAction::ReplayExactRequest
        );
        assert_eq!(
            ambiguous_submission_action(&attempt, 8, 101).unwrap(),
            AmbiguousSubmissionAction::ResolveTombstone
        );
        assert_eq!(
            ambiguous_submission_action(&attempt, 7, 200).unwrap(),
            AmbiguousSubmissionAction::ResolveTombstone
        );
        assert!(ambiguous_submission_action(&attempt, 6, 101).is_err());
    }

    #[test]
    fn only_invoked_attempts_consume_the_three_paid_slots() {
        let mut record = SwapRecord::default();
        for status in [
            ProofSubmissionStatus::DefinitelyNotSent,
            ProofSubmissionStatus::Prepared,
            ProofSubmissionStatus::Ambiguous,
            ProofSubmissionStatus::Confirmed,
        ] {
            let mut attempt = matching_attempt(&config(), 100);
            attempt.status = status;
            attempt.last_sent_at = matches!(
                status,
                ProofSubmissionStatus::Ambiguous | ProofSubmissionStatus::Confirmed
            )
            .then_some(100);
            record.proof_submission_attempts.push(attempt);
        }
        assert_eq!(proof_request_attempt_count(&record), 2);
    }

    #[test]
    fn duplicate_request_ids_merge_independently_without_ambiguity_failure() {
        let mut record = SwapRecord::default();
        let first = new_proof_candidate(B256::repeat_byte(0x11), 7, 100, 200);
        let second = new_proof_candidate(B256::repeat_byte(0x22), 7, 101, 200);
        assert!(merge_candidate(&mut record, first).unwrap());
        assert!(merge_candidate(&mut record, second).unwrap());
        assert_eq!(record.proof_request_candidates.len(), 2);
        assert!(
            !merge_candidate(
                &mut record,
                new_proof_candidate(B256::repeat_byte(0x11), 7, 100, 200),
            )
            .unwrap()
        );
        assert_eq!(record.proof_request_candidates.len(), 2);
    }

    #[test]
    fn valid_older_candidate_can_advance_while_replacement_is_ambiguous() {
        let mut record = SwapRecord {
            proof_submission_pending: true,
            proof_submission_attempts: vec![ProofSubmissionAttempt {
                status: ProofSubmissionStatus::Ambiguous,
                ..matching_attempt(&config(), 100)
            }],
            ..SwapRecord::default()
        };
        reconcile_pending_submission_after_verified_candidate(&mut record);
        assert!(record.proof_submission_pending);
        assert_eq!(
            record.proof_submission_attempts[0].status,
            ProofSubmissionStatus::Ambiguous
        );

        record.proof_submission_attempts[0].status = ProofSubmissionStatus::Prepared;
        record.proof_submission_attempts[0].last_sent_at = None;
        reconcile_pending_submission_after_verified_candidate(&mut record);
        assert!(!record.proof_submission_pending);
        assert_eq!(
            record.proof_submission_attempts[0].status,
            ProofSubmissionStatus::DefinitelyNotSent
        );
    }

    #[test]
    fn artifact_failures_use_durable_quick_then_slow_backoff() {
        let (_directory, state, swap_id, request_id) = retry_state();
        for (now, expected, timely) in [
            (1_000, 1_002, true),
            (1_002, 1_006, true),
            (1_006, 1_014, true),
            (1_014, 1_044, false),
        ] {
            let retry =
                defer_candidate_artifact_retry(&state, swap_id, request_id, now, 2_000, None)
                    .unwrap();
            assert_eq!(retry.next_retry_at, Some(expected));
            assert_eq!(retry.timely, timely);
            assert!(retry.possible);
        }
        let session = state.session().unwrap();
        let candidate = &session
            .state
            .record(&format!("{:#x}", B256::from(swap_id)))
            .unwrap()
            .unwrap()
            .proof_request_candidates[0];
        assert_eq!(candidate.artifact_retry_count, 4);
        assert_eq!(candidate.artifact_next_retry_at, Some(1_044));
    }

    #[test]
    fn artifact_retry_never_schedules_work_at_or_after_settlement_deadline() {
        let (_directory, state, swap_id, request_id) = retry_state();
        let retry = defer_candidate_artifact_retry(&state, swap_id, request_id, 1_999, 2_000, None)
            .unwrap();
        assert!(!retry.timely);
        assert!(!retry.possible);
        assert!(retry.next_retry_at.is_none());
    }

    #[test]
    fn equality_timestamp_candidate_remains_possible_but_never_timely() {
        let retry = ArtifactRetry {
            timely: true,
            possible: true,
            next_retry_at: Some(123),
        };
        let mut poll = CandidatePoll::default();
        apply_candidate_artifact_retry(&mut poll, retry, false);
        assert!(!poll.timely);
        assert!(poll.possible);
        assert_eq!(poll.next_poll_at, Some(123));
    }

    #[test]
    fn local_recovery_artifacts_are_read_with_a_hard_byte_limit() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("candidate.network-proof");
        fs::write(&path, b"bounded").unwrap();
        let LocalArtifact::Bytes(bytes) = read_local_artifact_bounded(&path).unwrap() else {
            panic!("bounded artifact was not loaded")
        };
        assert_eq!(bytes, b"bounded");

        fs::File::create(&path)
            .unwrap()
            .set_len(MAX_PROOF_ARTIFACT_BYTES as u64 + 1)
            .unwrap();
        assert!(matches!(
            read_local_artifact_bounded(&path).unwrap(),
            LocalArtifact::Oversized
        ));
    }

    #[test]
    fn identical_malformed_body_is_rejected_only_on_second_observation() {
        let (_directory, state, swap_id, request_id) = retry_state();
        let digest = "ab".repeat(32);
        let first = defer_candidate_artifact_retry(
            &state,
            swap_id,
            request_id,
            1_000,
            2_000,
            Some(&digest),
        )
        .unwrap();
        assert!(first.possible);
        let session = state.session().unwrap();
        let key = format!("{:#x}", B256::from(swap_id));
        let candidate = &session
            .state
            .record(&key)
            .unwrap()
            .unwrap()
            .proof_request_candidates[0];
        assert!(!candidate.locally_rejected);
        assert_eq!(candidate.malformed_artifact_observations, 1);
        drop(session);

        let second = defer_candidate_artifact_retry(
            &state,
            swap_id,
            request_id,
            1_002,
            2_000,
            Some(&digest),
        )
        .unwrap();
        assert!(!second.possible);
        let session = state.session().unwrap();
        let candidate = &session
            .state
            .record(&key)
            .unwrap()
            .unwrap()
            .proof_request_candidates[0];
        assert!(candidate.locally_rejected);
        assert_eq!(candidate.malformed_artifact_observations, 2);
        assert!(candidate.artifact_next_retry_at.is_none());
    }

    #[test]
    fn changed_malformed_body_digest_gets_its_own_confirmation() {
        let (_directory, state, swap_id, request_id) = retry_state();
        defer_candidate_artifact_retry(
            &state,
            swap_id,
            request_id,
            1_000,
            2_000,
            Some(&"ab".repeat(32)),
        )
        .unwrap();
        defer_candidate_artifact_retry(
            &state,
            swap_id,
            request_id,
            1_002,
            2_000,
            Some(&"cd".repeat(32)),
        )
        .unwrap();
        let session = state.session().unwrap();
        let candidate = &session
            .state
            .record(&format!("{:#x}", B256::from(swap_id)))
            .unwrap()
            .unwrap()
            .proof_request_candidates[0];
        let expected_digest = "cd".repeat(32);
        assert!(!candidate.locally_rejected);
        assert_eq!(
            candidate.malformed_artifact_sha256.as_deref(),
            Some(expected_digest.as_str())
        );
        assert_eq!(candidate.malformed_artifact_observations, 1);
    }

    #[test]
    fn successful_status_clears_durable_artifact_retry_state() {
        let (_directory, state, swap_id, request_id) = retry_state();
        defer_candidate_artifact_retry(
            &state,
            swap_id,
            request_id,
            1_000,
            2_000,
            Some(&"ab".repeat(32)),
        )
        .unwrap();
        clear_candidate_artifact_retry(&state, swap_id, request_id).unwrap();
        let session = state.session().unwrap();
        let candidate = &session
            .state
            .record(&format!("{:#x}", B256::from(swap_id)))
            .unwrap()
            .unwrap()
            .proof_request_candidates[0];
        assert_eq!(candidate.artifact_retry_count, 0);
        assert!(candidate.artifact_next_retry_at.is_none());
        assert!(candidate.malformed_artifact_sha256.is_none());
        assert_eq!(candidate.malformed_artifact_observations, 0);
    }

    #[test]
    fn production_mode_rejects_only_explicit_development_circuit_mode() {
        ensure_release_circuit_mode_value(None).unwrap();
        ensure_release_circuit_mode_value(Some("release")).unwrap();
        assert!(ensure_release_circuit_mode_value(Some("dev")).is_err());
    }
}
