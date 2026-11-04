//! Paid SP1 network proof orchestration used by the state-driven solver.

use std::{
    collections::HashSet,
    fs,
    future::Future,
    io::{self, Read as _},
    path::Path,
    str::FromStr as _,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use alloy::primitives::{Address, B256};
use anyhow::{Context, Result, bail, ensure};
use chainjump_protocol::{PublicValues, Statement, Witness};
use sha2::{Digest as _, Sha256};
use sp1_sdk::{
    Elf, NetworkProver, Prover as _, ProvingKey as _, SP1_CIRCUIT_VERSION, SP1Proof,
    SP1ProofWithPublicValues, SP1ProvingKey, SP1PublicValues, SP1Stdin, SP1VerifyingKey,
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
    CHAINJUMP_CYCLE_LIMIT, CHAINJUMP_ELF_SHA256, CHAINJUMP_EVM_PROGRAM_VKEY,
    CHAINJUMP_NETWORK_VK_HASH, CHAINJUMP_PGU_LIMIT, Config, MAX_PROOF_REQUEST_ATTEMPTS,
    PROOF_REQUEST_CLOCK_SKEW_SECONDS, SP1_GROTH16_SELECTOR,
    artifacts::{
        ArtifactPaths, create_private_atomic_temporary, install_private_atomic_temporary,
        private_atomic_temporary_path, write_private_atomic,
    },
    clients::ProcessClients,
    config::{PGU_PER_PROOF_PRICE_UNIT, PROVE_WEI_PER_PROVE, read_secret_file},
    operation::acquire_prover_operation,
    program_key,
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
use chainjump_solver::{ProofService, logging::render_error, proof::ProofFuture};

const AMBIGUOUS_REQUEST_REPLAY_INTERVAL: Duration = Duration::from_secs(30);
const MAX_SUBMISSION_HISTORY_PAGES: u32 = 100;
const ARTIFACT_QUICK_RETRY_LIMIT: u32 = 3;
const ARTIFACT_SLOW_RETRY_SECONDS: u64 = 30;
const PREVIOUS_RELEASE_CYCLE_LIMIT: u64 = 6_500_000_000;
const PREVIOUS_RELEASE_PGU_LIMIT: u64 = 8_000_000_000;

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
    output_key: [u8; 32],
}

#[derive(Clone, Copy)]
struct ProofOutputPaths<'a> {
    sdk: &'a Path,
    evm: &'a Path,
    managed: &'a ArtifactPaths,
}

/// Process-owned SP1 client set implementing the core proof boundary.
pub struct Sp1ProofService {
    verifying_key: SP1VerifyingKey,
    clients: OnceCell<ProverClients>,
}

impl Sp1ProofService {
    /// Construct the adapter without contacting the network.
    pub fn new() -> Result<Self> {
        let started = Instant::now();
        ensure_release_circuit_mode()?;
        let verifying_key = program_key::load()?;
        tracing::info!(
            event = "sp1_program_key_loaded",
            circuit.version = SP1_CIRCUIT_VERSION,
            circuit.evm_vkey = CHAINJUMP_EVM_PROGRAM_VKEY,
            network.vk_hash = CHAINJUMP_NETWORK_VK_HASH,
            program_key.sha256 = program_key::PROGRAM_KEY_SHA256,
            elapsed_us = started.elapsed().as_micros(),
            "loaded and validated embedded SP1 program key; network clients remain lazy"
        );
        Ok(Self {
            verifying_key,
            clients: OnceCell::new(),
        })
    }

    async fn prover(&self, config: &Config) -> Result<&ProverClients> {
        self.clients
            .get_or_try_init(|| ProverClients::new(config, &self.verifying_key))
            .await
    }
}

struct ProverClients {
    requester: Address,
    client: Mutex<NetworkClient>,
    one_shot: Mutex<OneShotProofClient>,
    prover: Mutex<NetworkProver>,
    proving_key: SP1ProvingKey,
    registered_program: OnceCell<()>,
}

impl ProverClients {
    async fn new(config: &Config, verifying_key: &SP1VerifyingKey) -> Result<Self> {
        let started = Instant::now();
        ensure_release_circuit_mode()?;
        install_crypto_provider();
        let elf = load_approved_elf(&config.proof.elf_path)?;
        let signer = read_network_signer(config)?;
        let requester = signer.address();
        tracing::info!(
            event = "sp1_clients_initializing",
            requester = %requester,
            provider.host = config
                .proof
                .network_rpc_url
                .host_str()
                .unwrap_or("unknown"),
            circuit.version = SP1_CIRCUIT_VERSION,
            circuit.evm_vkey = CHAINJUMP_EVM_PROGRAM_VKEY,
            network.vk_hash = CHAINJUMP_NETWORK_VK_HASH,
            elf.path = %config.proof.elf_path.display(),
            elf.bytes = elf.len(),
            elf.sha256 = %hex::encode(Sha256::digest(&elf)),
            "initializing SP1 clients with reviewed circuit and dedicated requester"
        );
        // Network proving needs only the full verifying key and its matching ELF.
        // Derivation belongs to the offline release generator, never a live bid.
        let proving_key = SP1ProvingKey::new(verifying_key.clone(), Elf::from(elf));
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
        let clients = Self {
            requester,
            client: Mutex::new(client),
            one_shot: Mutex::new(one_shot),
            prover: Mutex::new(prover),
            proving_key,
            registered_program: OnceCell::new(),
        };
        tracing::info!(
            event = "sp1_clients_initialized",
            requester = %clients.requester,
            elapsed_ms = started.elapsed().as_millis(),
            "initialized SP1 mainnet clients"
        );
        Ok(clients)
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
) -> Result<B256> {
    let started = Instant::now();
    let key = format!("0x{}", hex::encode(swap_id));
    let artifacts = ArtifactPaths::new(config, swap_id);
    let phase = {
        let store = open_state(state)?;
        store
            .state
            .record(&key)?
            .context("swap has no local state")?
            .phase
    };
    tracing::info!(
        event = "sp1_proof_advance_started",
        swap_id = key,
        phase = ?phase,
        sdk_proof_path = %artifacts.sdk_proof.display(),
        evm_proof_path = %artifacts.evm_proof.display(),
        "advancing crash-recoverable SP1 proof workflow"
    );
    let request_id = match phase {
        PaymentPhase::WitnessBuilt => submit(config, service, clients, state, swap_id).await,
        PaymentPhase::ProofSubmitting | PaymentPhase::ProofRequested => {
            resume(config, service, clients, state, swap_id).await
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
    }?;
    tracing::info!(
        event = "sp1_proof_advance_completed",
        swap_id = key,
        request.id = %request_id,
        elapsed_ms = started.elapsed().as_millis(),
        "SP1 proof is locally verified and durably ready"
    );
    Ok(request_id)
}

/// Read-only account and request-cap check.
pub async fn account(config: &Config, service: &Sp1ProofService) -> Result<NetworkQuote> {
    tracing::debug!(
        event = "sp1_account_query_started",
        "querying SP1 requester capacity"
    );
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
    let started = Instant::now();
    tracing::debug!(
        event = "sp1_prebid_readiness_started",
        "checking SP1 program registration, price, and requester balance"
    );
    let prover = service.prover(config).await?;
    ensure_program_registered(prover).await?;
    let quote = query_quote(config, prover, format!("{:#x}", prover.requester)).await?;
    tracing::info!(
        event = "sp1_prebid_readiness_completed",
        requester = %quote.requester,
        balance.wei = quote.balance_wei,
        maximum_total_cost_cap.wei = quote.maximum_total_cost_cap_wei,
        elapsed_ms = started.elapsed().as_millis(),
        "SP1 paid-prover readiness passed"
    );
    Ok(quote)
}

/// Start proof generation from `witness_built` and drive it through local
/// verification. Every paid RPC is precommitted to durable state.
pub async fn submit(
    config: &Config,
    service: &Sp1ProofService,
    clients: &ProcessClients,
    state: &StateStore,
    swap_id: [u8; 32],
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
    drive_proof(config, service, clients, state, swap_id).await
}

async fn ensure_context_program_registered(context: &NetworkProofContext<'_>) -> Result<()> {
    ensure_program_registered(context.clients).await
}

async fn ensure_program_registered(clients: &ProverClients) -> Result<()> {
    register_program_once(&clients.registered_program, || {
        confirm_program_registration(clients)
    })
    .await
}

// Registration is for the immutable reviewed program, not a quote or funding
// decision. Share only a completed success; failures and cancellation must leave
// the next candidate free to retry. A process restart checks registration anew.
async fn register_program_once<F, Fut>(registered: &OnceCell<()>, register: F) -> Result<()>
where
    F: FnOnce() -> Fut,
    Fut: Future<Output = Result<()>>,
{
    registered.get_or_try_init(register).await?;
    Ok(())
}

async fn confirm_program_registration(clients: &ProverClients) -> Result<()> {
    let started = Instant::now();
    tracing::debug!(
        event = "sp1_program_registration_started",
        circuit.evm_vkey = CHAINJUMP_EVM_PROGRAM_VKEY,
        network.vk_hash = CHAINJUMP_NETWORK_VK_HASH,
        "idempotently registering reviewed SP1 program"
    );
    let proving_key = &clients.proving_key;
    let expected = approved_network_vk_hash()?;
    let registered = {
        let prover = clients.prover.lock().await;
        prover
            .register_program(proving_key.verifying_key(), proving_key.elf())
            .await
            .context("registering the reviewed Chainjump program")?
    };
    ensure!(
        registered == expected,
        "SP1 registered an unexpected network program hash"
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
    tracing::debug!(
        event = "sp1_program_registration_confirmed",
        network.vk_hash = %registered,
        elapsed_ms = started.elapsed().as_millis(),
        "reviewed SP1 program registration is visible"
    );
    Ok(())
}

fn network_proof_context<'a>(
    clients: &'a ProverClients,
    state: &StateStore,
    swap_id: [u8; 32],
) -> Result<NetworkProofContext<'a>> {
    let job = load_job(state, swap_id, PaymentPhase::WitnessBuilt)?;
    tracing::debug!(
        event = "sp1_proof_context_loaded",
        swap_id = %B256::from(swap_id),
        witness.bytes = job.witness.len(),
        public_values.bytes = job.expected_public_values.len(),
        payment.txid = %B256::from(job.txid),
        "loaded durable proof context without logging witness contents"
    );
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
) -> Result<B256> {
    let started = Instant::now();
    let key = format!("0x{}", hex::encode(swap_id));
    let managed_artifacts = ArtifactPaths::new(config, swap_id);
    {
        let store = open_state(state)?;
        managed_artifacts.ensure_available_for_swap(config, &store.state.swaps, swap_id)?;
    }
    let context = network_proof_context(service.prover(config).await?, state, swap_id)?;
    ensure_context_program_registered(&context).await?;
    ensure_stdin_uri(state, swap_id, &context).await?;
    let output_paths = ProofOutputPaths {
        sdk: &managed_artifacts.sdk_proof,
        evm: &managed_artifacts.evm_proof,
        managed: &managed_artifacts,
    };
    let mut orphan_final_examined = false;
    let mut iteration = 0u64;
    tracing::info!(
        event = "sp1_proof_drive_started",
        swap_id = key,
        maximum_attempts = MAX_PROOF_REQUEST_ATTEMPTS,
        "driving paid proof requests through local verification"
    );

    loop {
        iteration = iteration.saturating_add(1);
        tracing::debug!(
            event = "sp1_proof_drive_iteration",
            swap_id = key,
            iteration,
            elapsed_ms = started.elapsed().as_millis(),
            "evaluating proof candidates and submission recovery"
        );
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
            tracing::info!(
                event = "sp1_proof_drive_completed",
                swap_id = key,
                request.id = %request_id,
                iterations = iteration,
                elapsed_ms = started.elapsed().as_millis(),
                "obtained locally verified SP1 proof"
            );
            return Ok(request_id);
        }
        if refresh_candidates(config, state, swap_id, context.clients).await? {
            // Newly discovered candidates must be polled before replaying or
            // allocating any request.
            continue;
        }
        if !resolve_pending_submission(config, state, swap_id, &context).await? {
            tracing::debug!(
                event = "sp1_proof_drive_waiting",
                swap_id = key,
                reason = "ambiguous_submission",
                delay_seconds = 2,
                "waiting before retrying proof submission recovery"
            );
            sleep(Duration::from_secs(2)).await;
            continue;
        }
        if poll.timely {
            let delay = poll.delay(unix_time()?);
            tracing::debug!(
                event = "sp1_proof_drive_waiting",
                swap_id = key,
                reason = "timely_candidate",
                delay_seconds = delay.as_secs(),
                "waiting for timely proof candidate"
            );
            sleep(delay).await;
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
            tracing::info!(
                event = "sp1_proof_attempt_allocation_selected",
                swap_id = key,
                completed_attempts = attempts,
                maximum_attempts = MAX_PROOF_REQUEST_ATTEMPTS,
                "allocating another bounded paid proof attempt"
            );
            request_new_proof_attempt(config, process_clients, state, swap_id, &context).await?;
            sleep(Duration::from_secs(2)).await;
            continue;
        }
        if poll.possible {
            let delay = poll.delay(unix_time()?);
            tracing::debug!(
                event = "sp1_proof_drive_waiting",
                swap_id = key,
                reason = "possible_candidate",
                delay_seconds = delay.as_secs(),
                "waiting for remaining possible proof candidate"
            );
            sleep(delay).await;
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
        tracing::debug!(
            event = "sp1_stdin_uri_cache_hit",
            swap_id = key,
            "using already durable SP1 stdin artifact reference without logging it"
        );
        return Ok(());
    }

    tracing::info!(
        event = "sp1_stdin_preparation_started",
        swap_id = key,
        witness.bytes = context.job.witness.len(),
        "preparing private witness stdin for SP1 upload"
    );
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
        tracing::info!(
            event = "sp1_stdin_uri_persisted",
            swap_id = key,
            "durably stored SP1 stdin artifact reference without logging it"
        );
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
    let started = Instant::now();
    let _irreversible = acquire_prover_operation().await;
    let key = format!("0x{}", hex::encode(swap_id));
    tracing::info!(
        event = "sp1_proof_attempt_started",
        swap_id = key,
        maximum_attempts = MAX_PROOF_REQUEST_ATTEMPTS,
        "starting new bounded paid SP1 proof attempt"
    );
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
    tracing::debug!(
        event = "sp1_proof_attempt_window_selected",
        swap_id = key,
        requester_nonce = nonce,
        request.started_at = started_at,
        request.deadline = deadline,
        request.window_seconds = config.proof.request_timeout_seconds,
        base_fee.wei = quote.base_fee_wei,
        maximum_price_per_pgu.wei = quote.configured_price_per_pgu_wei,
        maximum_cost.wei = quote.maximum_cost_wei,
        "selected live requester nonce, price, and immutable request window"
    );
    let stdin_uri = open_state(state)?
        .state
        .record(&key)?
        .context("swap has no local state")?
        .proof_stdin_uri
        .clone()
        .context("proof stdin artifact URI is missing")?;
    let expected_public_values_hash =
        SP1PublicValues::from(&context.job.expected_public_values).hash();
    let prover_whitelist = config.proof.prover_whitelist_addresses()?;
    let signed_request = one_shot
        .sign_proof_request(&OneShotProofRequest {
            nonce,
            version: SP1_CIRCUIT_VERSION,
            vk_hash: approved_network_vk_hash()?,
            stdin_uri: &stdin_uri,
            deadline,
            cycle_limit: CHAINJUMP_CYCLE_LIMIT,
            gas_limit: CHAINJUMP_PGU_LIMIT,
            minimum_auction_period: config.proof.minimum_auction_period_seconds,
            whitelist: &prover_whitelist,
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
    tracing::warn!(
        event = "sp1_proof_attempt_precommitted",
        swap_id = key,
        attempt_number,
        maximum_attempts = MAX_PROOF_REQUEST_ATTEMPTS,
        requester_nonce = nonce,
        request.deadline = deadline,
        "durably precommitted exact paid request before network invocation"
    );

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
    record_proof_request_response(state, swap_id, request_id)?;
    tracing::info!(
        event = "sp1_proof_attempt_completed",
        swap_id = key,
        attempt_number,
        requester_nonce = nonce,
        request.id = %request_id,
        elapsed_ms = started.elapsed().as_millis(),
        "recorded paid SP1 proof request response"
    );
    Ok(())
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
        let (cycle_limit, gas_limit) = signed_request.execution_limits()?;
        ensure!(
            proof_request_limits_are_recoverable(cycle_limit, gas_limit),
            "durable signed SP1 request uses unsupported release resource limits"
        );
        let stdin_uri = record
            .proof_stdin_uri
            .as_deref()
            .context("proof stdin artifact URI is missing")?;
        let public_values_hash = SP1PublicValues::from(&context.job.expected_public_values).hash();
        signed_request.ensure_recovery_binding(
            attempt.requester_nonce,
            SP1_CIRCUIT_VERSION,
            approved_network_vk_hash()?,
            stdin_uri,
            attempt.deadline,
            cycle_limit,
            gas_limit,
            config.proof.minimum_auction_period_seconds,
            &public_values_hash,
            attempt.base_fee_wei,
            attempt.maximum_price_per_pgu_wei,
        )?;
        (signed_request, attempt)
    };
    tracing::debug!(
        event = "sp1_proof_request_recovery_binding_validated",
        swap_id = key,
        requester_nonce = attempt.requester_nonce,
        request.deadline = attempt.deadline,
        previous_status = ?attempt.status,
        invocation_timestamp = now,
        "validated durable exact request against current proof context"
    );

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
    tracing::warn!(
        event = "sp1_proof_request_ambiguity_marker_persisted",
        swap_id = key,
        requester_nonce = attempt.requester_nonce,
        request.deadline = attempt.deadline,
        invocation_timestamp = now,
        "persisted ambiguous marker before invoking exact SP1 request"
    );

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
    store.save()?;
    tracing::info!(
        event = "sp1_proof_request_response_persisted",
        swap_id = key,
        request.id = %request_id,
        requester_nonce,
        request.created_at = created_at,
        request.deadline = deadline,
        "durably linked SP1 request response to its nonce-bound attempt"
    );
    Ok(())
}

async fn refresh_candidates(
    config: &Config,
    state: &StateStore,
    swap_id: [u8; 32],
    clients: &ProverClients,
) -> Result<bool> {
    let started = Instant::now();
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
            tracing::debug!(
                event = "sp1_candidate_discovery_skipped",
                swap_id = key,
                reason = "no_ambiguous_attempt",
                "no SP1 submission history recovery is currently required"
            );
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
    tracing::debug!(
        event = "sp1_candidate_discovery_started",
        swap_id = key,
        attempt_count = attempts.len(),
        assigned_request_count = assigned_request_ids.len(),
        "scanning bounded SP1 request history for ambiguous submissions"
    );
    let recovered = discover_submitted_requests(
        config,
        clients,
        &stdin_uri,
        &attempts,
        &assigned_request_ids,
    )
    .await?;
    if recovered.is_empty() {
        tracing::debug!(
            event = "sp1_candidate_discovery_completed",
            swap_id = key,
            recovered_count = 0,
            elapsed_ms = started.elapsed().as_millis(),
            "found no matching SP1 requests in current history snapshot"
        );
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
    let recovered_count = record.proof_request_candidates.len();
    if changed {
        store.save()?;
    }
    tracing::info!(
        event = "sp1_candidate_discovery_completed",
        swap_id = key,
        recovered_count,
        state_changed = changed,
        elapsed_ms = started.elapsed().as_millis(),
        "recovered nonce-bound SP1 proof request candidates"
    );
    Ok(changed)
}

async fn discover_submitted_requests(
    config: &Config,
    clients: &ProverClients,
    stdin_uri: &str,
    attempts: &[ProofSubmissionAttempt],
    assigned_request_ids: &HashSet<Vec<u8>>,
) -> Result<Vec<ProofRequestCandidate>> {
    let started = Instant::now();
    let now = unix_time()?;
    let started_at = attempts
        .iter()
        .map(|attempt| attempt.started_at)
        .min()
        .context("proof submission history is empty")?;
    let vk_hash = approved_network_vk_hash()?.to_vec();
    let mut requests = Vec::new();
    let mut page = 1u32;
    loop {
        tracing::debug!(
            event = "sp1_submission_history_page_started",
            page,
            requester = %clients.requester,
            history.from_timestamp = started_at.saturating_sub(PROOF_REQUEST_CLOCK_SKEW_SECONDS),
            history.to_timestamp = now.saturating_add(PROOF_REQUEST_CLOCK_SKEW_SECONDS),
            "querying bounded SP1 request-history page"
        );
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
        tracing::debug!(
            event = "sp1_submission_history_page_completed",
            page,
            request_count = page_len,
            "received SP1 request-history page"
        );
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
    let scanned_count = requests.len();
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
            tracing::debug!(
                event = "sp1_recovery_candidate_deferred",
                request.id = %request_id,
                reason = "transaction_details_unavailable_or_unbound",
                "deferred history candidate until transaction indexing converges"
            );
            continue;
        };
        let Some(attempt) = attempts.iter().find(|attempt| {
            matches!(
                attempt.status,
                ProofSubmissionStatus::Ambiguous | ProofSubmissionStatus::Confirmed
            ) && attempt.requester_nonce == nonce
                && request_matches_attempt(&request, attempt)
        }) else {
            tracing::debug!(
                event = "sp1_recovery_candidate_rejected",
                request.id = %request_id,
                requester_nonce = nonce,
                reason = "no_matching_durable_attempt",
                "ignored SP1 history item that did not bind to durable attempt"
            );
            continue;
        };
        recovered.push(new_proof_candidate(
            request_id,
            nonce,
            request.created_at,
            attempt.deadline,
        ));
    }
    tracing::debug!(
        event = "sp1_submission_history_scan_completed",
        scanned_count,
        structurally_matching_count = recovered.len(),
        pages = page,
        elapsed_ms = started.elapsed().as_millis(),
        "completed bounded SP1 submission-history recovery scan"
    );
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
    let Some((cycle_limit, gas_limit)) = proof_attempt_execution_limits(attempt) else {
        return false;
    };
    let base_fee = attempt.base_fee_wei.to_string();
    let maximum_price = attempt.maximum_price_per_pgu_wei.to_string();
    proof_request_limits_are_recoverable(cycle_limit, gas_limit)
        && request.cycle_limit == cycle_limit
        && request.gas_limit == gas_limit
        && proof_candidate_timing_is_valid(request.created_at, request.deadline)
        && request.created_at
            >= attempt
                .started_at
                .saturating_sub(PROOF_REQUEST_CLOCK_SKEW_SECONDS)
        && request.created_at <= attempt.deadline
        && request.deadline == attempt.deadline
        && request.base_fee.as_deref() == Some(base_fee.as_str())
        && request.max_price_per_pgu.as_deref() == Some(maximum_price.as_str())
}

fn proof_attempt_execution_limits(attempt: &ProofSubmissionAttempt) -> Option<(u64, u64)> {
    let encoded = hex::decode(attempt.signed_request.strip_prefix("0x")?).ok()?;
    SignedProofRequest::decode(&encoded)
        .ok()?
        .execution_limits()
        .ok()
}

fn proof_request_limits_are_recoverable(cycle_limit: u64, pgu_limit: u64) -> bool {
    (cycle_limit == CHAINJUMP_CYCLE_LIMIT && pgu_limit == CHAINJUMP_PGU_LIMIT)
        || (cycle_limit == PREVIOUS_RELEASE_CYCLE_LIMIT && pgu_limit == PREVIOUS_RELEASE_PGU_LIMIT)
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
    tracing::debug!(
        event = "sp1_pending_submission_resolution_started",
        swap_id = key,
        "evaluating durable SP1 submission ambiguity state"
    );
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
            tracing::debug!(
                event = "sp1_pending_submission_resolution_completed",
                swap_id = key,
                resolution = "nothing_pending",
                "no SP1 submission ambiguity remains"
            );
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
            tracing::info!(
                event = "sp1_pending_submission_resolution_completed",
                swap_id = key,
                requester_nonce = latest.requester_nonce,
                resolution = "candidate_already_recovered",
                "resolved ambiguous SP1 submission from recovered history candidate"
            );
            return Ok(true);
        }
        latest.clone()
    };

    let now = unix_time()?;
    tracing::debug!(
        event = "sp1_pending_submission_observed",
        swap_id = key,
        requester_nonce = latest.requester_nonce,
        status = ?latest.status,
        request.started_at = latest.started_at,
        request.deadline = latest.deadline,
        request.last_sent_at = ?latest.last_sent_at,
        observed_at = now,
        "observed latest durable SP1 submission attempt"
    );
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
            tracing::warn!(
                event = "sp1_pending_submission_resolution_completed",
                swap_id = key,
                requester_nonce = latest.requester_nonce,
                resolution = "prepared_window_expired_unsent",
                "retired provably unsent prepared SP1 request"
            );
            return Ok(true);
        }
        tracing::warn!(
            event = "sp1_prepared_request_invocation_selected",
            swap_id = key,
            requester_nonce = latest.requester_nonce,
            request.deadline = latest.deadline,
            "invoking durable prepared SP1 request"
        );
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
    let action = ambiguous_submission_action(&latest, current_nonce, now)?;
    tracing::debug!(
        event = "sp1_ambiguous_submission_action_selected",
        swap_id = key,
        attempt.requester_nonce = latest.requester_nonce,
        network.requester_nonce = current_nonce,
        request.deadline = latest.deadline,
        observed_at = now,
        action = ?action,
        "selected safe recovery action for ambiguous paid request"
    );
    match action {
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
            tracing::info!(
                event = "sp1_pending_submission_resolution_completed",
                swap_id = key,
                requester_nonce = latest.requester_nonce,
                network.requester_nonce = current_nonce,
                resolution = "nonce_or_deadline_tombstone",
                "released SP1 requester after nonce advancement or immutable deadline"
            );
            return Ok(true);
        }
        AmbiguousSubmissionAction::Wait => {
            tracing::debug!(
                event = "sp1_pending_submission_resolution_deferred",
                swap_id = key,
                requester_nonce = latest.requester_nonce,
                "waiting before replaying exact ambiguous SP1 request"
            );
            return Ok(false);
        }
        AmbiguousSubmissionAction::ReplayExactRequest => {}
    }

    // The nonce is still available and history has no candidate. Reinvoke only
    // the exact signed bytes already durable for this attempt. Protocol nonce
    // uniqueness makes this idempotent even if the earlier handler commits
    // after the client lost its response.
    let _irreversible = acquire_prover_operation().await;
    tracing::warn!(
        event = "sp1_exact_request_replay_selected",
        swap_id = key,
        requester_nonce = latest.requester_nonce,
        "replaying only the exact durable nonce-bound SP1 request bytes"
    );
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
    tracing::debug!(
        event = "sp1_terminal_tombstone_resolution_started",
        swap_id = key,
        "resolving paid-request tombstone for terminal swap"
    );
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
            tracing::debug!(
                event = "sp1_terminal_tombstone_resolution_completed",
                swap_id = key,
                resolution = "nothing_pending",
                "terminal swap has no pending SP1 request tombstone"
            );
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
        tracing::info!(
            event = "sp1_terminal_tombstone_resolution_completed",
            swap_id = key,
            requester_nonce = latest.requester_nonce,
            resolution = "prepared_unsent",
            "retired terminal swap's provably unsent SP1 request"
        );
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
            tracing::debug!(
                event = "sp1_terminal_tombstone_resolution_deferred",
                swap_id = key,
                requester_nonce = latest.requester_nonce,
                request.deadline = latest.deadline,
                "terminal swap still reserves requester nonce until history, advancement, or deadline"
            );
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
    tracing::info!(
        event = "sp1_terminal_tombstone_resolution_completed",
        swap_id = key,
        requester_nonce = latest.requester_nonce,
        request.deadline = latest.deadline,
        resolution = "nonce_or_deadline",
        "released terminal swap's SP1 requester tombstone"
    );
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
    tracing::debug!(
        event = "sp1_candidate_poll_started",
        swap_id = key,
        candidate_count = candidates.len(),
        attempt_count = attempts.len(),
        observed_at = now,
        settlement_deadline,
        orphan_final_examined = *orphan_final_examined,
        "evaluating every durable and recoverable SP1 proof candidate"
    );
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
            tracing::debug!(
                event = "sp1_local_candidate_skipped",
                swap_id = key,
                request.id = candidate.request_id,
                locally_rejected = candidate.locally_rejected,
                settlement_deadline_reached = now >= settlement_deadline,
                "skipped ineligible local proof candidate"
            );
            continue;
        }
        if candidate
            .artifact_next_retry_at
            .is_some_and(|retry_at| now < retry_at)
        {
            tracing::debug!(
                event = "sp1_local_candidate_skipped",
                swap_id = key,
                request.id = candidate.request_id,
                reason = "artifact_retry_backoff",
                retry_at = ?candidate.artifact_next_retry_at,
                "deferred local proof candidate by durable artifact backoff"
            );
            continue;
        }
        let request_id =
            B256::from_str(&candidate.request_id).context("parsing proof request candidate ID")?;
        let recovery_path = output_paths.managed.downloaded_proof(request_id.into());
        let artifact = match read_local_artifact_bounded(&recovery_path)? {
            LocalArtifact::Missing => {
                tracing::debug!(
                    event = "sp1_local_recovery_artifact_missing",
                    swap_id = key,
                    request.id = %request_id,
                    artifact.path = %recovery_path.display(),
                    "no downloaded recovery artifact exists for candidate"
                );
                continue;
            }
            LocalArtifact::Oversized => {
                remove_managed_artifact(&recovery_path, "oversized downloaded proof")?;
                tracing::warn!(
                    event = "sp1_local_recovery_artifact_removed",
                    swap_id = key,
                    request.id = %request_id,
                    artifact.path = %recovery_path.display(),
                    reason = "oversized",
                    maximum_bytes = MAX_PROOF_ARTIFACT_BYTES,
                    "removed oversized local proof recovery artifact"
                );
                continue;
            }
            LocalArtifact::Bytes(artifact) => {
                tracing::debug!(
                    event = "sp1_local_recovery_artifact_loaded",
                    swap_id = key,
                    request.id = %request_id,
                    artifact.path = %recovery_path.display(),
                    artifact.bytes = artifact.len(),
                    "loaded bounded local proof recovery artifact"
                );
                artifact
            }
        };
        let proof = match decode_proof_artifact_bounded(artifact).await {
            Ok(proof) => proof,
            Err(error) => {
                let deterministically_invalid = error
                    .downcast_ref::<DeterministicallyInvalidArtifact>()
                    .is_some();
                tracing::warn!(
                    event = "sp1_local_recovery_artifact_decode_failed",
                    swap_id = key,
                    request.id = %request_id,
                    deterministically_invalid,
                    error = render_error(&error),
                    "could not decode local proof recovery artifact"
                );
                if deterministically_invalid {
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
            tracing::info!(
                event = "sp1_local_recovery_artifact_verified",
                swap_id = key,
                request.id = %request_id,
                evm_proof.bytes = evm_bytes.len(),
                "local recovery artifact passed all proof and route checks"
            );
            save_verified_candidate(state, swap_id, request_id, &proof, &evm_bytes, output_paths)?;
            remove_recovery_after_state_save(&recovery_path);
            return Ok((Some(request_id), poll));
        }
        remove_managed_artifact(&recovery_path, "locally invalid downloaded proof")?;
        tracing::warn!(
            event = "sp1_candidate_locally_rejected",
            swap_id = key,
            request.id = %request_id,
            source = "local_recovery_artifact",
            "proof candidate failed full local verification"
        );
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
                LocalArtifact::Missing => {
                    *orphan_final_examined = true;
                    tracing::debug!(
                        event = "sp1_orphan_final_artifact_missing",
                        swap_id = key,
                        artifact.path = %output_paths.sdk.display(),
                        "no orphan final SDK proof requires crash recovery"
                    );
                }
                LocalArtifact::Oversized => {
                    *orphan_final_examined = true;
                    tracing::warn!(
                        event = "sp1_orphan_final_artifact_ignored",
                        swap_id = key,
                        artifact.path = %output_paths.sdk.display(),
                        reason = "oversized",
                        maximum_bytes = MAX_PROOF_ARTIFACT_BYTES,
                        "ignored oversized orphan SDK proof"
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
                                tracing::info!(
                                    event = "sp1_orphan_final_artifact_recovered",
                                    swap_id = key,
                                    request.id = %request_id,
                                    evm_proof.bytes = evm_bytes.len(),
                                    "recovered locally verified final SDK proof after interrupted state save"
                                );
                                return Ok((Some(request_id), poll));
                            }
                            tracing::warn!(
                                event = "sp1_orphan_final_artifact_ignored",
                                swap_id = key,
                                artifact.path = %output_paths.sdk.display(),
                                reason = "local_verification_failed",
                                "ignored orphan SDK proof that failed full local verification"
                            );
                        }
                        Err(error)
                            if error
                                .downcast_ref::<DeterministicallyInvalidArtifact>()
                                .is_some() =>
                        {
                            tracing::warn!(
                                event = "sp1_orphan_final_artifact_ignored",
                                swap_id = key,
                                artifact.path = %output_paths.sdk.display(),
                                reason = "malformed",
                                error = render_error(&error),
                                "ignored malformed orphan SDK proof"
                            );
                        }
                        Err(error) => {
                            tracing::warn!(
                                event = "sp1_orphan_final_artifact_retry_deferred",
                                swap_id = key,
                                request.id = %request_id,
                                error = render_error(&error),
                                "deferred retry after transient orphan-proof decoding failure"
                            );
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
            tracing::debug!(
                event = "sp1_network_candidate_skipped",
                swap_id = key,
                request.id = candidate.request_id,
                reason = "locally_rejected",
                "skipped network poll for rejected proof candidate"
            );
            continue;
        }
        if now >= settlement_deadline {
            tracing::debug!(
                event = "sp1_network_candidate_skipped",
                swap_id = key,
                request.id = candidate.request_id,
                reason = "settlement_deadline_reached",
                "skipped network poll after settlement deadline"
            );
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
            tracing::debug!(
                event = "sp1_network_candidate_backoff",
                swap_id = key,
                request.id = candidate.request_id,
                artifact.retry_count = candidate.artifact_retry_count,
                artifact.retry_at = retry_at,
                "honoring durable proof-artifact retry backoff"
            );
            continue;
        }
        let request_id =
            B256::from_str(&candidate.request_id).context("parsing proof request candidate ID")?;
        if skip_network.contains(&request_id) {
            tracing::debug!(
                event = "sp1_network_candidate_skipped",
                swap_id = key,
                request.id = %request_id,
                reason = "local_artifact_examined_this_poll",
                "avoided duplicate network fetch in same candidate poll"
            );
            continue;
        }
        {
            let store = open_state(state)?;
            output_paths
                .managed
                .ensure_downloaded_proof_available_for_swap(
                    config,
                    &store.state.swaps,
                    swap_id,
                    request_id.into(),
                )?;
        }
        tracing::debug!(
            event = "sp1_network_candidate_poll_started",
            swap_id = key,
            request.id = %request_id,
            requester_nonce = candidate.requester_nonce,
            request.created_at = candidate.created_at,
            request.deadline = candidate.deadline,
            artifact.retry_count = candidate.artifact_retry_count,
            "polling SP1 proof candidate"
        );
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
                let malformed_digest = error
                    .downcast_ref::<DeterministicallyInvalidArtifact>()
                    .map(|invalid| invalid.digest().to_owned());
                tracing::warn!(
                    event = "sp1_network_candidate_poll_failed",
                    swap_id = key,
                    request.id = %request_id,
                    deterministically_invalid = malformed_digest.is_some(),
                    malformed_artifact_sha256 = malformed_digest.as_deref().unwrap_or("none"),
                    error = render_error(&error),
                    "SP1 status or artifact retrieval failed; applying durable retry policy"
                );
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
            tracing::warn!(
                event = "sp1_candidate_status_rejected",
                swap_id = key,
                request.id = %request_id,
                reason = "deadline_mismatch",
                expected_deadline = candidate.deadline,
                observed_deadline = status.deadline(),
                "SP1 status response did not match durable candidate"
            );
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
            tracing::warn!(
                event = "sp1_candidate_status_rejected",
                swap_id = key,
                request.id = %request_id,
                reason = "unknown_status_value",
                fulfillment_status = status.fulfillment_status(),
                execution_status = status.execution_status(),
                "SP1 returned unknown candidate status enum"
            );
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
        tracing::debug!(
            event = "sp1_candidate_status_observed",
            swap_id = key,
            request.id = %request_id,
            fulfillment_status = ?fulfillment,
            execution_status = ?execution,
            artifact_present = artifact.is_some(),
            "observed bound SP1 proof candidate status"
        );
        if fulfillment == FulfillmentStatus::Fulfilled {
            let Some(artifact) = artifact else {
                tracing::warn!(
                    event = "sp1_fulfilled_candidate_artifact_missing",
                    swap_id = key,
                    request.id = %request_id,
                    "fulfilled SP1 response omitted retrievable proof artifact"
                );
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
            tracing::info!(
                event = "sp1_fulfilled_candidate_artifact_received",
                swap_id = key,
                request.id = %request_id,
                artifact.bytes = artifact.len(),
                recovery.path = %recovery_path.display(),
                "received fulfilled SP1 proof and persisting crash-recovery copy"
            );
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
                    tracing::warn!(
                        event = "sp1_fulfilled_candidate_decode_failed",
                        swap_id = key,
                        request.id = %request_id,
                        deterministically_invalid = malformed_digest.is_some(),
                        malformed_artifact_sha256 = malformed_digest.as_deref().unwrap_or("none"),
                        error = render_error(&error),
                        "fulfilled SP1 artifact failed bounded decoding"
                    );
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
                tracing::info!(
                    event = "sp1_fulfilled_candidate_verified",
                    swap_id = key,
                    request.id = %request_id,
                    evm_proof.bytes = evm_bytes.len(),
                    "fulfilled SP1 proof passed all local verification and route checks"
                );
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
            tracing::error!(
                event = "sp1_candidate_locally_rejected",
                swap_id = key,
                request.id = %request_id,
                source = "fresh_network_artifact",
                "fulfilled proof failed local verification and was rejected"
            );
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
        tracing::debug!(
            event = "sp1_unfulfilled_candidate_evaluated",
            swap_id = key,
            request.id = %request_id,
            fulfillment_status = ?fulfillment,
            execution_status = ?execution,
            terminal,
            before_deadline,
            observed_at = now,
            request.deadline = candidate.deadline,
            "evaluated unfulfilled SP1 candidate scheduling state"
        );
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
    tracing::debug!(
        event = "sp1_candidate_poll_completed",
        swap_id = key,
        verified = false,
        possible = poll.possible,
        timely = poll.timely,
        next_poll_at = ?poll.next_poll_at,
        "completed proof-candidate poll without verified proof"
    );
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
        tracing::warn!(
            event = "sp1_redundant_recovery_artifact_removal_failed",
            artifact.path = %path.display(),
            error = render_error(&error),
            "ProofReady is durable but redundant recovery artifact could not be removed"
        );
    } else {
        tracing::debug!(
            event = "sp1_redundant_recovery_artifact_removed",
            artifact.path = %path.display(),
            "removed redundant downloaded proof after durable ProofReady state"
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
        tracing::debug!(
            event = "sp1_artifact_retry_not_scheduled",
            swap_id = key,
            request.id = %request_id,
            reason = "candidate_locally_rejected",
            "did not schedule artifact retry for rejected candidate"
        );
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
            let observations = candidate.malformed_artifact_observations;
            let retry_count = candidate.artifact_retry_count;
            candidate.locally_rejected = true;
            candidate.artifact_next_retry_at = None;
            store.save()?;
            tracing::error!(
                event = "sp1_candidate_rejected_after_repeated_malformed_artifact",
                swap_id = key,
                request.id = %request_id,
                malformed_artifact_sha256 = digest,
                malformed_observations = observations,
                artifact.retry_count = retry_count,
                "rejected candidate after independently observing identical malformed artifact twice"
            );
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
    let retry_count = candidate.artifact_retry_count;
    let malformed_observations = candidate.malformed_artifact_observations;
    store.save()?;
    let possible = next_retry_at < settlement_deadline;
    tracing::warn!(
        event = "sp1_artifact_retry_scheduled",
        swap_id = key,
        request.id = %request_id,
        artifact.retry_count = retry_count,
        artifact.quick_retry = quick,
        artifact.next_retry_at = next_retry_at,
        malformed_observations,
        before_settlement_deadline = possible,
        "durably scheduled bounded proof-artifact retry"
    );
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
    store.save()?;
    tracing::debug!(
        event = "sp1_artifact_retry_state_cleared",
        swap_id = key,
        request.id = %request_id,
        "cleared durable artifact retry state after valid status response"
    );
    Ok(())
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
    let started = Instant::now();
    if !matches!(&proof.proof, SP1Proof::Groth16(_))
        || proof.public_values.as_slice() != expected_public_values
    {
        tracing::warn!(
            event = "sp1_local_proof_verification_failed",
            reason = "proof_mode_or_public_values_mismatch",
            proof.groth16 = matches!(&proof.proof, SP1Proof::Groth16(_)),
            proof.public_values_bytes = proof.public_values.as_slice().len(),
            expected.public_values_bytes = expected_public_values.len(),
            elapsed_ms = started.elapsed().as_millis(),
            "proof failed local shape or exact public-values binding"
        );
        return Ok(None);
    }
    let proving_key = &clients.proving_key;
    if clients
        .prover
        .lock()
        .await
        .verify(proof, proving_key.verifying_key(), None)
        .is_err()
    {
        tracing::warn!(
            event = "sp1_local_proof_verification_failed",
            reason = "cryptographic_verification_failed",
            elapsed_ms = started.elapsed().as_millis(),
            "SP1 SDK rejected Groth16 proof against reviewed verifying key"
        );
        return Ok(None);
    }
    let evm_bytes = proof.bytes();
    if !evm_bytes.starts_with(&SP1_GROTH16_SELECTOR) {
        tracing::warn!(
            event = "sp1_local_proof_verification_failed",
            reason = "evm_selector_mismatch",
            evm_proof.bytes = evm_bytes.len(),
            elapsed_ms = started.elapsed().as_millis(),
            "verified proof did not use expected on-chain Groth16 selector"
        );
        return Ok(None);
    }
    tracing::debug!(
        event = "sp1_local_proof_verification_passed",
        evm_proof.bytes = evm_bytes.len(),
        elapsed_ms = started.elapsed().as_millis(),
        "proof passed exact public-values, vkey, Groth16, and EVM selector checks"
    );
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
    let started = Instant::now();
    tracing::info!(
        event = "sp1_verified_candidate_persistence_started",
        swap_id = %B256::from(swap_id),
        request.id = %request_id,
        sdk_proof.path = %output_paths.sdk.display(),
        evm_proof.path = %output_paths.evm.display(),
        evm_proof.bytes = evm_bytes.len(),
        "persisting locally verified proof artifacts before ProofReady state"
    );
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
    store.save()?;
    tracing::info!(
        event = "sp1_verified_candidate_persisted",
        swap_id = key,
        request.id = %request_id,
        elapsed_ms = started.elapsed().as_millis(),
        "durably recorded locally verified proof as ProofReady"
    );
    Ok(())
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
    store.save()?;
    tracing::warn!(
        event = "sp1_candidate_rejection_persisted",
        swap_id = key,
        request.id = %request_id,
        "durably marked SP1 proof candidate as locally rejected"
    );
    Ok(())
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
    tracing::info!(
        event = "sp1_proof_resume_started",
        swap_id = key,
        phase = ?phase,
        "resuming durable SP1 proof candidates and request recovery"
    );
    drive_proof(config, service, clients, state, swap_id).await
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
    store.save()?;
    tracing::warn!(
        event = "sp1_request_candidate_adopted",
        swap_id = key,
        request.id = %request_id,
        requester_nonce = latest.requester_nonce,
        request.deadline = latest.deadline,
        "operator adopted request ID for an exact durable ambiguous attempt; local verification remains mandatory"
    );
    Ok(())
}

fn load_job(
    state: &StateStore,
    swap_id: [u8; 32],
    minimum_phase: PaymentPhase,
) -> Result<ProofJob> {
    let started = Instant::now();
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
    let output_key = parse_bytes32(
        record
            .payment_output_key
            .as_deref()
            .context("state omitted payment output key")?,
        "payment output key",
    )?;
    let statement = decoded.statement;
    let expected_public_values = PublicValues {
        statement: statement.clone(),
        txid,
        output_key,
    }
    .abi_encode();
    tracing::debug!(
        event = "sp1_proof_job_loaded",
        swap_id = key,
        phase = ?record.phase,
        witness.path = %witness_path.display(),
        witness.bytes = witness.len(),
        witness.sha256 = digest,
        public_values.bytes = expected_public_values.len(),
        payment.txid = %B256::from(txid),
        elapsed_ms = started.elapsed().as_millis(),
        "validated durable witness and derived expected public values without logging witness contents"
    );
    Ok(ProofJob {
        witness,
        expected_public_values,
        statement,
        txid,
        output_key,
    })
}

async fn ensure_live_proof_context(
    contract: &crate::ethereum::ChainjumpContract,
    job: &ProofJob,
) -> Result<()> {
    let started = Instant::now();
    tracing::debug!(
        event = "sp1_live_context_validation_started",
        swap_id = %B256::from(job.statement.swap_id),
        payment.txid = %B256::from(job.txid),
        "revalidating live award and settlement window before paid proof operation"
    );
    let (snapshot, payment_used) = contract
        .live_swap_and_payment_usage(job.statement.swap_id, job.txid, Some(job.output_key))
        .await?;
    let live = snapshot.live;
    let clock = snapshot.clock;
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
        !payment_used,
        "payment txid or output key was consumed before proof submission"
    );
    contract.ensure_fee_cap(&clock)?;
    let auction_end = u64::try_from(live.auction_end_timestamp)
        .context("auction timestamp does not fit host clock")?;
    ensure!(clock.timestamp >= auction_end, "award is not final yet");
    ensure_before_settlement_deadline(
        live.deadline_timestamp,
        clock.timestamp,
        "buy or recover a proof",
    )?;
    tracing::debug!(
        event = "sp1_live_context_validation_completed",
        swap_id = %B256::from(job.statement.swap_id),
        winning_xmr_atomic = live.best_xmr_amount,
        minimum_payment_height = live.min_payment_height,
        randomx_difficulty = %live.randomx_difficulty,
        chain.block_number = clock.number,
        chain.timestamp = clock.timestamp,
        auction_end_timestamp = auction_end,
        settlement_deadline = %live.deadline_timestamp,
        elapsed_ms = started.elapsed().as_millis(),
        "live proof context remains bound and within settlement deadline"
    );
    Ok(())
}

async fn query_quote(
    config: &Config,
    clients: &ProverClients,
    requester: String,
) -> Result<NetworkQuote> {
    let started = Instant::now();
    let maximum_price_per_pgu_wei = config.proof.maximum_price_per_pgu_wei()?;
    let maximum_total_cost_wei = config.proof.maximum_total_cost_wei()?;
    tracing::debug!(
        event = "sp1_network_quote_started",
        requester = requester,
        configured.maximum_price_per_pgu_wei = maximum_price_per_pgu_wei,
        configured.maximum_total_cost_wei = maximum_total_cost_wei,
        configured.maximum_market_price_age_seconds = config.proof.maximum_market_price_age_seconds,
        configured.requester_balance_cushion_wei = config.proof.requester_balance_cushion_wei()?,
        "querying live SP1 price, balance, and auction parameters"
    );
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
    let market_price_age_seconds = now.saturating_sub(market.as_of);
    if market_price_age_seconds > config.proof.maximum_market_price_age_seconds {
        tracing::warn!(
            event = "sp1_market_quote_stale",
            market_price_as_of = market.as_of,
            market_price_age_seconds,
            configured.maximum_market_price_age_seconds =
                config.proof.maximum_market_price_age_seconds,
            "SP1 market signal is older than the warning threshold; current auction parameters and hard request-cost caps remain enforced"
        );
    }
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
    let rpc_suggested_price = validate_network_price_cap(
        maximum_price_per_pgu_wei,
        params.tick_size,
        &params.max_price_per_pgu,
        &params.network_floor_price_per_pgu,
    )?;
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
    let quote = NetworkQuote {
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
    };
    tracing::info!(
        event = "sp1_network_quote_validated",
        requester = %quote.requester,
        balance.wei = quote.balance_wei,
        market_price_per_pgu.wei = quote.market_price_per_pgu_wei,
        market_price_as_of = quote.market_price_as_of,
        market_price_age_seconds,
        rpc_base_fee.wei = quote.base_fee_wei,
        rpc_suggested_price_per_pgu.wei = rpc_suggested_price,
        configured_price_per_pgu.wei = quote.configured_price_per_pgu_wei,
        network_tick_size.wei = params.tick_size,
        pgu_limit = quote.pgu_limit,
        maximum_cost.wei = quote.maximum_cost_wei,
        maximum_total_cost_cap.wei = quote.maximum_total_cost_cap_wei,
        requester_balance_cushion.wei = quote.requester_balance_cushion_wei,
        auctioneer = %quote.auctioneer,
        executor = %quote.executor,
        verifier = %quote.verifier,
        treasury = %quote.treasury,
        elapsed_ms = started.elapsed().as_millis(),
        "validated live SP1 paid-request quote and requester capacity"
    );
    Ok(quote)
}

fn parse_network_address(value: &[u8], description: &str) -> Result<Address> {
    ensure!(
        value.len() == Address::len_bytes(),
        "SP1 {description} address is not 20 bytes"
    );
    Ok(Address::from_slice(value))
}

fn read_network_signer(config: &Config) -> Result<NetworkSigner> {
    tracing::debug!(
        event = "sp1_requester_key_loading",
        key_file = %config.proof.requester_key_file.display(),
        "loading SP1 requester key from private file without logging key material"
    );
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

fn approved_network_vk_hash() -> Result<B256> {
    B256::from_str(CHAINJUMP_NETWORK_VK_HASH).context("parsing approved network program hash")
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

fn validate_network_price_cap(
    maximum_price_per_pgu_wei: u64,
    tick_size: u64,
    rpc_max_price_per_pgu: &str,
    rpc_network_floor_price_per_pgu: &str,
) -> Result<u64> {
    ensure!(
        maximum_price_per_pgu_wei != 0,
        "proof price cap must be nonzero"
    );
    ensure!(tick_size != 0, "SP1 network returned a zero price tick");
    ensure!(
        maximum_price_per_pgu_wei.is_multiple_of(tick_size),
        "configured proof price cap is not aligned to the network tick"
    );
    let suggested_price = parse_u64(rpc_max_price_per_pgu, "RPC suggested max price per PGU")?;
    // Older servers omit the optional protocol addition, yielding an empty string.
    let network_floor = if rpc_network_floor_price_per_pgu.is_empty() {
        0
    } else {
        parse_u64(rpc_network_floor_price_per_pgu, "RPC minimum price per PGU")?
    };
    ensure!(
        maximum_price_per_pgu_wei >= network_floor,
        "configured proof price cap is below the network minimum; refusing to raise the operator's cap"
    );
    // SP1 SDK 6.10.0 uses this suggestion only when no explicit cap is supplied.
    // It is a suggested maximum, not a minimum bid or a mandatory clearing price.
    // Keep the operator's exact signed cap; the market and total-cost checks
    // remain authoritative and a lower cap can still leave an auction unfilled.
    if maximum_price_per_pgu_wei < suggested_price {
        tracing::warn!(
            event = "sp1_price_cap_below_rpc_suggestion",
            configured_price_per_pgu.wei = maximum_price_per_pgu_wei,
            rpc_suggested_price_per_pgu.wei = suggested_price,
            "using the explicit proof price cap below the RPC suggestion; auction fulfillment is not guaranteed"
        );
    }
    Ok(suggested_price)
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
    ) -> ProofFuture<'a, B256> {
        Box::pin(crate::prover::advance_proof(
            config, self, clients, state, swap_id,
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
    use std::{
        fs,
        str::FromStr as _,
        sync::atomic::{AtomicUsize, Ordering},
    };

    use alloy::primitives::{Address, B256};
    use prost::Message as _;
    use sp1_sdk::{
        Elf, HashableKey as _, Prover as _, ProverClient, ProvingKey as _, SP1_CIRCUIT_VERSION,
        network::{
            NetworkClient,
            proto::auction_types::{
                FulfillmentStrategy, MessageFormat, ProofMode, ProofRequest, RequestProofRequest,
                RequestProofRequestBody, TransactionVariant,
            },
        },
    };

    use super::{
        AmbiguousSubmissionAction, ArtifactRetry, CandidatePoll, LocalArtifact,
        MAX_PROOF_ARTIFACT_BYTES, PREVIOUS_RELEASE_CYCLE_LIMIT, PREVIOUS_RELEASE_PGU_LIMIT,
        ambiguous_submission_action, apply_candidate_artifact_retry,
        clear_candidate_artifact_retry, defer_candidate_artifact_retry,
        ensure_release_circuit_mode_value, format_prove, format_prove_per_billion_pgu,
        is_recovery_candidate, load_approved_elf, maximum_proof_request_cost, merge_candidate,
        new_proof_candidate, proof_request_attempt_count, proof_request_limits_are_recoverable,
        read_local_artifact_bounded, reconcile_pending_submission_after_verified_candidate,
        register_program_once, validate_network_price_cap,
    };
    use crate::{
        CHAINJUMP_CYCLE_LIMIT, CHAINJUMP_EVM_PROGRAM_VKEY, CHAINJUMP_NETWORK_VK_HASH,
        CHAINJUMP_PGU_LIMIT, Config, program_key,
        state::{
            PaymentPhase, ProofRequestCandidate, ProofSubmissionAttempt, ProofSubmissionStatus,
            StateStore, SwapRecord,
        },
    };

    const STDIN_URI: &str = "stdins/chainjump-test";

    #[test]
    fn each_service_loads_the_release_key_before_lazy_network_initialization() {
        for _ in 0..2 {
            let service = super::Sp1ProofService::new().unwrap();
            assert_eq!(service.verifying_key.bytes32(), CHAINJUMP_EVM_PROGRAM_VKEY);
            assert!(service.clients.get().is_none());
        }
    }

    #[tokio::test]
    async fn concurrent_admissions_share_successful_program_registration() {
        let registered = tokio::sync::OnceCell::new();
        let calls = AtomicUsize::new(0);
        let check = || async {
            calls.fetch_add(1, Ordering::SeqCst);
            tokio::task::yield_now().await;
            Ok(())
        };
        let (a, b, c, d) = tokio::join!(
            register_program_once(&registered, check),
            register_program_once(&registered, check),
            register_program_once(&registered, check),
            register_program_once(&registered, check),
        );
        a.unwrap();
        b.unwrap();
        c.unwrap();
        d.unwrap();
        // A later wallet-sync retry must not repeat network registration.
        register_program_once(&registered, check).await.unwrap();
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        // A new process has no registration evidence to reuse.
        register_program_once(&tokio::sync::OnceCell::new(), check)
            .await
            .unwrap();
        assert_eq!(calls.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn failed_program_registration_is_not_cached() {
        let registered = tokio::sync::OnceCell::new();
        assert!(
            register_program_once(&registered, || async {
                anyhow::bail!("registration not confirmed")
            })
            .await
            .is_err()
        );
        assert!(!registered.initialized());
        register_program_once(&registered, || async { Ok(()) })
            .await
            .unwrap();
        assert!(registered.initialized());
    }

    #[tokio::test]
    async fn cancelled_program_registration_is_not_cached() {
        let registered = tokio::sync::OnceCell::new();
        let (started, observed) = tokio::sync::oneshot::channel();
        let check = register_program_once(&registered, || async {
            started.send(()).unwrap();
            std::future::pending::<anyhow::Result<()>>().await
        });
        tokio::select! {
            result = check => panic!("unfinished registration completed: {result:?}"),
            _ = observed => {},
        }
        assert!(!registered.initialized());
        register_program_once(&registered, || async { Ok(()) })
            .await
            .unwrap();
        assert!(registered.initialized());
    }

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
            signed_request: signed_proof_request_with_limits(
                STDIN_URI,
                CHAINJUMP_CYCLE_LIMIT,
                CHAINJUMP_PGU_LIMIT,
            ),
            status: ProofSubmissionStatus::Ambiguous,
            last_sent_at: Some(started_at),
        }
    }

    fn valid_signed_proof_request(stdin_uri: &str) -> String {
        signed_proof_request_with_limits(stdin_uri, 1, 1)
    }

    fn signed_proof_request_with_limits(
        stdin_uri: &str,
        cycle_limit: u64,
        gas_limit: u64,
    ) -> String {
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
                cycle_limit,
                gas_limit,
                min_auction_period: 1,
                whitelist: vec![vec![0x99; 20]],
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
        let state = StateStore::initialize(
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
            vk_hash: B256::from_str(CHAINJUMP_NETWORK_VK_HASH).unwrap().to_vec(),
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

    #[tokio::test]
    async fn reviewed_elf_and_both_vkey_identities_are_fail_closed() {
        let elf = load_approved_elf(std::path::Path::new(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../../chainjump/artifacts/chainjump-program"
        )))
        .unwrap();
        let prover = ProverClient::builder().light().build().await;
        let proving_key = prover.setup(Elf::from(elf.clone())).await.unwrap();
        let derived_evm_vkey = proving_key.verifying_key().bytes32();
        let derived_network_vk_hash =
            NetworkClient::get_vk_hash(proving_key.verifying_key()).unwrap();
        assert_eq!(derived_evm_vkey, CHAINJUMP_EVM_PROGRAM_VKEY);
        assert_eq!(
            format!("{derived_network_vk_hash:#x}"),
            CHAINJUMP_NETWORK_VK_HASH
        );
        assert_eq!(
            program_key::encode(&elf, proving_key.verifying_key().clone()).unwrap(),
            program_key::PROGRAM_KEY_BYTES,
            "offline setup must reproduce every byte of the embedded release artifact"
        );
        assert_ne!(
            B256::from_str(&derived_evm_vkey).unwrap(),
            derived_network_vk_hash,
            "SP1's EVM and Network identifiers must not be conflated"
        );

        assert!(load_approved_elf(std::path::Path::new("Cargo.toml")).is_err());
    }

    #[test]
    fn request_resource_limits_are_release_pinned_and_upgrade_recoverable() {
        assert_eq!(CHAINJUMP_CYCLE_LIMIT, 8_000_000_000);
        assert_eq!(CHAINJUMP_PGU_LIMIT, 10_000_000_000);
        assert!(proof_request_limits_are_recoverable(
            CHAINJUMP_CYCLE_LIMIT,
            CHAINJUMP_PGU_LIMIT
        ));
        assert!(proof_request_limits_are_recoverable(
            PREVIOUS_RELEASE_CYCLE_LIMIT,
            PREVIOUS_RELEASE_PGU_LIMIT
        ));
        assert!(!proof_request_limits_are_recoverable(
            PREVIOUS_RELEASE_CYCLE_LIMIT,
            CHAINJUMP_PGU_LIMIT
        ));
        assert!(!proof_request_limits_are_recoverable(
            CHAINJUMP_CYCLE_LIMIT,
            PREVIOUS_RELEASE_PGU_LIMIT
        ));
    }

    #[test]
    fn requester_history_recovers_the_previous_release_limit_pair() {
        let config = config();
        let requester = [0x22; 20];
        let started_at = 1_800_000_000;
        let vk_hash = B256::from_str(CHAINJUMP_NETWORK_VK_HASH).unwrap();
        let mut attempt = matching_attempt(&config, started_at);
        attempt.signed_request = signed_proof_request_with_limits(
            STDIN_URI,
            PREVIOUS_RELEASE_CYCLE_LIMIT,
            PREVIOUS_RELEASE_PGU_LIMIT,
        );
        let mut request = matching_request(&config, &requester, &attempt);
        request.cycle_limit = PREVIOUS_RELEASE_CYCLE_LIMIT;
        request.gas_limit = PREVIOUS_RELEASE_PGU_LIMIT;

        assert!(is_recovery_candidate(
            &config,
            &request,
            &requester,
            vk_hash.as_slice(),
            STDIN_URI,
            std::slice::from_ref(&attempt),
            started_at + 10,
        ));

        request.gas_limit = CHAINJUMP_PGU_LIMIT;
        assert!(!is_recovery_candidate(
            &config,
            &request,
            &requester,
            vk_hash.as_slice(),
            STDIN_URI,
            std::slice::from_ref(&attempt),
            started_at + 10,
        ));
    }

    #[test]
    fn interrupted_request_discovery_requires_network_identity_and_every_paid_request_cap() {
        let config = config();
        let requester = [0x22; 20];
        let started_at = 1_800_000_000;
        let vk_hash = B256::from_str(CHAINJUMP_NETWORK_VK_HASH).unwrap();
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

        request.vk_hash = B256::from_str(CHAINJUMP_EVM_PROGRAM_VKEY).unwrap().to_vec();
        assert!(!is_recovery_candidate(
            &config,
            &request,
            &requester,
            vk_hash.as_slice(),
            "stdins/chainjump-test",
            std::slice::from_ref(&attempt),
            started_at + 10,
        ));

        request.vk_hash = vk_hash.to_vec();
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
        let vk_hash = B256::from_str(CHAINJUMP_NETWORK_VK_HASH).unwrap();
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
        request.cycle_limit += 1;
        assert!(!is_recovery_candidate(
            &config,
            &request,
            &requester,
            vk_hash.as_slice(),
            STDIN_URI,
            std::slice::from_ref(&attempt),
            started_at,
        ));
        request.cycle_limit = CHAINJUMP_CYCLE_LIMIT;
        request.gas_limit += 1;
        assert!(!is_recovery_candidate(
            &config,
            &request,
            &requester,
            vk_hash.as_slice(),
            STDIN_URI,
            std::slice::from_ref(&attempt),
            started_at,
        ));
        request.gas_limit = CHAINJUMP_PGU_LIMIT;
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
    fn explicit_price_cap_may_be_below_the_rpc_suggested_default() {
        let config = config();
        let cap = config.proof.maximum_price_per_pgu_wei().unwrap();
        assert_eq!(cap, 1_000_000_000);
        for suggestion in ["660000000", "1000000000", "2000000000"] {
            assert_eq!(
                validate_network_price_cap(cap, 10_000_000, suggestion, "").unwrap(),
                suggestion.parse::<u64>().unwrap()
            );
        }
        // Reserve the configured price, never the server's higher suggestion.
        assert_eq!(
            maximum_proof_request_cost(
                300_000_000_000_000_000,
                cap,
                CHAINJUMP_PGU_LIMIT,
                config.proof.maximum_total_cost_wei().unwrap(),
            )
            .unwrap(),
            10_300_000_000_000_000_000
        );
    }

    #[test]
    fn explicit_price_cap_retains_tick_and_parameter_validation() {
        assert!(validate_network_price_cap(0, 10_000_000, "2000000000", "").is_err());
        assert!(validate_network_price_cap(1_000_000_000, 0, "2000000000", "").is_err());
        assert!(validate_network_price_cap(1_000_000_001, 10_000_000, "2000000000", "").is_err());
        for malformed in ["", "invalid", "-1", "18446744073709551616"] {
            assert!(validate_network_price_cap(1_000_000_000, 10_000_000, malformed, "").is_err());
        }
    }

    #[test]
    fn network_floor_never_raises_the_signed_operator_cap() {
        let cap = 1_000_000_000;
        for floor in ["", "0", "900000000", "1000000000"] {
            assert_eq!(
                validate_network_price_cap(cap, 10_000_000, "2000000000", floor).unwrap(),
                2_000_000_000
            );
        }
        for floor in ["1000000001", "invalid", "-1", "18446744073709551616"] {
            assert!(validate_network_price_cap(cap, 10_000_000, "2000000000", floor).is_err());
        }
    }

    #[test]
    fn total_proof_cost_includes_the_validated_base_fee() {
        assert_eq!(maximum_proof_request_cost(10, 3, 4, 22).unwrap(), 22);
        assert!(maximum_proof_request_cost(11, 3, 4, 22).is_err());
        assert!(maximum_proof_request_cost(u64::MAX, u64::MAX, u64::MAX, u128::MAX).is_ok());

        let config = config();
        let maximum_total_cost = config.proof.maximum_total_cost_wei().unwrap();
        let maximum_price_per_pgu = config.proof.maximum_price_per_pgu_wei().unwrap();
        let two_prove = 2_000_000_000_000_000_000;
        assert_eq!(
            maximum_proof_request_cost(
                two_prove,
                maximum_price_per_pgu,
                CHAINJUMP_PGU_LIMIT,
                maximum_total_cost,
            )
            .unwrap(),
            maximum_total_cost
        );
        assert!(
            maximum_proof_request_cost(
                two_prove + 1,
                maximum_price_per_pgu,
                CHAINJUMP_PGU_LIMIT,
                maximum_total_cost,
            )
            .is_err()
        );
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
