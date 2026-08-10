//! Paid SP1 network proof orchestration used by the state-driven solver.

use std::{
    collections::HashSet,
    fs,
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
    Config, MAX_PROOF_REQUEST_ATTEMPTS, SP1_GROTH16_SELECTOR,
    artifacts::{
        create_private_atomic_temporary, install_private_atomic_temporary, write_private_atomic,
    },
    clients::ProcessClients,
    config::{PGU_PER_PROOF_PRICE_UNIT, PROVE_WEI_PER_PROVE, read_secret_file},
    operation::acquire_prover_operation,
    proof_network::{InvalidProofArtifact, OneShotProofClient, OneShotProofRequest},
    state::{
        PaymentPhase, ProofRequestCandidate, ProofSubmissionAttempt, SharedStage, StateSession,
        StateStore, SwapRecord,
    },
    workflow::{ensure_before_settlement_deadline, parse_bytes32},
};

const SUBMISSION_VISIBILITY_GRACE: Duration = Duration::from_secs(30);
const MAX_SUBMISSION_HISTORY_PAGES: u32 = 100;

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
    pub maximum_total_cost_cap_prove: u128,
    pub requester_balance_cushion_prove: u128,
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

struct ProofOutputPaths<'a> {
    sdk: &'a Path,
    evm: &'a Path,
}

pub(crate) struct ProverClients {
    requester: Address,
    client: Mutex<NetworkClient>,
    one_shot: Mutex<OneShotProofClient>,
    prover: Mutex<NetworkProver>,
    elf: Vec<u8>,
    proving_key: OnceCell<sp1_sdk::SP1ProvingKey>,
}

impl ProverClients {
    pub(crate) async fn new(config: &Config) -> Result<Self> {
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
pub async fn account(config: &Config, clients: &ProcessClients) -> Result<NetworkQuote> {
    let prover = clients.prover(config).await?;
    query_quote(config, prover, format!("{:#x}", prover.requester)).await
}

/// Verify the complete paid-prover trust path before accepting new swap risk.
/// This is deliberately read/idempotent-only from the solver's perspective:
/// program registration is safe to repeat and no proof request is created.
pub(crate) async fn ensure_prebid_ready(
    config: &Config,
    clients: &ProcessClients,
) -> Result<NetworkQuote> {
    let prover = clients.prover(config).await?;
    ensure_program_registered(prover).await?;
    query_quote(config, prover, format!("{:#x}", prover.requester)).await
}

/// Start proof generation from `witness_built` and drive it through local
/// verification. Every paid RPC is precommitted to durable state.
pub async fn submit(
    config: &Config,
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
}

async fn drive_proof(
    config: &Config,
    process_clients: &ProcessClients,
    state: &StateStore,
    swap_id: [u8; 32],
    sdk_proof_path: &Path,
    evm_proof_path: &Path,
) -> Result<B256> {
    let context = network_proof_context(process_clients.prover(config).await?, state, swap_id)?;
    ensure_context_program_registered(&context).await?;
    ensure_stdin_uri(state, swap_id, &context).await?;
    let output_paths = ProofOutputPaths {
        sdk: sdk_proof_path,
        evm: evm_proof_path,
    };

    loop {
        refresh_candidates(config, state, swap_id, &context).await?;
        if !resolve_pending_submission(state, swap_id, context.clients).await? {
            sleep(Duration::from_secs(2)).await;
            continue;
        }

        let (verified, poll) = poll_candidates(
            config,
            state,
            swap_id,
            &context,
            ProofOutputPaths {
                sdk: output_paths.sdk,
                evm: output_paths.evm,
            },
        )
        .await?;
        if let Some(request_id) = verified {
            return Ok(request_id);
        }
        if poll.timely {
            sleep(Duration::from_secs(2)).await;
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
            sleep(Duration::from_secs(2)).await;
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

    ensure_live_proof_context(&process_clients.ethereum, &context.job).await?;
    let requester = format!("{:#x}", context.clients.requester);
    let quote = query_quote(config, context.clients, requester).await?;
    let nonce = context.clients.client.lock().await.get_nonce().await?;
    let started_at = unix_time()?;
    let deadline = started_at
        .checked_add(config.proof.request_timeout_seconds)
        .context("proof request deadline overflow")?;
    let (stdin_uri, attempt_number) = {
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
        let stdin_uri = record
            .proof_stdin_uri
            .clone()
            .context("proof stdin artifact URI is missing")?;
        // A precommit which recovery proved never crossed the paid network
        // boundary does not consume one of the three request slots. Replace
        // such diagnostic records atomically with the next precommit so the
        // durable vector itself remains bounded.
        record
            .proof_submission_attempts
            .retain(|attempt| attempt.may_have_request);
        record
            .proof_submission_attempts
            .push(ProofSubmissionAttempt {
                requester_nonce: nonce,
                started_at,
                deadline,
                base_fee_wei: quote.base_fee_wei,
                maximum_price_per_pgu_wei: quote.configured_price_per_pgu_wei,
                may_have_request: true,
                response_received: false,
            });
        record.proof_submission_pending = true;
        if record.phase == PaymentPhase::WitnessBuilt {
            record.advance(PaymentPhase::ProofSubmitting)?;
        }
        let attempt_number = record.proof_submission_attempts.len();
        store.save()?;
        (stdin_uri, attempt_number)
    };

    let expected_public_values_hash =
        SP1PublicValues::from(&context.job.expected_public_values).hash();
    let request_id = context
        .clients
        .one_shot
        .lock()
        .await
        .request_proof_once(&OneShotProofRequest {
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
        .with_context(|| {
            format!(
                "one-shot proof attempt {}/{} has an unresolved response",
                attempt_number, MAX_PROOF_REQUEST_ATTEMPTS
            )
        })?;
    // The response time is a conservative upper bound on server creation
    // time, so using it cannot trigger an auction replacement too early.
    let candidate_created_at = unix_time()?.clamp(started_at, deadline.saturating_sub(1));

    let mut store = open_state(state)?;
    let record = store.state.record_mut(&key)?;
    let attempt = record
        .proof_submission_attempts
        .last_mut()
        .context("proof response has no durable submission attempt")?;
    ensure!(
        attempt.requester_nonce == nonce && attempt.deadline == deadline,
        "proof response does not match the latest durable attempt"
    );
    attempt.response_received = true;
    merge_candidate(
        record,
        ProofRequestCandidate {
            request_id: format!("{request_id:#x}"),
            requester_nonce: nonce,
            created_at: candidate_created_at,
            deadline,
            locally_rejected: false,
        },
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
    context: &NetworkProofContext<'_>,
) -> Result<()> {
    let key = format!("0x{}", hex::encode(swap_id));
    let (attempts, stdin_uri, assigned_request_ids) = {
        let store = open_state(state)?;
        let record = store
            .state
            .record(&key)?
            .context("swap has no local state")?;
        if record.proof_submission_attempts.is_empty() {
            return Ok(());
        }
        let now = unix_time()?;
        let needs_discovery = record.proof_submission_pending
            || record.proof_submission_attempts.iter().any(|attempt| {
                if !attempt.may_have_request {
                    return false;
                }
                let tracked = record.proof_request_candidates.iter().any(|candidate| {
                    candidate.requester_nonce == attempt.requester_nonce
                        && candidate.deadline == attempt.deadline
                });
                !tracked
                    || (!attempt.response_received
                        && now
                            < attempt
                                .started_at
                                .saturating_add(SUBMISSION_VISIBILITY_GRACE.as_secs()))
            });
        if !needs_discovery {
            return Ok(());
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
        context.clients,
        &stdin_uri,
        &attempts,
        &assigned_request_ids,
    )
    .await?;
    if recovered.is_empty() {
        return Ok(());
    }

    let mut store = open_state(state)?;
    let record = store.state.record_mut(&key)?;
    let mut changed = false;
    for candidate in recovered {
        changed |= merge_candidate(record, candidate)?;
    }
    if record.proof_submission_pending
        && record
            .proof_submission_attempts
            .last()
            .is_some_and(|latest| {
                record.proof_request_candidates.iter().any(|candidate| {
                    candidate.requester_nonce == latest.requester_nonce
                        && candidate.deadline == latest.deadline
                })
            })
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
    Ok(())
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
                Some(started_at.saturating_sub(5)),
                Some(now.saturating_add(5)),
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
            attempt.may_have_request
                && attempt.requester_nonce == nonce
                && request_matches_attempt(&request, attempt)
        }) else {
            continue;
        };
        recovered.push(ProofRequestCandidate {
            request_id: format!("{request_id:#x}"),
            requester_nonce: nonce,
            created_at: request.created_at,
            deadline: attempt.deadline,
            locally_rejected: false,
        });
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
        && request.created_at <= now.saturating_add(30)
        && attempts
            .iter()
            .any(|attempt| attempt.may_have_request && request_matches_attempt(request, attempt))
}

fn request_matches_attempt(
    request: &NetworkProofRequest,
    attempt: &ProofSubmissionAttempt,
) -> bool {
    request.created_at >= attempt.started_at.saturating_sub(5)
        && request.created_at <= attempt.deadline
        && request.deadline == attempt.deadline
}

fn merge_candidate(record: &mut SwapRecord, candidate: ProofRequestCandidate) -> Result<bool> {
    if let Some(existing) = record.proof_request_candidates.iter_mut().find(|existing| {
        existing
            .request_id
            .eq_ignore_ascii_case(&candidate.request_id)
    }) {
        let rejected = existing.locally_rejected;
        let changed = existing.requester_nonce != candidate.requester_nonce
            || existing.created_at != candidate.created_at
            || existing.deadline != candidate.deadline;
        *existing = candidate;
        existing.locally_rejected = rejected;
        return Ok(changed);
    }
    record.proof_request_candidates.push(candidate);
    Ok(true)
}

async fn resolve_pending_submission(
    state: &StateStore,
    swap_id: [u8; 32],
    clients: &ProverClients,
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
            store.state.record_mut(&key)?.proof_submission_pending = false;
            store.save()?;
            return Ok(true);
        }
        latest.clone()
    };

    let current_nonce = clients.client.lock().await.get_nonce().await?;
    ensure!(
        current_nonce >= latest.requester_nonce,
        "SP1 requester nonce moved backwards"
    );
    let elapsed = unix_time()?.saturating_sub(latest.started_at);
    if current_nonce == latest.requester_nonce && elapsed < SUBMISSION_VISIBILITY_GRACE.as_secs() {
        return Ok(false);
    }

    let mut store = open_state(state)?;
    let record = store.state.record_mut(&key)?;
    ensure!(
        record.proof_submission_pending,
        "proof submission response was resolved concurrently"
    );
    record.proof_submission_pending = false;
    if current_nonce == latest.requester_nonce {
        let attempt = record
            .proof_submission_attempts
            .last_mut()
            .context("pending proof submission has no attempt")?;
        ensure!(
            attempt.requester_nonce == latest.requester_nonce
                && attempt.deadline == latest.deadline,
            "pending proof attempt changed"
        );
        attempt.may_have_request = false;
    }
    store.save()?;
    Ok(true)
}

async fn poll_candidates(
    config: &Config,
    state: &StateStore,
    swap_id: [u8; 32],
    context: &NetworkProofContext<'_>,
    output_paths: ProofOutputPaths<'_>,
) -> Result<(Option<B256>, CandidatePoll)> {
    let key = format!("0x{}", hex::encode(swap_id));
    let (candidates, attempts) = {
        let store = open_state(state)?;
        let record = store
            .state
            .record(&key)?
            .context("swap has no local state")?;
        (
            record.proof_request_candidates.clone(),
            record.proof_submission_attempts.clone(),
        )
    };
    let mut poll = CandidatePoll::default();
    let now = unix_time()?;
    for attempt in &attempts {
        let tracked = candidates.iter().any(|candidate| {
            candidate.requester_nonce == attempt.requester_nonce
                && candidate.deadline == attempt.deadline
        });
        if attempt.may_have_request && !tracked && now < attempt.deadline {
            poll.timely = true;
            poll.possible = true;
        }
    }

    for candidate in candidates {
        if candidate.locally_rejected {
            continue;
        }
        let request_id =
            B256::from_str(&candidate.request_id).context("parsing proof request candidate ID")?;
        let status_result = context
            .clients
            .one_shot
            .lock()
            .await
            .get_proof_request_status_bounded(request_id)
            .await;
        let (status, proof) = match status_result {
            Ok(result) => result,
            Err(error) => {
                if error.downcast_ref::<InvalidProofArtifact>().is_some() {
                    reject_candidate(state, swap_id, request_id)?;
                } else if now < candidate.deadline {
                    poll.timely = true;
                    poll.possible = true;
                }
                continue;
            }
        };
        if status.deadline() != candidate.deadline {
            if now < candidate.deadline {
                poll.timely = true;
                poll.possible = true;
            }
            continue;
        }
        let (Ok(fulfillment), Ok(execution)) = (
            FulfillmentStatus::try_from(status.fulfillment_status()),
            ExecutionStatus::try_from(status.execution_status()),
        ) else {
            if now < candidate.deadline {
                poll.timely = true;
                poll.possible = true;
            }
            continue;
        };
        if fulfillment == FulfillmentStatus::Fulfilled {
            let Some(proof) = proof else {
                if now < candidate.deadline {
                    poll.timely = true;
                    poll.possible = true;
                }
                continue;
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
                return Ok((Some(request_id), poll));
            }
            reject_candidate(state, swap_id, request_id)?;
            continue;
        }

        let terminal = matches!(
            fulfillment,
            FulfillmentStatus::Unfulfillable
                | FulfillmentStatus::Reverted
                | FulfillmentStatus::Expired
        ) || matches!(
            execution,
            ExecutionStatus::Unexecutable | ExecutionStatus::ValidationFailed
        );
        let before_deadline = now < candidate.deadline;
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
        }
    }
    Ok((None, poll))
}

fn proof_request_attempt_count(record: &SwapRecord) -> usize {
    record
        .proof_submission_attempts
        .iter()
        .filter(|attempt| attempt.may_have_request)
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
        !record.proof_submission_pending,
        "cannot finalize a proof while a requester nonce is unresolved"
    );
    ensure!(
        record.proof_request_candidates.iter().any(|candidate| {
            !candidate.locally_rejected && candidate.request_id.eq_ignore_ascii_case(&request_text)
        }),
        "verified proof request is absent from candidate history"
    );
    record.proof_request_id = Some(request_text);
    record.sdk_proof_path = Some(output_paths.sdk.to_path_buf());
    record.evm_proof_path = Some(output_paths.evm.to_path_buf());
    record.advance(PaymentPhase::ProofReady)?;
    store.save()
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
    // precommit did create a request, even if automatic nonce/history recovery
    // had previously classified it as unsubmitted.
    let latest = record
        .proof_submission_attempts
        .last_mut()
        .context("request adoption has no durable proof attempt")?;
    latest.may_have_request = true;
    let latest = latest.clone();
    merge_candidate(
        record,
        ProofRequestCandidate {
            request_id: format!("{request_id:#x}"),
            requester_nonce: latest.requester_nonce,
            created_at: latest.started_at,
            deadline: latest.deadline,
            locally_rejected: false,
        },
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
    let maximum_cost = u128::from(base_fee)
        .checked_add(
            u128::from(maximum_price_per_pgu_wei)
                .checked_mul(u128::from(CHAINJUMP_PGU_LIMIT))
                .context("proof request variable cost overflow")?,
        )
        .context("proof request cost overflow")?;
    ensure!(
        maximum_cost <= maximum_total_cost_wei,
        "proof request cap exceeds configured maximum total cost"
    );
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
        maximum_total_cost_cap_prove: config.proof.maximum_total_cost_prove,
        requester_balance_cushion_prove: config.proof.requester_balance_cushion_prove,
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

fn install_crypto_provider() {
    let _ = rustls::crypto::ring::default_provider().install_default();
}

#[cfg(test)]
mod tests {
    use std::str::FromStr as _;

    use alloy::primitives::B256;
    use sp1_sdk::{
        SP1_CIRCUIT_VERSION,
        network::proto::auction_types::{FulfillmentStrategy, ProofMode, ProofRequest},
    };

    use super::{
        ensure_approved_vkey, format_prove, format_prove_per_billion_pgu, is_recovery_candidate,
        load_approved_elf,
    };
    use crate::{
        CHAINJUMP_CYCLE_LIMIT, CHAINJUMP_PGU_LIMIT, CHAINJUMP_PROGRAM_VKEY, Config,
        state::ProofSubmissionAttempt,
    };

    fn config() -> Config {
        toml::from_str(include_str!("../config/example.toml")).unwrap()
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
            may_have_request: true,
            response_received: false,
        }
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
            load_approved_elf(std::path::Path::new(
                "../chainjump/artifacts/chainjump-program"
            ))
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
}
