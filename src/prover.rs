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
    Elf, HashableKey as _, NetworkProver, ProveRequest as _, Prover as _, ProvingKey as _,
    SP1_CIRCUIT_VERSION, SP1Proof, SP1ProofWithPublicValues, SP1Stdin,
    network::{
        NetworkClient, NetworkMode,
        proto::{
            GetFilteredProofRequestsResponse, GetProofRequestParamsResponse as ParamsResponse,
            auction_types::{FulfillmentStrategy, ProofMode, ProofRequest as NetworkProofRequest},
        },
        signer::NetworkSigner,
    },
};

use crate::{
    CHAINJUMP_ELF_SHA256, CHAINJUMP_PROGRAM_VKEY, Config, SP1_GROTH16_SELECTOR,
    config::{PGU_PER_PROOF_PRICE_UNIT, PROVE_WEI_PER_PROVE, read_secret_file},
    ethereum::ChainjumpContract,
    state::{PaymentPhase, ProverOperationGuard, SharedStage, StateStore},
    workflow::{ensure_before_settlement_deadline, parse_bytes32},
};

const SUBMISSION_VISIBILITY_GRACE: Duration = Duration::from_secs(30);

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

struct NetworkProofContext {
    job: ProofJob,
    requester: Address,
    client: NetworkClient,
    prover: NetworkProver,
    proving_key: sp1_sdk::SP1ProvingKey,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum SubmissionRecovery {
    Adopt(B256),
    Resubmit,
    WaitForHistory,
}

/// Submit, recover, or resume the one proof request associated with a swap.
/// This is the state-driven entry point used by the one-command runner.
pub async fn advance_proof(
    config: &Config,
    swap_id: [u8; 32],
    sdk_proof_path: &Path,
    evm_proof_path: &Path,
) -> Result<B256> {
    let key = format!("0x{}", hex::encode(swap_id));
    let phase = {
        let store = open_state(config)?;
        store
            .state
            .ensure_shared_stage_turn(&key, SharedStage::Prover)?;
        store
            .state
            .record(&key)?
            .context("swap has no local state")?
            .phase
    };
    match phase {
        PaymentPhase::WitnessBuilt => submit(config, swap_id, sdk_proof_path, evm_proof_path).await,
        PaymentPhase::ProofSubmitting => {
            recover_submission(config, swap_id, sdk_proof_path, evm_proof_path).await
        }
        PaymentPhase::ProofRequested => {
            resume(config, swap_id, sdk_proof_path, evm_proof_path).await
        }
        phase if phase >= PaymentPhase::ProofReady => {
            let store = open_state(config)?;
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
pub async fn account(config: &Config) -> Result<NetworkQuote> {
    install_crypto_provider();
    let signer = read_network_signer(config)?;
    let requester = format!("{:#x}", signer.address());
    let client = NetworkClient::new(
        signer,
        config.proof.network_rpc_url.as_str(),
        NetworkMode::Mainnet,
    );
    query_quote(config, &client, requester).await
}

/// Verify the complete paid-prover trust path before accepting new swap risk.
/// This is deliberately read/idempotent-only from the solver's perspective:
/// program registration is safe to repeat and no proof request is created.
pub(crate) async fn ensure_prebid_ready(config: &Config) -> Result<NetworkQuote> {
    install_crypto_provider();
    let elf = load_approved_elf(&config.proof.elf_path)?;
    let signer = read_network_signer(config)?;
    let requester = signer.address();
    let client = NetworkClient::new(
        signer.clone(),
        config.proof.network_rpc_url.as_str(),
        NetworkMode::Mainnet,
    );
    let prover = NetworkProver::new(
        signer,
        config.proof.network_rpc_url.as_str(),
        NetworkMode::Mainnet,
    )
    .await;
    let proving_key = prover
        .setup(Elf::from(elf))
        .await
        .context("setting up reviewed Chainjump ELF during bid admission")?;
    ensure_approved_vkey(&proving_key.verifying_key().bytes32())?;
    ensure_program_registered_parts(&prover, &proving_key, &client).await?;
    query_quote(config, &client, format!("{requester:#x}")).await
}

/// Submit a paid request from `witness_built`. The requester nonce and start time are
/// durable before the network call so an interrupted response can be recovered
/// automatically.
pub async fn submit(
    config: &Config,
    swap_id: [u8; 32],
    sdk_proof_path: &Path,
    evm_proof_path: &Path,
) -> Result<B256> {
    install_crypto_provider();
    ensure_proof_outputs_absent(sdk_proof_path, evm_proof_path)?;
    let context = network_proof_context(config, swap_id).await?;
    ensure_program_registered(&context).await?;
    ensure_live_proof_context(config, &context.job).await?;
    let requester = format!("{:#x}", context.requester);
    let quote = query_quote(config, &context.client, requester).await?;
    let request_id = request_new_proof(config, swap_id, &context, &quote).await?;

    wait_verify_and_save(
        config,
        &context.prover,
        &context.proving_key,
        request_id,
        swap_id,
        &context.job.expected_public_values,
        ProofOutputPaths {
            sdk: sdk_proof_path,
            evm: evm_proof_path,
        },
    )
    .await?;
    Ok(request_id)
}

async fn recover_submission(
    config: &Config,
    swap_id: [u8; 32],
    sdk_proof_path: &Path,
    evm_proof_path: &Path,
) -> Result<B256> {
    install_crypto_provider();
    ensure_proof_outputs_absent(sdk_proof_path, evm_proof_path)?;
    let context = network_proof_context(config, swap_id).await?;
    let key = format!("0x{}", hex::encode(swap_id));
    let (submitted_nonce, started_at, assigned_request_ids) = {
        let store = open_state(config)?;
        let record = store
            .state
            .record(&key)?
            .context("swap has no local state")?;
        ensure!(
            record.phase == PaymentPhase::ProofSubmitting,
            "proof recovery is allowed only from proof_submitting"
        );
        let submitted_nonce = record
            .proof_submission_requester_nonce
            .context("proof state omitted requester nonce")?;
        let started_at = record
            .proof_submission_started_at
            .context("proof state omitted submission time")?;
        let assigned_request_ids = store
            .state
            .swaps
            .iter()
            .filter(|(candidate_key, _)| *candidate_key != &key)
            .filter_map(|(_, candidate)| candidate.proof_request_id.as_deref())
            .filter_map(|request_id| B256::from_str(request_id).ok())
            .map(|request_id| request_id.to_vec())
            .collect::<HashSet<_>>();
        (submitted_nonce, started_at, assigned_request_ids)
    };
    let current_nonce = context.client.get_nonce().await?;

    let recovered = discover_submitted_request(
        config,
        &context.client,
        context.requester.as_slice(),
        started_at,
        &assigned_request_ids,
    )
    .await?;
    let elapsed = unix_time()?.saturating_sub(started_at);
    let request_id =
        match submission_recovery_action(submitted_nonce, current_nonce, elapsed, recovered)? {
            SubmissionRecovery::Adopt(request_id) => {
                let mut store = open_state(config)?;
                record_request_id(&mut store, &key, request_id)?;
                store.save()?;
                request_id
            }
            SubmissionRecovery::Resubmit => {
                ensure_program_registered(&context).await?;
                ensure_live_proof_context(config, &context.job).await?;
                let requester = format!("{:#x}", context.requester);
                let quote = query_quote(config, &context.client, requester).await?;
                request_new_proof_with_store(
                    config,
                    swap_id,
                    &context,
                    &quote,
                    PaymentPhase::ProofSubmitting,
                )
                .await?
            }
            SubmissionRecovery::WaitForHistory => {
                bail!("interrupted proof request is not visible yet; waiting before resubmission")
            }
        };

    wait_verify_and_save(
        config,
        &context.prover,
        &context.proving_key,
        request_id,
        swap_id,
        &context.job.expected_public_values,
        ProofOutputPaths {
            sdk: sdk_proof_path,
            evm: evm_proof_path,
        },
    )
    .await?;
    Ok(request_id)
}

fn submission_recovery_action(
    submitted_nonce: u64,
    current_nonce: u64,
    elapsed_seconds: u64,
    recovered: Option<B256>,
) -> Result<SubmissionRecovery> {
    ensure!(
        current_nonce >= submitted_nonce,
        "SP1 requester nonce moved backwards"
    );
    if let Some(request_id) = recovered {
        return Ok(SubmissionRecovery::Adopt(request_id));
    }
    if current_nonce > submitted_nonce || elapsed_seconds < SUBMISSION_VISIBILITY_GRACE.as_secs() {
        return Ok(SubmissionRecovery::WaitForHistory);
    }
    Ok(SubmissionRecovery::Resubmit)
}

async fn ensure_program_registered(context: &NetworkProofContext) -> Result<()> {
    ensure_program_registered_parts(&context.prover, &context.proving_key, &context.client).await
}

async fn ensure_program_registered_parts(
    prover: &NetworkProver,
    proving_key: &sp1_sdk::SP1ProvingKey,
    client: &NetworkClient,
) -> Result<()> {
    let expected = B256::from_str(CHAINJUMP_PROGRAM_VKEY)?;
    let registered = prover
        .register_program(proving_key.verifying_key(), proving_key.elf())
        .await
        .context("registering the reviewed Chainjump program")?;
    ensure!(
        registered == expected,
        "SP1 registered an unexpected program vkey"
    );
    ensure!(
        client
            .get_program(expected)
            .await
            .context("confirming reviewed Chainjump program registration")?
            .is_some(),
        "reviewed Chainjump program registration is not visible"
    );
    Ok(())
}

async fn network_proof_context(config: &Config, swap_id: [u8; 32]) -> Result<NetworkProofContext> {
    let job = load_job(config, swap_id, PaymentPhase::WitnessBuilt)?;
    let elf = load_approved_elf(&config.proof.elf_path)?;
    let signer = read_network_signer(config)?;
    let requester = signer.address();
    let client = NetworkClient::new(
        signer.clone(),
        config.proof.network_rpc_url.as_str(),
        NetworkMode::Mainnet,
    );
    let prover = NetworkProver::new(
        signer,
        config.proof.network_rpc_url.as_str(),
        NetworkMode::Mainnet,
    )
    .await;
    let proving_key = prover
        .setup(Elf::from(elf))
        .await
        .context("setting up reviewed Chainjump ELF")?;
    ensure_approved_vkey(&proving_key.verifying_key().bytes32())?;
    Ok(NetworkProofContext {
        job,
        requester,
        client,
        prover,
        proving_key,
    })
}

async fn request_new_proof(
    config: &Config,
    swap_id: [u8; 32],
    context: &NetworkProofContext,
    quote: &NetworkQuote,
) -> Result<B256> {
    request_new_proof_with_store(config, swap_id, context, quote, PaymentPhase::WitnessBuilt).await
}

async fn request_new_proof_with_store(
    config: &Config,
    swap_id: [u8; 32],
    context: &NetworkProofContext,
    quote: &NetworkQuote,
    expected_phase: PaymentPhase,
) -> Result<B256> {
    let _prover_operation = ProverOperationGuard::acquire(&config.storage.state_file)?;
    let key = format!("0x{}", hex::encode(swap_id));
    let nonce = context.client.get_nonce().await?;
    let started_at = unix_time()?;
    {
        let mut store = open_state(config)?;
        store
            .state
            .ensure_shared_stage_turn(&key, SharedStage::Prover)?;
        let phase = store
            .state
            .record(&key)?
            .context("swap has no local state")?
            .phase;
        ensure!(phase == expected_phase, "proof submission phase changed");
        ensure!(
            !store.state.swaps.iter().any(|(candidate_key, record)| {
                candidate_key != &key
                    && matches!(
                        record.phase,
                        PaymentPhase::ProofSubmitting | PaymentPhase::ProofRequested
                    )
            }),
            "another swap has an unresolved proof request in this requester domain"
        );
        let record = store.state.record_mut(&key)?;
        record.proof_submission_requester_nonce = Some(nonce);
        record.proof_submission_started_at = Some(started_at);
        record.advance(PaymentPhase::ProofSubmitting)?;
        store.save()?;
    }

    let mut stdin = SP1Stdin::new();
    stdin.write_vec(context.job.witness.clone());
    let request_id = context
        .prover
        .prove(&context.proving_key, stdin)
        .groth16()
        .cycle_limit(config.proof.cycle_limit)
        .gas_limit(config.proof.pgu_limit)
        .skip_simulation(true)
        .timeout(Duration::from_secs(config.proof.request_timeout_seconds))
        .min_auction_period(config.proof.minimum_auction_period_seconds)
        .max_price_per_pgu(quote.configured_price_per_pgu_wei)
        .request()
        .await
        .context("submitting Chainjump Groth16 proof request")?;
    let mut store = open_state(config)?;
    record_request_id(&mut store, &key, request_id)?;
    store.save()?;
    Ok(request_id)
}

async fn discover_submitted_request(
    config: &Config,
    client: &NetworkClient,
    requester: &[u8],
    started_at: u64,
    assigned_request_ids: &HashSet<Vec<u8>>,
) -> Result<Option<B256>> {
    let now = unix_time()?;
    let vk_hash = B256::from_str(CHAINJUMP_PROGRAM_VKEY)
        .context("parsing approved program vkey")?
        .to_vec();
    let response = client
        .get_filtered_proof_requests(
            Some(format!("sp1-{SP1_CIRCUIT_VERSION}")),
            None,
            None,
            None,
            Some(vk_hash.clone()),
            Some(requester.to_vec()),
            None,
            Some(started_at.saturating_sub(5)),
            Some(now.saturating_add(5)),
            Some(100),
            None,
            Some(ProofMode::Groth16 as i32),
            None,
            None,
            None,
            None,
        )
        .await
        .context("discovering interrupted proof request")?;
    let GetFilteredProofRequestsResponse::Auction(response) = response else {
        bail!("SP1 mainnet returned a non-auction request list");
    };
    let mut candidates = response
        .requests
        .into_iter()
        .filter(|request| {
            !assigned_request_ids.contains(&request.request_id)
                && is_recovery_candidate(config, request, requester, &vk_hash, started_at, now)
        })
        .collect::<Vec<_>>();
    candidates.sort_by(|left, right| {
        right
            .fulfilled_at
            .is_some()
            .cmp(&left.fulfilled_at.is_some())
            .then_with(|| right.created_at.cmp(&left.created_at))
            .then_with(|| right.request_id.cmp(&left.request_id))
    });
    let Some(request) = candidates.into_iter().next() else {
        return Ok(None);
    };
    ensure!(
        request.request_id.len() == 32,
        "recovered proof request ID is not 32 bytes"
    );
    Ok(Some(B256::from_slice(&request.request_id)))
}

fn is_recovery_candidate(
    config: &Config,
    request: &NetworkProofRequest,
    requester: &[u8],
    vk_hash: &[u8],
    started_at: u64,
    now: u64,
) -> bool {
    request.request_id.len() == 32
        && request.requester == requester
        && request.vk_hash == vk_hash
        && request.version == format!("sp1-{SP1_CIRCUIT_VERSION}")
        && request.mode == ProofMode::Groth16 as i32
        && request.strategy == FulfillmentStrategy::Auction as i32
        && request.cycle_limit == config.proof.cycle_limit
        && request.gas_limit == config.proof.pgu_limit
        && request.min_auction_period == config.proof.minimum_auction_period_seconds
        && request
            .max_price_per_pgu
            .as_deref()
            .and_then(|value| value.parse::<u64>().ok())
            == config.proof.maximum_price_per_pgu_wei().ok()
        && request.created_at >= started_at.saturating_sub(5)
        && request.created_at <= now.saturating_add(30)
        && request.deadline >= started_at
        && request.deadline
            <= started_at
                .saturating_add(config.proof.request_timeout_seconds)
                .saturating_add(30)
        && !request.is_canceled
        && request.error == 0
}

fn record_request_id(store: &mut StateStore, key: &str, request_id: B256) -> Result<()> {
    let request_text = format!("{request_id:#x}");
    ensure!(
        !store.state.swaps.iter().any(|(candidate_key, record)| {
            candidate_key != key
                && record
                    .proof_request_id
                    .as_deref()
                    .is_some_and(|candidate| candidate.eq_ignore_ascii_case(&request_text))
        }),
        "proof request ID is already assigned to another swap"
    );
    let record = store.state.record_mut(key)?;
    ensure!(
        record.phase == PaymentPhase::ProofSubmitting,
        "proof request ID can be recorded only from proof_submitting"
    );
    record.proof_request_id = Some(request_text);
    record.advance(PaymentPhase::ProofRequested)
}

fn unix_time() -> Result<u64> {
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .context("system clock is before the Unix epoch")?
        .as_secs())
}

/// Resume a recorded request without submitting another paid request.
pub async fn resume(
    config: &Config,
    swap_id: [u8; 32],
    sdk_proof_path: &Path,
    evm_proof_path: &Path,
) -> Result<B256> {
    install_crypto_provider();
    let job = load_job(config, swap_id, PaymentPhase::ProofRequested)?;
    let key = format!("0x{}", hex::encode(swap_id));
    let request_id = {
        let store = open_state(config)?;
        let record = store
            .state
            .record(&key)?
            .context("swap has no local state")?;
        ensure!(
            record.phase == PaymentPhase::ProofRequested,
            "proof resume is allowed only while a request is pending"
        );
        B256::from_str(
            record
                .proof_request_id
                .as_deref()
                .context("proof request ID is missing")?,
        )
        .context("parsing proof request ID")?
    };
    let elf = load_approved_elf(&config.proof.elf_path)?;
    let signer = read_network_signer(config)?;
    let prover = NetworkProver::new(
        signer,
        config.proof.network_rpc_url.as_str(),
        NetworkMode::Mainnet,
    )
    .await;
    let proving_key = prover
        .setup(Elf::from(elf))
        .await
        .context("setting up reviewed Chainjump ELF")?;
    ensure_approved_vkey(&proving_key.verifying_key().bytes32())?;
    wait_verify_and_save(
        config,
        &prover,
        &proving_key,
        request_id,
        swap_id,
        &job.expected_public_values,
        ProofOutputPaths {
            sdk: sdk_proof_path,
            evm: evm_proof_path,
        },
    )
    .await?;
    Ok(request_id)
}

/// Manually override automatic request discovery with a known request ID.
pub fn adopt_request(config: &Config, swap_id: [u8; 32], request_id: B256) -> Result<()> {
    let _prover_operation = ProverOperationGuard::acquire(&config.storage.state_file)?;
    let key = format!("0x{}", hex::encode(swap_id));
    let mut store = open_state(config)?;
    record_request_id(&mut store, &key, request_id)?;
    store.save()
}

async fn wait_verify_and_save(
    config: &Config,
    prover: &NetworkProver,
    proving_key: &sp1_sdk::SP1ProvingKey,
    request_id: B256,
    swap_id: [u8; 32],
    expected_public_values: &[u8],
    output_paths: ProofOutputPaths<'_>,
) -> Result<()> {
    let proof = prover
        .wait_proof(
            request_id,
            Some(Duration::from_secs(config.proof.request_timeout_seconds)),
            Some(Duration::from_secs(config.proof.auction_timeout_seconds)),
        )
        .await
        .context("waiting for Chainjump Groth16 proof")?;
    ensure!(
        matches!(&proof.proof, SP1Proof::Groth16(_)),
        "network returned a non-Groth16 proof"
    );
    ensure!(
        proof.public_values.as_slice() == expected_public_values,
        "proof public values do not match the live award and payment txid"
    );
    prover
        .verify(&proof, proving_key.verifying_key(), None)
        .context("locally verifying downloaded Chainjump proof")?;
    let evm_bytes = proof.bytes();
    ensure!(
        evm_bytes.starts_with(&SP1_GROTH16_SELECTOR),
        "proof has the wrong EVM route selector"
    );
    save_sdk_proof(&proof, output_paths.sdk)?;
    write_private_new_or_same(
        output_paths.evm,
        format!("0x{}\n", hex::encode(&evm_bytes)).as_bytes(),
    )?;

    // Request IDs are not a swap-domain key. Locate the unique matching record
    // and update it after both proof files are durable.
    let mut store = open_state(config)?;
    let request_text = format!("{request_id:#x}");
    let mut matched = None;
    for (key, record) in &store.state.swaps {
        if record
            .proof_request_id
            .as_deref()
            .is_some_and(|candidate| candidate.eq_ignore_ascii_case(&request_text))
        {
            ensure!(
                matched.is_none(),
                "proof request ID is assigned to multiple swaps"
            );
            matched = Some(key.clone());
        }
    }
    let key = matched.context("proof request ID is absent from solver state")?;
    ensure!(
        key == format!("0x{}", hex::encode(swap_id)),
        "proof request swap mismatch"
    );
    let record = store.state.record_mut(&key)?;
    record.sdk_proof_path = Some(output_paths.sdk.to_path_buf());
    record.evm_proof_path = Some(output_paths.evm.to_path_buf());
    record.advance(PaymentPhase::ProofReady)?;
    store.save()
}

fn load_job(config: &Config, swap_id: [u8; 32], minimum_phase: PaymentPhase) -> Result<ProofJob> {
    let key = format!("0x{}", hex::encode(swap_id));
    let store = open_state(config)?;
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

async fn ensure_live_proof_context(config: &Config, job: &ProofJob) -> Result<()> {
    let contract = ChainjumpContract::connect(&config.ethereum, true).await?;
    contract.verify_reviewed_deployment().await?;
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
    client: &NetworkClient,
    requester: String,
) -> Result<NetworkQuote> {
    let maximum_price_per_pgu_wei = config.proof.maximum_price_per_pgu_wei()?;
    let maximum_total_cost_wei = config.proof.maximum_total_cost_wei()?;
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
                .checked_mul(u128::from(config.proof.pgu_limit))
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
    Ok(NetworkQuote {
        requester,
        balance_wei,
        market_price_per_pgu_wei: market.wei,
        market_price_as_of: market.as_of,
        base_fee_wei: base_fee,
        configured_price_per_pgu_wei: maximum_price_per_pgu_wei,
        pgu_limit: config.proof.pgu_limit,
        maximum_cost_wei: maximum_cost,
        maximum_total_cost_cap_prove: config.proof.maximum_total_cost_prove,
        requester_balance_cushion_prove: config.proof.requester_balance_cushion_prove,
    })
}

fn read_network_signer(config: &Config) -> Result<NetworkSigner> {
    let key = read_secret_file(&config.proof.requester_key_file)?;
    let signer = NetworkSigner::local(key.trim()).context("parsing SP1 requester private key")?;
    let expected = Address::from_str(&config.proof.expected_requester_address)
        .context("parsing expected SP1 requester address")?;
    ensure!(
        signer.address() == expected,
        "SP1 requester key does not match expected_requester_address"
    );
    Ok(signer)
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
    reject_sensitive_symlink(path)?;
    if path.exists() {
        ensure_private_regular_file(path)?;
        let existing = SP1ProofWithPublicValues::load(path)
            .with_context(|| format!("loading existing SDK proof {}", path.display()))?;
        ensure!(
            existing.bytes() == proof.bytes(),
            "existing SDK proof differs"
        );
        ensure!(
            existing.public_values.as_slice() == proof.public_values.as_slice(),
            "existing SDK proof journal differs"
        );
        return Ok(());
    }
    let parent = output_parent(path);
    fs::create_dir_all(parent)
        .with_context(|| format!("creating proof directory {}", parent.display()))?;
    let temporary = tempfile::NamedTempFile::new_in(parent)
        .with_context(|| format!("creating temporary proof in {}", parent.display()))?;
    proof
        .save(temporary.path())
        .with_context(|| format!("saving temporary SDK proof for {}", path.display()))?;
    set_owner_only(temporary.path())?;
    temporary.as_file().sync_all()?;
    temporary
        .persist_noclobber(path)
        .map_err(|error| error.error)
        .with_context(|| format!("installing SDK proof {}", path.display()))?;
    sync_parent(path)
}

fn write_private_new_or_same(path: &Path, bytes: &[u8]) -> Result<()> {
    reject_sensitive_symlink(path)?;
    if path.exists() {
        ensure_private_regular_file(path)?;
        ensure!(
            fs::read(path)? == bytes,
            "existing proof output differs: {}",
            path.display()
        );
        return Ok(());
    }
    fs::create_dir_all(output_parent(path))?;
    let mut options = fs::OpenOptions::new();
    options.create_new(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600);
    }
    use std::io::Write as _;
    let mut file = options.open(path)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    sync_parent(path)
}

fn ensure_proof_outputs_absent(sdk: &Path, evm: &Path) -> Result<()> {
    reject_sensitive_symlink(sdk)?;
    reject_sensitive_symlink(evm)?;
    ensure!(!sdk.exists(), "SDK proof output already exists; use resume");
    ensure!(!evm.exists(), "EVM proof output already exists; use resume");
    Ok(())
}

fn reject_sensitive_symlink(path: &Path) -> Result<()> {
    match fs::symlink_metadata(path) {
        Ok(metadata) => {
            ensure!(
                !metadata.file_type().is_symlink(),
                "refusing symlink for proof output: {}",
                path.display()
            );
            Ok(())
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error).with_context(|| format!("inspecting {}", path.display())),
    }
}

fn ensure_private_regular_file(path: &Path) -> Result<()> {
    let metadata = fs::metadata(path)?;
    ensure!(
        metadata.is_file(),
        "proof output is not a regular file: {}",
        path.display()
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        ensure!(
            metadata.permissions().mode() & 0o077 == 0,
            "proof output is accessible by group or others: {}",
            path.display()
        );
    }
    Ok(())
}

fn output_parent(path: &Path) -> &Path {
    path.parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
}

fn sync_parent(path: &Path) -> Result<()> {
    let parent = output_parent(path);
    fs::File::open(parent)
        .with_context(|| format!("opening proof directory {}", parent.display()))?
        .sync_all()
        .with_context(|| format!("syncing proof directory {}", parent.display()))
}

fn set_owner_only(path: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    }
    Ok(())
}

fn open_state(config: &Config) -> Result<StateStore> {
    StateStore::open(&config.storage.state_file, &config.state_domain())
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
        SUBMISSION_VISIBILITY_GRACE, SubmissionRecovery, ensure_approved_vkey, format_prove,
        format_prove_per_billion_pgu, is_recovery_candidate, load_approved_elf,
        submission_recovery_action,
    };
    use crate::{CHAINJUMP_PROGRAM_VKEY, Config};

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

    fn matching_request(config: &Config, requester: &[u8], started_at: u64) -> ProofRequest {
        ProofRequest {
            request_id: vec![0x11; 32],
            vk_hash: B256::from_str(CHAINJUMP_PROGRAM_VKEY).unwrap().to_vec(),
            version: format!("sp1-{SP1_CIRCUIT_VERSION}"),
            mode: ProofMode::Groth16 as i32,
            strategy: FulfillmentStrategy::Auction as i32,
            deadline: started_at + config.proof.request_timeout_seconds,
            cycle_limit: config.proof.cycle_limit,
            requester: requester.to_vec(),
            created_at: started_at,
            gas_limit: config.proof.pgu_limit,
            min_auction_period: config.proof.minimum_auction_period_seconds,
            max_price_per_pgu: Some(
                config
                    .proof
                    .maximum_price_per_pgu_wei()
                    .unwrap()
                    .to_string(),
            ),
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
        let mut request = matching_request(&config, &requester, started_at);
        assert!(is_recovery_candidate(
            &config,
            &request,
            &requester,
            vk_hash.as_slice(),
            started_at,
            started_at + 10,
        ));

        request.max_price_per_pgu =
            Some((config.proof.maximum_price_per_pgu_wei().unwrap() + 1).to_string());
        assert!(!is_recovery_candidate(
            &config,
            &request,
            &requester,
            vk_hash.as_slice(),
            started_at,
            started_at + 10,
        ));
    }

    #[test]
    fn interrupted_request_recovery_never_resubmits_after_nonce_advance() {
        let request_id = B256::repeat_byte(0x33);
        assert_eq!(
            submission_recovery_action(7, 8, u64::MAX, None).unwrap(),
            SubmissionRecovery::WaitForHistory
        );
        assert_eq!(
            submission_recovery_action(7, 7, SUBMISSION_VISIBILITY_GRACE.as_secs() - 1, None)
                .unwrap(),
            SubmissionRecovery::WaitForHistory
        );
        assert_eq!(
            submission_recovery_action(
                7,
                8,
                SUBMISSION_VISIBILITY_GRACE.as_secs(),
                Some(request_id),
            )
            .unwrap(),
            SubmissionRecovery::Adopt(request_id)
        );
        assert_eq!(
            submission_recovery_action(7, 7, SUBMISSION_VISIBILITY_GRACE.as_secs(), None,).unwrap(),
            SubmissionRecovery::Resubmit
        );
        assert!(submission_recovery_action(8, 7, u64::MAX, None).is_err());
    }
}
