//! Paid SP1 network proof orchestration (feature-gated from the core solver).

use std::{
    fs,
    path::Path,
    str::FromStr as _,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use alloy::primitives::B256;
use anyhow::{Context, Result, bail, ensure};
use chainjump_protocol::{PublicValues, Statement, Witness};
use sha2::{Digest as _, Sha256};
use sp1_sdk::{
    Elf, HashableKey as _, NetworkProver, ProveRequest as _, Prover as _, ProvingKey as _,
    SP1Proof, SP1ProofWithPublicValues, SP1Stdin,
    network::{
        NetworkClient, NetworkMode, proto::GetProofRequestParamsResponse as ParamsResponse,
        signer::NetworkSigner,
    },
};

use crate::{
    CHAINJUMP_ELF_SHA256, CHAINJUMP_PROGRAM_VKEY, Config, SP1_GROTH16_SELECTOR,
    config::read_secret_file,
    ethereum::ChainjumpContract,
    state::{PaymentPhase, StateStore},
    workflow::parse_bytes32,
};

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

/// Read-only account and request-cap check.
pub async fn account(config: &Config) -> Result<NetworkQuote> {
    install_crypto_provider();
    let signer = read_network_signer(&config.proof.requester_key_file)?;
    let requester = format!("{:#x}", signer.address());
    let client = NetworkClient::new(
        signer,
        config.proof.network_rpc_url.as_str(),
        NetworkMode::Mainnet,
    );
    query_quote(config, &client, requester).await
}

/// Submit exactly one paid request. A `proof_submitting` marker is durable
/// before the network call. If interrupted before its request ID is recorded,
/// automatic resubmission is refused and `adopt_request` must be used after
/// resolving requester history.
pub async fn submit(
    config: &Config,
    swap_id: [u8; 32],
    sdk_proof_path: &Path,
    evm_proof_path: &Path,
) -> Result<B256> {
    install_crypto_provider();
    ensure_proof_outputs_absent(sdk_proof_path, evm_proof_path)?;
    let job = load_job(config, swap_id, PaymentPhase::WitnessBuilt)?;
    let elf = load_approved_elf(&config.proof.elf_path)?;
    let signer = read_network_signer(&config.proof.requester_key_file)?;
    let requester = format!("{:#x}", signer.address());
    let client = NetworkClient::new(
        signer.clone(),
        config.proof.network_rpc_url.as_str(),
        NetworkMode::Mainnet,
    );
    let quote = query_quote(config, &client, requester).await?;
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
    ensure_live_proof_context(config, &job).await?;

    let key = format!("0x{}", hex::encode(swap_id));
    let mut store = open_state(config)?;
    let record = store
        .state
        .record(&key)?
        .context("swap has no local state")?;
    ensure!(
        record.phase == PaymentPhase::WitnessBuilt,
        "proof request is not in a submit-ready phase"
    );
    store
        .state
        .record_mut(&key)?
        .advance(PaymentPhase::ProofSubmitting)?;
    store.save()?;

    let mut stdin = SP1Stdin::new();
    stdin.write_vec(job.witness);
    let request_id = prover
        .prove(&proving_key, stdin)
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
    let record = store.state.record_mut(&key)?;
    record.proof_request_id = Some(format!("{request_id:#x}"));
    record.advance(PaymentPhase::ProofRequested)?;
    store.save()?;
    drop(store);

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
    let signer = read_network_signer(&config.proof.requester_key_file)?;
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

/// Recover an interrupted submission only after the operator identifies the
/// already-created request from external requester history.
pub fn adopt_request(config: &Config, swap_id: [u8; 32], request_id: B256) -> Result<()> {
    let key = format!("0x{}", hex::encode(swap_id));
    let mut store = open_state(config)?;
    let request_text = format!("{request_id:#x}");
    ensure!(
        !store.state.swaps.iter().any(|(candidate_key, record)| {
            candidate_key != &key
                && record
                    .proof_request_id
                    .as_deref()
                    .is_some_and(|candidate| candidate.eq_ignore_ascii_case(&request_text))
        }),
        "proof request ID is already assigned to another swap"
    );
    let record = store.state.record_mut(&key)?;
    ensure!(
        record.phase == PaymentPhase::ProofSubmitting,
        "request adoption is allowed only from proof_submitting"
    );
    record.proof_request_id = Some(request_text);
    record.advance(PaymentPhase::ProofRequested)?;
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
    let deadline = u64::try_from(live.deadline_timestamp)
        .context("settlement deadline does not fit host clock")?;
    let reserve = config
        .policy
        .proof_latency_seconds
        .checked_add(config.policy.evm_submission_seconds)
        .and_then(|value| value.checked_add(config.policy.timing_safety_margin_seconds))
        .context("proof submission time reserve overflow")?;
    ensure!(
        deadline
            .checked_sub(clock.timestamp)
            .is_some_and(|remaining| remaining >= reserve),
        "too little settlement time remains to buy a proof"
    );
    Ok(())
}

async fn query_quote(
    config: &Config,
    client: &NetworkClient,
    requester: String,
) -> Result<NetworkQuote> {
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
        market.wei <= u128::from(config.proof.maximum_price_per_pgu_wei),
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
        config
            .proof
            .maximum_price_per_pgu_wei
            .is_multiple_of(params.tick_size),
        "configured proof price cap is not aligned to the network tick"
    );
    let rpc_price = parse_u64(&params.max_price_per_pgu, "RPC max price per PGU")?;
    ensure!(
        config.proof.maximum_price_per_pgu_wei >= rpc_price,
        "configured proof price cap is below the current RPC quote"
    );
    let base_fee = parse_u64(&params.base_fee, "Groth16 base fee")?;
    let maximum_cost = u128::from(base_fee)
        .checked_add(
            u128::from(config.proof.maximum_price_per_pgu_wei)
                .checked_mul(u128::from(config.proof.pgu_limit))
                .context("proof request variable cost overflow")?,
        )
        .context("proof request cost overflow")?;
    ensure!(
        maximum_cost <= config.proof.maximum_total_cost_wei,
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
        configured_price_per_pgu_wei: config.proof.maximum_price_per_pgu_wei,
        pgu_limit: config.proof.pgu_limit,
        maximum_cost_wei: maximum_cost,
    })
}

fn read_network_signer(path: &Path) -> Result<NetworkSigner> {
    let key = read_secret_file(path)?;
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
    StateStore::open(
        &config.storage.state_file,
        config.ethereum.chain_id,
        &config.ethereum.contract_address,
    )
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
    use super::{ensure_approved_vkey, load_approved_elf};
    use crate::CHAINJUMP_PROGRAM_VKEY;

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
}
