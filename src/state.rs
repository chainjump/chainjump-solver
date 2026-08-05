//! Locked, atomically replaced solver state.
//!
//! Money-moving and paid remote actions are bracketed by durable state. A
//! process keeps the state lock while performing them, preventing concurrent
//! solver instances from duplicating work. An interrupted unrelayed Monero
//! preparation is intentionally retryable because the wallet has not committed
//! or broadcast the lost transaction.

use std::{
    collections::{BTreeMap, HashSet},
    fs::{self, File, OpenOptions},
    io::Write as _,
    path::{Path, PathBuf},
};

use anyhow::{Context, Result, bail, ensure};
use fs4::FileExt;
use serde::{Deserialize, Serialize};

const STATE_VERSION: u32 = 5;
const PREVIOUS_STATE_VERSION: u32 = 4;

/// Monotonic local workflow phase for one swap.
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PaymentPhase {
    #[default]
    Observed,
    BidBroadcast,
    BidConfirmed,
    Awarded,
    PaymentPreparing,
    PaymentPrepared,
    PaymentRelayed,
    PaymentConfirmed,
    WitnessBuilt,
    ProofSubmitting,
    ProofRequested,
    ProofReady,
    SettlementBroadcast,
    Settled,
    Expired,
}

/// Durable state associated with one deployment-local swap ID.
#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SwapRecord {
    pub phase: PaymentPhase,
    #[serde(default)]
    pub intent_created_block_number: Option<u64>,
    #[serde(default)]
    pub intent_created_block_hash: Option<String>,
    #[serde(default)]
    pub intent_created_timestamp: Option<u64>,
    pub bid_xmr_amount: Option<u64>,
    pub intent_recipient_address: Option<String>,
    pub intent_eth_principal_wei: Option<String>,
    pub intent_min_payment_height: Option<u64>,
    pub intent_randomx_difficulty: Option<u128>,
    pub intent_auction_end_timestamp: Option<u64>,
    pub intent_deadline_timestamp: Option<u64>,
    pub bid_transaction_hash: Option<String>,
    pub bid_raw_transaction: Option<String>,
    /// Canonical block first observed with `timestamp >= auction_end`.
    pub award_anchor_block_number: Option<u64>,
    pub award_anchor_block_hash: Option<String>,
    pub award_confirmation_block: Option<u64>,
    pub payment_txid: Option<String>,
    /// Opaque wallet RPC relay metadata. This field is sensitive and the state
    /// file is required to be owner-only.
    pub payment_tx_metadata: Option<String>,
    /// Exact signed transaction bytes returned by official `monero-wallet-rpc`.
    /// They are retained solely for idempotent propagation to a second daemon.
    pub payment_tx_blob: Option<String>,
    /// Quorum-backed tip recorded before the first relay attempt.
    pub payment_relay_tip: Option<u64>,
    /// Deterministically selected propagation-only node and the quorum tip at
    /// which that node accepted the exact transaction bytes.
    pub payment_rebroadcast_daemon: Option<String>,
    pub payment_rebroadcast_tip: Option<u64>,
    pub payment_height: Option<u64>,
    pub witness_path: Option<PathBuf>,
    pub witness_sha256: Option<String>,
    /// Requester nonce and local timestamp captured immediately before a paid
    /// proof request. They allow automatic discovery or safe resubmission when
    /// the request response is interrupted.
    pub proof_submission_requester_nonce: Option<u64>,
    pub proof_submission_started_at: Option<u64>,
    pub proof_request_id: Option<String>,
    pub sdk_proof_path: Option<PathBuf>,
    pub evm_proof_path: Option<PathBuf>,
    pub settlement_transaction_hash: Option<String>,
    pub settlement_raw_transaction: Option<String>,
}

impl Default for SwapRecord {
    fn default() -> Self {
        Self {
            phase: PaymentPhase::Observed,
            intent_created_block_number: None,
            intent_created_block_hash: None,
            intent_created_timestamp: None,
            bid_xmr_amount: None,
            intent_recipient_address: None,
            intent_eth_principal_wei: None,
            intent_min_payment_height: None,
            intent_randomx_difficulty: None,
            intent_auction_end_timestamp: None,
            intent_deadline_timestamp: None,
            bid_transaction_hash: None,
            bid_raw_transaction: None,
            award_anchor_block_number: None,
            award_anchor_block_hash: None,
            award_confirmation_block: None,
            payment_txid: None,
            payment_tx_metadata: None,
            payment_tx_blob: None,
            payment_relay_tip: None,
            payment_rebroadcast_daemon: None,
            payment_rebroadcast_tip: None,
            payment_height: None,
            witness_path: None,
            witness_sha256: None,
            proof_submission_requester_nonce: None,
            proof_submission_started_at: None,
            proof_request_id: None,
            sdk_proof_path: None,
            evm_proof_path: None,
            settlement_transaction_hash: None,
            settlement_raw_transaction: None,
        }
    }
}

impl SwapRecord {
    /// Advance monotonically. Repeating the current phase is idempotent.
    pub fn advance(&mut self, next: PaymentPhase) -> Result<()> {
        ensure!(
            self.phase != PaymentPhase::Settled && self.phase != PaymentPhase::Expired,
            "terminal swap state cannot advance"
        );
        ensure!(next >= self.phase, "workflow phase cannot move backwards");
        self.phase = next;
        self.validate()
    }

    pub fn validate(&self) -> Result<()> {
        ensure!(
            self.intent_created_block_number.is_none() == self.intent_created_block_hash.is_none()
                && self.intent_created_block_hash.is_none()
                    == self.intent_created_timestamp.is_none(),
            "intent discovery metadata is incomplete"
        );
        if let Some(hash) = &self.intent_created_block_hash {
            ensure!(is_hash(hash), "intent creation block hash is malformed");
        }
        if self.phase == PaymentPhase::Expired {
            return Ok(());
        }
        if self.phase >= PaymentPhase::BidBroadcast {
            ensure!(self.bid_xmr_amount.is_some(), "bid amount is missing");
            ensure!(
                self.intent_recipient_address
                    .as_deref()
                    .is_some_and(|address| address.len() == 95 && address.is_ascii()),
                "intent recipient snapshot is missing or malformed"
            );
            ensure!(
                self.intent_eth_principal_wei
                    .as_deref()
                    .is_some_and(is_canonical_nonzero_decimal),
                "intent principal snapshot is missing or malformed"
            );
            ensure!(
                self.intent_min_payment_height
                    .is_some_and(|height| height != 0),
                "intent height snapshot is missing"
            );
            ensure!(
                self.intent_randomx_difficulty
                    .is_some_and(|difficulty| difficulty != 0),
                "intent difficulty snapshot is missing"
            );
            ensure!(
                self.intent_auction_end_timestamp
                    .zip(self.intent_deadline_timestamp)
                    .is_some_and(|(auction, deadline)| deadline > auction),
                "intent timestamp snapshot is missing or malformed"
            );
            ensure!(
                self.bid_transaction_hash.as_deref().is_some_and(is_hash),
                "bid transaction hash is missing or malformed"
            );
            ensure!(
                self.bid_raw_transaction
                    .as_deref()
                    .is_some_and(is_hex_bytes),
                "signed bid transaction is missing or malformed"
            );
        }
        if self.phase >= PaymentPhase::Awarded {
            ensure!(
                self.award_anchor_block_number
                    .zip(self.award_confirmation_block)
                    .is_some_and(|(anchor, confirmed)| confirmed >= anchor),
                "award anchor/confirmation height is missing or malformed"
            );
            ensure!(
                self.award_anchor_block_hash.as_deref().is_some_and(is_hash),
                "award anchor block hash is missing or malformed"
            );
        }
        if self.phase >= PaymentPhase::PaymentPrepared {
            ensure!(
                self.payment_txid.as_deref().is_some_and(is_hash),
                "payment txid is missing or malformed"
            );
            ensure!(
                self.payment_tx_metadata
                    .as_deref()
                    .is_some_and(is_unprefixed_hex_bytes),
                "payment relay metadata is missing or malformed"
            );
            ensure!(
                self.payment_tx_blob
                    .as_deref()
                    .is_some_and(is_unprefixed_hex_bytes),
                "payment raw transaction is missing or malformed"
            );
        }
        if self.phase >= PaymentPhase::PaymentRelayed {
            ensure!(
                self.payment_relay_tip.is_some(),
                "payment relay tip is missing"
            );
        }
        ensure!(
            self.payment_rebroadcast_tip.is_none() || self.payment_rebroadcast_daemon.is_some(),
            "payment rebroadcast completion omitted its daemon selection"
        );
        if let Some(daemon) = &self.payment_rebroadcast_daemon {
            ensure!(
                !daemon.is_empty() && daemon.len() <= 2_048 && daemon.is_ascii(),
                "payment rebroadcast daemon is malformed"
            );
        }
        if let Some(rebroadcast_tip) = self.payment_rebroadcast_tip {
            ensure!(
                self.payment_relay_tip
                    .is_some_and(|relay_tip| rebroadcast_tip >= relay_tip),
                "payment rebroadcast tip predates the first relay"
            );
        }
        if self.phase >= PaymentPhase::PaymentConfirmed {
            ensure!(self.payment_height.is_some(), "payment height is missing");
        }
        if self.phase >= PaymentPhase::WitnessBuilt {
            ensure!(self.witness_path.is_some(), "witness path is missing");
            ensure!(
                self.witness_sha256
                    .as_deref()
                    .is_some_and(is_hash_without_prefix),
                "witness digest is missing or malformed"
            );
        }
        if self.phase >= PaymentPhase::ProofSubmitting {
            ensure!(
                self.proof_submission_requester_nonce.is_some()
                    && self
                        .proof_submission_started_at
                        .is_some_and(|started_at| started_at != 0),
                "proof submission recovery marker is missing"
            );
        }
        if self.phase >= PaymentPhase::ProofRequested {
            ensure!(
                self.proof_request_id.as_deref().is_some_and(is_hash),
                "proof request ID is missing or malformed"
            );
        }
        if self.phase >= PaymentPhase::ProofReady {
            ensure!(self.sdk_proof_path.is_some(), "SDK proof path is missing");
            ensure!(self.evm_proof_path.is_some(), "EVM proof path is missing");
        }
        if self.phase >= PaymentPhase::SettlementBroadcast && self.phase != PaymentPhase::Expired {
            ensure!(
                self.settlement_transaction_hash
                    .as_deref()
                    .is_some_and(is_hash),
                "settlement transaction hash is missing or malformed"
            );
            ensure!(
                self.settlement_raw_transaction
                    .as_deref()
                    .is_some_and(is_hex_bytes),
                "signed settlement transaction is missing or malformed"
            );
        }
        Ok(())
    }
}

/// Versioned state bound to exactly one EVM deployment.
#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SolverState {
    version: u32,
    chain_id: u64,
    contract_address: String,
    #[serde(default)]
    pub last_scanned_intent_block: Option<u64>,
    pub swaps: BTreeMap<String, SwapRecord>,
}

impl SolverState {
    fn new(chain_id: u64, contract_address: &str) -> Self {
        Self {
            version: STATE_VERSION,
            chain_id,
            contract_address: contract_address.to_ascii_lowercase(),
            last_scanned_intent_block: None,
            swaps: BTreeMap::new(),
        }
    }

    fn validate(&self, chain_id: u64, contract_address: &str) -> Result<()> {
        ensure!(
            self.version == STATE_VERSION,
            "unsupported state schema version"
        );
        ensure!(
            self.chain_id == chain_id,
            "state belongs to a different EVM chain"
        );
        ensure!(
            self.contract_address.eq_ignore_ascii_case(contract_address),
            "state belongs to a different settlement contract"
        );
        ensure!(
            self.contract_address == self.contract_address.to_ascii_lowercase(),
            "state contract address must use canonical lowercase hex"
        );
        let mut payment_txids = HashSet::new();
        let mut proof_requests = HashSet::new();
        let mut unresolved_proof_swap = None;
        for (swap_id, record) in &self.swaps {
            ensure!(is_hash(swap_id), "malformed swap ID in state: {swap_id}");
            ensure!(
                swap_id == &swap_id.to_ascii_lowercase(),
                "swap IDs in state must use canonical lowercase hex"
            );
            record
                .validate()
                .with_context(|| format!("invalid state for swap {swap_id}"))?;
            if matches!(
                record.phase,
                PaymentPhase::ProofSubmitting | PaymentPhase::ProofRequested
            ) {
                ensure!(
                    unresolved_proof_swap.is_none(),
                    "multiple swaps have unresolved requests in one prover domain"
                );
                unresolved_proof_swap = Some(swap_id);
            }
            if let Some(txid) = &record.payment_txid {
                ensure!(
                    payment_txids.insert(txid.to_ascii_lowercase()),
                    "payment txid is assigned to multiple swaps"
                );
            }
            if let Some(request_id) = &record.proof_request_id {
                ensure!(
                    proof_requests.insert(request_id.to_ascii_lowercase()),
                    "proof request ID is assigned to multiple swaps"
                );
            }
        }
        Ok(())
    }

    pub fn record_mut(&mut self, swap_id: &str) -> Result<&mut SwapRecord> {
        ensure!(
            is_hash(swap_id),
            "swap ID must be a 0x-prefixed 32-byte hex value"
        );
        Ok(self.swaps.entry(swap_id.to_ascii_lowercase()).or_default())
    }

    pub fn record(&self, swap_id: &str) -> Result<Option<&SwapRecord>> {
        ensure!(
            is_hash(swap_id),
            "swap ID must be a 0x-prefixed 32-byte hex value"
        );
        Ok(self.swaps.get(&swap_id.to_ascii_lowercase()))
    }

    pub fn observe_intent(
        &mut self,
        swap_id: &str,
        block_number: u64,
        block_hash: &str,
        timestamp: u64,
    ) -> Result<()> {
        ensure!(
            is_hash(block_hash),
            "intent creation block hash is malformed"
        );
        let record = self.record_mut(swap_id)?;
        let discovery_missing = record.intent_created_block_number.is_none()
            && record.intent_created_block_hash.is_none()
            && record.intent_created_timestamp.is_none();
        if record.phase == PaymentPhase::Observed || discovery_missing {
            // An unconfirmed creation log can be replaced by a reorganization.
            // No value has been committed while the record is only observed.
            record.intent_created_block_number = Some(block_number);
            record.intent_created_block_hash = Some(block_hash.to_ascii_lowercase());
            record.intent_created_timestamp = Some(timestamp);
        }
        // Once a bid is committed, its live-term snapshot and canonical award
        // anchor—not the informational creation-log location—govern recovery.
        // Retain the first location without letting a pre-award reorg wedge the
        // overlapping discovery scan.
        record.validate()
    }
}

/// An exclusively locked state file. The lock remains held until this value is
/// dropped.
pub struct StateStore {
    path: PathBuf,
    _lock: File,
    domain_chain_id: u64,
    domain_contract_address: String,
    pub state: SolverState,
}

/// Lifetime guard for the autonomous coordinator. Per-operation state locks
/// remain short, while this distinct lock prevents a second coordinator from
/// running the same wallet/signer domain concurrently.
pub struct SolverInstanceGuard {
    _lock: File,
}

impl SolverInstanceGuard {
    pub fn acquire(state_path: &Path) -> Result<Self> {
        let parent = parent_directory(state_path);
        create_private_directory(parent)?;
        let mut name = state_path
            .file_name()
            .map_or_else(|| "solver-state".into(), std::ffi::OsString::from);
        name.push(".instance.lock");
        let path = state_path.with_file_name(name);
        reject_symlink(&path)?;
        let lock = open_private(&path)?;
        FileExt::try_lock(&lock).map_err(|_| {
            anyhow::anyhow!("another autonomous solver instance is already running")
        })?;
        Ok(Self { _lock: lock })
    }
}

impl StateStore {
    /// Open or initialize state and hold an exclusive adjacent lock file.
    pub fn open(path: &Path, chain_id: u64, contract_address: &str) -> Result<Self> {
        let parent = parent_directory(path);
        create_private_directory(parent)?;
        reject_symlink(path)?;
        let lock_path = lock_path(path);
        reject_symlink(&lock_path)?;
        let lock = open_private(&lock_path)?;
        FileExt::lock(&lock)
            .with_context(|| format!("locking solver state {}", lock_path.display()))?;

        let state = if path.exists() {
            let metadata = fs::metadata(path)
                .with_context(|| format!("reading state metadata {}", path.display()))?;
            ensure!(metadata.is_file(), "state path is not a regular file");
            ensure_private_permissions(path, &metadata)?;
            let encoded = fs::read(path)
                .with_context(|| format!("reading solver state {}", path.display()))?;
            ensure!(
                encoded.len() <= 16 * 1024 * 1024,
                "solver state file is too large"
            );
            let mut encoded: serde_json::Value = serde_json::from_slice(&encoded)
                .with_context(|| format!("decoding solver state {}", path.display()))?;
            if encoded.get("version").and_then(serde_json::Value::as_u64)
                == Some(u64::from(PREVIOUS_STATE_VERSION))
            {
                encoded["version"] = serde_json::Value::from(STATE_VERSION);
            }
            serde_json::from_value::<SolverState>(encoded)
                .with_context(|| format!("decoding solver state {}", path.display()))?
        } else {
            SolverState::new(chain_id, contract_address)
        };
        state.validate(chain_id, contract_address)?;
        Ok(Self {
            path: path.to_path_buf(),
            _lock: lock,
            domain_chain_id: chain_id,
            domain_contract_address: contract_address.to_owned(),
            state,
        })
    }

    /// Validate, fsync, and atomically replace the state file.
    pub fn save(&self) -> Result<()> {
        self.state
            .validate(self.domain_chain_id, &self.domain_contract_address)?;
        let parent = parent_directory(&self.path);
        let encoded = serde_json::to_vec_pretty(&self.state).context("encoding solver state")?;
        let mut temporary = tempfile::NamedTempFile::new_in(parent)
            .with_context(|| format!("creating temporary state in {}", parent.display()))?;
        set_private_permissions(temporary.as_file())?;
        temporary
            .write_all(&encoded)
            .context("writing temporary solver state")?;
        temporary
            .flush()
            .context("flushing temporary solver state")?;
        temporary
            .as_file()
            .sync_all()
            .context("syncing temporary solver state")?;
        reject_symlink(&self.path)?;
        temporary
            .persist(&self.path)
            .map_err(|error| error.error)
            .with_context(|| format!("replacing solver state {}", self.path.display()))?;
        File::open(parent)
            .with_context(|| format!("opening state directory {}", parent.display()))?
            .sync_all()
            .with_context(|| format!("syncing state directory {}", parent.display()))?;
        Ok(())
    }
}

fn parent_directory(path: &Path) -> &Path {
    path.parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
}

fn lock_path(path: &Path) -> PathBuf {
    let mut name = path
        .file_name()
        .map_or_else(|| "solver-state".into(), std::ffi::OsString::from);
    name.push(".lock");
    path.with_file_name(name)
}

fn open_private(path: &Path) -> Result<File> {
    let mut options = OpenOptions::new();
    options.create(true).read(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600);
    }
    let file = options
        .open(path)
        .with_context(|| format!("opening {}", path.display()))?;
    set_private_permissions(&file)?;
    Ok(file)
}

fn create_private_directory(path: &Path) -> Result<()> {
    fs::create_dir_all(path)
        .with_context(|| format!("creating state directory {}", path.display()))?;
    let metadata = fs::metadata(path)
        .with_context(|| format!("reading state directory {}", path.display()))?;
    ensure!(
        metadata.is_dir(),
        "state parent is not a directory: {}",
        path.display()
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        if metadata.permissions().mode() & 0o077 != 0 {
            fs::set_permissions(path, fs::Permissions::from_mode(0o700))
                .with_context(|| format!("restricting state directory {}", path.display()))?;
        }
    }
    Ok(())
}

fn reject_symlink(path: &Path) -> Result<()> {
    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.file_type().is_symlink() => {
            bail!(
                "refusing symlink for sensitive state path: {}",
                path.display()
            )
        }
        Ok(_) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error).with_context(|| format!("inspecting {}", path.display())),
    }
}

fn ensure_private_permissions(path: &Path, metadata: &fs::Metadata) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        ensure!(
            metadata.permissions().mode() & 0o077 == 0,
            "state file must not be accessible by group or others: {}",
            path.display()
        );
    }
    Ok(())
}

fn set_private_permissions(file: &File) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        file.set_permissions(fs::Permissions::from_mode(0o600))
            .context("setting owner-only file permissions")?;
    }
    Ok(())
}

fn is_hash(value: &str) -> bool {
    value.strip_prefix("0x").is_some_and(is_hash_without_prefix)
}

fn is_hash_without_prefix(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|byte| byte.is_ascii_hexdigit())
}

fn is_hex_bytes(value: &str) -> bool {
    value.strip_prefix("0x").is_some_and(|bytes| {
        !bytes.is_empty()
            && bytes.len().is_multiple_of(2)
            && bytes.bytes().all(|byte| byte.is_ascii_hexdigit())
    })
}

fn is_unprefixed_hex_bytes(value: &str) -> bool {
    !value.is_empty()
        && value.len().is_multiple_of(2)
        && value.bytes().all(|byte| byte.is_ascii_hexdigit())
}

fn is_canonical_nonzero_decimal(value: &str) -> bool {
    !value.is_empty()
        && value != "0"
        && !value.starts_with('0')
        && value.bytes().all(|byte| byte.is_ascii_digit())
}

#[cfg(test)]
mod tests {
    use super::{PaymentPhase, SolverInstanceGuard, StateStore, parent_directory};
    use std::{fs, os::unix::fs::PermissionsExt as _, path::Path};

    const CONTRACT: &str = "0x1111111111111111111111111111111111111111";
    const SWAP: &str = "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const TX: &str = "0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

    #[test]
    fn discovery_metadata_and_runner_lock_are_durable() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("solver.json");
        {
            let mut store = StateStore::open(&path, 1, CONTRACT).unwrap();
            store.state.observe_intent(SWAP, 100, TX, 1_000).unwrap();
            store.state.last_scanned_intent_block = Some(100);
            store.save().unwrap();
        }
        let store = StateStore::open(&path, 1, CONTRACT).unwrap();
        let record = store.state.record(SWAP).unwrap().unwrap();
        assert_eq!(record.intent_created_block_number, Some(100));
        assert_eq!(record.intent_created_block_hash.as_deref(), Some(TX));
        assert_eq!(record.intent_created_timestamp, Some(1_000));
        assert_eq!(store.state.last_scanned_intent_block, Some(100));
        drop(store);

        let guard = SolverInstanceGuard::acquire(&path).unwrap();
        assert!(SolverInstanceGuard::acquire(&path).is_err());
        drop(guard);
        SolverInstanceGuard::acquire(&path).unwrap();
    }

    #[test]
    fn version_four_state_is_migrated_without_losing_swaps() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("solver.json");
        {
            let mut store = StateStore::open(&path, 1, CONTRACT).unwrap();
            store.state.record_mut(SWAP).unwrap();
            store.save().unwrap();
        }
        let mut encoded: serde_json::Value =
            serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        encoded["version"] = serde_json::Value::from(4);
        encoded
            .as_object_mut()
            .unwrap()
            .remove("last_scanned_intent_block");
        let record = encoded["swaps"][SWAP].as_object_mut().unwrap();
        record.remove("intent_created_block_number");
        record.remove("intent_created_block_hash");
        record.remove("intent_created_timestamp");
        fs::write(&path, serde_json::to_vec_pretty(&encoded).unwrap()).unwrap();

        let store = StateStore::open(&path, 1, CONTRACT).unwrap();
        assert_eq!(store.state.version, 5);
        assert!(store.state.record(SWAP).unwrap().is_some());
    }

    #[test]
    fn state_round_trip_is_domain_bound_and_owner_only() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("solver.json");
        {
            let mut store = StateStore::open(&path, 1, CONTRACT).unwrap();
            let record = store.state.record_mut(SWAP).unwrap();
            record.bid_xmr_amount = Some(42);
            record.intent_recipient_address = Some("A".repeat(95));
            record.intent_eth_principal_wei = Some("1000".into());
            record.intent_min_payment_height = Some(1);
            record.intent_randomx_difficulty = Some(1);
            record.intent_auction_end_timestamp = Some(10);
            record.intent_deadline_timestamp = Some(20);
            record.bid_transaction_hash = Some(TX.into());
            record.bid_raw_transaction = Some("0x02".into());
            record.advance(PaymentPhase::BidBroadcast).unwrap();
            store.save().unwrap();
        }
        let store = StateStore::open(&path, 1, CONTRACT).unwrap();
        assert_eq!(
            store.state.record(SWAP).unwrap().unwrap().phase,
            PaymentPhase::BidBroadcast
        );
        assert_eq!(fs::metadata(path).unwrap().permissions().mode() & 0o077, 0);
        drop(store);
    }

    #[test]
    fn rejects_domain_mismatch_and_phase_regression() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("solver.json");
        StateStore::open(&path, 1, CONTRACT)
            .unwrap()
            .save()
            .unwrap();
        assert!(StateStore::open(&path, 2, CONTRACT).is_err());

        let mut store = StateStore::open(&path, 1, CONTRACT).unwrap();
        let record = store.state.record_mut(SWAP).unwrap();
        record.phase = PaymentPhase::Awarded;
        assert!(record.advance(PaymentPhase::BidConfirmed).is_err());
    }

    #[test]
    fn awarded_state_requires_a_canonical_block_anchor() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("solver.json");
        let mut store = StateStore::open(&path, 1, CONTRACT).unwrap();
        let record = store.state.record_mut(SWAP).unwrap();
        record.bid_xmr_amount = Some(42);
        record.intent_recipient_address = Some("A".repeat(95));
        record.intent_eth_principal_wei = Some("1000".into());
        record.intent_min_payment_height = Some(1);
        record.intent_randomx_difficulty = Some(1);
        record.intent_auction_end_timestamp = Some(10);
        record.intent_deadline_timestamp = Some(20);
        record.bid_transaction_hash = Some(TX.into());
        record.bid_raw_transaction = Some("0x02".into());
        record.phase = PaymentPhase::Awarded;
        record.award_confirmation_block = Some(11);
        assert!(store.save().is_err());

        let record = store.state.record_mut(SWAP).unwrap();
        record.award_anchor_block_number = Some(10);
        record.award_anchor_block_hash = Some(TX.into());
        store.save().unwrap();
    }

    #[test]
    fn payment_state_requires_raw_bytes_and_relay_tip() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("solver.json");
        let mut store = StateStore::open(&path, 1, CONTRACT).unwrap();
        let record = store.state.record_mut(SWAP).unwrap();
        record.bid_xmr_amount = Some(42);
        record.intent_recipient_address = Some("A".repeat(95));
        record.intent_eth_principal_wei = Some("1000".into());
        record.intent_min_payment_height = Some(1);
        record.intent_randomx_difficulty = Some(1);
        record.intent_auction_end_timestamp = Some(10);
        record.intent_deadline_timestamp = Some(20);
        record.bid_transaction_hash = Some(TX.into());
        record.bid_raw_transaction = Some("0x02".into());
        record.award_anchor_block_number = Some(10);
        record.award_anchor_block_hash = Some(TX.into());
        record.award_confirmation_block = Some(11);
        record.payment_txid = Some(TX.into());
        record.payment_tx_metadata = Some("aabb".into());
        record.phase = PaymentPhase::PaymentPrepared;
        assert!(store.save().is_err());

        let record = store.state.record_mut(SWAP).unwrap();
        record.payment_tx_blob = Some("ccdd".into());
        store.save().unwrap();
        store.state.record_mut(SWAP).unwrap().phase = PaymentPhase::PaymentRelayed;
        assert!(store.save().is_err());
        store.state.record_mut(SWAP).unwrap().payment_relay_tip = Some(100);
        store.save().unwrap();
    }

    #[test]
    fn interrupted_unrelayed_preparation_is_durable_without_a_transaction() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("solver.json");
        {
            let mut store = StateStore::open(&path, 1, CONTRACT).unwrap();
            let record = store.state.record_mut(SWAP).unwrap();
            record.bid_xmr_amount = Some(42);
            record.intent_recipient_address = Some("A".repeat(95));
            record.intent_eth_principal_wei = Some("1000".into());
            record.intent_min_payment_height = Some(1);
            record.intent_randomx_difficulty = Some(1);
            record.intent_auction_end_timestamp = Some(10);
            record.intent_deadline_timestamp = Some(20);
            record.bid_transaction_hash = Some(TX.into());
            record.bid_raw_transaction = Some("0x02".into());
            record.award_anchor_block_number = Some(10);
            record.award_anchor_block_hash = Some(TX.into());
            record.award_confirmation_block = Some(11);
            record.phase = PaymentPhase::PaymentPreparing;
            store.save().unwrap();
        }

        let store = StateStore::open(&path, 1, CONTRACT).unwrap();
        let record = store.state.record(SWAP).unwrap().unwrap();
        assert_eq!(record.phase, PaymentPhase::PaymentPreparing);
        assert!(record.payment_txid.is_none());
        assert!(record.payment_tx_metadata.is_none());
        assert!(record.payment_tx_blob.is_none());
    }

    #[test]
    fn rejects_world_readable_existing_state() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("solver.json");
        StateStore::open(&path, 1, CONTRACT)
            .unwrap()
            .save()
            .unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(StateStore::open(&path, 1, CONTRACT).is_err());
    }

    #[test]
    fn rejects_duplicate_payment_ids_across_swaps() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("solver.json");
        let mut store = StateStore::open(&path, 1, CONTRACT).unwrap();
        store.state.record_mut(SWAP).unwrap().payment_txid = Some(TX.into());
        store
            .state
            .record_mut("0xcccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc")
            .unwrap()
            .payment_txid = Some(TX.to_ascii_uppercase().replacen("0X", "0x", 1));
        assert!(store.save().is_err());
    }

    #[test]
    fn bare_state_filename_uses_current_directory() {
        assert_eq!(parent_directory(Path::new("solver.json")), Path::new("."));
    }
}
