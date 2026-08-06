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
    str::FromStr as _,
};

use alloy::primitives::Address;
use anyhow::{Context, Result, bail, ensure};
use fs4::FileExt;
use serde::{Deserialize, Serialize};

use crate::{config::StateDomain, ethereum::SignedTransaction};

const STATE_VERSION: u32 = 8;
const PREVIOUS_STATE_VERSIONS: [u32; 4] = [4, 5, 6, 7];

/// Canonical evidence that this solver's winning bond became unrecoverable.
/// This is separate from the temporary recovery hold. Evidence is never
/// deleted; an operator may explicitly acknowledge it after investigation and
/// repair to reopen bid admission.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct BondLoss {
    pub swap_id: String,
    pub reason: BondLossReason,
    pub evidence_block_number: u64,
    pub evidence_block_hash: String,
    pub evidence_transaction_hash: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub acknowledged_at_unix_seconds: Option<u64>,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum BondLossReason {
    /// A finalized EVM block reached the settlement deadline while this
    /// solver remained the live winner. Settlement is impossible thereafter.
    SettlementDeadlineReached,
    /// A finalized SwapExpired event returned this solver's winning bond to
    /// the intent creator.
    SwapExpired,
}

impl BondLoss {
    fn validate(&self) -> Result<()> {
        ensure!(is_hash(&self.swap_id), "bond-loss swap ID is malformed");
        ensure!(
            self.swap_id == self.swap_id.to_ascii_lowercase(),
            "bond-loss swap ID is not canonical lowercase hex"
        );
        ensure!(
            is_hash(&self.evidence_block_hash),
            "bond-loss evidence block hash is malformed"
        );
        ensure!(
            self.evidence_block_hash == self.evidence_block_hash.to_ascii_lowercase(),
            "bond-loss evidence block hash is not canonical lowercase hex"
        );
        if let Some(transaction_hash) = &self.evidence_transaction_hash {
            ensure!(
                is_hash(transaction_hash),
                "bond-loss evidence transaction hash is malformed"
            );
            ensure!(
                transaction_hash == &transaction_hash.to_ascii_lowercase(),
                "bond-loss evidence transaction hash is not canonical lowercase hex"
            );
        }
        ensure!(
            matches!(self.reason, BondLossReason::SwapExpired)
                == self.evidence_transaction_hash.is_some(),
            "bond-loss transaction evidence does not match its reason"
        );
        ensure!(
            self.acknowledged_at_unix_seconds != Some(0),
            "bond-loss acknowledgement timestamp must be nonzero"
        );
        Ok(())
    }

    fn has_same_evidence(&self, other: &Self) -> bool {
        self.swap_id == other.swap_id
            && self.reason == other.reason
            && self.evidence_block_number == other.evidence_block_number
            && self.evidence_block_hash == other.evidence_block_hash
            && self.evidence_transaction_hash == other.evidence_transaction_hash
    }
}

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

/// Irreversible single-domain work which must be ordered across swaps.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum SharedStage {
    MoneroWallet,
    #[cfg_attr(not(feature = "network-prover"), allow(dead_code))]
    Prover,
    EthereumSigner,
}

impl SharedStage {
    const fn description(self) -> &'static str {
        match self {
            Self::MoneroWallet => "Monero wallet",
            Self::Prover => "paid prover",
            Self::EthereumSigner => "Ethereum signer",
        }
    }
}

/// Normal scheduler backpressure, not a swap failure. The autonomous runner
/// retries after the earlier durable obligation advances.
#[derive(Debug, thiserror::Error)]
#[error("{stage} work is reserved for higher-priority swap {ahead}")]
pub(crate) struct SharedStagePending {
    stage: &'static str,
    ahead: String,
}

/// Durable state associated with one deployment-local swap ID.
#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SwapRecord {
    pub phase: PaymentPhase,
    /// A committed phase encountered an error. While any record carries this
    /// flag, new bids are disabled but recovery workers continue automatically.
    #[serde(default)]
    pub recovery_required: bool,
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
            recovery_required: false,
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
        if matches!(next, PaymentPhase::Settled | PaymentPhase::Expired) {
            self.recovery_required = false;
        }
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

        // Validate every optional durable group before allowing a terminal
        // phase to return early. Terminal records still participate in nonce,
        // loss-evidence, and duplicate-ID accounting and may not hide a torn
        // or manually corrupted commitment.
        ensure!(
            self.bid_transaction_hash.is_none() == self.bid_raw_transaction.is_none(),
            "signed bid transaction state is incomplete"
        );
        if let Some(hash) = &self.bid_transaction_hash {
            ensure!(is_hash(hash), "bid transaction hash is malformed");
        }
        if let Some(raw) = &self.bid_raw_transaction {
            ensure!(is_hex_bytes(raw), "signed bid transaction is malformed");
        }
        ensure!(
            self.award_anchor_block_number.is_none() == self.award_anchor_block_hash.is_none()
                && self.award_anchor_block_hash.is_none()
                    == self.award_confirmation_block.is_none(),
            "award anchor state is incomplete"
        );
        if let Some(hash) = &self.award_anchor_block_hash {
            ensure!(is_hash(hash), "award anchor block hash is malformed");
        }
        let payment_absent = self.payment_txid.is_none();
        ensure!(
            payment_absent == self.payment_tx_metadata.is_none()
                && payment_absent == self.payment_tx_blob.is_none(),
            "prepared payment transaction state is incomplete"
        );
        if let Some(txid) = &self.payment_txid {
            ensure!(is_hash(txid), "payment txid is malformed");
        }
        if let Some(metadata) = &self.payment_tx_metadata {
            ensure!(
                is_unprefixed_hex_bytes(metadata),
                "payment relay metadata is malformed"
            );
        }
        if let Some(blob) = &self.payment_tx_blob {
            ensure!(
                is_unprefixed_hex_bytes(blob),
                "payment raw transaction is malformed"
            );
        }
        ensure!(
            self.payment_relay_tip.is_none() || self.payment_txid.is_some(),
            "payment relay tip has no prepared transaction"
        );
        ensure!(
            self.payment_rebroadcast_daemon.is_none() || self.payment_txid.is_some(),
            "payment rebroadcast selection has no prepared transaction"
        );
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
        ensure!(
            self.payment_height.is_none() || self.payment_txid.is_some(),
            "payment height has no prepared transaction"
        );
        ensure!(
            self.witness_path.is_none() == self.witness_sha256.is_none(),
            "witness artifact state is incomplete"
        );
        if let Some(digest) = &self.witness_sha256 {
            ensure!(
                is_hash_without_prefix(digest),
                "witness digest is malformed"
            );
        }
        ensure!(
            self.proof_submission_requester_nonce.is_none()
                == self.proof_submission_started_at.is_none(),
            "proof submission recovery marker is incomplete"
        );
        ensure!(
            self.proof_request_id.is_none() || self.proof_submission_requester_nonce.is_some(),
            "proof request ID has no submission recovery marker"
        );
        if let Some(request_id) = &self.proof_request_id {
            ensure!(is_hash(request_id), "proof request ID is malformed");
        }
        ensure!(
            self.sdk_proof_path.is_none() == self.evm_proof_path.is_none(),
            "proof artifact state is incomplete"
        );
        ensure!(
            self.sdk_proof_path.is_none() || self.proof_request_id.is_some(),
            "proof artifacts have no request ID"
        );
        ensure!(
            self.settlement_transaction_hash.is_none() == self.settlement_raw_transaction.is_none(),
            "signed settlement transaction state is incomplete"
        );
        ensure!(
            self.settlement_transaction_hash.is_none()
                || (self.evm_proof_path.is_some() && self.payment_txid.is_some()),
            "settlement transaction has no proof/payment binding"
        );
        if let Some(hash) = &self.settlement_transaction_hash {
            ensure!(is_hash(hash), "settlement transaction hash is malformed");
        }
        if let Some(raw) = &self.settlement_raw_transaction {
            ensure!(
                is_hex_bytes(raw),
                "signed settlement transaction is malformed"
            );
        }
        if self.phase == PaymentPhase::Expired {
            ensure!(
                !self.recovery_required,
                "expired swap cannot retain a recovery circuit hold"
            );
            return Ok(());
        }
        ensure!(
            !self.recovery_required
                || (self.phase >= PaymentPhase::BidBroadcast && self.phase < PaymentPhase::Settled),
            "recovery circuit hold is allowed only for a committed nonterminal swap"
        );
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
        if self.phase >= PaymentPhase::PaymentConfirmed {
            ensure!(
                self.payment_height.is_some_and(|height| height != 0),
                "payment height is missing or zero"
            );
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
    ethereum_signer_address: String,
    trust_domain_sha256: String,
    #[serde(default)]
    pub last_scanned_intent_block: Option<u64>,
    /// Every unacknowledged loss rejects new bids across process restarts.
    /// Acknowledgement is monotonic and preserves the original evidence.
    #[serde(default)]
    bond_losses: BTreeMap<String, BondLoss>,
    pub swaps: BTreeMap<String, SwapRecord>,
}

impl SolverState {
    fn new(domain: &StateDomain) -> Self {
        Self {
            version: STATE_VERSION,
            chain_id: domain.chain_id,
            contract_address: domain.contract_address.clone(),
            ethereum_signer_address: domain.ethereum_signer_address.clone(),
            trust_domain_sha256: domain.trust_domain_sha256.clone(),
            last_scanned_intent_block: None,
            bond_losses: BTreeMap::new(),
            swaps: BTreeMap::new(),
        }
    }

    /// Select the only swap allowed to enter a shared irreversible stage.
    /// An interrupted operation is always resumed first; otherwise work is
    /// earliest-settlement-deadline first with the swap ID as a stable tie
    /// breaker. Ethereum transactions already signed to durable state are
    /// additionally ordered by nonce.
    pub(crate) fn ensure_shared_stage_turn(&self, swap_id: &str, stage: SharedStage) -> Result<()> {
        let selected = match stage {
            SharedStage::MoneroWallet => self
                .earliest_deadline_swap(|record| {
                    matches!(
                        record.phase,
                        PaymentPhase::PaymentPreparing | PaymentPhase::PaymentPrepared
                    )
                })?
                .or(self.earliest_outstanding_obligation()?),
            SharedStage::Prover => self
                .earliest_deadline_swap(|record| {
                    matches!(
                        record.phase,
                        PaymentPhase::ProofSubmitting | PaymentPhase::ProofRequested
                    )
                })?
                .or(self.earliest_outstanding_obligation()?),
            SharedStage::EthereumSigner => {
                let phase = self
                    .swaps
                    .get(swap_id)
                    .map_or(PaymentPhase::Observed, |record| record.phase);
                self.lowest_pending_evm_nonce_swap()?
                    .or(if phase == PaymentPhase::ProofReady {
                        self.earliest_outstanding_obligation()?
                    } else {
                        self.earliest_deadline_swap(|record| {
                            record.phase == PaymentPhase::ProofReady
                        })?
                    })
            }
        };
        if let Some(ahead) = selected
            && ahead != swap_id
        {
            return Err(SharedStagePending {
                stage: stage.description(),
                ahead,
            }
            .into());
        }
        Ok(())
    }

    fn earliest_deadline_swap(
        &self,
        mut eligible: impl FnMut(&SwapRecord) -> bool,
    ) -> Result<Option<String>> {
        let mut earliest: Option<(u64, &str)> = None;
        for (swap_id, record) in &self.swaps {
            if !eligible(record) {
                continue;
            }
            let deadline = record
                .intent_deadline_timestamp
                .with_context(|| format!("scheduled swap {swap_id} omitted its deadline"))?;
            let candidate = (deadline, swap_id.as_str());
            if earliest.is_none_or(|current| candidate < current) {
                earliest = Some(candidate);
            }
        }
        Ok(earliest.map(|(_, swap_id)| swap_id.to_owned()))
    }

    fn earliest_outstanding_obligation(&self) -> Result<Option<String>> {
        self.earliest_deadline_swap(|record| {
            record.phase >= PaymentPhase::BidBroadcast
                && !matches!(record.phase, PaymentPhase::Settled | PaymentPhase::Expired)
        })
    }

    fn lowest_pending_evm_nonce_swap(&self) -> Result<Option<String>> {
        let mut lowest: Option<(u64, &str)> = None;
        for (swap_id, record) in &self.swaps {
            let raw = match record.phase {
                PaymentPhase::BidBroadcast => record.bid_raw_transaction.as_deref(),
                PaymentPhase::SettlementBroadcast => record.settlement_raw_transaction.as_deref(),
                _ => None,
            };
            let Some(raw) = raw else {
                continue;
            };
            let nonce = SignedTransaction::from_raw_hex(raw)
                .with_context(|| format!("decoding pending EVM transaction for {swap_id}"))?
                .nonce;
            let candidate = (nonce, swap_id.as_str());
            if lowest.is_none_or(|current| candidate < current) {
                lowest = Some(candidate);
            }
        }
        Ok(lowest.map(|(_, swap_id)| swap_id.to_owned()))
    }

    fn validate(&self, domain: &StateDomain) -> Result<()> {
        ensure!(
            self.version == STATE_VERSION,
            "unsupported state schema version"
        );
        ensure!(
            self.chain_id == domain.chain_id,
            "state belongs to a different EVM chain"
        );
        ensure!(
            self.contract_address == domain.contract_address,
            "state belongs to a different settlement contract"
        );
        ensure!(
            self.contract_address == self.contract_address.to_ascii_lowercase(),
            "state contract address must use canonical lowercase hex"
        );
        ensure!(
            self.ethereum_signer_address == domain.ethereum_signer_address,
            "state belongs to a different Ethereum signer"
        );
        ensure!(
            self.trust_domain_sha256 == domain.trust_domain_sha256,
            "state trust domain differs from the reviewed signer, wallet, prover, or program configuration"
        );
        ensure!(
            is_hash_without_prefix(&self.trust_domain_sha256),
            "state trust-domain digest is malformed"
        );
        for (swap_id, loss) in &self.bond_losses {
            loss.validate()?;
            ensure!(
                swap_id == &loss.swap_id,
                "bond-loss map key differs from its evidence swap ID"
            );
            let record = self
                .swaps
                .get(&loss.swap_id)
                .context("bond-loss halt refers to a swap absent from state")?;
            ensure!(
                record.phase == PaymentPhase::Expired,
                "bond-loss halt requires a terminal expired swap record"
            );
            ensure!(
                record.bid_xmr_amount.is_some()
                    && record.bid_transaction_hash.is_some()
                    && record.bid_raw_transaction.is_some(),
                "bond-loss halt refers to a swap without a durable bid commitment"
            );
        }
        let contract = Address::from_str(&self.contract_address)
            .context("parsing state settlement contract")?;
        let signer = Address::from_str(&self.ethereum_signer_address)
            .context("parsing state Ethereum signer")?;
        let mut payment_txids = HashSet::new();
        let mut proof_requests = HashSet::new();
        let mut evm_nonces = HashSet::new();
        let mut unresolved_proof_swap = None;
        let mut unresolved_payment_swap = None;
        for (swap_id, record) in &self.swaps {
            ensure!(is_hash(swap_id), "malformed swap ID in state: {swap_id}");
            ensure!(
                swap_id == &swap_id.to_ascii_lowercase(),
                "swap IDs in state must use canonical lowercase hex"
            );
            record
                .validate()
                .with_context(|| format!("invalid state for swap {swap_id}"))?;
            let swap_id_bytes = parse_hash(swap_id)?;
            for (description, raw, hash) in [
                (
                    "bid",
                    record.bid_raw_transaction.as_deref(),
                    record.bid_transaction_hash.as_deref(),
                ),
                (
                    "settlement",
                    record.settlement_raw_transaction.as_deref(),
                    record.settlement_transaction_hash.as_deref(),
                ),
            ] {
                if let (Some(raw), Some(hash)) = (raw, hash) {
                    let transaction = SignedTransaction::from_raw_hex(raw).with_context(|| {
                        format!("decoding {description} transaction for swap {swap_id}")
                    })?;
                    ensure!(
                        format!("{:#x}", transaction.hash) == hash.to_ascii_lowercase(),
                        "{description} transaction hash does not match raw bytes for swap {swap_id}"
                    );
                    ensure!(
                        transaction.chain_id == Some(self.chain_id)
                            && transaction.to == Some(contract)
                            && transaction.signer == signer,
                        "{description} transaction trust domain is wrong for swap {swap_id}"
                    );
                    match description {
                        "bid" => transaction.ensure_bid_call(
                            swap_id_bytes,
                            record.bid_xmr_amount.context("bid state omitted amount")?,
                        )?,
                        "settlement" => transaction.ensure_settlement_call(
                            swap_id_bytes,
                            parse_hash(
                                record
                                    .payment_txid
                                    .as_deref()
                                    .context("settlement state omitted payment txid")?,
                            )?,
                        )?,
                        _ => unreachable!("fixed transaction description"),
                    }
                    ensure!(
                        evm_nonces.insert(transaction.nonce),
                        "EVM nonce {} is assigned to multiple durable transactions",
                        transaction.nonce
                    );
                }
            }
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
            if matches!(
                record.phase,
                PaymentPhase::PaymentPreparing | PaymentPhase::PaymentPrepared
            ) {
                ensure!(
                    unresolved_payment_swap.is_none(),
                    "multiple swaps have unresolved transaction preparations in one Monero wallet domain"
                );
                unresolved_payment_swap = Some(swap_id);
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
        if let (Some(first), Some(last)) = (
            evm_nonces.iter().min().copied(),
            evm_nonces.iter().max().copied(),
        ) {
            let expected = last
                .checked_sub(first)
                .and_then(|span| span.checked_add(1))
                .context("durable EVM nonce range overflow")?;
            ensure!(
                usize::try_from(expected).ok() == Some(evm_nonces.len()),
                "durable EVM transaction nonces contain an unexplained gap"
            );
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

    pub fn recovery_required(&self) -> bool {
        self.swaps.values().any(|record| record.recovery_required)
    }

    pub fn bond_losses(&self) -> impl Iterator<Item = &BondLoss> {
        self.bond_losses.values()
    }

    pub fn bond_loss_count(&self) -> usize {
        self.bond_losses.len()
    }

    pub fn unacknowledged_bond_losses(&self) -> impl Iterator<Item = &BondLoss> {
        self.bond_losses
            .values()
            .filter(|loss| loss.acknowledged_at_unix_seconds.is_none())
    }

    pub fn unacknowledged_bond_loss_count(&self) -> usize {
        self.unacknowledged_bond_losses().count()
    }

    /// Reject only fresh exposure. Existing signed bids and awarded swaps must
    /// bypass this check so they can continue recovering to settlement.
    pub fn ensure_new_bid_allowed(&self) -> Result<()> {
        if let Some(loss) = self.unacknowledged_bond_losses().next() {
            bail!(
                "new bids are halted pending acknowledgement of {} confirmed bond loss(es), including {} ({:?} at block {}); investigate and fix the cause before using resume-bidding --acknowledge-loss {}",
                self.unacknowledged_bond_loss_count(),
                loss.swap_id,
                loss.reason,
                loss.evidence_block_number,
                loss.swap_id
            );
        }
        ensure!(
            !self.recovery_required(),
            "new bids are disabled while a committed swap requires recovery"
        );
        ensure!(
            !self.swaps.values().any(|record| {
                matches!(
                    record.phase,
                    PaymentPhase::BidBroadcast
                        | PaymentPhase::PaymentPreparing
                        | PaymentPhase::PaymentPrepared
                        | PaymentPhase::ProofSubmitting
                        | PaymentPhase::ProofRequested
                        | PaymentPhase::ProofReady
                        | PaymentPhase::SettlementBroadcast
                )
            }),
            "new bids are disabled while an irreversible shared-stage operation is pending"
        );
        Ok(())
    }

    /// Permanently record confirmed loss evidence. Re-observing the same
    /// evidence is idempotent; conflicting evidence is treated as corruption.
    pub fn record_bond_loss(&mut self, loss: BondLoss) -> Result<()> {
        loss.validate()?;
        ensure!(
            loss.acknowledged_at_unix_seconds.is_none(),
            "new bond-loss evidence cannot be pre-acknowledged"
        );
        ensure!(
            self.swaps
                .get(&loss.swap_id)
                .is_some_and(|record| record.phase == PaymentPhase::Expired),
            "bond loss can be recorded only after its swap is marked expired"
        );
        if let Some(existing) = self.bond_losses.get(&loss.swap_id) {
            ensure!(
                existing.has_same_evidence(&loss),
                "durable state already contains different bond-loss evidence for this swap"
            );
        } else {
            self.bond_losses.insert(loss.swap_id.clone(), loss);
        }
        Ok(())
    }

    /// Monotonically acknowledge one exact loss after operator investigation.
    /// Repeating the command preserves the original acknowledgement timestamp.
    pub fn acknowledge_bond_loss(
        &mut self,
        swap_id: &str,
        acknowledged_at_unix_seconds: u64,
    ) -> Result<&BondLoss> {
        ensure!(
            acknowledged_at_unix_seconds > 0,
            "bond-loss acknowledgement timestamp must be nonzero"
        );
        ensure!(
            is_hash(swap_id),
            "swap ID must be a 0x-prefixed 32-byte hex value"
        );
        let key = swap_id.to_ascii_lowercase();
        let loss = self
            .bond_losses
            .get_mut(&key)
            .with_context(|| format!("no confirmed bond loss is recorded for swap {key}"))?;
        if loss.acknowledged_at_unix_seconds.is_none() {
            loss.acknowledged_at_unix_seconds = Some(acknowledged_at_unix_seconds);
        }
        loss.validate()?;
        Ok(loss)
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
    domain: StateDomain,
    pub state: SolverState,
}

/// Lifetime guard for the autonomous coordinator. Per-operation state locks
/// remain short, while this distinct lock prevents a second coordinator from
/// running the same wallet/signer domain concurrently.
pub struct SolverInstanceGuard {
    _lock: File,
}

/// Short-lived cross-process guard for official-wallet calls which can create
/// or relay a payment. Durable phase validation prevents cross-swap overlap;
/// this lock also prevents duplicate same-swap calls before either response is
/// available to record.
pub(crate) struct WalletOperationGuard {
    _lock: File,
}

/// Short-lived cross-process guard around creation or adoption of one paid
/// prover request. It protects the dedicated requester nonce from diagnostic
/// commands running beside automatic recovery.
#[cfg(feature = "network-prover")]
pub(crate) struct ProverOperationGuard {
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

impl WalletOperationGuard {
    pub(crate) fn acquire(state_path: &Path) -> Result<Self> {
        Ok(Self {
            _lock: acquire_adjacent_guard(
                state_path,
                ".wallet-operation.lock",
                "another Monero payment operation is already running",
            )?,
        })
    }
}

#[cfg(feature = "network-prover")]
impl ProverOperationGuard {
    pub(crate) fn acquire(state_path: &Path) -> Result<Self> {
        Ok(Self {
            _lock: acquire_adjacent_guard(
                state_path,
                ".prover-operation.lock",
                "another prover request operation is already running",
            )?,
        })
    }
}

fn acquire_adjacent_guard(state_path: &Path, suffix: &str, busy: &str) -> Result<File> {
    let parent = parent_directory(state_path);
    create_private_directory(parent)?;
    let mut name = state_path
        .file_name()
        .map_or_else(|| "solver-state".into(), std::ffi::OsString::from);
    name.push(suffix);
    let path = state_path.with_file_name(name);
    reject_symlink(&path)?;
    let lock = open_private(&path)?;
    FileExt::try_lock(&lock).map_err(|_| anyhow::anyhow!(busy.to_owned()))?;
    Ok(lock)
}

impl StateStore {
    /// Open or initialize state and hold an exclusive adjacent lock file.
    pub fn open(path: &Path, domain: &StateDomain) -> Result<Self> {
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
            let version = encoded
                .get("version")
                .and_then(serde_json::Value::as_u64)
                .and_then(|value| u32::try_from(value).ok());
            if version.is_some_and(|version| PREVIOUS_STATE_VERSIONS.contains(&version)) {
                encoded["version"] = serde_json::Value::from(STATE_VERSION);
                if encoded.get("ethereum_signer_address").is_none() {
                    encoded["ethereum_signer_address"] =
                        serde_json::Value::from(domain.ethereum_signer_address.clone());
                }
                if encoded.get("trust_domain_sha256").is_none() {
                    encoded["trust_domain_sha256"] =
                        serde_json::Value::from(domain.trust_domain_sha256.clone());
                }
            }
            serde_json::from_value::<SolverState>(encoded)
                .with_context(|| format!("decoding solver state {}", path.display()))?
        } else {
            SolverState::new(domain)
        };
        state.validate(domain)?;
        Ok(Self {
            path: path.to_path_buf(),
            _lock: lock,
            domain: domain.clone(),
            state,
        })
    }

    /// Validate, fsync, and atomically replace the state file.
    pub fn save(&self) -> Result<()> {
        self.state.validate(&self.domain)?;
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
    let link_metadata = fs::symlink_metadata(path)
        .with_context(|| format!("reading state directory link metadata {}", path.display()))?;
    ensure!(
        !link_metadata.file_type().is_symlink(),
        "state directory must not be a symlink: {}",
        path.display()
    );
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

fn parse_hash(value: &str) -> Result<[u8; 32]> {
    ensure!(is_hash(value), "malformed 0x-prefixed bytes32 value");
    hex::decode(value.trim_start_matches("0x"))?
        .try_into()
        .map_err(|_| anyhow::anyhow!("bytes32 value has the wrong length"))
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
    #[cfg(feature = "network-prover")]
    use super::ProverOperationGuard;
    use super::{
        BondLoss, BondLossReason, PaymentPhase, SharedStage, SharedStagePending,
        SolverInstanceGuard, SolverState, StateStore, SwapRecord, WalletOperationGuard,
        parent_directory,
    };
    use crate::config::StateDomain;
    use alloy::{
        consensus::{SignableTransaction as _, TxEip1559},
        eips::eip2718::Encodable2718 as _,
        primitives::{Address, Bytes, TxKind, U256, keccak256},
        rpc::types::AccessList,
        signers::{SignerSync as _, local::PrivateKeySigner},
    };
    use std::{fs, os::unix::fs::PermissionsExt as _, path::Path};

    const CONTRACT: &str = "0x1111111111111111111111111111111111111111";
    const SWAP: &str = "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const OTHER_SWAP: &str = "0xcccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";
    const TX: &str = "0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

    fn signer() -> PrivateKeySigner {
        format!("0x{}", "01".repeat(32)).parse().unwrap()
    }

    fn domain() -> StateDomain {
        StateDomain {
            chain_id: 1,
            contract_address: CONTRACT.to_owned(),
            ethereum_signer_address: format!("{:#x}", signer().address()),
            trust_domain_sha256: "dd".repeat(32),
        }
    }

    fn signed_transaction(swap_id: &str, bid: u64, nonce: u64) -> (String, String) {
        let signer = signer();
        let mut input = keccak256("placeBid(bytes32,uint64)").as_slice()[..4].to_vec();
        input.extend_from_slice(&hex::decode(swap_id.trim_start_matches("0x")).unwrap());
        input.extend_from_slice(&[0; 24]);
        input.extend_from_slice(&bid.to_be_bytes());
        let transaction = TxEip1559 {
            chain_id: 1,
            nonce,
            gas_limit: 200_000,
            max_fee_per_gas: 2,
            max_priority_fee_per_gas: 1,
            to: TxKind::Call(CONTRACT.parse::<Address>().unwrap()),
            value: U256::from(1),
            access_list: AccessList::default(),
            input: Bytes::from(input),
        };
        let signature = signer
            .sign_hash_sync(&transaction.signature_hash())
            .unwrap();
        let signed = transaction.into_signed(signature);
        let mut raw = Vec::new();
        signed.encode_2718(&mut raw);
        (
            format!("{:#x}", keccak256(&raw)),
            format!("0x{}", hex::encode(raw)),
        )
    }

    fn populate_bid(record: &mut SwapRecord, nonce: u64) {
        populate_bid_for(record, SWAP, 42, nonce);
    }

    fn populate_bid_for(record: &mut SwapRecord, swap_id: &str, bid: u64, nonce: u64) {
        let (hash, raw) = signed_transaction(swap_id, bid, nonce);
        record.bid_xmr_amount = Some(bid);
        record.intent_recipient_address = Some("A".repeat(95));
        record.intent_eth_principal_wei = Some("1000".into());
        record.intent_min_payment_height = Some(1);
        record.intent_randomx_difficulty = Some(1);
        record.intent_auction_end_timestamp = Some(10);
        record.intent_deadline_timestamp = Some(20);
        record.bid_transaction_hash = Some(hash);
        record.bid_raw_transaction = Some(raw);
    }

    #[test]
    fn shared_stages_use_deadlines_but_resume_in_flight_work_first() {
        let mut state = SolverState::new(&domain());
        let earlier = state.record_mut(SWAP).unwrap();
        earlier.phase = PaymentPhase::Awarded;
        earlier.intent_deadline_timestamp = Some(100);
        let later = state.record_mut(OTHER_SWAP).unwrap();
        later.phase = PaymentPhase::Awarded;
        later.intent_deadline_timestamp = Some(200);

        state
            .ensure_shared_stage_turn(SWAP, SharedStage::MoneroWallet)
            .unwrap();
        let error = state
            .ensure_shared_stage_turn(OTHER_SWAP, SharedStage::MoneroWallet)
            .unwrap_err();
        assert!(error.downcast_ref::<SharedStagePending>().is_some());

        state.swaps.get_mut(OTHER_SWAP).unwrap().phase = PaymentPhase::PaymentPrepared;
        let error = state
            .ensure_shared_stage_turn(SWAP, SharedStage::MoneroWallet)
            .unwrap_err();
        assert!(error.downcast_ref::<SharedStagePending>().is_some());
        state
            .ensure_shared_stage_turn(OTHER_SWAP, SharedStage::MoneroWallet)
            .unwrap();

        state.swaps.get_mut(SWAP).unwrap().phase = PaymentPhase::BidConfirmed;
        state.swaps.get_mut(OTHER_SWAP).unwrap().phase = PaymentPhase::Awarded;
        assert!(
            state
                .ensure_shared_stage_turn(OTHER_SWAP, SharedStage::MoneroWallet)
                .unwrap_err()
                .downcast_ref::<SharedStagePending>()
                .is_some()
        );

        state.swaps.get_mut(SWAP).unwrap().phase = PaymentPhase::WitnessBuilt;
        state.swaps.get_mut(OTHER_SWAP).unwrap().phase = PaymentPhase::WitnessBuilt;
        state
            .ensure_shared_stage_turn(SWAP, SharedStage::Prover)
            .unwrap();
        assert!(
            state
                .ensure_shared_stage_turn(OTHER_SWAP, SharedStage::Prover)
                .unwrap_err()
                .downcast_ref::<SharedStagePending>()
                .is_some()
        );
    }

    #[test]
    fn ethereum_stage_finishes_nonce_order_before_deadline_order() {
        let mut state = SolverState::new(&domain());
        let later_nonce = state.record_mut(SWAP).unwrap();
        populate_bid_for(later_nonce, SWAP, 42, 8);
        later_nonce.phase = PaymentPhase::BidBroadcast;
        later_nonce.intent_deadline_timestamp = Some(100);
        let earlier_nonce = state.record_mut(OTHER_SWAP).unwrap();
        populate_bid_for(earlier_nonce, OTHER_SWAP, 43, 7);
        earlier_nonce.phase = PaymentPhase::BidBroadcast;
        earlier_nonce.intent_deadline_timestamp = Some(200);

        state
            .ensure_shared_stage_turn(OTHER_SWAP, SharedStage::EthereumSigner)
            .unwrap();
        assert!(
            state
                .ensure_shared_stage_turn(SWAP, SharedStage::EthereumSigner)
                .unwrap_err()
                .downcast_ref::<SharedStagePending>()
                .is_some()
        );

        state.swaps.get_mut(SWAP).unwrap().phase = PaymentPhase::ProofReady;
        state.swaps.get_mut(OTHER_SWAP).unwrap().phase = PaymentPhase::ProofReady;
        state
            .ensure_shared_stage_turn(SWAP, SharedStage::EthereumSigner)
            .unwrap();
    }

    #[test]
    fn fresh_bids_pause_only_while_a_shared_operation_is_irreversible() {
        let mut state = SolverState::new(&domain());
        let record = state.record_mut(SWAP).unwrap();
        record.phase = PaymentPhase::WitnessBuilt;
        assert!(state.ensure_new_bid_allowed().is_ok());

        state.swaps.get_mut(SWAP).unwrap().phase = PaymentPhase::ProofRequested;
        assert!(state.ensure_new_bid_allowed().is_err());

        state.swaps.get_mut(SWAP).unwrap().phase = PaymentPhase::PaymentRelayed;
        assert!(state.ensure_new_bid_allowed().is_ok());
    }

    #[test]
    fn discovery_metadata_and_runner_lock_are_durable() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("solver.json");
        {
            let mut store = StateStore::open(&path, &domain()).unwrap();
            store.state.observe_intent(SWAP, 100, TX, 1_000).unwrap();
            store.state.last_scanned_intent_block = Some(100);
            store.save().unwrap();
        }
        let store = StateStore::open(&path, &domain()).unwrap();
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
            let mut store = StateStore::open(&path, &domain()).unwrap();
            store.state.record_mut(SWAP).unwrap();
            store.save().unwrap();
        }
        let mut encoded: serde_json::Value =
            serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        encoded["version"] = serde_json::Value::from(4);
        encoded
            .as_object_mut()
            .unwrap()
            .remove("ethereum_signer_address");
        encoded
            .as_object_mut()
            .unwrap()
            .remove("trust_domain_sha256");
        encoded
            .as_object_mut()
            .unwrap()
            .remove("last_scanned_intent_block");
        encoded.as_object_mut().unwrap().remove("bond_losses");
        let record = encoded["swaps"][SWAP].as_object_mut().unwrap();
        record.remove("intent_created_block_number");
        record.remove("intent_created_block_hash");
        record.remove("intent_created_timestamp");
        record.remove("recovery_required");
        fs::write(&path, serde_json::to_vec_pretty(&encoded).unwrap()).unwrap();

        let store = StateStore::open(&path, &domain()).unwrap();
        assert_eq!(store.state.version, 8);
        assert!(store.state.record(SWAP).unwrap().is_some());
    }

    #[test]
    fn version_six_migration_preserves_and_rejects_a_wrong_trust_domain() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("solver.json");
        StateStore::open(&path, &domain()).unwrap().save().unwrap();
        let mut encoded: serde_json::Value =
            serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        encoded["version"] = serde_json::Value::from(6);
        encoded["trust_domain_sha256"] = serde_json::Value::from("ee".repeat(32));
        encoded.as_object_mut().unwrap().remove("bond_losses");
        fs::write(&path, serde_json::to_vec_pretty(&encoded).unwrap()).unwrap();
        assert!(StateStore::open(&path, &domain()).is_err());
    }

    #[test]
    fn version_seven_loss_migrates_as_unacknowledged() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("solver.json");
        {
            let mut store = StateStore::open(&path, &domain()).unwrap();
            let record = store.state.record_mut(SWAP).unwrap();
            populate_bid(record, 0);
            record.phase = PaymentPhase::Expired;
            store
                .state
                .record_bond_loss(BondLoss {
                    swap_id: SWAP.into(),
                    reason: BondLossReason::SettlementDeadlineReached,
                    evidence_block_number: 20,
                    evidence_block_hash: TX.into(),
                    evidence_transaction_hash: None,
                    acknowledged_at_unix_seconds: None,
                })
                .unwrap();
            store.save().unwrap();
        }
        let mut encoded: serde_json::Value =
            serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        encoded["version"] = serde_json::Value::from(7);
        encoded["bond_losses"][SWAP]
            .as_object_mut()
            .unwrap()
            .remove("acknowledged_at_unix_seconds");
        fs::write(&path, serde_json::to_vec_pretty(&encoded).unwrap()).unwrap();

        let store = StateStore::open(&path, &domain()).unwrap();
        assert_eq!(store.state.version, 8);
        assert_eq!(store.state.unacknowledged_bond_loss_count(), 1);
        assert!(store.state.ensure_new_bid_allowed().is_err());
    }

    #[test]
    fn state_round_trip_is_domain_bound_and_owner_only() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("solver.json");
        {
            let mut store = StateStore::open(&path, &domain()).unwrap();
            let record = store.state.record_mut(SWAP).unwrap();
            populate_bid(record, 0);
            record.advance(PaymentPhase::BidBroadcast).unwrap();
            store.save().unwrap();
        }
        let store = StateStore::open(&path, &domain()).unwrap();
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
        StateStore::open(&path, &domain()).unwrap().save().unwrap();
        let mut wrong_domain = domain();
        wrong_domain.chain_id = 2;
        assert!(StateStore::open(&path, &wrong_domain).is_err());

        let mut store = StateStore::open(&path, &domain()).unwrap();
        let record = store.state.record_mut(SWAP).unwrap();
        record.phase = PaymentPhase::Awarded;
        assert!(record.advance(PaymentPhase::BidConfirmed).is_err());
    }

    #[test]
    fn awarded_state_requires_a_canonical_block_anchor() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("solver.json");
        let mut store = StateStore::open(&path, &domain()).unwrap();
        let record = store.state.record_mut(SWAP).unwrap();
        populate_bid(record, 0);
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
        let mut store = StateStore::open(&path, &domain()).unwrap();
        let record = store.state.record_mut(SWAP).unwrap();
        populate_bid(record, 0);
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
            let mut store = StateStore::open(&path, &domain()).unwrap();
            let record = store.state.record_mut(SWAP).unwrap();
            populate_bid(record, 0);
            record.award_anchor_block_number = Some(10);
            record.award_anchor_block_hash = Some(TX.into());
            record.award_confirmation_block = Some(11);
            record.phase = PaymentPhase::PaymentPreparing;
            store.save().unwrap();
        }

        let store = StateStore::open(&path, &domain()).unwrap();
        let record = store.state.record(SWAP).unwrap().unwrap();
        assert_eq!(record.phase, PaymentPhase::PaymentPreparing);
        assert!(record.payment_txid.is_none());
        assert!(record.payment_tx_metadata.is_none());
        assert!(record.payment_tx_blob.is_none());
    }

    #[test]
    fn only_one_wallet_transaction_may_remain_unresolved() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("solver.json");
        let mut store = StateStore::open(&path, &domain()).unwrap();
        for (swap_id, nonce) in [(SWAP, 0), (OTHER_SWAP, 1)] {
            let record = store.state.record_mut(swap_id).unwrap();
            populate_bid_for(record, swap_id, 42, nonce);
            record.award_anchor_block_number = Some(10);
            record.award_anchor_block_hash = Some(TX.into());
            record.award_confirmation_block = Some(11);
            record.phase = PaymentPhase::PaymentPreparing;
        }
        assert!(store.save().is_err());
    }

    #[test]
    fn operation_guards_reject_overlapping_wallet_and_prover_calls() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("solver.json");
        let wallet = WalletOperationGuard::acquire(&path).unwrap();
        assert!(WalletOperationGuard::acquire(&path).is_err());
        drop(wallet);
        WalletOperationGuard::acquire(&path).unwrap();

        #[cfg(feature = "network-prover")]
        {
            let prover = ProverOperationGuard::acquire(&path).unwrap();
            assert!(ProverOperationGuard::acquire(&path).is_err());
            drop(prover);
            ProverOperationGuard::acquire(&path).unwrap();
        }
    }

    #[test]
    fn expired_records_cannot_hide_torn_transactions() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("solver.json");
        let mut store = StateStore::open(&path, &domain()).unwrap();
        let record = store.state.record_mut(SWAP).unwrap();
        record.phase = PaymentPhase::Expired;
        record.bid_transaction_hash = Some(TX.into());
        assert!(store.save().is_err());
    }

    #[test]
    fn rejects_world_readable_existing_state() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("solver.json");
        StateStore::open(&path, &domain()).unwrap().save().unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(StateStore::open(&path, &domain()).is_err());
    }

    #[test]
    fn rejects_duplicate_payment_ids_across_swaps() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("solver.json");
        let mut store = StateStore::open(&path, &domain()).unwrap();
        store.state.record_mut(SWAP).unwrap().payment_txid = Some(TX.into());
        store.state.record_mut(OTHER_SWAP).unwrap().payment_txid =
            Some(TX.to_ascii_uppercase().replacen("0X", "0x", 1));
        assert!(store.save().is_err());
    }

    #[test]
    fn raw_transactions_are_bound_to_calldata_and_contiguous_nonces() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("solver.json");
        let mut store = StateStore::open(&path, &domain()).unwrap();
        let record = store.state.record_mut(SWAP).unwrap();
        populate_bid_for(record, OTHER_SWAP, 42, 5);
        record.phase = PaymentPhase::BidBroadcast;
        assert!(store.save().is_err());

        let record = store.state.record_mut(SWAP).unwrap();
        populate_bid(record, 5);
        let record = store.state.record_mut(OTHER_SWAP).unwrap();
        populate_bid_for(record, OTHER_SWAP, 43, 7);
        record.phase = PaymentPhase::BidBroadcast;
        assert!(store.save().is_err());

        let record = store.state.record_mut(OTHER_SWAP).unwrap();
        populate_bid_for(record, OTHER_SWAP, 43, 6);
        store.save().unwrap();
    }

    #[test]
    fn recovery_hold_is_only_valid_for_live_commitments_and_clears_at_terminal_state() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("solver.json");
        let mut store = StateStore::open(&path, &domain()).unwrap();
        store.state.record_mut(SWAP).unwrap().recovery_required = true;
        assert!(store.save().is_err());

        let record = store.state.record_mut(SWAP).unwrap();
        populate_bid(record, 0);
        record.phase = PaymentPhase::BidBroadcast;
        record.recovery_required = true;
        store.save().unwrap();
        assert!(store.state.recovery_required());

        store
            .state
            .record_mut(SWAP)
            .unwrap()
            .advance(PaymentPhase::Expired)
            .unwrap();
        store.save().unwrap();
        assert!(!store.state.recovery_required());
    }

    #[test]
    fn confirmed_bond_loss_blocks_fresh_bids_until_exact_acknowledgement() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("solver.json");
        {
            let mut store = StateStore::open(&path, &domain()).unwrap();
            let record = store.state.record_mut(SWAP).unwrap();
            populate_bid(record, 0);
            record.award_anchor_block_number = Some(10);
            record.award_anchor_block_hash = Some(TX.into());
            record.award_confirmation_block = Some(11);
            record.phase = PaymentPhase::Awarded;
            record.advance(PaymentPhase::Expired).unwrap();
            store
                .state
                .record_bond_loss(BondLoss {
                    swap_id: SWAP.into(),
                    reason: BondLossReason::SettlementDeadlineReached,
                    evidence_block_number: 20,
                    evidence_block_hash: TX.into(),
                    evidence_transaction_hash: None,
                    acknowledged_at_unix_seconds: None,
                })
                .unwrap();
            assert!(store.state.ensure_new_bid_allowed().is_err());
            store.save().unwrap();
        }

        let mut store = StateStore::open(&path, &domain()).unwrap();
        assert_eq!(store.state.bond_losses.len(), 1);
        assert_eq!(store.state.unacknowledged_bond_loss_count(), 1);
        assert!(!store.state.recovery_required());
        assert!(store.state.ensure_new_bid_allowed().is_err());
        assert!(store.state.acknowledge_bond_loss(OTHER_SWAP, 100).is_err());
        let loss = store.state.acknowledge_bond_loss(SWAP, 100).unwrap();
        assert_eq!(loss.acknowledged_at_unix_seconds, Some(100));
        let loss = store.state.acknowledge_bond_loss(SWAP, 200).unwrap();
        assert_eq!(loss.acknowledged_at_unix_seconds, Some(100));
        store
            .state
            .record_bond_loss(BondLoss {
                swap_id: SWAP.into(),
                reason: BondLossReason::SettlementDeadlineReached,
                evidence_block_number: 20,
                evidence_block_hash: TX.into(),
                evidence_transaction_hash: None,
                acknowledged_at_unix_seconds: None,
            })
            .unwrap();
        assert_eq!(store.state.unacknowledged_bond_loss_count(), 0);
        assert!(store.state.ensure_new_bid_allowed().is_ok());
        store.save().unwrap();
        drop(store);

        let store = StateStore::open(&path, &domain()).unwrap();
        assert_eq!(
            store
                .state
                .bond_losses()
                .next()
                .unwrap()
                .acknowledged_at_unix_seconds,
            Some(100)
        );
        assert!(store.state.ensure_new_bid_allowed().is_ok());
    }

    #[test]
    fn every_recorded_loss_requires_its_own_acknowledgement() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("solver.json");
        let mut store = StateStore::open(&path, &domain()).unwrap();
        for (swap_id, nonce) in [(SWAP, 0), (OTHER_SWAP, 1)] {
            let record = store.state.record_mut(swap_id).unwrap();
            populate_bid_for(record, swap_id, 42 + nonce, nonce);
            record.phase = PaymentPhase::Expired;
            store
                .state
                .record_bond_loss(BondLoss {
                    swap_id: swap_id.into(),
                    reason: BondLossReason::SettlementDeadlineReached,
                    evidence_block_number: 20 + nonce,
                    evidence_block_hash: TX.into(),
                    evidence_transaction_hash: None,
                    acknowledged_at_unix_seconds: None,
                })
                .unwrap();
        }
        store.save().unwrap();

        store.state.acknowledge_bond_loss(SWAP, 100).unwrap();
        assert_eq!(store.state.unacknowledged_bond_loss_count(), 1);
        assert!(store.state.ensure_new_bid_allowed().is_err());
        store.state.acknowledge_bond_loss(OTHER_SWAP, 101).unwrap();
        assert_eq!(store.state.unacknowledged_bond_loss_count(), 0);
        assert!(store.state.ensure_new_bid_allowed().is_ok());
    }

    #[test]
    fn bare_state_filename_uses_current_directory() {
        assert_eq!(parent_directory(Path::new("solver.json")), Path::new("."));
    }
}
