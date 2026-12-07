//! Process-owned, atomically replaced solver state.
//!
//! The solver loads one state snapshot at startup and shares it between its
//! worker tasks. Mutations are serialized in-process and persisted before an
//! irreversible network action. An interrupted unrelayed Monero preparation is
//! intentionally retryable because the wallet has not committed or broadcast
//! the lost transaction. Persistence failures are classified around the atomic
//! rename commit point: only pre-rename failures roll memory back, while an
//! exhausted post-rename directory-sync failure retains the new snapshot and
//! poisons all further access until process restart. Missing state-directory
//! traversal first syncs the containing directory of its first existing
//! component to repair an interrupted prior creation. Missing components are
//! then created one at a time and each containing directory is synced before
//! startup may descend into the new child.

use std::{
    collections::{BTreeMap, HashSet},
    fs::{self, File},
    io::Write as _,
    path::{Path, PathBuf},
    str::FromStr as _,
    sync::{
        Arc, Mutex, MutexGuard,
        atomic::{AtomicBool, Ordering},
    },
    time::{Instant, SystemTime, UNIX_EPOCH},
};

use alloy::primitives::Address;
use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};

use crate::{
    MAX_PROOF_NETWORK_URI_BYTES, MAX_PROOF_REQUEST_ATTEMPTS, MAX_SIGNED_PROOF_REQUEST_BYTES,
    OUTPUT_REBALANCE_FANOUT, PROOF_REQUEST_CLOCK_SKEW_SECONDS,
    artifacts::ArtifactPaths,
    config::StateDomain,
    ethereum::SignedTransaction,
    monero::{
        transaction_blob_fee, transaction_blob_id, transaction_blob_key_images,
        transaction_blob_output_count,
    },
};

const MAX_STATE_FILE_BYTES: usize = 16 * 1024 * 1024;
const STATE_DIRECTORY_SYNC_ATTEMPTS: usize = 3;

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
    /// A complete unrelayed payment and its selected inputs are durable, but
    /// every wallet freeze has not yet been verified.
    PaymentPreparing,
    /// Every selected input is durably reserved and verified frozen. This
    /// phase is intentionally before any EVM bid commitment.
    PaymentPrepared,
    BidBroadcast,
    BidConfirmed,
    Awarded,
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
#[doc(hidden)]
pub enum SharedStage {
    MoneroWallet,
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
pub struct SharedStagePending {
    stage: &'static str,
    ahead: String,
}

/// Invocation state for one exact signed paid SP1 request.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ProofSubmissionStatus {
    /// Local recovery proved that the signed request was never invoked.
    DefinitelyNotSent,
    /// The exact signed request is durable and has provably not been invoked.
    Prepared,
    /// The RPC was invoked but no matching request ID is durable yet.
    Ambiguous,
    /// A direct response or requester-history match identified the request.
    Confirmed,
}

/// One durable authorization to make exactly one paid SP1 request RPC.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ProofSubmissionAttempt {
    pub requester_nonce: u64,
    pub started_at: u64,
    pub deadline: u64,
    pub base_fee_wei: u64,
    pub maximum_price_per_pgu_wei: u64,
    /// Exact signed protobuf request. Ambiguous recovery may replay only these
    /// same bytes, never construct a replacement under this attempt.
    pub signed_request: String,
    pub status: ProofSubmissionStatus,
    /// Durable boundary immediately before each invocation of `RequestProof`.
    pub last_sent_at: Option<u64>,
}

/// One SP1 request created by a durable submission attempt.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ProofRequestCandidate {
    pub request_id: String,
    pub requester_nonce: u64,
    pub created_at: u64,
    pub deadline: u64,
    /// Consecutive local/status/artifact processing failures. This controls a
    /// short bounded retry budget followed by slow recovery polling.
    pub artifact_retry_count: u32,
    pub artifact_next_retry_at: Option<u64>,
}

#[doc(hidden)]
pub const fn proof_candidate_timing_is_valid(created_at: u64, deadline: u64) -> bool {
    created_at != 0 && created_at <= deadline
}

/// Canonical on-chain evidence that a permissionless caller settled a swap
/// before this solver's own signed settlement transaction was confirmed.
///
/// The event's proof-bearing Monero txid is duplicated here. It may differ
/// from the solver's existing `payment_txid`; keeping both identities makes an
/// alternate-payment settlement self-validating without rewriting the local
/// transaction or treating the event as evidence that local inputs were spent.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ExternalSettlementEvidence {
    pub transaction_hash: String,
    pub block_number: u64,
    pub block_hash: String,
    pub payment_txid: String,
}

impl ExternalSettlementEvidence {
    fn validate(&self) -> Result<()> {
        ensure!(
            is_hash(&self.transaction_hash),
            "external settlement transaction hash is malformed"
        );
        ensure!(
            self.transaction_hash == self.transaction_hash.to_ascii_lowercase(),
            "external settlement transaction hash is not canonical lowercase hex"
        );
        ensure!(
            self.block_number != 0,
            "external settlement block number cannot be zero"
        );
        ensure!(
            is_hash(&self.block_hash),
            "external settlement block hash is malformed"
        );
        ensure!(
            self.block_hash == self.block_hash.to_ascii_lowercase(),
            "external settlement block hash is not canonical lowercase hex"
        );
        ensure!(
            is_hash(&self.payment_txid),
            "external settlement payment txid is malformed"
        );
        ensure!(
            self.payment_txid == self.payment_txid.to_ascii_lowercase(),
            "external settlement payment txid is not canonical lowercase hex"
        );
        Ok(())
    }
}

/// Durable state associated with one deployment-local swap ID.
#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SwapRecord {
    pub phase: PaymentPhase,
    /// A committed phase encountered an error or was interrupted inside an
    /// ambiguous irreversible operation. While any record carries this flag,
    /// new bids are disabled but recovery workers continue automatically.
    pub recovery_required: bool,
    /// Optional discovery origin retained only to bound terminal event scans.
    /// Uncommitted observed intents are never written to state.
    pub intent_created_block_number: Option<u64>,
    pub bid_xmr_amount: Option<u64>,
    pub intent_recipient_address: Option<String>,
    pub intent_eth_principal_wei: Option<String>,
    pub intent_min_payment_height: Option<u64>,
    pub intent_randomx_difficulty: Option<u128>,
    pub intent_auction_end_timestamp: Option<u64>,
    pub intent_deadline_timestamp: Option<u64>,
    pub bid_transaction_hash: Option<String>,
    pub bid_raw_transaction: Option<String>,
    /// A private writer acknowledged these exact durable bytes. This permits
    /// later nonce allocations while inclusion is pending; it is never receipt
    /// or award evidence.
    pub bid_broadcast_acknowledged: bool,
    /// A canonical receipt proved that the bid transaction consumed its EVM
    /// nonce. The receipt may be reverted only during terminal nonce cleanup.
    pub bid_nonce_consumed: bool,
    /// Canonical block first observed with `timestamp >= auction_end`.
    pub award_anchor_block_number: Option<u64>,
    pub award_anchor_block_hash: Option<String>,
    pub award_confirmation_block: Option<u64>,
    pub payment_txid: Option<String>,
    /// Opaque wallet RPC relay metadata. This field is sensitive and the state
    /// file is required to be owner-only.
    pub payment_tx_metadata: Option<String>,
    /// Exact signed transaction bytes returned by official `monero-wallet-rpc`.
    /// They are retained solely for idempotent propagation to remote relays.
    pub payment_tx_blob: Option<String>,
    /// Exact OutProofV2 derived from the wallet-returned transaction keys and
    /// persisted before relay. Recovery must not depend on the wallet cache.
    pub payment_out_proof: Option<String>,
    /// Exact real-input key images decoded from the signed transaction and
    /// cross-checked against official wallet RPC output.
    pub payment_input_key_images: Vec<String>,
    /// Logical solver reservation. This is persisted before wallet freezes
    /// are attempted. An unspent release is cleared only after durable thaw;
    /// confirmed-spent inputs are cleared immediately because their freeze
    /// flags cannot reserve spendable funds.
    pub payment_inputs_reserved: bool,
    /// Trusted-daemon tip recorded before the first relay attempt.
    pub payment_relay_tip: Option<u64>,
    /// First propagation node to clearly accept the exact transaction,
    /// and the trusted tip at which the complete relay set was attempted.
    pub payment_rebroadcast_daemon: Option<String>,
    pub payment_rebroadcast_tip: Option<u64>,
    pub payment_height: Option<u64>,
    pub witness_path: Option<PathBuf>,
    pub witness_sha256: Option<String>,
    /// Selected output authenticated by the durable witness and settlement proof.
    pub payment_output_key: Option<String>,
    /// Stable artifact URI shared by every proof attempt for this witness.
    pub proof_stdin_uri: Option<String>,
    /// Every authorized paid request. Definitely-unsent diagnostics may be
    /// replaced; every invoked attempt is retained and the paid count is capped.
    pub proof_submission_attempts: Vec<ProofSubmissionAttempt>,
    /// True while the latest exact request is prepared for invocation or its
    /// one-shot response may have been lost. No other swap may allocate the
    /// dedicated requester nonce until this boundary is resolved.
    pub proof_submission_pending: bool,
    /// Every matching request returned directly or recovered from SP1 history.
    pub proof_request_candidates: Vec<ProofRequestCandidate>,
    /// The candidate whose proof passed exact-public-values and local proof
    /// verification. It is absent until proof artifacts are durable.
    pub proof_request_id: Option<String>,
    pub sdk_proof_path: Option<PathBuf>,
    pub evm_proof_path: Option<PathBuf>,
    pub settlement_transaction_hash: Option<String>,
    pub settlement_raw_transaction: Option<String>,
    /// A canonical receipt proved that the latest settlement attempt consumed
    /// its EVM nonce, whether it succeeded or reverted.
    pub settlement_nonce_consumed: bool,
    /// Present only when a different, permissionless caller's canonical
    /// transaction settled the swap. Never place that caller's transaction in
    /// `settlement_raw_transaction`, which is reserved for this solver's nonce.
    pub external_settlement_evidence: Option<ExternalSettlementEvidence>,
}

impl Default for SwapRecord {
    fn default() -> Self {
        Self {
            phase: PaymentPhase::Observed,
            recovery_required: false,
            intent_created_block_number: None,
            bid_xmr_amount: None,
            intent_recipient_address: None,
            intent_eth_principal_wei: None,
            intent_min_payment_height: None,
            intent_randomx_difficulty: None,
            intent_auction_end_timestamp: None,
            intent_deadline_timestamp: None,
            bid_transaction_hash: None,
            bid_raw_transaction: None,
            bid_broadcast_acknowledged: false,
            bid_nonce_consumed: false,
            award_anchor_block_number: None,
            award_anchor_block_hash: None,
            award_confirmation_block: None,
            payment_txid: None,
            payment_tx_metadata: None,
            payment_tx_blob: None,
            payment_out_proof: None,
            payment_input_key_images: Vec::new(),
            payment_inputs_reserved: false,
            payment_relay_tip: None,
            payment_rebroadcast_daemon: None,
            payment_rebroadcast_tip: None,
            payment_height: None,
            witness_path: None,
            witness_sha256: None,
            payment_output_key: None,
            proof_stdin_uri: None,
            proof_submission_attempts: Vec::new(),
            proof_submission_pending: false,
            proof_request_candidates: Vec::new(),
            proof_request_id: None,
            sdk_proof_path: None,
            evm_proof_path: None,
            settlement_transaction_hash: None,
            settlement_raw_transaction: None,
            settlement_nonce_consumed: false,
            external_settlement_evidence: None,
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

    /// Record a canonical permissionless settlement after the caller has
    /// checked the event txid and final winning solver. Any locally signed EVM
    /// transaction must already have consumed its nonce; proof artifacts are
    /// deliberately not required because the contract verified the proof.
    pub(crate) fn advance_external_settlement(
        &mut self,
        evidence: ExternalSettlementEvidence,
    ) -> Result<()> {
        ensure!(
            self.phase >= PaymentPhase::BidBroadcast
                && !matches!(self.phase, PaymentPhase::Settled | PaymentPhase::Expired),
            "external settlement cannot advance this workflow phase"
        );
        ensure!(
            self.bid_nonce_consumed,
            "external settlement cannot retain an outstanding bid nonce"
        );
        ensure!(
            self.settlement_raw_transaction.is_none() || self.settlement_nonce_consumed,
            "external settlement cannot retain an outstanding local settlement nonce"
        );
        ensure!(
            self.settlement_transaction_hash.as_deref() != Some(evidence.transaction_hash.as_str()),
            "the canonical settlement transaction is locally signed, not external"
        );
        evidence.validate()?;
        let settles_durable_payment =
            self.payment_txid.as_deref() == Some(evidence.payment_txid.as_str());
        self.external_settlement_evidence = Some(evidence);
        if settles_durable_payment {
            // Only an exact txid match proves the solver's recorded Monero
            // transaction was included. Frozen bits on those spent inputs can
            // no longer reserve spendable wallet capacity.
            self.payment_inputs_reserved = false;
        }
        self.advance(PaymentPhase::Settled)
    }

    /// Whether canonical settlement used a proof-bearing Monero transaction
    /// other than the solver's durable outgoing payment.
    pub(crate) fn has_alternate_external_settlement(&self) -> bool {
        self.external_settlement_evidence
            .as_ref()
            .zip(self.payment_txid.as_deref())
            .is_some_and(|(evidence, payment_txid)| evidence.payment_txid != payment_txid)
    }

    pub fn validate(&self) -> Result<()> {
        ensure!(
            self.intent_created_block_number != Some(0),
            "intent creation block cannot be zero"
        );
        let externally_settled = self.external_settlement_evidence.is_some();
        if let Some(evidence) = &self.external_settlement_evidence {
            evidence.validate()?;
            ensure!(
                self.phase == PaymentPhase::Settled,
                "external settlement evidence is allowed only on a settled swap"
            );
            if self.payment_txid.as_deref() == Some(evidence.payment_txid.as_str()) {
                ensure!(
                    !self.payment_inputs_reserved,
                    "externally settled durable payment still retains input reservations"
                );
            } else if self.payment_inputs_reserved {
                ensure!(
                    self.payment_height.is_none(),
                    "alternate settlement retains inputs for an already confirmed local payment"
                );
            }
            ensure!(
                self.settlement_transaction_hash.as_deref()
                    != Some(evidence.transaction_hash.as_str()),
                "external settlement evidence duplicates the local settlement transaction"
            );
        }

        // Validate every optional durable group before allowing a terminal
        // phase to return early. Terminal records still participate in nonce,
        // loss-evidence, and duplicate-ID accounting and may not hide a torn
        // or manually corrupted commitment.
        ensure!(
            self.bid_transaction_hash.is_none() == self.bid_raw_transaction.is_none(),
            "signed bid transaction state is incomplete"
        );
        ensure!(
            !self.bid_nonce_consumed || self.bid_raw_transaction.is_some(),
            "bid nonce is marked consumed without a signed transaction"
        );
        ensure!(
            !self.bid_broadcast_acknowledged || self.bid_raw_transaction.is_some(),
            "bid broadcast is acknowledged without a signed transaction"
        );
        if self.phase > PaymentPhase::BidBroadcast
            && self.phase != PaymentPhase::Expired
            && self.bid_raw_transaction.is_some()
        {
            ensure!(
                self.bid_nonce_consumed,
                "a post-broadcast or terminal bid has no durable nonce-consumption evidence"
            );
        }
        if let Some(hash) = &self.bid_transaction_hash {
            ensure!(is_hash(hash), "bid transaction hash is malformed");
        }
        if let Some(raw) = &self.bid_raw_transaction {
            ensure!(is_hex_bytes(raw), "signed bid transaction is malformed");
        }
        if matches!(
            self.phase,
            PaymentPhase::PaymentPreparing | PaymentPhase::PaymentPrepared
        ) {
            ensure!(
                self.bid_raw_transaction.is_none() && !self.bid_nonce_consumed,
                "an uncommitted payment reservation cannot contain a bid transaction"
            );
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
                && payment_absent == self.payment_tx_blob.is_none()
                && payment_absent == self.payment_out_proof.is_none()
                && payment_absent == self.payment_input_key_images.is_empty(),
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
        if let Some(proof) = &self.payment_out_proof {
            ensure!(is_out_proof_v2(proof), "payment OutProofV2 is malformed");
        }
        let mut input_key_images = HashSet::new();
        for key_image in &self.payment_input_key_images {
            ensure!(
                is_key_image(key_image),
                "payment input key image is malformed"
            );
            ensure!(
                input_key_images.insert(key_image),
                "payment input key image is duplicated"
            );
        }
        ensure!(
            !self.payment_inputs_reserved || !self.payment_input_key_images.is_empty(),
            "payment input reservation has no key images"
        );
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
        ensure!(
            self.witness_path.is_none() == self.payment_output_key.is_none(),
            "witness output-key binding is incomplete"
        );
        if let Some(output_key) = &self.payment_output_key {
            ensure!(is_hash(output_key), "payment output key is malformed");
        }
        if let Some(digest) = &self.witness_sha256 {
            ensure!(
                is_hash_without_prefix(digest),
                "witness digest is malformed"
            );
        }
        ensure!(
            self.proof_submission_attempts.len() <= MAX_PROOF_REQUEST_ATTEMPTS,
            "proof submission attempt limit exceeded"
        );
        ensure!(
            self.proof_submission_attempts.is_empty() || self.proof_stdin_uri.is_some(),
            "proof submission has no stdin artifact URI"
        );
        if let Some(stdin_uri) = &self.proof_stdin_uri {
            ensure!(
                !stdin_uri.is_empty()
                    && stdin_uri.len() <= MAX_PROOF_NETWORK_URI_BYTES
                    && stdin_uri.is_ascii(),
                "proof stdin artifact URI exceeds its fixed size or character limit"
            );
        }
        for attempt in &self.proof_submission_attempts {
            ensure!(
                attempt.started_at != 0 && attempt.deadline > attempt.started_at,
                "proof submission attempt timing is malformed"
            );
            ensure!(
                attempt.maximum_price_per_pgu_wei != 0,
                "proof submission attempt price cap is zero"
            );
            ensure!(
                is_hex_bytes(&attempt.signed_request)
                    && attempt.signed_request.len()
                        <= 2 + MAX_SIGNED_PROOF_REQUEST_BYTES.saturating_mul(2),
                "durable signed proof request is malformed or oversized"
            );
            let encoded = hex::decode(
                attempt
                    .signed_request
                    .strip_prefix("0x")
                    .expect("validated signed request prefix"),
            )
            .context("decoding durable signed proof request")?;
            crate::proof_wire::validate_durable_signed_request(
                &encoded,
                self.proof_stdin_uri
                    .as_deref()
                    .context("proof submission has no stdin artifact URI")?,
            )?;
            ensure!(
                match attempt.status {
                    ProofSubmissionStatus::DefinitelyNotSent | ProofSubmissionStatus::Prepared => {
                        attempt.last_sent_at.is_none()
                    }
                    ProofSubmissionStatus::Ambiguous | ProofSubmissionStatus::Confirmed => attempt
                        .last_sent_at
                        .is_some_and(|sent| sent >= attempt.started_at && sent < attempt.deadline),
                },
                "proof attempt status does not match its invocation boundary"
            );
        }
        ensure!(
            self.proof_submission_attempts
                .iter()
                .take(self.proof_submission_attempts.len().saturating_sub(1))
                .all(|attempt| attempt.status != ProofSubmissionStatus::Prepared),
            "only the latest proof attempt may remain prepared"
        );
        ensure!(
            !self.proof_submission_pending
                || self
                    .proof_submission_attempts
                    .last()
                    .is_some_and(|attempt| {
                        matches!(
                            attempt.status,
                            ProofSubmissionStatus::Prepared | ProofSubmissionStatus::Ambiguous
                        )
                    }),
            "pending proof submission has no unresolved durable attempt"
        );
        ensure!(
            !self
                .proof_submission_attempts
                .last()
                .is_some_and(|attempt| attempt.status == ProofSubmissionStatus::Prepared)
                || self.proof_submission_pending,
            "prepared proof request is not pending invocation"
        );
        let mut candidate_ids = HashSet::new();
        for candidate in &self.proof_request_candidates {
            ensure!(
                is_hash(&candidate.request_id),
                "proof request candidate ID is malformed"
            );
            ensure!(
                candidate_ids.insert(candidate.request_id.to_ascii_lowercase()),
                "proof request candidate ID is duplicated"
            );
            ensure!(
                // The exposed SP1 deadline rule does not exclude a history
                // timestamp exactly at the deadline. Persist that candidate
                // to resolve its requester nonce, but never count it as timely
                // for replacement decisions.
                proof_candidate_timing_is_valid(candidate.created_at, candidate.deadline),
                "proof request candidate timing is malformed"
            );
            ensure!(
                self.proof_submission_attempts.iter().any(|attempt| {
                    attempt.status == ProofSubmissionStatus::Confirmed
                        && attempt.requester_nonce == candidate.requester_nonce
                        && attempt.deadline == candidate.deadline
                        && candidate.created_at
                            >= attempt
                                .started_at
                                .saturating_sub(PROOF_REQUEST_CLOCK_SKEW_SECONDS)
                }),
                "proof request candidate has no matching durable attempt"
            );
            ensure!(
                candidate.artifact_next_retry_at != Some(0),
                "proof artifact retry timestamp is zero"
            );
        }
        for attempt in self
            .proof_submission_attempts
            .iter()
            .filter(|attempt| attempt.status == ProofSubmissionStatus::Confirmed)
        {
            ensure!(
                self.proof_request_candidates.iter().any(|candidate| {
                    candidate.requester_nonce == attempt.requester_nonce
                        && candidate.deadline == attempt.deadline
                }),
                "confirmed proof attempt has no request candidate"
            );
        }
        if let Some(request_id) = &self.proof_request_id {
            ensure!(is_hash(request_id), "proof request ID is malformed");
            ensure!(
                self.proof_request_candidates
                    .iter()
                    .any(|candidate| candidate.request_id.eq_ignore_ascii_case(request_id)),
                "verified proof request is absent from candidate history"
            );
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
            !self.settlement_nonce_consumed || self.settlement_raw_transaction.is_some(),
            "settlement nonce is marked consumed without a signed transaction"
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
        if self.phase == PaymentPhase::Settled {
            ensure!(
                externally_settled || self.settlement_nonce_consumed,
                "settled swap has neither a consumed local settlement nor external evidence"
            );
            ensure!(
                !externally_settled
                    || self.settlement_raw_transaction.is_none()
                    || self.settlement_nonce_consumed,
                "externally settled swap retains an outstanding local settlement nonce"
            );
        }
        if self.phase == PaymentPhase::Expired {
            ensure!(
                !self.recovery_required,
                "expired swap cannot retain a recovery circuit hold"
            );
            ensure!(
                !self.payment_inputs_reserved
                    || (self.payment_relay_tip.is_some() && self.payment_height.is_none()),
                "only a possibly relayed, unconfirmed terminal payment may retain input reservations"
            );
            return Ok(());
        }
        ensure!(
            !self.recovery_required
                || (self.phase >= PaymentPhase::BidBroadcast && self.phase < PaymentPhase::Settled),
            "recovery circuit hold is allowed only for a committed nonterminal swap"
        );
        if self.phase >= PaymentPhase::PaymentPreparing {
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
        }
        if self.phase >= PaymentPhase::BidBroadcast {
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
        if self.phase >= PaymentPhase::Awarded && !externally_settled {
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
        if self.phase >= PaymentPhase::PaymentPreparing {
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
            ensure!(
                self.payment_out_proof
                    .as_deref()
                    .is_some_and(is_out_proof_v2),
                "payment OutProofV2 is missing or malformed"
            );
            ensure!(
                !self.payment_input_key_images.is_empty(),
                "payment input key images are missing"
            );
        }
        if self.phase >= PaymentPhase::PaymentPreparing
            && self.phase < PaymentPhase::PaymentConfirmed
        {
            ensure!(
                self.payment_inputs_reserved,
                "unconfirmed payment inputs are not durably reserved"
            );
        }
        if self.phase >= PaymentPhase::PaymentConfirmed && !externally_settled {
            ensure!(
                !self.payment_inputs_reserved,
                "confirmed payment still retains input reservations"
            );
        }
        if self.phase >= PaymentPhase::PaymentRelayed && !externally_settled {
            ensure!(
                self.payment_relay_tip.is_some(),
                "payment relay tip is missing"
            );
        }
        if self.phase >= PaymentPhase::PaymentConfirmed && !externally_settled {
            ensure!(
                self.payment_height.is_some_and(|height| height != 0),
                "payment height is missing or zero"
            );
        }
        if self.phase >= PaymentPhase::WitnessBuilt && !externally_settled {
            ensure!(self.witness_path.is_some(), "witness path is missing");
            ensure!(
                self.witness_sha256
                    .as_deref()
                    .is_some_and(is_hash_without_prefix),
                "witness digest is missing or malformed"
            );
        }
        if self.phase >= PaymentPhase::ProofSubmitting && !externally_settled {
            ensure!(
                self.proof_stdin_uri.is_some() && !self.proof_submission_attempts.is_empty(),
                "proof submission history is missing"
            );
        }
        if self.phase >= PaymentPhase::ProofRequested && !externally_settled {
            ensure!(
                !self.proof_request_candidates.is_empty(),
                "proof request candidate history is missing"
            );
        }
        if self.phase >= PaymentPhase::ProofReady && !externally_settled {
            ensure!(
                self.proof_request_id.as_deref().is_some_and(is_hash),
                "verified proof request ID is missing or malformed"
            );
            ensure!(self.sdk_proof_path.is_some(), "SDK proof path is missing");
            ensure!(self.evm_proof_path.is_some(), "EVM proof path is missing");
        }
        if self.phase >= PaymentPhase::SettlementBroadcast
            && self.phase != PaymentPhase::Expired
            && !externally_settled
        {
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

/// The one exact output-maintenance transaction which may be unresolved in the
/// wallet domain. Incoming-transfer inventory is deliberately not copied into
/// durable state; only the selected source and signed transaction need crash
/// recovery.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct OutputRebalance {
    pub source_key_image: String,
    pub transaction_id: String,
    pub transaction_metadata: String,
    pub transaction_blob: String,
    /// Trusted Monero tip durably recorded immediately before the first relay
    /// invocation. `None` means no relay call has been authorized yet.
    pub relay_tip: Option<u64>,
}

impl OutputRebalance {
    fn validate(&self) -> Result<()> {
        ensure!(
            is_key_image(&self.source_key_image),
            "output rebalance source key image is malformed"
        );
        ensure!(
            is_hash(&self.transaction_id)
                && self.transaction_id == self.transaction_id.to_ascii_lowercase(),
            "output rebalance transaction ID is malformed"
        );
        ensure!(
            is_unprefixed_hex_bytes(&self.transaction_metadata),
            "output rebalance relay metadata is malformed"
        );
        ensure!(
            is_unprefixed_hex_bytes(&self.transaction_blob),
            "output rebalance raw transaction is malformed"
        );
        let expected_id = parse_hash(&self.transaction_id)?;
        ensure!(
            transaction_blob_id(&self.transaction_blob)? == expected_id,
            "output rebalance raw transaction does not match its transaction ID"
        );
        ensure!(
            transaction_blob_fee(&self.transaction_blob)? != 0,
            "output rebalance transaction fee is zero"
        );
        ensure!(
            transaction_blob_key_images(&self.transaction_blob)? == [self.source_key_image.clone()],
            "output rebalance transaction does not spend exactly its selected source"
        );
        ensure!(
            transaction_blob_output_count(&self.transaction_blob)? == OUTPUT_REBALANCE_FANOUT,
            "output rebalance transaction does not contain the fixed output fanout"
        );
        Ok(())
    }
}

/// Latest primary Monero incident and its explicit operator acknowledgement.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct MoneroRpcFailure {
    pub observed_at_unix_seconds: u64,
    pub acknowledged_at_unix_seconds: Option<u64>,
}

pub(crate) fn unix_seconds() -> Result<u64> {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .context("system clock precedes Unix epoch")?
        .as_secs();
    ensure!(now != 0, "system clock is zero");
    Ok(now)
}

/// Durable state bound to exactly one EVM deployment.
#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SolverState {
    chain_id: u64,
    contract_address: String,
    ethereum_signer_address: String,
    /// First EVM nonce not yet allocated by this state domain. It remains
    /// durable after completed swap records are removed.
    next_evm_nonce: Option<u64>,
    /// Every unacknowledged loss rejects new bids across process restarts.
    /// Acknowledgement is monotonic and preserves the original evidence.
    bond_losses: BTreeMap<String, BondLoss>,
    /// A primary Monero failure permits recovery only, even after restart.
    /// Require the field even when null; older snapshots are unsupported.
    #[serde(deserialize_with = "Option::deserialize")]
    pub monero_rpc_failure: Option<MoneroRpcFailure>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub(crate) output_rebalance: Option<OutputRebalance>,
    pub swaps: BTreeMap<String, SwapRecord>,
}

impl SolverState {
    fn new(domain: &StateDomain) -> Self {
        Self {
            chain_id: domain.chain_id,
            contract_address: domain.contract_address.clone(),
            ethereum_signer_address: domain.ethereum_signer_address.clone(),
            next_evm_nonce: None,
            bond_losses: BTreeMap::new(),
            monero_rpc_failure: None,
            output_rebalance: None,
            swaps: BTreeMap::new(),
        }
    }

    /// Select the only swap allowed to enter a shared irreversible stage.
    /// Work is earliest-settlement-deadline first among swaps in the highest
    /// priority class ready for that resource. A committed Monero relay ranks
    /// ahead of uncommitted reservation cleanup; ambiguous prover operations
    /// and unacknowledged Ethereum transactions retain their recovery ordering. A swap
    /// merely waiting for chain data or a proof never blocks an unrelated
    /// resource operation. Ethereum transactions already signed to durable
    /// state are additionally ordered by nonce until a writer acknowledges them;
    /// an acknowledged bid's receipt wait does not hold the signing stage.
    #[doc(hidden)]
    pub fn ensure_shared_stage_turn(&self, swap_id: &str, stage: SharedStage) -> Result<()> {
        let selected = match stage {
            SharedStage::MoneroWallet => self
                .earliest_deadline_swap(|record| record.phase == PaymentPhase::Awarded)?
                .or(self.earliest_deadline_swap(|record| {
                    matches!(
                        record.phase,
                        PaymentPhase::PaymentPreparing | PaymentPhase::PaymentPrepared
                    )
                })?),
            SharedStage::Prover => self
                .earliest_deadline_swap(|record| record.proof_submission_pending)?
                .or(self
                    .earliest_deadline_swap(|record| record.phase == PaymentPhase::WitnessBuilt)?),
            SharedStage::EthereumSigner => self.lowest_pending_evm_nonce_swap()?.or(self
                .earliest_deadline_swap(|record| {
                    record.phase == PaymentPhase::ProofReady
                        || (record.phase == PaymentPhase::SettlementBroadcast
                            && record.settlement_nonce_consumed)
                })?),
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

    /// Wallet reconciliation and release are maintenance, not payment relay.
    /// They may use the wallet only when they cannot delay another swap's
    /// committed `Awarded` relay. The selected swap may maintain its own state
    /// after canonical evidence proves relay is no longer appropriate.
    pub(crate) fn ensure_monero_maintenance_turn(&self, swap_id: Option<&str>) -> Result<()> {
        let selected =
            self.earliest_deadline_swap(|record| record.phase == PaymentPhase::Awarded)?;
        if let Some(ahead) = selected
            && swap_id != Some(ahead.as_str())
        {
            return Err(SharedStagePending {
                stage: SharedStage::MoneroWallet.description(),
                ahead,
            }
            .into());
        }
        Ok(())
    }

    /// Output splitting is lower priority than every prepared or committed
    /// payment operation. It never changes bid admission; it only waits for a
    /// higher-priority wallet user before taking the short wallet gate.
    pub(crate) fn ensure_output_rebalance_turn(&self) -> Result<()> {
        let selected = self
            .earliest_deadline_swap(|record| record.phase == PaymentPhase::Awarded)?
            .or(self.earliest_deadline_swap(|record| {
                matches!(
                    record.phase,
                    PaymentPhase::PaymentPreparing | PaymentPhase::PaymentPrepared
                )
            })?);
        if let Some(ahead) = selected {
            return Err(SharedStagePending {
                stage: SharedStage::MoneroWallet.description(),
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

    fn lowest_pending_evm_nonce_swap(&self) -> Result<Option<String>> {
        let mut lowest: Option<(u64, &str)> = None;
        for (swap_id, record) in &self.swaps {
            let raw = match record.phase {
                PaymentPhase::BidBroadcast
                    if !record.bid_nonce_consumed
                        && (!record.bid_broadcast_acknowledged || record.recovery_required) =>
                {
                    record.bid_raw_transaction.as_deref()
                }
                PaymentPhase::SettlementBroadcast if !record.settlement_nonce_consumed => {
                    record.settlement_raw_transaction.as_deref()
                }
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
        if let Some(failure) = &self.monero_rpc_failure {
            ensure!(
                failure.observed_at_unix_seconds != 0,
                "Monero RPC failure timestamp is zero"
            );
            ensure!(
                failure
                    .acknowledged_at_unix_seconds
                    .is_none_or(|time| time >= failure.observed_at_unix_seconds),
                "Monero RPC acknowledgement predates the failure"
            );
        }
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
            self.next_evm_nonce != Some(0),
            "durable EVM nonce high-water mark cannot be zero"
        );
        for (swap_id, loss) in &self.bond_losses {
            loss.validate()?;
            ensure!(
                swap_id == &loss.swap_id,
                "bond-loss map key differs from its evidence swap ID"
            );
            if let Some(record) = self.swaps.get(&loss.swap_id) {
                ensure!(
                    record.phase == PaymentPhase::Expired,
                    "retained bond-loss swap record must be terminal expired"
                );
                ensure!(
                    record.bid_xmr_amount.is_some()
                        && record.bid_transaction_hash.is_some()
                        && record.bid_raw_transaction.is_some(),
                    "retained bond-loss swap record omits its durable bid commitment"
                );
            }
        }
        let contract = Address::from_str(&self.contract_address)
            .context("parsing state settlement contract")?;
        let signer = Address::from_str(&self.ethereum_signer_address)
            .context("parsing state Ethereum signer")?;
        let mut payment_txids = HashSet::new();
        let mut payment_key_images = HashSet::new();
        let mut proof_requests = HashSet::new();
        let mut evm_nonces = HashSet::new();
        let mut ambiguous_proof_submission = None;
        let mut unresolved_payment_swap = None;
        for (swap_id, record) in &self.swaps {
            ensure!(is_hash(swap_id), "malformed swap ID in state: {swap_id}");
            ensure!(
                swap_id == &swap_id.to_ascii_lowercase(),
                "swap IDs in state must use canonical lowercase hex"
            );
            ensure!(
                record.phase != PaymentPhase::Observed,
                "uncommitted observed intents must not be persisted"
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
                            parse_hash(
                                record
                                    .payment_output_key
                                    .as_deref()
                                    .context("settlement state omitted payment output key")?,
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
            if record.proof_submission_pending {
                ensure!(
                    ambiguous_proof_submission.is_none(),
                    "multiple swaps have ambiguous submissions in one prover domain"
                );
                ambiguous_proof_submission = Some(swap_id);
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
            for key_image in &record.payment_input_key_images {
                ensure!(
                    payment_key_images.insert(key_image.clone()),
                    "payment input key image is assigned to multiple swaps"
                );
            }
            for candidate in &record.proof_request_candidates {
                ensure!(
                    proof_requests.insert(candidate.request_id.to_ascii_lowercase()),
                    "proof request ID is assigned to multiple swaps"
                );
            }
        }
        if let Some(rebalance) = &self.output_rebalance {
            rebalance.validate()?;
            ensure!(
                !payment_txids.contains(&rebalance.transaction_id),
                "output rebalance transaction ID is assigned to a payment"
            );
            ensure!(
                !payment_key_images.contains(&rebalance.source_key_image),
                "output rebalance source is assigned to a payment"
            );
        }
        if let Some(last) = evm_nonces.iter().max().copied() {
            ensure!(
                self.next_evm_nonce.is_some_and(|next| next > last),
                "durable EVM nonce high-water mark does not cover every retained transaction"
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

    pub(crate) const fn next_evm_nonce(&self) -> Option<u64> {
        self.next_evm_nonce
    }

    pub(crate) fn nonterminal_swap_count(&self) -> usize {
        self.swaps
            .values()
            .filter(|record| !matches!(record.phase, PaymentPhase::Settled | PaymentPhase::Expired))
            .count()
    }

    pub(crate) fn reserved_wallet_input_key_images(&self) -> Vec<String> {
        let mut reserved = self
            .swaps
            .values()
            .filter(|record| record.payment_inputs_reserved)
            .flat_map(|record| record.payment_input_key_images.iter().cloned())
            .collect::<Vec<_>>();
        if let Some(rebalance) = &self.output_rebalance {
            reserved.push(rebalance.source_key_image.clone());
        }
        reserved
    }

    fn synchronize_next_evm_nonce(&mut self) -> Result<()> {
        let mut nonces = Vec::new();
        for record in self.swaps.values() {
            for raw in [
                record.bid_raw_transaction.as_deref(),
                record.settlement_raw_transaction.as_deref(),
            ]
            .into_iter()
            .flatten()
            {
                nonces.push(SignedTransaction::from_raw_hex(raw)?.nonce);
            }
        }
        nonces.sort_unstable();
        ensure!(
            nonces.windows(2).all(|pair| pair[0] != pair[1]),
            "an EVM nonce is assigned to multiple durable transactions"
        );
        if nonces.is_empty() {
            return Ok(());
        }

        let first_new_index = match self.next_evm_nonce {
            Some(next) => nonces.partition_point(|nonce| *nonce < next),
            None => 0,
        };
        let new_nonces = &nonces[first_new_index..];
        if new_nonces.is_empty() {
            return Ok(());
        }
        if let Some(next) = self.next_evm_nonce {
            ensure!(
                new_nonces[0] == next,
                "durable EVM transaction nonces advance past the recorded high-water mark"
            );
        }
        ensure!(
            new_nonces
                .windows(2)
                .all(|pair| pair[0].checked_add(1) == Some(pair[1])),
            "new durable EVM transaction nonces contain an unexplained gap"
        );
        self.next_evm_nonce = new_nonces
            .last()
            .copied()
            .context("durable EVM nonce set unexpectedly became empty")?
            .checked_add(1);
        ensure!(
            self.next_evm_nonce.is_some(),
            "durable EVM nonce high-water mark overflow"
        );
        Ok(())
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
        self.ensure_new_bid_allowed_except(None)
    }

    /// Recheck fresh admission after `swap_id` has durably journaled its own
    /// pre-bid payment reservation. Every other halt remains authoritative.
    pub(crate) fn ensure_new_bid_allowed_for(&self, swap_id: &str) -> Result<()> {
        self.ensure_new_bid_allowed_except(Some(swap_id))
    }

    fn ensure_new_bid_allowed_except(&self, excluded_swap: Option<&str>) -> Result<()> {
        self.ensure_primary_monero_available()?;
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
            !self.swaps.iter().any(|(swap_id, record)| {
                excluded_swap != Some(swap_id.as_str())
                    && (record.proof_submission_pending
                        || (record.phase == PaymentPhase::BidBroadcast
                            && !record.bid_broadcast_acknowledged)
                        || matches!(
                            record.phase,
                            PaymentPhase::PaymentPreparing
                                | PaymentPhase::PaymentPrepared
                                | PaymentPhase::ProofSubmitting
                                | PaymentPhase::SettlementBroadcast
                        ))
            }),
            "new bids are disabled while an ambiguous shared-resource operation is pending"
        );
        ensure!(
            !self.swaps.iter().any(|(swap_id, record)| {
                excluded_swap != Some(swap_id.as_str())
                    && record.payment_inputs_reserved
                    && matches!(record.phase, PaymentPhase::Settled | PaymentPhase::Expired)
                    && !record.has_alternate_external_settlement()
            }),
            "new bids are disabled while terminal Monero inputs remain reserved"
        );
        Ok(())
    }

    pub fn monero_rpc_halted(&self) -> bool {
        self.monero_rpc_failure
            .as_ref()
            .is_some_and(|failure| failure.acknowledged_at_unix_seconds.is_none())
    }

    pub fn ensure_primary_monero_available(&self) -> Result<()> {
        ensure!(
            !self.monero_rpc_halted(),
            "PRIMARY MONERO RPC FAILURE: NEW BIDS HALTED; relays are recovery-only. Repair the primary, stop the runner, then use resume-bidding --acknowledge-monero-rpc-failure"
        );
        Ok(())
    }

    pub(crate) fn record_monero_rpc_failure(&mut self, now: u64) -> bool {
        if self.monero_rpc_halted() {
            return false;
        }
        self.monero_rpc_failure = Some(MoneroRpcFailure {
            observed_at_unix_seconds: now,
            acknowledged_at_unix_seconds: None,
        });
        true
    }

    pub(crate) fn acknowledge_monero_rpc_failure(&mut self, now: u64) -> Result<()> {
        ensure!(
            self.monero_rpc_halted(),
            "no unacknowledged primary Monero RPC failure"
        );
        let failure = self.monero_rpc_failure.as_mut().expect("checked failure");
        ensure!(
            now >= failure.observed_at_unix_seconds,
            "clock precedes Monero RPC failure"
        );
        failure.acknowledged_at_unix_seconds = Some(now);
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
}

/// The process-owned durable state repository.
#[derive(Clone)]
pub struct StateStore {
    path: PathBuf,
    domain: StateDomain,
    state: Arc<Mutex<SolverState>>,
    durability_poisoned: Arc<AtomicBool>,
    // The directory inode survives atomic checkpoint replacement. A withdrawal
    // requires exclusive access; regular users retain their shared lock.
    _directory_lock: Arc<File>,
}

/// A short, synchronous state access guard.
///
/// Callers must drop this value before awaiting network I/O.
#[doc(hidden)]
pub struct StateSession<'a> {
    store: &'a StateStore,
    pub state: MutexGuard<'a, SolverState>,
    original: SolverState,
}

impl StateStore {
    pub(crate) fn path(&self) -> &Path {
        &self.path
    }

    /// Record operator acknowledgement with the runner stopped. Normal startup
    /// must qualify every endpoint again before any fresh bid can be admitted.
    pub fn acknowledge_monero_rpc_failure(&self) -> Result<()> {
        let mut store = self.session()?;
        store
            .state
            .acknowledge_monero_rpc_failure(unix_seconds()?)?;
        store.save()
    }

    /// Losing the halt itself must not permit another worker to sign a bid.
    /// If it cannot be made durable, poison this shared store and stop.
    pub(crate) fn persist_monero_rpc_failure(&self, now: u64) -> Result<bool> {
        let mut store = self.session()?;
        let changed = store.state.record_monero_rpc_failure(now);
        if changed && let Err(error) = store.save() {
            self.durability_poisoned.store(true, Ordering::SeqCst);
            return Err(error)
                .context("cannot persist primary Monero failure halt; state is poisoned");
        }
        Ok(changed)
    }

    /// Explicitly create the first durable snapshot for a new deployment.
    /// Existing files, including invalid state, are never replaced.
    pub fn initialize(path: &Path, domain: &StateDomain) -> Result<Self> {
        match fs::symlink_metadata(path) {
            Ok(_) => bail!(
                "solver state already exists at {}; refusing to initialize it",
                path.display()
            ),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error).context("checking initial solver state path"),
        }
        let state = SolverState::new(domain);
        state.validate(domain)?;
        prepare_state_directory_with(parent_directory(path), &OperatingSystemStatePersistence)?;
        match persist_state_with(path, &state, &OperatingSystemStatePersistence, StateWrite::Create) {
            Ok(_) => Self::open(path, domain),
            Err(PersistStateFailure::BeforeReplace(error)) => Err(error),
            Err(PersistStateFailure::AfterReplace { error, .. }) => Err(error).context(
                "initial solver state exists but directory durability is uncertain; preserve it and repair storage before starting",
            ),
        }
    }

    /// Load the existing state snapshot owned by this process.
    pub fn open(path: &Path, domain: &StateDomain) -> Result<Self> {
        Self::open_with_lock(path, domain, false)
    }

    pub(crate) fn open_for_withdrawal(path: &Path, domain: &StateDomain) -> Result<Self> {
        let store = Self::open_with_lock(path, domain, true)?;
        {
            let state = store.lock()?;
            ensure!(
                state.swaps.is_empty() && state.output_rebalance.is_none(),
                "withdrawal requires a drained checkpoint: finish all swaps and any Monero output split"
            );
        }
        Ok(store)
    }

    fn open_with_lock(path: &Path, domain: &StateDomain, exclusive: bool) -> Result<Self> {
        let started = Instant::now();
        // A lost checkpoint must never become an empty wallet reservation set.
        fs::symlink_metadata(path).with_context(|| {
            format!(
                "opening existing solver state {}; use init-state only for a new deployment, and restore missing state for an existing one",
                path.display()
            )
        })?;
        let parent = parent_directory(path);
        prepare_state_directory_with(parent, &OperatingSystemStatePersistence)?;
        ensure_not_symlink(path)?;
        let directory = open_state_directory(parent)?;
        if exclusive {
            directory.try_lock().context(
                "stop the solver and other state commands before recording a withdrawal",
            )?;
        } else {
            directory
                .try_lock_shared()
                .context("cannot open solver state during withdrawal maintenance")?;
        }
        sync_state_directory_with_retry(&OperatingSystemStatePersistence, &directory, parent)
            .with_context(|| {
                format!(
                    "establishing state-directory durability before opening {}",
                    path.display()
                )
            })?;

        let metadata = fs::metadata(path)
            .with_context(|| format!("reading state metadata {}", path.display()))?;
        ensure!(metadata.is_file(), "state path is not a regular file");
        ensure_private_permissions(path, &metadata)?;
        ensure!(
            metadata.len() <= MAX_STATE_FILE_BYTES as u64,
            "solver state file exceeds the 16 MiB limit"
        );
        let encoded_bytes = metadata.len();
        let encoded =
            fs::read(path).with_context(|| format!("reading solver state {}", path.display()))?;
        let mut state = decode_state(&encoded, path)?;
        state.synchronize_next_evm_nonce()?;
        state.validate(domain)?;
        for (swap_id, record) in &state.swaps {
            ArtifactPaths::from_state_path(path, parse_hash(swap_id)?)
                .validate_recorded_paths(record)
                .with_context(|| format!("validating artifact paths for swap {swap_id}"))?;
        }
        tracing::info!(
            event = "state_opened",
            state.path = %path.display(),
            state.existed = true,
            state.encoded_bytes = encoded_bytes,
            state.swap_count = state.swaps.len(),
            state.recovery_required = state.recovery_required(),
            state.bond_loss_count = state.bond_loss_count(),
            state.unacknowledged_bond_loss_count = state.unacknowledged_bond_loss_count(),
            ethereum.chain_id = domain.chain_id,
            ethereum.contract_address = domain.contract_address,
            ethereum.signer_address = domain.ethereum_signer_address,
            elapsed_ms = started.elapsed().as_millis(),
            "opened and validated durable solver state"
        );
        Ok(Self {
            path: path.to_path_buf(),
            domain: domain.clone(),
            state: Arc::new(Mutex::new(state)),
            durability_poisoned: Arc::new(AtomicBool::new(false)),
            _directory_lock: Arc::new(directory),
        })
    }

    #[doc(hidden)]
    pub fn session(&self) -> Result<StateSession<'_>> {
        let state = self.lock()?;
        self.ensure_usable()?;
        let original = state.clone();
        Ok(StateSession {
            store: self,
            state,
            original,
        })
    }

    fn lock(&self) -> Result<std::sync::MutexGuard<'_, SolverState>> {
        self.state
            .lock()
            .map_err(|_| anyhow::anyhow!("solver state mutex is poisoned"))
    }

    fn ensure_usable(&self) -> Result<()> {
        ensure!(
            !self.durability_poisoned.load(Ordering::Acquire),
            "solver state store is poisoned because safety-critical state could not be made durable; preserve incident evidence and repair storage before restarting"
        );
        Ok(())
    }
}

impl StateSession<'_> {
    /// Account for exactly one externally consumed nonce on the exclusively
    /// opened, drained checkpoint. A repeat at the same nonce is read-only.
    pub(crate) fn record_withdrawal_nonce(
        &mut self,
        nonce: u64,
        confirmed_next: u64,
    ) -> Result<()> {
        ensure!(
            nonce.checked_add(1) == Some(confirmed_next),
            "withdrawal nonce {nonce} does not immediately precede the confirmed account nonce {confirmed_next}"
        );
        if let Some(saved) = self.state.next_evm_nonce {
            if saved == confirmed_next {
                return Ok(());
            }
            ensure!(
                saved == nonce,
                "withdrawal nonce {nonce} differs from checkpoint nonce {saved}"
            );
        }
        self.state.next_evm_nonce = Some(confirmed_next);
        self.save()
    }

    /// Validate, fsync, and atomically replace the durable snapshot. If the
    /// replacement succeeds but directory synchronization cannot, retain the
    /// new snapshot and poison the repository rather than rolling back.
    pub fn save(&mut self) -> Result<()> {
        self.save_with(&OperatingSystemStatePersistence)
    }

    fn save_with<P: StatePersistence>(&mut self, persistence: &P) -> Result<()> {
        self.store.ensure_usable()?;
        let started = Instant::now();
        let mut next = self.state.clone();
        tracing::debug!(
            event = "state_persist_started",
            state.path = %self.store.path.display(),
            state.swap_count = next.swaps.len(),
            state.recovery_required = next.recovery_required(),
            state.bond_loss_count = next.bond_loss_count(),
            "validating and atomically persisting durable state"
        );
        let result = (|| {
            next.synchronize_next_evm_nonce()?;
            next.validate(&self.store.domain)?;
            Ok(())
        })()
        .map_err(PersistStateFailure::BeforeReplace)
        .and_then(|()| {
            persist_state_with(&self.store.path, &next, persistence, StateWrite::Replace)
        });
        let encoded_bytes = match result {
            Ok(encoded_bytes) => encoded_bytes,
            Err(PersistStateFailure::BeforeReplace(error)) => {
                let error_chain = crate::logging::render_error(&error);
                tracing::error!(
                    event = "state_persist_failed",
                    state.path = %self.store.path.display(),
                    state.replaced = false,
                    state.store_poisoned = false,
                    error = error_chain,
                    elapsed_ms = started.elapsed().as_millis(),
                    "state persistence failed before atomic replacement; restoring the prior in-memory snapshot"
                );
                *self.state = self.original.clone();
                return Err(error);
            }
            Err(PersistStateFailure::AfterReplace {
                error,
                encoded_bytes,
            }) => {
                // The namespace already exposes `next`. Rolling memory back at
                // this point would split the process view from the state path
                // and permit a later stale snapshot to overwrite it. Retain
                // the replaced snapshot and make every future session fail so
                // the process cannot perform another state-derived action.
                *self.state = next.clone();
                self.original = next;
                self.store
                    .durability_poisoned
                    .store(true, Ordering::Release);
                let error = error.context(
                    "solver state was atomically replaced but its parent directory could not be synchronized; durability is uncertain and the state store is poisoned",
                );
                let error_chain = crate::logging::render_error(&error);
                tracing::error!(
                    event = "state_persist_durability_uncertain",
                    state.path = %self.store.path.display(),
                    state.replaced = true,
                    state.store_poisoned = true,
                    state.encoded_bytes = encoded_bytes,
                    state.swap_count = self.state.swaps.len(),
                    state.next_evm_nonce = ?self.state.next_evm_nonce,
                    error = error_chain,
                    elapsed_ms = started.elapsed().as_millis(),
                    "state path contains the new snapshot but directory durability is uncertain; refusing all further state access until restart"
                );
                return Err(error);
            }
        };
        log_state_changes(&self.original, &next);
        *self.state = next;
        self.original = self.state.clone();
        tracing::debug!(
            event = "state_persist_completed",
            state.path = %self.store.path.display(),
            state.encoded_bytes = encoded_bytes,
            state.swap_count = self.state.swaps.len(),
            state.next_evm_nonce = ?self.state.next_evm_nonce,
            elapsed_ms = started.elapsed().as_millis(),
            "durable state was fsynced and atomically replaced"
        );
        Ok(())
    }
}

impl Drop for StateSession<'_> {
    fn drop(&mut self) {
        // Unsaved edits must never leak into the process-owned snapshot.
        *self.state = self.original.clone();
    }
}

fn decode_state(encoded: &[u8], path: &Path) -> Result<SolverState> {
    serde_json::from_slice(encoded)
        .with_context(|| format!("decoding solver state {}", path.display()))
}

#[derive(Debug)]
enum PersistStateFailure {
    BeforeReplace(anyhow::Error),
    AfterReplace {
        error: anyhow::Error,
        encoded_bytes: usize,
    },
}

trait StatePersistence {
    fn before_replace(&self) -> std::io::Result<()> {
        Ok(())
    }

    fn sync_directory(&self, directory: &File) -> std::io::Result<()>;
}

struct OperatingSystemStatePersistence;

#[derive(Clone, Copy)]
enum StateWrite {
    Create,
    Replace,
}

impl StatePersistence for OperatingSystemStatePersistence {
    fn sync_directory(&self, directory: &File) -> std::io::Result<()> {
        directory.sync_all()
    }
}

fn persist_state_with<P: StatePersistence>(
    path: &Path,
    state: &SolverState,
    persistence: &P,
    write: StateWrite,
) -> std::result::Result<usize, PersistStateFailure> {
    let prepared = (|| -> Result<_> {
        let encoded = serde_json::to_vec_pretty(state).context("encoding solver state")?;
        ensure!(
            encoded.len() <= MAX_STATE_FILE_BYTES,
            "solver state exceeds the 16 MiB durable limit"
        );
        let parent = parent_directory(path);
        // Acquire the directory handle before the commit point. After rename,
        // no fallible path lookup is needed to make the new name durable.
        let directory = open_state_directory(parent)?;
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
        persistence
            .before_replace()
            .context("preparing to replace solver state")?;
        Ok((encoded, directory, temporary))
    })()
    .map_err(PersistStateFailure::BeforeReplace)?;

    let (encoded, directory, temporary) = prepared;
    match write {
        StateWrite::Create => temporary.persist_noclobber(path),
        StateWrite::Replace => temporary.persist(path),
    }
    .map_err(|error| error.error)
    .with_context(|| format!("persisting solver state {}", path.display()))
    .map_err(PersistStateFailure::BeforeReplace)?;

    let parent = parent_directory(path);
    if let Err(error) = sync_state_directory_with_retry(persistence, &directory, parent)
        .with_context(|| format!("syncing state directory {}", parent.display()))
    {
        return Err(PersistStateFailure::AfterReplace {
            error,
            encoded_bytes: encoded.len(),
        });
    }
    Ok(encoded.len())
}

fn log_state_changes(previous: &SolverState, current: &SolverState) {
    if previous.output_rebalance != current.output_rebalance {
        tracing::info!(
            event = "state_output_rebalance_changed",
            rebalance.present = current.output_rebalance.is_some(),
            rebalance.txid = current
                .output_rebalance
                .as_ref()
                .map(|rebalance| rebalance.transaction_id.as_str())
                .unwrap_or("none"),
            rebalance.relay_tip = ?current
                .output_rebalance
                .as_ref()
                .and_then(|rebalance| rebalance.relay_tip),
            "persisted output-rebalance recovery state"
        );
    }
    for (swap_id, record) in &current.swaps {
        let Some(before) = previous.swaps.get(swap_id) else {
            tracing::info!(
                event = "state_swap_created",
                swap_id,
                phase = ?record.phase,
                bid_xmr_atomic = ?record.bid_xmr_amount,
                deadline_timestamp = ?record.intent_deadline_timestamp,
                "created durable swap record"
            );
            continue;
        };
        let changed = before.phase != record.phase
            || before.recovery_required != record.recovery_required
            || before.bid_transaction_hash != record.bid_transaction_hash
            || before.bid_nonce_consumed != record.bid_nonce_consumed
            || before.payment_txid != record.payment_txid
            || before.payment_inputs_reserved != record.payment_inputs_reserved
            || before.payment_relay_tip != record.payment_relay_tip
            || before.payment_rebroadcast_tip != record.payment_rebroadcast_tip
            || before.payment_height != record.payment_height
            || before.witness_sha256 != record.witness_sha256
            || before.proof_submission_pending != record.proof_submission_pending
            || before.proof_submission_attempts.len() != record.proof_submission_attempts.len()
            || before.proof_request_candidates.len() != record.proof_request_candidates.len()
            || before.proof_request_id != record.proof_request_id
            || before.settlement_transaction_hash != record.settlement_transaction_hash
            || before.settlement_nonce_consumed != record.settlement_nonce_consumed
            || before.external_settlement_evidence != record.external_settlement_evidence;
        if changed {
            tracing::debug!(
                event = "state_swap_changed",
                swap_id,
                phase.previous = ?before.phase,
                phase.current = ?record.phase,
                recovery_required.previous = before.recovery_required,
                recovery_required.current = record.recovery_required,
                bid.transaction_hash = record.bid_transaction_hash.as_deref().unwrap_or("none"),
                bid.nonce_consumed = record.bid_nonce_consumed,
                payment.txid = record.payment_txid.as_deref().unwrap_or("none"),
                payment.input_count = record.payment_input_key_images.len(),
                payment.inputs_reserved = record.payment_inputs_reserved,
                payment.relay_tip = ?record.payment_relay_tip,
                payment.rebroadcast_tip = ?record.payment_rebroadcast_tip,
                payment.height = ?record.payment_height,
                witness.sha256 = record.witness_sha256.as_deref().unwrap_or("none"),
                proof.submission_pending = record.proof_submission_pending,
                proof.attempt_count = record.proof_submission_attempts.len(),
                proof.candidate_count = record.proof_request_candidates.len(),
                proof.request_id = record.proof_request_id.as_deref().unwrap_or("none"),
                settlement.transaction_hash = record
                    .settlement_transaction_hash
                    .as_deref()
                    .unwrap_or("none"),
                settlement.nonce_consumed = record.settlement_nonce_consumed,
                settlement.external = record.external_settlement_evidence.is_some(),
                "persisted funds-relevant swap state changes"
            );
        }
    }
    for swap_id in previous.swaps.keys() {
        if !current.swaps.contains_key(swap_id) {
            tracing::info!(
                event = "state_swap_removed",
                swap_id,
                "removed swap record from durable snapshot"
            );
        }
    }
    if previous.next_evm_nonce != current.next_evm_nonce
        || previous.bond_losses != current.bond_losses
        || previous.monero_rpc_failure != current.monero_rpc_failure
    {
        tracing::debug!(
            event = "state_global_changed",
            next_evm_nonce.previous = ?previous.next_evm_nonce,
            next_evm_nonce.current = ?current.next_evm_nonce,
            bond_loss_count.previous = previous.bond_losses.len(),
            bond_loss_count.current = current.bond_losses.len(),
            unacknowledged_bond_loss_count = current.unacknowledged_bond_loss_count(),
            monero_rpc_halted = current.monero_rpc_halted(),
            monero_rpc_failure = ?current.monero_rpc_failure,
            "persisted global solver-state changes"
        );
    }
}

fn parent_directory(path: &Path) -> &Path {
    path.parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
}

fn open_state_directory(path: &Path) -> Result<File> {
    let directory =
        File::open(path).with_context(|| format!("opening state directory {}", path.display()))?;
    ensure!(
        directory
            .metadata()
            .with_context(|| format!("reading opened state directory {}", path.display()))?
            .is_dir(),
        "opened state parent is not a directory: {}",
        path.display()
    );
    Ok(directory)
}

fn sync_state_directory_with_retry<P: StatePersistence>(
    persistence: &P,
    directory: &File,
    path: &Path,
) -> std::io::Result<()> {
    let mut last_error = None;
    for attempt in 1..=STATE_DIRECTORY_SYNC_ATTEMPTS {
        match persistence.sync_directory(directory) {
            Ok(()) => {
                if attempt != 1 {
                    tracing::info!(
                        event = "state_directory_sync_recovered",
                        state.directory = %path.display(),
                        attempt,
                        "state-directory synchronization succeeded after a retry"
                    );
                }
                return Ok(());
            }
            Err(error) => {
                tracing::warn!(
                    event = "state_directory_sync_failed",
                    state.directory = %path.display(),
                    attempt,
                    attempts = STATE_DIRECTORY_SYNC_ATTEMPTS,
                    error.kind = ?error.kind(),
                    error = %error,
                    "state-directory synchronization attempt failed"
                );
                last_error = Some(error);
                if attempt != STATE_DIRECTORY_SYNC_ATTEMPTS {
                    std::thread::yield_now();
                }
            }
        }
    }
    Err(last_error.expect("at least one state-directory sync attempt is configured"))
}

fn prepare_state_directory_with<P: StatePersistence>(path: &Path, persistence: &P) -> Result<()> {
    let mut missing = Vec::new();
    let mut current = path.to_path_buf();
    loop {
        match fs::symlink_metadata(&current) {
            Ok(_) => {
                let metadata = fs::metadata(&current).with_context(|| {
                    format!("reading state directory ancestor {}", current.display())
                })?;
                ensure!(
                    metadata.is_dir(),
                    "state directory ancestor is not a directory: {}",
                    current.display()
                );
                break;
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                missing.push(current.clone());
                let parent = parent_directory(&current);
                ensure!(
                    parent != current,
                    "state directory has no existing filesystem ancestor: {}",
                    path.display()
                );
                current = parent.to_path_buf();
            }
            Err(error) => {
                return Err(error).with_context(|| {
                    format!("inspecting state directory ancestor {}", current.display())
                });
            }
        }
    }

    // The first existing component may have been created by an earlier
    // process which died after mkdir but before synchronizing its containing
    // directory. Sync exactly that containing directory before trusting the
    // component. Because every component created below it is synchronized
    // before descent, no walk to the filesystem root is necessary.
    let existing_containing_path = parent_directory(&current);
    if existing_containing_path != current {
        let existing_containing_directory = open_state_directory(existing_containing_path)?;
        sync_state_directory_with_retry(
            persistence,
            &existing_containing_directory,
            existing_containing_path,
        )
        .with_context(|| {
            format!(
                "establishing durability of existing state-directory entry: {}",
                current.display()
            )
        })?;
        tracing::debug!(
            event = "state_existing_directory_entry_synchronized",
            state.directory = %current.display(),
            state.containing_directory = %existing_containing_path.display(),
            "synchronized the containing directory of the first existing state-directory component"
        );
    }

    for directory_path in missing.into_iter().rev() {
        let containing_path = parent_directory(&directory_path);
        // Acquire the containing-directory handle before creating the child.
        // Once mkdir succeeds, no path lookup is needed to make that new
        // namespace entry durable.
        let containing_directory = open_state_directory(containing_path)?;
        match fs::create_dir(&directory_path) {
            Ok(()) => {}
            // The one-process deployment rule excludes an ordinary race, but
            // a lexical path containing `..` can become reachable while its
            // missing ancestor is created. Validate and sync it identically.
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(error) => {
                return Err(error).with_context(|| {
                    format!("creating state directory {}", directory_path.display())
                });
            }
        }
        validate_state_directory(&directory_path)?;
        sync_state_directory_with_retry(persistence, &containing_directory, containing_path)
            .with_context(|| {
                format!(
                    "making newly created state directory durable: {}",
                    directory_path.display()
                )
            })?;
        tracing::info!(
            event = "state_directory_created",
            state.directory = %directory_path.display(),
            state.containing_directory = %containing_path.display(),
            "created state directory and synchronized its containing directory"
        );
    }

    validate_state_directory(path)
}

fn validate_state_directory(path: &Path) -> Result<()> {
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
    Ok(())
}

fn ensure_not_symlink(path: &Path) -> Result<()> {
    match fs::symlink_metadata(path) {
        Ok(metadata) => {
            ensure!(
                !metadata.file_type().is_symlink(),
                "state path must not be a symlink: {}",
                path.display()
            );
            Ok(())
        }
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

fn is_key_image(value: &str) -> bool {
    is_hash_without_prefix(value) && value == value.to_ascii_lowercase()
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

fn is_out_proof_v2(value: &str) -> bool {
    const HEADER: &str = "OutProofV2";
    const TUPLE_CHARS: usize = 132;
    const MAX_TUPLES: usize = 16_385;
    const ALPHABET: &[u8] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
    value.strip_prefix(HEADER).is_some_and(|body| {
        !body.is_empty()
            && body.len().is_multiple_of(TUPLE_CHARS)
            && body.len() / TUPLE_CHARS <= MAX_TUPLES
            && body.bytes().all(|byte| ALPHABET.contains(&byte))
    })
}

fn is_canonical_nonzero_decimal(value: &str) -> bool {
    !value.is_empty()
        && value != "0"
        && !value.starts_with('0')
        && value.bytes().all(|byte| byte.is_ascii_digit())
}

#[cfg(test)]
mod tests {
    use super::{
        BondLoss, BondLossReason, ExternalSettlementEvidence, MAX_STATE_FILE_BYTES,
        MoneroRpcFailure, OutputRebalance, PaymentPhase, ProofRequestCandidate,
        ProofSubmissionAttempt, ProofSubmissionStatus, STATE_DIRECTORY_SYNC_ATTEMPTS, SharedStage,
        SharedStagePending, SolverState, StatePersistence, SwapRecord, parent_directory,
        prepare_state_directory_with,
    };
    use crate::config::StateDomain;
    use alloy::{
        consensus::{SignableTransaction as _, TxEip1559},
        eips::eip2718::Encodable2718 as _,
        primitives::{Address, Bytes, TxKind, U256, keccak256},
        rpc::types::AccessList,
        signers::{SignerSync as _, local::PrivateKeySigner},
    };
    use std::{
        cell::{Cell, RefCell},
        fs,
        os::unix::fs::{MetadataExt as _, PermissionsExt as _},
        path::Path,
    };

    const CONTRACT: &str = "0x1111111111111111111111111111111111111111";
    const SWAP: &str = "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const OTHER_SWAP: &str = "0xcccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";
    const TX: &str = "0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

    fn valid_signed_proof_request() -> String {
        signed_proof_request_with("stdins/test", 32, 65)
    }

    fn signed_proof_request_with(
        stdin_uri: &str,
        domain_length: usize,
        signature_length: usize,
    ) -> String {
        crate::proof_wire::signed_test_request(stdin_uri, domain_length, signature_length)
    }

    fn out_proof() -> String {
        format!("OutProofV2{}", "1".repeat(132))
    }

    fn push_varint(mut value: u64, encoded: &mut Vec<u8>) {
        loop {
            let mut byte = (value & 0x7f) as u8;
            value >>= 7;
            if value != 0 {
                byte |= 0x80;
            }
            encoded.push(byte);
            if value == 0 {
                break;
            }
        }
    }

    fn rebalance_blob(source: [u8; 32], output_count: usize) -> String {
        let mut encoded = Vec::new();
        push_varint(2, &mut encoded); // transaction version
        push_varint(0, &mut encoded); // unlock time
        push_varint(1, &mut encoded); // input count
        encoded.push(0x02); // txin_to_key
        push_varint(0, &mut encoded); // hidden amount
        push_varint(16, &mut encoded); // ring size
        for offset in 0..16 {
            push_varint(offset, &mut encoded);
        }
        encoded.extend_from_slice(&source);
        push_varint(output_count as u64, &mut encoded);
        for index in 0..output_count {
            push_varint(0, &mut encoded); // hidden amount
            encoded.push(0x03); // tagged output key
            encoded.extend_from_slice(&[index as u8 + 1; 32]);
            encoded.push(index as u8);
        }
        push_varint(33, &mut encoded); // transaction extra length
        encoded.push(0x01); // primary transaction public key
        encoded.extend_from_slice(&[0x42; 32]);
        push_varint(6, &mut encoded); // BulletproofPlus RingCT type
        push_varint(1, &mut encoded); // fee
        encoded.resize(encoded.len() + output_count * 8, 0); // ECDH fields
        encoded.resize(encoded.len() + output_count * 32, 0); // commitments
        encoded.push(0); // stand-in nonempty prunable data
        hex::encode(encoded)
    }

    fn output_rebalance(output_count: usize) -> OutputRebalance {
        let source = [0x99; 32];
        let transaction_blob = rebalance_blob(source, output_count);
        let transaction_id = format!(
            "0x{}",
            hex::encode(crate::monero::transaction_blob_id(&transaction_blob).unwrap())
        );
        OutputRebalance {
            source_key_image: hex::encode(source),
            transaction_id,
            transaction_metadata: "aabb".into(),
            transaction_blob,
            relay_tip: None,
        }
    }

    /// Test fixture preserving the old direct-state ergonomics while the real
    /// repository owns its state behind a process-local mutex.
    struct StateStore {
        repository: super::StateStore,
        state: SolverState,
    }

    impl StateStore {
        fn open(path: &Path, domain: &StateDomain) -> anyhow::Result<Self> {
            let repository = if path.exists() {
                super::StateStore::open(path, domain)?
            } else {
                super::StateStore::initialize(path, domain)?
            };
            let state = repository.session()?.state.clone();
            Ok(Self { repository, state })
        }

        fn save(&mut self) -> anyhow::Result<()> {
            let mut session = self.repository.session()?;
            *session.state = self.state.clone();
            session.save()?;
            self.state = session.state.clone();
            Ok(())
        }
    }

    struct FaultingStatePersistence {
        fail_before_replace: bool,
        remaining_directory_sync_failures: Cell<usize>,
        directory_sync_attempts: Cell<usize>,
    }

    impl FaultingStatePersistence {
        fn before_replace() -> Self {
            Self {
                fail_before_replace: true,
                remaining_directory_sync_failures: Cell::new(0),
                directory_sync_attempts: Cell::new(0),
            }
        }

        fn fail_directory_syncs(count: usize) -> Self {
            Self {
                fail_before_replace: false,
                remaining_directory_sync_failures: Cell::new(count),
                directory_sync_attempts: Cell::new(0),
            }
        }
    }

    impl StatePersistence for FaultingStatePersistence {
        fn before_replace(&self) -> std::io::Result<()> {
            if self.fail_before_replace {
                return Err(std::io::Error::other(
                    "injected pre-replacement persistence failure",
                ));
            }
            Ok(())
        }

        fn sync_directory(&self, directory: &fs::File) -> std::io::Result<()> {
            self.directory_sync_attempts
                .set(self.directory_sync_attempts.get() + 1);
            let remaining = self.remaining_directory_sync_failures.get();
            if remaining != 0 {
                self.remaining_directory_sync_failures.set(remaining - 1);
                return Err(std::io::Error::other(
                    "injected post-replacement directory sync failure",
                ));
            }
            directory.sync_all()
        }
    }

    #[derive(Default)]
    struct RecordingStatePersistence {
        synced_directories: RefCell<Vec<(u64, u64)>>,
    }

    impl StatePersistence for RecordingStatePersistence {
        fn sync_directory(&self, directory: &fs::File) -> std::io::Result<()> {
            let metadata = directory.metadata()?;
            self.synced_directories
                .borrow_mut()
                .push((metadata.dev(), metadata.ino()));
            directory.sync_all()
        }
    }

    fn signer() -> PrivateKeySigner {
        format!("0x{}", "01".repeat(32)).parse().unwrap()
    }

    fn domain() -> StateDomain {
        StateDomain {
            chain_id: 1,
            contract_address: CONTRACT.to_owned(),
            ethereum_signer_address: format!("{:#x}", signer().address()),
        }
    }

    fn read_state(path: &Path) -> SolverState {
        super::decode_state(&fs::read(path).unwrap(), path).unwrap()
    }

    #[test]
    fn withdrawal_preserves_state_and_advances_exactly_one_nonce_once() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("solver.json");
        let normal = super::StateStore::initialize(&path, &domain()).unwrap();
        normal.persist_monero_rpc_failure(100).unwrap();
        {
            let mut session = normal.session().unwrap();
            session.state.next_evm_nonce = Some(7);
            session.save().unwrap();
        }
        assert!(super::StateStore::open_for_withdrawal(&path, &domain()).is_err());
        drop(normal);
        let before = fs::read(&path).unwrap();
        let mut expected: serde_json::Value = serde_json::from_slice(&before).unwrap();
        expected["next_evm_nonce"] = 8.into();
        let maintenance = super::StateStore::open_for_withdrawal(&path, &domain()).unwrap();
        assert!(super::StateStore::open(&path, &domain()).is_err());
        let mut session = maintenance.session().unwrap();
        for (nonce, next) in [(7, 9), (8, 9), (4, 5), (u64::MAX, 0)] {
            assert!(session.record_withdrawal_nonce(nonce, next).is_err());
        }
        assert_eq!(fs::read(&path).unwrap(), before);
        session.record_withdrawal_nonce(7, 8).unwrap();
        let recorded = fs::read(&path).unwrap();
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&recorded).unwrap(),
            expected
        );
        drop(session);
        drop(maintenance);
        let retry = super::StateStore::open_for_withdrawal(&path, &domain()).unwrap();
        retry
            .session()
            .unwrap()
            .record_withdrawal_nonce(7, 8)
            .unwrap();
        assert_eq!(fs::read(path).unwrap(), recorded);
    }

    #[test]
    fn withdrawal_requires_finished_swaps_and_output_maintenance() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("solver.json");
        drop(repository_with_bid(&path));
        assert!(super::StateStore::open_for_withdrawal(&path, &domain()).is_err());
        let split_path = directory.path().join("split.json");
        let mut split = StateStore::open(&split_path, &domain()).unwrap();
        split.state.output_rebalance = Some(output_rebalance(crate::OUTPUT_REBALANCE_FANOUT));
        split.save().unwrap();
        drop(split);
        assert!(super::StateStore::open_for_withdrawal(&split_path, &domain()).is_err());
    }

    fn repository_with_bid(path: &Path) -> super::StateStore {
        let repository = super::StateStore::initialize(path, &domain()).unwrap();
        let mut session = repository.session().unwrap();
        let record = session.state.record_mut(SWAP).unwrap();
        populate_bid(record, 0);
        record.advance(PaymentPhase::BidBroadcast).unwrap();
        session.save().unwrap();
        drop(session);
        repository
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

    fn populate_payment_for(record: &mut SwapRecord, swap_id: &str, bid: u64) {
        record.bid_xmr_amount = Some(bid);
        record.intent_recipient_address = Some("A".repeat(95));
        record.intent_eth_principal_wei = Some("1000".into());
        record.intent_min_payment_height = Some(1);
        record.intent_randomx_difficulty = Some(1);
        record.intent_auction_end_timestamp = Some(10);
        record.intent_deadline_timestamp = Some(20);
        record.payment_txid = Some(swap_id.to_owned());
        record.payment_tx_metadata = Some("aabb".into());
        record.payment_tx_blob = Some("ccdd".into());
        record.payment_out_proof = Some(out_proof());
        record.payment_input_key_images = vec![swap_id.trim_start_matches("0x").to_owned()];
        record.payment_inputs_reserved = true;
    }

    fn populate_bid_for(record: &mut SwapRecord, swap_id: &str, bid: u64, nonce: u64) {
        populate_payment_for(record, swap_id, bid);
        let (hash, raw) = signed_transaction(swap_id, bid, nonce);
        record.bid_transaction_hash = Some(hash);
        record.bid_raw_transaction = Some(raw);
        record.bid_nonce_consumed = true;
    }

    fn proof_attempt(status: ProofSubmissionStatus) -> ProofSubmissionAttempt {
        ProofSubmissionAttempt {
            requester_nonce: 7,
            started_at: 100,
            deadline: 200,
            base_fee_wei: 9,
            maximum_price_per_pgu_wei: 10,
            signed_request: valid_signed_proof_request(),
            status,
            last_sent_at: matches!(
                status,
                ProofSubmissionStatus::Ambiguous | ProofSubmissionStatus::Confirmed
            )
            .then_some(100),
        }
    }

    fn proof_candidate(request_id: &str, created_at: u64) -> ProofRequestCandidate {
        ProofRequestCandidate {
            request_id: request_id.into(),
            requester_nonce: 7,
            created_at,
            deadline: 200,
            artifact_retry_count: 0,
            artifact_next_retry_at: None,
        }
    }

    #[test]
    fn startup_requires_saved_artifacts_to_match_the_swap_namespace() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("state.json");
        let domain = domain();
        let mut store = StateStore::open(&path, &domain).unwrap();
        let artifacts =
            super::ArtifactPaths::from_state_path(&path, super::parse_hash(SWAP).unwrap());
        let record = SwapRecord {
            phase: PaymentPhase::Expired,
            witness_path: Some(artifacts.witness.clone()),
            witness_sha256: Some("cc".repeat(32)),
            payment_output_key: Some(TX.into()),
            proof_stdin_uri: Some("stdins/test".into()),
            proof_submission_attempts: vec![proof_attempt(ProofSubmissionStatus::Confirmed)],
            proof_request_candidates: vec![proof_candidate(TX, 100)],
            proof_request_id: Some(TX.into()),
            sdk_proof_path: Some(artifacts.sdk_proof.clone()),
            evm_proof_path: Some(artifacts.evm_proof.clone()),
            ..SwapRecord::default()
        };
        store.state.swaps.insert(SWAP.into(), record.clone());
        store.save().unwrap();
        // Missing files are allowed: terminal cleanup can precede a restart.
        super::StateStore::open(&path, &domain).unwrap();

        let other =
            super::ArtifactPaths::from_state_path(&path, super::parse_hash(OTHER_SWAP).unwrap());
        for field in ["witness", "SDK proof", "EVM proof"] {
            let mut invalid = record.clone();
            match field {
                "witness" => invalid.witness_path = Some(other.witness.clone()),
                "SDK proof" => invalid.sdk_proof_path = Some(artifacts.witness.clone()),
                "EVM proof" => invalid.evm_proof_path = Some(directory.path().join("export.hex")),
                _ => unreachable!(),
            }
            store.state.swaps.insert(SWAP.into(), invalid);
            store.save().unwrap();
            let error = super::StateStore::open(&path, &domain).err().unwrap();
            assert!(format!("{error:#}").contains(&format!("recorded {field} path differs")));
        }
    }

    #[test]
    fn shared_stages_order_only_ready_work_and_resume_in_flight_work_first() {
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
        state
            .ensure_shared_stage_turn(SWAP, SharedStage::MoneroWallet)
            .unwrap();
        let error = state
            .ensure_shared_stage_turn(OTHER_SWAP, SharedStage::MoneroWallet)
            .unwrap_err();
        assert!(error.downcast_ref::<SharedStagePending>().is_some());
        assert!(
            state
                .ensure_monero_maintenance_turn(None)
                .unwrap_err()
                .downcast_ref::<SharedStagePending>()
                .is_some()
        );
        state.ensure_monero_maintenance_turn(Some(SWAP)).unwrap();
        assert!(
            state
                .ensure_monero_maintenance_turn(Some(OTHER_SWAP))
                .unwrap_err()
                .downcast_ref::<SharedStagePending>()
                .is_some()
        );

        state.swaps.get_mut(SWAP).unwrap().phase = PaymentPhase::PaymentConfirmed;
        state.swaps.get_mut(OTHER_SWAP).unwrap().phase = PaymentPhase::Awarded;
        state
            .ensure_shared_stage_turn(OTHER_SWAP, SharedStage::MoneroWallet)
            .unwrap();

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

        state.swaps.get_mut(SWAP).unwrap().phase = PaymentPhase::ProofRequested;
        state
            .ensure_shared_stage_turn(OTHER_SWAP, SharedStage::Prover)
            .unwrap();
    }

    #[test]
    fn ethereum_stage_finishes_nonce_order_before_deadline_order() {
        let mut state = SolverState::new(&domain());
        let later_nonce = state.record_mut(SWAP).unwrap();
        populate_bid_for(later_nonce, SWAP, 42, 8);
        later_nonce.phase = PaymentPhase::BidBroadcast;
        later_nonce.bid_nonce_consumed = false;
        later_nonce.intent_deadline_timestamp = Some(100);
        let earlier_nonce = state.record_mut(OTHER_SWAP).unwrap();
        populate_bid_for(earlier_nonce, OTHER_SWAP, 43, 7);
        earlier_nonce.phase = PaymentPhase::BidBroadcast;
        earlier_nonce.bid_nonce_consumed = false;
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

        let later_nonce = state.swaps.get_mut(SWAP).unwrap();
        later_nonce.phase = PaymentPhase::ProofReady;
        later_nonce.bid_nonce_consumed = true;
        let earlier_nonce = state.swaps.get_mut(OTHER_SWAP).unwrap();
        earlier_nonce.phase = PaymentPhase::ProofReady;
        earlier_nonce.bid_nonce_consumed = true;
        state
            .ensure_shared_stage_turn(SWAP, SharedStage::EthereumSigner)
            .unwrap();

        state.swaps.get_mut(SWAP).unwrap().phase = PaymentPhase::PaymentConfirmed;
        state
            .ensure_shared_stage_turn(OTHER_SWAP, SharedStage::EthereumSigner)
            .unwrap();
    }

    #[test]
    fn four_acknowledged_bids_can_queue_without_waiting_for_receipts() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("solver.json");
        for index in 0..4_u64 {
            let swap_id = format!("0x{:064x}", index + 100);
            let mut store = StateStore::open(&path, &domain()).unwrap();
            store.state.ensure_new_bid_allowed().unwrap();
            store
                .state
                .ensure_shared_stage_turn(&swap_id, SharedStage::EthereumSigner)
                .unwrap();
            let record = store.state.record_mut(&swap_id).unwrap();
            populate_bid_for(record, &swap_id, 42 + index, 7 + index);
            record.bid_nonce_consumed = false;
            record.phase = PaymentPhase::BidBroadcast;
            store.save().unwrap();
            assert_eq!(store.state.next_evm_nonce, Some(8 + index));
            assert!(store.state.ensure_new_bid_allowed().is_err());
            assert!(
                store
                    .state
                    .ensure_shared_stage_turn(OTHER_SWAP, SharedStage::EthereumSigner)
                    .is_err()
            );
            // A crash before the positive response is durable must replay.
            drop(store);
            let mut store = StateStore::open(&path, &domain()).unwrap();
            assert!(store.state.ensure_new_bid_allowed().is_err());
            store
                .state
                .record_mut(&swap_id)
                .unwrap()
                .bid_broadcast_acknowledged = true;
            store.save().unwrap();
        }
        let store = StateStore::open(&path, &domain()).unwrap();
        store.state.ensure_new_bid_allowed().unwrap();
        assert_eq!(store.state.next_evm_nonce, Some(11));
        assert_eq!(store.state.swaps.len(), 4);
        assert!(store.state.swaps.values().all(|record| {
            record.phase == PaymentPhase::BidBroadcast
                && record.bid_broadcast_acknowledged
                && !record.bid_nonce_consumed
                && record.payment_inputs_reserved
        }));
    }

    #[test]
    fn bid_snapshots_require_an_explicit_acknowledgement_field() {
        let mut record = SwapRecord::default();
        populate_bid(&mut record, 7);
        record.phase = PaymentPhase::BidBroadcast;
        record.bid_nonce_consumed = false;
        record.bid_broadcast_acknowledged = true;
        let mut encoded = serde_json::to_value(&record).unwrap();
        encoded
            .as_object_mut()
            .unwrap()
            .remove("bid_broadcast_acknowledged");
        assert!(serde_json::from_value::<SwapRecord>(encoded).is_err());
    }

    #[test]
    fn broadcast_acknowledgement_is_never_receipt_or_award_evidence() {
        let invalid = SwapRecord {
            bid_broadcast_acknowledged: true,
            ..Default::default()
        };
        assert!(invalid.validate().is_err());
        let mut record = SwapRecord::default();
        populate_bid(&mut record, 7);
        record.phase = PaymentPhase::BidBroadcast;
        record.bid_nonce_consumed = false;
        record.bid_broadcast_acknowledged = true;
        record.validate().unwrap();
        assert!(record.clone().advance(PaymentPhase::BidConfirmed).is_err());
        assert!(record.advance(PaymentPhase::Awarded).is_err());
    }

    #[test]
    fn acknowledged_bid_with_a_recovery_error_still_halts_new_exposure() {
        let mut state = SolverState::new(&domain());
        let record = state.record_mut(SWAP).unwrap();
        populate_bid(record, 7);
        record.phase = PaymentPhase::BidBroadcast;
        record.bid_nonce_consumed = false;
        record.bid_broadcast_acknowledged = true;
        state.ensure_new_bid_allowed().unwrap();
        state.swaps.get_mut(SWAP).unwrap().recovery_required = true;
        assert!(state.ensure_new_bid_allowed().is_err());
        assert!(
            state
                .ensure_shared_stage_turn(OTHER_SWAP, SharedStage::EthereumSigner)
                .is_err()
        );
        state
            .ensure_shared_stage_turn(SWAP, SharedStage::EthereumSigner)
            .unwrap();
    }

    #[test]
    fn acknowledged_bid_receipt_wait_does_not_delay_a_ready_settlement() {
        let mut state = SolverState::new(&domain());
        let record = state.record_mut(SWAP).unwrap();
        populate_bid(record, 7);
        record.phase = PaymentPhase::BidBroadcast;
        record.bid_nonce_consumed = false;
        record.bid_broadcast_acknowledged = true;
        let ready = state.record_mut(OTHER_SWAP).unwrap();
        populate_bid_for(ready, OTHER_SWAP, 43, 6);
        ready.phase = PaymentPhase::ProofReady;
        state
            .ensure_shared_stage_turn(OTHER_SWAP, SharedStage::EthereumSigner)
            .unwrap();
        assert!(
            state
                .ensure_shared_stage_turn(SWAP, SharedStage::EthereumSigner)
                .is_err()
        );
    }

    #[test]
    fn fresh_bids_pause_only_for_a_recovery_or_loss_halt() {
        let mut state = SolverState::new(&domain());
        let record = state.record_mut(SWAP).unwrap();
        record.phase = PaymentPhase::WitnessBuilt;
        assert!(state.ensure_new_bid_allowed().is_ok());

        state.swaps.get_mut(SWAP).unwrap().phase = PaymentPhase::ProofRequested;
        assert!(state.ensure_new_bid_allowed().is_ok());

        state.swaps.get_mut(SWAP).unwrap().phase = PaymentPhase::PaymentPrepared;
        assert!(state.ensure_new_bid_allowed().is_err());

        state.swaps.get_mut(SWAP).unwrap().phase = PaymentPhase::ProofRequested;
        state.swaps.get_mut(SWAP).unwrap().recovery_required = true;
        assert!(state.ensure_new_bid_allowed().is_err());
        state.swaps.get_mut(SWAP).unwrap().recovery_required = false;
        assert!(state.ensure_new_bid_allowed().is_ok());

        let record = state.swaps.get_mut(SWAP).unwrap();
        record.phase = PaymentPhase::Settled;
        record.payment_txid = Some(TX.into());
        record.payment_inputs_reserved = true;
        record.external_settlement_evidence = Some(ExternalSettlementEvidence {
            transaction_hash: SWAP.into(),
            block_number: 1,
            block_hash: TX.into(),
            payment_txid: OTHER_SWAP.into(),
        });
        assert!(state.ensure_new_bid_allowed().is_ok());
        state
            .swaps
            .get_mut(SWAP)
            .unwrap()
            .external_settlement_evidence = None;
        assert!(state.ensure_new_bid_allowed().is_err());
    }

    #[test]
    fn settled_records_require_complete_proof_metadata() {
        let mut record = SwapRecord::default();
        populate_bid(&mut record, 0);
        record.phase = PaymentPhase::Settled;
        record.award_anchor_block_number = Some(10);
        record.award_anchor_block_hash = Some(TX.into());
        record.award_confirmation_block = Some(12);
        record.payment_txid = Some(TX.into());
        record.payment_tx_metadata = Some("00".into());
        record.payment_tx_blob = Some("00".into());
        record.payment_out_proof = Some(out_proof());
        record.payment_relay_tip = Some(1);
        record.payment_height = Some(2);
        record.payment_inputs_reserved = false;
        record.proof_stdin_uri = Some("stdins/test".into());
        record
            .proof_submission_attempts
            .push(ProofSubmissionAttempt {
                requester_nonce: 1,
                started_at: 1,
                deadline: 2,
                base_fee_wei: 0,
                maximum_price_per_pgu_wei: 1,
                signed_request: valid_signed_proof_request(),
                status: ProofSubmissionStatus::Confirmed,
                last_sent_at: Some(1),
            });
        record.proof_request_candidates.push(ProofRequestCandidate {
            request_id: TX.into(),
            requester_nonce: 1,
            created_at: 1,
            deadline: 2,
            artifact_retry_count: 0,
            artifact_next_retry_at: None,
        });
        record.proof_request_id = Some(TX.into());
        record.settlement_transaction_hash = Some(TX.into());
        record.settlement_raw_transaction = Some("0x01".into());
        record.settlement_nonce_consumed = true;

        assert!(record.validate().is_err());
        record.witness_path = Some("swap.witness".into());
        record.witness_sha256 = Some("cc".repeat(32));
        record.payment_output_key = Some(format!("0x{}", "33".repeat(32)));
        record.sdk_proof_path = Some("swap.proof".into());
        record.evm_proof_path = Some("swap.evm-proof.hex".into());
        record.validate().unwrap();

        record.payment_output_key = None;
        assert!(
            record
                .validate()
                .unwrap_err()
                .to_string()
                .contains("output-key binding")
        );
        record.payment_output_key = Some("0x1234".into());
        assert!(
            record
                .validate()
                .unwrap_err()
                .to_string()
                .contains("output key is malformed")
        );
    }

    #[test]
    fn missing_state_directory_components_sync_each_containing_directory() {
        let root = tempfile::tempdir().unwrap();
        let first = root.path().join("first");
        let second = first.join("second");
        let state_directory = second.join("state");
        let persistence = RecordingStatePersistence::default();

        prepare_state_directory_with(&state_directory, &persistence).unwrap();

        let identity = |path: &Path| {
            let metadata = fs::metadata(path).unwrap();
            (metadata.dev(), metadata.ino())
        };
        assert_eq!(
            *persistence.synced_directories.borrow(),
            vec![
                identity(parent_directory(root.path())),
                identity(root.path()),
                identity(&first),
                identity(&second),
            ]
        );
        assert!(state_directory.is_dir());

        let existing = RecordingStatePersistence::default();
        prepare_state_directory_with(&state_directory, &existing).unwrap();
        assert_eq!(
            *existing.synced_directories.borrow(),
            vec![identity(&second)]
        );
    }

    #[test]
    fn state_directory_creation_stops_when_existing_entry_parent_sync_fails() {
        let root = tempfile::tempdir().unwrap();
        let first = root.path().join("first");
        let state_directory = first.join("state");
        fs::create_dir(&first).unwrap();
        let persistence =
            FaultingStatePersistence::fail_directory_syncs(STATE_DIRECTORY_SYNC_ATTEMPTS);

        let error = prepare_state_directory_with(&state_directory, &persistence).unwrap_err();

        assert!(format!("{error:#}").contains("injected post-replacement directory sync failure"));
        assert_eq!(
            persistence.directory_sync_attempts.get(),
            STATE_DIRECTORY_SYNC_ATTEMPTS
        );
        assert!(first.is_dir());
        assert!(!state_directory.exists());
    }

    #[test]
    fn state_store_initialization_creates_and_uses_a_missing_nested_directory() {
        let root = tempfile::tempdir().unwrap();
        let path = root
            .path()
            .join("missing")
            .join("nested")
            .join("solver.json");

        let repository = super::StateStore::initialize(&path, &domain()).unwrap();
        let mut session = repository.session().unwrap();
        session.save().unwrap();

        assert!(path.is_file());
        let saved = read_state(&path);
        saved.validate(&domain()).unwrap();
        assert!(saved.swaps.is_empty());
    }

    #[test]
    fn pre_replace_failure_rolls_back_and_store_remains_usable() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("solver.json");
        let repository = repository_with_bid(&path);
        let original_file = fs::read(&path).unwrap();

        let persistence = FaultingStatePersistence::before_replace();
        let mut session = repository.session().unwrap();
        session.state.record_mut(SWAP).unwrap().recovery_required = true;
        let error = session.save_with(&persistence).unwrap_err();
        assert!(format!("{error:#}").contains("injected pre-replacement persistence failure"));
        assert!(!session.state.recovery_required());
        drop(session);

        assert_eq!(fs::read(&path).unwrap(), original_file);
        let mut retry = repository.session().unwrap();
        retry.state.record_mut(SWAP).unwrap().recovery_required = true;
        retry.save().unwrap();
        assert!(read_state(&path).recovery_required());
    }

    #[test]
    fn transient_post_replace_sync_failure_retries_without_poisoning() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("solver.json");
        let repository = repository_with_bid(&path);

        let persistence =
            FaultingStatePersistence::fail_directory_syncs(STATE_DIRECTORY_SYNC_ATTEMPTS - 1);
        let mut session = repository.session().unwrap();
        session.state.record_mut(SWAP).unwrap().recovery_required = true;
        session.save_with(&persistence).unwrap();
        assert_eq!(
            persistence.directory_sync_attempts.get(),
            STATE_DIRECTORY_SYNC_ATTEMPTS
        );
        drop(session);

        assert!(repository.session().unwrap().state.recovery_required());
        assert!(read_state(&path).recovery_required());
    }

    #[test]
    fn exhausted_post_replace_sync_failure_retains_new_state_and_poisons_store() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("solver.json");
        let repository = repository_with_bid(&path);

        let persistence =
            FaultingStatePersistence::fail_directory_syncs(STATE_DIRECTORY_SYNC_ATTEMPTS);
        let mut session = repository.session().unwrap();
        session.state.record_mut(SWAP).unwrap().recovery_required = true;
        let error = session.save_with(&persistence).unwrap_err();
        let rendered = format!("{error:#}");
        assert!(rendered.contains("state store is poisoned"));
        assert!(rendered.contains("injected post-replacement directory sync failure"));
        assert_eq!(
            persistence.directory_sync_attempts.get(),
            STATE_DIRECTORY_SYNC_ATTEMPTS
        );
        assert!(session.state.recovery_required());
        assert!(read_state(&path).recovery_required());
        assert!(session.save().unwrap_err().to_string().contains("poisoned"));
        drop(session);

        assert!(
            repository
                .session()
                .err()
                .unwrap()
                .to_string()
                .contains("poisoned")
        );
        let reopened = super::StateStore::open(&path, &domain()).unwrap();
        assert!(reopened.session().unwrap().state.recovery_required());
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
    fn output_rebalance_round_trip_reserves_only_its_source_without_halting_bids() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("solver.json");
        let expected = output_rebalance(crate::OUTPUT_REBALANCE_FANOUT);
        {
            let mut store = StateStore::open(&path, &domain()).unwrap();
            store.state.output_rebalance = Some(expected.clone());
            assert!(store.state.ensure_new_bid_allowed().is_ok());
            assert_eq!(
                store.state.reserved_wallet_input_key_images(),
                vec![expected.source_key_image.clone()]
            );
            store.save().unwrap();
        }
        let store = StateStore::open(&path, &domain()).unwrap();
        assert_eq!(store.state.output_rebalance, Some(expected));
        assert!(store.state.ensure_new_bid_allowed().is_ok());
    }

    #[test]
    fn output_rebalance_requires_exact_source_raw_id_and_fanout() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("solver.json");
        let mut store = StateStore::open(&path, &domain()).unwrap();
        store.state.output_rebalance = Some(output_rebalance(15));
        assert!(store.save().is_err());

        store.state.output_rebalance = Some(output_rebalance(crate::OUTPUT_REBALANCE_FANOUT));
        store
            .state
            .output_rebalance
            .as_mut()
            .unwrap()
            .source_key_image = "88".repeat(32);
        assert!(store.save().is_err());

        store.state.output_rebalance = Some(output_rebalance(crate::OUTPUT_REBALANCE_FANOUT));
        store
            .state
            .output_rebalance
            .as_mut()
            .unwrap()
            .transaction_id = TX.into();
        assert!(store.save().is_err());
    }

    #[test]
    fn output_rebalance_source_cannot_overlap_a_payment_reservation() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("solver.json");
        let mut store = StateStore::open(&path, &domain()).unwrap();
        let rebalance = output_rebalance(crate::OUTPUT_REBALANCE_FANOUT);
        let record = store.state.record_mut(SWAP).unwrap();
        populate_payment_for(record, SWAP, 42);
        record.payment_input_key_images = vec![rebalance.source_key_image.clone()];
        record.phase = PaymentPhase::PaymentPrepared;
        store.state.output_rebalance = Some(rebalance);
        assert!(store.save().is_err());
    }

    #[test]
    fn state_requires_an_explicit_output_rebalance_field() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("solver.json");
        StateStore::open(&path, &domain()).unwrap().save().unwrap();
        let mut encoded: serde_json::Value =
            serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        encoded.as_object_mut().unwrap().remove("output_rebalance");
        fs::write(&path, serde_json::to_vec_pretty(&encoded).unwrap()).unwrap();
        assert!(StateStore::open(&path, &domain()).is_err());
    }

    #[test]
    fn legacy_state_versions_are_rejected_instead_of_migrated() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("solver.json");
        StateStore::open(&path, &domain()).unwrap().save().unwrap();
        let mut encoded: serde_json::Value =
            serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        encoded
            .as_object_mut()
            .unwrap()
            .insert("version".into(), serde_json::json!(1));
        fs::write(&path, serde_json::to_vec_pretty(&encoded).unwrap()).unwrap();
        assert!(StateStore::open(&path, &domain()).is_err());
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
        populate_payment_for(record, SWAP, 42);
        record.payment_tx_blob = None;
        record.payment_out_proof = None;
        record.phase = PaymentPhase::PaymentPrepared;
        assert!(store.save().is_err());

        let record = store.state.record_mut(SWAP).unwrap();
        record.payment_tx_blob = Some("ccdd".into());
        record.payment_out_proof = Some(out_proof());
        store.save().unwrap();
        let record = store.state.record_mut(SWAP).unwrap();
        populate_bid(record, 0);
        record.award_anchor_block_number = Some(10);
        record.award_anchor_block_hash = Some(TX.into());
        record.award_confirmation_block = Some(11);
        record.phase = PaymentPhase::PaymentRelayed;
        assert!(store.save().is_err());
        store.state.record_mut(SWAP).unwrap().payment_relay_tip = Some(100);
        store.save().unwrap();
    }

    #[test]
    fn interrupted_prebid_reservation_requires_the_complete_transaction() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("solver.json");
        {
            let mut store = StateStore::open(&path, &domain()).unwrap();
            let record = store.state.record_mut(SWAP).unwrap();
            populate_payment_for(record, SWAP, 42);
            record.phase = PaymentPhase::PaymentPreparing;
            store.save().unwrap();
        }

        let store = StateStore::open(&path, &domain()).unwrap();
        let record = store.state.record(SWAP).unwrap().unwrap();
        assert_eq!(record.phase, PaymentPhase::PaymentPreparing);
        assert_eq!(record.payment_txid.as_deref(), Some(SWAP));
        assert_eq!(record.payment_input_key_images, vec!["aa".repeat(32)]);
        assert!(record.payment_inputs_reserved);
        assert!(record.bid_raw_transaction.is_none());
    }

    #[test]
    fn only_one_wallet_transaction_may_remain_unresolved() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("solver.json");
        let mut store = StateStore::open(&path, &domain()).unwrap();
        for (swap_id, nonce) in [(SWAP, 0), (OTHER_SWAP, 1)] {
            let record = store.state.record_mut(swap_id).unwrap();
            populate_payment_for(record, swap_id, 42 + nonce);
            record.phase = PaymentPhase::PaymentPreparing;
        }
        assert!(store.save().is_err());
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
    fn expired_bid_records_can_retain_a_nonce_for_recovery() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("solver.json");
        let mut store = StateStore::open(&path, &domain()).unwrap();
        let record = store.state.record_mut(SWAP).unwrap();
        populate_bid(record, 0);
        record.bid_nonce_consumed = false;
        record.payment_inputs_reserved = false;
        record.phase = PaymentPhase::Expired;
        store.save().unwrap();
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
    fn concurrent_reservations_require_disjoint_key_images_but_may_combine_outputs() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("solver.json");
        let mut store = StateStore::open(&path, &domain()).unwrap();
        let first = store.state.record_mut(SWAP).unwrap();
        populate_bid_for(first, SWAP, 42, 0);
        first.phase = PaymentPhase::BidBroadcast;
        let second = store.state.record_mut(OTHER_SWAP).unwrap();
        populate_bid_for(second, OTHER_SWAP, 43, 1);
        second.phase = PaymentPhase::BidBroadcast;
        store.save().unwrap();

        let first_key_image = SWAP.trim_start_matches("0x").to_owned();
        store
            .state
            .record_mut(OTHER_SWAP)
            .unwrap()
            .payment_input_key_images = vec![first_key_image.clone()];
        let error = store.save().unwrap_err();
        assert!(
            error
                .to_string()
                .contains("payment input key image is assigned to multiple swaps")
        );

        store
            .state
            .record_mut(OTHER_SWAP)
            .unwrap()
            .payment_input_key_images = vec![OTHER_SWAP.trim_start_matches("0x").to_owned()];
        store
            .state
            .record_mut(SWAP)
            .unwrap()
            .payment_input_key_images = vec![first_key_image, "dd".repeat(32)];
        store.save().unwrap();
        assert_eq!(
            store
                .state
                .record(SWAP)
                .unwrap()
                .unwrap()
                .payment_input_key_images
                .len(),
            2
        );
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
            .payment_inputs_reserved = false;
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
    fn monero_halt_is_shared_durable_and_independent_of_other_recovery() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("solver.json");
        let repository = repository_with_bid(&path);
        let worker = repository.clone();
        assert!(worker.persist_monero_rpc_failure(100).unwrap());
        assert!(!repository.persist_monero_rpc_failure(101).unwrap());
        {
            let mut session = repository.session().unwrap();
            assert!(session.state.ensure_new_bid_allowed_for(SWAP).is_err());
            let record = session.state.record_mut(SWAP).unwrap();
            record.bid_broadcast_acknowledged = true;
            record.recovery_required = false;
            session.save().unwrap();
            assert!(session.state.ensure_new_bid_allowed().is_err());
            session.state.acknowledge_monero_rpc_failure(102).unwrap();
            session.state.ensure_new_bid_allowed().unwrap();
            session.save().unwrap();
        }
        assert!(!worker.session().unwrap().state.monero_rpc_halted());
        assert!(worker.persist_monero_rpc_failure(103).unwrap());
        let reopened = super::StateStore::open(&path, &domain()).unwrap();
        assert!(
            reopened
                .session()
                .unwrap()
                .state
                .ensure_new_bid_allowed()
                .is_err()
        );
        assert_eq!(
            reopened.session().unwrap().state.monero_rpc_failure,
            Some(MoneroRpcFailure {
                observed_at_unix_seconds: 103,
                acknowledged_at_unix_seconds: None,
            })
        );
    }

    #[test]
    fn failed_monero_halt_write_poisoning_is_shared_by_all_workers() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("solver.json");
        let repository = super::StateStore::initialize(&path, &domain()).unwrap();
        let worker = repository.clone();
        // Force an actual pre-replacement write failure, even when tests run as root.
        fs::remove_file(&path).unwrap();
        fs::create_dir(&path).unwrap();
        assert!(worker.persist_monero_rpc_failure(100).is_err());
        assert!(repository.session().is_err());
        assert!(worker.session().is_err());
    }

    #[test]
    fn state_requires_monero_incident_field_and_valid_timestamps() {
        let mut state = SolverState::new(&domain());
        let mut value = serde_json::to_value(&state).unwrap();
        value.as_object_mut().unwrap().remove("monero_rpc_failure");
        assert!(serde_json::from_value::<SolverState>(value).is_err());
        state.validate(&domain()).unwrap();
        assert!(!state.monero_rpc_halted());
        state.record_monero_rpc_failure(0);
        assert!(state.validate(&domain()).is_err());
        state.monero_rpc_failure = Some(MoneroRpcFailure {
            observed_at_unix_seconds: 100,
            acknowledged_at_unix_seconds: Some(99),
        });
        assert!(state.validate(&domain()).is_err());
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
            record.payment_inputs_reserved = false;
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
        store.state.record_monero_rpc_failure(99);
        store.state.acknowledge_monero_rpc_failure(100).unwrap();
        assert!(store.state.ensure_new_bid_allowed().is_err());
        store.state.record_monero_rpc_failure(101);
        let loss = store.state.acknowledge_bond_loss(SWAP, 100).unwrap();
        assert_eq!(loss.acknowledged_at_unix_seconds, Some(100));
        assert!(store.state.ensure_new_bid_allowed().is_err());
        store.state.acknowledge_monero_rpc_failure(102).unwrap();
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
            record.payment_inputs_reserved = false;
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
    fn oversized_save_preserves_the_last_recoverable_file() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("solver.json");
        let mut store = StateStore::open(&path, &domain()).unwrap();
        store.save().unwrap();
        let before = fs::read(&path).unwrap();

        let record = store.state.record_mut(SWAP).unwrap();
        populate_payment_for(record, SWAP, 42);
        record.phase = PaymentPhase::PaymentPrepared;
        record.payment_tx_blob = Some("aa".repeat(MAX_STATE_FILE_BYTES / 2));
        let error = store.save().unwrap_err();
        assert!(error.to_string().contains("16 MiB durable limit"));
        assert_eq!(fs::read(&path).unwrap(), before);
        drop(store);
        StateStore::open(&path, &domain()).unwrap();
    }

    #[test]
    fn proof_attempt_status_requires_the_exact_invocation_marker() {
        let mut record = SwapRecord {
            proof_stdin_uri: Some("stdins/test".into()),
            proof_submission_attempts: vec![proof_attempt(ProofSubmissionStatus::Prepared)],
            proof_submission_pending: true,
            ..SwapRecord::default()
        };
        record.validate().unwrap();

        record.proof_submission_pending = false;
        assert!(record.validate().is_err());
        record.proof_submission_pending = true;
        record.proof_submission_attempts[0].status = ProofSubmissionStatus::Ambiguous;
        assert!(record.validate().is_err());
        record.proof_submission_attempts[0].last_sent_at = Some(100);
        record.validate().unwrap();

        record.proof_submission_attempts[0].status = ProofSubmissionStatus::DefinitelyNotSent;
        assert!(record.validate().is_err());
        record.proof_submission_attempts[0].last_sent_at = None;
        record.proof_submission_pending = false;
        record.validate().unwrap();
    }

    #[test]
    fn only_the_latest_attempt_may_be_prepared_and_total_history_is_bounded() {
        let mut record = SwapRecord {
            proof_stdin_uri: Some("stdins/test".into()),
            proof_submission_attempts: vec![
                proof_attempt(ProofSubmissionStatus::Prepared),
                proof_attempt(ProofSubmissionStatus::Prepared),
            ],
            proof_submission_pending: true,
            ..SwapRecord::default()
        };
        assert!(record.validate().is_err());

        record.proof_submission_attempts[0] =
            proof_attempt(ProofSubmissionStatus::DefinitelyNotSent);
        record.validate().unwrap();
        record
            .proof_submission_attempts
            .push(proof_attempt(ProofSubmissionStatus::DefinitelyNotSent));
        record
            .proof_submission_attempts
            .push(proof_attempt(ProofSubmissionStatus::DefinitelyNotSent));
        assert!(record.validate().is_err());
    }

    #[test]
    fn durable_proof_uri_and_signed_request_fixed_widths_are_revalidated() {
        let maximum_uri = "a".repeat(crate::MAX_PROOF_NETWORK_URI_BYTES);
        let mut record = SwapRecord {
            proof_stdin_uri: Some(maximum_uri.clone()),
            proof_submission_attempts: vec![ProofSubmissionAttempt {
                signed_request: signed_proof_request_with(&maximum_uri, 32, 65),
                ..proof_attempt(ProofSubmissionStatus::Prepared)
            }],
            proof_submission_pending: true,
            ..SwapRecord::default()
        };
        record.validate().unwrap();

        let oversized_uri = "a".repeat(crate::MAX_PROOF_NETWORK_URI_BYTES + 1);
        record.proof_stdin_uri = Some(oversized_uri.clone());
        record.proof_submission_attempts[0].signed_request =
            signed_proof_request_with(&oversized_uri, 32, 65);
        assert!(record.validate().is_err());

        record.proof_stdin_uri = Some("stdins/test".into());
        record.proof_submission_attempts[0].signed_request =
            signed_proof_request_with("stdins/test", 31, 65);
        assert!(record.validate().is_err());
        record.proof_submission_attempts[0].signed_request =
            signed_proof_request_with("stdins/test", 32, 64);
        assert!(record.validate().is_err());
    }

    #[test]
    fn recovered_candidates_bind_to_confirmed_attempt_and_clock_skew() {
        let mut record = SwapRecord {
            proof_stdin_uri: Some("stdins/test".into()),
            proof_submission_attempts: vec![proof_attempt(ProofSubmissionStatus::Confirmed)],
            proof_request_candidates: vec![proof_candidate(TX, 85)],
            ..SwapRecord::default()
        };
        record.validate().unwrap();

        record.proof_request_candidates[0].created_at = 200;
        record.validate().unwrap();
        record.proof_request_candidates[0].created_at = 201;
        assert!(record.validate().is_err());

        record.proof_request_candidates[0].created_at = 84;
        assert!(record.validate().is_err());
        record.proof_request_candidates[0].created_at = 100;
        record.proof_request_candidates[0].requester_nonce = 8;
        assert!(record.validate().is_err());
        record.proof_request_candidates[0].requester_nonce = 7;
        record.proof_submission_attempts[0].status = ProofSubmissionStatus::Ambiguous;
        assert!(record.validate().is_err());
    }

    #[test]
    fn duplicate_requests_from_one_paid_attempt_remain_independently_eligible() {
        let mut record = SwapRecord {
            proof_stdin_uri: Some("stdins/test".into()),
            proof_submission_attempts: vec![proof_attempt(ProofSubmissionStatus::Confirmed)],
            proof_request_candidates: vec![
                proof_candidate(TX, 100),
                proof_candidate(OTHER_SWAP, 101),
            ],
            ..SwapRecord::default()
        };
        record.validate().unwrap();
        record.proof_request_candidates[1].request_id = TX.into();
        assert!(record.validate().is_err());
    }

    #[test]
    fn terminal_ambiguous_proof_tombstone_blocks_only_fresh_exposure() {
        let mut state = SolverState::new(&domain());
        let record = state.record_mut(SWAP).unwrap();
        record.phase = PaymentPhase::Expired;
        record.proof_stdin_uri = Some("stdins/test".into());
        record.proof_submission_attempts = vec![proof_attempt(ProofSubmissionStatus::Ambiguous)];
        record.proof_submission_pending = true;
        record.validate().unwrap();
        assert!(state.ensure_new_bid_allowed().is_err());

        state.swaps.get_mut(SWAP).unwrap().proof_submission_pending = false;
        state.ensure_new_bid_allowed().unwrap();
    }

    #[test]
    fn missing_state_is_rejected_without_creating_directories() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("missing/solver.json");
        let error = super::StateStore::open(&path, &domain()).err().unwrap();
        assert!(format!("{error:#}").contains("use init-state only for a new deployment"));
        assert!(!path.parent().unwrap().exists());
    }

    #[test]
    fn explicit_initialization_persists_private_state_before_returning() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("new/deployment/solver.json");
        drop(super::StateStore::initialize(&path, &domain()).unwrap());
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        let reopened = super::StateStore::open(&path, &domain()).unwrap();
        let session = reopened.session().unwrap();
        assert!(session.state.swaps.is_empty());
        session.state.validate(&domain()).unwrap();
    }

    #[test]
    fn initialization_never_replaces_existing_or_invalid_state() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("solver.json");
        drop(repository_with_bid(&path));
        let original = fs::read(&path).unwrap();
        assert!(super::StateStore::initialize(&path, &domain()).is_err());
        assert_eq!(fs::read(&path).unwrap(), original);
        fs::write(&path, b"interrupted or invalid checkpoint").unwrap();
        assert!(super::StateStore::initialize(&path, &domain()).is_err());
        assert_eq!(
            fs::read(&path).unwrap(),
            b"interrupted or invalid checkpoint"
        );
    }

    #[test]
    fn initialization_rejects_dangling_symlink() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("solver.json");
        let target = directory.path().join("absent.json");
        std::os::unix::fs::symlink(&target, &path).unwrap();
        assert!(super::StateStore::initialize(&path, &domain()).is_err());
        assert!(path.is_symlink());
        assert!(!target.exists());
    }

    #[test]
    fn initial_snapshot_never_overwrites_a_checkpoint_created_during_the_write() {
        struct ConcurrentCreation<'a>(&'a Path);

        impl StatePersistence for ConcurrentCreation<'_> {
            fn before_replace(&self) -> std::io::Result<()> {
                fs::write(self.0, b"concurrent checkpoint")
            }

            fn sync_directory(&self, directory: &fs::File) -> std::io::Result<()> {
                directory.sync_all()
            }
        }

        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("solver.json");
        assert!(
            super::persist_state_with(
                &path,
                &SolverState::new(&domain()),
                &ConcurrentCreation(&path),
                super::StateWrite::Create,
            )
            .is_err()
        );
        assert_eq!(fs::read(&path).unwrap(), b"concurrent checkpoint");
    }

    #[test]
    fn initial_snapshot_survives_uncertain_directory_durability() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("solver.json");
        let persistence =
            FaultingStatePersistence::fail_directory_syncs(STATE_DIRECTORY_SYNC_ATTEMPTS);
        let result = super::persist_state_with(
            &path,
            &SolverState::new(&domain()),
            &persistence,
            super::StateWrite::Create,
        );
        assert!(matches!(
            result,
            Err(super::PersistStateFailure::AfterReplace { .. })
        ));
        let original = fs::read(&path).unwrap();
        // Once storage recovers, normal open repairs durability and preserves the checkpoint.
        assert!(super::StateStore::initialize(&path, &domain()).is_err());
        drop(super::StateStore::open(&path, &domain()).unwrap());
        assert_eq!(fs::read(&path).unwrap(), original);
    }

    #[test]
    fn bare_state_filename_uses_current_directory() {
        assert_eq!(parent_directory(Path::new("solver.json")), Path::new("."));
    }
}
