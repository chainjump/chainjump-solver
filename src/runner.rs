//! One-command, state-driven solver orchestration.

use std::{path::PathBuf, time::Duration};

use anyhow::{Result, bail, ensure};
use tokio::time::sleep;

use crate::{
    Config,
    prover::advance_proof,
    state::PaymentPhase,
    workflow::{
        AuctionNotAwarded, SwapStatus, build_witness, confirm_award, confirm_payment, place_bid,
        prepare_payment, relay_payment, settle, status,
    },
};

const RETRY_DELAY: Duration = Duration::from_secs(5);

pub struct RunResult {
    pub awarded: bool,
    pub status: SwapStatus,
}

struct ArtifactPaths {
    witness: PathBuf,
    sdk_proof: PathBuf,
    evm_proof: PathBuf,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum NextAction {
    Bid,
    ConfirmAward,
    PreparePayment,
    RelayPayment,
    ConfirmPayment,
    BuildWitness,
    Prove,
    Settle,
    Complete,
    Expired,
}

/// Advance one swap from its durable phase until settlement. Re-running the
/// same command resumes from state; individual phase commands are not needed
/// during normal operation.
pub async fn run(config: &Config, swap_id: [u8; 32], bid: u64) -> Result<RunResult> {
    let artifacts = ArtifactPaths::new(config, swap_id);
    let mut last_phase = None;

    loop {
        let current = status(config, swap_id)?;
        if let Some(recorded_bid) = current.bid_xmr_amount {
            ensure!(
                recorded_bid == bid,
                "run command bid differs from the amount already stored for this swap"
            );
        }
        if last_phase != Some(current.phase) {
            eprintln!("solver phase: {:?}", current.phase);
            last_phase = Some(current.phase);
        }

        let operation = match next_action(current.phase) {
            NextAction::Bid => place_bid(config, swap_id, bid).await.map(|_| ()),
            NextAction::ConfirmAward => confirm_award(config, swap_id).await.map(|_| ()),
            NextAction::PreparePayment => prepare_payment(config, swap_id).await.map(|_| ()),
            NextAction::RelayPayment => relay_payment(config, swap_id).await.map(|_| ()),
            NextAction::ConfirmPayment => confirm_payment(config, swap_id).await.map(|_| ()),
            NextAction::BuildWitness => build_witness(config, swap_id, &artifacts.witness)
                .await
                .map(|_| ()),
            NextAction::Prove => {
                advance_proof(config, swap_id, &artifacts.sdk_proof, &artifacts.evm_proof)
                    .await
                    .map(|_| ())
            }
            NextAction::Settle => settle(config, swap_id).await.map(|_| ()),
            NextAction::Complete => {
                return Ok(RunResult {
                    awarded: true,
                    status: current,
                });
            }
            NextAction::Expired => bail!("swap expired before settlement"),
        };

        if let Err(error) = operation {
            if error.downcast_ref::<AuctionNotAwarded>().is_some() {
                return Ok(RunResult {
                    awarded: false,
                    status: status(config, swap_id)?,
                });
            }
            let phase = status(config, swap_id)?.phase;
            ensure!(
                phase != PaymentPhase::Observed,
                "solver failed before committing a bid: {error:#}"
            );
            eprintln!("solver phase {phase:?} failed: {error:#}; retrying in 5 seconds");
            sleep(RETRY_DELAY).await;
        }
    }
}

impl ArtifactPaths {
    fn new(config: &Config, swap_id: [u8; 32]) -> Self {
        let parent = config
            .storage
            .state_file
            .parent()
            .filter(|path| !path.as_os_str().is_empty())
            .unwrap_or_else(|| std::path::Path::new("."));
        let basename = hex::encode(swap_id);
        Self {
            witness: parent.join(format!("{basename}.witness")),
            sdk_proof: parent.join(format!("{basename}.proof")),
            evm_proof: parent.join(format!("{basename}.evm-proof.hex")),
        }
    }
}

const fn next_action(phase: PaymentPhase) -> NextAction {
    match phase {
        PaymentPhase::Observed | PaymentPhase::BidBroadcast => NextAction::Bid,
        PaymentPhase::BidConfirmed => NextAction::ConfirmAward,
        PaymentPhase::Awarded | PaymentPhase::PaymentPreparing => NextAction::PreparePayment,
        PaymentPhase::PaymentPrepared => NextAction::RelayPayment,
        PaymentPhase::PaymentRelayed => NextAction::ConfirmPayment,
        PaymentPhase::PaymentConfirmed => NextAction::BuildWitness,
        PaymentPhase::WitnessBuilt
        | PaymentPhase::ProofSubmitting
        | PaymentPhase::ProofRequested => NextAction::Prove,
        PaymentPhase::ProofReady | PaymentPhase::SettlementBroadcast => NextAction::Settle,
        PaymentPhase::Settled => NextAction::Complete,
        PaymentPhase::Expired => NextAction::Expired,
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::{ArtifactPaths, NextAction, next_action};
    use crate::{Config, state::PaymentPhase};

    fn config() -> Config {
        toml::from_str(include_str!("../config/example.toml")).unwrap()
    }

    #[test]
    fn every_durable_phase_maps_to_one_automatic_action() {
        assert_eq!(next_action(PaymentPhase::Observed), NextAction::Bid);
        assert_eq!(next_action(PaymentPhase::BidBroadcast), NextAction::Bid);
        assert_eq!(
            next_action(PaymentPhase::BidConfirmed),
            NextAction::ConfirmAward
        );
        assert_eq!(
            next_action(PaymentPhase::Awarded),
            NextAction::PreparePayment
        );
        assert_eq!(
            next_action(PaymentPhase::PaymentPreparing),
            NextAction::PreparePayment
        );
        assert_eq!(
            next_action(PaymentPhase::PaymentPrepared),
            NextAction::RelayPayment
        );
        assert_eq!(
            next_action(PaymentPhase::PaymentRelayed),
            NextAction::ConfirmPayment
        );
        assert_eq!(
            next_action(PaymentPhase::PaymentConfirmed),
            NextAction::BuildWitness
        );
        assert_eq!(next_action(PaymentPhase::WitnessBuilt), NextAction::Prove);
        assert_eq!(
            next_action(PaymentPhase::ProofSubmitting),
            NextAction::Prove
        );
        assert_eq!(next_action(PaymentPhase::ProofRequested), NextAction::Prove);
        assert_eq!(next_action(PaymentPhase::ProofReady), NextAction::Settle);
        assert_eq!(
            next_action(PaymentPhase::SettlementBroadcast),
            NextAction::Settle
        );
        assert_eq!(next_action(PaymentPhase::Settled), NextAction::Complete);
        assert_eq!(next_action(PaymentPhase::Expired), NextAction::Expired);
    }

    #[test]
    fn artifact_paths_are_derived_from_state_location_and_swap() {
        let config = config();
        let paths = ArtifactPaths::new(&config, [0xab; 32]);
        let name = "ab".repeat(32);
        assert_eq!(
            paths.witness,
            PathBuf::from(format!("state/{name}.witness"))
        );
        assert_eq!(
            paths.sdk_proof,
            PathBuf::from(format!("state/{name}.proof"))
        );
        assert_eq!(
            paths.evm_proof,
            PathBuf::from(format!("state/{name}.evm-proof.hex"))
        );
    }
}
