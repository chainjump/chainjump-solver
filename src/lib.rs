//! Deployment-candidate host-side implementation for the Chainjump solver.

#![forbid(unsafe_code)]

pub mod config;
pub mod ethereum;
pub mod monero;
pub mod preflight;
pub mod pricing;
pub mod rpc;
pub mod state;
pub mod workflow;

#[cfg(feature = "network-prover")]
pub mod prover;
#[cfg(feature = "network-prover")]
pub mod runner;

pub use config::Config;
pub use ethereum::{ChainjumpContract, LiveSwap};
pub use monero::{PreparedWitness, WitnessBuilder};
pub use preflight::{PreflightReport, preflight};
pub use state::{BondLoss, BondLossReason, PaymentPhase, SolverState, StateStore, SwapRecord};

/// Hard solver floor for the user-selected post-auction settlement window.
pub const SOLVER_MINIMUM_SETTLEMENT_WINDOW_SECONDS: u64 = 2 * 60 * 60;
/// Hard solver cap for intent difficulty relative to quorum-backed Monero difficulty.
pub const SOLVER_MAXIMUM_DIFFICULTY_MULTIPLIER: u128 = 4;
/// Quorum-observed blocks waited before sending the stored Monero transaction
/// to its deterministic propagation-only daemon.
pub const PAYMENT_REBROADCAST_DELAY_BLOCKS: u64 = 2;
/// Worst-case Monero blocks reserved after relay: the full rebroadcast delay
/// plus one further block in which the repropagated transaction can be mined.
pub const PAYMENT_PROPAGATION_RESERVE_BLOCKS: u64 = PAYMENT_REBROADCAST_DELAY_BLOCKS + 1;
/// Reviewed Chainjump protocol source consumed by this solver.
pub const CHAINJUMP_PROTOCOL_REVISION: &str = "3f32ebc2cb946c0d6ebef1dc587a6c88ad3769d1";
/// SHA-256 of the reviewed release guest ELF.
pub const CHAINJUMP_ELF_SHA256: &str =
    "83454156e181d5d7d220657a25208b1dbba8cdb82d272dbc2921aab5592cc164";
/// Parent program verification key derived from the reviewed release guest.
pub const CHAINJUMP_PROGRAM_VKEY: &str =
    "0x00185582261b3ea230df6abf45ea8465a99af45f6b20be2b8a6e93409f56df66";
/// SP1 v6.1.0 Groth16 route selector pinned by the settlement contract.
pub const SP1_GROTH16_SELECTOR: [u8; 4] = [0x43, 0x88, 0xa2, 0x1c];
/// Ethereum mainnet SP1 verifier gateway pinned by the deployment script.
pub const ETHEREUM_SP1_GATEWAY: &str = "0x397A5f7f3dBd538f23DE225B51f532c34448dA9B";
