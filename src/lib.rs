//! Deployment-candidate host-side implementation for the Chainjump solver.

#![forbid(unsafe_code)]

mod artifacts;
pub mod clients;
mod operation;
#[cfg(feature = "network-prover")]
mod proof_network;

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

pub use clients::ProcessClients;
pub use config::Config;
pub use ethereum::{ChainjumpContract, LiveSwap};
pub use monero::{PreparedWitness, WitnessBuilder};
pub use preflight::{PreflightReport, preflight};
pub use state::{
    BondLoss, BondLossReason, ExternalSettlementEvidence, PaymentPhase, SolverState, StateStore,
    SwapRecord,
};

/// Ethereum mainnet slot duration used for conservative timing budgets.
pub const ETHEREUM_BLOCK_SECONDS: u64 = 12;
/// Monero mainnet target block interval used for conservative timing budgets.
pub const MONERO_BLOCK_SECONDS: u64 = 120;
/// Trusted-daemon blocks waited before sending the stored Monero transaction
/// to the configured propagation-only relay daemons.
pub const PAYMENT_REBROADCAST_DELAY_BLOCKS: u64 = 2;
/// Worst-case Monero blocks reserved after relay: the full rebroadcast delay
/// plus one further block in which the repropagated transaction can be mined.
pub const PAYMENT_PROPAGATION_RESERVE_BLOCKS: u64 = PAYMENT_REBROADCAST_DELAY_BLOCKS + 1;
/// Maximum number of paid SP1 submissions permitted for one committed swap.
/// Each exact signed fixed-nonce request is durable before its RPC is invoked.
pub const MAX_PROOF_REQUEST_ATTEMPTS: usize = 3;
/// Maximum accepted clock skew between the solver host and Succinct's
/// server-assigned proof-request timestamps during requester-history recovery.
pub(crate) const PROOF_REQUEST_CLOCK_SKEW_SECONDS: u64 = 15;
/// Maximum byte length of any SP1 artifact resource identifier or download URL
/// accepted from the proof network.
pub(crate) const MAX_PROOF_NETWORK_URI_BYTES: usize = 4 * 1024;
/// The auction request domain separator has one fixed protocol width.
#[cfg(feature = "network-prover")]
pub(crate) const PROOF_REQUEST_DOMAIN_BYTES: usize = 32;
/// Maximum protobuf size of one exact signed SP1 request before hex encoding in
/// durable state. The fixed request with a maximum-length URI is well below it.
pub(crate) const MAX_SIGNED_PROOF_REQUEST_BYTES: usize = 8 * 1024;
/// The only EVM chain supported by this release.
pub const ETHEREUM_CHAIN_ID: u64 = 1;
/// Fixed execution-cycle ceiling for this guest release.
pub const CHAINJUMP_CYCLE_LIMIT: u64 = 6_500_000_000;
/// Fixed prover-gas ceiling for this guest release.
pub const CHAINJUMP_PGU_LIMIT: u64 = 8_000_000_000;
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
