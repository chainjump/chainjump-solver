//! Deployment-candidate host-side implementation for the Chainjump solver.

#![forbid(unsafe_code)]

#[doc(hidden)]
pub mod artifacts;
pub mod clients;
#[doc(hidden)]
pub mod operation;

mod admission;
pub mod config;
pub mod ethereum;
pub mod logging;
pub mod monero;
pub mod monero_rpc;
pub mod preflight;
pub mod pricing;
pub mod proof;
mod proof_wire;
mod rebalance;
pub mod rpc;
pub mod runner;
pub mod state;
mod wallet_tls;
pub mod workflow;

pub use clients::ProcessClients;
pub use config::Config;
pub use ethereum::{ChainjumpContract, LiveSwap};
pub use monero::{PreparedWitness, WitnessBuilder};
pub use preflight::{PreflightReport, preflight};
pub use proof::ProofService;
pub use state::{
    BondLoss, BondLossReason, ExternalSettlementEvidence, PaymentPhase, SolverState, StateStore,
    SwapRecord,
};

/// Ethereum mainnet slot duration used for conservative timing budgets.
pub const ETHEREUM_BLOCK_SECONDS: u64 = 12;
/// Monero mainnet target block interval used for conservative timing budgets.
pub const MONERO_BLOCK_SECONDS: u64 = 120;
/// Trusted-daemon blocks waited before sending the stored Monero transaction
/// to the configured propagation relay daemons.
pub const PAYMENT_REBROADCAST_DELAY_BLOCKS: u64 = 2;
/// Worst-case Monero blocks reserved after relay: the full rebroadcast delay
/// plus one further block in which the repropagated transaction can be mined.
pub const PAYMENT_PROPAGATION_RESERVE_BLOCKS: u64 = PAYMENT_REBROADCAST_DELAY_BLOCKS + 1;
/// Fixed number of self-owned outputs created by one wallet maintenance
/// transaction. Monero currently limits Bulletproof transactions to 16
/// outputs, so each successful split increases inventory by 15.
pub const OUTPUT_REBALANCE_FANOUT: usize = 16;
/// Maximum number of paid SP1 submissions permitted for one committed swap.
/// Each exact signed fixed-nonce request is durable before its RPC is invoked.
pub const MAX_PROOF_REQUEST_ATTEMPTS: usize = 3;
/// Maximum accepted clock skew between the solver host and Succinct's
/// server-assigned proof-request timestamps during requester-history recovery.
pub const PROOF_REQUEST_CLOCK_SKEW_SECONDS: u64 = 15;
/// Maximum byte length of any SP1 artifact resource identifier or download URL
/// accepted from the proof network.
pub const MAX_PROOF_NETWORK_URI_BYTES: usize = 4 * 1024;
/// The auction request domain separator has one fixed protocol width.
pub const PROOF_REQUEST_DOMAIN_BYTES: usize = 32;
/// Maximum protobuf size of one exact signed SP1 request before hex encoding in
/// durable state. The fixed request with a maximum-length URI is well below it.
pub const MAX_SIGNED_PROOF_REQUEST_BYTES: usize = 8 * 1024;
/// The only EVM chain supported by this release.
pub const ETHEREUM_CHAIN_ID: u64 = 1;
/// Fixed execution-cycle ceiling for this guest release.
pub const CHAINJUMP_CYCLE_LIMIT: u64 = 8_000_000_000;
/// Fixed prover-gas ceiling for this guest release.
pub const CHAINJUMP_PGU_LIMIT: u64 = 10_000_000_000;
/// Reviewed Chainjump protocol source consumed by this solver.
pub const CHAINJUMP_PROTOCOL_REVISION: &str = env!("CHAINJUMP_PROTOCOL_REVISION");
/// SHA-256 of the reviewed release guest ELF.
pub const CHAINJUMP_ELF_SHA256: &str =
    "32c40b4af7818afbe7d4be7c95b4814ee86b816bf065179c8eb53c12c08f2ec2";
/// BN254-compressed program identifier used by the Ethereum verifier contract.
pub const CHAINJUMP_EVM_PROGRAM_VKEY: &str =
    "0x006945b62356b350b569ca073dd722f3987c09f7aa0210aceb8bf592458d0796";
/// Succinct Network program hash for the same reviewed guest. SP1 uses its
/// native eight-word digest here, distinct from the BN254-compressed EVM vkey.
pub const CHAINJUMP_NETWORK_VK_HASH: &str =
    "0x34a2db1155acd42d2d3940e75d722f3943e04fbd280842b35717eb24458d0796";
/// SP1 v6.1.0 Groth16 route selector pinned by the settlement contract.
pub const SP1_GROTH16_SELECTOR: [u8; 4] = [0x43, 0x88, 0xa2, 0x1c];
/// Ethereum mainnet SP1 verifier gateway pinned by the deployment script.
pub const ETHEREUM_SP1_GATEWAY: &str = "0x397A5f7f3dBd538f23DE225B51f532c34448dA9B";
