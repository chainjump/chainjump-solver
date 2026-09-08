//! SP1 network adapter for the SP1-independent Chainjump solver core.

#![forbid(unsafe_code)]

mod operation;
pub mod program_key;
mod proof_network;
pub mod prover;

pub use chainjump_solver::{
    CHAINJUMP_CYCLE_LIMIT, CHAINJUMP_ELF_SHA256, CHAINJUMP_EVM_PROGRAM_VKEY,
    CHAINJUMP_NETWORK_VK_HASH, CHAINJUMP_PGU_LIMIT, Config, MAX_PROOF_NETWORK_URI_BYTES,
    MAX_PROOF_REQUEST_ATTEMPTS, MAX_SIGNED_PROOF_REQUEST_BYTES, PROOF_REQUEST_CLOCK_SKEW_SECONDS,
    PROOF_REQUEST_DOMAIN_BYTES, SP1_GROTH16_SELECTOR, artifacts, clients, config, ethereum, state,
    workflow,
};
pub use prover::Sp1ProofService;
