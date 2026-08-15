//! Interface between the solver core and a paid proof-network adapter.

use std::{future::Future, path::Path, pin::Pin};

use alloy::primitives::B256;
use anyhow::Result;

use crate::{Config, ProcessClients, StateStore};

/// Sendable future returned by a process-owned proof adapter.
pub type ProofFuture<'a, T> = Pin<Box<dyn Future<Output = Result<T>> + Send + 'a>>;

/// Complete proof functionality required by the state-driven solver.
///
/// The core deliberately knows nothing about SP1 SDK types. The production
/// adapter owns its network clients and implements these four boundaries.
pub trait ProofService: Send + Sync {
    /// Attest program registration and paid-request capacity before new risk.
    fn ensure_prebid_ready<'a>(&'a self, config: &'a Config) -> ProofFuture<'a, u128>;

    /// Refresh requester balance immediately before signing a fresh bid.
    fn requester_balance<'a>(&'a self, config: &'a Config) -> ProofFuture<'a, u128>;

    /// Submit, recover, download, and locally verify a proof for one swap.
    fn advance_proof<'a>(
        &'a self,
        config: &'a Config,
        clients: &'a ProcessClients,
        state: &'a StateStore,
        swap_id: [u8; 32],
        sdk_proof_path: &'a Path,
        evm_proof_path: &'a Path,
    ) -> ProofFuture<'a, B256>;

    /// Resolve a terminal swap's ambiguous paid-request nonce tombstone.
    fn resolve_terminal_submission<'a>(
        &'a self,
        config: &'a Config,
        clients: &'a ProcessClients,
        state: &'a StateStore,
        swap_id: [u8; 32],
    ) -> ProofFuture<'a, bool>;
}
