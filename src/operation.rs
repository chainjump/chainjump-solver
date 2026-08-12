//! Process-local serialization for irreversible network boundaries.
//!
//! Worker tasks share one signer, wallet, and prover requester. These three
//! small gates prevent duplicate or out-of-order calls within the one solver
//! process while allowing unrelated networks to make progress independently.

use tokio::sync::{Mutex, MutexGuard};

static ETHEREUM_OPERATION: Mutex<()> = Mutex::const_new(());
static MONERO_OPERATION: Mutex<()> = Mutex::const_new(());
static BID_ADMISSION: Mutex<()> = Mutex::const_new(());
#[cfg(feature = "network-prover")]
static PROVER_OPERATION: Mutex<()> = Mutex::const_new(());

pub(crate) async fn acquire_ethereum_operation() -> MutexGuard<'static, ()> {
    ETHEREUM_OPERATION.lock().await
}

pub(crate) async fn acquire_monero_operation() -> MutexGuard<'static, ()> {
    MONERO_OPERATION.lock().await
}

/// Serialize only the short fresh-exposure transition from a priced intent to
/// a durably input-backed signed bid. Long receipt, block, and proof waits do
/// not hold this gate.
pub(crate) async fn acquire_bid_admission() -> MutexGuard<'static, ()> {
    BID_ADMISSION.lock().await
}

#[cfg(feature = "network-prover")]
pub(crate) async fn acquire_prover_operation() -> MutexGuard<'static, ()> {
    PROVER_OPERATION.lock().await
}
