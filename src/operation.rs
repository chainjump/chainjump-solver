//! Process-local serialization for irreversible network boundaries.
//!
//! Worker tasks share one signer and wallet. These gates prevent duplicate or
//! out-of-order calls within the one solver process while allowing unrelated
//! networks to make progress independently. The SP1 adapter owns its separate
//! requester gate.

use std::time::Instant;

use tokio::sync::{Mutex, MutexGuard};

static ETHEREUM_OPERATION: Mutex<()> = Mutex::const_new(());
static MONERO_OPERATION: Mutex<()> = Mutex::const_new(());
static BID_ADMISSION: Mutex<()> = Mutex::const_new(());

pub struct OperationGuard {
    name: &'static str,
    acquired_at: Instant,
    _guard: MutexGuard<'static, ()>,
}

impl Drop for OperationGuard {
    fn drop(&mut self) {
        tracing::debug!(
            event = "serialized_operation_released",
            operation = self.name,
            held_ms = self.acquired_at.elapsed().as_millis(),
            "released process-wide serialized operation gate"
        );
    }
}

async fn acquire(name: &'static str, gate: &'static Mutex<()>) -> OperationGuard {
    let queued_at = Instant::now();
    tracing::debug!(
        event = "serialized_operation_queued",
        operation = name,
        "waiting for process-wide serialized operation gate"
    );
    let guard = gate.lock().await;
    tracing::debug!(
        event = "serialized_operation_acquired",
        operation = name,
        queue_ms = queued_at.elapsed().as_millis(),
        "acquired process-wide serialized operation gate"
    );
    OperationGuard {
        name,
        acquired_at: Instant::now(),
        _guard: guard,
    }
}

#[doc(hidden)]
pub async fn acquire_ethereum_operation() -> OperationGuard {
    acquire("ethereum_signer", &ETHEREUM_OPERATION).await
}

pub(crate) async fn acquire_monero_operation() -> OperationGuard {
    acquire("monero_wallet", &MONERO_OPERATION).await
}

/// Serialize only the short fresh-exposure transition from a priced intent to
/// a durably input-backed signed bid. The creation-successor wait can retain
/// it, but receipt and proof waits do not. Fresh-candidate priority is applied
/// before acquiring this operation gate.
pub(crate) async fn acquire_bid_admission() -> OperationGuard {
    acquire("bid_admission", &BID_ADMISSION).await
}
