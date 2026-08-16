//! Process-local serialization for the single paid-prover requester.

use std::time::Instant;

use tokio::sync::{Mutex, MutexGuard};

static PROVER_OPERATION: Mutex<()> = Mutex::const_new(());

pub(crate) struct ProverOperationGuard {
    acquired_at: Instant,
    _guard: MutexGuard<'static, ()>,
}

impl Drop for ProverOperationGuard {
    fn drop(&mut self) {
        tracing::debug!(
            event = "serialized_operation_released",
            operation = "sp1_requester",
            held_ms = self.acquired_at.elapsed().as_millis(),
            "released process-wide SP1 requester gate"
        );
    }
}

pub(crate) async fn acquire_prover_operation() -> ProverOperationGuard {
    let queued_at = Instant::now();
    tracing::debug!(
        event = "serialized_operation_queued",
        operation = "sp1_requester",
        "waiting for process-wide SP1 requester gate"
    );
    let guard = PROVER_OPERATION.lock().await;
    tracing::debug!(
        event = "serialized_operation_acquired",
        operation = "sp1_requester",
        queue_ms = queued_at.elapsed().as_millis(),
        "acquired process-wide SP1 requester gate"
    );
    ProverOperationGuard {
        acquired_at: Instant::now(),
        _guard: guard,
    }
}
