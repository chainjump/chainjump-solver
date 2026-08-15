//! Process-local serialization for the single paid-prover requester.

use tokio::sync::{Mutex, MutexGuard};

static PROVER_OPERATION: Mutex<()> = Mutex::const_new(());

pub(crate) async fn acquire_prover_operation() -> MutexGuard<'static, ()> {
    PROVER_OPERATION.lock().await
}
