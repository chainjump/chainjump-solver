//! Transient, fair admission scheduling. Never owns signed work or wallet state.

use std::{
    cmp::Reverse,
    collections::{BTreeMap, HashSet, VecDeque},
    sync::{Arc, Mutex},
    time::Instant,
};

use alloy::primitives::{B256, U256};
use tokio::sync::Notify;

use crate::{
    ethereum::IntentCreated,
    operation::{OperationGuard, acquire_bid_admission},
};

const MAXIMUM_DEFERRED_INTENTS: usize = 4_096;
type IntentPosition = (u64, [u8; 32]);
type IntentPriority = (u64, Reverse<U256>, [u8; 32]);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct IntentCandidate {
    pub swap_id: [u8; 32],
    pub creation_block: u64,
    pub creation_block_hash: B256,
    pub eth_principal: U256,
    pub auction_end_timestamp: u64,
}

impl IntentCandidate {
    fn position(self) -> IntentPosition {
        (self.creation_block, self.swap_id)
    }

    fn priority(self) -> IntentPriority {
        (
            self.creation_block,
            Reverse(self.eth_principal),
            self.swap_id,
        )
    }
}

struct DeferredIntent {
    candidate: IntentCandidate,
    // None means policy rejects this candidate for the remaining auction,
    // including undersize even if market prices subsequently improve.
    retry_after: Option<Instant>,
}

/// A bounded negative cache plus a rotating discovery cursor. A deferred
/// opportunity owns no worker slot, and even already-due retries cannot keep
/// selecting the first few logs ahead of every other open opportunity.
#[derive(Default)]
pub(crate) struct IntentAdmission {
    deferred: BTreeMap<IntentPosition, DeferredIntent>,
    cursor: Option<IntentCandidate>,
}

impl IntentAdmission {
    pub fn prune(&mut self, chain_timestamp: u64) {
        self.deferred
            .retain(|_, entry| entry.candidate.auction_end_timestamp > chain_timestamp);
    }

    pub fn eligible_events(
        &self,
        mut events: Vec<IntentCreated>,
        known: &HashSet<[u8; 32]>,
        running: &HashSet<[u8; 32]>,
        now: Instant,
    ) -> Vec<IntentCreated> {
        events.retain(|event| {
            if known.contains(&event.swap_id) || running.contains(&event.swap_id) {
                return false;
            }
            match self.deferred.get(&(event.block_number, event.swap_id)) {
                Some(entry) if entry.candidate.creation_block_hash == event.block_hash => entry
                    .retry_after
                    .is_some_and(|retry_after| now >= retry_after),
                // A replacement creation block is a new observation, even if
                // it reuses the contract counter and hence the same swap ID.
                _ => true,
            }
        });
        let priority = |event: &IntentCreated| {
            (
                event.block_number,
                Reverse(event.eth_principal),
                event.swap_id,
            )
        };
        events.sort_unstable_by_key(priority);
        if let Some(cursor) = self.cursor
            && !events.iter().any(|event| {
                event.block_number == cursor.creation_block
                    && event.block_hash != cursor.creation_block_hash
            })
        {
            // Rotate in the same order as the sort. Due retries finish their
            // pass before wrapping back to previously attempted large intents.
            let next = events.partition_point(|event| priority(event) <= cursor.priority());
            events.rotate_left(next);
        }
        events
    }

    pub fn selected(&mut self, candidate: IntentCandidate) {
        self.cursor = Some(candidate);
        self.deferred.remove(&candidate.position());
    }

    pub fn defer(&mut self, candidate: IntentCandidate, retry_after: Option<Instant>) {
        let position = candidate.position();
        if self.deferred.len() == MAXIMUM_DEFERRED_INTENTS && !self.deferred.contains_key(&position)
        {
            // Eviction permits revalidation, never signing or loss of durable
            // work. The cursor still provides fairness under cache pressure.
            self.deferred.pop_first();
        }
        self.deferred.insert(
            position,
            DeferredIntent {
                candidate,
                retry_after,
            },
        );
    }
}

/// Register candidates in discovery order, before their concurrent preflights
/// can race. Only fresh reservation/signing uses this queue; durable recovery
/// and receipt/proof waits never occupy it. The runner's slot limit bounds it.
#[derive(Clone, Default)]
pub(crate) struct BidAdmissionQueue {
    pending: Arc<Mutex<VecDeque<Arc<Notify>>>>,
}

impl BidAdmissionQueue {
    pub fn enqueue(&self) -> BidAdmissionTicket {
        let turn = Arc::new(Notify::new());
        self.pending
            .lock()
            .expect("bid admission queue poisoned")
            .push_back(Arc::clone(&turn));
        BidAdmissionTicket {
            queue: self.clone(),
            turn,
        }
    }
}

pub(crate) struct BidAdmissionTicket {
    queue: BidAdmissionQueue,
    turn: Arc<Notify>,
}

pub(crate) struct OrderedBidAdmission {
    // Release the operation gate before notifying the next candidate.
    _operation: OperationGuard,
    _ticket: BidAdmissionTicket,
}

impl BidAdmissionTicket {
    pub async fn acquire(self) -> OrderedBidAdmission {
        loop {
            if self
                .queue
                .pending
                .lock()
                .expect("bid admission queue poisoned")
                .front()
                .is_some_and(|turn| Arc::ptr_eq(turn, &self.turn))
            {
                break;
            }
            // There is one waiter per ticket. notify_one retains a permit if
            // its predecessor exits between the front check and this await.
            self.turn.notified().await;
        }
        OrderedBidAdmission {
            _operation: acquire_bid_admission().await,
            _ticket: self,
        }
    }
}

impl Drop for BidAdmissionTicket {
    fn drop(&mut self) {
        let mut pending = self
            .queue
            .pending
            .lock()
            .expect("bid admission queue poisoned");
        let index = pending
            .iter()
            .position(|turn| Arc::ptr_eq(turn, &self.turn))
            .expect("bid admission ticket disappeared");
        pending.remove(index);
        if index == 0
            && let Some(next) = pending.front()
        {
            next.notify_one();
        }
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    fn candidate(index: u8) -> IntentCandidate {
        IntentCandidate {
            swap_id: [index; 32],
            creation_block: 100,
            creation_block_hash: B256::repeat_byte(0xaa),
            eth_principal: U256::from(1),
            auction_end_timestamp: 1_061,
        }
    }

    fn event(candidate: IntentCandidate) -> IntentCreated {
        IntentCreated {
            swap_id: candidate.swap_id,
            block_number: candidate.creation_block,
            block_hash: candidate.creation_block_hash,
            eth_principal: candidate.eth_principal,
            auction_end_timestamp: candidate.auction_end_timestamp,
        }
    }

    fn eligible(
        admission: &IntentAdmission,
        candidates: &[IntentCandidate],
        running: &HashSet<[u8; 32]>,
        now: Instant,
        maximum: usize,
    ) -> Vec<[u8; 32]> {
        admission
            .eligible_events(
                candidates.iter().copied().map(event).collect(),
                &HashSet::new(),
                running,
                now,
            )
            .into_iter()
            .take(maximum)
            .map(|event| event.swap_id)
            .collect()
    }

    #[test]
    fn running_transient_intents_are_excluded_before_the_batch_limit() {
        let candidates = [candidate(1), candidate(2), candidate(3), candidate(4)];
        let running = HashSet::from([candidates[0].swap_id, candidates[1].swap_id]);
        assert_eq!(
            eligible(
                &IntentAdmission::default(),
                &candidates,
                &running,
                Instant::now(),
                2
            ),
            vec![candidates[2].swap_id, candidates[3].swap_id]
        );
    }

    #[test]
    fn durable_records_remain_excluded_independently_of_running_workers() {
        let events = (1..=3).map(candidate).map(event).collect();
        let known = HashSet::from([[1; 32]]);
        let running = HashSet::from([[2; 32]]);
        let selected =
            IntentAdmission::default().eligible_events(events, &known, &running, Instant::now());
        assert_eq!(selected, vec![event(candidate(3))]);
    }

    #[test]
    fn same_block_value_priority_precedes_the_limit_and_keeps_deterministic_ties() {
        let candidates = [
            (1, U256::from(2)),
            (2, U256::from(500)),
            (3, U256::MAX),
            (4, U256::from(500)),
        ]
        .map(|(index, eth_principal)| IntentCandidate {
            eth_principal,
            ..candidate(index)
        });
        assert_eq!(
            eligible(
                &IntentAdmission::default(),
                &candidates,
                &HashSet::new(),
                Instant::now(),
                3
            ),
            vec![[3; 32], [2; 32], [4; 32]]
        );
        assert_eq!(
            eligible(
                &IntentAdmission::default(),
                &candidates,
                &HashSet::from([[3; 32]]),
                Instant::now(),
                2
            ),
            vec![[2; 32], [4; 32]]
        );
    }

    #[test]
    fn value_priority_does_not_reorder_different_creation_blocks() {
        let candidates = [
            IntentCandidate {
                creation_block: 101,
                eth_principal: U256::MAX,
                ..candidate(1)
            },
            candidate(2),
        ];
        assert_eq!(
            eligible(
                &IntentAdmission::default(),
                &candidates,
                &HashSet::new(),
                Instant::now(),
                2
            ),
            vec![[2; 32], [1; 32]]
        );
    }

    #[test]
    fn large_due_retries_do_not_restart_the_value_order_before_the_pass_finishes() {
        let candidates =
            [(1, 1), (2, 2), (3, 1_000), (4, 500)].map(|(index, value)| IntentCandidate {
                eth_principal: U256::from(value),
                ..candidate(index)
            });
        let now = Instant::now();
        let mut admission = IntentAdmission::default();
        for expected in [[3, 4], [2, 1], [3, 4]] {
            let selected = eligible(&admission, &candidates, &HashSet::new(), now, 2);
            assert_eq!(selected, expected.map(|index| [index; 32]));
            for id in selected {
                let candidate = *candidates
                    .iter()
                    .find(|candidate| candidate.swap_id == id)
                    .unwrap();
                admission.selected(candidate);
                admission.defer(candidate, Some(now));
            }
        }
    }

    #[test]
    fn a_replacement_creation_block_restarts_value_order_instead_of_using_the_old_cursor() {
        let high = IntentCandidate {
            eth_principal: U256::from(100),
            ..candidate(1)
        };
        let low = candidate(2);
        let mut admission = IntentAdmission::default();
        admission.selected(high);
        admission.defer(high, None);
        let replacement = [high, low].map(|candidate| IntentCandidate {
            creation_block_hash: B256::repeat_byte(0xbb),
            ..candidate
        });
        assert_eq!(
            eligible(&admission, &replacement, &HashSet::new(), Instant::now(), 2),
            vec![high.swap_id, low.swap_id]
        );
    }

    #[test]
    fn four_rejected_intents_do_not_hide_a_later_viable_candidate() {
        let mut admission = IntentAdmission::default();
        for rejected in (1..=4).map(candidate) {
            admission.selected(rejected);
            admission.defer(rejected, None);
        }
        assert_eq!(
            eligible(
                &admission,
                &(1..=5).map(candidate).collect::<Vec<_>>(),
                &HashSet::new(),
                Instant::now(),
                4
            ),
            vec![[5; 32]]
        );
    }

    #[test]
    fn temporary_rejections_retry_at_the_cooldown_boundary() {
        let now = Instant::now();
        let due = now + Duration::from_secs(5);
        let mut admission = IntentAdmission::default();
        admission.defer(candidate(1), Some(due));
        let candidates = [candidate(1), candidate(2)];
        assert_eq!(
            eligible(&admission, &candidates, &HashSet::new(), now, 4),
            vec![[2; 32]]
        );
        assert_eq!(
            eligible(&admission, &candidates, &HashSet::new(), due, 4),
            vec![[1; 32], [2; 32]]
        );
    }

    #[test]
    fn due_retries_rotate_instead_of_repeatedly_consuming_the_first_batch() {
        let now = Instant::now();
        let mut admission = IntentAdmission::default();
        let candidates = (1..=6).map(candidate).collect::<Vec<_>>();
        for expected in [[1, 2], [3, 4], [5, 6], [1, 2]] {
            let selected = eligible(&admission, &candidates, &HashSet::new(), now, 2);
            assert_eq!(selected, expected.map(|index| [index; 32]));
            for id in selected {
                let candidate = candidates
                    .iter()
                    .find(|candidate| candidate.swap_id == id)
                    .unwrap();
                admission.selected(*candidate);
                // Even an already-due retry must not monopolize the next scan.
                admission.defer(*candidate, Some(now));
            }
        }
    }

    #[test]
    fn rejected_observations_expire_and_never_apply_to_a_replacement_block() {
        let mut admission = IntentAdmission::default();
        let original = candidate(1);
        admission.defer(original, None);
        admission.prune(original.auction_end_timestamp - 1);
        assert!(eligible(&admission, &[original], &HashSet::new(), Instant::now(), 1).is_empty());
        let replacement = IntentCandidate {
            creation_block_hash: B256::repeat_byte(0xbb),
            ..original
        };
        assert_eq!(
            eligible(
                &admission,
                &[replacement],
                &HashSet::new(),
                Instant::now(),
                1
            ),
            vec![original.swap_id]
        );
        admission.prune(original.auction_end_timestamp);
        assert!(admission.deferred.is_empty());
    }

    #[test]
    fn rejected_intent_cache_is_bounded_and_eviction_preserves_rotation() {
        let mut admission = IntentAdmission::default();
        for block in 0..=MAXIMUM_DEFERRED_INTENTS {
            let candidate = IntentCandidate {
                creation_block: block as u64,
                ..candidate(1)
            };
            admission.selected(candidate);
            admission.defer(candidate, None);
        }
        assert_eq!(admission.deferred.len(), MAXIMUM_DEFERRED_INTENTS);
        assert!(!admission.deferred.contains_key(&(0, [1; 32])));
        assert_eq!(
            admission.cursor,
            Some(IntentCandidate {
                creation_block: MAXIMUM_DEFERRED_INTENTS as u64,
                ..candidate(1)
            })
        );
    }

    #[test]
    fn restart_discards_only_transient_admission_bookkeeping() {
        let mut admission = IntentAdmission::default();
        admission.selected(candidate(1));
        admission.defer(candidate(1), None);
        let restarted = IntentAdmission::default();
        assert_eq!(
            eligible(
                &restarted,
                &[candidate(1)],
                &HashSet::new(),
                Instant::now(),
                1
            ),
            vec![[1; 32]]
        );
    }

    #[tokio::test]
    async fn faster_lower_priority_preflight_cannot_acquire_the_resource_gate_first() {
        let queue = BidAdmissionQueue::default();
        let high = queue.enqueue();
        let low = queue.enqueue();
        let mut low = Box::pin(low.acquire());
        assert!(
            tokio::time::timeout(Duration::from_millis(10), &mut low)
                .await
                .is_err()
        );
        let high = tokio::time::timeout(Duration::from_secs(1), high.acquire())
            .await
            .unwrap();
        assert!(
            tokio::time::timeout(Duration::from_millis(10), &mut low)
                .await
                .is_err()
        );
        drop(high);
        drop(
            tokio::time::timeout(Duration::from_secs(1), low)
                .await
                .unwrap(),
        );
        assert!(queue.pending.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn rejecting_a_middle_candidate_does_not_let_later_candidates_jump_the_head() {
        let queue = BidAdmissionQueue::default();
        let high = queue.enqueue();
        let rejected = queue.enqueue();
        let low = queue.enqueue();
        drop(rejected);
        let mut low = Box::pin(low.acquire());
        assert!(
            tokio::time::timeout(Duration::from_millis(10), &mut low)
                .await
                .is_err()
        );
        drop(high);
        drop(
            tokio::time::timeout(Duration::from_secs(1), low)
                .await
                .unwrap(),
        );
        assert!(queue.pending.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn cancelling_a_waiting_candidate_removes_only_its_own_ticket() {
        let queue = BidAdmissionQueue::default();
        let high = queue.enqueue();
        let middle = queue.enqueue();
        let low = queue.enqueue();
        let mut middle = Box::pin(middle.acquire());
        assert!(
            tokio::time::timeout(Duration::from_millis(10), &mut middle)
                .await
                .is_err()
        );
        drop(middle);
        assert_eq!(queue.pending.lock().unwrap().len(), 2);
        drop(high);
        drop(
            tokio::time::timeout(Duration::from_secs(1), low.acquire())
                .await
                .unwrap(),
        );
        assert!(queue.pending.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn releasing_the_admission_guard_allows_progress_before_the_worker_exits() {
        let queue = BidAdmissionQueue::default();
        let first = queue.enqueue();
        let second = queue.enqueue();
        let (released, release_observed) = tokio::sync::oneshot::channel();
        let first_worker = tokio::spawn(async move {
            let guard = first.acquire().await;
            // The production workflow drops this guard after broadcast
            // acknowledgement, before waiting for the canonical receipt.
            drop(guard);
            released.send(()).unwrap();
            std::future::pending::<()>().await;
        });
        release_observed.await.unwrap();
        drop(
            tokio::time::timeout(Duration::from_secs(1), second.acquire())
                .await
                .unwrap(),
        );
        assert!(!first_worker.is_finished());
        first_worker.abort();
        assert!(first_worker.await.unwrap_err().is_cancelled());
        assert!(queue.pending.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn cancelling_the_current_candidate_releases_both_the_gate_and_queue() {
        let queue = BidAdmissionQueue::default();
        let first = queue.enqueue();
        let second = queue.enqueue();
        let (entered, entered_observed) = tokio::sync::oneshot::channel();
        let worker = tokio::spawn(async move {
            let _guard = first.acquire().await;
            entered.send(()).unwrap();
            std::future::pending::<()>().await;
        });
        entered_observed.await.unwrap();
        worker.abort();
        assert!(worker.await.unwrap_err().is_cancelled());
        drop(
            tokio::time::timeout(Duration::from_secs(1), second.acquire())
                .await
                .unwrap(),
        );
        assert!(queue.pending.lock().unwrap().is_empty());
    }
}
