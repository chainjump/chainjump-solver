//! Transient, fair admission scheduling. Never owns signed work or wallet state.

use std::{
    collections::{BTreeMap, HashSet},
    time::Instant,
};

use alloy::primitives::B256;

use crate::ethereum::IntentCreated;

const MAXIMUM_DEFERRED_INTENTS: usize = 4_096;
type IntentPosition = (u64, [u8; 32]);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct IntentCandidate {
    pub swap_id: [u8; 32],
    pub creation_block: u64,
    pub creation_block_hash: B256,
    pub auction_end_timestamp: u64,
}

impl IntentCandidate {
    fn position(self) -> IntentPosition {
        (self.creation_block, self.swap_id)
    }
}

struct DeferredIntent {
    candidate: IntentCandidate,
    // None means that immutable terms cannot satisfy this process's policy.
    retry_after: Option<Instant>,
}

/// A bounded negative cache plus a rotating discovery cursor. A deferred
/// opportunity owns no worker slot, and even already-due retries cannot keep
/// selecting the first few logs ahead of every other open opportunity.
#[derive(Default)]
pub(crate) struct IntentAdmission {
    deferred: BTreeMap<IntentPosition, DeferredIntent>,
    cursor: Option<IntentPosition>,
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
        events.sort_unstable_by_key(|event| (event.block_number, event.swap_id));
        if let Some(cursor) = self.cursor {
            let next =
                events.partition_point(|event| (event.block_number, event.swap_id) <= cursor);
            events.rotate_left(next);
        }
        events
    }

    pub fn selected(&mut self, candidate: IntentCandidate) {
        self.cursor = Some(candidate.position());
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

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    fn candidate(index: u8) -> IntentCandidate {
        IntentCandidate {
            swap_id: [index; 32],
            creation_block: 100,
            creation_block_hash: B256::repeat_byte(0xaa),
            auction_end_timestamp: 1_061,
        }
    }

    fn event(candidate: IntentCandidate) -> IntentCreated {
        IntentCreated {
            swap_id: candidate.swap_id,
            block_number: candidate.creation_block,
            block_hash: candidate.creation_block_hash,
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
            Some((MAXIMUM_DEFERRED_INTENTS as u64, [1; 32]))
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
}
