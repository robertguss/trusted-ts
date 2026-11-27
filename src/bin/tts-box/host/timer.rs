//! Deterministic monotonic host timer wheel (`contract/boxes.md` §5, §6.3, §6.8).

use std::collections::{BTreeSet, HashMap};
use std::time::Instant;

use super::super::router::{ActorId, FrameId};

pub const MAX_TIMER_MS: u64 = 86_400_000;

pub(crate) struct ScheduleState {
    pub(crate) next_tick: u64,
    pub(crate) next_due: Instant,
    pub(crate) in_flight: bool,
}

pub struct PendingTimer {
    pub frame: FrameId,
    pub actor: ActorId,
    pub tag: String,
    pub due: Instant,
}

#[derive(Default)]
pub struct TimerWheel {
    by_id: HashMap<u64, PendingTimer>,
    order: BTreeSet<(Instant, u64)>,
    per_actor: HashMap<ActorId, usize>,
    next_id: u64,
}

impl TimerWheel {
    pub fn open_for(&self, actor: ActorId) -> usize {
        self.per_actor.get(&actor).copied().unwrap_or(0)
    }

    pub fn schedule(&mut self, frame: FrameId, actor: ActorId, tag: String, due: Instant) -> u64 {
        let id = self.next_id;
        self.next_id += 1;
        *self.per_actor.entry(actor).or_insert(0) += 1;
        self.order.insert((due, id));
        self.by_id.insert(
            id,
            PendingTimer {
                frame,
                actor,
                tag,
                due,
            },
        );
        id
    }

    pub fn next_due(&self) -> Option<Instant> {
        self.order.first().map(|(due, _)| *due)
    }

    pub fn pop_expired(&mut self, now: Instant) -> Vec<PendingTimer> {
        let mut fired = Vec::new();
        while let Some(&(due, id)) = self.order.first() {
            if due > now {
                break;
            }
            self.order.pop_first();
            if let Some(entry) = self.by_id.remove(&id) {
                self.decrement(entry.actor);
                fired.push(entry);
            }
        }
        fired
    }

    pub fn cancel_actor(&mut self, actor: ActorId) {
        let ids: Vec<(Instant, u64)> = self
            .by_id
            .iter()
            .filter_map(|(&id, entry)| (entry.actor == actor).then_some((entry.due, id)))
            .collect();
        for (due, id) in ids {
            self.order.remove(&(due, id));
            self.by_id.remove(&id);
        }
        self.per_actor.remove(&actor);
    }

    fn decrement(&mut self, actor: ActorId) {
        if let Some(count) = self.per_actor.get_mut(&actor) {
            if *count <= 1 {
                self.per_actor.remove(&actor);
            } else {
                *count -= 1;
            }
        }
    }
}
