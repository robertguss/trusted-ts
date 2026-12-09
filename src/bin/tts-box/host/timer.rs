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

    pub(super) fn for_actor(&self, actor: ActorId) -> impl Iterator<Item = &PendingTimer> {
        self.by_id
            .values()
            .filter(move |timer| timer.actor == actor)
    }

    pub fn next_due(&self) -> Option<Instant> {
        self.order.first().map(|(due, _)| *due)
    }

    pub fn pop_expired(&mut self, now: Instant) -> Vec<PendingTimer> {
        let mut fired = Vec::new();
        while self.order.first().is_some_and(|&(due, _)| due <= now) {
            let Some((_, id)) = self.order.pop_first() else {
                break;
            };
            if let Some(entry) = self.by_id.remove(&id) {
                match self.per_actor.get_mut(&entry.actor) {
                    Some(c) if *c > 1 => *c -= 1,
                    Some(_) => {
                        self.per_actor.remove(&entry.actor);
                    }
                    None => {}
                }
                fired.push(entry);
            }
        }
        fired
    }

    pub fn cancel_actor(&mut self, actor: ActorId) {
        self.by_id.retain(|&id, entry| {
            let drop = entry.actor == actor;
            if drop {
                self.order.remove(&(entry.due, id));
            }
            !drop
        });
        self.per_actor.remove(&actor);
    }
}
