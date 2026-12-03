//! Actor topology, on-demand pool instances, and bounded multi-hop peer call frames (`contract/boxes.md` §5, §6.3, §6.6).

use std::collections::{HashMap, VecDeque, hash_map::Entry};

use super::config::{Manifest, PeerGrant};

pub const MAX_PEER_DEPTH: u8 = 16;

pub type ActorId = usize;
pub type FrameId = u64;

#[derive(Clone)]
pub enum Origin {
    Caller(u64),
    Listen {
        conn_id: u64,
    },
    McpHttp {
        conn_id: u64,
        rpc_id: String,
        session_id: Option<String>,
    },
    Schedule(usize),
    Recovered,
    Peer {
        parent: FrameId,
        tag: String,
    },
}

pub struct Frame {
    pub origin: Origin,
    pub actor: ActorId,
    pub depth: u8,
    pub workflow_id: u64,
    pub traceparent: Option<String>,
}

#[derive(Clone, Copy)]
enum ActorKind {
    Static(usize),
    Pool(usize),
}

enum ActorState {
    Spawning { queued: Vec<(FrameId, String)> },
    Live,
    Stopped,
    Ended,
}

struct Actor {
    name: String,
    kind: ActorKind,
    state: ActorState,
    open_peers: usize,
    occupied: bool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum PeerReadiness {
    Live,
    Spawning,
    Busy,
    Ended,
}

pub enum TargetSpec {
    Static(usize),
    Pool { pool: usize, full_name: String },
}

pub struct Router {
    actors: Vec<Actor>,
    free_actors: Vec<ActorId>,
    by_name: HashMap<String, ActorId>,
    frames: HashMap<FrameId, Frame>,
    active_actor_frame: HashMap<ActorId, FrameId>,
    actor_wait_q: HashMap<ActorId, VecDeque<(FrameId, String)>>,
    next_frame: FrameId,
}

pub fn valid_pool_key(key: &str) -> bool {
    (1..=128).contains(&key.len()) && key.bytes().all(|b| (0x21..=0x7E).contains(&b))
}

impl Router {
    pub fn new(manifest: &Manifest) -> Self {
        let mut actors = Vec::with_capacity(manifest.processes.len());
        let mut by_name = HashMap::with_capacity(manifest.processes.len());
        for (idx, proc_def) in manifest.processes.iter().enumerate() {
            actors.push(Actor {
                name: proc_def.name.clone(),
                kind: ActorKind::Static(idx),
                state: ActorState::Live,
                open_peers: 0,
                occupied: true,
            });
            by_name.insert(proc_def.name.clone(), idx);
        }
        Router {
            actors,
            free_actors: Vec::new(),
            by_name,
            frames: HashMap::new(),
            active_actor_frame: HashMap::new(),
            actor_wait_q: HashMap::new(),
            next_frame: 1,
        }
    }

    pub fn lookup_static(&self, name: &str) -> Option<ActorId> {
        let &id = self.by_name.get(name)?;
        matches!(self.actors[id].kind, ActorKind::Static(_)).then_some(id)
    }

    pub fn lookup_any(&self, name: &str) -> Option<ActorId> {
        self.by_name.get(name).copied()
    }

    pub(crate) fn actor_name(&self, actor: ActorId) -> &str {
        &self.actors[actor].name
    }

    pub(crate) fn is_live(&self, actor: ActorId) -> bool {
        matches!(self.actors[actor].state, ActorState::Live)
    }

    pub(crate) fn is_stopped(&self, actor: ActorId) -> bool {
        matches!(self.actors[actor].state, ActorState::Stopped)
    }

    pub(crate) fn is_ended_or_stopped(&self, actor: ActorId) -> bool {
        matches!(
            self.actors[actor].state,
            ActorState::Stopped | ActorState::Ended
        )
    }

    pub(crate) fn is_pool(&self, actor: ActorId) -> bool {
        matches!(self.actors[actor].kind, ActorKind::Pool(_))
    }

    pub(crate) fn is_occupied(&self, actor: ActorId) -> bool {
        self.actors[actor].occupied
    }

    pub(crate) fn mark_live(&mut self, actor: ActorId) {
        self.actors[actor].state = ActorState::Live;
    }

    pub(crate) fn mark_ended(&mut self, actor: ActorId) {
        self.actors[actor].state = ActorState::Ended;
    }

    pub(crate) fn stop_or_reclaim(&mut self, actor: ActorId) {
        match self.actors[actor].kind {
            ActorKind::Static(_) => self.actors[actor].state = ActorState::Stopped,
            ActorKind::Pool(_) => self.reclaim_pool_actor(actor),
        }
    }

    pub(crate) fn peer_readiness(&self, target: ActorId, max_waiting: usize) -> PeerReadiness {
        if self.actors[target].open_peers >= max_waiting
            || (self.active_actor_frame.contains_key(&target) && !self.admit_external(max_waiting))
        {
            return PeerReadiness::Busy;
        }
        match &self.actors[target].state {
            ActorState::Live => PeerReadiness::Live,
            ActorState::Spawning { .. } => PeerReadiness::Spawning,
            ActorState::Stopped | ActorState::Ended => PeerReadiness::Ended,
        }
    }

    pub(crate) fn enqueue_spawning(&mut self, actor: ActorId, frame: FrameId, envelope: String) {
        if let ActorState::Spawning { queued } = &mut self.actors[actor].state {
            queued.push((frame, envelope));
        }
    }

    pub(crate) fn finish_spawning(&mut self, actor: ActorId) -> Vec<(FrameId, String)> {
        match std::mem::replace(&mut self.actors[actor].state, ActorState::Live) {
            ActorState::Spawning { queued } => queued,
            _ => Vec::new(),
        }
    }

    pub(crate) fn live_idle_actors(&self) -> Vec<(ActorId, String)> {
        self.actors
            .iter()
            .enumerate()
            .filter(|&(id, actor)| {
                actor.occupied
                    && matches!(actor.state, ActorState::Live)
                    && !self.actor_has_inflight_frames(id)
            })
            .map(|(id, actor)| (id, actor.name.clone()))
            .collect()
    }

    pub(crate) fn live_busy_actors(&self) -> Vec<(ActorId, String)> {
        self.actors
            .iter()
            .enumerate()
            .filter(|&(id, actor)| {
                actor.occupied
                    && matches!(actor.state, ActorState::Live)
                    && self.actor_has_inflight_frames(id)
            })
            .map(|(id, actor)| (id, actor.name.clone()))
            .collect()
    }

    pub fn actor_boxes<'m>(&self, manifest: &'m Manifest, actor: ActorId) -> &'m [usize] {
        match self.actors[actor].kind {
            ActorKind::Static(idx) => &manifest.processes[idx].boxes,
            ActorKind::Pool(_) => &[],
        }
    }

    pub fn actor_http<'m>(&self, manifest: &'m Manifest, actor: ActorId) -> &'m [usize] {
        match self.actors[actor].kind {
            ActorKind::Static(idx) => &manifest.processes[idx].http,
            ActorKind::Pool(idx) => &manifest.pools[idx].http,
        }
    }

    pub fn actor_kv<'m>(&self, manifest: &'m Manifest, actor: ActorId) -> &'m [usize] {
        match self.actors[actor].kind {
            ActorKind::Static(idx) => &manifest.processes[idx].kv,
            ActorKind::Pool(idx) => &manifest.pools[idx].kv,
        }
    }

    pub fn actor_crypto<'m>(&self, manifest: &'m Manifest, actor: ActorId) -> &'m [usize] {
        match self.actors[actor].kind {
            ActorKind::Static(idx) => &manifest.processes[idx].crypto,
            ActorKind::Pool(idx) => &manifest.pools[idx].crypto,
        }
    }

    pub fn actor_peers<'m>(&self, manifest: &'m Manifest, actor: ActorId) -> &'m [PeerGrant] {
        match self.actors[actor].kind {
            ActorKind::Static(idx) => &manifest.processes[idx].peers,
            ActorKind::Pool(idx) => &manifest.pools[idx].peers,
        }
    }

    pub fn actor_timer(&self, manifest: &Manifest, actor: ActorId) -> bool {
        match self.actors[actor].kind {
            ActorKind::Static(idx) => manifest.processes[idx].timer,
            ActorKind::Pool(idx) => manifest.pools[idx].timer,
        }
    }

    pub fn actor_kind_and_cap(&self, manifest: &Manifest, actor: ActorId) -> (String, Option<u64>) {
        match self.actors[actor].kind {
            ActorKind::Static(idx) => {
                let file = manifest.processes[idx]
                    .program
                    .file_name()
                    .unwrap()
                    .to_string_lossy();
                let kind = file.strip_suffix(".ts").unwrap_or(&file).to_string();
                (kind, None)
            }
            ActorKind::Pool(idx) => {
                let pool = &manifest.pools[idx];
                (pool.kind.clone(), pool.cap)
            }
        }
    }

    pub fn actor_has_other_frames(&self, actor: ActorId, except: FrameId) -> bool {
        self.frames
            .iter()
            .any(|(&id, f)| id != except && f.actor == actor)
    }

    pub(crate) fn actor_has_inflight_frames(&self, actor: ActorId) -> bool {
        self.active_actor_frame.contains_key(&actor)
            || (!self.actor_wait_q.contains_key(&actor)
                && self.frames.values().any(|f| f.actor == actor))
    }

    pub fn resolve_peer_target(
        &self,
        manifest: &Manifest,
        sender: ActorId,
        to: &str,
    ) -> Option<TargetSpec> {
        let grants = self.actor_peers(manifest, sender);
        if let Some((pool_name, key)) = to.split_once(':') {
            if !valid_pool_key(key) {
                return None;
            }
            grants.iter().find_map(|g| match *g {
                PeerGrant::Pool(pool) if manifest.pools[pool].name == pool_name => {
                    Some(TargetSpec::Pool {
                        pool,
                        full_name: to.to_string(),
                    })
                }
                _ => None,
            })
        } else {
            grants.iter().find_map(|g| match *g {
                PeerGrant::Static(idx) if manifest.processes[idx].name == to => {
                    Some(TargetSpec::Static(idx))
                }
                _ => None,
            })
        }
    }

    pub fn allocate_pool_actor(&mut self, pool: usize, full_name: String) -> ActorId {
        let entry = Actor {
            name: full_name.clone(),
            kind: ActorKind::Pool(pool),
            state: ActorState::Spawning { queued: Vec::new() },
            open_peers: 0,
            occupied: true,
        };
        let id = if let Some(slot) = self.free_actors.pop() {
            self.actors[slot] = entry;
            slot
        } else {
            let slot = self.actors.len();
            self.actors.push(entry);
            slot
        };
        self.by_name.insert(full_name, id);
        id
    }

    pub fn reclaim_pool_actor(&mut self, actor: ActorId) {
        if let ActorKind::Pool(_) = self.actors[actor].kind
            && self.actors[actor].occupied
        {
            let name = std::mem::take(&mut self.actors[actor].name);
            self.by_name.remove(&name);
            self.actors[actor].state = ActorState::Stopped;
            self.actors[actor].open_peers = 0;
            self.actors[actor].occupied = false;
            self.free_actors.push(actor);
        }
    }

    pub fn open_caller_frame(&mut self, caller: u64, actor: ActorId, workflow_id: u64) -> FrameId {
        self.alloc_root_frame(Origin::Caller(caller), actor, workflow_id, None)
    }

    fn alloc_root_frame(
        &mut self,
        origin: Origin,
        actor: ActorId,
        workflow_id: u64,
        traceparent: Option<String>,
    ) -> FrameId {
        let id = self.next_frame;
        self.next_frame += 1;
        self.frames.insert(
            id,
            Frame {
                origin,
                actor,
                depth: 0,
                workflow_id,
                traceparent,
            },
        );
        id
    }

    pub fn open_listen_frame(
        &mut self,
        conn_id: u64,
        actor: ActorId,
        workflow_id: u64,
        traceparent: Option<String>,
    ) -> FrameId {
        self.alloc_root_frame(Origin::Listen { conn_id }, actor, workflow_id, traceparent)
    }

    pub(crate) fn open_mcp_http_frame(
        &mut self,
        conn_id: u64,
        rpc_id: String,
        session_id: Option<String>,
        actor: ActorId,
        workflow_id: u64,
        traceparent: Option<String>,
    ) -> FrameId {
        let origin = Origin::McpHttp {
            conn_id,
            rpc_id,
            session_id,
        };
        self.alloc_root_frame(origin, actor, workflow_id, traceparent)
    }

    pub(crate) fn open_schedule_frame(
        &mut self,
        schedule_idx: usize,
        actor: ActorId,
        workflow_id: u64,
    ) -> FrameId {
        self.alloc_root_frame(Origin::Schedule(schedule_idx), actor, workflow_id, None)
    }

    pub fn open_recovered_frame(&mut self, actor: ActorId, workflow_id: u64) -> FrameId {
        self.alloc_root_frame(Origin::Recovered, actor, workflow_id, None)
    }

    pub fn open_peer_frame(
        &mut self,
        parent: FrameId,
        tag: String,
        target: ActorId,
        depth: u8,
        workflow_id: u64,
    ) -> FrameId {
        let id = self.next_frame;
        self.next_frame += 1;
        let traceparent = self.frames.get(&parent).and_then(|f| f.traceparent.clone());
        self.actors[target].open_peers += 1;
        self.frames.insert(
            id,
            Frame {
                origin: Origin::Peer { parent, tag },
                actor: target,
                depth,
                workflow_id,
                traceparent,
            },
        );
        id
    }

    pub fn frame(&self, id: FrameId) -> Option<&Frame> {
        self.frames.get(&id)
    }

    pub fn open_frames(&self) -> usize {
        self.frames.len()
    }

    pub(crate) fn actor_counts(&self) -> (usize, usize) {
        let mut live = 0;
        let mut ended = 0;
        for actor in &self.actors {
            if !actor.occupied {
                continue;
            }
            match actor.state {
                ActorState::Live => live += 1,
                ActorState::Ended => ended += 1,
                ActorState::Spawning { .. } | ActorState::Stopped => {}
            }
        }
        (live, ended)
    }

    pub(crate) fn pending_workflows(&self) -> usize {
        self.frames
            .values()
            .map(|f| f.workflow_id)
            .collect::<std::collections::HashSet<_>>()
            .len()
    }

    pub fn activate_frame(&mut self, actor: ActorId, frame: FrameId) -> bool {
        if let Entry::Vacant(active) = self.active_actor_frame.entry(actor) {
            active.insert(frame);
            return true;
        }
        false
    }

    pub fn is_active_frame(&self, actor: ActorId, frame: FrameId) -> bool {
        self.active_actor_frame.get(&actor) == Some(&frame)
    }

    pub fn queue_actor_frame(&mut self, actor: ActorId, frame: FrameId, envelope: &str) {
        self.actor_wait_q
            .entry(actor)
            .or_default()
            .push_back((frame, envelope.into()));
    }

    pub fn next_actor_frame(&mut self, actor: ActorId) -> Option<(FrameId, String)> {
        if !self.is_live(actor) || self.active_actor_frame.contains_key(&actor) {
            return None;
        }
        let queue = self.actor_wait_q.get_mut(&actor)?;
        let next = queue.pop_front()?;
        if queue.is_empty() {
            self.actor_wait_q.remove(&actor);
        }
        self.active_actor_frame.insert(actor, next.0);
        Some(next)
    }

    pub fn has_suspended_ancestor(&self, mut start_frame: FrameId, target: &ActorId) -> bool {
        for _ in 0..=MAX_PEER_DEPTH {
            let Some(frame) = self.frame(start_frame) else {
                break;
            };
            if frame.actor == *target && self.is_active_frame(*target, start_frame) {
                return true;
            }
            let Origin::Peer { parent, .. } = frame.origin else {
                break;
            };
            start_frame = parent;
        }
        false
    }

    pub fn admit_external(&self, limit: usize) -> bool {
        self.frames.len() < limit
    }

    pub fn take_frame(&mut self, id: FrameId) -> Option<Frame> {
        let frame = self.frames.remove(&id)?;
        if self.is_active_frame(frame.actor, id) {
            self.active_actor_frame.remove(&frame.actor);
        }
        if matches!(frame.origin, Origin::Peer { .. }) && self.actors[frame.actor].open_peers > 0 {
            self.actors[frame.actor].open_peers -= 1;
        }
        Some(frame)
    }

    pub fn take_frames_of_actor(&mut self, actor: ActorId) -> Vec<Frame> {
        self.active_actor_frame.remove(&actor);
        self.actor_wait_q.remove(&actor);
        let mut ids: Vec<FrameId> = self
            .frames
            .iter()
            .filter_map(|(&id, f)| (f.actor == actor).then_some(id))
            .collect();
        ids.sort_unstable();
        ids.into_iter()
            .filter_map(|id| self.take_frame(id))
            .collect()
    }

    pub fn caller_ids(&self) -> Vec<u64> {
        self.frames
            .values()
            .filter_map(|f| match f.origin {
                Origin::Caller(caller) => Some(caller),
                _ => None,
            })
            .collect()
    }

    pub fn listen_conn_ids(&self) -> Vec<u64> {
        self.frames
            .values()
            .filter_map(|f| match f.origin {
                Origin::Listen { conn_id } => Some(conn_id),
                _ => None,
            })
            .collect()
    }

    pub(crate) fn mcp_http_frames(&self) -> Vec<(u64, String, Option<String>)> {
        self.frames
            .values()
            .filter_map(|frame| match &frame.origin {
                Origin::McpHttp {
                    conn_id,
                    rpc_id,
                    session_id,
                } => Some((*conn_id, rpc_id.clone(), session_id.clone())),
                _ => None,
            })
            .collect()
    }
}
