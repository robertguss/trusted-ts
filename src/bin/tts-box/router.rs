//! Actor topology, on-demand pool instances, and bounded multi-hop peer call frames (`contract/boxes.md` §5, §6.3, §6.6).

use std::collections::HashMap;

use super::manifest::{Manifest, PeerGrant};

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
pub enum ActorKind {
    Static(usize),
    Pool(usize),
}

pub enum ActorState {
    Spawning { queued: Vec<(FrameId, String)> },
    Live,
    Stopped,
    Ended,
}

pub struct Actor {
    pub name: String,
    pub kind: ActorKind,
    pub state: ActorState,
    pub open_peers: usize,
    pub occupied: bool,
}

pub enum TargetSpec {
    Static(usize),
    Pool { pool: usize, full_name: String },
}

pub struct Router {
    pub actors: Vec<Actor>,
    free_actors: Vec<ActorId>,
    by_name: HashMap<String, ActorId>,
    frames: HashMap<FrameId, Frame>,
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

    pub(crate) fn actor_has_frames(&self, actor: ActorId) -> bool {
        self.frames.values().any(|f| f.actor == actor)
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
            for grant in grants {
                if let PeerGrant::Pool(pool_idx) = *grant
                    && manifest.pools[pool_idx].name == pool_name
                {
                    return Some(TargetSpec::Pool {
                        pool: pool_idx,
                        full_name: to.to_string(),
                    });
                }
            }
            None
        } else {
            for grant in grants {
                if let PeerGrant::Static(proc_idx) = *grant
                    && manifest.processes[proc_idx].name == to
                {
                    return Some(TargetSpec::Static(proc_idx));
                }
            }
            None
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
        let id = self.next_frame;
        self.next_frame += 1;
        self.frames.insert(
            id,
            Frame {
                origin: Origin::Caller(caller),
                actor,
                depth: 0,
                workflow_id,
                traceparent: None,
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
        let id = self.next_frame;
        self.next_frame += 1;
        self.frames.insert(
            id,
            Frame {
                origin: Origin::Listen { conn_id },
                actor,
                depth: 0,
                workflow_id,
                traceparent,
            },
        );
        id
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
        let id = self.next_frame;
        self.next_frame += 1;
        self.frames.insert(
            id,
            Frame {
                origin: Origin::McpHttp {
                    conn_id,
                    rpc_id,
                    session_id,
                },
                actor,
                depth: 0,
                workflow_id,
                traceparent,
            },
        );
        id
    }

    pub fn open_recovered_frame(&mut self, actor: ActorId, workflow_id: u64) -> FrameId {
        let id = self.next_frame;
        self.next_frame += 1;
        self.frames.insert(
            id,
            Frame {
                origin: Origin::Recovered,
                actor,
                depth: 0,
                workflow_id,
                traceparent: None,
            },
        );
        id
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
        let mut seen = std::collections::HashSet::with_capacity(self.frames.len());
        for frame in self.frames.values() {
            seen.insert(frame.workflow_id);
        }
        seen.len()
    }

    pub fn take_frame(&mut self, id: FrameId) -> Option<Frame> {
        let frame = self.frames.remove(&id)?;
        if matches!(frame.origin, Origin::Peer { .. }) && self.actors[frame.actor].open_peers > 0 {
            self.actors[frame.actor].open_peers -= 1;
        }
        Some(frame)
    }

    pub fn take_frames_of_actor(&mut self, actor: ActorId) -> Vec<Frame> {
        let ids: Vec<FrameId> = self
            .frames
            .iter()
            .filter_map(|(&id, f)| (f.actor == actor).then_some(id))
            .collect();
        ids.into_iter()
            .filter_map(|id| self.take_frame(id))
            .collect()
    }

    pub fn caller_ids(&self) -> Vec<u64> {
        self.frames
            .values()
            .filter_map(|frame| match frame.origin {
                Origin::Caller(caller) => Some(caller),
                Origin::Listen { .. }
                | Origin::McpHttp { .. }
                | Origin::Recovered
                | Origin::Peer { .. } => None,
            })
            .collect()
    }

    pub fn listen_conn_ids(&self) -> Vec<u64> {
        self.frames
            .values()
            .filter_map(|frame| match frame.origin {
                Origin::Listen { conn_id } => Some(conn_id),
                Origin::Caller(_)
                | Origin::McpHttp { .. }
                | Origin::Recovered
                | Origin::Peer { .. } => None,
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
