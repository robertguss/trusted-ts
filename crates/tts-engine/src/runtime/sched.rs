use std::mem;
use std::sync::OnceLock;

use super::commit::Commit;
use super::encode::{self, Limits};
use super::mailbox::{Mailbox, Message};
use super::protocol::{bad_message, ended, failure};
use super::wire_check::{Check, Outcome};
use super::{Runtime, Slot};
use crate::engine::copy::PreservingCopier;
use crate::engine::interp::{Machine, Step};
use tts_kernel::End;
use tts_kernel::bytecode::Program;
use tts_kernel::image::Image;
use tts_kernel::names::Names;
use tts_kernel::region::{PIECE, Region, Release, Releases};
use tts_kernel::value::{Tag, Value};

const FRAMES_U16: [u16; 12] = [
    b'_' as u16,
    b'_' as u16,
    b't' as u16,
    b't' as u16,
    b's' as u16,
    b'_' as u16,
    b'f' as u16,
    b'r' as u16,
    b'a' as u16,
    b'm' as u16,
    b'e' as u16,
    b's' as u16,
];
const STATE_U16: [u16; 11] = [
    b'_' as u16,
    b'_' as u16,
    b't' as u16,
    b't' as u16,
    b's' as u16,
    b'_' as u16,
    b's' as u16,
    b't' as u16,
    b'a' as u16,
    b't' as u16,
    b'e' as u16,
];

fn suspended_state(
    program: &Program,
    names: &Names,
    region: &Region,
    state: Value,
) -> Option<Value> {
    if !program.async_handle || state.tag() != Tag::Obj {
        return None;
    }
    let (frames_key, state_key) = (names.find(&FRAMES_U16)?, names.find(&STATE_U16)?);
    let mut fuel = i64::MAX;
    let frames = region.field(state, frames_key, &mut fuel);
    (frames.tag() == Tag::Arr && region.array_len(frames) > 0)
        .then(|| region.field(state, state_key, &mut fuel))
}

pub(super) fn unwrap_async_snapshot(
    program: &Program,
    names: &Names,
    region: &Region,
    state: Value,
) -> Value {
    suspended_state(program, names, region, state).unwrap_or(state)
}

pub struct TurnClone {
    pub working: Region,
    pub copier: PreservingCopier,
    pub msg: Image,
}

pub enum InvStage {
    InPlace,
    Cloning {
        inv_region: Region,
        copier: PreservingCopier,
    },
    Running {
        working_region: Region,
    },
}

pub struct InvCheck {
    pub result: Value,
    pub stage: InvStage,
}

pub enum Phase {
    Waiting,
    Idle,
    Checking(Box<Check>),
    Cloning(Box<TurnClone>),
    Running,
    CheckingInvariant(Box<InvCheck>),
    Committing(Box<Commit>),
    Releasing(Release),
}

pub struct Process {
    machine: Machine,
    pub kind: usize,
    state: Value,
    backup: Option<(Region, Value)>,
    retired: Vec<Region>,
    spare: Option<Region>,
    phase: Phase,
    mailbox: Mailbox,
    pub current: f64,
    fuel: i64,
    pub handled: u64,
    pub cap: usize,
    queued: bool,
    async_suspended: bool,
}

impl Process {
    pub fn new(machine: Machine, kind: usize, state: Value, cap: usize) -> Self {
        Self {
            machine,
            kind,
            state,
            backup: None,
            retired: Vec::new(),
            spare: None,
            phase: Phase::Waiting,
            mailbox: Mailbox::default(),
            current: 0.0,
            fuel: 0,
            handled: 0,
            cap,
            queued: false,
            async_suspended: false,
        }
    }

    pub(super) fn enqueue(
        &mut self,
        message: Message,
        limit: usize,
        is_answer: impl FnOnce(&Image) -> bool,
    ) -> bool {
        if self.async_suspended && is_answer(&message.image) {
            self.mailbox.push_resume(&mut self.machine.meter, message)
        } else {
            self.mailbox.put(&mut self.machine.meter, limit, message)
        }
    }

    pub(super) fn abort_suspended_workflow(&mut self, program: &Program, names: &Names) -> bool {
        if !self.async_suspended || !matches!(self.phase, Phase::Idle | Phase::Releasing(_)) {
            return false;
        }
        self.state = unwrap_async_snapshot(program, names, &self.machine.region, self.state);
        self.async_suspended = false;
        true
    }

    pub(super) fn refresh_suspension(&mut self, program: &Program, names: &Names) {
        self.async_suspended =
            suspended_state(program, names, &self.machine.region, self.state).is_some();
    }

    pub(super) fn needs_turn(&self) -> bool {
        !matches!(self.phase, Phase::Waiting | Phase::Idle)
            || self.mailbox.front(self.async_suspended).is_some()
    }

    pub fn has_inflight(&self) -> bool {
        matches!(
            self.phase,
            Phase::Cloning(_) | Phase::Running | Phase::CheckingInvariant(_) | Phase::Committing(_)
        )
    }

    pub fn release_all(mut self, releases: &mut Releases) {
        match self.phase {
            Phase::Cloning(mut tc) => {
                tc.copier.restore(&mut self.machine.region);
                releases.push(tc.working);
            }
            Phase::CheckingInvariant(inv) => match inv.stage {
                InvStage::Cloning {
                    inv_region,
                    mut copier,
                } => {
                    copier.restore(&mut self.machine.region);
                    releases.push(inv_region);
                }
                InvStage::Running { working_region } => releases.push(working_region),
                InvStage::InPlace => {}
            },
            Phase::Committing(commit) => releases.push(commit.fresh),
            Phase::Releasing(release) => releases.push_release(release),
            _ => {}
        }
        if let Some((backup_reg, _)) = self.backup {
            releases.push(backup_reg);
        }
        for reg in self.retired {
            releases.push(reg);
        }
        releases.push(self.machine.region);
    }

    pub(super) fn queued_ids(&self) -> impl Iterator<Item = f64> {
        self.mailbox.ids(matches!(self.phase, Phase::Checking(_)))
    }

    pub fn status(&self) -> &'static str {
        match self.phase {
            Phase::Committing(_) => "committing",
            Phase::Checking(_)
            | Phase::Cloning(_)
            | Phase::Running
            | Phase::CheckingInvariant(_) => "ready",
            _ if self.mailbox.len() == 0 => "idle",
            _ => "ready",
        }
    }

    pub(super) fn stats(&self) -> (&'static str, usize, usize, usize, u64, String) {
        (
            self.status(),
            self.cap,
            self.machine.meter.used(),
            self.mailbox.len(),
            self.handled,
            String::new(),
        )
    }

    pub(super) fn snapshot(
        &self,
        id: f64,
        program: &Program,
        limits: &Limits,
    ) -> Result<Vec<u8>, &'static str> {
        if self.status() != "idle" {
            return Err("busy");
        }
        let region = &self.machine.region;
        let state = unwrap_async_snapshot(program, limits.names, region, self.state);
        encode::snapshot(id, region, limits, state)
    }

    pub(super) fn inspect_cps_state(&self, program: &Program, limits: &Limits) -> Option<Vec<u8>> {
        let region = &self.machine.region;
        suspended_state(program, limits.names, region, self.state)?;
        encode::snapshot(0.0, region, limits, self.state).ok()
    }

    fn queue_for_turn(&mut self) -> bool {
        !mem::replace(&mut self.queued, true)
    }

    fn turn(
        &mut self,
        program: &Program,
        limits: &Limits,
        room: bool,
        fuel: i64,
        releases: &mut Releases,
    ) -> Result<Option<Vec<u8>>, End> {
        self.queued = false;
        self.fuel = self.fuel.min(0) + fuel;
        let result = self.advance(program, limits, room);
        for region in self.retired.drain(..) {
            releases.push(region);
        }
        result
    }

    fn rest_if_idle(&mut self) -> bool {
        if self.needs_turn() {
            return false;
        }
        self.spare = None;
        self.machine.region.cool();
        true
    }

    fn fault_location<'a>(&self, program: &'a Program) -> Option<(&'a str, u32, u32)> {
        if matches!(self.phase, Phase::Running | Phase::CheckingInvariant(_)) {
            return self.machine.fault_location(program);
        }
        None
    }

    fn advance(
        &mut self,
        program: &Program,
        limits: &Limits,
        room: bool,
    ) -> Result<Option<Vec<u8>>, End> {
        while self.fuel > 0 {
            let suspended = self.async_suspended;
            match &mut self.phase {
                Phase::Waiting => {
                    if !room {
                        break;
                    }
                    self.phase = Phase::Idle;
                }
                Phase::Idle => {
                    let Some(message) = self.mailbox.front(suspended) else {
                        break;
                    };
                    self.phase =
                        Phase::Checking(Box::new(Check::new(&program.message, &message.image)));
                }
                Phase::Checking(check) => {
                    let Some(message) = self.mailbox.front(suspended) else {
                        self.phase = Phase::Idle;
                        continue;
                    };
                    match check.step(
                        &program.message,
                        &message.image,
                        limits.names,
                        &mut self.fuel,
                    ) {
                        Outcome::Pending => break,
                        Outcome::Misfit(place) => {
                            let message = self
                                .mailbox
                                .take(suspended, &mut self.machine.meter)
                                .expect("checked mailbox entry");
                            self.phase = Phase::Idle;
                            return Ok(Some(bad_message(
                                message.id,
                                &place,
                                limits.names,
                                limits.line,
                            )));
                        }
                        Outcome::Fits => {
                            let message = self
                                .mailbox
                                .take(suspended, &mut self.machine.meter)
                                .expect("checked mailbox entry");
                            self.current = message.id;
                            if program.invariant.is_some() {
                                self.phase = Phase::Running;
                                let mut working = match self.spare.take() {
                                    Some(region) => region,
                                    None => self.machine.region.twin().ok_or(End::Memory)?,
                                };
                                let copier = PreservingCopier::begin(
                                    &mut self.machine.region,
                                    &mut working,
                                    &mut self.machine.meter,
                                    &mut self.fuel,
                                    self.state,
                                )?;
                                self.phase = Phase::Cloning(Box::new(TurnClone {
                                    working,
                                    copier,
                                    msg: message.image,
                                }));
                            } else {
                                self.phase = Phase::Running;

                                let msg = self
                                    .machine
                                    .region
                                    .load(&mut self.machine.meter, &message.image)?;
                                self.fuel -= message.image.bytes() as i64 / 16;
                                self.machine.start(program, [self.state, msg])?;
                            }
                        }
                    }
                }
                Phase::Cloning(tc) => {
                    if !tc.copier.step(
                        &mut self.machine.region,
                        &mut tc.working,
                        &mut self.machine.meter,
                        &mut self.fuel,
                    )? {
                        break;
                    }
                    let Phase::Cloning(tc) = mem::replace(&mut self.phase, Phase::Running) else {
                        unreachable!()
                    };
                    let working_state = tc.copier.root;
                    let committed = mem::replace(&mut self.machine.region, tc.working);
                    self.backup = Some((committed, self.state));

                    let msg = self.machine.region.load(&mut self.machine.meter, &tc.msg)?;
                    self.fuel -= tc.msg.bytes() as i64 / 16;
                    self.machine.start(program, [working_state, msg])?;
                }
                Phase::Running => {
                    match self
                        .machine
                        .run_with_names(program, limits.names, &mut self.fuel)
                    {
                        Step::Paused => break,
                        Step::Ended(end) => return Err(end),
                        Step::Returned(result) => {
                            if let Some(invariant) = program.invariant {
                                if result.tag() != Tag::Arr {
                                    return Err(End::Error);
                                }
                                let cand_state = if self.machine.region.array_len(result) > 0 {
                                    self.machine.region.item(result, 0)
                                } else {
                                    Value::UNDEFINED
                                };
                                let stage = if program.invariant_mutates {
                                    let mut inv_region =
                                        self.machine.region.twin().ok_or(End::Memory)?;
                                    let copier = PreservingCopier::begin(
                                        &mut self.machine.region,
                                        &mut inv_region,
                                        &mut self.machine.meter,
                                        &mut self.fuel,
                                        cand_state,
                                    )?;
                                    InvStage::Cloning { inv_region, copier }
                                } else {
                                    self.machine.start_fn(program, invariant, &[cand_state])?;
                                    InvStage::InPlace
                                };
                                self.phase =
                                    Phase::CheckingInvariant(Box::new(InvCheck { result, stage }));
                            } else {
                                let commit = Commit::begin(
                                    &mut self.machine,
                                    self.spare.take(),
                                    result,
                                    self.current,
                                    &mut self.fuel,
                                )?;
                                self.phase = Phase::Committing(Box::new(commit));
                            }
                        }
                    }
                }
                Phase::CheckingInvariant(inv) => match &mut inv.stage {
                    InvStage::Cloning { inv_region, copier } => {
                        if !copier.step(
                            &mut self.machine.region,
                            inv_region,
                            &mut self.machine.meter,
                            &mut self.fuel,
                        )? {
                            break;
                        }
                        let cand_clone = copier.root;
                        let Phase::CheckingInvariant(mut boxed_inv) =
                            mem::replace(&mut self.phase, Phase::Idle)
                        else {
                            unreachable!()
                        };
                        let InvStage::Cloning { inv_region, .. } = boxed_inv.stage else {
                            unreachable!()
                        };
                        let working_region = mem::replace(&mut self.machine.region, inv_region);
                        boxed_inv.stage = InvStage::Running { working_region };
                        self.phase = Phase::CheckingInvariant(boxed_inv);
                        self.machine.start_fn(
                            program,
                            program
                                .invariant
                                .expect("invariant check has a compiled function"),
                            &[cand_clone],
                        )?;
                    }
                    InvStage::Running { .. } | InvStage::InPlace => {
                        match self
                            .machine
                            .run_with_names(program, limits.names, &mut self.fuel)
                        {
                            Step::Paused => break,
                            Step::Ended(end) => return Err(end),
                            Step::Returned(verdict) => {
                                let Phase::CheckingInvariant(boxed_inv) =
                                    mem::replace(&mut self.phase, Phase::Running)
                                else {
                                    unreachable!()
                                };
                                if let InvStage::Running { working_region } = boxed_inv.stage {
                                    let inv_region =
                                        mem::replace(&mut self.machine.region, working_region);
                                    self.machine.meter.refund(inv_region.heap_bytes());
                                    self.retired.push(inv_region);
                                }
                                let (mut backup_region, backup_state) = self
                                    .backup
                                    .take()
                                    .expect("invariant check retains committed state");
                                if verdict == Value::boolean(true) {
                                    self.machine.meter.refund(backup_region.heap_bytes());
                                    if self.spare.is_none() && backup_region.wipe() {
                                        self.spare = Some(backup_region);
                                    } else {
                                        self.retired.push(backup_region);
                                    }
                                    let commit = Commit::begin(
                                        &mut self.machine,
                                        self.spare.take(),
                                        boxed_inv.result,
                                        self.current,
                                        &mut self.fuel,
                                    )?;
                                    self.phase = Phase::Committing(Box::new(commit));
                                } else {
                                    let discarded =
                                        mem::replace(&mut self.machine.region, backup_region);
                                    self.machine.meter.refund(discarded.heap_bytes());
                                    self.state = backup_state;
                                    self.phase = Release::of(discarded)
                                        .map_or(Phase::Idle, Phase::Releasing);
                                    return Ok(Some(failure(
                                        Some(self.current),
                                        "invariant_violated",
                                    )));
                                }
                            }
                        }
                    }
                },
                Phase::Committing(commit) => {
                    let Some((line, replied)) =
                        commit.step(&mut self.machine, limits, &mut self.fuel)?
                    else {
                        break;
                    };
                    if let Phase::Committing(commit) = mem::replace(&mut self.phase, Phase::Idle) {
                        let (state, mut old) = commit.finish(&mut self.machine);
                        self.state = state;
                        self.refresh_suspension(program, limits.names);
                        if self.mailbox.front(self.async_suspended).is_some() && old.wipe() {
                            self.spare = Some(old);
                        } else {
                            self.phase = Release::of(old).map_or(Phase::Idle, Phase::Releasing);
                        }
                    }
                    self.handled += u64::from(replied);
                    return Ok(Some(line));
                }
                Phase::Releasing(release) => {
                    release.step(PIECE);
                    if release.bytes() > 0 {
                        break;
                    }
                    self.phase = Phase::Idle;
                }
            }
        }
        Ok(None)
    }
}

impl Runtime {
    pub fn wake(&mut self, id: usize) {
        if let Slot::Live {
            generation,
            process,
        } = &mut self.slots[id]
            && process.queue_for_turn()
        {
            self.ready.push_back((id, *generation));
        }
    }

    pub fn turn(&mut self, id: usize, expected_generation: u64) {
        let Slot::Live {
            generation,
            process,
        } = &mut self.slots[id]
        else {
            return;
        };
        if *generation != expected_generation {
            return;
        }
        let limits = Limits {
            line: self.config.line,
            depth: self.config.json_depth,
            names: &self.names,
        };
        let room = self.reserved.saturating_add(self.releases.bytes()) <= self.config.total;
        match process.turn(
            &self.kinds[process.kind].program,
            &limits,
            room,
            self.config.fuel,
            &mut self.releases,
        ) {
            Err(end) => return self.end(id, end),
            Ok(line) => self.output.extend(line),
        }
        if !process.rest_if_idle() {
            self.wake(id);
        }
    }

    fn end(&mut self, id: usize, reason: End) {
        let record = Slot::Ended {
            generation: 0,
            reason,
            cap: 0,
            handled: 0,
        };
        let Slot::Live {
            generation,
            process,
        } = mem::replace(&mut self.slots[id], record)
        else {
            return;
        };
        static LOG_END: OnceLock<bool> = OnceLock::new();
        if *LOG_END
            .get_or_init(|| std::env::var_os("TTS_LOG_END").is_some_and(|value| !value.is_empty()))
        {
            let actor_name = self
                .table
                .iter()
                .find_map(|(k, &slot)| (slot == id).then(|| String::from_utf16_lossy(k)))
                .unwrap_or_default();
            match process.fault_location(&self.kinds[process.kind].program) {
                Some((file, line, col)) => {
                    eprintln!(
                        "tts end {actor_name}: {} at {file}:{line}:{col}",
                        reason.as_str()
                    );
                }
                None => {
                    eprintln!("tts end {actor_name}: {}", reason.as_str());
                }
            }
        }
        let handled = process.handled;
        let cap = process.cap;
        let inflight = process.has_inflight().then_some(process.current);
        let queued_ids: Vec<f64> = process.queued_ids().collect();
        self.slots[id] = Slot::Ended {
            generation,
            reason,
            cap,
            handled,
        };
        self.live -= 1;
        self.reserved -= cap;
        let waiting = inflight.into_iter().chain(queued_ids);
        self.output
            .extend(waiting.map(|req_id| ended(req_id, reason)));
        process.release_all(&mut self.releases);
    }
}
