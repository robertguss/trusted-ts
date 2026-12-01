use std::mem;
use std::sync::OnceLock;

use super::check::{Check, Outcome};
use super::commit::Commit;
use super::encode::Limits;
use super::mailbox::Mailbox;
use super::protocol::{bad_message, ended, failure};
use super::{Runtime, Slot};
use crate::engine::copy::{PreservingCopier, clone_in_region};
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

fn isolate_async_state(
    program: &Program,
    names: &Names,
    machine: &mut Machine,
    fuel: &mut i64,
    state: Value,
) -> Result<(), End> {
    if !program.async_handle || state.tag() != Tag::Obj {
        return Ok(());
    }
    let (Some(fk), Some(sk)) = (names.find(&FRAMES_U16), names.find(&STATE_U16)) else {
        return Ok(());
    };
    if machine.region.field(state, fk, fuel).tag() == Tag::Arr {
        let cur = machine.region.field(state, sk, fuel);
        let isolated = clone_in_region(&mut machine.region, &mut machine.meter, fuel, cur)?;
        machine
            .region
            .put(&mut machine.meter, state, sk, isolated, fuel)?;
    }
    Ok(())
}

pub(super) fn unwrap_async_snapshot(
    program: &Program,
    names: &Names,
    region: &Region,
    state: Value,
) -> Value {
    if !program.async_handle || state.tag() != Tag::Obj {
        return state;
    }
    let (Some(fk), Some(sk)) = (names.find(&FRAMES_U16), names.find(&STATE_U16)) else {
        return state;
    };
    let mut dummy = i64::MAX / 4;
    if region.field(state, fk, &mut dummy).tag() == Tag::Arr {
        region.field(state, sk, &mut dummy)
    } else {
        state
    }
}

pub struct TurnClone {
    pub working: Region,
    pub copier: PreservingCopier,
    pub msg: Image,
}

pub enum InvStage {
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
    pub machine: Machine,
    pub kind: usize,
    pub state: Value,
    pub backup: Option<(Region, Value)>,
    pub retired: Vec<Region>,
    pub spare: Option<Region>,
    pub phase: Phase,
    pub mailbox: Mailbox,
    pub current: f64,
    pub fuel: i64,
    pub handled: u64,
    pub cap: usize,
    pub queued: bool,
}

impl Process {
    pub fn has_inflight(&self) -> bool {
        matches!(
            self.phase,
            Phase::Cloning(_) | Phase::Running | Phase::CheckingInvariant(_) | Phase::Committing(_)
        )
    }

    pub fn release_all(mut self, releases: &mut Releases) {
        if let Phase::Cloning(mut tc) = mem::replace(&mut self.phase, Phase::Idle) {
            tc.copier.restore(&mut self.machine.region);
            releases.push(tc.working);
        }
        match self.phase {
            Phase::CheckingInvariant(inv) => match inv.stage {
                InvStage::Cloning {
                    inv_region,
                    mut copier,
                } => {
                    copier.restore(&mut self.machine.region);
                    releases.push(inv_region);
                }
                InvStage::Running { working_region } => releases.push(working_region),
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

    fn resting(&self) -> bool {
        matches!(self.phase, Phase::Waiting | Phase::Idle) && self.mailbox.len() == 0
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

    fn advance(
        &mut self,
        program: &Program,
        limits: &Limits,
        room: bool,
    ) -> Result<Option<Vec<u8>>, End> {
        while self.fuel > 0 {
            match &mut self.phase {
                Phase::Waiting => {
                    if !room {
                        break;
                    }
                    self.phase = Phase::Idle;
                }
                Phase::Idle => {
                    let Some(message) = self.mailbox.front() else {
                        break;
                    };
                    self.phase =
                        Phase::Checking(Box::new(Check::new(&program.message, &message.image)));
                }
                Phase::Checking(check) => {
                    let Some(message) = self.mailbox.front() else {
                        self.phase = Phase::Idle;
                        continue;
                    };
                    match check.step(&program.message, &message.image, &mut self.fuel) {
                        Outcome::Pending => break,
                        Outcome::Misfit(place) => {
                            let message = self.mailbox.take(&mut self.machine.meter).unwrap();
                            self.phase = Phase::Idle;
                            return Ok(Some(bad_message(
                                message.id,
                                &place,
                                limits.names,
                                limits.line,
                            )));
                        }
                        Outcome::Fits => {
                            let message = self.mailbox.take(&mut self.machine.meter).unwrap();
                            self.current = message.id;
                            if program.invariant.is_some() {
                                let mut working = self.machine.region.twin().ok_or(End::Memory)?;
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
                                isolate_async_state(
                                    program,
                                    limits.names,
                                    &mut self.machine,
                                    &mut self.fuel,
                                    self.state,
                                )?;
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
                    isolate_async_state(
                        program,
                        limits.names,
                        &mut self.machine,
                        &mut self.fuel,
                        working_state,
                    )?;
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
                            if program.invariant.is_some() {
                                if result.tag() != Tag::Arr {
                                    return Err(End::Error);
                                }
                                let cand_state = if self.machine.region.array_len(result) > 0 {
                                    self.machine.region.item(result, 0)
                                } else {
                                    Value::UNDEFINED
                                };
                                let mut inv_region =
                                    self.machine.region.twin().ok_or(End::Memory)?;
                                let copier = PreservingCopier::begin(
                                    &mut self.machine.region,
                                    &mut inv_region,
                                    &mut self.machine.meter,
                                    &mut self.fuel,
                                    cand_state,
                                )?;
                                self.phase = Phase::CheckingInvariant(Box::new(InvCheck {
                                    result,
                                    stage: InvStage::Cloning { inv_region, copier },
                                }));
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
                            program.invariant.unwrap(),
                            &[cand_clone],
                        )?;
                    }
                    InvStage::Running { .. } => {
                        match self
                            .machine
                            .run_with_names(program, limits.names, &mut self.fuel)
                        {
                            Step::Paused => break,
                            Step::Ended(end) => return Err(end),
                            Step::Returned(verdict) => {
                                let Phase::CheckingInvariant(boxed_inv) =
                                    mem::replace(&mut self.phase, Phase::Idle)
                                else {
                                    unreachable!()
                                };
                                let InvStage::Running { working_region } = boxed_inv.stage else {
                                    unreachable!()
                                };
                                let inv_region =
                                    mem::replace(&mut self.machine.region, working_region);
                                self.machine.meter.refund(inv_region.heap_bytes());
                                self.retired.push(inv_region);
                                let (backup_region, backup_state) = self.backup.take().unwrap();
                                if verdict == Value::boolean(true) {
                                    self.machine.meter.refund(backup_region.heap_bytes());
                                    self.retired.push(backup_region);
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
                        if self.mailbox.len() > 0 && old.wipe() {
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
            && !mem::replace(&mut process.queued, true)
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
        process.queued = false;
        process.fuel = process.fuel.min(0) + self.config.fuel;
        let limits = Limits {
            line: self.config.line,
            depth: self.config.json_depth,
            names: &self.names,
        };
        let room = self.reserved.saturating_add(self.releases.bytes()) <= self.config.total;
        let outcome = process.advance(&self.kinds[process.kind].program, &limits, room);
        for reg in process.retired.drain(..) {
            self.releases.push(reg);
        }
        match outcome {
            Err(end) => return self.end(id, end),
            Ok(line) => self.output.extend(line),
        }
        if process.resting() {
            process.spare = None;
            process.machine.region.cool();
        } else {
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
            let loc = matches!(process.phase, Phase::Running | Phase::CheckingInvariant(_))
                .then(|| {
                    process
                        .machine
                        .fault_location(&self.kinds[process.kind].program)
                })
                .flatten();
            match loc {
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
        let queued_ids: Vec<f64> = process.mailbox.ids().collect();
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
