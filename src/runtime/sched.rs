use std::mem;
use std::sync::OnceLock;

use super::check::{Check, Outcome};
use super::commit::Commit;
use super::encode::Limits;
use super::mailbox::Mailbox;
use super::protocol::{bad_message, ended};
use super::{Runtime, Slot};
use crate::engine::interp::{Machine, Step};
use tts_kernel::End;
use tts_kernel::bytecode::Program;
use tts_kernel::region::{PIECE, Release};
use tts_kernel::value::Value;

pub enum Phase {
    Waiting,
    Idle,
    Checking(Box<Check>),
    Running,
    Committing(Box<Commit>),
    Releasing(Release),
}

pub struct Process {
    pub machine: Machine,
    pub kind: usize,
    pub state: Value,
    pub phase: Phase,
    pub mailbox: Mailbox,
    pub current: f64,
    pub fuel: i64,
    pub handled: u64,
    pub cap: usize,
    pub queued: bool,
}

impl Process {
    fn resting(&self) -> bool {
        matches!(self.phase, Phase::Waiting | Phase::Idle) && self.mailbox.len() == 0
    }

    pub fn status(&self) -> &'static str {
        match self.phase {
            Phase::Committing(_) => "committing",
            Phase::Checking(_) | Phase::Running => "ready",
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
                            (self.current, self.phase) = (message.id, Phase::Running);
                            let msg = self
                                .machine
                                .region
                                .load(&mut self.machine.meter, &message.image)?;
                            self.fuel -= message.image.bytes() as i64 / 16;
                            self.machine.start(program, [self.state, msg])?;
                        }
                    }
                }
                Phase::Running => match self.machine.run(program, &mut self.fuel) {
                    Step::Paused => break,
                    Step::Ended(end) => return Err(end),
                    Step::Returned(result) => {
                        let commit =
                            Commit::begin(&mut self.machine, result, self.current, &mut self.fuel)?;
                        self.phase = Phase::Committing(Box::new(commit));
                    }
                },
                Phase::Committing(commit) => {
                    let Some((line, replied)) =
                        commit.step(&mut self.machine, limits, &mut self.fuel)?
                    else {
                        break;
                    };
                    if let Phase::Committing(commit) = mem::replace(&mut self.phase, Phase::Idle) {
                        let (state, old) = commit.finish(&mut self.machine);
                        self.state = state;
                        self.phase = Release::of(old).map_or(Phase::Idle, Phase::Releasing);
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
        match process.advance(&self.kinds[process.kind].program, &limits, room) {
            Err(end) => return self.end(id, end),
            Ok(line) => self.output.extend(line),
        }
        if !process.resting() {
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
        let Process {
            machine,
            kind,
            phase,
            mailbox,
            current,
            handled,
            cap,
            ..
        } = *process;
        static LOG_END: OnceLock<bool> = OnceLock::new();
        if *LOG_END
            .get_or_init(|| std::env::var_os("TTS_LOG_END").is_some_and(|value| !value.is_empty()))
        {
            let actor_name = self
                .table
                .iter()
                .find_map(|(k, &slot)| (slot == id).then(|| String::from_utf16_lossy(k)))
                .unwrap_or_default();
            let loc = matches!(phase, Phase::Running)
                .then(|| machine.fault_location(&self.kinds[kind].program))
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
        self.slots[id] = Slot::Ended {
            generation,
            reason,
            cap,
            handled,
        };
        self.live -= 1;
        self.reserved -= cap;
        let waiting = matches!(phase, Phase::Running | Phase::Committing(_))
            .then_some(current)
            .into_iter()
            .chain(mailbox.ids());
        self.output.extend(waiting.map(|id| ended(id, reason)));
        self.releases.push(machine.region);
        match phase {
            Phase::Committing(commit) => self.releases.push(commit.fresh),
            Phase::Releasing(release) => self.releases.push_release(release),
            _ => {}
        }
    }
}
