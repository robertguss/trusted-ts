use std::mem;

use super::commit::Commit;
use super::encode::Limits;
use super::mailbox::Mailbox;
use super::protocol::ended;
use super::{Runtime, Slot};
use crate::compiler::bytecode::Program;
use crate::engine::End;
use crate::engine::interp::{Machine, Step};
use crate::engine::region::Releases;
use crate::engine::value::Value;

pub enum Phase {
    Idle,
    Running,
    Committing(Box<Commit>),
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
    fn idle(&self) -> bool {
        matches!(self.phase, Phase::Idle) && self.mailbox.len() == 0
    }

    pub fn status(&self) -> &'static str {
        match self.phase {
            Phase::Committing(_) => "committing",
            _ if self.idle() => "idle",
            _ => "ready",
        }
    }

    fn advance(
        &mut self,
        program: &Program,
        limits: &Limits,
        releases: &mut Releases,
    ) -> Result<Option<Vec<u8>>, End> {
        while self.fuel > 0 {
            match &mut self.phase {
                Phase::Idle => {
                    let Some(message) = self.mailbox.take(&mut self.machine.meter) else {
                        break;
                    };
                    (self.current, self.phase) = (message.id, Phase::Running);
                    let msg = self
                        .machine
                        .region
                        .load(&mut self.machine.meter, &message.image)?;
                    self.fuel -= message.image.bytes() as i64 / 16;
                    self.machine.start(program, [self.state, msg])?;
                }
                Phase::Running => match self.machine.run(program, &mut self.fuel) {
                    Step::Paused => break,
                    Step::Ended(end) => return Err(end),
                    Step::Returned(result) => {
                        let commit = Commit::begin(
                            &mut self.machine,
                            result,
                            self.current,
                            self.cap,
                            &mut self.fuel,
                        )?;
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
                        self.state = commit.finish(&mut self.machine, releases);
                    }
                    self.handled += u64::from(replied);
                    return Ok(Some(line));
                }
            }
        }
        Ok(None)
    }
}

impl Runtime {
    pub fn wake(&mut self, id: usize) {
        if let Slot::Live(process) = &mut self.slots[id]
            && !mem::replace(&mut process.queued, true)
        {
            self.ready.push_back(id);
        }
    }

    pub fn turn(&mut self, id: usize) {
        let Slot::Live(process) = &mut self.slots[id] else {
            return;
        };
        process.queued = false;
        process.fuel = process.fuel.min(0) + self.config.fuel;
        let limits = Limits {
            line: self.config.line,
            depth: self.config.json_depth,
            names: &self.names,
        };
        match process.advance(
            &self.kinds[process.kind].program,
            &limits,
            &mut self.releases,
        ) {
            Err(end) => return self.end(id, end),
            Ok(line) => self.output.extend(line),
        }
        if !process.idle() {
            self.wake(id);
        }
    }

    fn end(&mut self, id: usize, reason: End) {
        let record = Slot::Ended {
            reason,
            cap: 0,
            handled: 0,
        };
        let Slot::Live(process) = mem::replace(&mut self.slots[id], record) else {
            return;
        };
        let Process {
            machine,
            phase,
            mailbox,
            current,
            handled,
            cap,
            ..
        } = *process;
        self.slots[id] = Slot::Ended {
            reason,
            cap,
            handled,
        };
        self.live -= 1;
        self.reserved -= cap;
        let waiting = (!matches!(phase, Phase::Idle))
            .then_some(current)
            .into_iter()
            .chain(mailbox.ids());
        self.output.extend(waiting.map(|id| ended(id, reason)));
        self.releases.push(machine.region);
        if let Phase::Committing(commit) = phase {
            self.releases.push(commit.fresh);
        }
    }
}
