mod check;
mod commit;
mod encode;
mod io;
pub mod json;
mod mailbox;
mod protocol;
mod sched;

use std::collections::{HashMap, VecDeque};
use std::mem;

use self::io::{Input, Line, Output};
use self::mailbox::{Mailbox, Message};
use self::protocol::{Field, Request, done, ended, failure, is, valid_id};
use self::sched::{Phase, Process};
use crate::engine::interp::{Machine, Step};
use tts_kernel::bytecode::Program;
use tts_kernel::names::Names;
use tts_kernel::region::{Region, Releases};
use tts_kernel::value::Value;
use tts_kernel::{End, Meter};

const OVERHEAD: usize = 512;

#[derive(Clone, Debug)]
pub struct Config {
    pub cap: usize,
    pub total: usize,
    pub mailbox: usize,
    pub line: usize,
    pub poll_lines: usize,
    pub poll_bytes: usize,
    pub alloc: usize,
    pub depth: u32,
    pub json_depth: usize,
    pub names: usize,
    pub fuel: i64,
}

impl Default for Config {
    fn default() -> Config {
        Config {
            cap: 4194304,
            total: 1073741824,
            mailbox: 64,
            line: 65536,
            poll_lines: 64,
            poll_bytes: 262144,
            alloc: 1048576,
            depth: 10000,
            json_depth: 64,
            names: 100000,
            fuel: 10000,
        }
    }
}

impl Config {
    pub fn set(&mut self, flag: &str) -> Option<()> {
        let (name, value) = flag.strip_prefix("--")?.split_once('=')?;
        let value: u64 = value.parse().ok()?;
        let size = usize::try_from(value).ok();
        let some = size.filter(|&size| size > 0);
        match name {
            "cap" => self.cap = size?,
            "total" => self.total = size?,
            "mailbox" => self.mailbox = size?,
            "line" => self.line = size?,
            "poll-lines" => self.poll_lines = some?,
            "poll-bytes" => self.poll_bytes = some?,
            "alloc" => self.alloc = size?,
            "depth" => self.depth = u32::try_from(value).ok()?,
            "json-depth" => self.json_depth = size?,
            "names" => self.names = size?,
            "fuel" => self.fuel = i64::try_from(value).ok().filter(|&fuel| fuel > 0)?,
            _ => return None,
        }
        Some(())
    }
}

pub struct Kind {
    pub name: Vec<u16>,
    pub program: Program,
}

enum Slot {
    Free {
        generation: u64,
    },
    Live {
        generation: u64,
        process: Box<Process>,
    },
    Ended {
        generation: u64,
        reason: End,
        cap: usize,
        handled: u64,
    },
}

pub struct Runtime {
    config: Config,
    names: Names,
    kinds: Vec<Kind>,
    table: HashMap<Vec<u16>, usize>,
    slots: Vec<Slot>,
    free: Vec<usize>,
    ready: VecDeque<(usize, u64)>,
    releases: Releases,
    output: Output,
    live: usize,
    reserved: usize,
}

pub fn serve(config: Config, kinds: Vec<Kind>, names: Names) -> ! {
    // SAFETY: `PR_SET_THP_DISABLE` takes scalar integer arguments (`1, 0, 0, 0`) and mutates only
    // the current process's transparent-hugepage attribute.
    #[cfg(target_os = "linux")]
    unsafe {
        libc::prctl(libc::PR_SET_THP_DISABLE, 1, 0, 0, 0);
    }
    let mut input = Input::new(config.line, config.poll_bytes);
    let mut runtime = Runtime {
        config,
        names,
        kinds,
        table: HashMap::new(),
        slots: Vec::new(),
        free: Vec::new(),
        ready: VecDeque::new(),
        releases: Releases::default(),
        output: Output::default(),
        live: 0,
        reserved: 0,
    };
    loop {
        input.fill(runtime.ready.is_empty() && runtime.releases.is_empty());
        for _ in 0..runtime.config.poll_lines {
            let reply = match input.next() {
                Some(Line::Request(line)) => runtime.request(line),
                Some(Line::TooLong) => Some(failure(None, "too_large")),
                None => break,
            };
            runtime.output.extend(reply);
        }
        runtime.releases.step();
        if let Some((id, generation)) = runtime.ready.pop_front() {
            runtime.turn(id, generation);
        }
    }
}

impl Drop for Runtime {
    fn drop(&mut self) {
        for slot in &mut self.slots {
            if let Slot::Live { process, .. } = mem::replace(slot, Slot::Free { generation: 0 }) {
                process.release_all(&mut self.releases);
            }
        }
        while !self.releases.is_empty() {
            self.releases.step();
        }
    }
}

impl Runtime {
    pub fn headless(config: Config, kinds: Vec<Kind>, names: Names) -> Runtime {
        Runtime {
            config,
            names,
            kinds,
            table: HashMap::new(),
            slots: Vec::new(),
            free: Vec::new(),
            ready: VecDeque::new(),
            releases: Releases::default(),
            output: Output::buffered(),
            live: 0,
            reserved: 0,
        }
    }

    pub fn execute_line(
        &mut self,
        line: &[u8],
        max_slices: usize,
    ) -> Result<Vec<String>, &'static str> {
        let reply = if line.len() > self.config.line {
            Some(failure(None, "too_large"))
        } else {
            self.request(line)
        };
        self.output.extend(reply);
        let mut slices = 0usize;
        while let Some((id, generation)) = self.ready.pop_front() {
            if slices >= max_slices {
                return Err("non_terminating_turn");
            }
            slices += 1;
            self.releases.step();
            self.turn(id, generation);
        }
        self.releases.step();
        Ok(self
            .output
            .take_buffered()
            .into_iter()
            .map(|bytes| String::from_utf8_lossy(&bytes).into_owned())
            .collect())
    }

    fn request(&mut self, line: &[u8]) -> Option<Vec<u8>> {
        let Ok(request) = protocol::read(line, self.config.json_depth, &self.names) else {
            return Some(failure(None, "bad_request"));
        };
        let Some(id) = valid_id(&request.id) else {
            return Some(failure(None, "bad_request"));
        };
        let Field::Is(op) = &request.op else {
            return Some(failure(Some(id), "bad_request"));
        };
        let outcome = if is(op, "spawn") {
            self.spawn(&request).map(|()| Some(done(id, "\"ok\":true")))
        } else if is(op, "send") {
            self.send(id, request)
        } else if is(op, "stop") {
            self.stop(&request).map(|()| Some(done(id, "\"ok\":true")))
        } else if is(op, "stats") {
            self.stats(&request)
                .map(|stats| Some(done(id, &format!("\"stats\":{{{stats}}}"))))
        } else if is(op, "snapshot") {
            self.snapshot(id, &request)
        } else {
            Err("unknown_op")
        };
        outcome.unwrap_or_else(|code| Some(failure(Some(id), code)))
    }

    fn spawn(&mut self, request: &Request) -> Result<(), &'static str> {
        let (Field::Is(kind), Field::Is(name)) = (&request.kind, &request.name) else {
            return Err("bad_request");
        };
        let cap = match request.cap {
            Field::Absent => self.config.cap,
            Field::Is(cap) if cap.fract() == 0.0 && cap >= 1.0 => cap as usize,
            _ => return Err("bad_request"),
        };
        let kind = self
            .kinds
            .iter()
            .position(|known| &known.name == kind)
            .ok_or("unknown_kind")?;
        if self.table.contains_key(name) {
            return Err("name_taken");
        }
        let program = &self.kinds[kind].program;
        let start = request.state.as_ref().unwrap_or(&program.start);
        let fits = self.table.len() < self.config.names
            && self.reserved.saturating_add(cap) <= self.config.total
            && OVERHEAD.saturating_add(start.bytes()) <= cap;
        let mut region = fits
            .then(|| Region::map(cap, program.spare(self.config.depth)))
            .flatten()
            .ok_or("no_memory")?;
        let mut meter = Meter::new(cap, self.config.alloc);
        let Ok(state) = meter
            .charge(OVERHEAD)
            .and_then(|()| region.load(&mut meter, start))
        else {
            self.releases.push(region);
            return Err("no_memory");
        };
        if let Some(inv_fn) = program.invariant {
            let Some(mut check_region) = Region::map(cap, program.spare(self.config.depth)) else {
                self.releases.push(region);
                return Err("no_memory");
            };
            let mut check_meter = Meter::new(cap, self.config.alloc);
            let loaded = check_meter
                .charge(OVERHEAD)
                .and_then(|()| check_region.load(&mut check_meter, start));
            let Ok(check_state) = loaded else {
                self.releases.push(check_region);
                self.releases.push(region);
                return Err("no_memory");
            };
            let mut check_machine = Machine::new(check_region, check_meter, self.config.depth);
            let outcome = match check_machine.start_fn(program, inv_fn, &[check_state]) {
                Err(end) => Step::Ended(end),
                Ok(()) => loop {
                    let mut slice = i64::MAX / 4;
                    match check_machine.run_with_names(program, &self.names, &mut slice) {
                        Step::Paused => continue,
                        done => break done,
                    }
                },
            };
            self.releases.push(check_machine.region);
            match outcome {
                Step::Returned(val) if val == Value::boolean(true) => {}
                Step::Ended(End::Memory) => {
                    self.releases.push(region);
                    return Err("no_memory");
                }
                _ => {
                    self.releases.push(region);
                    return Err("invariant_violated");
                }
            }
        }
        let process = Process {
            machine: Machine::new(region, meter, self.config.depth),
            kind,
            state,
            backup: None,
            retired: Vec::new(),
            phase: Phase::Waiting,
            mailbox: Mailbox::default(),
            current: 0.0,
            fuel: 0,
            handled: 0,
            cap,
            queued: false,
        };
        let (slot, generation) = match self.free.pop() {
            Some(slot) => match self.slots[slot] {
                Slot::Free { generation } => (slot, generation),
                _ => unreachable!(),
            },
            None => (self.slots.len(), 0),
        };
        let entry = Slot::Live {
            generation,
            process: Box::new(process),
        };
        if slot == self.slots.len() {
            self.slots.push(entry);
        } else {
            self.slots[slot] = entry;
        }
        self.table.insert(name.clone(), slot);
        self.live += 1;
        self.reserved += cap;
        Ok(())
    }

    fn send(&mut self, id: f64, request: Request) -> Result<Option<Vec<u8>>, &'static str> {
        let (Field::Is(to), Some(image)) = (&request.to, request.msg) else {
            return Err("bad_request");
        };
        let slot = *self.table.get(to).ok_or("unknown_name")?;
        match &mut self.slots[slot] {
            Slot::Ended { reason, .. } => return Ok(Some(ended(id, *reason))),
            Slot::Live { process, .. } => {
                if !process.mailbox.put(
                    &mut process.machine.meter,
                    self.config.mailbox,
                    Message { id, image },
                ) {
                    return Err("mailbox_full");
                }
            }
            Slot::Free { .. } => unreachable!(),
        }
        self.wake(slot);
        Ok(None)
    }

    fn stop(&mut self, request: &Request) -> Result<(), &'static str> {
        let Field::Is(name) = &request.name else {
            return Err("bad_request");
        };
        let slot = self.table.remove(name).ok_or("unknown_name")?;
        match mem::replace(&mut self.slots[slot], Slot::Free { generation: 0 }) {
            Slot::Live {
                generation,
                process,
            } => {
                self.slots[slot] = Slot::Free {
                    generation: generation.wrapping_add(1),
                };
                self.free.push(slot);
                self.live -= 1;
                self.reserved -= process.cap;
                let inflight = process.has_inflight().then_some(process.current);
                let queued_ids: Vec<f64> = process.mailbox.ids().collect();
                let waiting = inflight.into_iter().chain(queued_ids);
                self.output
                    .extend(waiting.map(|req_id| ended(req_id, End::Stopped)));
                process.release_all(&mut self.releases);
            }
            Slot::Ended { generation, .. } => {
                self.slots[slot] = Slot::Free {
                    generation: generation.wrapping_add(1),
                };
                self.free.push(slot);
            }
            Slot::Free { .. } => unreachable!(),
        }
        Ok(())
    }

    fn stats(&self, request: &Request) -> Result<String, &'static str> {
        let name = match &request.name {
            Field::Absent => {
                let ended = self.table.len() - self.live;
                return Ok(format!(
                    "\"live\":{},\"ended\":{ended},\"reserved\":{}",
                    self.live, self.reserved
                ));
            }
            Field::Is(name) => name,
            Field::Wrong => return Err("bad_request"),
        };
        let (state, cap, used, queued, handled, reason) =
            match &self.slots[*self.table.get(name).ok_or("unknown_name")?] {
                Slot::Live { process, .. } => {
                    let queued = process.mailbox.len();
                    (
                        process.status(),
                        process.cap,
                        process.machine.meter.used(),
                        queued,
                        process.handled,
                        String::new(),
                    )
                }
                Slot::Ended {
                    reason,
                    cap,
                    handled,
                    ..
                } => (
                    "ended",
                    *cap,
                    0,
                    0,
                    *handled,
                    format!(",\"reason\":\"{}\"", reason.as_str()),
                ),
                Slot::Free { .. } => unreachable!(),
            };
        Ok(format!(
            "\"state\":\"{state}\",\"cap\":{cap},\"used\":{used},\"queued\":{queued},\"handled\":{handled}{reason}"
        ))
    }

    fn snapshot(&self, id: f64, request: &Request) -> Result<Option<Vec<u8>>, &'static str> {
        let Field::Is(name) = &request.name else {
            return Err("bad_request");
        };
        let slot = *self.table.get(name).ok_or("unknown_name")?;
        match &self.slots[slot] {
            Slot::Ended { reason, .. } => Ok(Some(ended(id, *reason))),
            Slot::Live { process, .. } => {
                if process.status() != "idle" {
                    return Err("busy");
                }
                let limits = encode::Limits {
                    line: self.config.line,
                    depth: self.config.json_depth,
                    names: &self.names,
                };
                let snap_val = sched::unwrap_async_snapshot(
                    &self.kinds[process.kind].program,
                    &self.names,
                    &process.machine.region,
                    process.state,
                );
                encode::snapshot(id, &process.machine.region, &limits, snap_val).map(Some)
            }
            Slot::Free { .. } => unreachable!(),
        }
    }
}
