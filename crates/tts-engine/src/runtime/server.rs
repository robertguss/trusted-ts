use std::collections::{HashMap, VecDeque};
use std::mem;

use crate::engine::copy::PreservingCopier;
use crate::engine::interp::{Machine, Step};
use tts_kernel::bytecode::{CAPS_FROM, Program};
use tts_kernel::image::Image;
use tts_kernel::names::Names;
use tts_kernel::region::{Region, Releases};
use tts_kernel::value::{Tag, Value};
use tts_kernel::{End, Meter};

use super::encode;
use super::io::Output;
use super::mailbox::Message;
use super::protocol::{self, Field, Request, done, ended, failure, is, valid_id};
use super::sched::Process;
use super::wire_check::{Check, Outcome};
use super::{Config, Kind, OVERHEAD, Runtime, Slot};

fn is_capability_answer(program: &Program, names: &Names, image: &Image) -> bool {
    let root = image.root();
    if !program.async_handle || root.tag() != Tag::Obj {
        return false;
    }
    const FROM: [u16; 4] = [b'f' as u16, b'r' as u16, b'o' as u16, b'm' as u16];
    const TAG: [u16; 3] = [b't' as u16, b'a' as u16, b'g' as u16];
    const PEER: [u16; 4] = [b'p' as u16, b'e' as u16, b'e' as u16, b'r' as u16];

    let mut from = Value::UNDEFINED;
    let mut tag = Value::UNDEFINED;
    for index in 0..image.object_len(root) {
        let (key, value) = image.object_entry(root, index);
        let key = match u32::try_from(key) {
            Ok(name) => names.units(name),
            Err(_) => image.units(Value::from_bits(key)),
        };
        if key == FROM {
            from = value;
        } else if key == TAG {
            tag = value;
        } else if key == PEER {
            return false;
        }
    }
    from.tag() == Tag::Str
        && tag.tag() == Tag::Str
        && CAPS_FROM.iter().enumerate().any(|(bit, kind)| {
            program.caps_from_mask & (1 << bit) != 0
                && kind.encode_utf16().eq(image.units(from).iter().copied())
        })
}

impl Runtime {
    pub fn serializes_workflows(&self, name: &str) -> bool {
        let units: Vec<_> = name.encode_utf16().collect();
        self.table.get(&units).is_some_and(|&slot| {
            matches!(&self.slots[slot], Slot::Live { process, .. }
                if self.kinds[process.kind].program.async_handle)
        })
    }

    pub fn abort_suspended_workflow(&mut self, name: &str) -> bool {
        let units: Vec<_> = name.encode_utf16().collect();
        let Some(&slot) = self.table.get(&units) else {
            return false;
        };
        let Slot::Live { process, .. } = &mut self.slots[slot] else {
            return false;
        };
        if !process.abort_suspended_workflow(&self.kinds[process.kind].program, &self.names) {
            return false;
        }
        if process.needs_turn() {
            self.wake(slot);
        }
        true
    }

    pub fn inspect_cps_state(&self, name: &str) -> Option<Vec<u8>> {
        let units: Vec<_> = name.encode_utf16().collect();
        let &slot = self.table.get(&units)?;
        let Slot::Live { process, .. } = &self.slots[slot] else {
            return None;
        };
        let limits = encode::Limits {
            line: self.config.line,
            depth: self.config.json_depth,
            names: &self.names,
        };
        process.inspect_cps_state(&self.kinds[process.kind].program, &limits)
    }

    pub fn headless(config: Config, kinds: Vec<Kind>, names: Names) -> Runtime {
        #[cfg(target_os = "linux")]
        // SAFETY: `PR_SET_THP_DISABLE` takes scalar integer arguments (`1, 0, 0, 0`) and mutates only the current process's transparent-hugepage attribute so 16 MiB sparse actor regions do not fault 2 MiB hugepages and breach the 32 MiB host `VmHWM` bound.
        unsafe {
            libc::prctl(libc::PR_SET_THP_DISABLE, 1, 0, 0, 0);
        }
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

    pub fn poll_lines(&self) -> usize {
        self.config.poll_lines
    }

    pub fn has_work(&self) -> bool {
        !self.ready.is_empty() || !self.releases.is_empty()
    }

    pub fn ingest_line(&mut self, line: &[u8]) {
        let reply = if line.len() > self.config.line {
            Some(failure(None, "too_large"))
        } else {
            self.request(line)
        };
        self.output.extend(reply);
    }

    pub fn step_slice(&mut self) {
        self.releases.step();
        if let Some((id, generation)) = self.ready.pop_front() {
            self.turn(id, generation);
        }
    }

    pub fn take_replies(&mut self) -> Vec<Vec<u8>> {
        self.output.take_buffered()
    }

    pub fn run_line_until_idle(&mut self, line: &[u8]) -> Vec<String> {
        self.ingest_line(line);
        while self.has_work() {
            self.step_slice();
        }
        self.take_replies()
            .into_iter()
            .map(|bytes| String::from_utf8_lossy(&bytes).into_owned())
            .collect()
    }

    pub fn execute_line(
        &mut self,
        line: &[u8],
        max_slices: usize,
    ) -> Result<Vec<String>, &'static str> {
        self.ingest_line(line);
        let mut slices = 0usize;
        while !self.ready.is_empty() {
            if slices >= max_slices {
                return Err("non_terminating_turn");
            }
            let Some((id, generation)) = self.ready.pop_front() else {
                break;
            };
            slices += 1;
            self.releases.step();
            self.turn(id, generation);
        }
        self.releases.step();
        Ok(self
            .take_replies()
            .into_iter()
            .map(|bytes| String::from_utf8_lossy(&bytes).into_owned())
            .collect())
    }

    pub(super) fn request(&mut self, line: &[u8]) -> Option<Vec<u8>> {
        let Ok(mut request) = protocol::read(line, self.config.json_depth, &self.names) else {
            return Some(failure(None, "bad_request"));
        };
        let Some(id) = valid_id(&request.id) else {
            return Some(failure(None, "bad_request"));
        };
        let Field::Is(op) = &request.op else {
            return Some(failure(Some(id), "bad_request"));
        };
        let outcome = if is(op, "spawn") {
            if let Some(image) = request.state.take() {
                match super::json::state_value(image, &self.names) {
                    Ok(decoded) => request.state = Some(decoded),
                    Err(_) => return Some(failure(Some(id), "bad_request")),
                }
            }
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
        let do_migrate = match request.migrate {
            Field::Absent => false,
            Field::Is(b) => b,
            Field::Wrong => return Err("bad_request"),
        };
        if do_migrate && request.state.is_none() {
            return Err("bad_request");
        }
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
        if !fits {
            return Err("no_memory");
        }
        if do_migrate {
            let prev_ty = program.prev_state.as_ref().ok_or("no_migrate")?;
            if program.migrate.is_none() {
                return Err("no_migrate");
            }
            let mut chk = Check::new(prev_ty, start);
            let mut fuel = i64::MAX / 4;
            loop {
                match chk.step(prev_ty, start, &self.names, &mut fuel) {
                    Outcome::Pending => fuel = i64::MAX / 4,
                    Outcome::Fits => break,
                    Outcome::Misfit(_) => return Err("bad_state"),
                }
            }
        }
        let mut region = Region::map(cap, program.spare(self.config.depth)).ok_or("no_memory")?;
        let mut meter = Meter::new(cap, self.config.alloc);
        let state = if do_migrate {
            let mig_fn = program.migrate.ok_or("no_migrate")?;
            let Some(mut mig_region) = Region::map(cap, program.spare(self.config.depth)) else {
                self.releases.push(region);
                return Err("no_memory");
            };
            let mut mig_meter = Meter::new(cap, self.config.alloc);
            let Ok(old_val) = mig_meter
                .charge(OVERHEAD)
                .and_then(|()| mig_region.load(&mut mig_meter, start))
            else {
                self.releases.push(mig_region);
                self.releases.push(region);
                return Err("no_memory");
            };
            let mut mig_machine = Machine::new(mig_region, mig_meter, self.config.depth);
            mig_machine.set_json_depth(self.config.json_depth);
            let outcome = match mig_machine.start_fn(program, mig_fn, &[old_val]) {
                Err(end) => Step::Ended(end),
                Ok(()) => loop {
                    let mut slice = i64::MAX / 4;
                    match mig_machine.run_with_names(program, &self.names, &mut slice) {
                        Step::Paused => continue,
                        done => break done,
                    }
                },
            };
            let migrated_val = match outcome {
                Step::Returned(val) => val,
                Step::Ended(End::Memory) => {
                    self.releases.push(mig_machine.region);
                    self.releases.push(region);
                    return Err("no_memory");
                }
                _ => {
                    self.releases.push(mig_machine.region);
                    self.releases.push(region);
                    return Err("migrate_failed");
                }
            };
            let copied = meter.charge(OVERHEAD).and_then(|()| {
                let mut fuel = i64::MAX / 4;
                let mut copier = PreservingCopier::begin(
                    &mut mig_machine.region,
                    &mut region,
                    &mut meter,
                    &mut fuel,
                    migrated_val,
                )?;
                let root = copier.root;
                while !copier.step(&mut mig_machine.region, &mut region, &mut meter, &mut fuel)? {
                    fuel = i64::MAX / 4;
                }
                Ok(root)
            });
            self.releases.push(mig_machine.region);
            match copied {
                Ok(v) => v,
                Err(_) => {
                    self.releases.push(region);
                    return Err("no_memory");
                }
            }
        } else {
            let Ok(v) = meter
                .charge(OVERHEAD)
                .and_then(|()| region.load(&mut meter, start))
            else {
                self.releases.push(region);
                return Err("no_memory");
            };
            v
        };
        if let Some(inv_fn) = program.invariant {
            let Some(mut check_region) = Region::map(cap, program.spare(self.config.depth)) else {
                self.releases.push(region);
                return Err("no_memory");
            };
            let mut check_meter = Meter::new(cap, self.config.alloc);
            let loaded = if do_migrate {
                check_meter.charge(OVERHEAD).and_then(|()| {
                    let mut fuel = i64::MAX / 4;
                    let mut copier = PreservingCopier::begin(
                        &mut region,
                        &mut check_region,
                        &mut check_meter,
                        &mut fuel,
                        state,
                    )?;
                    let root = copier.root;
                    while !copier.step(
                        &mut region,
                        &mut check_region,
                        &mut check_meter,
                        &mut fuel,
                    )? {
                        fuel = i64::MAX / 4;
                    }
                    Ok(root)
                })
            } else {
                check_meter
                    .charge(OVERHEAD)
                    .and_then(|()| check_region.load(&mut check_meter, start))
            };
            let Ok(check_state) = loaded else {
                self.releases.push(check_region);
                self.releases.push(region);
                return Err("no_memory");
            };
            let check_state = super::sched::unwrap_async_snapshot(
                program,
                &self.names,
                &check_region,
                check_state,
            );
            let mut check_machine = Machine::new(check_region, check_meter, self.config.depth);
            check_machine.set_json_depth(self.config.json_depth);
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
        let mut machine = Machine::new(region, meter, self.config.depth);
        machine.set_json_depth(self.config.json_depth);
        let mut process = Process::new(machine, kind, state, cap);
        process.refresh_suspension(&self.kinds[kind].program, &self.names);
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
                let program = &self.kinds[process.kind].program;
                if !process.enqueue(Message { id, image }, self.config.mailbox, |image| {
                    is_capability_answer(program, &self.names, image)
                }) {
                    return Err("mailbox_full");
                }
                if process.needs_turn() {
                    self.wake(slot);
                }
            }
            Slot::Free { .. } => unreachable!(),
        }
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
                let queued_ids: Vec<f64> = process.queued_ids().collect();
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
                Slot::Live { process, .. } => process.stats(),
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
                let limits = encode::Limits {
                    line: self.config.line,
                    depth: self.config.json_depth,
                    names: &self.names,
                };
                process
                    .snapshot(id, &self.kinds[process.kind].program, &limits)
                    .map(Some)
            }
            Slot::Free { .. } => unreachable!(),
        }
    }
}
