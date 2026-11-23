use std::cmp::Ordering;
use std::collections::HashMap;
use std::sync::OnceLock;

use super::number::units_of;
use tts_kernel::bytecode::{Builtin, Op, Program, bound};
use tts_kernel::names::{LENGTH, SIZE, as_index};
use tts_kernel::object::{Part, high, low, pair};
use tts_kernel::region::{Region, SPARE};
use tts_kernel::value::{Tag, Value};
use tts_kernel::{End, Meter};

const HOST: u32 = u32::MAX;
const RECORD: usize = 2;

pub enum Step {
    Paused,
    Returned(Value),
    Ended(End),
}

pub struct Machine {
    pub region: Region,
    pub meter: Meter,
    literals: HashMap<u32, Value>,
    depth_limit: u32,
    function: u32,
    pc: u32,
    last_loc: Option<(u32, u32)>,
    base: usize,
    top: usize,
    depth: u32,
    reserved: usize,
    spared: usize,
}

impl Machine {
    pub fn new(region: Region, meter: Meter, depth_limit: u32) -> Machine {
        Machine {
            region,
            meter,
            literals: HashMap::new(),
            depth_limit,
            function: HOST,
            pc: 0,
            last_loc: None,
            base: 0,
            top: 0,
            depth: 0,
            reserved: 0,
            spared: 0,
        }
    }

    pub fn start(&mut self, program: &Program, arguments: [Value; 2]) -> Result<(), End> {
        self.start_fn(program, program.handle, &arguments)
    }

    pub fn start_fn(
        &mut self,
        program: &Program,
        callee: u32,
        arguments: &[Value],
    ) -> Result<(), End> {
        self.literals = HashMap::new();
        self.last_loc = Some((callee, 0));
        let params = program.functions[callee as usize].params as usize;
        self.reserve(params.max(arguments.len()), usize::MAX)?;
        for (slot, &argument) in arguments.iter().enumerate() {
            self.region.set_slot(slot, argument.bits());
        }
        for slot in arguments.len()..params {
            self.region.set_slot(slot, Value::UNDEFINED.bits());
        }
        (self.function, self.top) = (HOST, params);
        self.enter(program, callee)
    }

    pub fn run(&mut self, program: &Program, fuel: &mut i64) -> Step {
        match self.execute(program, fuel) {
            Ok(Some(value)) => {
                self.last_loc = None;
                Step::Returned(value)
            }
            Ok(None) => Step::Paused,
            Err(end) => {
                self.literals = HashMap::new();
                Step::Ended(end)
            }
        }
    }

    pub fn fault_location<'a>(&self, program: &'a Program) -> Option<(&'a str, u32, u32)> {
        let (fn_idx, pc) = self.last_loc?;
        let func = program.functions.get(fn_idx as usize)?;
        let &(line, col) = func.spans.get(pc as usize)?;
        if line == 0 {
            return None;
        }
        let file = program.files.get(func.file as usize)?.as_str();
        Some((file, line, col))
    }

    fn reserve(&mut self, slots: usize, bound: usize) -> Result<(), End> {
        if slots > self.reserved {
            let bytes = (slots - self.reserved) * 8;
            let spare = bytes.saturating_sub(bound);
            if self.spared + spare > SPARE {
                return Err(End::Memory);
            }
            self.meter.charge(bytes - spare)?;
            self.spared += spare;
            self.reserved = slots;
            self.region.reserve_stack(slots)?;
        }
        Ok(())
    }

    fn release(&mut self, slots: usize, bound: usize) {
        let bytes = (self.reserved - slots) * 8;
        let spare = bytes.saturating_sub(bound);
        self.meter.refund(bytes - spare);
        self.spared -= spare;
        self.reserved = slots;
        self.region.release_stack(slots);
    }

    fn enter(&mut self, program: &Program, callee: u32) -> Result<(), End> {
        if self.depth >= self.depth_limit {
            return Err(End::Stack);
        }
        let function = &program.functions[callee as usize];
        let base = self.top - function.params as usize;
        let before = self.reserved;
        self.reserve(base + function.frame as usize, bound(function))?;
        let record = base + function.slots as usize;
        self.region
            .set_slot(record, pair(self.pc as usize, self.function as usize));
        self.region.set_slot(record + 1, pair(self.base, before));
        (self.function, self.pc, self.base, self.top) = (callee, 0, base, record + RECORD);
        self.depth += 1;
        Ok(())
    }

    fn leave(&mut self, program: &Program) -> Option<Value> {
        let result = self.pop();
        let function = &program.functions[self.function as usize];
        let record = self.base + function.slots as usize;
        let (from, frame) = (self.region.slot(record), self.region.slot(record + 1));
        self.depth -= 1;
        self.release(high(frame), bound(function));
        if high(from) as u32 == HOST {
            self.literals = HashMap::new();
            self.release(0, usize::MAX);
            return Some(result);
        }
        self.top = self.base;
        (self.function, self.pc, self.base) = (high(from) as u32, low(from) as u32, low(frame));
        self.push(result);
        None
    }

    fn push(&mut self, value: Value) {
        self.region.set_slot(self.top, value.bits());
        self.top += 1;
    }

    fn pop(&mut self) -> Value {
        self.top -= 1;
        Value::from_bits(self.region.slot(self.top))
    }

    fn peek(&self, below: usize) -> Value {
        Value::from_bits(self.region.slot(self.top - 1 - below))
    }

    fn truthy(&self, value: Value) -> bool {
        match value.tag() {
            Tag::Number => value.as_number().is_some_and(|n| n != 0.0 && !n.is_nan()),
            Tag::Undefined | Tag::Null | Tag::False => false,
            Tag::Str => !self.region.units(value).is_empty(),
            Tag::True | Tag::Arr | Tag::Obj | Tag::Map => true,
        }
    }

    fn texts(&self, a: Value, b: Value, fuel: &mut i64) -> (&[u16], &[u16]) {
        let (left, right) = (self.region.units(a), self.region.units(b));
        *fuel -= left.len().min(right.len()) as i64 / 16;
        (left, right)
    }

    fn equal(&self, a: Value, b: Value, fuel: &mut i64) -> bool {
        match (a.tag(), b.tag()) {
            (Tag::Number, Tag::Number) => a.as_number() == b.as_number(),
            (Tag::Str, Tag::Str) => {
                let (left, right) = self.texts(a, b, fuel);
                left == right
            }
            _ => a == b,
        }
    }

    fn unsupported(&self, program: &Program, situation: u8) -> End {
        static LOG: OnceLock<bool> = OnceLock::new();
        if *LOG.get_or_init(|| {
            std::env::var_os("TTS_LOG_UNSUPPORTED").is_some_and(|value| !value.is_empty())
        }) {
            let name = &program.functions[self.function as usize].name;
            eprintln!("unsupported situation={situation} fn={name}");
        }
        End::Unsupported
    }

    fn compare(
        &self,
        program: &Program,
        a: Value,
        b: Value,
        fuel: &mut i64,
    ) -> Result<Option<Ordering>, End> {
        match (a.tag(), b.tag()) {
            (Tag::Number, Tag::Number) => Ok(a.as_number().partial_cmp(&b.as_number())),
            (Tag::Str, Tag::Str) => {
                let (left, right) = self.texts(a, b, fuel);
                Ok(Some(left.cmp(right)))
            }
            _ => Err(self.unsupported(program, 3)),
        }
    }

    fn add(&mut self, program: &Program, a: Value, b: Value, fuel: &mut i64) -> Result<Value, End> {
        let mut digits = [0; 32];
        let parts = match (a.tag(), b.tag()) {
            (Tag::Str, Tag::Str) => [Part::Held(a), Part::Held(b)],
            (Tag::Str, Tag::Number) => [
                Part::Held(a),
                Part::Units(units_of(b.as_number().unwrap_or(0.0), &mut digits)),
            ],
            (Tag::Number, Tag::Str) => [
                Part::Units(units_of(a.as_number().unwrap_or(0.0), &mut digits)),
                Part::Held(b),
            ],
            _ => return Err(self.unsupported(program, 1)),
        };
        let joined = self.region.join(&mut self.meter, parts)?;
        *fuel -= self.region.units(joined).len() as i64 / 8;
        Ok(joined)
    }

    fn arithmetic(
        &mut self,
        program: &Program,
        apply: impl Fn(f64, f64) -> f64,
    ) -> Result<(), End> {
        let b = self.pop();
        let a = self.pop();
        match (a.as_number(), b.as_number()) {
            (Some(x), Some(y)) => self.push(Value::number(apply(x, y))),
            _ => return Err(self.unsupported(program, 2)),
        }
        Ok(())
    }

    fn ordered(
        &mut self,
        program: &Program,
        fuel: &mut i64,
        accept: impl Fn(Ordering) -> bool,
    ) -> Result<(), End> {
        let b = self.pop();
        let a = self.pop();
        let order = self.compare(program, a, b, fuel)?;
        self.push(Value::boolean(order.is_some_and(accept)));
        Ok(())
    }

    fn element(&self, program: &Program, array: Value, index: Value) -> Result<usize, End> {
        match array.tag() {
            Tag::Undefined | Tag::Null => Err(End::Error),
            Tag::Arr => index
                .as_number()
                .and_then(as_index)
                .map(|at| at as usize)
                .ok_or_else(|| self.unsupported(program, 5)),
            _ => Err(self.unsupported(program, 4)),
        }
    }

    fn relative_index(
        &self,
        program: &Program,
        arg: Option<Value>,
        default: usize,
        len: usize,
    ) -> Result<usize, End> {
        let Some(val) = arg.filter(|&v| v != Value::UNDEFINED) else {
            return Ok(default);
        };
        let Some(n) = val.as_number() else {
            return Err(self.unsupported(program, 8));
        };
        if n.is_nan() || n == 0.0 || n == f64::NEG_INFINITY {
            return Ok(0);
        }
        if n == f64::INFINITY {
            return Ok(len);
        }
        let t = n.trunc();
        if t <= -(len as f64) {
            Ok(0)
        } else if t < 0.0 {
            Ok((len as i64 + (t as i64)) as usize)
        } else if t >= len as f64 {
            Ok(len)
        } else {
            Ok(t as usize)
        }
    }

    fn clamped_pos(
        &self,
        program: &Program,
        arg: Option<Value>,
        default: usize,
        len: usize,
    ) -> Result<usize, End> {
        let Some(val) = arg.filter(|&v| v != Value::UNDEFINED) else {
            return Ok(default);
        };
        let Some(n) = val.as_number() else {
            return Err(self.unsupported(program, 8));
        };
        if n.is_nan() || n <= 0.0 {
            Ok(0)
        } else if n >= len as f64 {
            Ok(len)
        } else {
            Ok(n.trunc() as usize)
        }
    }

    fn new_map(&mut self, program: &Program, argc: u8, fuel: &mut i64) -> Result<Value, End> {
        let init = (argc == 1).then(|| self.pop());
        let map = self.region.new_map(&mut self.meter)?;
        let Some(arg) = init else {
            return Ok(map);
        };
        if arg.is_nullish() {
            return Ok(map);
        }
        if arg.tag() != Tag::Arr {
            return Err(self.unsupported(program, 8));
        }
        let len = self.region.array_len(arg);
        for i in 0..len {
            *fuel -= 1;
            let entry = self.region.item(arg, i);
            if entry.tag() != Tag::Arr || self.region.array_len(entry) != 2 {
                return Err(self.unsupported(program, 8));
            }
            let k = self.region.item(entry, 0);
            if k.tag() != Tag::Str {
                return Err(self.unsupported(program, 8));
            }
            let v = self.region.item(entry, 1);
            self.region.map_set(&mut self.meter, map, k, v, fuel)?;
        }
        Ok(map)
    }

    fn builtin(
        &mut self,
        program: &Program,
        builtin: Builtin,
        argc: u8,
        fuel: &mut i64,
    ) -> Result<Value, End> {
        let mut args = [Value::UNDEFINED; 2];
        for i in (0..argc as usize).rev() {
            args[i] = self.pop();
        }
        let recv = self.pop();
        let arg = |idx: usize| (idx < argc as usize).then_some(args[idx]);

        match builtin {
            Builtin::Pop => {
                if recv.tag() != Tag::Arr {
                    return Err(End::Error);
                }
                Ok(self.region.pop_array(recv))
            }
            Builtin::Slice => match recv.tag() {
                Tag::Str => {
                    let len = self.region.units(recv).len();
                    let from = self.relative_index(program, arg(0), 0, len)?;
                    let to = self.relative_index(program, arg(1), len, len)?;
                    let count = to.saturating_sub(from);
                    *fuel -= count as i64 / 8;
                    self.region.slice_string(&mut self.meter, recv, from, count)
                }
                Tag::Arr => {
                    let len = self.region.array_len(recv);
                    let from = self.relative_index(program, arg(0), 0, len)?;
                    let to = self.relative_index(program, arg(1), len, len)?;
                    let count = to.saturating_sub(from);
                    *fuel -= count as i64;
                    let out = self.region.new_array(&mut self.meter, count)?;
                    for i in 0..count {
                        let item = self.region.item(recv, from + i);
                        self.region.set_item(out, i, item);
                    }
                    Ok(out)
                }
                _ => Err(End::Error),
            },
            Builtin::IndexOf => match recv.tag() {
                Tag::Str => {
                    let needle_val = args[0];
                    if needle_val.tag() != Tag::Str {
                        return Err(self.unsupported(program, 8));
                    }
                    let hay = self.region.units(recv);
                    let start = self.clamped_pos(program, arg(1), 0, hay.len())?;
                    let hay = self.region.units(recv);
                    let needle = self.region.units(needle_val);
                    if needle.is_empty() {
                        return Ok(Value::number(start as f64));
                    }
                    if start + needle.len() > hay.len() {
                        return Ok(Value::number(-1.0));
                    }
                    let last = hay.len() - needle.len();
                    for pos in start..=last {
                        *fuel -= 1 + (needle.len() as i64 / 32);
                        if &hay[pos..pos + needle.len()] == needle {
                            return Ok(Value::number(pos as f64));
                        }
                    }
                    Ok(Value::number(-1.0))
                }
                Tag::Arr => {
                    let len = self.region.array_len(recv);
                    let start = match arg(1).filter(|&v| v != Value::UNDEFINED) {
                        None => 0usize,
                        Some(v) => {
                            let Some(n) = v.as_number() else {
                                return Err(self.unsupported(program, 8));
                            };
                            if n == f64::INFINITY {
                                return Ok(Value::number(-1.0));
                            } else if n.is_nan() || n == 0.0 || n == f64::NEG_INFINITY {
                                0
                            } else {
                                let t = n.trunc();
                                if t >= len as f64 {
                                    return Ok(Value::number(-1.0));
                                } else if t >= 0.0 {
                                    t as usize
                                } else if t <= -(len as f64) {
                                    0
                                } else {
                                    (len as i64 + (t as i64)) as usize
                                }
                            }
                        }
                    };
                    let search = args[0];
                    for idx in start..len {
                        *fuel -= 1;
                        let item = self.region.item(recv, idx);
                        if self.equal(item, search, fuel) {
                            return Ok(Value::number(idx as f64));
                        }
                    }
                    Ok(Value::number(-1.0))
                }
                _ => Err(End::Error),
            },
            Builtin::StartsWith => {
                if recv.tag() != Tag::Str {
                    return Err(End::Error);
                }
                if args[0].tag() != Tag::Str {
                    return Err(self.unsupported(program, 8));
                }
                let hay_len = self.region.units(recv).len();
                let pos = self.clamped_pos(program, arg(1), 0, hay_len)?;
                let hay = self.region.units(recv);
                let needle = self.region.units(args[0]);
                *fuel -= needle.len() as i64 / 16;
                Ok(Value::boolean(hay[pos..].starts_with(needle)))
            }
            Builtin::EndsWith => {
                if recv.tag() != Tag::Str {
                    return Err(End::Error);
                }
                if args[0].tag() != Tag::Str {
                    return Err(self.unsupported(program, 8));
                }
                let hay_len = self.region.units(recv).len();
                let end_pos = self.clamped_pos(program, arg(1), hay_len, hay_len)?;
                let hay = self.region.units(recv);
                let needle = self.region.units(args[0]);
                *fuel -= needle.len() as i64 / 16;
                Ok(Value::boolean(hay[..end_pos].ends_with(needle)))
            }
            Builtin::CharCodeAt => {
                if recv.tag() != Tag::Str {
                    return Err(End::Error);
                }
                let Some(n) = args[0].as_number() else {
                    return Err(self.unsupported(program, 8));
                };
                let units = self.region.units(recv);
                let code = if n.is_nan() || n == 0.0 {
                    units.first().map_or(f64::NAN, |&u| f64::from(u))
                } else if !n.is_finite() {
                    f64::NAN
                } else {
                    let t = n.trunc();
                    if t < 0.0 || t >= units.len() as f64 {
                        f64::NAN
                    } else {
                        f64::from(units[t as usize])
                    }
                };
                Ok(Value::number(code))
            }
            Builtin::MapGet => {
                if recv.tag() != Tag::Map {
                    return Err(End::Error);
                }
                if args[0].tag() != Tag::Str {
                    return Err(self.unsupported(program, 8));
                }
                Ok(self.region.map_get(recv, args[0], fuel))
            }
            Builtin::MapSet => {
                if recv.tag() != Tag::Map {
                    return Err(End::Error);
                }
                if args[0].tag() != Tag::Str {
                    return Err(self.unsupported(program, 8));
                }
                self.region
                    .map_set(&mut self.meter, recv, args[0], args[1], fuel)
            }
            Builtin::MapHas => {
                if recv.tag() != Tag::Map {
                    return Err(End::Error);
                }
                if args[0].tag() != Tag::Str {
                    return Err(self.unsupported(program, 8));
                }
                Ok(Value::boolean(self.region.map_has(recv, args[0], fuel)))
            }
            Builtin::MapDelete => {
                if recv.tag() != Tag::Map {
                    return Err(End::Error);
                }
                if args[0].tag() != Tag::Str {
                    return Err(self.unsupported(program, 8));
                }
                Ok(Value::boolean(self.region.map_delete(recv, args[0], fuel)))
            }
            Builtin::MapEntries => match recv.tag() {
                Tag::Arr => Ok(recv),
                Tag::Map => self.region.map_entries_array(&mut self.meter, recv, fuel),
                Tag::Undefined | Tag::Null => Err(End::Error),
                _ => Err(self.unsupported(program, 8)),
            },
        }
    }

    fn execute(&mut self, program: &Program, fuel: &mut i64) -> Result<Option<Value>, End> {
        loop {
            if *fuel <= 0 {
                return Ok(None);
            }
            *fuel -= 1;
            self.last_loc = Some((self.function, self.pc));
            let op = program.functions[self.function as usize].code[self.pc as usize];
            self.pc += 1;
            match op {
                Op::Number(at) => self.push(Value::number(program.numbers[at as usize])),
                Op::Text(at) => {
                    let text = match self.literals.get(&at).copied() {
                        Some(text) => text,
                        None => {
                            let units = &program.texts[at as usize];
                            *fuel -= units.len() as i64 / 8;
                            let text = self.region.new_string(&mut self.meter, units)?;
                            self.literals.insert(at, text);
                            text
                        }
                    };
                    self.push(text);
                }
                Op::Undefined => self.push(Value::UNDEFINED),
                Op::Null => self.push(Value::NULL),
                Op::True => self.push(Value::TRUE),
                Op::False => self.push(Value::FALSE),
                Op::Load(slot) => self.push(Value::from_bits(
                    self.region.slot(self.base + slot as usize),
                )),
                Op::Store(slot) => {
                    let value = self.pop();
                    self.region
                        .set_slot(self.base + slot as usize, value.bits());
                }
                Op::Pop => self.top -= 1,
                Op::Object(shape) => {
                    let keys = &program.shapes[shape as usize];
                    *fuel -= keys.len() as i64;
                    let object = self.region.new_object(&mut self.meter, keys)?;
                    for entry in (0..keys.len()).rev() {
                        let value = self.pop();
                        self.region.set_field(object, entry, value);
                    }
                    self.push(object);
                }
                Op::Array(len) => {
                    *fuel -= i64::from(len);
                    let array = self.region.new_array(&mut self.meter, len as usize)?;
                    for at in (0..len as usize).rev() {
                        let item = self.pop();
                        self.region.set_item(array, at, item);
                    }
                    self.push(array);
                }
                Op::NewMap(argc) => {
                    let map = self.new_map(program, argc, fuel)?;
                    self.push(map);
                }
                Op::Get(key) => {
                    let target = self.pop();
                    self.push(match target.tag() {
                        Tag::Undefined | Tag::Null => return Err(End::Error),
                        Tag::Obj => self.region.field(target, key, fuel),
                        _ => Value::UNDEFINED,
                    });
                }
                Op::Length => {
                    let target = self.pop();
                    self.push(match target.tag() {
                        Tag::Undefined | Tag::Null => return Err(End::Error),
                        Tag::Obj => self.region.field(target, LENGTH, fuel),
                        Tag::Arr => Value::number(self.region.array_len(target) as f64),
                        Tag::Str => Value::number(self.region.units(target).len() as f64),
                        _ => Value::UNDEFINED,
                    });
                }
                Op::Size => {
                    let target = self.pop();
                    self.push(match target.tag() {
                        Tag::Undefined | Tag::Null => return Err(End::Error),
                        Tag::Obj => self.region.field(target, SIZE, fuel),
                        Tag::Map => Value::number(self.region.map_size(target) as f64),
                        _ => Value::UNDEFINED,
                    });
                }
                Op::Set(key) => {
                    let value = self.pop();
                    let target = self.pop();
                    match target.tag() {
                        Tag::Obj => self.region.put(&mut self.meter, target, key, value, fuel)?,
                        Tag::Arr | Tag::Map => return Err(self.unsupported(program, 7)),
                        _ => return Err(End::Error),
                    }
                }
                Op::Index => {
                    let index = self.pop();
                    let array = self.pop();
                    let at = self.element(program, array, index)?;
                    let inside = at < self.region.array_len(array);
                    self.push(if inside {
                        self.region.item(array, at)
                    } else {
                        Value::UNDEFINED
                    });
                }
                Op::SetIndex => {
                    let value = self.pop();
                    let index = self.pop();
                    let array = self.pop();
                    if matches!(array.tag(), Tag::Number | Tag::True | Tag::False | Tag::Str) {
                        return Err(End::Error);
                    }
                    let at = self.element(program, array, index)?;
                    match at.cmp(&self.region.array_len(array)) {
                        Ordering::Less => self.region.set_item(array, at, value),
                        Ordering::Equal => {
                            let _ = self.region.push(&mut self.meter, array, value, fuel)?;
                        }
                        Ordering::Greater => return Err(self.unsupported(program, 6)),
                    }
                }
                Op::Receiver => {
                    if self.peek(0).is_nullish() {
                        return Err(End::Error);
                    }
                }
                Op::Push => {
                    let item = self.pop();
                    let array = self.pop();
                    if array.tag() != Tag::Arr {
                        return Err(End::Error);
                    }
                    let len = self.region.push(&mut self.meter, array, item, fuel)?;
                    self.push(Value::number(len as f64));
                }
                Op::Builtin(builtin, argc) => {
                    let out = self.builtin(program, builtin, argc, fuel)?;
                    self.push(out);
                }
                Op::Call(callee) => self.enter(program, callee)?,
                Op::Return => {
                    if let Some(result) = self.leave(program) {
                        return Ok(Some(result));
                    }
                }
                Op::Jump(to) => self.pc = to,
                Op::JumpIfNot(to) => {
                    let test = self.pop();
                    if !self.truthy(test) {
                        self.pc = to;
                    }
                }
                Op::And(to) | Op::Or(to) => {
                    if self.truthy(self.peek(0)) == (op == Op::Or(to)) {
                        self.pc = to;
                    } else {
                        self.top -= 1;
                    }
                }
                Op::Not => {
                    let value = self.pop();
                    self.push(Value::boolean(!self.truthy(value)));
                }
                Op::Neg => {
                    let value = self.pop();
                    self.push(Value::number(
                        -value
                            .as_number()
                            .ok_or_else(|| self.unsupported(program, 2))?,
                    ));
                }
                Op::Add => {
                    let b = self.pop();
                    let a = self.pop();
                    let sum = match (a.as_number(), b.as_number()) {
                        (Some(x), Some(y)) => Value::number(x + y),
                        _ => self.add(program, a, b, fuel)?,
                    };
                    self.push(sum);
                }
                Op::Sub => self.arithmetic(program, |x, y| x - y)?,
                Op::Mul => self.arithmetic(program, |x, y| x * y)?,
                Op::Div => self.arithmetic(program, |x, y| x / y)?,
                Op::Rem => self.arithmetic(program, |x, y| x % y)?,
                Op::Lt => self.ordered(program, fuel, Ordering::is_lt)?,
                Op::Le => self.ordered(program, fuel, Ordering::is_le)?,
                Op::Gt => self.ordered(program, fuel, Ordering::is_gt)?,
                Op::Ge => self.ordered(program, fuel, Ordering::is_ge)?,
                Op::Eq | Op::Ne => {
                    let b = self.pop();
                    let a = self.pop();
                    let same = self.equal(a, b, fuel);
                    self.push(Value::boolean(same == (op == Op::Eq)));
                }
            }
        }
    }
}
