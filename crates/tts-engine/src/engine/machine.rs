//! Core VM machine state, call stack, and non-builtin bytecode execution (`contract/contract.md` §3).

use std::cmp::Ordering;
use std::sync::OnceLock;

use super::number::units_of;
use tts_kernel::bytecode::{Builtin, Op, Program, bound};
use tts_kernel::names::{LENGTH, MESSAGE, NAME, SIZE, as_index};
use tts_kernel::object::{Part, high, low, pair};
use tts_kernel::region::{Region, SPARE};
use tts_kernel::value::{Tag, Value};
use tts_kernel::{End, Meter};

const HOST: u32 = u32::MAX;
const RECORD: usize = 2;

const fn ascii_utf16<const N: usize>(bytes: &[u8; N]) -> [u16; N] {
    let mut out = [0u16; N];
    let mut i = 0;
    while i < N {
        out[i] = bytes[i] as u16;
        i += 1;
    }
    out
}

const ERR_NAME_UTF16: [u16; 5] = ascii_utf16(b"Error");
const ERR_MSG_UTF16: [u16; 13] = ascii_utf16(b"runtime error");

pub enum Step {
    Paused,
    Returned(Value),
    Ended(End),
}

pub struct Machine {
    pub region: Region,
    pub meter: Meter,
    literals: Vec<Value>,
    typeof_strs: [Option<Value>; 5],
    json_depth: usize,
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
            literals: Vec::new(),
            typeof_strs: [None; 5],
            json_depth: 64,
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

    pub fn set_json_depth(&mut self, json_depth: usize) {
        self.json_depth = json_depth;
    }

    pub(super) fn json_depth(&self) -> usize {
        self.json_depth
    }

    pub(super) fn depth_limit(&self) -> u32 {
        self.depth_limit
    }

    pub(super) fn typeof_str(&mut self, slot: usize, ascii: &[u8]) -> Result<Value, End> {
        if let Some(cached) = self.typeof_strs[slot] {
            return Ok(cached);
        }
        let units: Vec<u16> = ascii.iter().map(|&b| u16::from(b)).collect();
        let s = self.region.new_string(&mut self.meter, &units)?;
        self.typeof_strs[slot] = Some(s);
        Ok(s)
    }

    pub fn start(&mut self, program: &Program, arguments: [Value; 2]) -> Result<(), End> {
        self.start_fn(program, program.handle, &arguments)
    }

    pub(super) fn reset_turn_caches(&mut self) {
        self.literals = Vec::new();
        self.typeof_strs = [None; 5];
    }

    pub(super) fn clear_last_loc(&mut self) {
        self.last_loc = None;
    }

    pub fn start_fn(
        &mut self,
        program: &Program,
        callee: u32,
        arguments: &[Value],
    ) -> Result<(), End> {
        self.reset_turn_caches();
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

    fn caller_frame(
        &self,
        function: &tts_kernel::bytecode::Function,
        base: usize,
    ) -> (u32, u32, usize, usize) {
        let record = base + function.slots as usize;
        let (from, frame) = (self.region.slot(record), self.region.slot(record + 1));
        (high(from) as u32, low(from) as u32, low(frame), high(frame))
    }

    fn leave(&mut self, program: &Program) -> Option<Value> {
        let result = self.pop();
        let function = &program.functions[self.function as usize];
        let (caller_fn, caller_pc, caller_base, prev_res) = self.caller_frame(function, self.base);
        self.depth -= 1;
        self.release(prev_res, bound(function));
        if caller_fn == HOST {
            self.reset_turn_caches();
            self.release(0, usize::MAX);
            return Some(result);
        }
        self.top = self.base;
        (self.function, self.pc, self.base) = (caller_fn, caller_pc, caller_base);
        self.push(result);
        None
    }

    pub(super) fn push(&mut self, value: Value) {
        self.region.set_slot(self.top, value.bits());
        self.top += 1;
    }

    pub(super) fn pop(&mut self) -> Value {
        self.top -= 1;
        Value::from_bits(self.region.slot(self.top))
    }

    #[inline(always)]
    fn truthy(&self, value: Value) -> bool {
        match value.tag() {
            Tag::Number => value.as_number().is_some_and(|n| n != 0.0 && !n.is_nan()),
            Tag::Undefined | Tag::Null | Tag::False => false,
            Tag::Str => !self.region.units(value).is_empty(),
            Tag::True | Tag::Arr | Tag::Obj | Tag::Map | Tag::Set => true,
        }
    }

    pub(super) fn texts(&self, a: Value, b: Value, fuel: &mut i64) -> (&[u16], &[u16]) {
        let (left, right) = (self.region.units(a), self.region.units(b));
        *fuel -= left.len().min(right.len()) as i64 / 16;
        (left, right)
    }

    pub(super) fn equal(&self, a: Value, b: Value, fuel: &mut i64) -> bool {
        match (a.tag(), b.tag()) {
            (Tag::Number, Tag::Number) => a.as_number() == b.as_number(),
            (Tag::Str, Tag::Str) => {
                let (left, right) = self.texts(a, b, fuel);
                left == right
            }
            _ => a == b,
        }
    }

    pub(super) fn unsupported(&self, program: &Program, situation: u8) -> End {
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

    fn new_map(&mut self, program: &Program, argc: u8, fuel: &mut i64) -> Result<Value, End> {
        let init = (argc == 1).then(|| self.pop());
        let map = self.region.new_map(&mut self.meter)?;
        let Some(arg) = init.filter(|v| !v.is_nullish()) else {
            return Ok(map);
        };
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

    fn has_handler(&self, program: &Program) -> bool {
        let (mut fn_id, mut fault_pc, mut base) = (self.function, self.pc - 1, self.base);
        loop {
            let func = &program.functions[fn_id as usize];
            if func
                .handlers
                .iter()
                .any(|h| h.start <= fault_pc && fault_pc < h.end)
            {
                return true;
            }
            let (caller_fn, caller_pc, caller_base, _) = self.caller_frame(func, base);
            if caller_fn == HOST {
                return false;
            }
            (fn_id, fault_pc, base) = (caller_fn, caller_pc - 1, caller_base);
        }
    }

    fn alloc_runtime_error(&mut self) -> Result<Value, End> {
        let name_str = self.region.new_string(&mut self.meter, &ERR_NAME_UTF16)?;
        let msg_str = self.region.new_string(&mut self.meter, &ERR_MSG_UTF16)?;
        let err_obj = self.region.new_object(&mut self.meter, &[NAME, MESSAGE])?;
        self.region.set_field(err_obj, 0, name_str);
        self.region.set_field(err_obj, 1, msg_str);
        Ok(err_obj)
    }

    pub(super) fn unwind(&mut self, program: &Program, thrown: Value) -> Result<(), End> {
        let mut fault_pc = self.pc - 1;
        loop {
            let func = &program.functions[self.function as usize];
            if let Some(h) = func
                .handlers
                .iter()
                .find(|h| h.start <= fault_pc && fault_pc < h.end)
            {
                self.top = self.base + func.slots as usize + RECORD + h.stack_depth as usize;
                self.push(thrown);
                self.pc = h.target;
                return Ok(());
            }
            let (caller_fn, caller_pc, caller_base, prev_res) = self.caller_frame(func, self.base);
            self.depth -= 1;
            self.release(prev_res, bound(func));
            if caller_fn == HOST {
                self.reset_turn_caches();
                self.release(0, usize::MAX);
                return Err(End::Error);
            }
            (self.function, self.pc, self.base) = (caller_fn, caller_pc, caller_base);
            fault_pc = self.pc - 1;
        }
    }

    pub(super) fn handle_runtime_error(&mut self, program: &Program) -> Result<(), End> {
        if !self.has_handler(program) {
            return Err(End::Error);
        }
        let err_obj = self.alloc_runtime_error()?;
        self.unwind(program, err_obj)
    }

    pub(super) fn execute_loop(
        &mut self,
        program: &Program,
        fuel: &mut i64,
        mut on_builtin: impl FnMut(&mut Self, Builtin, u8, &mut i64) -> Result<Value, End>,
    ) -> Result<Option<Value>, End> {
        let mut fuel_rem = *fuel;
        let mut pc = self.pc as usize;
        let mut base = self.base;
        let mut top = self.top;
        let mut code = program.functions[self.function as usize].code.as_slice();
        let numbers = program.numbers.as_slice();

        macro_rules! save {
            () => {{
                self.pc = pc as u32;
                self.base = base;
                self.top = top;
            }};
        }

        macro_rules! reload {
            () => {{
                pc = self.pc as usize;
                base = self.base;
                top = self.top;
                code = program.functions[self.function as usize].code.as_slice();
            }};
        }

        macro_rules! fault {
            ($end:expr) => {{
                let err: End = $end;
                save!();
                *fuel = fuel_rem;
                self.last_loc = Some((self.function, (pc - 1) as u32));
                if err == End::Error {
                    self.handle_runtime_error(program)?;
                    reload!();
                    continue;
                }
                return Err(err);
            }};
        }

        macro_rules! try_vm {
            ($expr:expr) => {
                match $expr {
                    Ok(v) => v,
                    Err(e) => fault!(e),
                }
            };
        }

        loop {
            if fuel_rem <= 0 {
                save!();
                *fuel = fuel_rem;
                return Ok(None);
            }
            fuel_rem -= 1;
            let op = code[pc];
            pc += 1;
            match op {
                Op::Load(slot) => {
                    let bits = self.region.slot(base + slot as usize);
                    self.region.set_slot(top, bits);
                    top += 1;
                }
                Op::Store(slot) => {
                    top -= 1;
                    let bits = self.region.slot(top);
                    self.region.set_slot(base + slot as usize, bits);
                }
                Op::Number(at) => {
                    self.region
                        .set_slot(top, Value::number(numbers[at as usize]).bits());
                    top += 1;
                }
                Op::Jump(to) => pc = to as usize,
                Op::JumpIfNot(to) => {
                    top -= 1;
                    let test = Value::from_bits(self.region.slot(top));
                    if !self.truthy(test) {
                        pc = to as usize;
                    }
                }
                Op::Pop => top -= 1,
                Op::Add => {
                    top -= 2;
                    let a = Value::from_bits(self.region.slot(top));
                    let b = Value::from_bits(self.region.slot(top + 1));
                    let sum = match (a.as_number(), b.as_number()) {
                        (Some(x), Some(y)) => Value::number(x + y),
                        _ => try_vm!(self.add(program, a, b, &mut fuel_rem)),
                    };
                    self.region.set_slot(top, sum.bits());
                    top += 1;
                }
                Op::Sub | Op::Mul | Op::Div | Op::Rem => {
                    top -= 2;
                    let a = Value::from_bits(self.region.slot(top));
                    let b = Value::from_bits(self.region.slot(top + 1));
                    let out = match (a.as_number(), b.as_number()) {
                        (Some(x), Some(y)) => Value::number(match op {
                            Op::Sub => x - y,
                            Op::Mul => x * y,
                            Op::Div => x / y,
                            _ => x % y,
                        }),
                        _ => fault!(self.unsupported(program, 2)),
                    };
                    self.region.set_slot(top, out.bits());
                    top += 1;
                }
                Op::Lt | Op::Le | Op::Gt | Op::Ge => {
                    top -= 2;
                    let a = Value::from_bits(self.region.slot(top));
                    let b = Value::from_bits(self.region.slot(top + 1));
                    let hit = match (a.as_number(), b.as_number()) {
                        (Some(x), Some(y)) => match op {
                            Op::Lt => x < y,
                            Op::Le => x <= y,
                            Op::Gt => x > y,
                            _ => x >= y,
                        },
                        _ => {
                            let order = try_vm!(self.compare(program, a, b, &mut fuel_rem));
                            order.is_some_and(|ord| match op {
                                Op::Lt => ord.is_lt(),
                                Op::Le => ord.is_le(),
                                Op::Gt => ord.is_gt(),
                                _ => ord.is_ge(),
                            })
                        }
                    };
                    self.region.set_slot(top, Value::boolean(hit).bits());
                    top += 1;
                }
                Op::Eq | Op::Ne => {
                    top -= 2;
                    let a = Value::from_bits(self.region.slot(top));
                    let b = Value::from_bits(self.region.slot(top + 1));
                    let same = match (a.as_number(), b.as_number()) {
                        (Some(x), Some(y)) => x == y,
                        _ if a.tag() == Tag::Str && b.tag() == Tag::Str => {
                            self.equal(a, b, &mut fuel_rem)
                        }
                        _ => a == b,
                    };
                    self.region
                        .set_slot(top, Value::boolean(same == (op == Op::Eq)).bits());
                    top += 1;
                }
                Op::Index => {
                    top -= 2;
                    let array = Value::from_bits(self.region.slot(top));
                    let index = Value::from_bits(self.region.slot(top + 1));
                    let at = try_vm!(self.element(program, array, index));
                    let val = if at < self.region.array_len(array) {
                        self.region.item(array, at)
                    } else {
                        Value::UNDEFINED
                    };
                    self.region.set_slot(top, val.bits());
                    top += 1;
                }
                Op::Push => {
                    top -= 2;
                    let array = Value::from_bits(self.region.slot(top));
                    let item = Value::from_bits(self.region.slot(top + 1));
                    if array.tag() != Tag::Arr {
                        fault!(End::Error);
                    }
                    let len =
                        try_vm!(
                            self.region
                                .push(&mut self.meter, array, item, &mut fuel_rem)
                        );
                    self.region.set_slot(top, Value::number(len as f64).bits());
                    top += 1;
                }
                Op::Get(key) => {
                    top -= 1;
                    let target = Value::from_bits(self.region.slot(top));
                    let val = match target.tag() {
                        Tag::Obj => self.region.field(target, key, &mut fuel_rem),
                        Tag::Undefined | Tag::Null => fault!(End::Error),
                        _ => Value::UNDEFINED,
                    };
                    self.region.set_slot(top, val.bits());
                    top += 1;
                }
                Op::Length => {
                    top -= 1;
                    let target = Value::from_bits(self.region.slot(top));
                    let val = match target.tag() {
                        Tag::Arr => Value::number(self.region.array_len(target) as f64),
                        Tag::Str => Value::number(self.region.units(target).len() as f64),
                        Tag::Obj => self.region.field(target, LENGTH, &mut fuel_rem),
                        Tag::Undefined | Tag::Null => fault!(End::Error),
                        _ => Value::UNDEFINED,
                    };
                    self.region.set_slot(top, val.bits());
                    top += 1;
                }
                Op::Size => {
                    top -= 1;
                    let target = Value::from_bits(self.region.slot(top));
                    let val = match target.tag() {
                        Tag::Map | Tag::Set => {
                            Value::number(self.region.map_size(target.as_map_view()) as f64)
                        }
                        Tag::Obj => self.region.field(target, SIZE, &mut fuel_rem),
                        Tag::Undefined | Tag::Null => fault!(End::Error),
                        _ => Value::UNDEFINED,
                    };
                    self.region.set_slot(top, val.bits());
                    top += 1;
                }
                Op::And(to) | Op::Or(to) => {
                    let top_val = Value::from_bits(self.region.slot(top - 1));
                    if self.truthy(top_val) == (op == Op::Or(to)) {
                        pc = to as usize;
                    } else {
                        top -= 1;
                    }
                }
                Op::Not => {
                    let val = Value::from_bits(self.region.slot(top - 1));
                    self.region
                        .set_slot(top - 1, Value::boolean(!self.truthy(val)).bits());
                }
                Op::Neg => {
                    let val = Value::from_bits(self.region.slot(top - 1));
                    let Some(n) = val.as_number() else {
                        fault!(self.unsupported(program, 2));
                    };
                    self.region.set_slot(top - 1, Value::number(-n).bits());
                }
                Op::Undefined | Op::Null | Op::True | Op::False => {
                    let val = match op {
                        Op::Undefined => Value::UNDEFINED,
                        Op::Null => Value::NULL,
                        Op::True => Value::TRUE,
                        _ => Value::FALSE,
                    };
                    self.region.set_slot(top, val.bits());
                    top += 1;
                }
                Op::Text(at) => {
                    let idx = at as usize;
                    let text = if let Some(&cached) = self.literals.get(idx)
                        && cached != Value::UNDEFINED
                    {
                        cached
                    } else {
                        let units = &program.texts[idx];
                        fuel_rem -= units.len() as i64 / 8;
                        let text = try_vm!(self.region.new_string(&mut self.meter, units));
                        if idx >= self.literals.len() {
                            self.literals.resize(idx + 1, Value::UNDEFINED);
                        }
                        self.literals[idx] = text;
                        text
                    };
                    self.region.set_slot(top, text.bits());
                    top += 1;
                }
                Op::Set(key) => {
                    top -= 2;
                    let target = Value::from_bits(self.region.slot(top));
                    let value = Value::from_bits(self.region.slot(top + 1));
                    match target.tag() {
                        Tag::Obj => {
                            try_vm!(self.region.put(
                                &mut self.meter,
                                target,
                                key,
                                value,
                                &mut fuel_rem
                            ));
                        }
                        Tag::Arr | Tag::Map | Tag::Set => fault!(self.unsupported(program, 7)),
                        _ => fault!(End::Error),
                    }
                }
                Op::SetIndex => {
                    top -= 3;
                    let array = Value::from_bits(self.region.slot(top));
                    let index = Value::from_bits(self.region.slot(top + 1));
                    let value = Value::from_bits(self.region.slot(top + 2));
                    if matches!(array.tag(), Tag::Number | Tag::True | Tag::False | Tag::Str) {
                        fault!(End::Error);
                    }
                    let at = try_vm!(self.element(program, array, index));
                    match at.cmp(&self.region.array_len(array)) {
                        Ordering::Less => self.region.set_item(array, at, value),
                        Ordering::Equal => {
                            let _ = try_vm!(self.region.push(
                                &mut self.meter,
                                array,
                                value,
                                &mut fuel_rem
                            ));
                        }
                        Ordering::Greater => fault!(self.unsupported(program, 6)),
                    }
                }
                Op::Receiver => {
                    if Value::from_bits(self.region.slot(top - 1)).is_nullish() {
                        fault!(End::Error);
                    }
                }
                Op::Object(shape) => {
                    let keys = &program.shapes[shape as usize];
                    fuel_rem -= keys.len() as i64;
                    let object = try_vm!(self.region.new_object(&mut self.meter, keys));
                    for entry in (0..keys.len()).rev() {
                        top -= 1;
                        let value = Value::from_bits(self.region.slot(top));
                        self.region.set_field(object, entry, value);
                    }
                    self.region.set_slot(top, object.bits());
                    top += 1;
                }
                Op::Array(len) => {
                    fuel_rem -= i64::from(len);
                    let array = try_vm!(self.region.new_array(&mut self.meter, len as usize));
                    for at in (0..len as usize).rev() {
                        top -= 1;
                        let item = Value::from_bits(self.region.slot(top));
                        self.region.set_item(array, at, item);
                    }
                    self.region.set_slot(top, array.bits());
                    top += 1;
                }
                Op::NewMap(argc) => {
                    save!();
                    let made = self.new_map(program, argc, &mut fuel_rem);
                    top = self.top;
                    let map = try_vm!(made);
                    self.region.set_slot(top, map.bits());
                    top += 1;
                }
                Op::Call(callee) => {
                    save!();
                    try_vm!(self.enter(program, callee));
                    reload!();
                }
                Op::Return => {
                    save!();
                    if let Some(result) = self.leave(program) {
                        *fuel = fuel_rem;
                        return Ok(Some(result));
                    }
                    reload!();
                }
                Op::Throw => {
                    top -= 1;
                    let thrown = Value::from_bits(self.region.slot(top));
                    save!();
                    *fuel = fuel_rem;
                    self.last_loc = Some((self.function, (pc - 1) as u32));
                    self.unwind(program, thrown)?;
                    reload!();
                }
                Op::Builtin(builtin, argc) => {
                    save!();
                    *fuel = fuel_rem;
                    let made = on_builtin(self, builtin, argc, fuel);
                    fuel_rem = *fuel;
                    top = self.top;
                    let out = try_vm!(made);
                    self.region.set_slot(top, out.bits());
                    top += 1;
                }
            }
        }
    }
}
