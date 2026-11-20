use std::cmp::Ordering;
use std::collections::HashMap;
use std::sync::OnceLock;

use super::names::LENGTH;
use super::number::{as_index, units_of};
use super::object::{Part, high, low, pair};
use super::region::{Region, SPARE};
use super::value::{Tag, Value};
use super::{End, Meter};
use crate::compiler::bytecode::{Function, Op, Program};

const HOST: u32 = u32::MAX;
const RECORD: usize = 2;

fn bound(function: &Function) -> usize {
    256 + 16 * function.slots as usize
}

impl Program {
    pub fn spare(&self, depth: u32) -> usize {
        let over =
            |function: &Function| (function.frame as usize * 8).saturating_sub(bound(function));
        let worst = self.functions.iter().map(over).max().unwrap_or(0);
        worst.saturating_mul(depth as usize).min(SPARE)
    }
}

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
            base: 0,
            top: 0,
            depth: 0,
            reserved: 0,
            spared: 0,
        }
    }

    pub fn start(&mut self, program: &Program, arguments: [Value; 2]) -> Result<(), End> {
        self.literals = HashMap::new();
        let params = program.functions[program.handle as usize].params as usize;
        self.reserve(params.max(arguments.len()), usize::MAX)?;
        for (slot, argument) in arguments.into_iter().enumerate() {
            self.region.set_slot(slot, argument.bits());
        }
        for slot in arguments.len()..params {
            self.region.set_slot(slot, Value::UNDEFINED.bits());
        }
        (self.function, self.top) = (HOST, params);
        self.enter(program, program.handle)
    }

    pub fn run(&mut self, program: &Program, fuel: &mut i64) -> Step {
        match self.execute(program, fuel) {
            Ok(Some(value)) => Step::Returned(value),
            Ok(None) => Step::Paused,
            Err(end) => {
                self.literals = HashMap::new();
                Step::Ended(end)
            }
        }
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
            Tag::True | Tag::Arr | Tag::Obj => true,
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

    fn execute(&mut self, program: &Program, fuel: &mut i64) -> Result<Option<Value>, End> {
        loop {
            if *fuel <= 0 {
                return Ok(None);
            }
            *fuel -= 1;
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
                Op::Set(key) => {
                    let value = self.pop();
                    let target = self.pop();
                    match target.tag() {
                        Tag::Obj => self.region.put(&mut self.meter, target, key, value, fuel)?,
                        Tag::Arr => return Err(self.unsupported(program, 7)),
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
