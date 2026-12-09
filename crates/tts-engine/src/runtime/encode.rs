use std::mem::size_of;

use super::protocol::{open, quote};
use tts_kernel::names::Names;
use tts_kernel::object::{FWD, high, kind};
use tts_kernel::region::Region;
use tts_kernel::value::{Tag, Value};
use tts_kernel::{End, Meter};

struct Frame {
    head: usize,
    chunk: usize,
    next: usize,
    new: bool,
    kind: FrameKind,
    depth: usize,
    close_entry: bool,
    any: bool,
}

#[derive(Clone, Copy)]
enum FrameKind {
    Array,
    Object,
    Map,
    Set,
}

fn moved(regions: [&Region; 2], value: Value, new: bool) -> (Value, bool) {
    if value.is_ref() && !new && kind(regions[0].get(value.index())) == FWD {
        (value.with_index(high(regions[0].get(value.index()))), true)
    } else {
        (value, new)
    }
}

pub enum Progress {
    Pending,
    Done,
    TooLarge,
    BadReply,
}

pub struct Limits<'a> {
    pub line: usize,
    pub depth: usize,
    pub names: &'a Names,
}

pub struct Encoder {
    pub line: String,
    stack: Vec<Frame>,
    held: usize,
    started: bool,
    allow_collections: bool,
}

impl Encoder {
    pub fn new(id: f64) -> Encoder {
        Encoder {
            line: open(Some(id)),
            stack: Vec::new(),
            held: 0,
            started: false,
            allow_collections: false,
        }
    }

    fn for_snapshot(id: f64) -> Encoder {
        Encoder {
            allow_collections: true,
            ..Encoder::new(id)
        }
    }

    pub fn held(&self) -> usize {
        self.held
    }

    fn charge(&mut self, meter: &mut Meter) -> Result<(), End> {
        let held = self.line.capacity() + self.stack.capacity() * size_of::<Frame>();
        meter.charge(held - self.held)?;
        self.held = held;
        Ok(())
    }

    fn value(
        &mut self,
        regions: [&Region; 2],
        limits: &Limits,
        value: Value,
        new: bool,
        fuel: &mut i64,
    ) -> bool {
        let (value, new) = moved(regions, value, new);
        let region = regions[usize::from(new)];
        let mut digits = ryu_js::Buffer::new();
        match value.tag() {
            Tag::Number => self.line.push_str(match value.as_number() {
                Some(number) if number.is_finite() => digits.format_finite(number),
                _ => "null",
            }),
            Tag::Undefined | Tag::Null => self.line.push_str("null"),
            Tag::False => self.line.push_str("false"),
            Tag::True => self.line.push_str("true"),
            Tag::Str => {
                *fuel -= region.units(value).len() as i64 / 8;
                quote(region.units(value), &mut self.line, limits.line);
            }
            Tag::Map | Tag::Set if !self.allow_collections => return false,
            Tag::Arr | Tag::Obj | Tag::Map | Tag::Set => {
                let (kind, opening, extra_depth) = match value.tag() {
                    Tag::Arr => (FrameKind::Array, "[", 0),
                    Tag::Obj => (FrameKind::Object, "{", 0),
                    Tag::Map => (FrameKind::Map, "{\"__tts_map\":[", 1),
                    Tag::Set => (FrameKind::Set, "{\"__tts_set\":[", 1),
                    _ => return false,
                };
                let head = value.index();
                *fuel -= self.stack.len() as i64 / 8;
                let depth = self.stack.last().map_or(2, |parent| {
                    parent.depth
                        + if matches!(parent.kind, FrameKind::Map) {
                            3
                        } else {
                            1
                        }
                });
                if depth + extra_depth > limits.depth
                    || self
                        .stack
                        .iter()
                        .any(|frame| frame.head == head && frame.new == new)
                {
                    return false;
                }
                self.line.push_str(opening);
                self.stack.push(Frame {
                    head,
                    chunk: head,
                    next: 0,
                    new,
                    kind,
                    depth,
                    close_entry: false,
                    any: false,
                });
            }
        }
        true
    }

    pub fn step(
        &mut self,
        regions: [&Region; 2],
        limits: &Limits,
        reply: Value,
        meter: &mut Meter,
        fuel: &mut i64,
    ) -> Result<Progress, End> {
        self.step_field("reply", regions, limits, reply, meter, fuel)
    }

    pub fn step_field(
        &mut self,
        field: &str,
        regions: [&Region; 2],
        limits: &Limits,
        reply: Value,
        meter: &mut Meter,
        fuel: &mut i64,
    ) -> Result<Progress, End> {
        if !self.started && reply != Value::UNDEFINED {
            self.line.push_str(",\"");
            self.line.push_str(field);
            self.line.push_str("\":");
            if !self.value(regions, limits, reply, false, fuel) {
                return Ok(Progress::BadReply);
            }
        }
        self.started = true;
        loop {
            self.charge(meter)?;
            if self.line.len() >= limits.line {
                return Ok(Progress::TooLarge);
            }
            let Some(frame) = self.stack.last_mut() else {
                self.line.push('}');
                return Ok(Progress::Done);
            };
            if *fuel <= 0 {
                return Ok(Progress::Pending);
            }
            *fuel -= 1;
            let region = regions[usize::from(frame.new)];
            let (value, new) = match frame.kind {
                FrameKind::Map | FrameKind::Set => {
                    if frame.close_entry {
                        self.line.push(']');
                        frame.close_entry = false;
                    }
                    let is_map = matches!(frame.kind, FrameKind::Map);
                    let container =
                        Value::reference(if is_map { Tag::Map } else { Tag::Set }, frame.head);
                    if frame.next == region.map_used(container) {
                        self.line.push_str("]}");
                        self.stack.pop();
                        continue;
                    }
                    let (key, value) = region.map_entry(container, frame.next);
                    frame.next += 1;
                    if key == Value::UNDEFINED {
                        continue;
                    }
                    if frame.any {
                        self.line.push(',');
                    }
                    frame.any = true;
                    if is_map {
                        if frame.depth + 2 > limits.depth {
                            return Ok(Progress::BadReply);
                        }
                        self.line.push('[');
                    }
                    let (key, key_new) = moved(regions, key, frame.new);
                    let units = regions[usize::from(key_new)].units(key);
                    *fuel -= units.len() as i64 / 8;
                    quote(units, &mut self.line, limits.line);
                    if !is_map {
                        continue;
                    }
                    if value == Value::UNDEFINED {
                        self.line.push(']');
                        continue;
                    }
                    self.line.push(',');
                    frame.close_entry = true;
                    (value, frame.new)
                }
                FrameKind::Array => {
                    let container = Value::reference(Tag::Arr, frame.head);
                    if frame.next == region.array_len(container) {
                        self.line.push(']');
                        self.stack.pop();
                        continue;
                    }
                    if frame.next > 0 {
                        self.line.push(',');
                    }
                    frame.next += 1;
                    (region.item(container, frame.next - 1), frame.new)
                }
                FrameKind::Object => {
                    let (used, following) = region.chunk(frame.chunk);
                    if frame.next == used {
                        if following == 0 {
                            self.line.push('}');
                            self.stack.pop();
                        } else {
                            (frame.chunk, frame.next) = (following, 0);
                        }
                        continue;
                    }
                    frame.next += 1;
                    let (key, value) = region.entry(frame.chunk, frame.next - 1);
                    if value == Value::UNDEFINED {
                        continue;
                    }
                    let (first, new) = (!frame.any, frame.new);
                    frame.any = true;
                    if !first {
                        self.line.push(',');
                    }
                    let units = match u32::try_from(key) {
                        Ok(name) => limits.names.units(name),
                        Err(_) => {
                            let (text, new) = moved(regions, Value::from_bits(key), new);
                            regions[usize::from(new)].units(text)
                        }
                    };
                    if self.allow_collections && super::json::collection_kind(units).is_some() {
                        return Ok(Progress::BadReply);
                    }
                    *fuel -= units.len() as i64 / 8;
                    quote(units, &mut self.line, limits.line);
                    self.line.push(':');
                    (value, new)
                }
            };
            if !self.value(regions, limits, value, new, fuel) {
                return Ok(Progress::BadReply);
            }
        }
    }
}

pub fn snapshot(
    id: f64,
    region: &Region,
    limits: &Limits,
    state: Value,
) -> Result<Vec<u8>, &'static str> {
    let mut encoder = Encoder::for_snapshot(id);
    let mut meter = Meter::new(usize::MAX, usize::MAX);
    let mut fuel = i64::MAX / 2;
    loop {
        match encoder.step_field(
            "state",
            [region, region],
            limits,
            state,
            &mut meter,
            &mut fuel,
        ) {
            Ok(Progress::Pending) => fuel = i64::MAX / 2,
            Ok(Progress::Done) => return Ok(encoder.line.into_bytes()),
            Ok(Progress::TooLarge) | Err(_) => return Err("too_large"),
            Ok(Progress::BadReply) => return Err("bad_reply"),
        }
    }
}

pub(super) fn encode_standalone(
    region: &Region,
    names: &Names,
    value: Value,
    max_bytes: usize,
    max_depth: usize,
) -> Result<String, &'static str> {
    let mut encoder = Encoder {
        line: String::new(),
        stack: Vec::new(),
        held: 0,
        started: true,
        allow_collections: false,
    };
    let limits = Limits {
        line: max_bytes.saturating_add(1),
        depth: max_depth.saturating_add(1),
        names,
    };
    let mut fuel = i64::MAX / 2;
    if !encoder.value([region, region], &limits, value, false, &mut fuel) {
        return Err("return value is cyclic, too deeply nested, or contains a Map or Set");
    }
    let mut meter = Meter::new(usize::MAX, usize::MAX);
    loop {
        match encoder.step_field(
            "",
            [region, region],
            &limits,
            Value::UNDEFINED,
            &mut meter,
            &mut fuel,
        ) {
            Ok(Progress::Pending) => fuel = i64::MAX / 2,
            Ok(Progress::Done) => {
                encoder.line.pop();
                if encoder.line.len() > max_bytes {
                    return Err("encoded JSON result exceeds size limit");
                }
                return Ok(encoder.line);
            }
            Ok(Progress::TooLarge) | Err(_) => {
                return Err("encoded JSON result exceeds size limit");
            }
            Ok(Progress::BadReply) => {
                return Err("return value is cyclic, too deeply nested, or contains a Map or Set");
            }
        }
    }
}
