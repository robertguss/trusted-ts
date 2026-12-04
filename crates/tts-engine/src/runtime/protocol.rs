use std::fmt::Write;

use super::json::{Bad, Reader, Sink};
use super::wire_check::Segment;
use tts_kernel::image::Image;
use tts_kernel::names::Names;
use tts_kernel::{End, MAX_ID};

#[derive(Default)]
pub enum Field<T> {
    #[default]
    Absent,
    Wrong,
    Is(T),
}

#[derive(Default)]
pub struct Request {
    pub id: Field<f64>,
    pub op: Field<Vec<u16>>,
    pub kind: Field<Vec<u16>>,
    pub name: Field<Vec<u16>>,
    pub to: Field<Vec<u16>>,
    pub cap: Field<f64>,
    pub migrate: Field<bool>,
    pub state: Option<Image>,
    pub msg: Option<Image>,
}

fn skip(reader: &mut Reader) -> Result<(), Bad> {
    reader.value(2, &mut None).map(drop)
}

fn boolean(reader: &mut Reader) -> Result<Field<bool>, Bad> {
    match reader.peek() {
        Some(b't' | b'f') => {
            let v = reader.value(2, &mut None)?;
            if v == tts_kernel::value::Value::TRUE {
                Ok(Field::Is(true))
            } else if v == tts_kernel::value::Value::FALSE {
                Ok(Field::Is(false))
            } else {
                Ok(Field::Wrong)
            }
        }
        _ => skip(reader).map(|()| Field::Wrong),
    }
}

fn number(reader: &mut Reader) -> Result<Field<f64>, Bad> {
    if matches!(reader.peek(), Some(b'-' | b'0'..=b'9')) {
        return reader.number().map(Field::Is);
    }
    skip(reader).map(|()| Field::Wrong)
}

fn text(reader: &mut Reader) -> Result<Field<Vec<u16>>, Bad> {
    if reader.peek() == Some(b'"') {
        return reader.string().map(|()| Field::Is(reader.units.clone()));
    }
    skip(reader).map(|()| Field::Wrong)
}

pub fn is(units: &[u16], name: &str) -> bool {
    units.iter().copied().eq(name.encode_utf16())
}

pub fn read(line: &[u8], depth: usize, names: &Names) -> Result<Request, Bad> {
    let mut reader = Reader::new(str::from_utf8(line).map_err(|_| Bad)?, depth);
    let mut request = Request::default();
    let mut more = reader.opens(b'{', b'}', 1)?;
    while more {
        reader.string()?;
        let key = String::from_utf16_lossy(&reader.units);
        reader.eat(b':')?;
        match key.as_str() {
            "id" => request.id = number(&mut reader)?,
            "cap" => request.cap = number(&mut reader)?,
            "migrate" => request.migrate = boolean(&mut reader)?,
            "op" => request.op = text(&mut reader)?,
            "kind" => request.kind = text(&mut reader)?,
            "name" => request.name = text(&mut reader)?,
            "to" => request.to = text(&mut reader)?,
            "state" => {
                let mut image = Image::default();
                let root = reader.value(
                    2,
                    &mut Some(Sink {
                        image: &mut image,
                        names,
                    }),
                )?;
                image.seal(root);
                request.state = Some(image);
            }
            "msg" => {
                let mut image = Image::default();
                let root = reader.value(
                    2,
                    &mut Some(Sink {
                        image: &mut image,
                        names,
                    }),
                )?;
                image.seal(root);
                request.msg = Some(image);
            }
            _ => skip(&mut reader)?,
        }
        more = reader.more(b'}')?;
    }
    if !reader.finished() {
        return Err(Bad);
    }
    Ok(request)
}

pub fn valid_id(id: &Field<f64>) -> Option<f64> {
    match id {
        Field::Is(id) if id.fract() == 0.0 && (0.0..=MAX_ID).contains(id) => Some(*id),
        _ => None,
    }
}

pub fn open(id: Option<f64>) -> String {
    let mut buffer = ryu_js::Buffer::new();
    format!("{{\"id\":{}", id.map_or("null", |id| buffer.format(id)))
}

pub fn failure(id: Option<f64>, code: &str) -> Vec<u8> {
    format!("{},\"error\":\"{code}\"}}", open(id)).into_bytes()
}

pub fn ended(id: f64, reason: End) -> Vec<u8> {
    format!(
        "{},\"error\":\"ended\",\"reason\":\"{}\"}}",
        open(Some(id)),
        reason.as_str()
    )
    .into_bytes()
}

pub fn bad_message(id: f64, at: &[Segment], names: &Names, limit: usize) -> Vec<u8> {
    let mut out = format!("{},\"error\":\"bad_message\",\"at\":[", open(Some(id)));
    for (i, segment) in at.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        match *segment {
            Segment::Key(key) => quote(names.units(key), &mut out, limit),
            Segment::Index(index) => {
                let _ = write!(out, "{index}");
            }
        }
        if out.len() > limit {
            return failure(Some(id), "too_large");
        }
    }
    out.push_str("]}");
    if out.len() > limit {
        return failure(Some(id), "too_large");
    }
    out.into_bytes()
}

pub fn done(id: f64, body: &str) -> Vec<u8> {
    format!("{},{body}}}", open(Some(id))).into_bytes()
}

pub fn quote(units: &[u16], out: &mut String, limit: usize) {
    out.push('"');
    for unit in char::decode_utf16(units.iter().copied()) {
        if out.len() > limit {
            return;
        }
        match unit {
            Ok('"') => out.push_str("\\\""),
            Ok('\\') => out.push_str("\\\\"),
            Ok('\u{8}') => out.push_str("\\b"),
            Ok('\u{c}') => out.push_str("\\f"),
            Ok('\n') => out.push_str("\\n"),
            Ok('\r') => out.push_str("\\r"),
            Ok('\t') => out.push_str("\\t"),
            Ok(control) if control < ' ' => drop(write!(out, "\\u{:04x}", control as u32)),
            Ok(plain) => out.push(plain),
            Err(lone) => drop(write!(out, "\\u{:04x}", lone.unpaired_surrogate())),
        }
    }
    out.push('"');
}
