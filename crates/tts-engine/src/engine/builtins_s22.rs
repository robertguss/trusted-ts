//! Slice 22 Engine Contract v19 builtins: `encodeURIComponent`, `decodeURIComponent`, `btoa`, `atob`, and linear-time `RegExp` (`contract.md` §2.3, §3.3).

use super::alloc::{check_str_capacity, push_u16_checked, require_tag};
use super::machine::Machine;
use super::regex::{CompiledRegex, RegexMatch, find_at};
use tts_kernel::End;
use tts_kernel::bytecode::{Builtin, Program};
use tts_kernel::value::{Tag, Value};

const HEX: [u8; 16] = *b"0123456789ABCDEF";
const B64: [u8; 64] = *b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

pub fn encode_uri_component(units: &[u16], max_alloc: usize) -> Result<Vec<u16>, End> {
    let (mut out, mut utf8) = (Vec::with_capacity(units.len()), [0u8; 4]);
    for dec in char::decode_utf16(units.iter().copied()) {
        let ch = dec.map_err(|_| End::Error)?;
        if ch.is_ascii_alphanumeric()
            || matches!(ch, '-' | '_' | '.' | '!' | '~' | '*' | '\'' | '(' | ')')
        {
            push_u16_checked(&mut out, &[ch as u16], max_alloc)?;
        } else {
            for &b in ch.encode_utf8(&mut utf8).as_bytes() {
                push_u16_checked(
                    &mut out,
                    &[
                        0x25,
                        u16::from(HEX[(b >> 4) as usize]),
                        u16::from(HEX[(b & 15) as usize]),
                    ],
                    max_alloc,
                )?;
            }
        }
    }
    Ok(out)
}

fn read_pct(units: &[u16], pos: usize) -> Result<u8, End> {
    let nib = |u: u16| {
        char::from_u32(u32::from(u))
            .and_then(|c| c.to_digit(16))
            .map(|d| d as u8)
            .ok_or(End::Error)
    };
    if pos + 2 >= units.len() || units[pos] != 0x25 {
        return Err(End::Error);
    }
    Ok((nib(units[pos + 1])? << 4) | nib(units[pos + 2])?)
}

pub fn decode_uri_component(units: &[u16], max_alloc: usize) -> Result<Vec<u16>, End> {
    let (mut out, mut i, mut buf) = (Vec::with_capacity(units.len()), 0, [0u16; 2]);
    while i < units.len() {
        if units[i] != 0x25 {
            push_u16_checked(&mut out, &units[i..=i], max_alloc)?;
            i += 1;
            continue;
        }
        let b0 = read_pct(units, i)?;
        i += 3;
        if b0 < 0x80 {
            push_u16_checked(&mut out, &[u16::from(b0)], max_alloc)?;
            continue;
        }
        let len = match b0 {
            0xC2..=0xDF => 2,
            0xE0..=0xEF => 3,
            0xF0..=0xF4 => 4,
            _ => return Err(End::Error),
        };
        let mut bytes = [b0, 0, 0, 0];
        for slot in &mut bytes[1..len] {
            let cont = read_pct(units, i)?;
            if (cont & 0xC0) != 0x80 {
                return Err(End::Error);
            }
            *slot = cont;
            i += 3;
        }
        let ch = std::str::from_utf8(&bytes[..len])
            .map_err(|_| End::Error)?
            .chars()
            .next()
            .ok_or(End::Error)?;
        push_u16_checked(&mut out, ch.encode_utf16(&mut buf), max_alloc)?;
    }
    Ok(out)
}

pub fn btoa(units: &[u16], max_alloc: usize) -> Result<Vec<u16>, End> {
    if units.iter().any(|&u| u > 0xFF) {
        return Err(End::Error);
    }
    let out_len = units.len().div_ceil(3).saturating_mul(4);
    check_str_capacity(out_len, max_alloc)?;
    let mut out = Vec::with_capacity(out_len);
    for c in units.chunks(3) {
        let (b0, b1, b2) = (
            c[0] as usize,
            c.get(1).copied().unwrap_or(0) as usize,
            c.get(2).copied().unwrap_or(0) as usize,
        );
        let pad = |cond, idx| u16::from(if cond { B64[idx] } else { b'=' });
        out.extend_from_slice(&[
            u16::from(B64[b0 >> 2]),
            u16::from(B64[((b0 & 3) << 4) | (b1 >> 4)]),
            pad(c.len() > 1, ((b1 & 15) << 2) | (b2 >> 6)),
            pad(c.len() > 2, b2 & 63),
        ]);
    }
    Ok(out)
}

pub fn atob(units: &[u16], max_alloc: usize) -> Result<Vec<u16>, End> {
    let val = |u: u16| {
        u8::try_from(u)
            .ok()
            .and_then(|b| B64.iter().position(|&x| x == b))
            .map(|i| i as u8)
            .ok_or(End::Error)
    };
    let mut clean: Vec<u16> = units
        .iter()
        .copied()
        .filter(|&u| !matches!(u, 9 | 10 | 12 | 13 | 32))
        .collect();
    if clean.len().is_multiple_of(4) {
        for _ in 0..2 {
            if clean.last() == Some(&0x3D) {
                clean.pop();
            }
        }
    }
    if clean.len() % 4 == 1 {
        return Err(End::Error);
    }
    let out_len = (clean.len() / 4) * 3 + (clean.len() % 4).saturating_sub(1);
    check_str_capacity(out_len, max_alloc)?;
    let mut out = Vec::with_capacity(out_len);
    for c in clean.chunks(4) {
        let (a, b) = (val(c[0])?, val(c[1])?);
        out.push(u16::from((a << 2) | (b >> 4)));
        if let Some(&cu) = c.get(2) {
            let cv = val(cu)?;
            out.push(u16::from(((b & 15) << 4) | (cv >> 2)));
            if let Some(&du) = c.get(3) {
                out.push(u16::from(((cv & 3) << 6) | val(du)?));
            }
        }
    }
    Ok(out)
}

fn append_sub(
    repl: &[u16],
    hay: &[u16],
    m: &RegexMatch,
    caps: u8,
    out: &mut Vec<u16>,
    max_alloc: usize,
) -> Result<(), End> {
    let mut i = 0;
    while i < repl.len() {
        let sub = (repl[i] == 0x24 && i + 1 < repl.len())
            .then(|| match repl[i + 1] {
                0x24 => Some((&[0x24u16][..], 2)),
                0x26 => Some((&hay[m.start..m.end], 2)),
                0x60 => Some((&hay[..m.start], 2)),
                0x27 => Some((&hay[m.end..], 2)),
                d1 @ 0x30..=0x39 => {
                    let v1 = (d1 - 0x30) as u8;
                    let nn = repl
                        .get(i + 2)
                        .copied()
                        .filter(|&d| (0x30..=0x39).contains(&d))
                        .map(|d| v1 * 10 + (d - 0x30) as u8);
                    let pick = nn
                        .filter(|&k| k >= 1 && k <= caps)
                        .map(|k| (k, 3))
                        .or_else(|| (v1 >= 1 && v1 <= caps).then_some((v1, 2)));
                    pick.map(|(k, adv)| (m.capture(k).map_or(&[][..], |(s, e)| &hay[s..e]), adv))
                }
                _ => None,
            })
            .flatten();
        let (part, adv) = sub.unwrap_or((&repl[i..=i], 1));
        push_u16_checked(out, part, max_alloc)?;
        i += adv;
    }
    Ok(())
}

pub fn regex_replace_units(
    re: &CompiledRegex,
    hay: &[u16],
    repl: &[u16],
    max_alloc: usize,
    fuel: &mut i64,
) -> Result<Option<Vec<u16>>, End> {
    let (mut ms, mut pos) = (Vec::new(), 0usize);
    while pos <= hay.len() {
        let Some(m) = find_at(re, hay, pos, fuel) else {
            break;
        };
        pos = if m.end == m.start { m.end + 1 } else { m.end };
        ms.push(m);
        if !re.is_global() {
            break;
        }
    }
    if ms.is_empty() {
        return Ok(None);
    }
    let (mut out, mut last) = (Vec::with_capacity(hay.len()), 0usize);
    for m in &ms {
        push_u16_checked(&mut out, &hay[last..m.start], max_alloc)?;
        append_sub(repl, hay, m, re.num_captures(), &mut out, max_alloc)?;
        last = m.end;
    }
    push_u16_checked(&mut out, &hay[last..], max_alloc)?;
    Ok(Some(out))
}

pub fn regex_split_spans(
    re: &CompiledRegex,
    hay: &[u16],
    fuel: &mut i64,
) -> Vec<Option<(usize, usize)>> {
    if hay.is_empty() {
        return if find_at(re, hay, 0, fuel).is_some() {
            Vec::new()
        } else {
            vec![Some((0, 0))]
        };
    }
    let (mut segs, mut p, mut q) = (Vec::new(), 0usize, 0usize);
    while q < hay.len() {
        let Some(m) = find_at(re, hay, q, fuel) else {
            break;
        };
        if m.start == hay.len() {
            break;
        }
        if m.end == p {
            q = p + 1;
            continue;
        }
        segs.push(Some((p, m.start)));
        segs.extend((1..=re.num_captures()).map(|k| m.capture(k)));
        p = m.end;
        q = p;
    }
    segs.push(Some((p, hay.len())));
    segs
}

impl Machine {
    fn slice_spans(
        &mut self,
        recv: Value,
        spans: Vec<Option<(usize, usize)>>,
    ) -> Result<Value, End> {
        let arr = self.region.new_array(&mut self.meter, spans.len())?;
        for (i, seg) in spans.into_iter().enumerate() {
            let v = match seg {
                Some((s, e)) => self.region.slice_string(&mut self.meter, recv, s, e - s)?,
                None => Value::UNDEFINED,
            };
            self.region.set_item(arr, i, v);
        }
        Ok(arr)
    }

    pub(super) fn builtin_s22(
        &mut self,
        program: &Program,
        builtin: Builtin,
        recv: Value,
        args: [Value; 2],
        fuel: &mut i64,
    ) -> Result<Value, End> {
        let max_alloc = self.meter.largest();
        match builtin {
            Builtin::EncodeUriComponent
            | Builtin::DecodeUriComponent
            | Builtin::Btoa
            | Builtin::Atob => {
                self.require_str_arg(program, recv, 10)?;
                let u = self.region.units(recv);
                *fuel -= (u.len() as i64 / 4).max(1);
                let out = match builtin {
                    Builtin::EncodeUriComponent => encode_uri_component(u, max_alloc)?,
                    Builtin::DecodeUriComponent => decode_uri_component(u, max_alloc)?,
                    Builtin::Btoa => btoa(u, max_alloc)?,
                    _ => atob(u, max_alloc)?,
                };
                self.region.new_string(&mut self.meter, &out)
            }
            Builtin::RegexTest => {
                self.require_str_arg(program, recv, 10)?;
                self.require_str_arg(program, args[0], 10)?;
                let re = CompiledRegex::compile_spec(self.region.units(args[0]))
                    .map_err(|_| End::Error)?;
                Ok(Value::boolean(
                    find_at(&re, self.region.units(recv), 0, fuel).is_some(),
                ))
            }
            Builtin::RegexMatch | Builtin::RegexSplit => {
                require_tag(recv, Tag::Str)?;
                self.require_str_arg(program, args[0], 10)?;
                let re = CompiledRegex::compile_spec(self.region.units(args[0]))
                    .map_err(|_| End::Error)?;
                let spans = if builtin == Builtin::RegexSplit {
                    regex_split_spans(&re, self.region.units(recv), fuel)
                } else {
                    let hay = self.region.units(recv);
                    if !re.is_global() {
                        find_at(&re, hay, 0, fuel).map_or_else(Vec::new, |m| {
                            std::iter::once(Some((m.start, m.end)))
                                .chain((1..=re.num_captures()).map(|k| m.capture(k)))
                                .collect()
                        })
                    } else {
                        let (mut acc, mut pos) = (Vec::new(), 0usize);
                        while pos <= hay.len() {
                            let Some(m) = find_at(&re, hay, pos, fuel) else {
                                break;
                            };
                            acc.push(Some((m.start, m.end)));
                            pos = if m.end == m.start { m.end + 1 } else { m.end };
                        }
                        acc
                    }
                };
                if builtin == Builtin::RegexMatch && spans.is_empty() {
                    Ok(Value::NULL)
                } else {
                    self.slice_spans(recv, spans)
                }
            }
            Builtin::RegexReplace => {
                require_tag(recv, Tag::Str)?;
                self.require_str_arg(program, args[0], 10)?;
                self.require_str_arg(program, args[1], 8)?;
                let re = CompiledRegex::compile_spec(self.region.units(args[0]))
                    .map_err(|_| End::Error)?;
                match regex_replace_units(
                    &re,
                    self.region.units(recv),
                    self.region.units(args[1]),
                    max_alloc,
                    fuel,
                )? {
                    Some(u) => self.region.new_string(&mut self.meter, &u),
                    None => Ok(recv),
                }
            }
            _ => unreachable!(),
        }
    }
}
