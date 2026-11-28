//! Slice 22 Engine Contract v19 builtins: `encodeURIComponent`, `decodeURIComponent`, `btoa`, `atob`, and linear-time `RegExp` (`contract.md` §2.3, §3.3).

use super::alloc::{check_str_capacity, push_u16_checked, require_tag};
use super::machine::Machine;
use super::regex::{CompiledRegex, RegexMatch};
use tts_kernel::End;
use tts_kernel::bytecode::{Builtin, Program};
use tts_kernel::value::{Tag, Value};

const HEX_UPPER: [u8; 16] = *b"0123456789ABCDEF";
const B64_ALPHA: [u8; 64] = *b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

fn is_uri_unescaped(ch: char) -> bool {
    ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_' | '.' | '!' | '~' | '*' | '\'' | '(' | ')')
}

pub fn encode_uri_component(units: &[u16], max_alloc: usize) -> Result<Vec<u16>, End> {
    let mut out = Vec::with_capacity(units.len());
    let mut utf8 = [0u8; 4];
    for decoded in char::decode_utf16(units.iter().copied()) {
        let ch = decoded.map_err(|_| End::Error)?;
        if is_uri_unescaped(ch) {
            push_u16_checked(&mut out, &[ch as u16], max_alloc)?;
        } else {
            for &b in ch.encode_utf8(&mut utf8).as_bytes() {
                let enc = [
                    u16::from(b'%'),
                    u16::from(HEX_UPPER[(b >> 4) as usize]),
                    u16::from(HEX_UPPER[(b & 0x0F) as usize]),
                ];
                push_u16_checked(&mut out, &enc, max_alloc)?;
            }
        }
    }
    Ok(out)
}

fn hex_nibble(u: u16) -> Result<u8, End> {
    match u {
        0x30..=0x39 => Ok((u - 0x30) as u8),
        0x41..=0x46 => Ok((u - 0x41 + 10) as u8),
        0x61..=0x66 => Ok((u - 0x61 + 10) as u8),
        _ => Err(End::Error),
    }
}

fn read_pct_byte(units: &[u16], pos: usize) -> Result<u8, End> {
    if pos + 2 >= units.len() || units[pos] != u16::from(b'%') {
        return Err(End::Error);
    }
    Ok((hex_nibble(units[pos + 1])? << 4) | hex_nibble(units[pos + 2])?)
}

pub fn decode_uri_component(units: &[u16], max_alloc: usize) -> Result<Vec<u16>, End> {
    let mut out = Vec::with_capacity(units.len());
    let mut i = 0;
    let mut u16_buf = [0u16; 2];
    while i < units.len() {
        if units[i] != u16::from(b'%') {
            push_u16_checked(&mut out, &units[i..=i], max_alloc)?;
            i += 1;
            continue;
        }
        let b0 = read_pct_byte(units, i)?;
        i += 3;
        if b0 < 0x80 {
            push_u16_checked(&mut out, &[u16::from(b0)], max_alloc)?;
            continue;
        }
        let seq_len = match b0 {
            0xC2..=0xDF => 2,
            0xE0..=0xEF => 3,
            0xF0..=0xF4 => 4,
            _ => return Err(End::Error),
        };
        let mut bytes = [b0, 0, 0, 0];
        for slot in &mut bytes[1..seq_len] {
            let cont = read_pct_byte(units, i)?;
            if (cont & 0xC0) != 0x80 {
                return Err(End::Error);
            }
            *slot = cont;
            i += 3;
        }
        let s = std::str::from_utf8(&bytes[..seq_len]).map_err(|_| End::Error)?;
        let ch = s.chars().next().ok_or(End::Error)?;
        push_u16_checked(&mut out, ch.encode_utf16(&mut u16_buf), max_alloc)?;
    }
    Ok(out)
}

pub fn btoa(units: &[u16], max_alloc: usize) -> Result<Vec<u16>, End> {
    for &u in units {
        if u > 0x00FF {
            return Err(End::Error);
        }
    }
    let out_len = units.len().div_ceil(3).saturating_mul(4);
    check_str_capacity(out_len, max_alloc)?;
    let mut out = Vec::with_capacity(out_len);
    for chunk in units.chunks(3) {
        let b0 = chunk[0] as usize;
        let b1 = chunk.get(1).copied().unwrap_or(0) as usize;
        let b2 = chunk.get(2).copied().unwrap_or(0) as usize;
        out.push(u16::from(B64_ALPHA[b0 >> 2]));
        out.push(u16::from(B64_ALPHA[((b0 & 0x03) << 4) | (b1 >> 4)]));
        out.push(if chunk.len() > 1 {
            u16::from(B64_ALPHA[((b1 & 0x0F) << 2) | (b2 >> 6)])
        } else {
            u16::from(b'=')
        });
        out.push(if chunk.len() > 2 {
            u16::from(B64_ALPHA[b2 & 0x3F])
        } else {
            u16::from(b'=')
        });
    }
    Ok(out)
}

fn b64_val(u: u16) -> Result<u8, End> {
    match u {
        0x41..=0x5A => Ok((u - 0x41) as u8),
        0x61..=0x7A => Ok((u - 0x61 + 26) as u8),
        0x30..=0x39 => Ok((u - 0x30 + 52) as u8),
        0x2B => Ok(62),
        0x2F => Ok(63),
        _ => Err(End::Error),
    }
}

pub fn atob(units: &[u16], max_alloc: usize) -> Result<Vec<u16>, End> {
    let mut clean: Vec<u16> = units
        .iter()
        .copied()
        .filter(|&u| !matches!(u, 0x09 | 0x0A | 0x0C | 0x0D | 0x20))
        .collect();
    if clean.len().is_multiple_of(4) {
        if clean.ends_with(&[u16::from(b'='), u16::from(b'=')]) {
            clean.truncate(clean.len() - 2);
        } else if clean.last() == Some(&u16::from(b'=')) {
            clean.pop();
        }
    }
    if clean.len() % 4 == 1 {
        return Err(End::Error);
    }
    let out_len = (clean.len() / 4) * 3 + (clean.len() % 4).saturating_sub(1);
    check_str_capacity(out_len, max_alloc)?;
    let mut out = Vec::with_capacity(out_len);
    for chunk in clean.chunks(4) {
        let a = b64_val(chunk[0])?;
        let b = b64_val(chunk[1])?;
        out.push(u16::from((a << 2) | (b >> 4)));
        if let Some(&c_u) = chunk.get(2) {
            let c = b64_val(c_u)?;
            out.push(u16::from(((b & 0x0F) << 4) | (c >> 2)));
            if let Some(&d_u) = chunk.get(3) {
                let d = b64_val(d_u)?;
                out.push(u16::from(((c & 0x03) << 6) | d));
            }
        }
    }
    Ok(out)
}

fn append_regex_sub(
    repl: &[u16],
    hay: &[u16],
    m: &RegexMatch,
    num_captures: u8,
    out: &mut Vec<u16>,
    max_alloc: usize,
) -> Result<(), End> {
    let mut i = 0;
    while i < repl.len() {
        if repl[i] == u16::from(b'$') && i + 1 < repl.len() {
            match repl[i + 1] {
                0x24 => {
                    push_u16_checked(out, &[u16::from(b'$')], max_alloc)?;
                    i += 2;
                    continue;
                }
                0x26 => {
                    push_u16_checked(out, &hay[m.start..m.end], max_alloc)?;
                    i += 2;
                    continue;
                }
                0x60 => {
                    push_u16_checked(out, &hay[..m.start], max_alloc)?;
                    i += 2;
                    continue;
                }
                0x27 => {
                    push_u16_checked(out, &hay[m.end..], max_alloc)?;
                    i += 2;
                    continue;
                }
                d1 @ 0x30..=0x39 => {
                    let v1 = (d1 - 0x30) as u8;
                    if let Some(&d2 @ 0x30..=0x39) = repl.get(i + 2) {
                        let nn = v1 * 10 + (d2 - 0x30) as u8;
                        if nn >= 1 && nn <= num_captures {
                            if let Some((cs, ce)) = m.capture(nn) {
                                push_u16_checked(out, &hay[cs..ce], max_alloc)?;
                            }
                            i += 3;
                            continue;
                        }
                    }
                    if v1 >= 1 && v1 <= num_captures {
                        if let Some((cs, ce)) = m.capture(v1) {
                            push_u16_checked(out, &hay[cs..ce], max_alloc)?;
                        }
                        i += 2;
                        continue;
                    }
                }
                _ => {}
            }
        }
        push_u16_checked(out, &repl[i..=i], max_alloc)?;
        i += 1;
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
    let mut matches = Vec::new();
    let mut pos = 0usize;
    while pos <= hay.len() {
        let Some(m) = re.find_at(hay, pos, fuel) else {
            break;
        };
        let next_pos = if m.end == m.start { m.end + 1 } else { m.end };
        matches.push(m);
        if !re.is_global() {
            break;
        }
        pos = next_pos;
    }
    if matches.is_empty() {
        return Ok(None);
    }
    let mut out = Vec::with_capacity(hay.len());
    let mut last_end = 0usize;
    for m in &matches {
        push_u16_checked(&mut out, &hay[last_end..m.start], max_alloc)?;
        append_regex_sub(repl, hay, m, re.num_captures(), &mut out, max_alloc)?;
        last_end = m.end;
    }
    push_u16_checked(&mut out, &hay[last_end..], max_alloc)?;
    Ok(Some(out))
}

pub fn regex_split_spans(
    re: &CompiledRegex,
    hay: &[u16],
    fuel: &mut i64,
) -> Vec<Option<(usize, usize)>> {
    if hay.is_empty() {
        return if re.find_at(hay, 0, fuel).is_some() {
            Vec::new()
        } else {
            vec![Some((0, 0))]
        };
    }
    let mut segs = Vec::new();
    let (mut p, mut q) = (0usize, 0usize);
    while q < hay.len() {
        let Some(m) = re.find_at(hay, q, fuel) else {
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
        for k in 1..=re.num_captures() {
            segs.push(m.capture(k));
        }
        p = m.end;
        q = p;
    }
    segs.push(Some((p, hay.len())));
    segs
}

impl Machine {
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
                let out = {
                    let units = self.region.units(recv);
                    *fuel -= (units.len() as i64 / 4).max(1);
                    match builtin {
                        Builtin::EncodeUriComponent => encode_uri_component(units, max_alloc)?,
                        Builtin::DecodeUriComponent => decode_uri_component(units, max_alloc)?,
                        Builtin::Btoa => btoa(units, max_alloc)?,
                        Builtin::Atob => atob(units, max_alloc)?,
                        _ => unreachable!(),
                    }
                };
                self.region.new_string(&mut self.meter, &out)
            }
            Builtin::RegexTest => {
                self.require_str_arg(program, recv, 10)?;
                self.require_str_arg(program, args[0], 10)?;
                let re = CompiledRegex::compile_spec(self.region.units(args[0]))
                    .map_err(|_| End::Error)?;
                let hit = re.find_at(self.region.units(recv), 0, fuel).is_some();
                Ok(Value::boolean(hit))
            }
            Builtin::RegexMatch => {
                require_tag(recv, Tag::Str)?;
                self.require_str_arg(program, args[0], 10)?;
                let re = CompiledRegex::compile_spec(self.region.units(args[0]))
                    .map_err(|_| End::Error)?;
                if !re.is_global() {
                    let Some(m) = re.find_at(self.region.units(recv), 0, fuel) else {
                        return Ok(Value::NULL);
                    };
                    let n = 1 + re.num_captures() as usize;
                    let arr = self.region.new_array(&mut self.meter, n)?;
                    let full = self.region.slice_string(
                        &mut self.meter,
                        recv,
                        m.start,
                        m.end - m.start,
                    )?;
                    self.region.set_item(arr, 0, full);
                    for k in 1..=re.num_captures() {
                        let item = match m.capture(k) {
                            Some((cs, ce)) => {
                                self.region
                                    .slice_string(&mut self.meter, recv, cs, ce - cs)?
                            }
                            None => Value::UNDEFINED,
                        };
                        self.region.set_item(arr, k as usize, item);
                    }
                    return Ok(arr);
                }
                let spans: Vec<(usize, usize)> = {
                    let hay = self.region.units(recv);
                    let mut acc = Vec::new();
                    let mut pos = 0usize;
                    while pos <= hay.len() {
                        let Some(m) = re.find_at(hay, pos, fuel) else {
                            break;
                        };
                        acc.push((m.start, m.end));
                        pos = if m.end == m.start { m.end + 1 } else { m.end };
                    }
                    acc
                };
                if spans.is_empty() {
                    return Ok(Value::NULL);
                }
                let arr = self.region.new_array(&mut self.meter, spans.len())?;
                for (i, (s, e)) in spans.into_iter().enumerate() {
                    let item = self.region.slice_string(&mut self.meter, recv, s, e - s)?;
                    self.region.set_item(arr, i, item);
                }
                Ok(arr)
            }
            Builtin::RegexReplace => {
                require_tag(recv, Tag::Str)?;
                self.require_str_arg(program, args[0], 10)?;
                self.require_str_arg(program, args[1], 8)?;
                let out = {
                    let re = CompiledRegex::compile_spec(self.region.units(args[0]))
                        .map_err(|_| End::Error)?;
                    let hay = self.region.units(recv);
                    let repl = self.region.units(args[1]);
                    regex_replace_units(&re, hay, repl, max_alloc, fuel)?
                };
                match out {
                    Some(units) => self.region.new_string(&mut self.meter, &units),
                    None => Ok(recv),
                }
            }
            Builtin::RegexSplit => {
                require_tag(recv, Tag::Str)?;
                self.require_str_arg(program, args[0], 10)?;
                let segs = {
                    let re = CompiledRegex::compile_spec(self.region.units(args[0]))
                        .map_err(|_| End::Error)?;
                    regex_split_spans(&re, self.region.units(recv), fuel)
                };
                let arr = self.region.new_array(&mut self.meter, segs.len())?;
                for (i, seg) in segs.into_iter().enumerate() {
                    let item = match seg {
                        Some((s, e)) => {
                            self.region.slice_string(&mut self.meter, recv, s, e - s)?
                        }
                        None => Value::UNDEFINED,
                    };
                    self.region.set_item(arr, i, item);
                }
                Ok(arr)
            }
            _ => unreachable!(),
        }
    }
}
