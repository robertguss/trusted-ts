//! Compile-time validation and spec encoding for Engine Contract v19 regular expressions (`contract.md` §2.3, §3.3).

const MAX_PATTERN_UNITS: usize = 256;
const MAX_CAPTURES: u8 = 9;
const MAX_STATES: usize = 256;

const FLAG_I: u8 = 1;
const FLAG_G: u8 = 2;
const FLAG_M: u8 = 4;
const FLAG_S: u8 = 8;

/// Validate a regex literal and encode its canonical `"<flags>\0<pattern>"` spec string.
pub(crate) fn encode_spec(pattern: &str, flags: &str) -> Result<(Box<[u16]>, bool), String> {
    let flag_units: Vec<u16> = flags.encode_utf16().collect();
    let flag_bits = parse_flags(&flag_units)?;
    let pat_units: Vec<u16> = pattern.encode_utf16().collect();
    validate_pattern(&pat_units)?;
    let mut spec = Vec::with_capacity(flag_units.len() + 1 + pat_units.len());
    spec.extend_from_slice(&flag_units);
    spec.push(0);
    spec.extend_from_slice(&pat_units);
    Ok((spec.into_boxed_slice(), (flag_bits & FLAG_G) != 0))
}

fn parse_flags(units: &[u16]) -> Result<u8, String> {
    let mut bits = 0u8;
    for &u in units {
        let bit = match u {
            0x69 => FLAG_I,
            0x67 => FLAG_G,
            0x6D => FLAG_M,
            0x73 => FLAG_S,
            _ => {
                let ch = char::from_u32(u32::from(u)).unwrap_or('?');
                return Err(format!(
                    "regex flag '{ch}' is not supported (only i, g, m, s are allowed)"
                ));
            }
        };
        if (bits & bit) != 0 {
            return Err("duplicate regex flag".to_string());
        }
        bits |= bit;
    }
    Ok(bits)
}

fn validate_pattern(units: &[u16]) -> Result<(), String> {
    if units.len() > MAX_PATTERN_UNITS {
        return Err(format!(
            "regex pattern exceeds maximum length of {MAX_PATTERN_UNITS} UTF-16 code units"
        ));
    }
    let mut v = Validator {
        units,
        pos: 0,
        captures: 0,
        depth: 0,
    };
    let states = v.parse_alt()?;
    if v.pos != units.len() {
        return Err("unmatched ')' in regex".to_string());
    }
    if states.saturating_add(1) > MAX_STATES {
        return Err(format!("compiled regex exceeds {MAX_STATES} NFA states"));
    }
    Ok(())
}

struct Validator<'a> {
    units: &'a [u16],
    pos: usize,
    captures: u8,
    depth: usize,
}

impl<'a> Validator<'a> {
    fn peek(&self) -> Option<u16> {
        self.units.get(self.pos).copied()
    }

    fn bump(&mut self) -> Option<u16> {
        let u = self.peek()?;
        self.pos += 1;
        Some(u)
    }

    fn parse_alt(&mut self) -> Result<usize, String> {
        let mut total = self.parse_seq()?;
        while self.peek() == Some(u16::from(b'|')) {
            self.pos += 1;
            total = total.saturating_add(2).saturating_add(self.parse_seq()?);
            if total > MAX_STATES {
                return Err(format!("compiled regex exceeds {MAX_STATES} NFA states"));
            }
        }
        Ok(total)
    }

    fn parse_seq(&mut self) -> Result<usize, String> {
        let mut total = 0usize;
        while let Some(u) = self.peek() {
            if u == u16::from(b'|') || u == u16::from(b')') {
                break;
            }
            let cap_before = self.captures;
            let (body_states, is_assert) = self.parse_atom()?;
            let has_caps = self.captures > cap_before;
            let atom_states = if let Some((min, max)) = self.try_quantifier()? {
                if is_assert {
                    return Err("cannot apply quantifier to zero-width assertion".to_string());
                }
                match (min, max) {
                    (0, None) => body_states
                        .saturating_add(2)
                        .saturating_add(usize::from(has_caps)),
                    (n, None) => {
                        let clears = if has_caps { (n - 1).max(1) } else { 0 };
                        n.saturating_mul(body_states)
                            .saturating_add(1)
                            .saturating_add(clears)
                    }
                    (n, Some(m)) => {
                        let opt = m - n;
                        let clears = if has_caps {
                            n.saturating_sub(1).saturating_add(opt)
                        } else {
                            0
                        };
                        m.saturating_mul(body_states)
                            .saturating_add(opt)
                            .saturating_add(clears)
                    }
                }
            } else {
                body_states
            };
            total = total.saturating_add(atom_states);
            if total > MAX_STATES {
                return Err(format!("compiled regex exceeds {MAX_STATES} NFA states"));
            }
        }
        Ok(total)
    }

    fn parse_atom(&mut self) -> Result<(usize, bool), String> {
        let u = self
            .bump()
            .ok_or_else(|| "unexpected end of regex".to_string())?;
        match u {
            0x2E => Ok((1, false)),
            0x5E | 0x24 => Ok((1, true)),
            0x2A | 0x2B | 0x3F => Err("nothing to repeat in regex".to_string()),
            0x28 => Ok((self.parse_group()?, false)),
            0x5B => {
                self.parse_class()?;
                Ok((1, false))
            }
            0x5C => self.parse_escape(false).map(|(_, is_a)| (1, is_a)),
            _ => Ok((1, false)),
        }
    }

    fn parse_group(&mut self) -> Result<usize, String> {
        self.depth += 1;
        if self.depth > 64 {
            return Err("regex nesting depth exceeded".to_string());
        }
        let extra = if self.peek() == Some(u16::from(b'?')) {
            self.pos += 1;
            match self.peek() {
                Some(0x3A) => {
                    self.pos += 1;
                    0
                }
                Some(0x3D | 0x21) => {
                    return Err("lookaround assertions are not supported in regex".to_string());
                }
                Some(0x3C) => {
                    self.pos += 1;
                    if matches!(self.peek(), Some(0x3D | 0x21)) {
                        return Err("lookaround assertions are not supported in regex".to_string());
                    }
                    return Err("named capture groups are not supported in regex".to_string());
                }
                _ => return Err("unsupported regex group syntax".to_string()),
            }
        } else {
            if self.captures >= MAX_CAPTURES {
                return Err(format!(
                    "regex exceeds maximum of {MAX_CAPTURES} capture groups"
                ));
            }
            self.captures += 1;
            2
        };
        let body = self.parse_alt()?;
        if self.bump() != Some(u16::from(b')')) {
            return Err("unclosed '(' in regex".to_string());
        }
        self.depth -= 1;
        Ok(body.saturating_add(extra))
    }

    fn parse_hex(&mut self, count: usize) -> Result<u16, String> {
        let mut val = 0u16;
        for _ in 0..count {
            let d = match self.bump() {
                Some(u @ 0x30..=0x39) => u - 0x30,
                Some(u @ 0x41..=0x46) => u - 0x41 + 10,
                Some(u @ 0x61..=0x66) => u - 0x61 + 10,
                _ => return Err("invalid hex escape in regex".to_string()),
            };
            val = (val << 4) | d;
        }
        Ok(val)
    }

    /// Returns `(Some(code_unit_if_char), is_assertion)`.
    fn parse_escape(&mut self, in_class: bool) -> Result<(Option<u16>, bool), String> {
        let u = self
            .bump()
            .ok_or_else(|| "trailing backslash in regex".to_string())?;
        Ok(match u {
            0x64 | 0x44 | 0x77 | 0x57 | 0x73 | 0x53 => (None, false),
            0x62 | 0x42 if !in_class => (None, true),
            0x62 => (Some(0x0008), false),
            0x6E => (Some(0x000A), false),
            0x72 => (Some(0x000D), false),
            0x74 => (Some(0x0009), false),
            0x66 => (Some(0x000C), false),
            0x76 => (Some(0x000B), false),
            0x30 => {
                if self.peek().is_some_and(|n| (0x30..=0x39).contains(&n)) {
                    return Err("octal escapes are not supported in regex".to_string());
                }
                (Some(0), false)
            }
            0x31..=0x39 | 0x6B => {
                return Err("backreferences are not supported in regex".to_string());
            }
            0x70 | 0x50 => {
                return Err("Unicode property escapes are not supported in regex".to_string());
            }
            0x78 => (Some(self.parse_hex(2)?), false),
            0x75 => (Some(self.parse_hex(4)?), false),
            c if (0x41..=0x5A).contains(&c) || (0x61..=0x7A).contains(&c) => {
                return Err(format!(
                    "unsupported escape '\\{}' in regex",
                    c as u8 as char
                ));
            }
            other => (Some(other), false),
        })
    }

    fn parse_class_item(&mut self) -> Result<Option<u16>, String> {
        let u = self
            .bump()
            .ok_or_else(|| "unclosed '[' in regex".to_string())?;
        if u == u16::from(b'\\') {
            let (ch, is_a) = self.parse_escape(true)?;
            if is_a {
                return Err("invalid escape inside regex character class".to_string());
            }
            Ok(ch)
        } else {
            Ok(Some(u))
        }
    }

    fn parse_class(&mut self) -> Result<(), String> {
        if self.peek() == Some(u16::from(b'^')) {
            self.pos += 1;
        }
        while let Some(u) = self.peek() {
            if u == u16::from(b']') {
                self.pos += 1;
                return Ok(());
            }
            let first = self.parse_class_item()?;
            if let Some(lo) = first
                && self.peek() == Some(u16::from(b'-'))
                && self
                    .units
                    .get(self.pos + 1)
                    .is_some_and(|&n| n != u16::from(b']'))
            {
                let dash_pos = self.pos;
                self.pos += 1;
                if let Some(hi) = self.parse_class_item()? {
                    if lo > hi {
                        return Err("out-of-order character class range in regex".to_string());
                    }
                } else {
                    self.pos = dash_pos;
                }
            }
        }
        Err("unclosed '[' in regex".to_string())
    }

    fn try_quantifier(&mut self) -> Result<Option<(usize, Option<usize>)>, String> {
        let bounds = match self.peek() {
            Some(0x2A) => {
                self.pos += 1;
                (0, None)
            }
            Some(0x2B) => {
                self.pos += 1;
                (1, None)
            }
            Some(0x3F) => {
                self.pos += 1;
                (0, Some(1))
            }
            Some(0x7B) => {
                let Some(b) = self.try_brace_quant()? else {
                    return Ok(None);
                };
                b
            }
            _ => return Ok(None),
        };
        if self.peek() == Some(u16::from(b'?')) {
            self.pos += 1;
        }
        Ok(Some(bounds))
    }

    fn try_brace_quant(&mut self) -> Result<Option<(usize, Option<usize>)>, String> {
        let save = self.pos;
        self.pos += 1;
        let Some(min) = self.read_uint() else {
            self.pos = save;
            return Ok(None);
        };
        let max = if self.peek() == Some(u16::from(b',')) {
            self.pos += 1;
            if self.peek() == Some(u16::from(b'}')) {
                None
            } else {
                let Some(hi) = self.read_uint() else {
                    self.pos = save;
                    return Ok(None);
                };
                Some(hi)
            }
        } else {
            Some(min)
        };
        if self.peek() != Some(u16::from(b'}')) {
            self.pos = save;
            return Ok(None);
        }
        self.pos += 1;
        if let Some(hi) = max
            && hi < min
        {
            return Err("invalid quantifier range in regex".to_string());
        }
        if min > MAX_STATES || max.is_some_and(|hi| hi > MAX_STATES) {
            return Err(format!("compiled regex exceeds {MAX_STATES} NFA states"));
        }
        Ok(Some((min, max)))
    }

    fn read_uint(&mut self) -> Option<usize> {
        let start = self.pos;
        let mut val = 0usize;
        while let Some(u @ 0x30..=0x39) = self.peek() {
            self.pos += 1;
            val = val.saturating_mul(10).saturating_add((u - 0x30) as usize);
        }
        (self.pos > start).then_some(val)
    }
}
