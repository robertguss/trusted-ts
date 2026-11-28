//! Shared linear-time Thompson NFA regex compiler and validator (`contract.md` §2.3, §3.3).

pub const MAX_CAPTURES: u8 = 9;
pub const FLAG_I: u8 = 1;
pub const FLAG_G: u8 = 2;
pub const FLAG_M: u8 = 4;
pub const FLAG_S: u8 = 8;

#[derive(Clone, Debug)]
pub struct CharClass {
    pub negated: bool,
    pub ranges: Vec<(u16, u16)>,
    pub shorthands: Vec<u8>,
}

#[derive(Clone, Copy, Debug)]
pub enum Inst {
    Char(u16),
    Any,
    Sh(u8),
    Class(u16),
    Assert(u8),
    Split(u16, u16),
    Jump(u16),
    Save(u8),
    ClearCaps(u8, u8),
    Match,
}

#[derive(Clone, Debug)]
pub struct CompiledRegex {
    pub flags: u8,
    pub num_captures: u8,
    pub insts: Vec<Inst>,
    pub classes: Vec<CharClass>,
    pub anchored_full: bool,
}

impl CompiledRegex {
    pub fn is_global(&self) -> bool {
        self.flags & FLAG_G != 0
    }
    pub fn num_captures(&self) -> u8 {
        self.num_captures
    }
    pub fn compile_spec(spec: &[u16]) -> Result<Self, String> {
        let sep = spec.iter().position(|&u| u == 0).ok_or("bad regex spec")?;
        compile_units(&spec[sep + 1..], parse_flags(&spec[..sep])?).map_err(str::to_string)
    }
}

pub fn encode_spec(pattern: &str, flags: &str) -> Result<(Box<[u16]>, bool), String> {
    let (f, p): (Vec<u16>, Vec<u16>) = (
        flags.encode_utf16().collect(),
        pattern.encode_utf16().collect(),
    );
    let bits = parse_flags(&f)?;
    compile_units(&p, bits).map_err(str::to_string)?;
    Ok((
        f.into_iter().chain(Some(0)).chain(p).collect(),
        bits & FLAG_G != 0,
    ))
}

fn parse_flags(units: &[u16]) -> Result<u8, String> {
    units.iter().try_fold(0u8, |bits, &u| {
        let b = 1u8
            << b"igms"
                .iter()
                .position(|&c| u == c as u16)
                .ok_or("unsupported regex flag")?;
        (bits & b == 0)
            .then_some(bits | b)
            .ok_or_else(|| "duplicate regex flag".into())
    })
}

type Res<T> = Result<T, &'static str>;

#[derive(Default)]
struct Compiler<'a> {
    u: &'a [u16],
    p: usize,
    caps: u8,
    depth: u8,
    insts: Vec<Inst>,
    classes: Vec<CharClass>,
}

impl<'a> Compiler<'a> {
    fn peek(&self) -> Option<u16> {
        self.u.get(self.p).copied()
    }
    fn bump(&mut self) -> Option<u16> {
        let x = self.peek()?;
        self.p += 1;
        Some(x)
    }
    fn eat(&mut self, ch: u16) -> bool {
        let ok = self.peek() == Some(ch);
        self.p += usize::from(ok);
        ok
    }
    fn emit(&mut self, inst: Inst) -> Res<u16> {
        let pc = self.insts.len();
        if pc >= 256 {
            return Err("regex exceeds 256 NFA states");
        }
        self.insts.push(inst);
        Ok(pc as u16)
    }
    fn emit_shifted(&mut self, body: &[Inst], orig: usize, clear: Option<(u8, u8)>) -> Res<()> {
        if let Some((lo, hi)) = clear {
            self.emit(Inst::ClearCaps(lo, hi))?;
        }
        let d = self.insts.len() as isize - orig as isize;
        for &i in body {
            self.emit(match i {
                Inst::Jump(t) => Inst::Jump((t as isize + d) as u16),
                Inst::Split(a, b) => Inst::Split((a as isize + d) as u16, (b as isize + d) as u16),
                _ => i,
            })?;
        }
        Ok(())
    }

    fn parse_alt(&mut self) -> Res<bool> {
        let (mut s, (fs, le)) = (self.insts.len(), self.parse_seq()?);
        if !self.eat(0x7C) {
            return Ok(fs && le);
        }
        let mut jumps = Vec::new();
        loop {
            let body = self.insts.split_off(s);
            let sp = self.emit(Inst::Split(0, 0))?;
            self.emit_shifted(&body, s, None)?;
            jumps.push(self.emit(Inst::Jump(0))?);
            self.insts[sp as usize] = Inst::Split(sp + 1, self.insts.len() as u16);
            s = self.insts.len();
            self.parse_seq()?;
            if !self.eat(0x7C) {
                break;
            }
        }
        let end = self.insts.len() as u16;
        for j in jumps {
            self.insts[j as usize] = Inst::Jump(end);
        }
        Ok(false)
    }

    fn parse_seq(&mut self) -> Res<(bool, bool)> {
        let (mut fs, mut le, mut n) = (false, false, 0usize);
        while self.peek().is_some_and(|u| u != 0x7C && u != 0x29) {
            let (cap0, start) = (self.caps, self.insts.len());
            let ak = self.parse_atom()?;
            let caps = (self.caps > cap0).then_some((cap0 + 1, self.caps));
            let quant = if let Some((min, max, lazy)) = self.try_quant()? {
                if ak.is_some() {
                    return Err("quantifier on assertion");
                }
                let body = self.insts.split_off(start);
                let req = max.map_or_else(|| min.saturating_sub(1), |_| min);
                for i in 0..req {
                    self.emit_shifted(&body, start, (i > 0).then_some(caps).flatten())?;
                }
                let (plus, iters) = (max.is_none() && min > 0, max.map_or(1, |m| m - min));
                for _ in 0..iters {
                    let b_or_sp = if plus {
                        let b = self.insts.len() as u16;
                        self.emit_shifted(
                            &body,
                            start,
                            (min > 1 || caps.is_some()).then_some(caps).flatten(),
                        )?;
                        let sp = self.emit(Inst::Split(0, 0))?;
                        (sp, b, sp + 1)
                    } else {
                        let sp = self.emit(Inst::Split(0, 0))?;
                        self.emit_shifted(&body, start, caps)?;
                        if max.is_none() {
                            self.emit(Inst::Jump(sp))?;
                        }
                        (sp, sp + 1, self.insts.len() as u16)
                    };
                    self.insts[b_or_sp.0 as usize] = if lazy {
                        Inst::Split(b_or_sp.2, b_or_sp.1)
                    } else {
                        Inst::Split(b_or_sp.1, b_or_sp.2)
                    };
                }
                true
            } else {
                false
            };
            fs |= n == 0 && !quant && ak == Some(b'^');
            le = !quant && ak == Some(b'$');
            n += 1;
        }
        Ok((fs, le))
    }

    fn parse_atom(&mut self) -> Res<Option<u8>> {
        let inst = match self.bump().ok_or("unexpected end of regex")? {
            0x2E => Inst::Any,
            0x5E => Inst::Assert(b'^'),
            0x24 => Inst::Assert(b'$'),
            0x2A | 0x2B | 0x3F => return Err("nothing to repeat"),
            0x28 => return self.parse_group().map(|()| None),
            0x5B => return self.parse_class().map(|()| None),
            0x5C => self.parse_escape(false)?,
            u => Inst::Char(u),
        };
        self.emit(inst)?;
        Ok(if let Inst::Assert(a) = inst {
            Some(a)
        } else {
            None
        })
    }

    fn parse_group(&mut self) -> Res<()> {
        if self.depth >= 64 {
            return Err("regex nesting depth exceeded");
        }
        self.depth += 1;
        let cap = if self.eat(0x3F) {
            match self.bump() {
                Some(0x3A) => None,
                Some(0x3D | 0x21) => return Err("lookaround unsupported"),
                Some(0x3C) => {
                    return Err(if matches!(self.peek(), Some(0x3D | 0x21)) {
                        "lookaround unsupported"
                    } else {
                        "named capture unsupported"
                    });
                }
                _ => return Err("unsupported regex group"),
            }
        } else if self.caps < MAX_CAPTURES {
            self.caps += 1;
            Some(self.caps)
        } else {
            return Err("regex exceeds 9 capture groups");
        };
        if let Some(c) = cap {
            self.emit(Inst::Save(c * 2))?;
        }
        self.parse_alt()?;
        if let Some(c) = cap {
            self.emit(Inst::Save(c * 2 + 1))?;
        }
        self.depth -= 1;
        self.eat(0x29).then_some(()).ok_or("unclosed '('")
    }

    fn parse_escape(&mut self, in_class: bool) -> Res<Inst> {
        let u = self.bump().ok_or("trailing backslash")?;
        if (in_class || u != 0x62)
            && let Some(i) = b"bnrtfv".iter().position(|&b| u == b as u16)
        {
            return Ok(Inst::Char([8, 10, 13, 9, 12, 11][i]));
        }
        Ok(match u {
            0x64 | 0x44 | 0x77 | 0x57 | 0x73 | 0x53 => Inst::Sh(u as u8),
            0x62 | 0x42 if !in_class => Inst::Assert(u as u8),
            0x30 if self.peek().is_some_and(|n| (0x30..=0x39).contains(&n)) => {
                return Err("octal unsupported");
            }
            0x30 => Inst::Char(0),
            0x31..=0x39 | 0x6B | 0x70 | 0x50 => return Err("unsupported regex escape"),
            0x78 | 0x75 => {
                Inst::Char((0..if u == 0x78 { 2 } else { 4 }).try_fold(0u16, |v, _| {
                    let d = self
                        .bump()
                        .and_then(|x| char::from_u32(x as u32)?.to_digit(16))
                        .ok_or("bad hex")?;
                    Ok((v << 4) | d as u16)
                })?)
            }
            c if c < 128 && (c as u8).is_ascii_alphabetic() => return Err("unsupported escape"),
            _ => Inst::Char(u),
        })
    }

    fn class_atom(&mut self) -> Res<Result<u16, u8>> {
        match self.bump().ok_or("unclosed '['")? {
            0x5C => match self.parse_escape(true)? {
                Inst::Char(ch) => Ok(Ok(ch)),
                Inst::Sh(sh) => Ok(Err(sh)),
                _ => Err("bad class escape"),
            },
            u => Ok(Ok(u)),
        }
    }

    fn parse_class(&mut self) -> Res<()> {
        let (negated, mut ranges, mut shorthands) = (self.eat(0x5E), Vec::new(), Vec::new());
        while !self.eat(0x5D) {
            match self.class_atom()? {
                Err(sh) => shorthands.push(sh),
                Ok(lo) => {
                    if self.peek() == Some(0x2D)
                        && self.u.get(self.p + 1).is_some_and(|&n| n != 0x5D)
                    {
                        let dash = self.p;
                        self.p += 1;
                        if let Ok(hi) = self.class_atom()? {
                            if lo > hi {
                                return Err("out-of-order range");
                            }
                            ranges.push((lo, hi));
                            continue;
                        }
                        self.p = dash;
                    }
                    ranges.push((lo, lo));
                }
            }
        }
        self.classes.push(CharClass {
            negated,
            ranges,
            shorthands,
        });
        self.emit(Inst::Class(self.classes.len() as u16 - 1))
            .map(|_| ())
    }

    fn read_num(&mut self) -> Option<usize> {
        let (s, mut v) = (self.p, 0usize);
        while let Some(u @ 0x30..=0x39) = self.peek() {
            self.p += 1;
            v = v.saturating_mul(10).saturating_add((u - 0x30) as usize);
        }
        (self.p > s).then_some(v)
    }

    fn try_quant(&mut self) -> Res<Option<(usize, Option<usize>, bool)>> {
        let b = match self.peek() {
            Some(0x2A) => {
                self.p += 1;
                (0, None)
            }
            Some(0x2B) => {
                self.p += 1;
                (1, None)
            }
            Some(0x3F) => {
                self.p += 1;
                (0, Some(1))
            }
            Some(0x7B) => {
                let save = self.p;
                self.p += 1;
                let parsed = self.read_num().and_then(|min| {
                    let max = if !self.eat(0x2C) {
                        Some(min)
                    } else if self.peek() == Some(0x7D) {
                        None
                    } else {
                        Some(self.read_num()?)
                    };
                    self.eat(0x7D).then_some((min, max))
                });
                let Some((min, max)) = parsed else {
                    self.p = save;
                    return Ok(None);
                };
                if min > 256 || max.is_some_and(|hi| hi < min || hi > 256) {
                    return Err("invalid quantifier");
                }
                (min, max)
            }
            _ => return Ok(None),
        };
        Ok(Some((b.0, b.1, self.eat(0x3F))))
    }
}

fn compile_units(u: &[u16], flags: u8) -> Res<CompiledRegex> {
    if u.len() > 256 {
        return Err("regex exceeds 256 code units");
    }
    let mut c = Compiler {
        u,
        ..Default::default()
    };
    let anchored_full = c.parse_alt()? && flags & FLAG_M == 0;
    if c.p != u.len() {
        return Err("unmatched ')'");
    }
    c.emit(Inst::Match)?;
    Ok(CompiledRegex {
        flags,
        num_captures: c.caps,
        insts: c.insts,
        classes: c.classes,
        anchored_full,
    })
}
