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
    let f: Vec<u16> = flags.encode_utf16().collect();
    let p: Vec<u16> = pattern.encode_utf16().collect();
    let bits = parse_flags(&f)?;
    compile_units(&p, bits).map_err(str::to_string)?;
    Ok((
        f.into_iter().chain(Some(0)).chain(p).collect(),
        bits & FLAG_G != 0,
    ))
}

fn parse_flags(units: &[u16]) -> Result<u8, String> {
    units.iter().try_fold(0u8, |bits, &u| {
        let pos = b"igms"
            .iter()
            .position(|&c| u == c as u16)
            .ok_or("unsupported regex flag")?;
        let b = 1u8 << pos;
        (bits & b == 0)
            .then_some(bits | b)
            .ok_or_else(|| "duplicate regex flag".into())
    })
}

type Res<T> = Result<T, &'static str>;

struct Compiler<'a, const CAP: usize, const SUB: usize> {
    u: &'a [u16],
    p: usize,
    caps: u8,
    depth: u8,
    insts: [Inst; CAP],
    inst_len: usize,
    class_count: usize,
    classes: Option<&'a mut Vec<CharClass>>,
}

impl<'a, const CAP: usize, const SUB: usize> Compiler<'a, CAP, SUB> {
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
        let pc = self.inst_len;
        if pc >= CAP {
            return Err("regex exceeds 256 NFA states");
        }
        self.insts[pc] = inst;
        self.inst_len = pc + 1;
        Ok(pc as u16)
    }
    fn emit_shifted(
        &mut self,
        body: &[Inst; CAP],
        start: usize,
        end: usize,
        clear: Option<(u8, u8)>,
    ) -> Res<()> {
        if let Some((lo, hi)) = clear {
            self.emit(Inst::ClearCaps(lo, hi))?;
        }
        let d = self.inst_len as isize - start as isize;
        for &i in &body[start..end] {
            self.emit(match i {
                Inst::Jump(t) => Inst::Jump((t as isize + d) as u16),
                Inst::Split(a, b) => Inst::Split((a as isize + d) as u16, (b as isize + d) as u16),
                _ => i,
            })?;
        }
        Ok(())
    }

    fn parse_alt(&mut self) -> Res<bool> {
        let (mut s, (fs, le)) = (self.inst_len, self.parse_seq()?);
        if !self.eat(0x7C) {
            return Ok(fs && le);
        }
        let (mut jumps, mut nj) = ([0u16; SUB], 0usize);
        loop {
            let (body, end_s) = (self.insts, self.inst_len);
            self.inst_len = s;
            let sp = self.emit(Inst::Split(0, 0))?;
            self.emit_shifted(&body, s, end_s, None)?;
            jumps[nj] = self.emit(Inst::Jump(0))?;
            nj += 1;
            self.insts[sp as usize] = Inst::Split(sp + 1, self.inst_len as u16);
            s = self.inst_len;
            self.parse_seq()?;
            if !self.eat(0x7C) {
                break;
            }
        }
        let end = self.inst_len as u16;
        for &j in &jumps[..nj] {
            self.insts[j as usize] = Inst::Jump(end);
        }
        Ok(false)
    }

    fn parse_seq(&mut self) -> Res<(bool, bool)> {
        let (mut fs, mut le, mut n) = (false, false, 0usize);
        while self.peek().is_some_and(|u| u != 0x7C && u != 0x29) {
            let (cap0, start) = (self.caps, self.inst_len);
            let ak = self.parse_atom()?;
            let caps = (self.caps > cap0).then_some((cap0 + 1, self.caps));
            let q = self.try_quant()?;
            if let Some((min, max, lazy)) = q {
                if ak.is_some() {
                    return Err("quantifier on assertion");
                }
                let (body, end_s, long) = (self.insts, self.inst_len, self.u.len() >= 4);
                self.inst_len = start;
                if long {
                    for i in 0..max.map_or_else(|| min.saturating_sub(1), |_| min) {
                        self.emit_shifted(&body, start, end_s, (i > 0).then_some(caps).flatten())?;
                    }
                }
                let plus = max.is_none() && min > 0;
                let iters = if long { max.map_or(1, |m| m - min) } else { 1 };
                for _ in 0..iters {
                    let sp0 = if plus {
                        0
                    } else {
                        self.emit(Inst::Split(0, 0))?
                    };
                    let b0 = self.inst_len as u16;
                    self.emit_shifted(&body, start, end_s, caps)?;
                    let (sp, a, b) = if plus {
                        let s = self.emit(Inst::Split(0, 0))?;
                        (s, b0, s + 1)
                    } else {
                        if max.is_none() {
                            self.emit(Inst::Jump(sp0))?;
                        }
                        (sp0, sp0 + 1, self.inst_len as u16)
                    };
                    let (x, y) = if lazy { (b, a) } else { (a, b) };
                    self.insts[sp as usize] = Inst::Split(x, y);
                }
            }
            fs |= n == 0 && q.is_none() && ak == Some(b'^');
            le = q.is_none() && ak == Some(b'$');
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
        Ok(match inst {
            Inst::Assert(a) => Some(a),
            _ => None,
        })
    }

    fn parse_group(&mut self) -> Res<()> {
        if self.depth >= 64 {
            return Err("regex nesting depth exceeded");
        }
        if (self.depth as usize) * 2 + 2 > self.u.len() {
            return Err("unclosed '('");
        }
        self.depth += 1;
        let cap = if self.eat(0x3F) {
            match self.bump() {
                Some(0x3A) => None,
                Some(0x3D | 0x21) => return Err("lookaround unsupported"),
                Some(0x3C) if matches!(self.peek(), Some(0x3D | 0x21)) => {
                    return Err("lookaround unsupported");
                }
                Some(0x3C) => return Err("named capture unsupported"),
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
        if !self.eat(0x29) {
            if self.u.len() < 3 || self.p + 1 >= self.u.len() {
                return Err("unclosed '('");
            }
            self.parse_alt()?;
            if !self.eat(0x29) {
                return Err("unclosed '('");
            }
        }
        if let Some(c) = cap {
            self.emit(Inst::Save(c * 2 + 1))?;
        }
        self.depth -= 1;
        Ok(())
    }

    fn hex2(&mut self) -> Res<u16> {
        let mut v = 0u16;
        for _ in 0..2 {
            let n = match self.bump().ok_or("bad hex")? {
                x @ 0x30..=0x39 => x - 0x30,
                x @ 0x61..=0x66 => x - 0x61 + 10,
                x @ 0x41..=0x46 => x - 0x41 + 10,
                _ => return Err("bad hex"),
            };
            v = (v << 4) | n;
        }
        Ok(v)
    }

    fn parse_escape(&mut self, in_class: bool) -> Res<Inst> {
        let u = self.bump().ok_or("trailing backslash")?;
        Ok(match u {
            0x62 if in_class => Inst::Char(8),
            0x6E => Inst::Char(10),
            0x72 => Inst::Char(13),
            0x74 => Inst::Char(9),
            0x66 => Inst::Char(12),
            0x76 => Inst::Char(11),
            0x64 | 0x44 | 0x77 | 0x57 | 0x73 | 0x53 => Inst::Sh(u as u8),
            0x62 | 0x42 if !in_class => Inst::Assert(u as u8),
            0x30 if self.peek().is_some_and(|n| (0x30..=0x39).contains(&n)) => {
                return Err("octal unsupported");
            }
            0x30 => Inst::Char(0),
            0x31..=0x39 | 0x6B | 0x70 | 0x50 => return Err("unsupported regex escape"),
            0x78 if self.u.len() >= 4 => Inst::Char(self.hex2()?),
            0x75 if self.u.len() >= 6 => Inst::Char((self.hex2()? << 8) | self.hex2()?),
            0x78 | 0x75 => return Err("bad hex"),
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
        if self.p >= self.u.len() || (self.depth as usize) * 2 + 2 > self.u.len() {
            return Err("unclosed '['");
        }
        let negated = self.eat(0x5E);
        let (mut rs, mut nr, mut shs, mut ns) = ([(0u16, 0u16); SUB], 0usize, [0u8; SUB], 0usize);
        while !self.eat(0x5D) {
            if self.u.len() < 3 || self.p + 1 >= self.u.len() {
                return Err("unclosed '['");
            }
            match self.class_atom()? {
                Err(sh) => {
                    shs[ns] = sh;
                    ns += 1;
                }
                Ok(lo) => {
                    let mut hi = lo;
                    if self.peek() == Some(0x2D)
                        && self.u.get(self.p + 1).is_some_and(|&n| n != 0x5D)
                    {
                        let dash = self.p;
                        self.p += 1;
                        if let Ok(h) = self.class_atom()? {
                            if lo > h {
                                return Err("out-of-order range");
                            }
                            hi = h;
                        } else {
                            self.p = dash;
                        }
                    }
                    rs[nr] = (lo, hi);
                    nr += 1;
                }
            }
        }
        if let Some(cs) = self.classes.as_deref_mut() {
            cs.push(CharClass {
                negated,
                ranges: rs[..nr].to_vec(),
                shorthands: shs[..ns].to_vec(),
            });
        }
        let cid = self.class_count as u16;
        self.class_count += 1;
        self.emit(Inst::Class(cid)).map(|_| ())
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
        let (min, max) = match self.peek() {
            Some(0x2A) => (0, None),
            Some(0x2B) => (1, None),
            Some(0x3F) => (0, Some(1)),
            Some(0x7B) if self.u.len() >= 4 && self.p + 2 < self.u.len() => {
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
                return Ok(Some((min, max, self.eat(0x3F))));
            }
            _ => return Ok(None),
        };
        self.p += 1;
        Ok(Some((min, max, self.eat(0x3F))))
    }
}

pub(crate) fn compile_units_raw<const CAP: usize, const SUB: usize>(
    u: &[u16],
    flags: u8,
    classes: Option<&mut Vec<CharClass>>,
) -> Res<([Inst; CAP], usize, usize, u8, bool)> {
    if u.len() > SUB {
        return Err("regex exceeds 256 code units");
    }
    let mut c = Compiler::<CAP, SUB> {
        u,
        p: 0,
        caps: 0,
        depth: 0,
        insts: [Inst::Match; CAP],
        inst_len: 0,
        class_count: 0,
        classes,
    };
    let anchored_full = c.parse_alt()? && flags & FLAG_M == 0;
    if c.p != u.len() {
        return Err("unmatched ')'");
    }
    c.emit(Inst::Match)?;
    Ok((c.insts, c.inst_len, c.class_count, c.caps, anchored_full))
}

fn compile_units(u: &[u16], flags: u8) -> Res<CompiledRegex> {
    let mut classes = Vec::new();
    let (insts, len, _, num_captures, anchored_full) =
        compile_units_raw::<256, 256>(u, flags, Some(&mut classes))?;
    Ok(CompiledRegex {
        flags,
        num_captures,
        insts: insts[..len].to_vec(),
        classes,
        anchored_full,
    })
}
