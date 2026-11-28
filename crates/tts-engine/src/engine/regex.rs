//! Linear-time, ReDoS-proof Thompson NFA / PikeVM regular expression engine over UTF-16 (`contract.md` §2.3, §3.3).

const MAX_PATTERN_UNITS: usize = 256;
const MAX_CAPTURES: u8 = 9;
const MAX_STATES: usize = 256;

const FLAG_I: u8 = 1;
const FLAG_G: u8 = 2;
const FLAG_M: u8 = 4;
const FLAG_S: u8 = 8;

const SLOTS: usize = (MAX_CAPTURES as usize + 1) * 2;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Shorthand {
    Digit,
    NotDigit,
    Word,
    NotWord,
    Space,
    NotSpace,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum AssertKind {
    Start,
    End,
    WordBoundary,
    NotWordBoundary,
}

#[derive(Clone, Debug)]
enum ClassAtom {
    Range(u16, u16),
    Shorthand(Shorthand),
}

#[derive(Clone, Debug)]
struct CharClass {
    negated: bool,
    atoms: Vec<ClassAtom>,
}

#[derive(Clone, Copy, Debug)]
enum Inst {
    Char(u16),
    Any,
    Shorthand(Shorthand),
    Class(u16),
    Assert(AssertKind),
    Split(u16, u16),
    Jump(u16),
    Save(u8),
    ClearCaps(u8, u8),
    Match,
}

#[derive(Clone, Debug)]
pub struct RegexMatch {
    pub start: usize,
    pub end: usize,
    caps: [Option<usize>; SLOTS],
    num_captures: u8,
}

impl RegexMatch {
    pub fn capture(&self, index: u8) -> Option<(usize, usize)> {
        if index == 0 || index > self.num_captures {
            return None;
        }
        let s = (index as usize) * 2;
        Some((self.caps[s]?, self.caps[s + 1]?))
    }
}

#[derive(Clone, Debug)]
pub struct CompiledRegex {
    flags: u8,
    num_captures: u8,
    insts: Vec<Inst>,
    classes: Vec<CharClass>,
    anchored_full: bool,
    no_surrogates: bool,
    only_latin1: bool,
}

impl CompiledRegex {
    pub fn is_global(&self) -> bool {
        (self.flags & FLAG_G) != 0
    }

    pub fn num_captures(&self) -> u8 {
        self.num_captures
    }

    pub fn implies_well_formed(&self) -> bool {
        self.anchored_full && self.no_surrogates
    }

    pub fn implies_latin1(&self) -> bool {
        self.anchored_full && self.only_latin1
    }

    pub fn compile_spec(spec: &[u16]) -> Result<Self, String> {
        let Some(sep) = spec.iter().position(|&u| u == 0) else {
            return Err("invalid regex specification".to_string());
        };
        let flags = parse_flags_units(&spec[..sep])?;
        compile_units(&spec[sep + 1..], flags)
    }

    pub fn find_at(&self, input: &[u16], start_pos: usize, fuel: &mut i64) -> Option<RegexMatch> {
        if start_pos > input.len() {
            return None;
        }
        let mut curr: Vec<(u16, [Option<usize>; SLOTS])> = Vec::with_capacity(16);
        let mut next: Vec<(u16, [Option<usize>; SLOTS])> = Vec::with_capacity(16);
        let mut curr_vis = [0u64; 4];
        let mut best: Option<[Option<usize>; SLOTS]> = None;

        for pos in start_pos..=input.len() {
            if best.is_none() {
                let mut init = [None; SLOTS];
                init[0] = Some(pos);
                self.add_thread(&mut curr, &mut curr_vis, 0, init, pos, input, fuel);
            }
            if curr.is_empty() && best.is_some() {
                break;
            }
            let ch = input.get(pos).copied();
            next.clear();
            let mut next_vis = [0u64; 4];
            for &(pc, mut caps) in &curr {
                *fuel -= 1;
                match self.insts[pc as usize] {
                    Inst::Match => {
                        caps[1] = Some(pos);
                        best = Some(caps);
                        break;
                    }
                    Inst::Char(c) if ch.is_some_and(|u| self.match_char(u, c)) => {
                        self.add_thread(
                            &mut next,
                            &mut next_vis,
                            pc + 1,
                            caps,
                            pos + 1,
                            input,
                            fuel,
                        );
                    }
                    Inst::Any
                        if ch.is_some_and(|u| (self.flags & FLAG_S) != 0 || !is_line_term(u)) =>
                    {
                        self.add_thread(
                            &mut next,
                            &mut next_vis,
                            pc + 1,
                            caps,
                            pos + 1,
                            input,
                            fuel,
                        );
                    }
                    Inst::Shorthand(sh) if ch.is_some_and(|u| match_shorthand(sh, u)) => {
                        self.add_thread(
                            &mut next,
                            &mut next_vis,
                            pc + 1,
                            caps,
                            pos + 1,
                            input,
                            fuel,
                        );
                    }
                    Inst::Class(cid) if ch.is_some_and(|u| self.match_class(cid as usize, u)) => {
                        self.add_thread(
                            &mut next,
                            &mut next_vis,
                            pc + 1,
                            caps,
                            pos + 1,
                            input,
                            fuel,
                        );
                    }
                    _ => {}
                }
            }
            std::mem::swap(&mut curr, &mut next);
            curr_vis = next_vis;
        }
        best.map(|caps| RegexMatch {
            start: caps[0].unwrap_or(start_pos),
            end: caps[1].unwrap_or(start_pos),
            caps,
            num_captures: self.num_captures,
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn add_thread(
        &self,
        list: &mut Vec<(u16, [Option<usize>; SLOTS])>,
        visited: &mut [u64; 4],
        pc: u16,
        mut caps: [Option<usize>; SLOTS],
        pos: usize,
        input: &[u16],
        fuel: &mut i64,
    ) {
        let word = (pc as usize) >> 6;
        let bit = 1u64 << (pc & 63);
        if (visited[word] & bit) != 0 {
            return;
        }
        visited[word] |= bit;
        *fuel -= 1;
        match self.insts[pc as usize] {
            Inst::Jump(target) => {
                self.add_thread(list, visited, target, caps, pos, input, fuel);
            }
            Inst::Split(a, b) => {
                self.add_thread(list, visited, a, caps, pos, input, fuel);
                self.add_thread(list, visited, b, caps, pos, input, fuel);
            }
            Inst::Save(slot) => {
                caps[slot as usize] = Some(pos);
                self.add_thread(list, visited, pc + 1, caps, pos, input, fuel);
            }
            Inst::ClearCaps(lo, hi) => {
                for g in lo..=hi {
                    caps[(g as usize) * 2] = None;
                    caps[(g as usize) * 2 + 1] = None;
                }
                self.add_thread(list, visited, pc + 1, caps, pos, input, fuel);
            }
            Inst::Assert(kind) => {
                if self.eval_assert(kind, input, pos) {
                    self.add_thread(list, visited, pc + 1, caps, pos, input, fuel);
                }
            }
            _ => list.push((pc, caps)),
        }
    }

    fn eval_assert(&self, kind: AssertKind, input: &[u16], pos: usize) -> bool {
        let multi = (self.flags & FLAG_M) != 0;
        match kind {
            AssertKind::Start => pos == 0 || (multi && is_line_term(input[pos - 1])),
            AssertKind::End => pos == input.len() || (multi && is_line_term(input[pos])),
            AssertKind::WordBoundary | AssertKind::NotWordBoundary => {
                let left = pos > 0 && is_word(input[pos - 1]);
                let right = pos < input.len() && is_word(input[pos]);
                (left != right) == (kind == AssertKind::WordBoundary)
            }
        }
    }

    fn match_char(&self, u: u16, target: u16) -> bool {
        if (self.flags & FLAG_I) != 0 {
            ascii_fold(u) == ascii_fold(target)
        } else {
            u == target
        }
    }

    fn match_class(&self, cid: usize, u: u16) -> bool {
        let cls = &self.classes[cid];
        let ignore_case = (self.flags & FLAG_I) != 0;
        let hit_raw = |ch: u16| {
            cls.atoms.iter().any(|atom| match *atom {
                ClassAtom::Range(lo, hi) => (lo..=hi).contains(&ch),
                ClassAtom::Shorthand(sh) => match_shorthand(sh, ch),
            })
        };
        let pos_hit = hit_raw(u) || (ignore_case && is_ascii_letter(u) && hit_raw(u ^ 0x20));
        cls.negated ^ pos_hit
    }
}

pub fn encode_spec(pattern: &str, flags: &str) -> Result<(Box<[u16]>, bool), String> {
    let flag_units: Vec<u16> = flags.encode_utf16().collect();
    let flag_bits = parse_flags_units(&flag_units)?;
    let pat_units: Vec<u16> = pattern.encode_utf16().collect();
    let _ = compile_units(&pat_units, flag_bits)?;
    let mut spec = Vec::with_capacity(flag_units.len() + 1 + pat_units.len());
    spec.extend_from_slice(&flag_units);
    spec.push(0);
    spec.extend_from_slice(&pat_units);
    Ok((spec.into_boxed_slice(), (flag_bits & FLAG_G) != 0))
}

fn parse_flags_units(units: &[u16]) -> Result<u8, String> {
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

fn ascii_fold(u: u16) -> u16 {
    if (0x41..=0x5A).contains(&u) {
        u + 32
    } else {
        u
    }
}

fn is_ascii_letter(u: u16) -> bool {
    (0x41..=0x5A).contains(&u) || (0x61..=0x7A).contains(&u)
}

fn is_line_term(u: u16) -> bool {
    matches!(u, 0x000A | 0x000D | 0x2028 | 0x2029)
}

fn is_word(u: u16) -> bool {
    (0x30..=0x39).contains(&u)
        || (0x41..=0x5A).contains(&u)
        || (0x61..=0x7A).contains(&u)
        || u == 0x5F
}

fn is_space(u: u16) -> bool {
    matches!(
        u,
        0x0009..=0x000D
            | 0x0020
            | 0x00A0
            | 0x1680
            | 0x2000..=0x200A
            | 0x2028
            | 0x2029
            | 0x202F
            | 0x205F
            | 0x3000
            | 0xFEFF
    )
}

fn match_shorthand(sh: Shorthand, u: u16) -> bool {
    match sh {
        Shorthand::Digit => (0x30..=0x39).contains(&u),
        Shorthand::NotDigit => !(0x30..=0x39).contains(&u),
        Shorthand::Word => is_word(u),
        Shorthand::NotWord => !is_word(u),
        Shorthand::Space => is_space(u),
        Shorthand::NotSpace => !is_space(u),
    }
}

#[derive(Clone)]
enum Node {
    Empty,
    Char(u16),
    Any,
    Shorthand(Shorthand),
    Class(CharClass),
    Assert(AssertKind),
    Seq(Vec<Node>),
    Alt(Vec<Node>),
    Group {
        cap: Option<u8>,
        body: Box<Node>,
    },
    Repeat {
        body: Box<Node>,
        min: usize,
        max: Option<usize>,
        lazy: bool,
        cap_range: Option<(u8, u8)>,
    },
}

struct Parser<'a> {
    units: &'a [u16],
    pos: usize,
    captures: u8,
    depth: usize,
}

impl<'a> Parser<'a> {
    fn peek(&self) -> Option<u16> {
        self.units.get(self.pos).copied()
    }

    fn bump(&mut self) -> Option<u16> {
        let u = self.peek()?;
        self.pos += 1;
        Some(u)
    }

    fn parse_alt(&mut self) -> Result<Node, String> {
        let mut branches = vec![self.parse_seq()?];
        while self.peek() == Some(u16::from(b'|')) {
            self.pos += 1;
            branches.push(self.parse_seq()?);
        }
        Ok(if branches.len() == 1 {
            branches.pop().unwrap()
        } else {
            Node::Alt(branches)
        })
    }

    fn parse_seq(&mut self) -> Result<Node, String> {
        let mut items = Vec::new();
        while let Some(u) = self.peek() {
            if u == u16::from(b'|') || u == u16::from(b')') {
                break;
            }
            let cap_before = self.captures;
            let atom = self.parse_atom()?;
            let cap_after = self.captures;
            let cap_range = (cap_after > cap_before).then_some((cap_before + 1, cap_after));
            if let Some((min, max, lazy)) = self.try_parse_quantifier()? {
                if matches!(atom, Node::Assert(_)) {
                    return Err("cannot apply quantifier to zero-width assertion".to_string());
                }
                items.push(Node::Repeat {
                    body: Box::new(atom),
                    min,
                    max,
                    lazy,
                    cap_range,
                });
            } else {
                items.push(atom);
            }
        }
        Ok(match items.len() {
            0 => Node::Empty,
            1 => items.pop().unwrap(),
            _ => Node::Seq(items),
        })
    }

    fn parse_atom(&mut self) -> Result<Node, String> {
        let u = self
            .bump()
            .ok_or_else(|| "unexpected end of regex".to_string())?;
        match u {
            0x2E => Ok(Node::Any),
            0x5E => Ok(Node::Assert(AssertKind::Start)),
            0x24 => Ok(Node::Assert(AssertKind::End)),
            0x2A | 0x2B | 0x3F => Err("nothing to repeat in regex".to_string()),
            0x28 => self.parse_group(),
            0x5B => self.parse_class(),
            0x5C => self.parse_escape(false),
            _ => Ok(Node::Char(u)),
        }
    }

    fn parse_group(&mut self) -> Result<Node, String> {
        self.depth += 1;
        if self.depth > 64 {
            return Err("regex nesting depth exceeded".to_string());
        }
        let cap = if self.peek() == Some(u16::from(b'?')) {
            self.pos += 1;
            match self.peek() {
                Some(0x3A) => {
                    self.pos += 1;
                    None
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
            Some(self.captures)
        };
        let body = self.parse_alt()?;
        if self.bump() != Some(u16::from(b')')) {
            return Err("unclosed '(' in regex".to_string());
        }
        self.depth -= 1;
        Ok(Node::Group {
            cap,
            body: Box::new(body),
        })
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

    fn parse_escape(&mut self, in_class: bool) -> Result<Node, String> {
        let u = self
            .bump()
            .ok_or_else(|| "trailing backslash in regex".to_string())?;
        Ok(match u {
            0x64 => Node::Shorthand(Shorthand::Digit),
            0x44 => Node::Shorthand(Shorthand::NotDigit),
            0x77 => Node::Shorthand(Shorthand::Word),
            0x57 => Node::Shorthand(Shorthand::NotWord),
            0x73 => Node::Shorthand(Shorthand::Space),
            0x53 => Node::Shorthand(Shorthand::NotSpace),
            0x62 if !in_class => Node::Assert(AssertKind::WordBoundary),
            0x42 if !in_class => Node::Assert(AssertKind::NotWordBoundary),
            0x62 => Node::Char(0x0008),
            0x6E => Node::Char(0x000A),
            0x72 => Node::Char(0x000D),
            0x74 => Node::Char(0x0009),
            0x66 => Node::Char(0x000C),
            0x76 => Node::Char(0x000B),
            0x30 => {
                if self.peek().is_some_and(|n| (0x30..=0x39).contains(&n)) {
                    return Err("octal escapes are not supported in regex".to_string());
                }
                Node::Char(0)
            }
            0x31..=0x39 => return Err("backreferences are not supported in regex".to_string()),
            0x70 | 0x50 => {
                return Err("Unicode property escapes are not supported in regex".to_string());
            }
            0x6B => return Err("backreferences are not supported in regex".to_string()),
            0x78 => Node::Char(self.parse_hex(2)?),
            0x75 => Node::Char(self.parse_hex(4)?),
            c if is_ascii_letter(c) => {
                return Err(format!(
                    "unsupported escape '\\{}' in regex",
                    c as u8 as char
                ));
            }
            other => Node::Char(other),
        })
    }

    fn parse_class_item(&mut self) -> Result<ClassAtom, String> {
        let u = self
            .bump()
            .ok_or_else(|| "unclosed '[' in regex".to_string())?;
        if u == u16::from(b'\\') {
            match self.parse_escape(true)? {
                Node::Char(c) => Ok(ClassAtom::Range(c, c)),
                Node::Shorthand(sh) => Ok(ClassAtom::Shorthand(sh)),
                _ => Err("invalid escape inside regex character class".to_string()),
            }
        } else {
            Ok(ClassAtom::Range(u, u))
        }
    }

    fn parse_class(&mut self) -> Result<Node, String> {
        let negated = if self.peek() == Some(u16::from(b'^')) {
            self.pos += 1;
            true
        } else {
            false
        };
        let mut atoms = Vec::new();
        while let Some(u) = self.peek() {
            if u == u16::from(b']') {
                self.pos += 1;
                return Ok(Node::Class(CharClass { negated, atoms }));
            }
            let first = self.parse_class_item()?;
            if let ClassAtom::Range(lo, _) = first
                && self.peek() == Some(u16::from(b'-'))
                && self
                    .units
                    .get(self.pos + 1)
                    .is_some_and(|&n| n != u16::from(b']'))
            {
                let dash_pos = self.pos;
                self.pos += 1;
                let second = self.parse_class_item()?;
                if let ClassAtom::Range(hi, _) = second {
                    if lo > hi {
                        return Err("out-of-order character class range in regex".to_string());
                    }
                    atoms.push(ClassAtom::Range(lo, hi));
                } else {
                    self.pos = dash_pos;
                    atoms.push(first);
                }
            } else {
                atoms.push(first);
            }
        }
        Err("unclosed '[' in regex".to_string())
    }

    fn try_parse_quantifier(&mut self) -> Result<Option<(usize, Option<usize>, bool)>, String> {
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
                let Some(b) = self.try_parse_brace_quant()? else {
                    return Ok(None);
                };
                b
            }
            _ => return Ok(None),
        };
        let lazy = if self.peek() == Some(u16::from(b'?')) {
            self.pos += 1;
            true
        } else {
            false
        };
        Ok(Some((bounds.0, bounds.1, lazy)))
    }

    fn try_parse_brace_quant(&mut self) -> Result<Option<(usize, Option<usize>)>, String> {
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

struct Compiler {
    insts: Vec<Inst>,
    classes: Vec<CharClass>,
}

impl Compiler {
    fn emit(&mut self, inst: Inst) -> Result<u16, String> {
        if self.insts.len() >= MAX_STATES {
            return Err(format!("compiled regex exceeds {MAX_STATES} NFA states"));
        }
        let pc = self.insts.len() as u16;
        self.insts.push(inst);
        Ok(pc)
    }

    fn compile_node(&mut self, node: &Node) -> Result<(), String> {
        match node {
            Node::Empty => {}
            Node::Char(c) => {
                self.emit(Inst::Char(*c))?;
            }
            Node::Any => {
                self.emit(Inst::Any)?;
            }
            Node::Shorthand(sh) => {
                self.emit(Inst::Shorthand(*sh))?;
            }
            Node::Class(cls) => {
                let cid = self.classes.len() as u16;
                self.classes.push(cls.clone());
                self.emit(Inst::Class(cid))?;
            }
            Node::Assert(a) => {
                self.emit(Inst::Assert(*a))?;
            }
            Node::Seq(items) => {
                for it in items {
                    self.compile_node(it)?;
                }
            }
            Node::Alt(branches) => {
                let mut end_jumps = Vec::with_capacity(branches.len().saturating_sub(1));
                for (idx, br) in branches.iter().enumerate() {
                    if idx + 1 < branches.len() {
                        let split_pc = self.emit(Inst::Split(0, 0))?;
                        let left_pc = self.insts.len() as u16;
                        self.compile_node(br)?;
                        end_jumps.push(self.emit(Inst::Jump(0))?);
                        let right_pc = self.insts.len() as u16;
                        self.insts[split_pc as usize] = Inst::Split(left_pc, right_pc);
                    } else {
                        self.compile_node(br)?;
                    }
                }
                let end_pc = self.insts.len() as u16;
                for j in end_jumps {
                    self.insts[j as usize] = Inst::Jump(end_pc);
                }
            }
            Node::Group { cap, body } => {
                if let Some(c) = *cap {
                    self.emit(Inst::Save(c * 2))?;
                    self.compile_node(body)?;
                    self.emit(Inst::Save(c * 2 + 1))?;
                } else {
                    self.compile_node(body)?;
                }
            }
            Node::Repeat {
                body,
                min,
                max,
                lazy,
                cap_range,
            } => {
                let emit_iter = |this: &mut Self, clear: bool| -> Result<(), String> {
                    if clear && let Some((lo, hi)) = *cap_range {
                        this.emit(Inst::ClearCaps(lo, hi))?;
                    }
                    this.compile_node(body)
                };
                match (*min, *max) {
                    (0, None) => {
                        let split_pc = self.emit(Inst::Split(0, 0))?;
                        let body_pc = self.insts.len() as u16;
                        emit_iter(self, true)?;
                        self.emit(Inst::Jump(split_pc))?;
                        let after_pc = self.insts.len() as u16;
                        self.insts[split_pc as usize] = if *lazy {
                            Inst::Split(after_pc, body_pc)
                        } else {
                            Inst::Split(body_pc, after_pc)
                        };
                    }
                    (n, None) => {
                        for i in 0..(n - 1) {
                            emit_iter(self, i > 0)?;
                        }
                        let body_pc = self.insts.len() as u16;
                        emit_iter(self, n > 1 || cap_range.is_some())?;
                        let split_pc = self.emit(Inst::Split(0, 0))?;
                        let after_pc = self.insts.len() as u16;
                        self.insts[split_pc as usize] = if *lazy {
                            Inst::Split(after_pc, body_pc)
                        } else {
                            Inst::Split(body_pc, after_pc)
                        };
                    }
                    (n, Some(m)) => {
                        for i in 0..n {
                            emit_iter(self, i > 0)?;
                        }
                        for _ in n..m {
                            let split_pc = self.emit(Inst::Split(0, 0))?;
                            let body_pc = self.insts.len() as u16;
                            emit_iter(self, true)?;
                            let after_pc = self.insts.len() as u16;
                            self.insts[split_pc as usize] = if *lazy {
                                Inst::Split(after_pc, body_pc)
                            } else {
                                Inst::Split(body_pc, after_pc)
                            };
                        }
                    }
                }
            }
        }
        Ok(())
    }
}

fn is_full_anchored(node: &Node, flags: u8) -> bool {
    if (flags & FLAG_M) != 0 {
        return false;
    }
    match node {
        Node::Seq(items) => {
            matches!(items.first(), Some(Node::Assert(AssertKind::Start)))
                && matches!(items.last(), Some(Node::Assert(AssertKind::End)))
        }
        _ => false,
    }
}

fn insts_char_bounds(insts: &[Inst], classes: &[CharClass]) -> (bool, bool) {
    let mut no_surr = true;
    let mut latin1 = true;
    for inst in insts {
        match *inst {
            Inst::Char(c) => {
                if (0xD800..=0xDFFF).contains(&c) {
                    no_surr = false;
                }
                if c > 0x00FF {
                    latin1 = false;
                }
            }
            Inst::Any => {
                no_surr = false;
                latin1 = false;
            }
            Inst::Shorthand(sh) => match sh {
                Shorthand::Digit | Shorthand::Word => {}
                Shorthand::Space => latin1 = false,
                Shorthand::NotDigit | Shorthand::NotWord | Shorthand::NotSpace => {
                    no_surr = false;
                    latin1 = false;
                }
            },
            Inst::Class(cid) => {
                let cls = &classes[cid as usize];
                if cls.negated {
                    no_surr = false;
                    latin1 = false;
                } else {
                    for atom in &cls.atoms {
                        match *atom {
                            ClassAtom::Range(lo, hi) => {
                                if hi >= 0xD800 && lo <= 0xDFFF {
                                    no_surr = false;
                                }
                                if hi > 0x00FF {
                                    latin1 = false;
                                }
                            }
                            ClassAtom::Shorthand(Shorthand::Digit | Shorthand::Word) => {}
                            ClassAtom::Shorthand(Shorthand::Space) => latin1 = false,
                            ClassAtom::Shorthand(_) => {
                                no_surr = false;
                                latin1 = false;
                            }
                        }
                    }
                }
            }
            _ => {}
        }
    }
    (no_surr, latin1)
}

fn compile_units(units: &[u16], flags: u8) -> Result<CompiledRegex, String> {
    if units.len() > MAX_PATTERN_UNITS {
        return Err(format!(
            "regex pattern exceeds maximum length of {MAX_PATTERN_UNITS} UTF-16 code units"
        ));
    }
    let mut parser = Parser {
        units,
        pos: 0,
        captures: 0,
        depth: 0,
    };
    let ast = parser.parse_alt()?;
    if parser.pos != units.len() {
        return Err("unmatched ')' in regex".to_string());
    }
    let mut compiler = Compiler {
        insts: Vec::new(),
        classes: Vec::new(),
    };
    compiler.compile_node(&ast)?;
    compiler.emit(Inst::Match)?;
    let (no_surrogates, only_latin1) = insts_char_bounds(&compiler.insts, &compiler.classes);
    Ok(CompiledRegex {
        flags,
        num_captures: parser.captures,
        insts: compiler.insts,
        classes: compiler.classes,
        anchored_full: is_full_anchored(&ast, flags),
        no_surrogates,
        only_latin1,
    })
}
