//! Linear-time, ReDoS-proof Thompson NFA / PikeVM regex execution over UTF-16 (`contract.md` §2.3, §3.3).

pub use tts_kernel::regex_nfa::{CompiledRegex, encode_spec};
use tts_kernel::regex_nfa::{FLAG_I, FLAG_M, FLAG_S, Inst, MAX_CAPTURES};

const SLOTS: usize = (MAX_CAPTURES as usize + 1) * 2;
type Slots = [Option<usize>; SLOTS];

#[derive(Clone, Debug)]
pub struct RegexMatch {
    pub start: usize,
    pub end: usize,
    caps: Slots,
    num_captures: u8,
}

impl RegexMatch {
    pub fn capture(&self, index: u8) -> Option<(usize, usize)> {
        let s = (index >= 1 && index <= self.num_captures).then_some((index as usize) * 2)?;
        Some((self.caps[s]?, self.caps[s + 1]?))
    }
}

struct Pike<'a> {
    re: &'a CompiledRegex,
    input: &'a [u16],
    fuel: &'a mut i64,
}

impl Pike<'_> {
    fn add(
        &mut self,
        list: &mut Vec<(u16, Slots)>,
        vis: &mut [u64; 4],
        pc: u16,
        mut caps: Slots,
        pos: usize,
    ) {
        let (w, bit) = ((pc as usize) >> 6, 1u64 << (pc & 63));
        if (vis[w] & bit) != 0 {
            return;
        }
        vis[w] |= bit;
        *self.fuel -= 1;
        match self.re.insts[pc as usize] {
            Inst::Jump(t) => self.add(list, vis, t, caps, pos),
            Inst::Split(a, b) => {
                self.add(list, vis, a, caps, pos);
                self.add(list, vis, b, caps, pos);
            }
            Inst::Save(s) => {
                caps[s as usize] = Some(pos);
                self.add(list, vis, pc + 1, caps, pos);
            }
            Inst::ClearCaps(lo, hi) => {
                caps[(lo as usize) * 2..=(hi as usize) * 2 + 1].fill(None);
                self.add(list, vis, pc + 1, caps, pos);
            }
            Inst::Assert(k) => {
                let m = (self.re.flags & FLAG_M) != 0;
                let ok = match k {
                    b'^' => pos == 0 || (m && is_lt(self.input[pos - 1])),
                    b'$' => pos == self.input.len() || (m && is_lt(self.input[pos])),
                    _ => {
                        ((pos > 0 && is_word(self.input[pos - 1]))
                            != (pos < self.input.len() && is_word(self.input[pos])))
                            == (k == b'b')
                    }
                };
                if ok {
                    self.add(list, vis, pc + 1, caps, pos);
                }
            }
            _ => list.push((pc, caps)),
        }
    }
}

pub fn find_at(
    re: &CompiledRegex,
    input: &[u16],
    start_pos: usize,
    fuel: &mut i64,
) -> Option<RegexMatch> {
    if start_pos > input.len() {
        return None;
    }
    let mut pike = Pike { re, input, fuel };
    let (mut curr, mut next, mut curr_vis, mut best) = (
        Vec::with_capacity(16),
        Vec::with_capacity(16),
        [0u64; 4],
        None::<Slots>,
    );
    for pos in start_pos..=input.len() {
        if best.is_none() {
            let mut init = [None; SLOTS];
            init[0] = Some(pos);
            pike.add(&mut curr, &mut curr_vis, 0, init, pos);
        }
        if curr.is_empty() && best.is_some() {
            break;
        }
        let ch = input.get(pos).copied();
        next.clear();
        let mut next_vis = [0u64; 4];
        for &(pc, mut caps) in &curr {
            *pike.fuel -= 1;
            let hit = match re.insts[pc as usize] {
                Inst::Match => {
                    caps[1] = Some(pos);
                    best = Some(caps);
                    break;
                }
                Inst::Char(c) => ch.is_some_and(|u| {
                    if (re.flags & FLAG_I) != 0 {
                        fold(u) == fold(c)
                    } else {
                        u == c
                    }
                }),
                Inst::Any => ch.is_some_and(|u| (re.flags & FLAG_S) != 0 || !is_lt(u)),
                Inst::Sh(sh) => ch.is_some_and(|u| match_sh(sh, u)),
                Inst::Class(cid) => ch.is_some_and(|u| match_cls(re, cid as usize, u)),
                _ => false,
            };
            if hit {
                pike.add(&mut next, &mut next_vis, pc + 1, caps, pos + 1);
            }
        }
        std::mem::swap(&mut curr, &mut next);
        curr_vis = next_vis;
    }
    best.map(|caps| RegexMatch {
        start: caps[0].unwrap_or(start_pos),
        end: caps[1].unwrap_or(start_pos),
        caps,
        num_captures: re.num_captures,
    })
}

fn fold(u: u16) -> u16 {
    if (0x41..=0x5A).contains(&u) {
        u + 32
    } else {
        u
    }
}
fn is_lt(u: u16) -> bool {
    matches!(u, 0x0A | 0x0D | 0x2028 | 0x2029)
}
fn is_word(u: u16) -> bool {
    (0x30..=0x39).contains(&u)
        || (0x41..=0x5A).contains(&u)
        || (0x61..=0x7A).contains(&u)
        || u == 0x5F
}

fn match_cls(re: &CompiledRegex, cid: usize, u: u16) -> bool {
    let cls = &re.classes[cid];
    let hit = |ch: u16| {
        cls.ranges.iter().any(|&(lo, hi)| (lo..=hi).contains(&ch))
            || cls.shorthands.iter().any(|&sh| match_sh(sh, ch))
    };
    cls.negated
        ^ (hit(u)
            || ((re.flags & FLAG_I) != 0
                && ((0x41..=0x5A).contains(&u) || (0x61..=0x7A).contains(&u))
                && hit(u ^ 0x20)))
}

fn match_sh(sh: u8, u: u16) -> bool {
    let base = match sh | 0x20 {
        b'd' => (0x30..=0x39).contains(&u),
        b'w' => is_word(u),
        _ => {
            matches!(u, 0x09..=0x0D | 0x20 | 0xA0 | 0x1680 | 0x2000..=0x200A | 0x2028 | 0x2029 | 0x202F | 0x205F | 0x3000 | 0xFEFF)
        }
    };
    base ^ sh.is_ascii_uppercase()
}
