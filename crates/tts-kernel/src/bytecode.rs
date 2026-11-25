use std::collections::VecDeque;

use super::image::Image;
use super::message::MessageType;
use super::region::SPARE;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Builtin {
    Pop,
    Slice,
    IndexOf,
    StartsWith,
    EndsWith,
    CharCodeAt,
    MapGet,
    MapSet,
    MapHas,
    MapDelete,
    MapEntries,
    HasKey,
    Trim,
    TrimStart,
    TrimEnd,
    ToLowerCase,
    ToUpperCase,
    Includes,
    LastIndexOf,
    Split,
    Replace,
    ReplaceAll,
    PadStart,
    PadEnd,
    Repeat,
    ArrJoin,
    ArrConcat,
    ArrSpread,
    ObjKeys,
    ObjAssign,
    MathFloor,
    MathCeil,
    MathRound,
    MathTrunc,
    MathAbs,
    MathMin,
    MathMax,
    NumIsFinite,
    NumIsNaN,
    NumIsInteger,
    NumIsSafeInteger,
    ParseInt,
    ParseFloat,
    JsonStringify,
    JsonParse,
    ObjValues,
    ObjEntries,
    ObjFromEntries,
    Typeof,
    At,
    ArrFlat,
    ArrToReversed,
    StrCharAt,
    StrSubstring,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Op {
    Number(u32),
    Text(u32),
    Undefined,
    Null,
    True,
    False,
    Load(u32),
    Store(u32),
    Pop,
    Object(u32),
    Array(u32),
    NewMap(u8),
    Get(u32),
    Length,
    Size,
    Set(u32),
    Index,
    SetIndex,
    Receiver,
    Push,
    Builtin(Builtin, u8),
    Call(u32),
    Return,
    Jump(u32),
    JumpIfNot(u32),
    And(u32),
    Or(u32),
    Not,
    Neg,
    Add,
    Sub,
    Mul,
    Div,
    Rem,
    Lt,
    Le,
    Gt,
    Ge,
    Eq,
    Ne,
}

#[cfg_attr(verus_keep_ghost, verifier::external)]
pub fn stack_effect(op: Op, shapes: &[Box<[u32]>], arity: &[u32]) -> (u32, u32) {
    match op {
        Op::Number(_)
        | Op::Text(_)
        | Op::Undefined
        | Op::Null
        | Op::True
        | Op::False
        | Op::Load(_) => (0, 1),
        Op::Store(_) | Op::Pop | Op::JumpIfNot(_) | Op::And(_) | Op::Or(_) | Op::Return => (1, 0),
        Op::Object(shape) => (shapes[shape as usize].len() as u32, 1),
        Op::Array(len) => (len, 1),
        Op::NewMap(argc) => (u32::from(argc), 1),
        Op::Get(_) | Op::Length | Op::Size | Op::Not | Op::Neg => (1, 1),
        Op::Receiver | Op::Jump(_) => (0, 0),
        Op::Set(_) => (2, 0),
        Op::SetIndex => (3, 0),
        Op::Builtin(_, argc) => (1 + u32::from(argc), 1),
        Op::Call(callee) => (arity[callee as usize], 1),
        Op::Index
        | Op::Push
        | Op::Add
        | Op::Sub
        | Op::Mul
        | Op::Div
        | Op::Rem
        | Op::Lt
        | Op::Le
        | Op::Gt
        | Op::Ge
        | Op::Eq
        | Op::Ne => (2, 1),
    }
}

#[derive(Clone)]
pub struct Function {
    pub name: String,
    pub code: Vec<Op>,
    pub params: u32,
    pub slots: u32,
    pub frame: u32,
    pub file: u32,
    pub spans: Vec<(u32, u32)>,
}

pub fn bound(function: &Function) -> usize {
    256 + 16 * function.slots as usize
}

#[derive(Clone, Default)]
pub struct Program {
    pub functions: Vec<Function>,
    pub handle: u32,
    pub async_handle: bool,
    pub invariant: Option<u32>,
    pub start: Image,
    pub message: MessageType,
    pub numbers: Vec<f64>,
    pub texts: Vec<Box<[u16]>>,
    pub shapes: Vec<Box<[u32]>>,
    pub files: Vec<String>,
}

impl Program {
    pub fn spare(&self, depth: u32) -> usize {
        let over =
            |function: &Function| (function.frame as usize * 8).saturating_sub(bound(function));
        let worst = self.functions.iter().map(over).max().unwrap_or(0);
        worst.saturating_mul(depth as usize).min(SPARE)
    }

    #[cfg_attr(verus_keep_ghost, verifier::external)]
    pub fn verify_function_stack(&self, function: &Function) -> bool {
        if function.params > function.slots || function.frame < function.slots + 2 {
            return false;
        }
        if function.code.is_empty() {
            return false;
        }
        let max_depth = function.frame - function.slots - 2;
        let arity: Vec<u32> = self.functions.iter().map(|f| f.params).collect();
        let n = function.code.len();
        let mut heights: Vec<Option<u32>> = vec![None; n];
        let mut queue = VecDeque::new();
        heights[0] = Some(0);
        queue.push_back(0usize);

        let propagate =
            |heights: &mut [Option<u32>], queue: &mut VecDeque<usize>, target: usize, h: u32| {
                if target >= n || h > max_depth {
                    return false;
                }
                match heights[target] {
                    Some(existing) => existing == h,
                    None => {
                        heights[target] = Some(h);
                        queue.push_back(target);
                        true
                    }
                }
            };

        while let Some(pc) = queue.pop_front() {
            let h = heights[pc].unwrap();
            let op = function.code[pc];
            match op {
                Op::Number(at) if (at as usize) >= self.numbers.len() => return false,
                Op::Text(at) if (at as usize) >= self.texts.len() => return false,
                Op::Load(slot) | Op::Store(slot) if slot >= function.slots => return false,
                Op::Object(shape) if (shape as usize) >= self.shapes.len() => return false,
                Op::NewMap(argc) if argc > 1 => return false,
                Op::Builtin(_, argc) if argc > 2 => return false,
                Op::Call(callee) if (callee as usize) >= self.functions.len() => return false,
                _ => {}
            }
            match op {
                Op::Return => {
                    if h < 1 {
                        return false;
                    }
                }
                Op::Jump(to) => {
                    if !propagate(&mut heights, &mut queue, to as usize, h) {
                        return false;
                    }
                }
                Op::JumpIfNot(to) => {
                    if h < 1
                        || !propagate(&mut heights, &mut queue, to as usize, h - 1)
                        || !propagate(&mut heights, &mut queue, pc + 1, h - 1)
                    {
                        return false;
                    }
                }
                Op::And(to) | Op::Or(to) => {
                    if h < 1
                        || !propagate(&mut heights, &mut queue, to as usize, h)
                        || !propagate(&mut heights, &mut queue, pc + 1, h - 1)
                    {
                        return false;
                    }
                }
                _ => {
                    let (pops, pushes) = stack_effect(op, &self.shapes, &arity);
                    if h < pops {
                        return false;
                    }
                    let next_h = h - pops + pushes;
                    if !propagate(&mut heights, &mut queue, pc + 1, next_h) {
                        return false;
                    }
                }
            }
        }
        true
    }

    #[cfg_attr(verus_keep_ghost, verifier::external)]
    pub fn verify_stack_safety(&self) -> bool {
        (self.handle as usize) < self.functions.len()
            && self.invariant.is_none_or(|inv| {
                (inv as usize) < self.functions.len() && self.functions[inv as usize].params == 1
            })
            && self.functions.iter().all(|f| self.verify_function_stack(f))
    }
}
