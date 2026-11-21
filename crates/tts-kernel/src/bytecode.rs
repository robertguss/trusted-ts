use super::image::Image;
use super::message::MessageType;
use super::region::SPARE;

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
    Get(u32),
    Length,
    Set(u32),
    Index,
    SetIndex,
    Receiver,
    Push,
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

pub struct Function {
    pub name: String,
    pub code: Vec<Op>,
    pub params: u32,
    pub slots: u32,
    pub frame: u32,
}

pub fn bound(function: &Function) -> usize {
    256 + 16 * function.slots as usize
}

#[derive(Default)]
pub struct Program {
    pub functions: Vec<Function>,
    pub handle: u32,
    pub start: Image,
    pub message: MessageType,
    pub numbers: Vec<f64>,
    pub texts: Vec<Box<[u16]>>,
    pub shapes: Vec<Box<[u32]>>,
}

impl Program {
    pub fn spare(&self, depth: u32) -> usize {
        let over =
            |function: &Function| (function.frame as usize * 8).saturating_sub(bound(function));
        let worst = self.functions.iter().map(over).max().unwrap_or(0);
        worst.saturating_mul(depth as usize).min(SPARE)
    }
}
