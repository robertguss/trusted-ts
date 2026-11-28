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
    ArrIsArray,
    ObjHasOwn,
    StrFromCharCode,
    Pow,
    BitAnd,
    BitOr,
    BitXor,
    BitNot,
    Shl,
    Shr,
    Ushr,
    ArrReverse,
    ArrShift,
    ArrUnshift,
    ArrToSorted,
    ArrSort,
    ObjOmit,
    MapClear,
    ArrWith,
    MathSqrt,
    MathSign,
    ArrFill,
    MathImul,
    ObjIs,
    StrCodePointAt,
    StrFromCodePoint,
    MathClz32,
    SetNew,
    SetAdd,
    SetValues,
    ArrToSpliced,
    ArrSplice,
    StrIsWellFormed,
    StrToWellFormed,
    MathFround,
    EncodeUriComponent,
    DecodeUriComponent,
    Btoa,
    Atob,
    RegexTest,
    RegexMatch,
    RegexReplace,
    RegexSplit,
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
    Throw,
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
        Op::Store(_)
        | Op::Pop
        | Op::JumpIfNot(_)
        | Op::And(_)
        | Op::Or(_)
        | Op::Return
        | Op::Throw => (1, 0),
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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Handler {
    pub start: u32,
    pub end: u32,
    pub target: u32,
    pub stack_depth: u32,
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
    pub handlers: Vec<Handler>,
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
        let Some(min_frame) = function.slots.checked_add(2) else {
            return false;
        };
        if function.params > function.slots || function.frame < min_frame {
            return false;
        }
        if function.code.is_empty() {
            return false;
        }
        let max_depth = function.frame - min_frame;
        let n = function.code.len();
        let mut hi = 0usize;
        while hi < function.handlers.len() {
            let h = function.handlers[hi];
            if (h.start as usize) >= (h.end as usize)
                || (h.end as usize) > n
                || (h.target as usize) >= n
                || !h.stack_depth.checked_add(1).is_some_and(|d| d <= max_depth)
            {
                return false;
            }
            hi += 1;
        }
        let fn_count = self.functions.len();
        let mut arity = vec![0u32; fn_count];
        let mut fi = 0usize;
        while fi < fn_count {
            arity[fi] = self.functions[fi].params;
            fi += 1;
        }
        let mut heights: Vec<Option<u32>> = vec![None; n];
        let mut queue = vec![0usize; n];
        heights[0] = Some(0);
        let mut q_head = 0usize;
        let mut q_tail = 1usize;

        let propagate = |heights: &mut [Option<u32>],
                         queue: &mut [usize],
                         q_tail: &mut usize,
                         target: usize,
                         h: u32| {
            if target >= n || h > max_depth {
                return false;
            }
            match heights[target] {
                Some(existing) => existing == h,
                None => {
                    heights[target] = Some(h);
                    queue[*q_tail] = target;
                    *q_tail += 1;
                    true
                }
            }
        };

        while q_head < q_tail {
            let pc = queue[q_head];
            q_head += 1;
            let Some(h) = heights[pc] else {
                return false;
            };
            let mut idx = 0usize;
            while idx < function.handlers.len() {
                let handler = function.handlers[idx];
                if (handler.start as usize) <= pc && pc < (handler.end as usize) {
                    let Some(catch_h) = handler.stack_depth.checked_add(1) else {
                        return false;
                    };
                    if h < handler.stack_depth
                        || !propagate(
                            &mut heights,
                            &mut queue,
                            &mut q_tail,
                            handler.target as usize,
                            catch_h,
                        )
                    {
                        return false;
                    }
                }
                idx += 1;
            }
            let op = function.code[pc];
            match op {
                Op::Number(at) if (at as usize) >= self.numbers.len() => return false,
                Op::Text(at) if (at as usize) >= self.texts.len() => return false,
                Op::Load(slot) | Op::Store(slot) if slot >= function.slots => return false,
                Op::Object(shape) if (shape as usize) >= self.shapes.len() => return false,
                Op::NewMap(argc) if argc > 1 => return false,
                Op::Builtin(_, argc) if argc > 2 => return false,
                Op::Call(callee) if (callee as usize) >= fn_count => return false,
                _ => {}
            }
            match op {
                Op::Return | Op::Throw => {
                    if h < 1 {
                        return false;
                    }
                }
                Op::Jump(to) => {
                    if !propagate(&mut heights, &mut queue, &mut q_tail, to as usize, h) {
                        return false;
                    }
                }
                Op::JumpIfNot(to) => {
                    if h < 1
                        || !propagate(&mut heights, &mut queue, &mut q_tail, to as usize, h - 1)
                        || !propagate(&mut heights, &mut queue, &mut q_tail, pc + 1, h - 1)
                    {
                        return false;
                    }
                }
                Op::And(to) | Op::Or(to) => {
                    if h < 1
                        || !propagate(&mut heights, &mut queue, &mut q_tail, to as usize, h)
                        || !propagate(&mut heights, &mut queue, &mut q_tail, pc + 1, h - 1)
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
                    if !propagate(&mut heights, &mut queue, &mut q_tail, pc + 1, next_h) {
                        return false;
                    }
                }
            }
        }
        true
    }

    #[cfg_attr(verus_keep_ghost, verifier::external)]
    pub fn verify_stack_safety(&self) -> bool {
        if (self.handle as usize) >= self.functions.len()
            || !self.invariant.is_none_or(|inv| {
                (inv as usize) < self.functions.len() && self.functions[inv as usize].params == 1
            })
        {
            return false;
        }
        let mut i = 0usize;
        while i < self.functions.len() {
            if !self.verify_function_stack(&self.functions[i]) {
                return false;
            }
            i += 1;
        }
        true
    }
}

#[cfg(test)]
mod tests {
    use super::{Function, Handler, Op, Program, stack_effect};

    fn make_fn(
        code: Vec<Op>,
        params: u32,
        slots: u32,
        frame: u32,
        handlers: Vec<Handler>,
    ) -> Function {
        Function {
            name: "test_fn".to_string(),
            code,
            params,
            slots,
            frame,
            file: 0,
            spans: Vec::new(),
            handlers,
        }
    }

    fn make_prog(func: Function) -> Program {
        Program {
            functions: vec![func],
            handle: 0,
            numbers: vec![1.0, 2.0],
            texts: vec![Box::from([65u16])],
            shapes: vec![Box::from([0u32])],
            ..Program::default()
        }
    }

    #[test]
    fn throw_stack_effect_and_uncaught_throw_verification() {
        assert_eq!(stack_effect(Op::Throw, &[], &[]), (1, 0));

        // Valid uncaught throw (`h = 1` at Throw, dead code after Throw does not need fallthrough).
        let ok = make_prog(make_fn(
            vec![Op::Number(0), Op::Throw, Op::Pop],
            0,
            0,
            3,
            vec![],
        ));
        assert!(ok.verify_stack_safety());

        // Throw on empty stack (`h = 0`) is rejected.
        let empty_throw = make_prog(make_fn(vec![Op::Throw], 0, 0, 3, vec![]));
        assert!(!empty_throw.verify_stack_safety());

        // Throw after Pop leaving stack empty is rejected.
        let popped_throw = make_prog(make_fn(
            vec![Op::Undefined, Op::Pop, Op::Throw],
            0,
            0,
            3,
            vec![],
        ));
        assert!(!popped_throw.verify_stack_safety());
    }

    #[test]
    fn verify_single_nested_and_cross_try_handlers() {
        // 1. Single try/catch at stack_depth = 0:
        // pc 0..3: try { throw 1 } -> Jump(5); pc 3..5: catch (e) { store 0; undef; return }
        let single = make_prog(make_fn(
            vec![
                Op::Number(0), // 0: h=0 -> 1 (in [0, 3))
                Op::Throw,     // 1: h=1 (in [0, 3), does not fall through)
                Op::Jump(5),   // 2: unreachable
                Op::Store(0),  // 3: target, h=1 -> 0
                Op::Load(0),   // 4: h=0 -> 1
                Op::Return,    // 5: h=1
            ],
            0,
            1,
            4, // slots(1) + 2 + max_depth(1)
            vec![Handler {
                start: 0,
                end: 3,
                target: 3,
                stack_depth: 0,
            }],
        ));
        assert!(single.verify_stack_safety());

        // 2. Single handler with non-zero stack_depth = 1 (live value preserved below caught value):
        // pc 0 pushes 1.0 (h=0->1); try [1, 3) pushes 2.0 and throws (h=1->2);
        // catch at pc 3 starts at h = stack_depth(1) + 1 = 2, adds them (h=2->1), returns!
        let depth_one = make_prog(make_fn(
            vec![
                Op::Number(0), // 0: h=0 -> 1
                Op::Number(1), // 1: h=1 -> 2 (in [1, 3))
                Op::Throw,     // 2: h=2 (in [1, 3))
                Op::Add,       // 3: target, h=2 -> 1
                Op::Return,    // 4: h=1
            ],
            0,
            0,
            4, // slots(0) + 2 + max_depth(2)
            vec![Handler {
                start: 1,
                end: 3,
                target: 3,
                stack_depth: 1,
            }],
        ));
        assert!(depth_one.verify_stack_safety());

        // 3. Nested inner-to-outer handlers + cross-try (inner catch rethrows into outer catch):
        // pc 0..2: inner try [0, 2) -> target 2 (inner catch);
        // pc 2..4: inner catch rethrows -> covered by outer try [0, 4) -> target 4 (outer catch)!
        let nested_cross = make_prog(make_fn(
            vec![
                Op::Text(0),  // 0: h=0 -> 1 (inner [0,2) & outer [0,4))
                Op::Throw,    // 1: h=1
                Op::Store(0), // 2: inner target, h=1 -> 0 (outer [0,4))
                Op::Load(0),  // 3: h=0 -> 1 (outer [0,4))
                Op::Throw,    // 4: h=1 (outer [0,5))
                Op::Return,   // 5: outer target, h=1 -> returns caught value
            ],
            0,
            1,
            4, // slots(1) + 2 + max_depth(1)
            vec![
                Handler {
                    start: 0,
                    end: 2,
                    target: 2,
                    stack_depth: 0,
                },
                Handler {
                    start: 0,
                    end: 5,
                    target: 5,
                    stack_depth: 0,
                },
            ],
        ));
        assert!(nested_cross.verify_stack_safety());

        // 4. Sequential try blocks converging on a clean post-try join point:
        let sequential = make_prog(make_fn(
            vec![
                Op::Number(0), // 0: try #1 [0, 2)
                Op::Jump(3),   // 1: normal exit try #1 -> join at 3 (h=1)
                Op::Number(1), // 2: catch #1 target (h=1) -> falls into Pop? Wait: h=1 -> 2!
                Op::Return,    // 3: join (h=1)
            ],
            0,
            0,
            4,
            vec![Handler {
                start: 0,
                end: 2,
                target: 3,
                stack_depth: 0,
            }],
        ));
        assert!(sequential.verify_stack_safety());
        let _ = sequential.functions[0].handlers[0];
    }

    #[test]
    fn verify_rejects_every_malformed_handler_kind() {
        let base_code = vec![Op::Undefined, Op::Throw, Op::Return];

        // 1. start == end and start > end
        for (start, end) in [(0, 0), (1, 1), (2, 1), (3, 0)] {
            let p = make_prog(make_fn(
                base_code.clone(),
                0,
                0,
                3,
                vec![Handler {
                    start,
                    end,
                    target: 2,
                    stack_depth: 0,
                }],
            ));
            assert!(
                !p.verify_stack_safety(),
                "must reject start={start} >= end={end}"
            );
        }

        // 2. end > code.len()
        for end in [4, u32::MAX] {
            let p = make_prog(make_fn(
                base_code.clone(),
                0,
                0,
                3,
                vec![Handler {
                    start: 0,
                    end,
                    target: 2,
                    stack_depth: 0,
                }],
            ));
            assert!(!p.verify_stack_safety(), "must reject end={end} > len");
        }

        // 3. target >= code.len()
        for target in [3, 4, u32::MAX] {
            let p = make_prog(make_fn(
                base_code.clone(),
                0,
                0,
                3,
                vec![Handler {
                    start: 0,
                    end: 2,
                    target,
                    stack_depth: 0,
                }],
            ));
            assert!(
                !p.verify_stack_safety(),
                "must reject target={target} >= len"
            );
        }

        // 4. stack_depth + 1 > max_depth (including u32::MAX overflow) and slots u32::MAX overflow
        for stack_depth in [1, 2, u32::MAX] {
            let p = make_prog(make_fn(
                vec![Op::Number(0), Op::Number(1), Op::Throw, Op::Pop, Op::Return],
                0,
                0,
                3, // max_depth = 1, so stack_depth >= 1 means stack_depth + 1 > max_depth
                vec![Handler {
                    start: 1,
                    end: 3,
                    target: 3,
                    stack_depth,
                }],
            ));
            assert!(
                !p.verify_stack_safety(),
                "must reject stack_depth={stack_depth} when max_depth=1"
            );
        }
        let slots_overflow = make_prog(make_fn(base_code.clone(), 0, u32::MAX, u32::MAX, vec![]));
        assert!(!slots_overflow.verify_stack_safety());

        // 5. Reachable pc in [start, end) with h < stack_depth (pc=0 has h=0 < stack_depth=1)
        let underflow_in_try = make_prog(make_fn(
            vec![
                Op::Number(0), // 0: h=0 < stack_depth(1)!
                Op::Number(1), // 1: h=1
                Op::Throw,     // 2: h=2
                Op::Add,       // 3: target expects h=2 -> 1
                Op::Return,    // 4: h=1
            ],
            0,
            0,
            4, // max_depth = 2, so stack_depth(1) + 1 <= max_depth passes up-front check
            vec![Handler {
                start: 0,
                end: 3,
                target: 3,
                stack_depth: 1,
            }],
        ));
        assert!(!underflow_in_try.verify_stack_safety());

        // Also drops below stack_depth mid-try (`h=1` at pc=1, popped to `h=0` at pc=2 < stack_depth=1)
        let mid_try_underflow = make_prog(make_fn(
            vec![
                Op::Number(0), // 0: h=0 -> 1
                Op::Pop,       // 1: h=1 -> 0 (in [1, 4))
                Op::Number(0), // 2: h=0 < stack_depth(1)!
                Op::Return,    // 3: h=1
                Op::Add,       // 4: target (h=2 -> 1)
                Op::Return,    // 5: h=1
            ],
            0,
            0,
            4,
            vec![Handler {
                start: 1,
                end: 4,
                target: 4,
                stack_depth: 1,
            }],
        ));
        assert!(!mid_try_underflow.verify_stack_safety());

        // 6. Target height mismatch: jump reaches target with h=0, handler propagates h=1
        let target_mismatch_jump = make_prog(make_fn(
            vec![
                Op::Jump(2),   // 0: jumps to 2 with h=0, while handler propagates target=2 with h=1
                Op::Undefined, // 1: unreachable
                Op::Undefined, // 2: target conflict (0 vs 1)
                Op::Return,    // 3
            ],
            0,
            0,
            4,
            vec![Handler {
                start: 0,
                end: 1,
                target: 2,
                stack_depth: 0,
            }],
        ));
        assert!(!target_mismatch_jump.verify_stack_safety());

        // Target height mismatch between two handlers targeting the same catch block at different depths
        let target_mismatch_two_handlers = make_prog(make_fn(
            vec![
                Op::Number(0), // 0: h=0 -> 1 (handler 0: stack_depth=0 -> target 3 @ h=1)
                Op::Number(1), // 1: h=1 -> 2 (handler 1: stack_depth=1 -> target 3 @ h=2)
                Op::Throw,     // 2: h=2
                Op::Return,    // 3: target conflict (h=1 vs h=2)
            ],
            0,
            0,
            4,
            vec![
                Handler {
                    start: 0,
                    end: 1,
                    target: 3,
                    stack_depth: 0,
                },
                Handler {
                    start: 1,
                    end: 3,
                    target: 3,
                    stack_depth: 1,
                },
            ],
        ));
        assert!(!target_mismatch_two_handlers.verify_stack_safety());

        // 7. Catch body overflow: catch starts at h=1 (stack_depth=0 + 1) and pushes 1 more -> h=2 > max_depth(1)
        let catch_overflow = make_prog(make_fn(
            vec![
                Op::Undefined, // 0: h=0 -> 1
                Op::Return,    // 1: h=1 (try body never exceeds max_depth=1)
                Op::Undefined, // 2: catch target starts at h=1, pushes to h=2 > max_depth(1)!
                Op::Pop,       // 3
                Op::Return,    // 4
            ],
            0,
            0,
            3, // max_depth = 1
            vec![Handler {
                start: 0,
                end: 2,
                target: 2,
                stack_depth: 0,
            }],
        ));
        assert!(!catch_overflow.verify_stack_safety());

        // 8. Catch body falls off end of bytecode without Return/Throw/Jump
        let catch_falloff = make_prog(make_fn(
            vec![
                Op::Undefined, // 0: h=0 -> 1
                Op::Return,    // 1: h=1
                Op::Pop,       // 2: catch target h=1 -> 0, falls off pc=3 == len!
            ],
            0,
            0,
            3,
            vec![Handler {
                start: 0,
                end: 2,
                target: 2,
                stack_depth: 0,
            }],
        ));
        assert!(!catch_falloff.verify_stack_safety());
    }
}
