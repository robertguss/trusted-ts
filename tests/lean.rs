mod common;

use std::fs;
use std::path::Path;

use common::Session;
use tts::compiler::{compile, compile_file};
use tts_kernel::bytecode::{Builtin, Function, Handler, Op, Program, stack_effect};
use tts_kernel::message::{Field, Literal, Member, MessageType, Object, TagKey, Type};
use tts_kernel::names::Names;

fn compile_ok(src: &str) -> Program {
    let mut names = Names::default();
    let program = compile(src, &mut names).expect("program should compile");
    assert!(
        program.verify_stack_safety(),
        "compiled program failed stack-safety verification"
    );
    assert!(
        program.message.is_well_formed(),
        "compiled message schema failed well-formedness check"
    );
    program
}

#[test]
fn corpus_and_all_opcode_families_satisfy_lean_invariants() {
    for entry in fs::read_dir(Path::new("corpus")).unwrap() {
        let path = entry.unwrap().path();
        if path.extension().and_then(|ext| ext.to_str()) == Some("ts") {
            let mut names = Names::default();
            let program = compile_file(&path, &mut names).expect("corpus program should compile");
            assert!(
                program.verify_stack_safety(),
                "{}: failed stack-safety verification",
                path.display()
            );
            assert!(
                program.message.is_well_formed(),
                "{}: failed message well-formedness check",
                path.display()
            );
            assert!(!program.functions.is_empty());
        }
    }

    let rich = r#"
type Node = {
  id: number;
  label?: string;
  children: Node[];
};

type Msg =
  | { kind: "tree"; root: Node; pair: [number, boolean] }
  | { kind: "calc"; xs: number[]; flag: boolean | null };

function helper(a: number, b: number): number {
  const obj = { x: a, y: b };
  obj.x = obj.x + 1;
  const arr: number[] = [a, b];
  arr[0] = arr[0] + obj.x;
  arr.push(b * 2);
  const ok = (a < b && a <= b) || (a > b && a >= b) || (a === b && a !== b + 1);
  if (!ok) {
    return -a;
  }
  return (arr[0] - b) + (a / 2) + (a % 3) + arr.length;
}

export const start: { total: number; last: null | string } = { total: 0, last: null };

export function handle(state: { total: number; last: null | string }, msg: Msg) {
  if (msg.kind === "tree") {
    const bump = helper(msg.root.id, msg.pair[0]);
    return { state: { total: state.total + bump, last: "tree" }, reply: bump };
  }
  let acc = 0;
  let i = 0;
  while (i < msg.xs.length) {
    acc = acc + helper(msg.xs[i], i + 1);
    i = i + 1;
  }
  let nextLast: null | string = null;
  if (msg.flag !== null) {
    nextLast = "calc";
  }
  return {
    state: { total: state.total + acc, last: nextLast },
    reply: acc,
  };
}
"#;
    let _ = compile_ok(rich);
}

#[test]
fn stack_effect_table_matches_lean_specification_across_all_41_ops() {
    let shapes: Vec<Box<[u32]>> = vec![Box::from([10u32, 20, 30]), Box::from([] as [u32; 0])];
    let arity = [2u32, 0u32, 4u32];

    let cases: &[(Op, (u32, u32))] = &[
        (Op::Number(0), (0, 1)),
        (Op::Text(0), (0, 1)),
        (Op::Undefined, (0, 1)),
        (Op::Null, (0, 1)),
        (Op::True, (0, 1)),
        (Op::False, (0, 1)),
        (Op::Load(0), (0, 1)),
        (Op::Store(0), (1, 0)),
        (Op::Pop, (1, 0)),
        (Op::Object(0), (3, 1)),
        (Op::Object(1), (0, 1)),
        (Op::Array(5), (5, 1)),
        (Op::NewMap(0), (0, 1)),
        (Op::NewMap(1), (1, 1)),
        (Op::Get(0), (1, 1)),
        (Op::Length, (1, 1)),
        (Op::Size, (1, 1)),
        (Op::Set(0), (2, 0)),
        (Op::Index, (2, 1)),
        (Op::SetIndex, (3, 0)),
        (Op::Receiver, (0, 0)),
        (Op::Push, (2, 1)),
        (Op::Builtin(Builtin::Pop, 0), (1, 1)),
        (Op::Builtin(Builtin::HasKey, 1), (2, 1)),
        (Op::Builtin(Builtin::Trim, 0), (1, 1)),
        (Op::Builtin(Builtin::TrimStart, 0), (1, 1)),
        (Op::Builtin(Builtin::TrimEnd, 0), (1, 1)),
        (Op::Builtin(Builtin::ToLowerCase, 0), (1, 1)),
        (Op::Builtin(Builtin::ToUpperCase, 0), (1, 1)),
        (Op::Builtin(Builtin::Includes, 2), (3, 1)),
        (Op::Builtin(Builtin::LastIndexOf, 2), (3, 1)),
        (Op::Builtin(Builtin::Split, 2), (3, 1)),
        (Op::Builtin(Builtin::Replace, 2), (3, 1)),
        (Op::Builtin(Builtin::ReplaceAll, 2), (3, 1)),
        (Op::Builtin(Builtin::PadStart, 2), (3, 1)),
        (Op::Builtin(Builtin::PadEnd, 2), (3, 1)),
        (Op::Builtin(Builtin::Repeat, 1), (2, 1)),
        (Op::Builtin(Builtin::ArrJoin, 1), (2, 1)),
        (Op::Builtin(Builtin::ArrConcat, 1), (2, 1)),
        (Op::Builtin(Builtin::ArrSpread, 1), (2, 1)),
        (Op::Builtin(Builtin::ObjKeys, 1), (2, 1)),
        (Op::Builtin(Builtin::ObjAssign, 1), (2, 1)),
        (Op::Builtin(Builtin::MathFloor, 1), (2, 1)),
        (Op::Builtin(Builtin::MathCeil, 1), (2, 1)),
        (Op::Builtin(Builtin::MathRound, 1), (2, 1)),
        (Op::Builtin(Builtin::MathTrunc, 1), (2, 1)),
        (Op::Builtin(Builtin::MathAbs, 1), (2, 1)),
        (Op::Builtin(Builtin::MathMin, 2), (3, 1)),
        (Op::Builtin(Builtin::MathMax, 2), (3, 1)),
        (Op::Builtin(Builtin::NumIsFinite, 1), (2, 1)),
        (Op::Builtin(Builtin::NumIsNaN, 1), (2, 1)),
        (Op::Builtin(Builtin::NumIsInteger, 1), (2, 1)),
        (Op::Builtin(Builtin::NumIsSafeInteger, 1), (2, 1)),
        (Op::Builtin(Builtin::ParseInt, 2), (3, 1)),
        (Op::Builtin(Builtin::ParseFloat, 1), (2, 1)),
        (Op::Builtin(Builtin::JsonStringify, 1), (2, 1)),
        (Op::Builtin(Builtin::JsonParse, 1), (2, 1)),
        (Op::Builtin(Builtin::ObjValues, 1), (2, 1)),
        (Op::Builtin(Builtin::ObjEntries, 1), (2, 1)),
        (Op::Builtin(Builtin::ObjFromEntries, 1), (2, 1)),
        (Op::Builtin(Builtin::Typeof, 0), (1, 1)),
        (Op::Builtin(Builtin::At, 1), (2, 1)),
        (Op::Builtin(Builtin::ArrFlat, 0), (1, 1)),
        (Op::Builtin(Builtin::ArrFlat, 1), (2, 1)),
        (Op::Builtin(Builtin::ArrToReversed, 0), (1, 1)),
        (Op::Builtin(Builtin::StrCharAt, 1), (2, 1)),
        (Op::Builtin(Builtin::StrSubstring, 1), (2, 1)),
        (Op::Builtin(Builtin::StrSubstring, 2), (3, 1)),
        (Op::Builtin(Builtin::ArrIsArray, 1), (2, 1)),
        (Op::Builtin(Builtin::ObjHasOwn, 2), (3, 1)),
        (Op::Builtin(Builtin::StrFromCharCode, 1), (2, 1)),
        (Op::Builtin(Builtin::Pow, 1), (2, 1)),
        (Op::Builtin(Builtin::BitAnd, 1), (2, 1)),
        (Op::Builtin(Builtin::BitOr, 1), (2, 1)),
        (Op::Builtin(Builtin::BitXor, 1), (2, 1)),
        (Op::Builtin(Builtin::BitNot, 0), (1, 1)),
        (Op::Builtin(Builtin::Shl, 1), (2, 1)),
        (Op::Builtin(Builtin::Shr, 1), (2, 1)),
        (Op::Builtin(Builtin::Ushr, 1), (2, 1)),
        (Op::Builtin(Builtin::ArrReverse, 0), (1, 1)),
        (Op::Builtin(Builtin::ArrShift, 0), (1, 1)),
        (Op::Builtin(Builtin::ArrUnshift, 1), (2, 1)),
        (Op::Builtin(Builtin::ArrToSorted, 0), (1, 1)),
        (Op::Builtin(Builtin::ArrSort, 0), (1, 1)),
        (Op::Builtin(Builtin::ObjOmit, 1), (2, 1)),
        (Op::Builtin(Builtin::MapClear, 0), (1, 1)),
        (Op::Builtin(Builtin::ArrWith, 2), (3, 1)),
        (Op::Builtin(Builtin::MathSqrt, 0), (1, 1)),
        (Op::Builtin(Builtin::MathSign, 0), (1, 1)),
        (Op::Builtin(Builtin::ArrFill, 2), (3, 1)),
        (Op::Builtin(Builtin::MathImul, 1), (2, 1)),
        (Op::Builtin(Builtin::ObjIs, 1), (2, 1)),
        (Op::Builtin(Builtin::StrCodePointAt, 1), (2, 1)),
        (Op::Builtin(Builtin::StrFromCodePoint, 0), (1, 1)),
        (Op::Builtin(Builtin::MathClz32, 0), (1, 1)),
        (Op::Builtin(Builtin::SetNew, 0), (1, 1)),
        (Op::Builtin(Builtin::SetNew, 1), (2, 1)),
        (Op::Builtin(Builtin::SetAdd, 1), (2, 1)),
        (Op::Builtin(Builtin::SetValues, 1), (2, 1)),
        (Op::Builtin(Builtin::ArrToSpliced, 2), (3, 1)),
        (Op::Builtin(Builtin::ArrSplice, 2), (3, 1)),
        (Op::Builtin(Builtin::StrIsWellFormed, 0), (1, 1)),
        (Op::Builtin(Builtin::StrToWellFormed, 0), (1, 1)),
        (Op::Builtin(Builtin::MathFround, 0), (1, 1)),
        (Op::Builtin(Builtin::EncodeUriComponent, 0), (1, 1)),
        (Op::Builtin(Builtin::DecodeUriComponent, 0), (1, 1)),
        (Op::Builtin(Builtin::Btoa, 0), (1, 1)),
        (Op::Builtin(Builtin::Atob, 0), (1, 1)),
        (Op::Builtin(Builtin::RegexTest, 1), (2, 1)),
        (Op::Builtin(Builtin::RegexMatch, 1), (2, 1)),
        (Op::Builtin(Builtin::RegexReplace, 2), (3, 1)),
        (Op::Builtin(Builtin::RegexSplit, 1), (2, 1)),
        (Op::Builtin(Builtin::MapSet, 2), (3, 1)),
        (Op::Call(0), (2, 1)),
        (Op::Call(2), (4, 1)),
        (Op::Return, (1, 0)),
        (Op::Throw, (1, 0)),
        (Op::Jump(0), (0, 0)),
        (Op::JumpIfNot(0), (1, 0)),
        (Op::And(0), (1, 0)),
        (Op::Or(0), (1, 0)),
        (Op::Not, (1, 1)),
        (Op::Neg, (1, 1)),
        (Op::Add, (2, 1)),
        (Op::Sub, (2, 1)),
        (Op::Mul, (2, 1)),
        (Op::Div, (2, 1)),
        (Op::Rem, (2, 1)),
        (Op::Lt, (2, 1)),
        (Op::Le, (2, 1)),
        (Op::Gt, (2, 1)),
        (Op::Ge, (2, 1)),
        (Op::Eq, (2, 1)),
        (Op::Ne, (2, 1)),
    ];

    for &(op, expected) in cases {
        assert_eq!(
            stack_effect(op, &shapes, &arity),
            expected,
            "stack_effect mismatch for {op:?}"
        );
    }
}

#[test]
fn stack_verifier_rejects_malformed_bytecode_frames_and_jumps() {
    let base_fn = |code: Vec<Op>, params: u32, slots: u32, frame: u32| Function {
        name: "f".to_string(),
        code,
        params,
        slots,
        frame,
        file: 0,
        spans: Vec::new(),
        handlers: Vec::new(),
    };

    let make_prog = |f: Function| Program {
        functions: vec![f],
        handle: 0,
        numbers: vec![1.0],
        texts: vec![Box::from([65u16])],
        shapes: vec![Box::from([1u32, 2u32])],
        ..Program::default()
    };

    // Valid baseline including asymmetric And/Or short-circuit vs fallthrough
    let ok_prog = make_prog(base_fn(
        vec![
            Op::Load(0),
            Op::And(3),
            Op::True,
            Op::Or(5),
            Op::False,
            Op::Return,
        ],
        1,
        1,
        4,
    ));
    assert!(ok_prog.verify_stack_safety());

    // Out-of-bounds handle index
    let mut bad_handle = make_prog(base_fn(vec![Op::Undefined, Op::Return], 0, 0, 3));
    bad_handle.handle = 1;
    assert!(!bad_handle.verify_stack_safety());

    // params > slots, frame < slots + 2, and empty code
    assert!(!make_prog(base_fn(vec![Op::Undefined, Op::Return], 2, 1, 4)).verify_stack_safety());
    assert!(!make_prog(base_fn(vec![Op::Undefined, Op::Return], 1, 1, 2)).verify_stack_safety());
    assert!(!make_prog(base_fn(vec![], 0, 0, 2)).verify_stack_safety());

    // Frame too small for operand depth (frame = slots + 2 + 0, pushes 1)
    assert!(!make_prog(base_fn(vec![Op::Undefined, Op::Return], 0, 0, 2)).verify_stack_safety());

    // Out-of-bounds constant/slot/shape/callee indices
    assert!(!make_prog(base_fn(vec![Op::Number(1), Op::Return], 0, 0, 3)).verify_stack_safety());
    assert!(!make_prog(base_fn(vec![Op::Text(1), Op::Return], 0, 0, 3)).verify_stack_safety());
    assert!(!make_prog(base_fn(vec![Op::Load(1), Op::Return], 0, 1, 4)).verify_stack_safety());
    assert!(
        !make_prog(base_fn(
            vec![Op::True, Op::Store(1), Op::Undefined, Op::Return],
            0,
            1,
            4
        ))
        .verify_stack_safety()
    );
    assert!(!make_prog(base_fn(vec![Op::Object(1), Op::Return], 0, 0, 4)).verify_stack_safety());
    assert!(!make_prog(base_fn(vec![Op::Call(1), Op::Return], 0, 0, 4)).verify_stack_safety());

    // Return underflow, SetIndex underflow, fallthrough past end of code
    assert!(!make_prog(base_fn(vec![Op::Return], 0, 0, 3)).verify_stack_safety());
    assert!(
        !make_prog(base_fn(
            vec![Op::True, Op::True, Op::SetIndex, Op::Undefined, Op::Return],
            0,
            0,
            5
        ))
        .verify_stack_safety()
    );
    assert!(!make_prog(base_fn(vec![Op::True], 0, 0, 3)).verify_stack_safety());

    // Jump out of bounds & JumpIfNot underflow & And height conflict at join point
    assert!(!make_prog(base_fn(vec![Op::Jump(5)], 0, 0, 3)).verify_stack_safety());
    assert!(!make_prog(base_fn(vec![Op::JumpIfNot(0)], 0, 0, 3)).verify_stack_safety());
    assert!(!make_prog(base_fn(vec![Op::And(0)], 0, 0, 3)).verify_stack_safety());
    // And(2) jumps to pc=2 with height 1, while fallthrough True -> True reaches pc=2 with height 2
    assert!(
        !make_prog(base_fn(
            vec![Op::True, Op::And(4), Op::True, Op::True, Op::Return],
            0,
            0,
            5
        ))
        .verify_stack_safety()
    );

    // Valid static exception handler + Op::Throw vs malformed handler bounds/depths
    let mut try_fn = base_fn(vec![Op::True, Op::Throw, Op::Return], 0, 0, 3);
    try_fn.handlers.push(Handler {
        start: 0,
        end: 2,
        target: 2,
        stack_depth: 0,
    });
    assert!(make_prog(try_fn.clone()).verify_stack_safety());

    let mut bad_handler = try_fn;
    bad_handler.handlers[0].stack_depth = 1;
    assert!(!make_prog(bad_handler).verify_stack_safety());
}

#[test]
fn message_type_well_formedness_accepts_cycles_and_rejects_invalid_graphs() {
    // Cyclic object + array + union (`Tree = { v: number; kids: Tree[] } | null`)
    let cyclic = MessageType {
        root: 0,
        types: vec![
            Type::Union(Box::from([
                Member {
                    ty: 1,
                    tags: Box::from([]),
                },
                Member {
                    ty: 3,
                    tags: Box::from([]),
                },
            ])),
            Type::Object(Object {
                fields: Box::from([
                    Field {
                        key: 1,
                        optional: false,
                        ty: 2,
                    },
                    Field {
                        key: 5,
                        optional: true,
                        ty: 4,
                    },
                ]),
                by_key: Box::from([(1, 0), (5, 1)]),
                required: 1,
                rest: None,
            }),
            Type::Number,
            Type::Null,
            Type::Array(0),
        ],
    };
    assert!(cyclic.is_well_formed());

    // Out-of-bounds root
    assert!(
        !MessageType {
            root: 1,
            types: vec![Type::Number]
        }
        .is_well_formed()
    );

    // Out-of-bounds Array and Tuple element indices
    assert!(
        !MessageType {
            root: 0,
            types: vec![Type::Array(1)]
        }
        .is_well_formed()
    );
    assert!(
        !MessageType {
            root: 0,
            types: vec![Type::Tuple(Box::from([0, 2]))]
        }
        .is_well_formed()
    );

    // Nested Union -> Union (forbidden by Crossing.lean `no_nested_union`!)
    let nested_union = MessageType {
        root: 0,
        types: vec![
            Type::Union(Box::from([Member {
                ty: 1,
                tags: Box::from([]),
            }])),
            Type::Union(Box::from([Member {
                ty: 2,
                tags: Box::from([]),
            }])),
            Type::Number,
        ],
    };
    assert!(!nested_union.is_well_formed());

    // Malformed Object: wrong by_key length, wrong required count, out-of-bounds field ty, unsorted by_key, mismatched key
    let bad_objs = [
        Object {
            fields: Box::from([Field {
                key: 1,
                optional: false,
                ty: 0,
            }]),
            by_key: Box::from([]),
            required: 1,
            rest: None,
        },
        Object {
            fields: Box::from([Field {
                key: 1,
                optional: false,
                ty: 0,
            }]),
            by_key: Box::from([(1, 0)]),
            required: 0,
            rest: None,
        },
        Object {
            fields: Box::from([Field {
                key: 1,
                optional: false,
                ty: 9,
            }]),
            by_key: Box::from([(1, 0)]),
            required: 1,
            rest: None,
        },
        Object {
            fields: Box::from([
                Field {
                    key: 2,
                    optional: false,
                    ty: 0,
                },
                Field {
                    key: 1,
                    optional: false,
                    ty: 0,
                },
            ]),
            by_key: Box::from([(2, 0), (1, 1)]),
            required: 2,
            rest: None,
        },
        Object {
            fields: Box::from([Field {
                key: 1,
                optional: false,
                ty: 0,
            }]),
            by_key: Box::from([(2, 0)]),
            required: 1,
            rest: None,
        },
        Object {
            fields: Box::from([Field {
                key: 1,
                optional: false,
                ty: 0,
            }]),
            by_key: Box::from([(1, 3)]),
            required: 1,
            rest: None,
        },
    ];
    for obj in bad_objs {
        let mt = MessageType {
            root: 1,
            types: vec![Type::Number, Type::Object(obj)],
        };
        assert!(!mt.is_well_formed());
    }

    // Malformed Union member: out-of-bounds ty, unsorted tags, tag on non-object, out-of-bounds tag field
    let valid_obj = Type::Object(Object {
        fields: Box::from([Field {
            key: 1,
            optional: false,
            ty: 0,
        }]),
        by_key: Box::from([(1, 0)]),
        required: 1,
        rest: None,
    });
    assert!(
        !MessageType {
            root: 0,
            types: vec![Type::Union(Box::from([Member {
                ty: 5,
                tags: Box::from([])
            }]))]
        }
        .is_well_formed()
    );
    assert!(
        !MessageType {
            root: 2,
            types: vec![
                Type::Number,
                valid_obj.clone(),
                Type::Union(Box::from([Member {
                    ty: 1,
                    tags: Box::from([
                        TagKey {
                            field: 0,
                            values: Box::from([Literal::Null])
                        },
                        TagKey {
                            field: 0,
                            values: Box::from([Literal::Null])
                        },
                    ]),
                }])),
            ]
        }
        .is_well_formed()
    );
    assert!(
        !MessageType {
            root: 2,
            types: vec![
                Type::Number,
                valid_obj,
                Type::Union(Box::from([Member {
                    ty: 1,
                    tags: Box::from([TagKey {
                        field: 1,
                        values: Box::from([Literal::Null])
                    }]),
                }])),
            ]
        }
        .is_well_formed()
    );
    assert!(
        !MessageType {
            root: 1,
            types: vec![
                Type::Number,
                Type::Union(Box::from([Member {
                    ty: 0,
                    tags: Box::from([TagKey {
                        field: 0,
                        values: Box::from([Literal::Null])
                    }]),
                }])),
            ]
        }
        .is_well_formed()
    );
}

#[test]
fn cyclic_crossing_and_turn_preemption_are_schedule_equivalent() {
    let program_src = r#"
type Expr =
  | { kind: "lit"; n: number }
  | { kind: "node"; tag: "left" | "right"; next: Expr };

function evalExpr(e: Expr): number {
  if (e.kind === "lit") {
    return e.n;
  }
  return 1 + evalExpr(e.next);
}

export const start: { count: number; history: number[] } = { count: 0, history: [] };

export function handle(state: { count: number; history: number[] }, msg: Expr) {
  const v = evalExpr(msg);
  const nextHistory: number[] = [];
  let i = 0;
  while (i < state.history.length) {
    nextHistory.push(state.history[i]);
    i = i + 1;
  }
  nextHistory.push(v);
  return {
    state: { count: state.count + v, history: nextHistory },
    reply: { total: state.count + v, len: nextHistory.length },
  };
}
"#;
    let _ = compile_ok(program_src);

    let mut deep_good = r#"{"kind":"lit","n":7}"#.to_string();
    let mut deep_bad = r#"{"kind":"lit","n":"wrong"}"#.to_string();
    for step in 0..20 {
        let side = if step % 2 == 0 { "left" } else { "right" };
        deep_good = format!(r#"{{"kind":"node","tag":"{side}","next":{deep_good}}}"#);
        deep_bad = format!(r#"{{"kind":"node","tag":"{side}","next":{deep_bad}}}"#);
    }

    let mut s_preempt_1 = Session::of(&["--fuel=1"], program_src);
    let mut s_preempt_7 = Session::of(&["--fuel=7"], program_src);
    let mut s_unpreempt = Session::of(&["--fuel=100000"], program_src);

    for msg in [&deep_good, &deep_bad, &deep_good] {
        let r1 = s_preempt_1.send(msg);
        let r7 = s_preempt_7.send(msg);
        let r_full = s_unpreempt.send(msg);
        assert_eq!(r1, r_full);
        assert_eq!(r7, r_full);
    }

    let verify_lean = fs::read_to_string("lean/TtsProofs/Verify.lean").unwrap();
    assert!(verify_lean.contains("theorem hoare_loop_sound"));
    assert!(verify_lean.contains("theorem cps_frame_isolation_sound"));
    assert!(verify_lean.contains("theorem migrate_preserves_invariant_sound"));
    assert!(verify_lean.contains("theorem serial_workflow_no_lost_update"));
    assert!(!verify_lean.contains("sorry"));
    let crossing_lean = fs::read_to_string("lean/TtsProofs/Crossing.lean").unwrap();
    assert!(crossing_lean.contains("theorem fitsLiteral_neg_zero_iff_pos_zero"));
    assert!(crossing_lean.contains("theorem presentLookup_eq_findKey_of_noDup"));
    assert!(!crossing_lean.contains("sorry"));
    let audit_lean = fs::read_to_string("lean/AxiomAudit.lean").unwrap();
    assert!(audit_lean.contains("#print axioms TtsProofs.StackSafety.unwindFrames_preserves_inv"));
    assert!(audit_lean.contains("#print axioms TtsProofs.Verify.hoare_loop_sound"));
    assert!(audit_lean.contains("#print axioms TtsProofs.Verify.cps_frame_isolation_sound"));
    assert!(audit_lean.contains("#print axioms TtsProofs.Verify.serial_workflow_no_lost_update"));
    assert!(
        audit_lean.contains("#print axioms TtsProofs.Verify.migrate_preserves_invariant_sound")
    );
    assert!(
        audit_lean.contains("#print axioms TtsProofs.Crossing.fitsLiteral_neg_zero_iff_pos_zero")
    );
    assert!(
        audit_lean.contains("#print axioms TtsProofs.Crossing.presentLookup_eq_findKey_of_noDup")
    );
}

#[test]
fn signed_zero_literals_and_wide_object_present_map_match_crossing_proofs() {
    let wide_src = r#"
type WideMsg =
  | {
      tag: 0;
      f1: number; f2: number; f3: number; f4: number;
      f5: number; f6: number; f7: number; f8: number;
      f9: number; f10: number; f11: number; f12?: string;
    }
  | { tag: 1; zero: 0; value: number };

export const start = 0;

export function handle(state: number, msg: WideMsg): [number, number] {
  const delta = msg.tag === 0
    ? msg.f1 + msg.f2 + msg.f9 + msg.f11
    : msg.value;
  return [state + delta, state + delta];
}
"#;
    let _ = compile_ok(wide_src);
    let neg_zero_wide = r#"{"tag":-0,"f1":-0.0,"f2":2,"f3":3,"f4":4,"f5":5,"f6":6,"f7":7,"f8":8,"f9":9,"f10":10,"f11":11,"f11":21,"f12":"opt"}"#;
    let neg_zero_branch = r#"{"tag":1,"zero":-0.0,"value":7}"#;
    let bad_wide =
        r#"{"tag":0,"f1":1,"f2":2,"f3":3,"f4":4,"f5":5,"f6":6,"f7":7,"f8":8,"f9":9,"f10":10}"#;

    let mut s1 = Session::of(&["--fuel=1"], wide_src);
    let mut s_full = Session::of(&["--fuel=100000"], wide_src);

    for (idx, msg) in [neg_zero_wide, neg_zero_branch, bad_wide]
        .iter()
        .enumerate()
    {
        let r1 = s1.send(msg);
        let rf = s_full.send(msg);
        assert_eq!(r1, rf, "fuel preemption divergence on case {idx}: {msg}");
        match idx {
            0 => assert!(rf.contains(r#""reply":32"#), "case 0 got: {rf}"),
            1 => assert!(rf.contains(r#""reply":39"#), "case 1 got: {rf}"),
            _ => assert!(rf.contains("bad_message"), "case {idx} got: {rf}"),
        }
    }
}
