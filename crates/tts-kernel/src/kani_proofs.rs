//! Kani bounded model-checking proofs for `Map`, `Array`, multi-chunk `Object`, and exception-handler bytecode verifier invariants (`contract/contract.md` §3, §3.6).

use super::bytecode::{Builtin, Function, Handler, Op, Program};
use super::map::{MAP, hash_units};
use super::object::{header, pair, str_words, write_str};
use super::region::Region;
use super::value::{NAN, Tag, Value};
use super::{End, Meter};

const PROTO_KEYS: [&[u16]; 4] = [
    // "__proto__"
    &[95, 95, 112, 114, 111, 116, 111, 95, 95],
    // "constructor"
    &[99, 111, 110, 115, 116, 114, 117, 99, 116, 111, 114],
    // "toString"
    &[116, 111, 83, 116, 114, 105, 110, 103],
    // "valueOf"
    &[118, 97, 108, 117, 101, 79, 102],
];

fn alloc_str(region: &mut Region, meter: &mut Meter, units: &[u16]) -> Result<Value, End> {
    let words = str_words(units.len());
    let at = region.alloc(meter, words)?;
    write_str(region.words_mut(at, words), units);
    Ok(Value::reference(Tag::Str, at))
}

/// Compact symbolic scalar `Value` covering `undefined`, `null`, `boolean`, canonical `NaN`, `-0.0`,
/// and IEEE-754 numbers without int-to-float SAT bit-blasting.
fn arbitrary_scalar_value() -> Value {
    match kani::any::<u8>() % 6 {
        0 => Value::UNDEFINED,
        1 => Value::NULL,
        2 => Value::boolean(kani::any()),
        3 => Value::from_bits(NAN),
        4 => Value::from_bits(0x8000_0000_0000_0000),
        _ => Value::from_bits(0x3ff0_0000_0000_0000 | u64::from(kani::any::<u8>() & 7)),
    }
}

#[kani::proof]
#[kani::unwind(19)]
fn kani_map_insert_get_delete_order_preserved() {
    let mut backing = [0u64; 60];
    let mut region = Region::kani_from_slice(&mut backing);
    let mut meter = Meter::new(backing.len() * 8, backing.len() * 8);
    let mut fuel: i64 = 10_000;

    let Ok(map) = region.new_map(&mut meter) else {
        unreachable!("empty map fits in 60-word region");
    };

    // Prototype-reserved keys ("__proto__", "constructor", "toString") alongside short key "a".
    let short_a: [u16; 1] = [97];
    let Ok(k_a) = alloc_str(&mut region, &mut meter, &short_a) else {
        return;
    };
    let Ok(k_proto) = alloc_str(&mut region, &mut meter, PROTO_KEYS[0]) else {
        return;
    };
    let Ok(k_tostr) = alloc_str(&mut region, &mut meter, PROTO_KEYS[2]) else {
        return;
    };
    let Ok(k_ctor) = alloc_str(&mut region, &mut meter, PROTO_KEYS[1]) else {
        return;
    };

    let v1 = arbitrary_scalar_value();
    let v2 = arbitrary_scalar_value();
    let v3 = Value::boolean(false);
    let v2_updated = arbitrary_scalar_value();
    let v1_reinserted = arbitrary_scalar_value();

    // Insert ["a", "__proto__", "toString"]; uninserted "constructor" must never resolve via prototype chain.
    assert!(region.map_set(&mut meter, map, k_a, v1, &mut fuel).is_ok());
    assert!(
        region
            .map_set(&mut meter, map, k_proto, v2, &mut fuel)
            .is_ok()
    );
    assert!(
        region
            .map_set(&mut meter, map, k_tostr, v3, &mut fuel)
            .is_ok()
    );
    assert_eq!(region.map_size(map), 3);
    assert_eq!(region.map_get(map, k_a, &mut fuel), v1);
    assert_eq!(region.map_get(map, k_proto, &mut fuel), v2);
    assert_eq!(region.map_get(map, k_tostr, &mut fuel), v3);
    assert_eq!(region.map_get(map, k_ctor, &mut fuel), Value::UNDEFINED);

    // Updating `__proto__` in place preserves original insertion order.
    assert!(
        region
            .map_set(&mut meter, map, k_proto, v2_updated, &mut fuel)
            .is_ok()
    );
    assert_eq!(region.map_size(map), 3);

    // Delete head (`k_a`); second delete returns false, and re-inserting `k_a` appends at tail!
    assert!(region.map_delete(map, k_a, &mut fuel));
    assert!(!region.map_delete(map, k_a, &mut fuel));
    assert_eq!(region.map_size(map), 2);
    assert_eq!(region.map_get(map, k_a, &mut fuel), Value::UNDEFINED);

    assert!(
        region
            .map_set(&mut meter, map, k_a, v1_reinserted, &mut fuel)
            .is_ok()
    );
    assert_eq!(region.map_size(map), 3);
    assert_eq!(region.map_get(map, k_a, &mut fuel), v1_reinserted);

    // Insertion order after delete + re-insert must be ["__proto__", "toString", "a"].
    let Ok(entries) = region.map_entries_array(&mut meter, map, &mut fuel) else {
        unreachable!("entries array fits in 60-word region");
    };
    assert_eq!(region.array_len(entries), 3);
    let p0 = region.item(entries, 0);
    let p1 = region.item(entries, 1);
    let p2 = region.item(entries, 2);
    assert_eq!(
        (region.item(p0, 0), region.item(p0, 1)),
        (k_proto, v2_updated)
    );
    assert_eq!((region.item(p1, 0), region.item(p1, 1)), (k_tostr, v3));
    assert_eq!(
        (region.item(p2, 0), region.item(p2, 1)),
        (k_a, v1_reinserted)
    );
}

fn run_map_resize_case(cap_words: usize, expect_grow: bool) {
    let mut backing = [0u64; 34];
    let cap_bytes = cap_words * 8;
    let mut region = Region::kani_from_slice(&mut backing);
    let mut meter = Meter::new(cap_bytes, backing.len() * 8);
    let mut fuel: i64 = 10_000;

    let Ok(map) = region.new_map(&mut meter) else {
        unreachable!("empty map fits in 16-word cap");
    };

    // `[48]` and `[56]` collide at last bucket `7` in grown `cap = 8` table (`7 -> wraps to 0`).
    let (u0, u1) = ([48u16], [56u16]);
    let (Ok(k0), Ok(k1)) = (
        alloc_str(&mut region, &mut meter, &u0),
        alloc_str(&mut region, &mut meter, &u1),
    ) else {
        unreachable!("two 1-unit strings fit in 16-word cap");
    };

    let v0 = arbitrary_scalar_value();
    let v1 = arbitrary_scalar_value();

    // Seed full `room = 1`, `cap = 2` valid map (`4 * cap == 8 >= 8`, 13 words total) so `map_set` grows `1 -> 4`, `cap: 2 -> 8`.
    let Ok((entries_buf, buckets_raw)) = region.alloc_map_storage(&mut meter, 1, 2) else {
        unreachable!("initial (1, 2) storage fits in 16-word cap");
    };
    let at = map.index();
    region.set(at, header(MAP, 1));
    region.set(at + 1, pair(entries_buf, 1));
    region.set(at + 2, pair(buckets_raw, 1));
    region.set_map_entry(map, 0, k0, v0);
    let h0 = hash_units(&u0);
    region.set_map_bucket(map, (h0 as usize) & 1, pair(1, h0 as usize));

    let second = region.map_set(&mut meter, map, k1, v1, &mut fuel);
    assert!(meter.used() <= cap_bytes);
    assert!(region.heap_bytes() <= meter.used());
    assert!(region.heap_words() <= backing.len());
    if expect_grow {
        assert!(second.is_ok());
        assert_eq!(region.map_room(map), 4);
        assert_eq!(region.map_cap(map), 8);
        assert_eq!(region.map_size(map), 2);
        assert_eq!(region.map_entry(map, 0), (k0, v0));
        assert_eq!(region.map_entry(map, 1), (k1, v1));
        assert_eq!(region.map_get(map, k0, &mut fuel), v0);
        assert_eq!(region.map_get(map, k1, &mut fuel), v1);
    } else {
        assert_eq!(second, Err(End::Memory));
        assert_eq!(region.map_room(map), 1);
        assert_eq!(region.map_cap(map), 2);
        assert_eq!(region.map_size(map), 1);
        assert_eq!(region.map_entry(map, 0), (k0, v0));
        assert_eq!(region.map_get(map, k0, &mut fuel), v0);
    }
}

#[kani::proof]
#[kani::solver(cadical)]
#[kani::unwind(9)]
fn kani_map_resize_preserves_entries() {
    if kani::any() {
        run_map_resize_case(34, true);
    } else {
        run_map_resize_case(16, false);
    }
}

#[kani::proof]
#[kani::unwind(7)]
fn kani_array_push_bounds_and_len() {
    let mut backing = [0u64; 24];
    let cap_words = match kani::any::<u8>() & 3 {
        0 => 4usize,
        1 => 10usize,
        2 => 16usize,
        _ => 24usize,
    };
    let alloc_words = match kani::any::<u8>() & 3 {
        0 => 5usize,
        1 => 7usize,
        2 => 9usize,
        _ => 24usize,
    };
    let cap_bytes = cap_words * 8;
    let alloc_bytes = alloc_words * 8;

    let mut region = Region::kani_from_slice(&mut backing);
    let mut meter = Meter::new(cap_bytes, alloc_bytes);
    let mut fuel: i64 = 10_000;

    let Ok(arr) = region.new_array(&mut meter, 0) else {
        assert!(meter.used() <= cap_bytes);
        return;
    };

    let items = [
        arbitrary_scalar_value(),
        Value::boolean(true),
        Value::NULL,
        arbitrary_scalar_value(),
        arbitrary_scalar_value(),
    ];

    // Push 5 elements across `0 -> 4` (push 0) and `4 -> 8` (push 4) backing-buffer reallocations.
    let mut step = 0usize;
    while step < 5 {
        match region.push(&mut meter, arr, items[step], &mut fuel) {
            Ok(new_len) => {
                assert_eq!(new_len, step + 1);
                assert_eq!(region.array_len(arr), step + 1);
            }
            Err(err) => {
                assert_eq!(err, End::Memory);
                assert_eq!(region.array_len(arr), step);
                assert!(region.heap_words() <= backing.len());
                assert!(region.heap_bytes() <= meter.used());
                assert!(meter.used() <= cap_bytes);
                let mut chk = 0usize;
                while chk < step {
                    assert_eq!(region.item(arr, chk), items[chk]);
                    chk += 1;
                }
                return;
            }
        }
        step += 1;
    }

    assert_eq!(region.array_len(arr), 5);
    assert!(region.heap_words() <= backing.len());
    assert!(region.heap_bytes() <= meter.used());
    assert!(meter.used() <= cap_bytes);
    let mut idx = 0usize;
    while idx < 5 {
        assert_eq!(region.item(arr, idx), items[idx]);
        idx += 1;
    }
}

#[kani::proof]
#[kani::unwind(4)]
fn kani_object_chunk_set_get_consistency() {
    let mut backing = [0u64; 28];
    let mut region = Region::kani_from_slice(&mut backing);
    let mut meter = Meter::new(backing.len() * 8, backing.len() * 8);
    let mut fuel: i64 = 10_000;

    let keys: [u32; 6] = [0, 1, 2, u32::MAX - 2, u32::MAX - 1, u32::MAX];
    let missing_key: u32 = kani::any();
    kani::assume(missing_key > 2 && missing_key < u32::MAX - 2);
    let mut vals = [
        arbitrary_scalar_value(),
        arbitrary_scalar_value(),
        Value::boolean(true),
        arbitrary_scalar_value(),
        Value::NULL,
        arbitrary_scalar_value(),
    ];

    let Ok(obj) = region.new_object(&mut meter, &keys[..2]) else {
        unreachable!("2-key object fits in 28-word region");
    };
    region.set_field(obj, 0, vals[0]);
    region.set_field(obj, 1, vals[1]);

    // `keys[2..5]` fill overflow chunk #2 (`CHUNK = 3`), and `keys[5]` allocates overflow chunk #3!
    assert!(
        region
            .put(&mut meter, obj, keys[2], vals[2], &mut fuel)
            .is_ok()
    );
    assert!(
        region
            .put(&mut meter, obj, keys[3], vals[3], &mut fuel)
            .is_ok()
    );
    assert!(
        region
            .put(&mut meter, obj, keys[4], vals[4], &mut fuel)
            .is_ok()
    );
    assert!(
        region
            .put(&mut meter, obj, keys[5], vals[5], &mut fuel)
            .is_ok()
    );

    let heap_before_overwrite = region.heap_words();
    let up_c1 = arbitrary_scalar_value();
    let up_c2 = arbitrary_scalar_value();
    let up_c3 = arbitrary_scalar_value();
    vals[1] = up_c1;
    vals[3] = up_c2;
    vals[5] = up_c3;

    // Overwrite one property in root chunk #1, overflow chunk #2, and overflow chunk #3 in place.
    assert!(
        region
            .put(&mut meter, obj, keys[1], up_c1, &mut fuel)
            .is_ok()
    );
    assert!(
        region
            .put(&mut meter, obj, keys[3], up_c2, &mut fuel)
            .is_ok()
    );
    assert!(
        region
            .put(&mut meter, obj, keys[5], up_c3, &mut fuel)
            .is_ok()
    );
    assert_eq!(region.heap_words(), heap_before_overwrite);
    assert!(region.heap_words() <= backing.len());

    assert_eq!(region.field(obj, keys[0], &mut fuel), vals[0]);
    assert_eq!(region.field(obj, keys[1], &mut fuel), vals[1]);
    assert_eq!(region.field(obj, keys[2], &mut fuel), vals[2]);
    assert_eq!(region.field(obj, keys[3], &mut fuel), vals[3]);
    assert_eq!(region.field(obj, keys[4], &mut fuel), vals[4]);
    assert_eq!(region.field(obj, keys[5], &mut fuel), vals[5]);
    assert_eq!(region.field(obj, missing_key, &mut fuel), Value::UNDEFINED);
}

#[kani::proof]
#[kani::solver(cadical)]
#[kani::unwind(4)]
fn kani_verifier_handler_table_bounds_and_underflow() {
    let params: u32 = kani::any();
    let slots: u32 = kani::any();
    let frame: u32 = kani::any();
    let handler = Handler {
        start: kani::any(),
        end: kani::any(),
        target: kani::any(),
        stack_depth: kani::any(),
    };

    let func = Function {
        name: String::new(),
        code: vec![Op::Undefined, Op::Throw, Op::Return],
        params,
        slots,
        frame,
        file: 0,
        spans: Vec::new(),
        handlers: vec![handler],
    };
    let prog = Program::default();
    let n = func.code.len();
    let ok = prog.verify_function_stack(&func);

    if ok {
        assert!(params <= slots);
        assert!(slots.checked_add(2).is_some_and(|min_f| min_f <= frame));
        let max_depth = frame - (slots + 2);
        assert!((handler.start as usize) < (handler.end as usize));
        assert!((handler.end as usize) <= n);
        assert!((handler.target as usize) < n);
        assert!(
            handler
                .stack_depth
                .checked_add(1)
                .is_some_and(|d| d <= max_depth)
        );
        // pc=0 is reachable at h=0; pc=1 is reachable at h=1.
        if handler.start == 0 {
            assert_eq!(handler.stack_depth, 0);
        }
        if handler.start == 1 && handler.end >= 2 {
            assert!(handler.stack_depth <= 1);
        }
        // Any handler covering a reachable PC (0 or 1) propagates catch_h >= 1,
        // which conflicts with entry height 0 at pc=0.
        if handler.start <= 1 {
            assert_ne!(handler.target, 0);
        }
    } else if params <= slots
        && slots.checked_add(3).is_some_and(|min_f| min_f <= frame)
        && handler.start == 0
        && handler.end == 2
        && handler.target == 2
        && handler.stack_depth == 0
    {
        unreachable!("valid try/throw/catch handler table must pass verify_function_stack");
    }
}

#[kani::proof]
#[kani::solver(cadical)]
#[kani::unwind(6)]
fn kani_verifier_rejects_catch_overflow_and_bad_throw() {
    let slots: u32 = kani::any();
    let extra_depth: u32 = kani::any();
    kani::assume(slots <= 8 && extra_depth <= 4);
    let frame = slots + 2 + extra_depth;
    let prog = Program::default();

    if kani::any() {
        // 1. Catch-body overflow: catch target (pc=2) starts at stack_depth(0) + 1 = 1,
        //    then `Op::Undefined` pushes to height 2 — valid iff `max_depth >= 2` (`extra_depth >= 2`)!
        let catch_fn = Function {
            name: String::new(),
            code: vec![Op::Undefined, Op::Throw, Op::Undefined, Op::Pop, Op::Return],
            params: 0,
            slots,
            frame,
            file: 0,
            spans: Vec::new(),
            handlers: vec![Handler {
                start: 0,
                end: 2,
                target: 2,
                stack_depth: 0,
            }],
        };
        assert_eq!(prog.verify_function_stack(&catch_fn), extra_depth >= 2);
    } else {
        // 2. Op::Throw on empty stack (`h == 0`) is always rejected regardless of handler table.
        let bad_throw = Function {
            name: String::new(),
            code: vec![Op::Throw, Op::Return],
            params: 0,
            slots,
            frame,
            file: 0,
            spans: Vec::new(),
            handlers: vec![Handler {
                start: kani::any(),
                end: kani::any(),
                target: kani::any(),
                stack_depth: kani::any(),
            }],
        };
        assert!(!prog.verify_function_stack(&bad_throw));
    }
}

#[kani::proof]
#[kani::solver(cadical)]
#[kani::unwind(7)]
fn kani_verifier_slice20_builtins_and_set_view() {
    let builtin = match kani::any::<u8>() & 7 {
        0 => Builtin::SetNew,
        1 => Builtin::SetAdd,
        2 => Builtin::SetValues,
        3 => Builtin::ArrToSpliced,
        4 => Builtin::ArrSplice,
        5 => Builtin::StrIsWellFormed,
        6 => Builtin::StrToWellFormed,
        _ => Builtin::MathFround,
    };
    let argc: u8 = kani::any();
    let max_depth: u32 = kani::any();
    kani::assume(max_depth <= 4);
    let func = Function {
        name: String::new(),
        code: vec![
            Op::Undefined,
            Op::Undefined,
            Op::Undefined,
            Op::Builtin(builtin, argc),
            Op::Return,
        ],
        params: 0,
        slots: 0,
        frame: 2 + max_depth,
        file: 0,
        spans: Vec::new(),
        handlers: Vec::new(),
    };
    let prog = Program::default();
    let expected = argc <= 2 && max_depth >= 3;
    assert_eq!(prog.verify_function_stack(&func), expected);

    let idx: u32 = kani::any();
    let set_val = Value::reference(Tag::Set, idx as usize);
    let obj_val = Value::reference(Tag::Obj, idx as usize);
    let map_val = Value::reference(Tag::Map, idx as usize);
    assert_ne!(set_val, obj_val);
    assert_ne!(set_val, map_val);
    assert_eq!(set_val.as_map_view(), map_val);
}
