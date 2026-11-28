//! Kani bounded model-checking proofs for `Map`, `Array`, multi-chunk `Object`, exception-handler bytecode verifier, `regex_nfa`, and `crypto` invariants (`contract/contract.md` §3, §3.6; `contract/boxes.md` §5, §6.7).

use std::mem::ManuallyDrop;

use super::bytecode::{Builtin, Function, Handler, Op, Program};
use super::crypto::{
    ct_eq, decode_base64_strict, encode_base64, hmac_sha256_with, sha256_pair_with,
};
use super::map::{MAP, hash_units};
use super::object::{header, pair, str_words, write_str};
use super::regex_nfa::{self, Inst};
use super::region::Region;
use super::value::{NAN, Tag, Value};
use super::{End, Meter};

const PROTO_KEYS: [&[u16]; 3] = [
    &[95, 95, 112, 114, 111, 116, 111, 95, 95],
    &[99, 111, 110, 115, 116, 114, 117, 99, 116, 111, 114],
    &[116, 111, 83, 116, 114, 105, 110, 103],
];

fn mk_region<const N: usize>(
    b: &mut [u64; N],
    c: usize,
    a: usize,
) -> (ManuallyDrop<Region>, Meter, i64) {
    (Region::kani_from_slice(b), Meter::new(c, a), 10_000)
}

fn alloc_str(r: &mut Region, m: &mut Meter, units: &[u16]) -> Value {
    let w = str_words(units.len());
    let at = r.alloc(m, w).unwrap();
    write_str(r.words_mut(at, w), units);
    Value::reference(Tag::Str, at)
}

fn any_scalar() -> Value {
    match kani::any::<u8>() % 6 {
        0 => Value::UNDEFINED,
        1 => Value::NULL,
        2 => Value::boolean(kani::any()),
        3 => Value::from_bits(NAN),
        4 => Value::from_bits(0x8000_0000_0000_0000),
        _ => Value::from_bits(0x3ff0_0000_0000_0000 | u64::from(kani::any::<u8>() & 7)),
    }
}

fn vf(code: Vec<Op>, params: u32, slots: u32, frame: u32, handlers: Vec<Handler>) -> bool {
    let f = Function {
        name: String::new(),
        code,
        params,
        slots,
        frame,
        file: 0,
        spans: Vec::new(),
        handlers,
    };
    Program::default().verify_function_stack(&f)
}

fn any_handler() -> Handler {
    Handler {
        start: kani::any(),
        end: kani::any(),
        target: kani::any(),
        stack_depth: kani::any(),
    }
}

#[kani::proof]
#[kani::unwind(19)]
fn kani_map_insert_get_delete_order_preserved() {
    let mut backing = [0u64; 60];
    let (mut r, mut m, mut f) = mk_region(&mut backing, 480, 480);
    let map = r.new_map(&mut m).unwrap();
    let (ka, kp, kt, kc) = (
        alloc_str(&mut r, &mut m, &[97]),
        alloc_str(&mut r, &mut m, PROTO_KEYS[0]),
        alloc_str(&mut r, &mut m, PROTO_KEYS[2]),
        alloc_str(&mut r, &mut m, PROTO_KEYS[1]),
    );
    let [v1, v2, v2u, v1r] = [(); 4].map(|_| any_scalar());
    let v3 = Value::FALSE;
    for (k, v) in [(ka, v1), (kp, v2), (kt, v3)] {
        assert!(r.map_set(&mut m, map, k, v, &mut f).is_ok());
    }
    assert_eq!(r.map_size(map), 3);
    for (k, v) in [(ka, v1), (kp, v2), (kt, v3), (kc, Value::UNDEFINED)] {
        assert_eq!(r.map_get(map, k, &mut f), v);
    }
    assert!(r.map_set(&mut m, map, kp, v2u, &mut f).is_ok() && r.map_size(map) == 3);
    assert!(r.map_delete(map, ka, &mut f) && !r.map_delete(map, ka, &mut f));
    assert!(r.map_size(map) == 2 && r.map_get(map, ka, &mut f) == Value::UNDEFINED);
    assert!(r.map_set(&mut m, map, ka, v1r, &mut f).is_ok());
    assert!(r.map_size(map) == 3 && r.map_get(map, ka, &mut f) == v1r);
    let entries = r.map_entries_array(&mut m, map, &mut f).unwrap();
    assert_eq!(r.array_len(entries), 3);
    for (i, exp) in [(kp, v2u), (kt, v3), (ka, v1r)].into_iter().enumerate() {
        let p = r.item(entries, i);
        assert_eq!((r.item(p, 0), r.item(p, 1)), exp);
    }
}

fn run_map_resize(cap_words: usize, grow: bool) {
    let mut backing = [0u64; 34];
    let cap_bytes = cap_words * 8;
    let (mut r, mut m, mut f) = mk_region(&mut backing, cap_bytes, 272);
    let map = r.new_map(&mut m).unwrap();
    let (u0, u1) = ([48u16], [56u16]);
    let (k0, k1) = (
        alloc_str(&mut r, &mut m, &u0),
        alloc_str(&mut r, &mut m, &u1),
    );
    let (v0, v1) = (any_scalar(), any_scalar());
    let (eb, br) = r.alloc_map_storage(&mut m, 1, 2).unwrap();
    let at = map.index();
    r.set(at, header(MAP, 1));
    r.set(at + 1, pair(eb, 1));
    r.set(at + 2, pair(br, 1));
    r.set_map_entry(map, 0, k0, v0);
    let h0 = hash_units(&u0);
    r.set_map_bucket(map, (h0 as usize) & 1, pair(1, h0 as usize));
    let res = r.map_set(&mut m, map, k1, v1, &mut f);
    assert!(m.used() <= cap_bytes && r.heap_bytes() <= m.used() && r.heap_words() <= 34);
    let dims = (r.map_room(map), r.map_cap(map), r.map_size(map));
    if grow {
        assert!(res.is_ok() && dims == (4, 8, 2));
        assert!(r.map_entry(map, 0) == (k0, v0) && r.map_entry(map, 1) == (k1, v1));
        assert!(r.map_get(map, k0, &mut f) == v0 && r.map_get(map, k1, &mut f) == v1);
    } else {
        assert!(res == Err(End::Memory) && dims == (1, 2, 1));
        assert!(r.map_entry(map, 0) == (k0, v0) && r.map_get(map, k0, &mut f) == v0);
    }
}

#[kani::proof]
#[kani::solver(cadical)]
#[kani::unwind(9)]
fn kani_map_resize_preserves_entries() {
    run_map_resize(34, true);
    run_map_resize(16, false);
}

#[kani::proof]
#[kani::unwind(7)]
fn kani_array_push_bounds_and_len() {
    let mut backing = [0u64; 24];
    let cap = [32usize, 80, 128, 192][(kani::any::<u8>() & 3) as usize];
    let alloc = [40usize, 56, 72, 192][(kani::any::<u8>() & 3) as usize];
    let (mut r, mut m, mut f) = mk_region(&mut backing, cap, alloc);
    let Ok(arr) = r.new_array(&mut m, 0) else {
        assert!(m.used() <= cap);
        return;
    };
    let [a, b, c] = [(); 3].map(|_| any_scalar());
    let items = [a, Value::TRUE, Value::NULL, b, c];
    let mut pushed = 0usize;
    while pushed < 5 {
        match r.push(&mut m, arr, items[pushed], &mut f) {
            Ok(n) => {
                pushed += 1;
                assert!(n == pushed && r.array_len(arr) == pushed);
            }
            Err(e) => {
                assert!(e == End::Memory && r.array_len(arr) == pushed);
                break;
            }
        }
    }
    assert!(r.heap_words() <= 24 && r.heap_bytes() <= m.used() && m.used() <= cap);
    for (idx, &item) in items[..pushed].iter().enumerate() {
        assert_eq!(r.item(arr, idx), item);
    }
}

#[kani::proof]
#[kani::unwind(7)]
fn kani_object_chunk_set_get_consistency() {
    let mut backing = [0u64; 28];
    let (mut r, mut m, mut f) = mk_region(&mut backing, 224, 224);
    let keys: [u32; 6] = [0, 1, 2, u32::MAX - 2, u32::MAX - 1, u32::MAX];
    let missing: u32 = kani::any();
    kani::assume(missing > 2 && missing < u32::MAX - 2);
    let [a, b, c, d] = [(); 4].map(|_| any_scalar());
    let mut vals = [a, b, Value::TRUE, c, Value::NULL, d];
    let obj = r.new_object(&mut m, &keys[..2]).unwrap();
    r.set_field(obj, 0, vals[0]);
    r.set_field(obj, 1, vals[1]);
    for i in 2..6 {
        assert!(r.put(&mut m, obj, keys[i], vals[i], &mut f).is_ok());
    }
    let heap_before = r.heap_words();
    for i in [1usize, 3, 5] {
        vals[i] = any_scalar();
        assert!(r.put(&mut m, obj, keys[i], vals[i], &mut f).is_ok());
    }
    assert!(r.heap_words() == heap_before && r.heap_words() <= 28);
    for i in 0..6 {
        assert_eq!(r.field(obj, keys[i], &mut f), vals[i]);
    }
    assert_eq!(r.field(obj, missing, &mut f), Value::UNDEFINED);
}

#[kani::proof]
#[kani::solver(cadical)]
#[kani::unwind(4)]
fn kani_verifier_handler_table_bounds_and_underflow() {
    let (p, s, fr, h) = (kani::any(), kani::any(), kani::any(), any_handler());
    if vf(
        vec![Op::Undefined, Op::Throw, Op::Return],
        p,
        s,
        fr,
        vec![h],
    ) {
        assert!(p <= s && s.checked_add(2).is_some_and(|m| m <= fr));
        let (st, en, tg, d) = (
            h.start as usize,
            h.end as usize,
            h.target as usize,
            fr - s - 2,
        );
        assert!(
            st < en && en <= 3 && tg < 3 && h.stack_depth.checked_add(1).is_some_and(|x| x <= d)
        );
        assert!((st != 0 || h.stack_depth == 0) && (!(st == 1 && en >= 2) || h.stack_depth <= 1));
        assert!(st > 1 || tg != 0);
    } else if p <= s
        && s.checked_add(3).is_some_and(|m| m <= fr)
        && (h.start, h.end, h.target, h.stack_depth) == (0, 2, 2, 0)
    {
        unreachable!("valid try/throw/catch handler table must pass");
    }
}

#[kani::proof]
#[kani::solver(cadical)]
#[kani::unwind(6)]
fn kani_verifier_rejects_catch_overflow_and_bad_throw() {
    let (s, e): (u32, u32) = (kani::any(), kani::any());
    kani::assume(s <= 8 && e <= 4);
    let fr = s + 2 + e;
    if kani::any() {
        let h = Handler {
            start: 0,
            end: 2,
            target: 2,
            stack_depth: 0,
        };
        let c = vec![Op::Undefined, Op::Throw, Op::Undefined, Op::Pop, Op::Return];
        assert_eq!(vf(c, 0, s, fr, vec![h]), e >= 2);
    } else {
        assert!(!vf(
            vec![Op::Throw, Op::Return],
            0,
            s,
            fr,
            vec![any_handler()]
        ));
    }
}

#[kani::proof]
#[kani::solver(cadical)]
#[kani::unwind(7)]
fn kani_verifier_slice20_builtins_and_set_view() {
    use Builtin::*;
    let b = match kani::any::<u8>() & 7 {
        0 => SetNew,
        1 => SetAdd,
        2 => SetValues,
        3 => ArrToSpliced,
        4 => ArrSplice,
        5 => StrIsWellFormed,
        6 => StrToWellFormed,
        _ => MathFround,
    };
    let (argc, d): (u8, u32) = (kani::any(), kani::any());
    kani::assume(d <= 4);
    let c = vec![
        Op::Undefined,
        Op::Undefined,
        Op::Undefined,
        Op::Builtin(b, argc),
        Op::Return,
    ];
    assert_eq!(vf(c, 0, 0, 2 + d, Vec::new()), argc <= 2 && d >= 3);
    let i = kani::any::<u32>() as usize;
    let s = Value::reference(Tag::Set, i);
    let m = Value::reference(Tag::Map, i);
    assert!(s != Value::reference(Tag::Obj, i) && s != m && s.as_map_view() == m);
}

#[kani::proof]
#[kani::solver(cadical)]
#[kani::unwind(3)]
fn kani_regex_nfa_compile_bounded_and_valid() {
    const ALPH: &[u8] = b"a.^$|()[]-*?\\d";
    let mut pat = [0u16; 2];
    for slot in &mut pat {
        let idx: usize = kani::any();
        kani::assume(idx < ALPH.len());
        *slot = u16::from(ALPH[idx]);
    }
    let flags = kani::any::<u8>() & 0x0f;
    if let Ok((insts, len, classes, caps, _)) =
        regex_nfa::compile_units_raw::<8, 2>(&pat, flags, None)
    {
        assert!(len < 8 && caps <= regex_nfa::MAX_CAPTURES);
        let idx: usize = kani::any();
        if idx < len {
            match insts[idx] {
                Inst::Jump(t) => {
                    assert!((t as usize) < len);
                }
                Inst::Split(a, b) => {
                    assert!((a as usize) < len && (b as usize) < len);
                }
                Inst::Class(c) => {
                    assert!((c as usize) < classes);
                }
                _ => {}
            }
        }
    }
}

#[kani::proof]
#[kani::solver(cadical)]
#[kani::unwind(7)]
fn kani_crypto_sha256_hmac_ct_eq_properties() {
    fn eq32(a: [u8; 32], b: [u8; 32]) -> bool {
        for o in 0..4 {
            for m in 0..4 {
                let i = o * 8 + m * 2;
                if a[i] != b[i] || a[i + 1] != b[i + 1] {
                    return false;
                }
            }
        }
        true
    }
    fn mix(st: &mut [u32; 8], blk: &[u8; 64]) {
        let m = |s: u32, a: usize, b: usize| {
            s.rotate_left(5) ^ u32::from_be_bytes([blk[a], blk[a + 1], blk[b], blk[b + 1]])
        };
        (st[0], st[1], st[2]) = (m(st[0], 0, 14), m(st[1], 16, 30), m(st[2], 32, 46));
        (st[3], st[4], st[5]) = (m(st[3], 48, 62), m(st[4], 54, 56), m(st[5], 58, 60));
    }
    let mut buf = [0x5au8; 68];
    (buf[0], buf[64]) = (kani::any(), kani::any());
    let (a, b): ([u8; 4], [u8; 4]) = (kani::any(), kani::any());
    let al = (kani::any::<u8>() % 5) as usize;
    let bl = (kani::any::<u8>() % 5) as usize;
    let mut same = al == bl;
    for i in 0..4 {
        same &= !(i < al && i < bl && a[i] != b[i]);
    }
    assert_eq!(ct_eq(&a[..al], &b[..bl]), same);
    for (s, t) in [(28, 56), (33, 65)] {
        let lhs = sha256_pair_with(&buf[..s], &buf[s..t], mix);
        assert!(eq32(lhs, sha256_pair_with(&buf[..t], &[], mix)));
    }
    let dk = sha256_pair_with(&buf[..65], &[], mix);
    let lhs = hmac_sha256_with(&buf[..65], &buf[..1], mix);
    assert!(eq32(lhs, hmac_sha256_with(&dk, &buf[..1], mix)));
}

#[kani::proof]
#[kani::solver(cadical)]
#[kani::unwind(7)]
fn kani_base64_strict_roundtrip() {
    fn rt(x: &[u8]) {
        assert!(decode_base64_strict(&encode_base64(x)).as_deref() == Some(x));
    }
    fn mal(ascii: &[u8]) {
        // SAFETY: Every byte in `ascii` was masked with `0x7f` (valid ASCII/UTF-8).
        let s = unsafe { std::str::from_utf8_unchecked(ascii) };
        if let Some(dec) = decode_base64_strict(s) {
            assert_eq!(encode_base64(&dec), s);
        }
    }
    let (raw, k): ([u8; 6], u8) = (kani::any(), kani::any::<u8>() % 12);
    match k {
        0 => rt(&raw[..0]),
        1 => rt(&raw[..1]),
        2 => rt(&raw[..2]),
        3 => rt(&raw[..3]),
        4 => rt(&raw[..4]),
        5 => rt(&raw[..5]),
        6 => rt(&raw[..6]),
        _ => {
            let mut ascii: [u8; 4] = kani::any();
            for b in &mut ascii {
                *b &= 0x7f;
            }
            match k - 7 {
                0 => mal(&ascii[..0]),
                1 => mal(&ascii[..1]),
                2 => mal(&ascii[..2]),
                3 => mal(&ascii[..3]),
                _ => mal(&ascii[..4]),
            }
        }
    }
}
