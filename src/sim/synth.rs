//! Type-directed adversarial JSON message & capability envelope synthesizer (`contract.md` §10.1).

use std::fmt::Write;

use tts_kernel::message::{Literal, Member, MessageType, Object, Type};
use tts_kernel::names::Names;

pub struct Rng {
    state: u64,
}

impl Rng {
    pub fn new(seed: u64) -> Rng {
        Rng {
            state: seed.wrapping_add(0x9e37_79b9_7f4a_7c15),
        }
    }

    pub fn next_u64(&mut self) -> u64 {
        let mut z = self.state;
        self.state = self.state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    pub fn below(&mut self, bound: usize) -> usize {
        if bound <= 1 {
            0
        } else {
            (self.next_u64() % (bound as u64)) as usize
        }
    }

    pub fn chance(&mut self, num: u32, den: u32) -> bool {
        (self.next_u64() % u64::from(den)) < u64::from(num)
    }
}

const BOUNDARY_NUMBERS: &[&str] = &[
    "0",
    "-0",
    "1",
    "-1",
    "2",
    "-2",
    "5",
    "-5",
    "10",
    "-10",
    "50",
    "-50",
    "100",
    "-100",
    "0.5",
    "-1.5",
    "4294967294",
    "4294967295",
    "9007199254740991",
    "-9007199254740991",
];

const SAMPLE_STRINGS: &[&str] = &[
    r#""""#,
    r#""a""#,
    r#""ok""#,
    r#""0""#,
    r#""u1""#,
    r#""/health""#,
    r#""GET""#,
    r#""POST""#,
    r#""__proto__""#,
    r#""café""#,
    r#""line\nbreak""#,
    r#""😀""#,
];

pub fn quote_utf16(units: &[u16]) -> String {
    let mut out = String::with_capacity(units.len() + 2);
    out.push('"');
    for ch in char::decode_utf16(units.iter().copied()) {
        match ch {
            Ok('"') => out.push_str("\\\""),
            Ok('\\') => out.push_str("\\\\"),
            Ok('\u{8}') => out.push_str("\\b"),
            Ok('\u{c}') => out.push_str("\\f"),
            Ok('\n') => out.push_str("\\n"),
            Ok('\r') => out.push_str("\\r"),
            Ok('\t') => out.push_str("\\t"),
            Ok(c) if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            Ok(c) => out.push(c),
            Err(surr) => {
                let _ = write!(out, "\\u{:04x}", surr.unpaired_surrogate());
            }
        }
    }
    out.push('"');
    out
}

fn format_literal(lit: &Literal) -> String {
    match lit {
        Literal::Number(n) => {
            if !n.is_finite() {
                "0".to_string()
            } else {
                let mut buf = ryu_js::Buffer::new();
                buf.format(*n).to_string()
            }
        }
        Literal::Text(units) => quote_utf16(units),
        Literal::Bool(b) => if *b { "true" } else { "false" }.to_string(),
        Literal::Null => "null".to_string(),
    }
}

fn is_leaf_type(mt: &MessageType, ty_id: u32) -> bool {
    matches!(
        mt.types.get(ty_id as usize),
        Some(Type::Number | Type::String | Type::Boolean | Type::Null | Type::Literal(_))
    )
}

pub(crate) fn is_async_answer_member(mt: &MessageType, names: &Names, ty_id: u32) -> bool {
    let Some(Type::Object(obj)) = mt.types.get(ty_id as usize) else {
        return false;
    };
    let mut from_ok = false;
    let mut tag_str = false;
    for f in obj.fields.iter() {
        let u = names.units(f.key);
        if u.iter().copied().eq("peer".encode_utf16()) {
            return false;
        }
        if !f.optional && u.iter().copied().eq("from".encode_utf16()) {
            if let Some(Type::Literal(Literal::Text(lit))) = mt.types.get(f.ty as usize) {
                from_ok = ["box", "peer", "http", "timer"]
                    .iter()
                    .any(|s| lit.iter().copied().eq(s.encode_utf16()));
            }
        } else if !f.optional && u.iter().copied().eq("tag".encode_utf16()) {
            tag_str = matches!(mt.types.get(f.ty as usize), Some(Type::String));
        }
    }
    from_ok && tag_str
}

pub(crate) fn gen_entry_json(
    mt: &MessageType,
    names: &Names,
    async_handle: bool,
    rng: &mut Rng,
    step_hint: usize,
) -> Option<String> {
    if async_handle && let Some(Type::Union(members)) = mt.types.get(mt.root as usize) {
        let entry_idxs: Vec<usize> = members
            .iter()
            .enumerate()
            .filter(|(_, m)| !is_async_answer_member(mt, names, m.ty))
            .map(|(i, _)| i)
            .collect();
        if !entry_idxs.is_empty() {
            let start = step_hint % entry_idxs.len();
            for off in 0..entry_idxs.len() {
                let idx = entry_idxs[(start + off) % entry_idxs.len()];
                let member = &members[idx];
                let generated = match mt.types.get(member.ty as usize) {
                    Some(Type::Object(obj)) => gen_object(mt, names, obj, Some(member), rng, 1),
                    _ => gen_at(mt, names, member.ty, rng, 1, None),
                };
                if generated.is_some() {
                    return generated;
                }
            }
            return None;
        }
    }
    gen_fitting_json(mt, names, rng, step_hint)
}

pub fn gen_fitting_json(
    mt: &MessageType,
    names: &Names,
    rng: &mut Rng,
    step_hint: usize,
) -> Option<String> {
    gen_at(mt, names, mt.root, rng, 0, Some(step_hint))
}

fn gen_at(
    mt: &MessageType,
    names: &Names,
    ty_id: u32,
    rng: &mut Rng,
    depth: usize,
    branch_hint: Option<usize>,
) -> Option<String> {
    if depth > 12 {
        return None;
    }
    match mt.types.get(ty_id as usize)? {
        Type::Number => {
            if rng.chance(1, 2) {
                let v = (rng.below(41) as i32) - 20;
                Some(v.to_string())
            } else {
                Some(BOUNDARY_NUMBERS[rng.below(BOUNDARY_NUMBERS.len())].to_string())
            }
        }
        Type::String => Some(SAMPLE_STRINGS[rng.below(SAMPLE_STRINGS.len())].to_string()),
        Type::Boolean => Some(if rng.chance(1, 2) { "true" } else { "false" }.to_string()),
        Type::Null => Some("null".to_string()),
        Type::Undefined => None,
        Type::Literal(lit) => Some(format_literal(lit)),
        Type::Array(elem) => {
            let count = if depth >= 4 { 0 } else { rng.below(4) };
            let mut items = Vec::with_capacity(count);
            for _ in 0..count {
                if let Some(v) = gen_at(mt, names, *elem, rng, depth + 1, None) {
                    items.push(v);
                } else {
                    break;
                }
            }
            Some(format!("[{}]", items.join(",")))
        }
        Type::Tuple(elems) => {
            let mut items = Vec::with_capacity(elems.len());
            for &e in elems.iter() {
                items.push(gen_at(mt, names, e, rng, depth + 1, None)?);
            }
            Some(format!("[{}]", items.join(",")))
        }
        Type::Object(obj) => gen_object(mt, names, obj, None, rng, depth),
        Type::Union(members) => {
            if members.is_empty() {
                return None;
            }
            let preferred: Vec<usize> = if depth >= 4 {
                let leaves: Vec<usize> = members
                    .iter()
                    .enumerate()
                    .filter(|(_, m)| is_leaf_type(mt, m.ty))
                    .map(|(i, _)| i)
                    .collect();
                if leaves.is_empty() {
                    (0..members.len()).collect()
                } else {
                    leaves
                }
            } else {
                (0..members.len()).collect()
            };
            let start = match branch_hint {
                Some(h) => h % preferred.len(),
                None => rng.below(preferred.len()),
            };
            for offset in 0..preferred.len() {
                let idx = preferred[(start + offset) % preferred.len()];
                let member = &members[idx];
                let generated = match mt.types.get(member.ty as usize) {
                    Some(Type::Object(obj)) => {
                        gen_object(mt, names, obj, Some(member), rng, depth + 1)
                    }
                    _ => gen_at(mt, names, member.ty, rng, depth + 1, None),
                };
                if generated.is_some() {
                    return generated;
                }
            }
            None
        }
    }
}

fn gen_object(
    mt: &MessageType,
    names: &Names,
    obj: &Object,
    member: Option<&Member>,
    rng: &mut Rng,
    depth: usize,
) -> Option<String> {
    let mut parts = Vec::with_capacity(obj.fields.len());
    for (field_idx, field) in obj.fields.iter().enumerate() {
        let key_json = quote_utf16(names.units(field.key));
        if let Some(m) = member
            && let Some(tag_vals) = m.tag(field_idx)
            && !tag_vals.is_empty()
        {
            let chosen = &tag_vals[rng.below(tag_vals.len())];
            parts.push(format!("{key_json}:{}", format_literal(chosen)));
            continue;
        }
        if field.optional && (depth >= 4 || rng.chance(1, 2)) {
            continue;
        }
        match gen_at(mt, names, field.ty, rng, depth + 1, None) {
            Some(val_json) => parts.push(format!("{key_json}:{val_json}")),
            None if field.optional => continue,
            None => return None,
        }
    }
    Some(format!("{{{}}}", parts.join(",")))
}

/// Generates a guaranteed-misfit JSON payload for `mt.root` when possible, so `tts sim`
/// verifies `bad_message` rejection leaves process state and `handled` untouched.
pub fn gen_misfit_json(mt: &MessageType, rng: &mut Rng) -> String {
    let candidates = [
        r#"{"__tts_undeclared_misfit__":true}"#,
        r#""__tts_misfit_string__""#,
        r#"false"#,
        r#"null"#,
        r#"999999.25"#,
        r#"[null,false,"__misfit__"]"#,
    ];
    let _ = mt;
    candidates[rng.below(candidates.len())].to_string()
}

/// Synthesizes a host continuation envelope (`box`, `http`, `timer`, or `peer`) matching
/// an actor's open outbound effect when simulating a `<manifest.json>` system.
pub fn gen_capability_reply_envelope(
    effect_kind: &str,
    tag_json: &str,
    mt: &MessageType,
    names: &Names,
    rng: &mut Rng,
) -> Option<String> {
    // Check if the actor's MessageType accepts a matching `from` union branch and synthesize it,
    // replacing `"tag":...` with the exact correlation `tag_json`!
    if let Some(Type::Union(members)) = mt.types.get(mt.root as usize) {
        let mut matching = Vec::new();
        for (idx, member) in members.iter().enumerate() {
            if let Some(Type::Object(obj)) = mt.types.get(member.ty as usize) {
                let has_from = obj.fields.iter().any(|f| {
                    names.units(f.key)
                        == effect_kind.encode_utf16().collect::<Vec<u16>>().as_slice()
                        || (names.units(f.key)
                            == "from".encode_utf16().collect::<Vec<u16>>().as_slice()
                            && matches!(
                                mt.types.get(f.ty as usize),
                                Some(Type::Literal(Literal::Text(t)))
                                    if t.iter().copied().eq(effect_kind.encode_utf16())
                            ))
                });
                if has_from {
                    matching.push(idx);
                }
            }
        }
        if !matching.is_empty() {
            let pick_idx = matching[rng.below(matching.len())];
            let member = &members[pick_idx];
            if let Some(Type::Object(obj)) = mt.types.get(member.ty as usize) {
                let mut parts = Vec::with_capacity(obj.fields.len());
                let tag_units: Vec<u16> = "tag".encode_utf16().collect();
                for (field_idx, field) in obj.fields.iter().enumerate() {
                    let units = names.units(field.key);
                    let key_json = quote_utf16(units);
                    if units == tag_units.as_slice() {
                        parts.push(format!("{key_json}:{tag_json}"));
                        continue;
                    }
                    if let Some(tag_vals) = member.tag(field_idx)
                        && !tag_vals.is_empty()
                    {
                        parts.push(format!(
                            "{key_json}:{}",
                            format_literal(&tag_vals[rng.below(tag_vals.len())])
                        ));
                        continue;
                    }
                    if field.optional && rng.chance(1, 2) {
                        continue;
                    }
                    if let Some(val_json) = gen_at(mt, names, field.ty, rng, 1, None) {
                        parts.push(format!("{key_json}:{val_json}"));
                    }
                }
                return Some(format!("{{{}}}", parts.join(",")));
            }
        }
    }
    let fault = match effect_kind {
        "box" => {
            if rng.chance(1, 2) {
                format!(r#"{{"from":"box","tag":{tag_json},"ok":null}}"#)
            } else {
                format!(r#"{{"from":"box","tag":{tag_json},"error":"timeout"}}"#)
            }
        }
        "http" => {
            if rng.chance(1, 2) {
                format!(
                    r#"{{"from":"http","tag":{tag_json},"ok":{{"status":200,"headers":[],"body":"{{}}"}}}}"#
                )
            } else {
                format!(r#"{{"from":"http","tag":{tag_json},"error":"network_error"}}"#)
            }
        }
        "timer" => format!(r#"{{"from":"timer","tag":{tag_json}}}"#),
        "peer" => format!(r#"{{"from":"peer","tag":{tag_json},"error":"peer_ended"}}"#),
        _ => return None,
    };
    Some(fault)
}
