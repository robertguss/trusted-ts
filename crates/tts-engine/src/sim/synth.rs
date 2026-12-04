//! Type-directed adversarial JSON message & capability envelope synthesizer (`contract.md` §10.1).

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

const BOUNDARY_NUMBERS: &str = "0 -0 1 -1 2 -2 5 -5 10 -10 50 -50 100 -100 0.5 -1.5 4294967294 4294967295 9007199254740991 -9007199254740991";
const SAMPLE_STRINGS: &str =
    r#""" "a" "ok" "0" "u1" "/health" "GET" "POST" "__proto__" "café" "line\nbreak" "😀""#;

pub use crate::engine::number::quote_utf16;

fn format_literal(lit: &Literal) -> String {
    match lit {
        Literal::Number(n) => {
            if !n.is_finite() {
                "0".to_string()
            } else {
                crate::engine::number::format_f64(*n)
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

fn units_eq_str(units: &[u16], s: &str) -> bool {
    units.iter().copied().eq(s.encode_utf16())
}

fn gen_member(
    mt: &MessageType,
    names: &Names,
    member: &Member,
    rng: &mut Rng,
    depth: usize,
) -> Option<String> {
    match mt.types.get(member.ty as usize) {
        Some(Type::Object(obj)) => {
            gen_object_with_tag(mt, names, obj, Some(member), None, rng, depth)
        }
        _ => gen_at(mt, names, member.ty, rng, depth, None),
    }
}

fn is_lit_text_in(mt: &MessageType, ty_id: u32, allowed: &[&str]) -> bool {
    matches!(
        mt.types.get(ty_id as usize),
        Some(Type::Literal(Literal::Text(lit))) if allowed.iter().any(|s| units_eq_str(lit, s))
    )
}

pub fn is_async_answer_member(mt: &MessageType, names: &Names, ty_id: u32) -> bool {
    let Some(Type::Object(obj)) = mt.types.get(ty_id as usize) else {
        return false;
    };
    let (mut from_ok, mut tag_str) = (false, false);
    for f in obj.fields.iter() {
        let u = names.units(f.key);
        if units_eq_str(u, "peer") {
            return false;
        }
        if !f.optional && units_eq_str(u, "from") {
            from_ok = is_lit_text_in(mt, f.ty, &["box", "peer", "http", "timer", "kv", "crypto"]);
        } else if !f.optional && units_eq_str(u, "tag") {
            tag_str = matches!(mt.types.get(f.ty as usize), Some(Type::String));
        }
    }
    from_ok && tag_str
}

fn is_schedule_member(mt: &MessageType, names: &Names, ty_id: u32) -> bool {
    let Some(Type::Object(obj)) = mt.types.get(ty_id as usize) else {
        return false;
    };
    obj.fields.iter().any(|f| {
        !f.optional
            && units_eq_str(names.units(f.key), "from")
            && is_lit_text_in(mt, f.ty, &["schedule"])
    })
}

pub(crate) fn gen_entry_json(
    mt: &MessageType,
    names: &Names,
    async_handle: bool,
    exclude_schedule: bool,
    rng: &mut Rng,
    step_hint: usize,
) -> Option<String> {
    if exclude_schedule && is_schedule_member(mt, names, mt.root) {
        return None;
    }
    if (async_handle || exclude_schedule)
        && let Some(Type::Union(members)) = mt.types.get(mt.root as usize)
    {
        let entry_idxs: Vec<usize> = members
            .iter()
            .enumerate()
            .filter(|(_, m)| {
                !(async_handle && is_async_answer_member(mt, names, m.ty))
                    && !(exclude_schedule && is_schedule_member(mt, names, m.ty))
            })
            .map(|(i, _)| i)
            .collect();
        if entry_idxs.is_empty() && exclude_schedule {
            return None;
        }
        if !entry_idxs.is_empty() {
            let start = step_hint % entry_idxs.len();
            return (0..entry_idxs.len()).find_map(|off| {
                let member = &members[entry_idxs[(start + off) % entry_idxs.len()]];
                gen_member(mt, names, member, rng, 1)
            });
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
        Type::Number => Some(if rng.chance(1, 2) {
            ((rng.below(41) as i32) - 20).to_string()
        } else {
            BOUNDARY_NUMBERS
                .split(' ')
                .nth(rng.below(20))
                .unwrap()
                .to_string()
        }),
        Type::String => Some(
            SAMPLE_STRINGS
                .split(' ')
                .nth(rng.below(12))
                .unwrap()
                .to_string(),
        ),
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
        Type::Map(_) | Type::Set => None,
        Type::Object(obj) => gen_object_with_tag(mt, names, obj, None, None, rng, depth),
        Type::Union(members) => {
            if members.is_empty() {
                return None;
            }
            let leaves: Vec<usize> = if depth >= 4 {
                members
                    .iter()
                    .enumerate()
                    .filter(|(_, m)| is_leaf_type(mt, m.ty))
                    .map(|(i, _)| i)
                    .collect()
            } else {
                Vec::new()
            };
            let preferred: Vec<usize> = if leaves.is_empty() {
                (0..members.len()).collect()
            } else {
                leaves
            };
            let start =
                branch_hint.map_or_else(|| rng.below(preferred.len()), |h| h % preferred.len());
            (0..preferred.len()).find_map(|offset| {
                let member = &members[preferred[(start + offset) % preferred.len()]];
                gen_member(mt, names, member, rng, depth + 1)
            })
        }
    }
}

fn gen_object_with_tag(
    mt: &MessageType,
    names: &Names,
    obj: &Object,
    member: Option<&Member>,
    tag_override: Option<&str>,
    rng: &mut Rng,
    depth: usize,
) -> Option<String> {
    let mut parts = Vec::with_capacity(obj.fields.len());
    for (field_idx, field) in obj.fields.iter().enumerate() {
        let units = names.units(field.key);
        let key_json = quote_utf16(units);
        if let Some(tj) = tag_override
            && units.iter().copied().eq("tag".encode_utf16())
        {
            parts.push(format!("{key_json}:{tj}"));
            continue;
        }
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
            None if field.optional || tag_override.is_some() => continue,
            None => return None,
        }
    }
    if let Some(rest) = obj.rest {
        let mut cursor = 0;
        for _ in 0..rng.below(3) {
            let key = loop {
                let key = format!("extra{cursor}");
                cursor += 1;
                if !obj.fields.iter().any(|field| {
                    names
                        .units(field.key)
                        .iter()
                        .copied()
                        .eq(key.encode_utf16())
                }) {
                    break key;
                }
            };
            if let Some(value) = gen_at(mt, names, rest, rng, depth + 1, None) {
                parts.push(format!("\"{key}\":{value}"));
            }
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
                    let u = names.units(f.key);
                    units_eq_str(u, effect_kind)
                        || (units_eq_str(u, "from") && is_lit_text_in(mt, f.ty, &[effect_kind]))
                });
                if has_from {
                    matching.push(idx);
                }
            }
        }
        if !matching.is_empty() {
            let member = &members[matching[rng.below(matching.len())]];
            if let Some(Type::Object(obj)) = mt.types.get(member.ty as usize) {
                return gen_object_with_tag(mt, names, obj, Some(member), Some(tag_json), rng, 0);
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
        "kv" => {
            if rng.chance(1, 2) {
                format!(r#"{{"from":"kv","tag":{tag_json},"ok":{{"value":null}}}}"#)
            } else {
                format!(r#"{{"from":"kv","tag":{tag_json},"error":"denied"}}"#)
            }
        }
        "crypto" => {
            if rng.chance(1, 2) {
                format!(r#"{{"from":"crypto","tag":{tag_json},"ok":{{"valid":true}}}}"#)
            } else {
                format!(r#"{{"from":"crypto","tag":{tag_json},"error":"denied"}}"#)
            }
        }
        _ => return None,
    };
    Some(fault)
}
