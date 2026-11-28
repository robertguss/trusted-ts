//! Symbolic execution models for Engine Contract v19 (`encodeURIComponent`, `decodeURIComponent`, `btoa`, `atob`, linear-time `RegExp`, `contract.md` §3.3, §10.2).

use tts_engine::engine::builtins_s22::{
    atob, btoa, decode_uri_component, encode_uri_component, regex_replace_units, regex_split_spans,
};
use tts_engine::engine::regex::{CompiledRegex, find_at};
use tts_kernel::bytecode::Builtin;
use tts_kernel::regex_nfa::Inst;

use super::helpers::{for_each_str_arg, fork_err_cond, fresh_str, resolve_concrete_smt_str};
use crate::domain::SymCtx;
use crate::smt::smt_string_literal;
use crate::types::{ElemOrigin, IntConstraint, SymArr, SymVal};
use crate::unwind_sym::{PathState, StepQueues, alloc_bounded_arr};

const SYM_MAX_ALLOC: usize = 1024 * 1024;

pub(super) fn step_s22_builtin(
    ctx: &mut SymCtx<'_>,
    st: PathState,
    f_idx: usize,
    builtin: Builtin,
    recv: SymVal,
    args: &[SymVal],
    q: &mut StepQueues<'_, '_, '_>,
) -> Option<(PathState, SymVal)> {
    match builtin {
        Builtin::EncodeUriComponent
        | Builtin::DecodeUriComponent
        | Builtin::Btoa
        | Builtin::Atob => step_web_codec(ctx, st, f_idx, builtin, recv, q),
        Builtin::RegexTest | Builtin::RegexMatch | Builtin::RegexReplace | Builtin::RegexSplit => {
            let SymVal::Str(s) = recv else {
                if builtin == Builtin::RegexTest {
                    q.unsupported(st);
                } else {
                    q.catchable_error(st);
                }
                return None;
            };
            step_regex_builtin(ctx, st, f_idx, builtin, s, args, q);
        }
        _ => return Some((st, recv)),
    }
    None
}

fn step_web_codec(
    ctx: &mut SymCtx<'_>,
    mut st: PathState,
    f_idx: usize,
    builtin: Builtin,
    recv: SymVal,
    q: &mut StepQueues<'_, '_, '_>,
) {
    let SymVal::Str(s) = recv else {
        return q.unsupported(st);
    };
    let props = match builtin {
        Builtin::EncodeUriComponent => (true, true, true, false),
        Builtin::DecodeUriComponent => (true, false, false, false),
        Builtin::Btoa => (true, true, false, true),
        Builtin::Atob => (true, true, false, false),
        _ => unreachable!(),
    };
    if let Some(units) = resolve_concrete_smt_str(&s, &st.conds) {
        let res = match builtin {
            Builtin::EncodeUriComponent => encode_uri_component(&units, SYM_MAX_ALLOC),
            Builtin::DecodeUriComponent => decode_uri_component(&units, SYM_MAX_ALLOC),
            Builtin::Btoa => btoa(&units, SYM_MAX_ALLOC),
            Builtin::Atob => atob(&units, SYM_MAX_ALLOC),
            _ => unreachable!(),
        };
        return match res {
            Ok(out) => {
                let lit = smt_string_literal(&out);
                ctx.mark_str_props(&lit, props.0, props.1, props.2, props.3);
                q.push_val(st, f_idx, SymVal::Str(lit));
            }
            Err(_) => q.catchable_error(st),
        };
    }

    let (uncond_ok, guards, err_prefix, out_prefix) = match builtin {
        Builtin::EncodeUriComponent => {
            let (wf, gs) = ctx.str_guards(&s, false);
            (wf, gs, "enc_uri_err", "enc_uri")
        }
        Builtin::DecodeUriComponent => (
            ctx.has_str_flag(&s, true),
            Vec::new(),
            "dec_uri_err",
            "dec_uri",
        ),
        Builtin::Btoa => {
            let (l1, gs) = ctx.str_guards(&s, true);
            (l1, gs, "btoa_err", "btoa")
        }
        Builtin::Atob => (ctx.has_str_flag(&s, false), Vec::new(), "atob_err", "atob"),
        _ => unreachable!(),
    };

    if !uncond_ok {
        let err_b = ctx.fresh_decl(err_prefix, "Bool");
        ctx.assert_global(&format!("(=> (= {s} \"\") (not {err_b}))"));
        for g in &guards {
            ctx.assert_global(&format!("(=> {g} (not {err_b}))"));
        }
        let Some(ok_st) = fork_err_cond(st, err_b, true, q) else {
            return;
        };
        st = ok_st;
    }
    let out = fresh_str(ctx, out_prefix);
    if let SymVal::Str(ref os) = out {
        ctx.mark_str_props(os, props.0, props.1, props.2, props.3);
    }
    q.push_val(st, f_idx, out);
}

fn regex_char_bounds(re: &CompiledRegex) -> (bool, bool) {
    if !re.anchored_full {
        return (false, false);
    }
    let sh_b = |sh: u8| match sh {
        b'd' | b'w' => (true, true),
        b's' => (true, false),
        _ => (false, false),
    };
    re.insts.iter().fold((true, true), |(ns, l1), &inst| {
        let (a, b) = match inst {
            Inst::Char(c) => (!(0xD800..=0xDFFF).contains(&c), c <= 0xFF),
            Inst::Any => (false, false),
            Inst::Sh(sh) => sh_b(sh),
            Inst::Class(cid) => {
                let cls = &re.classes[cid as usize];
                if cls.negated {
                    (false, false)
                } else {
                    let r = cls.ranges.iter().fold((true, true), |(x, y), &(lo, hi)| {
                        (x && !(hi >= 0xD800 && lo <= 0xDFFF), y && hi <= 0xFF)
                    });
                    cls.shorthands.iter().fold(r, |(x, y), &sh| {
                        let (p, q) = sh_b(sh);
                        (x && p, y && q)
                    })
                }
            }
            _ => (true, true),
        };
        (ns && a, l1 && b)
    })
}

fn step_regex_builtin(
    ctx: &mut SymCtx<'_>,
    st: PathState,
    f_idx: usize,
    builtin: Builtin,
    s: String,
    args: &[SymVal],
    q: &mut StepQueues<'_, '_, '_>,
) {
    for_each_str_arg(&st, args, 0, q, |mut st0, spec, q| {
        let re_opt = resolve_concrete_smt_str(&spec, &st0.conds)
            .and_then(|u| CompiledRegex::compile_spec(&u).ok());
        let hay_opt = resolve_concrete_smt_str(&s, &st0.conds);
        let mut fuel = 1_000_000i64;
        match builtin {
            Builtin::RegexTest => {
                let res = match (&re_opt, &hay_opt) {
                    (Some(re), Some(hay)) => find_at(re, hay, 0, &mut fuel).is_some().to_string(),
                    (Some(re), None) => {
                        let b = ctx.fresh_decl("re_test", "Bool");
                        let (wf, l1) = regex_char_bounds(re);
                        if wf {
                            ctx.record_str_guard(&s, &b, l1);
                        }
                        b
                    }
                    _ => ctx.fresh_decl("re_test", "Bool"),
                };
                q.push_val(st0, f_idx, SymVal::Bool(res));
            }
            Builtin::RegexMatch => {
                if let (Some(re), Some(hay)) = (&re_opt, &hay_opt) {
                    let items: Vec<SymVal> = if !re.is_global() {
                        find_at(re, hay, 0, &mut fuel).map_or_else(Vec::new, |m| {
                            std::iter::once(SymVal::Str(smt_string_literal(&hay[m.start..m.end])))
                                .chain((1..=re.num_captures()).map(|k| {
                                    m.capture(k).map_or(SymVal::Undefined, |(cs, ce)| {
                                        SymVal::Str(smt_string_literal(&hay[cs..ce]))
                                    })
                                }))
                                .collect()
                        })
                    } else {
                        let (mut acc, mut pos) = (Vec::new(), 0usize);
                        while pos <= hay.len() {
                            let Some(m) = find_at(re, hay, pos, &mut fuel) else {
                                break;
                            };
                            acc.push(SymVal::Str(smt_string_literal(&hay[m.start..m.end])));
                            pos = if m.end == m.start { m.end + 1 } else { m.end };
                        }
                        acc
                    };
                    let val = if items.is_empty() {
                        SymVal::Null
                    } else {
                        SymVal::Arr(st0.heap.alloc_arr(SymArr::Exact(items)))
                    };
                    return q.push_val(st0, f_idx, val);
                }
                let matched = ctx.fresh_decl("re_match", "Bool");
                let aid = match &re_opt {
                    Some(re) if !re.is_global() => {
                        let mut items = vec![fresh_str(ctx, "re_m0")];
                        for _ in 1..=re.num_captures() {
                            let (hit, cs) =
                                (ctx.fresh_decl("re_cap", "Bool"), fresh_str(ctx, "re_ms"));
                            items.push(SymVal::choice(hit, cs, SymVal::Undefined));
                        }
                        st0.heap.alloc_arr(SymArr::Exact(items))
                    }
                    _ => {
                        let lv = ctx.fresh_int("re_mlen", IntConstraint::Range(1, None, false));
                        st0.heap
                            .alloc_arr(SymArr::symbolic(lv, ElemOrigin::FreshString))
                    }
                };
                q.push_val(
                    st0,
                    f_idx,
                    SymVal::choice(matched, SymVal::Arr(aid), SymVal::Null),
                );
            }
            Builtin::RegexReplace => for_each_str_arg(&st0, args, 1, q, |st1, repl, q| {
                let out = if let (Some(re), Some(hay), Some(repl_u)) = (
                    &re_opt,
                    &hay_opt,
                    resolve_concrete_smt_str(&repl, &st1.conds),
                ) && let Ok(opt) =
                    regex_replace_units(re, hay, &repl_u, SYM_MAX_ALLOC, &mut fuel)
                {
                    opt.map_or_else(
                        || SymVal::Str(s.clone()),
                        |u| SymVal::Str(smt_string_literal(&u)),
                    )
                } else {
                    fresh_str(ctx, "re_repl")
                };
                q.push_val(st1, f_idx, out);
            }),
            Builtin::RegexSplit => {
                if let (Some(re), Some(hay)) = (&re_opt, &hay_opt) {
                    let items = regex_split_spans(re, hay, &mut fuel)
                        .into_iter()
                        .map(|seg| {
                            seg.map_or(SymVal::Undefined, |(a, b)| {
                                SymVal::Str(smt_string_literal(&hay[a..b]))
                            })
                        })
                        .collect();
                    let aid = st0.heap.alloc_arr(SymArr::Exact(items));
                    return q.push_val(st0, f_idx, SymVal::Arr(aid));
                }
                let origin = if re_opt.as_ref().is_some_and(|re| re.num_captures() > 0) {
                    let (is_s, fv) = (ctx.fresh_decl("re_sp_s", "Bool"), fresh_str(ctx, "re_sp"));
                    ElemOrigin::Filled(Box::new(SymVal::choice(is_s, fv, SymVal::Undefined)))
                } else {
                    ElemOrigin::FreshString
                };
                let aid = alloc_bounded_arr(ctx, &mut st0.heap, "re_sp_len", None, origin);
                q.push_val(st0, f_idx, SymVal::Arr(aid));
            }
            _ => unreachable!(),
        }
    });
}
