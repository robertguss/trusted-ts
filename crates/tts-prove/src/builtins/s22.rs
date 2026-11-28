//! Symbolic execution models for Engine Contract v19 (`encodeURIComponent`, `decodeURIComponent`, `btoa`, `atob`, linear-time `RegExp`, `contract.md` §3.3, §10.2).

use tts_engine::engine::builtins_s22::{
    atob, btoa, decode_uri_component, encode_uri_component, regex_replace_units, regex_split_spans,
};
use tts_engine::engine::regex::{CompiledRegex, find_at};
use tts_kernel::bytecode::Builtin;
use tts_kernel::regex_nfa::Inst;

use super::helpers::{arg_or_undef, fresh_str, resolve_concrete_smt_str};
use crate::domain::SymCtx;
use crate::smt::{smt_not, smt_string_literal};
use crate::types::{ElemOrigin, IntConstraint, SymArr, SymVal};
use crate::unwind_sym::{PathState, StepQueues, alloc_bounded_arr, branch_choices};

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
        | Builtin::Atob => {
            step_web_codec(ctx, st, f_idx, builtin, recv, q);
            None
        }
        Builtin::RegexTest => {
            step_regex_test(ctx, st, f_idx, recv, args, q);
            None
        }
        Builtin::RegexMatch => {
            step_regex_match(ctx, st, f_idx, recv, args, q);
            None
        }
        Builtin::RegexReplace => {
            step_regex_replace(ctx, st, f_idx, recv, args, q);
            None
        }
        Builtin::RegexSplit => {
            step_regex_split(ctx, st, f_idx, recv, args, q);
            None
        }
        _ => Some((st, recv)),
    }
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
    if let Some(units) = resolve_concrete_smt_str(&s, &st.conds) {
        let res = match builtin {
            Builtin::EncodeUriComponent => encode_uri_component(&units, SYM_MAX_ALLOC),
            Builtin::DecodeUriComponent => decode_uri_component(&units, SYM_MAX_ALLOC),
            Builtin::Btoa => btoa(&units, SYM_MAX_ALLOC),
            Builtin::Atob => atob(&units, SYM_MAX_ALLOC),
            _ => unreachable!(),
        };
        match res {
            Ok(out) => {
                let lit = smt_string_literal(&out);
                ctx.mark_str_props(
                    &lit,
                    true,
                    matches!(
                        builtin,
                        Builtin::EncodeUriComponent | Builtin::Btoa | Builtin::Atob
                    ),
                    builtin == Builtin::EncodeUriComponent,
                    builtin == Builtin::Btoa,
                );
                q.push_val(st, f_idx, SymVal::Str(lit));
            }
            Err(_) => q.catchable_error(st),
        }
        return;
    }

    let (uncond_ok, guards, err_prefix, out_prefix, out_props) = match builtin {
        Builtin::EncodeUriComponent => {
            let (wf, gs) = ctx.str_wf_guards(&s);
            (wf, gs, "enc_uri_err", "enc_uri", (true, true, true, false))
        }
        Builtin::DecodeUriComponent => (
            ctx.is_valid_uri_str(&s),
            Vec::new(),
            "dec_uri_err",
            "dec_uri",
            (true, false, false, false),
        ),
        Builtin::Btoa => {
            let (l1, gs) = ctx.str_latin1_guards(&s);
            (l1, gs, "btoa_err", "btoa", (true, true, false, true))
        }
        Builtin::Atob => (
            ctx.is_valid_b64_str(&s),
            Vec::new(),
            "atob_err",
            "atob",
            (true, true, false, false),
        ),
        _ => unreachable!(),
    };

    if !uncond_ok {
        let err_b = ctx.fresh_decl(err_prefix, "Bool");
        ctx.assert_global(&format!("(=> (= {s} \"\") (not {err_b}))"));
        for g in &guards {
            ctx.assert_global(&format!("(=> {g} (not {err_b}))"));
        }
        if let Some(bad_st) = st.forked_with(err_b.clone()) {
            q.catchable_error(bad_st);
        }
        if !st.push_cond(smt_not(&err_b)) {
            return;
        }
    }
    let out = fresh_str(ctx, out_prefix);
    if let SymVal::Str(ref os) = out {
        ctx.mark_str_props(os, out_props.0, out_props.1, out_props.2, out_props.3);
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

fn compile_sym_regex(spec_smt: &str, conds: &[String]) -> Option<CompiledRegex> {
    let units = resolve_concrete_smt_str(spec_smt, conds)?;
    CompiledRegex::compile_spec(&units).ok()
}

fn step_regex_test(
    ctx: &mut SymCtx<'_>,
    st: PathState,
    f_idx: usize,
    recv: SymVal,
    args: &[SymVal],
    q: &mut StepQueues<'_, '_, '_>,
) {
    let SymVal::Str(s) = recv else {
        return q.unsupported(st);
    };
    let spec_arg = arg_or_undef(args, 0);
    for (st0, sv) in branch_choices(&st, &spec_arg) {
        let SymVal::Str(spec) = sv else {
            q.unsupported(st0);
            continue;
        };
        if let Some(re) = compile_sym_regex(&spec, &st0.conds) {
            if let Some(hay) = resolve_concrete_smt_str(&s, &st0.conds) {
                let mut fuel = 1_000_000i64;
                let hit = find_at(&re, &hay, 0, &mut fuel).is_some();
                q.push_val(st0, f_idx, SymVal::Bool(hit.to_string()));
                continue;
            }
            let b = ctx.fresh_decl("re_test", "Bool");
            let (wf, l1) = regex_char_bounds(&re);
            if wf {
                ctx.record_str_guard(&s, &b, l1);
            }
            q.push_val(st0, f_idx, SymVal::Bool(b));
        } else {
            q.push_val(st0, f_idx, SymVal::Bool(ctx.fresh_decl("re_test", "Bool")));
        }
    }
}

fn step_regex_match(
    ctx: &mut SymCtx<'_>,
    st: PathState,
    f_idx: usize,
    recv: SymVal,
    args: &[SymVal],
    q: &mut StepQueues<'_, '_, '_>,
) {
    let SymVal::Str(s) = recv else {
        return q.catchable_error(st);
    };
    let spec_arg = arg_or_undef(args, 0);
    for (mut st0, sv) in branch_choices(&st, &spec_arg) {
        let SymVal::Str(spec) = sv else {
            q.unsupported(st0);
            continue;
        };
        let re_opt = compile_sym_regex(&spec, &st0.conds);
        if let (Some(re), Some(hay)) = (&re_opt, resolve_concrete_smt_str(&s, &st0.conds)) {
            let mut fuel = 1_000_000i64;
            if !re.is_global() {
                match find_at(re, &hay, 0, &mut fuel) {
                    None => q.push_val(st0, f_idx, SymVal::Null),
                    Some(m) => {
                        let mut items = Vec::with_capacity(1 + re.num_captures() as usize);
                        items.push(SymVal::Str(smt_string_literal(&hay[m.start..m.end])));
                        for k in 1..=re.num_captures() {
                            items.push(match m.capture(k) {
                                Some((cs, ce)) => SymVal::Str(smt_string_literal(&hay[cs..ce])),
                                None => SymVal::Undefined,
                            });
                        }
                        let aid = st0.heap.alloc_arr(SymArr::Exact(items));
                        q.push_val(st0, f_idx, SymVal::Arr(aid));
                    }
                }
            } else {
                let mut items = Vec::new();
                let mut pos = 0usize;
                while pos <= hay.len() {
                    let Some(m) = find_at(re, &hay, pos, &mut fuel) else {
                        break;
                    };
                    items.push(SymVal::Str(smt_string_literal(&hay[m.start..m.end])));
                    pos = if m.end == m.start { m.end + 1 } else { m.end };
                }
                if items.is_empty() {
                    q.push_val(st0, f_idx, SymVal::Null);
                } else {
                    let aid = st0.heap.alloc_arr(SymArr::Exact(items));
                    q.push_val(st0, f_idx, SymVal::Arr(aid));
                }
            }
            continue;
        }
        let matched = ctx.fresh_decl("re_match", "Bool");
        let aid = match &re_opt {
            Some(re) if !re.is_global() => {
                let mut items = Vec::with_capacity(1 + re.num_captures() as usize);
                items.push(fresh_str(ctx, "re_m0"));
                for _ in 1..=re.num_captures() {
                    let cap_hit = ctx.fresh_decl("re_cap", "Bool");
                    let cap_s = fresh_str(ctx, "re_ms");
                    items.push(SymVal::choice(cap_hit, cap_s, SymVal::Undefined));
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
}

fn step_regex_replace(
    ctx: &mut SymCtx<'_>,
    st: PathState,
    f_idx: usize,
    recv: SymVal,
    args: &[SymVal],
    q: &mut StepQueues<'_, '_, '_>,
) {
    let SymVal::Str(s) = recv else {
        return q.catchable_error(st);
    };
    let (spec_arg, repl_arg) = (arg_or_undef(args, 0), arg_or_undef(args, 1));
    for (st0, sv) in branch_choices(&st, &spec_arg) {
        let SymVal::Str(spec) = sv else {
            q.unsupported(st0);
            continue;
        };
        for (st1, rv) in branch_choices(&st0, &repl_arg) {
            let SymVal::Str(repl) = rv else {
                q.unsupported(st1);
                continue;
            };
            if let (Some(re), Some(hay), Some(repl_u)) = (
                compile_sym_regex(&spec, &st1.conds),
                resolve_concrete_smt_str(&s, &st1.conds),
                resolve_concrete_smt_str(&repl, &st1.conds),
            ) {
                let mut fuel = 1_000_000i64;
                if let Ok(opt) = regex_replace_units(&re, &hay, &repl_u, SYM_MAX_ALLOC, &mut fuel) {
                    let out = opt.map_or_else(
                        || SymVal::Str(s.clone()),
                        |u| SymVal::Str(smt_string_literal(&u)),
                    );
                    q.push_val(st1, f_idx, out);
                    continue;
                }
            }
            let out = fresh_str(ctx, "re_repl");
            q.push_val(st1, f_idx, out);
        }
    }
}

fn step_regex_split(
    ctx: &mut SymCtx<'_>,
    st: PathState,
    f_idx: usize,
    recv: SymVal,
    args: &[SymVal],
    q: &mut StepQueues<'_, '_, '_>,
) {
    let SymVal::Str(s) = recv else {
        return q.catchable_error(st);
    };
    let spec_arg = arg_or_undef(args, 0);
    for (mut st0, sv) in branch_choices(&st, &spec_arg) {
        let SymVal::Str(spec) = sv else {
            q.unsupported(st0);
            continue;
        };
        let re_opt = compile_sym_regex(&spec, &st0.conds);
        if let (Some(re), Some(hay)) = (&re_opt, resolve_concrete_smt_str(&s, &st0.conds)) {
            let mut fuel = 1_000_000i64;
            let items: Vec<SymVal> = regex_split_spans(re, &hay, &mut fuel)
                .into_iter()
                .map(|seg| match seg {
                    Some((a, b)) => SymVal::Str(smt_string_literal(&hay[a..b])),
                    None => SymVal::Undefined,
                })
                .collect();
            let aid = st0.heap.alloc_arr(SymArr::Exact(items));
            q.push_val(st0, f_idx, SymVal::Arr(aid));
            continue;
        }
        let origin = if re_opt.as_ref().is_some_and(|re| re.num_captures() > 0) {
            let is_str = ctx.fresh_decl("re_sp_s", "Bool");
            let fv = fresh_str(ctx, "re_sp");
            ElemOrigin::Filled(Box::new(SymVal::choice(is_str, fv, SymVal::Undefined)))
        } else {
            ElemOrigin::FreshString
        };
        let aid = alloc_bounded_arr(ctx, &mut st0.heap, "re_sp_len", None, origin);
        q.push_val(st0, f_idx, SymVal::Arr(aid));
    }
}
