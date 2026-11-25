//! Z3 verification-condition generator (`init_invariant`, `handle_no_panic`, `inductive_invariant`) and VM counterexample confirmer.

use std::path::Path;

use tts_kernel::bytecode::Program;
use tts_kernel::message::Type;
use tts_kernel::names::Names;

use super::domain::{
    SymArr, SymCtx, SymHeap, SymVal, flatten_choices, materialize_tpl, push_conds, smt_and_all,
    smt_not, smt_or_all,
};
use super::interp_sym::{explore_fn, format_loc};
use super::loop_inv::{LoopCertEntry, LoopFailure};
use super::smt::{CheckResult, ctx_check_disjuncts, ctx_query};
use super::z3_session::Z3Session;
use tts_engine::compiler::meta::ProgramMeta;
use tts_engine::runtime::{Config, Kind, Runtime};
use tts_engine::sim::synth::{is_async_answer_member, quote_utf16};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ObligationStatus {
    Proved,
    Falsified,
    Unproved,
}

impl ObligationStatus {
    pub fn label(self) -> &'static str {
        match self {
            ObligationStatus::Proved => "PROVED",
            ObligationStatus::Falsified => "FALSIFIED",
            ObligationStatus::Unproved => "UNPROVED",
        }
    }
}

#[derive(Clone, Debug)]
pub struct Counterexample {
    pub location: String,
    pub state_json: Option<String>,
    pub msg_json: Option<String>,
    pub vm_confirmation: Option<String>,
}

#[derive(Clone, Debug)]
pub struct ObligationReport {
    pub name: &'static str,
    pub paths_checked: usize,
    pub status: ObligationStatus,
    pub detail: String,
    pub counterexample: Option<Counterexample>,
}

#[derive(Clone, Debug)]
pub struct ActorProofReport {
    pub actor: String,
    pub obligations: Vec<ObligationReport>,
    pub(super) loop_invariants: Vec<LoopCertEntry>,
}

fn is_bool_true_expr(val: &SymVal) -> String {
    let mut disj = Vec::new();
    for (cs, leaf) in flatten_choices(val) {
        if let SymVal::Bool(b) = leaf {
            let mut all = cs;
            if push_conds(&mut all, &[b]) {
                disj.push(smt_and_all(&all));
            }
        }
    }
    smt_or_all(&disj)
}

fn confirm_in_vm(
    kind_name: &str,
    program: &Program,
    names: &Names,
    state_json: Option<&str>,
    msg_json: Option<&str>,
) -> Option<String> {
    let kind_units: Vec<u16> = kind_name.encode_utf16().collect();
    let mut rt = Runtime::headless(
        Config::default(),
        vec![Kind {
            name: kind_units,
            program: program.clone(),
        }],
        names.clone(),
    );
    let kind_q = quote_utf16(&kind_name.encode_utf16().collect::<Vec<u16>>());
    let spawn_line = match state_json {
        Some(st) => format!(r#"{{"id":1,"op":"spawn","kind":{kind_q},"name":"p","state":{st}}}"#),
        None => format!(r#"{{"id":1,"op":"spawn","kind":{kind_q},"name":"p"}}"#),
    };
    let spawn_out = rt.execute_line(spawn_line.as_bytes(), 10_000).ok()?;
    let Some(msg) = msg_json else {
        return spawn_out.into_iter().next();
    };
    if spawn_out.first().is_some_and(|l| l.contains(r#""error":"#)) {
        return spawn_out.into_iter().next();
    }
    let send_line = format!(r#"{{"id":2,"op":"send","to":"p","msg":{msg}}}"#);
    let send_out = rt.execute_line(send_line.as_bytes(), 10_000).ok()?;
    send_out.into_iter().next()
}

fn check_assertion(
    ctx: &mut SymCtx<'_>,
    timeout_ms: u64,
    assertion: &str,
) -> Result<CheckResult, String> {
    ctx_query(ctx, timeout_ms, assertion)
}

#[allow(clippy::too_many_arguments)]
pub fn verify_actor_program(
    actor_name: &str,
    kind_name: &str,
    program: &Program,
    names: &Names,
    meta: &ProgramMeta,
    z3_bin: &Path,
    unwind: usize,
    timeout_ms: u64,
) -> Result<ActorProofReport, String> {
    let mut session = Z3Session::new(z3_bin.to_path_buf());
    verify_actor_program_with_session(
        actor_name,
        kind_name,
        program,
        names,
        meta,
        &mut session,
        unwind,
        timeout_ms,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn verify_actor_program_with_session(
    actor_name: &str,
    kind_name: &str,
    program: &Program,
    names: &Names,
    meta: &ProgramMeta,
    session: &mut Z3Session,
    unwind: usize,
    timeout_ms: u64,
) -> Result<ActorProofReport, String> {
    session.reset_context();
    let mut obligations = Vec::new();

    if let Some(inv_fn) = program.invariant {
        obligations.push(check_init_invariant(
            kind_name, program, names, meta, session, unwind, timeout_ms, inv_fn,
        )?);
    }

    let branch_types: Vec<u32> = match &program.message.types[program.message.root as usize] {
        Type::Union(members) => members
            .iter()
            .map(|m| m.ty)
            .filter(|&bty| {
                !program.async_handle || !is_async_answer_member(&program.message, names, bty)
            })
            .collect(),
        _ => vec![program.message.root],
    };

    let mut panic_paths = 0usize;
    let mut panic_status = ObligationStatus::Proved;
    let mut panic_detail =
        "0 `error` or `unsupported` faults across all reachable `(state, msg)` branches"
            .to_string();
    let mut panic_cex = None;

    let mut ind_paths = 0usize;
    let mut ind_status = ObligationStatus::Proved;
    let mut ind_detail =
        "all returning `[nextState, reply]` transitions preserve `invariant(nextState) === true`"
            .to_string();
    let mut ind_cex = None;
    let mut loop_certs: Vec<LoopCertEntry> = Vec::new();
    let mut loop_fail: Option<(LoopFailure, Option<String>, Option<String>)> = None;

    for branch_ty in branch_types {
        let mut ctx = SymCtx::new(program, names, meta).with_session(session, timeout_ms);
        let mut heap = SymHeap::default();
        let state_schema = meta.state_schema.clone();
        let (state_val, state_tpl) =
            ctx.instantiate_state_node(&state_schema, state_schema.root, &mut heap, true, 0);
        let (msg_val, msg_tpl) =
            ctx.instantiate_msg_type(&program.message, branch_ty, &mut heap, true, 0);

        let inv_pre = if let Some(inv_fn) = program.invariant {
            let pre_sum = explore_fn(
                &mut ctx,
                inv_fn,
                std::slice::from_ref(&state_val),
                heap.clone(),
                Vec::new(),
                unwind,
            );
            let mut disj = Vec::new();
            for (rc, _, rv) in &pre_sum.returns {
                let mut conj = rc.clone();
                if push_conds(&mut conj, &[is_bool_true_expr(rv)]) {
                    disj.push(smt_and_all(&conj));
                }
            }
            smt_or_all(&disj)
        } else {
            "true".to_string()
        };

        if inv_pre == "false" {
            continue;
        }

        let handle_sum = explore_fn(
            &mut ctx,
            program.handle,
            &[state_val, msg_val],
            heap,
            vec![inv_pre],
            unwind,
        );
        panic_paths += handle_sum.paths_checked.max(1);
        for lc in &ctx.loop_certs {
            if !loop_certs
                .iter()
                .any(|e| e.location == lc.location && e.kind == lc.kind)
            {
                loop_certs.push(lc.clone());
            }
        }
        if loop_fail.is_none()
            && let Some(lf) = ctx.loop_failures.first()
        {
            let st_j = lf
                .model
                .as_ref()
                .and_then(|m| materialize_tpl(&state_tpl, m, &ctx.arr_elem_tpls));
            let msg_j = lf
                .model
                .as_ref()
                .and_then(|m| materialize_tpl(&msg_tpl, m, &ctx.arr_elem_tpls));
            loop_certs.push(LoopCertEntry {
                location: lf.location.clone(),
                kind: "explicit (@invariant)",
                formula: lf.detail.clone(),
                status: lf.status,
            });
            loop_fail = Some((lf.clone(), st_j, msg_j));
        }

        if panic_status == ObligationStatus::Proved && !handle_sum.faults.is_empty() {
            let fault_exprs: Vec<String> = handle_sum
                .faults
                .iter()
                .map(|f| smt_and_all(&f.conds))
                .collect();
            match ctx_check_disjuncts(&mut ctx, timeout_ms, &fault_exprs)? {
                CheckResult::Unsat => {}
                CheckResult::Unknown(r) => {
                    panic_status = ObligationStatus::Unproved;
                    panic_detail = format!("solver returned `{r}` checking `handle` faults");
                }
                CheckResult::Sat(_) => {
                    for f in &handle_sum.faults {
                        let cond = smt_and_all(&f.conds);
                        if let CheckResult::Sat(model) =
                            check_assertion(&mut ctx, timeout_ms, &cond)?
                        {
                            let st_j = materialize_tpl(&state_tpl, &model, &ctx.arr_elem_tpls);
                            let msg_j = materialize_tpl(&msg_tpl, &model, &ctx.arr_elem_tpls);
                            let vm_c = confirm_in_vm(
                                kind_name,
                                program,
                                names,
                                st_j.as_deref(),
                                msg_j.as_deref(),
                            );
                            panic_status = ObligationStatus::Falsified;
                            panic_detail =
                                format!("reachable `{}` fault in `handle`", f.reason.as_str());
                            panic_cex = Some(Counterexample {
                                location: f.location.clone(),
                                state_json: st_j,
                                msg_json: msg_j,
                                vm_confirmation: vm_c,
                            });
                            break;
                        }
                    }
                }
            }
        }

        if panic_status == ObligationStatus::Proved && !handle_sum.unwinds.is_empty() {
            let unwind_exprs: Vec<String> = handle_sum
                .unwinds
                .iter()
                .map(|u| smt_and_all(&u.conds))
                .collect();
            match ctx_check_disjuncts(&mut ctx, timeout_ms, &unwind_exprs)? {
                CheckResult::Unsat => {}
                _ => {
                    for u in &handle_sum.unwinds {
                        let cond = smt_and_all(&u.conds);
                        if !matches!(
                            check_assertion(&mut ctx, timeout_ms, &cond)?,
                            CheckResult::Unsat
                        ) {
                            panic_status = ObligationStatus::Unproved;
                            panic_detail = format!(
                                "loop/recursion bound (--unwind={unwind}) exceeded at {}",
                                u.location
                            );
                            panic_cex = Some(Counterexample {
                                location: u.location.clone(),
                                state_json: None,
                                msg_json: None,
                                vm_confirmation: None,
                            });
                            break;
                        }
                    }
                }
            }
        }

        let mut branch_ind_viols: Vec<String> = Vec::new();
        for (rconds, rheap, rval) in handle_sum.returns {
            for (cs_ret, ret_leaf) in flatten_choices(&rval) {
                let mut path_cs = rconds.clone();
                if !push_conds(&mut path_cs, &cs_ret) {
                    continue;
                }
                let SymVal::Arr(ret_aid) = ret_leaf else {
                    if panic_status == ObligationStatus::Proved {
                        let cond = smt_and_all(&path_cs);
                        if let CheckResult::Sat(model) =
                            check_assertion(&mut ctx, timeout_ms, &cond)?
                        {
                            let st_j = materialize_tpl(&state_tpl, &model, &ctx.arr_elem_tpls);
                            let msg_j = materialize_tpl(&msg_tpl, &model, &ctx.arr_elem_tpls);
                            let vm_c = confirm_in_vm(
                                kind_name,
                                program,
                                names,
                                st_j.as_deref(),
                                msg_j.as_deref(),
                            );
                            panic_status = ObligationStatus::Falsified;
                            panic_detail = "`handle` returned non-tuple value (`ended: \"error\"`)"
                                .to_string();
                            panic_cex = Some(Counterexample {
                                location: format_loc(program, program.handle, 0),
                                state_json: st_j,
                                msg_json: msg_j,
                                vm_confirmation: vm_c,
                            });
                        }
                    }
                    continue;
                };

                let Some(inv_fn) = program.invariant else {
                    continue;
                };
                if ind_status != ObligationStatus::Proved {
                    continue;
                }

                let next_state = match &rheap.arrays[ret_aid] {
                    SymArr::Exact(items) => items.first().cloned().unwrap_or(SymVal::Undefined),
                    SymArr::Symbolic { .. } => SymVal::Undefined,
                };
                let post_sum = explore_fn(
                    &mut ctx,
                    inv_fn,
                    &[next_state],
                    rheap.clone(),
                    Vec::new(),
                    unwind,
                );
                ind_paths += post_sum.paths_checked.max(1);

                for f in &post_sum.faults {
                    let mut fcs = path_cs.clone();
                    if push_conds(&mut fcs, &f.conds) {
                        let cond = smt_and_all(&fcs);
                        if let CheckResult::Sat(model) =
                            check_assertion(&mut ctx, timeout_ms, &cond)?
                        {
                            let st_j = materialize_tpl(&state_tpl, &model, &ctx.arr_elem_tpls);
                            let msg_j = materialize_tpl(&msg_tpl, &model, &ctx.arr_elem_tpls);
                            let vm_c = confirm_in_vm(
                                kind_name,
                                program,
                                names,
                                st_j.as_deref(),
                                msg_j.as_deref(),
                            );
                            ind_status = ObligationStatus::Falsified;
                            ind_detail = format!(
                                "`invariant(nextState)` faults with `{}`",
                                f.reason.as_str()
                            );
                            ind_cex = Some(Counterexample {
                                location: f.location.clone(),
                                state_json: st_j,
                                msg_json: msg_j,
                                vm_confirmation: vm_c,
                            });
                            break;
                        }
                    }
                }

                if ind_status == ObligationStatus::Proved {
                    for u in &post_sum.unwinds {
                        let mut ucs = path_cs.clone();
                        if push_conds(&mut ucs, &u.conds) {
                            let cond = smt_and_all(&ucs);
                            if !matches!(
                                check_assertion(&mut ctx, timeout_ms, &cond)?,
                                CheckResult::Unsat
                            ) {
                                ind_status = ObligationStatus::Unproved;
                                ind_detail = format!(
                                    "loop bound (--unwind={unwind}) exceeded in `invariant(nextState)` at {}",
                                    u.location
                                );
                                ind_cex = Some(Counterexample {
                                    location: u.location.clone(),
                                    state_json: None,
                                    msg_json: None,
                                    vm_confirmation: None,
                                });
                                break;
                            }
                        }
                    }
                }

                if ind_status == ObligationStatus::Proved {
                    let mut true_disj = Vec::new();
                    for (iconds, _, irval) in &post_sum.returns {
                        let mut tcs = iconds.clone();
                        if push_conds(&mut tcs, &[is_bool_true_expr(irval)]) {
                            true_disj.push(smt_and_all(&tcs));
                        }
                    }
                    let inv_post_true = smt_or_all(&true_disj);
                    let mut viol = path_cs;
                    if push_conds(&mut viol, &[smt_not(&inv_post_true)]) {
                        let conj = smt_and_all(&viol);
                        if !branch_ind_viols.contains(&conj) {
                            branch_ind_viols.push(conj);
                        }
                    }
                }
            }
        }

        if let Some(inv_fn) = program.invariant
            && ind_status == ObligationStatus::Proved
            && !branch_ind_viols.is_empty()
        {
            match ctx_check_disjuncts(&mut ctx, timeout_ms, &branch_ind_viols)? {
                CheckResult::Unsat => {}
                CheckResult::Sat(model) => {
                    let st_j = materialize_tpl(&state_tpl, &model, &ctx.arr_elem_tpls);
                    let msg_j = materialize_tpl(&msg_tpl, &model, &ctx.arr_elem_tpls);
                    let vm_c =
                        confirm_in_vm(kind_name, program, names, st_j.as_deref(), msg_j.as_deref());
                    ind_status = ObligationStatus::Falsified;
                    ind_detail =
                        "`invariant(nextState)` evaluates to non-`true` (`invariant_violated`)"
                            .to_string();
                    ind_cex = Some(Counterexample {
                        location: format_loc(program, inv_fn, 0),
                        state_json: st_j,
                        msg_json: msg_j,
                        vm_confirmation: vm_c,
                    });
                }
                CheckResult::Unknown(r) => {
                    for single in &branch_ind_viols {
                        match check_assertion(&mut ctx, timeout_ms, single)? {
                            CheckResult::Unsat => {}
                            CheckResult::Sat(model) => {
                                let st_j = materialize_tpl(&state_tpl, &model, &ctx.arr_elem_tpls);
                                let msg_j = materialize_tpl(&msg_tpl, &model, &ctx.arr_elem_tpls);
                                let vm_c = confirm_in_vm(
                                    kind_name,
                                    program,
                                    names,
                                    st_j.as_deref(),
                                    msg_j.as_deref(),
                                );
                                ind_status = ObligationStatus::Falsified;
                                ind_detail = "`invariant(nextState)` evaluates to non-`true` (`invariant_violated`)".to_string();
                                ind_cex = Some(Counterexample {
                                    location: format_loc(program, inv_fn, 0),
                                    state_json: st_j,
                                    msg_json: msg_j,
                                    vm_confirmation: vm_c,
                                });
                                break;
                            }
                            CheckResult::Unknown(r2) => {
                                ind_status = ObligationStatus::Unproved;
                                ind_detail = format!(
                                    "solver returned `{r2}` checking `inductive_invariant` (after `{r}`)"
                                );
                                break;
                            }
                        }
                    }
                }
            }
        }
    }

    if let Some((lf, st_j, msg_j)) = loop_fail {
        obligations.push(ObligationReport {
            name: "loop_invariant",
            paths_checked: loop_certs.len().max(1),
            status: lf.status,
            detail: lf.detail,
            counterexample: Some(Counterexample {
                location: lf.location,
                state_json: st_j,
                msg_json: msg_j,
                vm_confirmation: None,
            }),
        });
    } else if !loop_certs.is_empty() {
        obligations.push(ObligationReport {
            name: "loop_invariant",
            paths_checked: loop_certs.len(),
            status: ObligationStatus::Proved,
            detail: format!(
                "{} loop invariant(s) proved by Z3 Floyd-Hoare induction (initiation + consecution)",
                loop_certs.len()
            ),
            counterexample: None,
        });
    }

    obligations.push(ObligationReport {
        name: "handle_no_panic",
        paths_checked: panic_paths.max(1),
        status: panic_status,
        detail: panic_detail,
        counterexample: panic_cex,
    });

    if program.invariant.is_some() {
        obligations.push(ObligationReport {
            name: "inductive_invariant",
            paths_checked: ind_paths.max(1),
            status: ind_status,
            detail: ind_detail,
            counterexample: ind_cex,
        });
    }

    Ok(ActorProofReport {
        actor: actor_name.to_string(),
        obligations,
        loop_invariants: loop_certs,
    })
}

#[allow(clippy::too_many_arguments)]
fn check_init_invariant(
    kind_name: &str,
    program: &Program,
    names: &Names,
    meta: &ProgramMeta,
    session: &mut Z3Session,
    unwind: usize,
    timeout_ms: u64,
    inv_fn: u32,
) -> Result<ObligationReport, String> {
    let mut ctx = SymCtx::new(program, names, meta).with_session(session, timeout_ms);
    let mut heap = SymHeap::default();
    let start_val = ctx.load_image(&program.start, program.start.root(), &mut heap);
    let summary = explore_fn(&mut ctx, inv_fn, &[start_val], heap, Vec::new(), unwind);
    let mut status = ObligationStatus::Proved;
    let mut detail = "initial `start` satisfies `invariant(start) === true`".to_string();
    let mut counterexample = None;

    for f in &summary.faults {
        let cond = smt_and_all(&f.conds);
        match check_assertion(&mut ctx, timeout_ms, &cond)? {
            CheckResult::Unsat => {}
            CheckResult::Sat(_) => {
                status = ObligationStatus::Falsified;
                detail = format!("`invariant(start)` faults with `{}`", f.reason.as_str());
                counterexample = Some(Counterexample {
                    location: f.location.clone(),
                    state_json: None,
                    msg_json: None,
                    vm_confirmation: confirm_in_vm(kind_name, program, names, None, None),
                });
                break;
            }
            CheckResult::Unknown(r) => {
                status = ObligationStatus::Unproved;
                detail = format!("solver returned `{r}` checking `invariant(start)`");
                break;
            }
        }
    }

    if status == ObligationStatus::Proved && !summary.unwinds.is_empty() {
        status = ObligationStatus::Unproved;
        detail = format!(
            "loop unwinding bound ({unwind}) exceeded in `invariant(start)` at {}",
            summary.unwinds[0].location
        );
        counterexample = Some(Counterexample {
            location: summary.unwinds[0].location.clone(),
            state_json: None,
            msg_json: None,
            vm_confirmation: None,
        });
    }

    if status == ObligationStatus::Proved {
        let mut true_disj = Vec::new();
        for (rconds, _, rval) in &summary.returns {
            let mut tcs = rconds.clone();
            if push_conds(&mut tcs, &[is_bool_true_expr(rval)]) {
                true_disj.push(smt_and_all(&tcs));
            }
        }
        let formula = smt_not(&smt_or_all(&true_disj));
        match check_assertion(&mut ctx, timeout_ms, &formula)? {
            CheckResult::Unsat => {}
            CheckResult::Sat(_) => {
                status = ObligationStatus::Falsified;
                detail = "`invariant(start)` does not evaluate to `true`".to_string();
                counterexample = Some(Counterexample {
                    location: format_loc(program, inv_fn, 0),
                    state_json: None,
                    msg_json: None,
                    vm_confirmation: confirm_in_vm(kind_name, program, names, None, None),
                });
            }
            CheckResult::Unknown(r) => {
                status = ObligationStatus::Unproved;
                detail = format!("solver returned `{r}` on `init_invariant`");
            }
        }
    }

    Ok(ObligationReport {
        name: "init_invariant",
        paths_checked: summary.paths_checked.max(1),
        status,
        detail,
        counterexample,
    })
}
